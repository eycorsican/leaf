//! Servers from other projects, run as child processes.
//!
//! The interoperability cases point a plugin at the servers people actually
//! deploy -- the protocol's own reference server, sing-box, mihomo -- rather
//! than at a server the same library provides. Each one here is started from a
//! config written into the case's artifact directory, its output goes to a log
//! file beside it, and it is killed when the handle is dropped, so a case that
//! fails leaves behind the config and the log to read and no process to clean
//! up.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::fixtures::Fixture;
use crate::logs;
use crate::net;
use crate::tls;

/// How long a server may take to start listening. sing-box and mihomo start in
/// well under a second; this is for a loaded CI machine.
const START_TIMEOUT: Duration = Duration::from_secs(20);

/// The account every upstream server is configured with.
pub const USER: &str = "e2e";

/// A program from another project, run as a child process: a server, or a
/// client the suite measures leaf against.
pub struct UpstreamServer {
    name: String,
    child: Child,
    /// The write end of the lifeline; see [`lifeline`].
    lifeline: Option<ChildStdin>,
    addr: SocketAddr,
    log: PathBuf,
    /// Where the lifeline wrote the program's own process id: the child above
    /// is the shell that watches it.
    pidfile: PathBuf,
}

/// Runs the server under a shell that kills it when its stdin ends.
///
/// A case runs in a process of its own, and that process does not always
/// unwind: a plugin that brings the Go runtime down takes it with it, and the
/// runner kills a case that overruns. `Drop` never runs then, and a server
/// started with a plain `spawn` outlives the case -- one lost run left dozens
/// of sing-box and mihomo processes behind. Holding the write end of the
/// server's stdin instead means the operating system closes it however the
/// case ends, and the watcher kills the server when it reads the end of file.
///
/// The watcher reads a copy of stdin on fd 3, because a background job in a
/// non-interactive shell has its own stdin pointed at /dev/null. The shell
/// waits on the server, so it exits when the server does, with its status.
///
/// The first argument is a file the server's process id is written to: the
/// shell's own is not the one whose processor time a meter wants.
const LIFELINE: &str = r#"pidfile=$1
shift
exec 3<&0
"$@" </dev/null &
pid=$!
echo "$pid" >"$pidfile"
{ read _ <&3; kill "$pid" 2>/dev/null; } &
wait "$pid""#;

fn lifeline(pidfile: &Path, program: &Path) -> Command {
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(LIFELINE)
        .arg("sh")
        .arg(pidfile)
        .arg(program);
    cmd
}

impl UpstreamServer {
    /// Where clients connect.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The program's own process id. Known once [`Self::spawn`] has returned:
    /// the lifeline writes it before the program can listen.
    pub fn pid(&self) -> Option<u32> {
        std::fs::read_to_string(&self.pidfile)
            .ok()
            .and_then(|text| text.trim().parse().ok())
    }

    /// sing-box as a plain shadowsocks server on `listen`, logging warnings
    /// only: it is the far end of a measurement.
    pub async fn sing_box_shadowsocks_server(
        name: &str,
        listen: SocketAddr,
        method: &str,
        password: &str,
    ) -> Result<Self> {
        let dir = workdir(name)?;
        let inbound = json!({
            "type": "shadowsocks",
            "tag": "ss-in",
            "listen": listen.ip().to_string(),
            "listen_port": listen.port(),
            "method": method,
            "password": password,
        });
        let args = sing_box_args(
            &dir,
            "warn",
            vec![inbound],
            vec![json!({ "type": "direct", "tag": "direct" })],
        )?;
        Self::spawn(Fixture::UpstreamSingBox, name, &args, listen).await
    }

    /// sing-box as a trojan server over TLS, likewise.
    pub async fn sing_box_trojan_server(
        name: &str,
        listen: SocketAddr,
        password: &str,
    ) -> Result<Self> {
        let dir = workdir(name)?;
        let (cert, key) = certificate_files(&dir)?;
        let inbound = json!({
            "type": "trojan",
            "tag": "trojan-in",
            "listen": listen.ip().to_string(),
            "listen_port": listen.port(),
            "users": [{ "name": USER, "password": password }],
            "tls": { "enabled": true, "certificate_path": cert, "key_path": key },
        });
        let args = sing_box_args(
            &dir,
            "warn",
            vec![inbound],
            vec![json!({ "type": "direct", "tag": "direct" })],
        )?;
        Self::spawn(Fixture::UpstreamSingBox, name, &args, listen).await
    }

    /// sing-box as a client: a SOCKS5 inbound on `socks`, routing everything
    /// to the first of `outbounds`.
    ///
    /// It logs warnings only. This one is measured, and the server's debug
    /// log would be work the numbers include.
    pub async fn sing_box_client(
        name: &str,
        socks: SocketAddr,
        outbounds: Vec<Value>,
    ) -> Result<Self> {
        let dir = workdir(name)?;
        let inbound = json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": socks.ip().to_string(),
            "listen_port": socks.port(),
        });
        let args = sing_box_args(&dir, "warn", vec![inbound], outbounds)?;
        Self::spawn(Fixture::UpstreamSingBox, name, &args, socks).await
    }

    /// Starts `fixture` with `args` and waits for it to listen on `addr`.
    async fn spawn(
        fixture: Fixture,
        name: &str,
        args: &[String],
        addr: SocketAddr,
    ) -> Result<Self> {
        let dir = workdir(name)?;
        let log = dir.join(format!("{}.log", name));
        let pidfile = dir.join(format!("{}.pid", name));
        let output =
            std::fs::File::create(&log).with_context(|| format!("creating {}", log.display()))?;
        let mut child = lifeline(&pidfile, &fixture.path()?)
            .args(args)
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(output.try_clone()?)
            .stderr(output)
            .spawn()
            .with_context(|| format!("starting {} ({})", name, fixture.id()))?;
        let lifeline = child.stdin.take();
        let mut server = Self {
            name: name.to_string(),
            child,
            lifeline,
            addr,
            log,
            pidfile,
        };
        if let Err(err) = net::wait_tcp_ready(addr, START_TIMEOUT).await {
            let exited = server.child.try_wait().ok().flatten();
            bail!(
                "{} did not start ({}{}):\n{}",
                server.name,
                err,
                exited
                    .map(|status| format!(", exited with {}", status))
                    .unwrap_or_default(),
                server.log_tail()
            );
        }
        Ok(server)
    }

    /// The end of the server's log, for an error message.
    pub fn log_tail(&self) -> String {
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(30)..].join("\n")
    }
}

impl Drop for UpstreamServer {
    fn drop(&mut self) {
        // Ending the lifeline is what stops the server; the shell then exits
        // with it. Killing the shell alone would leave the server running.
        drop(self.lifeline.take());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A directory for one server's config and log: the case's artifact
/// directory when the runner set one, the temp directory otherwise.
fn workdir(name: &str) -> Result<PathBuf> {
    let base = logs::artifact_dir().unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("upstream-{}-{}", name, std::process::id()));
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(dir)
}

fn write(dir: &Path, file: &str, contents: &str) -> Result<String> {
    let path = dir.join(file);
    std::fs::write(&path, contents).with_context(|| format!("writing {}", path.display()))?;
    Ok(path.display().to_string())
}

/// Writes the suite's certificate and key where a server can read them.
fn certificate_files(dir: &Path) -> Result<(String, String)> {
    let certificate = tls::self_signed()?;
    Ok((
        write(dir, "cert.pem", &certificate.certificate_pem)?,
        write(dir, "key.pem", &certificate.private_key_pem)?,
    ))
}

fn loopback_port() -> Result<SocketAddr> {
    Ok(net::loopback(net::reserve_dual_port()?))
}

// ---------------------------------------------------------------------------
// AnyTLS
// ---------------------------------------------------------------------------

/// The AnyTLS servers the suite runs against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnytlsServer {
    /// anytls-go's own server. It makes up a self-signed certificate at every
    /// start, so a client can only reach it with verification off.
    AnytlsGo,
    SingBox,
    SingBoxNext,
    Mihomo,
}

impl AnytlsServer {
    pub const ALL: &'static [AnytlsServer] = &[
        AnytlsServer::AnytlsGo,
        AnytlsServer::SingBox,
        AnytlsServer::SingBoxNext,
        AnytlsServer::Mihomo,
    ];

    pub fn name(self) -> &'static str {
        match self {
            AnytlsServer::AnytlsGo => "anytls-go",
            AnytlsServer::SingBox => "sing-box",
            AnytlsServer::SingBoxNext => "sing-box-next",
            AnytlsServer::Mihomo => "mihomo",
        }
    }

    pub fn fixture(self) -> Fixture {
        match self {
            AnytlsServer::AnytlsGo => Fixture::UpstreamAnytlsGo,
            AnytlsServer::SingBox => Fixture::UpstreamSingBox,
            AnytlsServer::SingBoxNext => Fixture::UpstreamSingBoxNext,
            AnytlsServer::Mihomo => Fixture::UpstreamMihomo,
        }
    }

    /// Whether the server presents the suite's certificate, which a client can
    /// verify; anytls-go presents one of its own making.
    pub fn verifiable(self) -> bool {
        !matches!(self, AnytlsServer::AnytlsGo)
    }

    /// Starts the server with one user, and the padding scheme given or the
    /// protocol's default.
    pub async fn start(
        self,
        password: &str,
        padding_scheme: Option<&str>,
    ) -> Result<UpstreamServer> {
        let addr = loopback_port()?;
        let name = format!("anytls-{}", self.name());
        let dir = workdir(&name)?;
        let args = match self {
            AnytlsServer::AnytlsGo => {
                let mut args = vec![
                    "-l".to_string(),
                    addr.to_string(),
                    "-p".to_string(),
                    password.to_string(),
                ];
                if let Some(scheme) = padding_scheme {
                    args.push("-padding-scheme".to_string());
                    args.push(write(&dir, "padding-scheme.txt", scheme)?);
                }
                args
            }
            AnytlsServer::SingBox | AnytlsServer::SingBoxNext => {
                let (cert, key) = certificate_files(&dir)?;
                let mut inbound = json!({
                    "type": "anytls",
                    "tag": "anytls-in",
                    "listen": addr.ip().to_string(),
                    "listen_port": addr.port(),
                    "users": [{ "name": USER, "password": password }],
                    "tls": { "enabled": true, "certificate_path": cert, "key_path": key },
                });
                if let Some(scheme) = padding_scheme {
                    inbound["padding_scheme"] = json!(scheme.lines().collect::<Vec<_>>());
                }
                sing_box_server_args(&dir, vec![inbound])?
            }
            AnytlsServer::Mihomo => {
                let (cert, key) = certificate_files(&dir)?;
                let mut listener = json!({
                    "name": "anytls-in",
                    "type": "anytls",
                    "listen": addr.ip().to_string(),
                    "port": addr.port(),
                    "users": { USER: password },
                    "certificate": cert,
                    "private-key": key,
                });
                if let Some(scheme) = padding_scheme {
                    listener["padding-scheme"] = json!(scheme);
                }
                mihomo_args(&dir, vec![listener])?
            }
        };
        UpstreamServer::spawn(self.fixture(), &name, &args, addr).await
    }
}

// ---------------------------------------------------------------------------
// ShadowTLS
// ---------------------------------------------------------------------------

/// The ShadowTLS v3 servers the suite runs against. Each one fronts a
/// Shadowsocks server, which is what ShadowTLS carries in practice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShadowTlsServer {
    /// ihciah/shadow-tls, the original, relaying to a separate Shadowsocks
    /// server.
    Original,
    /// sing-box, with the ShadowTLS inbound handing over to a Shadowsocks
    /// inbound in the same process.
    SingBox,
    /// mihomo, where ShadowTLS is an option of the Shadowsocks listener.
    Mihomo,
}

/// What a ShadowTLS server needs to be told.
pub struct ShadowTlsSetup<'a> {
    pub password: &'a str,
    /// The site whose handshake is borrowed.
    pub handshake: SocketAddr,
    pub strict: bool,
    pub ss_method: &'a str,
    pub ss_password: &'a str,
    /// Where the original server relays authenticated connections. The other
    /// two carry Shadowsocks themselves and ignore it.
    pub ss_backend: SocketAddr,
}

impl ShadowTlsServer {
    pub const ALL: &'static [ShadowTlsServer] = &[
        ShadowTlsServer::Original,
        ShadowTlsServer::SingBox,
        ShadowTlsServer::Mihomo,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ShadowTlsServer::Original => "shadow-tls",
            ShadowTlsServer::SingBox => "sing-box",
            ShadowTlsServer::Mihomo => "mihomo",
        }
    }

    pub fn fixture(self) -> Fixture {
        match self {
            ShadowTlsServer::Original => Fixture::UpstreamShadowTls,
            ShadowTlsServer::SingBox => Fixture::UpstreamSingBox,
            ShadowTlsServer::Mihomo => Fixture::UpstreamMihomo,
        }
    }

    /// Whether this server needs a separate Shadowsocks server behind it.
    pub fn needs_backend(self) -> bool {
        matches!(self, ShadowTlsServer::Original)
    }

    pub async fn start(self, setup: &ShadowTlsSetup<'_>) -> Result<UpstreamServer> {
        let addr = loopback_port()?;
        let name = format!("shadowtls-{}", self.name());
        let dir = workdir(&name)?;
        let args = match self {
            ShadowTlsServer::Original => {
                let mut args = vec!["--v3".to_string()];
                if setup.strict {
                    args.push("--strict".to_string());
                }
                args.extend([
                    "server".to_string(),
                    "--listen".to_string(),
                    addr.to_string(),
                    "--server".to_string(),
                    setup.ss_backend.to_string(),
                    "--tls".to_string(),
                    setup.handshake.to_string(),
                    "--password".to_string(),
                    setup.password.to_string(),
                ]);
                args
            }
            ShadowTlsServer::SingBox => {
                let ss_port = net::reserve_dual_port()?;
                sing_box_server_args(
                    &dir,
                    vec![
                        json!({
                            "type": "shadowtls",
                            "tag": "shadowtls-in",
                            "listen": addr.ip().to_string(),
                            "listen_port": addr.port(),
                            "version": 3,
                            "users": [{ "name": USER, "password": setup.password }],
                            "handshake": {
                                "server": setup.handshake.ip().to_string(),
                                "server_port": setup.handshake.port(),
                            },
                            "strict_mode": setup.strict,
                            "detour": "ss-in",
                        }),
                        json!({
                            "type": "shadowsocks",
                            "tag": "ss-in",
                            "listen": "127.0.0.1",
                            "listen_port": ss_port,
                            "method": setup.ss_method,
                            "password": setup.ss_password,
                        }),
                    ],
                )?
            }
            ShadowTlsServer::Mihomo => mihomo_args(
                &dir,
                vec![json!({
                    "name": "ss-in",
                    "type": "shadowsocks",
                    "listen": addr.ip().to_string(),
                    "port": addr.port(),
                    "cipher": setup.ss_method,
                    "password": setup.ss_password,
                    "shadow-tls": {
                        "enable": true,
                        "version": 3,
                        "users": [{ "name": USER, "password": setup.password }],
                        "handshake": { "dest": setup.handshake.to_string() },
                        "strict-mode": setup.strict,
                    },
                })],
            )?,
        };
        UpstreamServer::spawn(self.fixture(), &name, &args, addr).await
    }
}

// ---------------------------------------------------------------------------
// Configs
// ---------------------------------------------------------------------------

/// A sing-box server config with these inbounds and a direct outbound, and
/// the arguments that run it.
fn sing_box_server_args(dir: &Path, inbounds: Vec<Value>) -> Result<Vec<String>> {
    sing_box_args(
        dir,
        "debug",
        inbounds,
        vec![json!({ "type": "direct", "tag": "direct" })],
    )
}

/// A sing-box config, and the arguments that run it. Traffic goes to the
/// first outbound.
fn sing_box_args(
    dir: &Path,
    level: &str,
    inbounds: Vec<Value>,
    outbounds: Vec<Value>,
) -> Result<Vec<String>> {
    let config = json!({
        "log": { "level": level, "timestamp": true },
        "inbounds": inbounds,
        "outbounds": outbounds,
    });
    let path = write(
        dir,
        "sing-box.json",
        &serde_json::to_string_pretty(&config)?,
    )?;
    Ok(vec![
        "run".to_string(),
        "--disable-color".to_string(),
        "-D".to_string(),
        dir.display().to_string(),
        "-c".to_string(),
        path,
    ])
}

/// A mihomo config with these listeners, routing everything direct, and the
/// arguments that run it. Written as JSON, which is YAML too.
fn mihomo_args(dir: &Path, listeners: Vec<Value>) -> Result<Vec<String>> {
    let config = json!({
        "mode": "direct",
        "log-level": "debug",
        "ipv6": true,
        "allow-lan": false,
        "listeners": listeners,
    });
    let path = write(dir, "config.yaml", &serde_json::to_string_pretty(&config)?)?;
    Ok(vec![
        "-d".to_string(),
        dir.display().to_string(),
        "-f".to_string(),
        path,
    ])
}
