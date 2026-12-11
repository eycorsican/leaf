# leaf-abi-go

The Go SDK for writing leaf plugins.

A plugin built on it is an ordinary Go package that registers one or two engines
and implements them over byte slices. Everything the C ABI needs -- the
descriptor, the vtables, the const-pointer shims cgo cannot express, handle
management, panic recovery, the two-pass error protocol -- lives here, and none
of it appears in the plugin.

## A plugin, whole

```go
package main

import leafabi "leaf-plugins/leaf-abi-go"

func main() {}

func init() {
    leafabi.Register(leafabi.Plugin{
        Name:    "example",
        Version: "0.1.0",
        Stream: &leafabi.StreamEngineSpec{
            ConnectType: leafabi.ConnectProxyTCP,
            New:         newEngine,
        },
    })
}
```

`newEngine` returns something implementing `leafabi.StreamEngine`: `PollState`,
`Push`, `Pull`, `Close`, `Destroy`, all over `[]byte`. A `go.mod` with

```
require leaf-plugins/leaf-abi-go v0.0.0
replace leaf-plugins/leaf-abi-go => ../leaf-abi-go
```

and `go build -buildmode=c-shared -o libexample.so .` produces a plugin leaf can
load.

## What it is for

Two things that are easy to get wrong, and one that is easy to get wrong
silently.

**Blocking.** Engine calls run on the host's executor and must return at once,
but most of Go's protocol and transport libraries -- `crypto/tls` above all --
are written against a blocking `net.Conn`. `leafabi.ConnEngine` bridges that: it
runs the blocking implementation on goroutines of its own over an in-memory
pipe, reports `StateBlocked` with a call to `Host.Wake` while those goroutines
are what it is waiting on, and joins them in `Destroy` as the ABI requires.
`tls-cabi-go` is four lines of it.

Those goroutines cost a thread handoff each way, which for most traffic is more
than the protocol's own work. `InlineWriteMax` saves the pair on the sending
side: application input is written to the wrapped conn on the host's thread,
inside `Push`, up to that much at a time. It is off by default, and only for a
conn whose `Write` never waits for the peer once the handshake is done. Watch
for TLS renegotiation, which uTLS turns on along with a browser fingerprint;
`anytls-cabi-go` turns it off again.

`InlineRead` does the same on the receiving side: `Pull` calls the wrapped
conn's `Read`, which decodes straight into the host's buffer. The conn has to
either resume a `Read` that timed out, as `*tls.Conn` does, or read one frame at
a time, with `InlineRead.Ready` saying when a whole one is there, as
`shadowtls-cabi-go` does. A conn that reads from a goroutine of its own can do
neither, AnyTLS's session being one. There the host reads the socket ahead of
the decoding, up to `MaxPendingNetInput`.

An engine that is a pure state machine over buffers -- most protocol codecs are
-- wants none of that and implements `StreamEngine` directly, as
`trojan-cabi-go` does.

**Panics.** Nothing may unwind across the boundary. Every entry recovers and
reports `StatusPluginFailure` with the panic in the message.

**Callback lifetime.** The host's `log` and `wake` pointers are valid only until
`destroy_instance` returns. The SDK revokes its `Host` handle once `Destroy` has
returned, so a goroutine that outlives its engine drops a log line instead of
calling into memory the host has reclaimed.

## The one rule about direction

`Register` (or `RegisterBundle`) must be called from `init`, and the SDK calls out to C from there to
fill the descriptor in.

It cannot work the other way round. A thread that enters Go is bound to the Go
runtime for good and can never exit -- it parks forever in its own TLS
destructor -- and the thread that loads a plugin belongs to the host. A host
that reads its configuration on a pooled thread would then hang on shutdown,
waiting to join a thread that cannot finish. So `leaf_plugin_get_descriptor`
contains no call into Go: it waits on a flag that Go sets from its own thread.

**Half close.** When the application ends its side, `ConnEngine` calls
`CloseWrite` on the wrapped conn if it has one -- `*tls.Conn` does -- and goes
on reading until the peer ends too, which is what the host's half close means.
A conn without it is closed whole: the best a protocol with no half close, such
as AnyTLS, can do. Either way the write loop carries the close out only after
the handshake and after everything the application wrote, so until it has,
`ConnEngine` reports `StateAppClosePending` (ABI minor 2) and the host keeps the
socket's sending side open for it. A request written and closed at once,
mid-handshake, would otherwise be lost with the rest of the handshake.

An engine of your own that can be closed before it has produced everything --
input it took during a handshake, an end-of-stream message that has to follow
the data -- reports the same flag from `Close(CloseApp)` until that output is
ready to pull, and wakes the host when it clears. `enginetest.Driver.ShutdownApp`
closes the way the host does, so a plugin's own tests can check it.

**One stream after another.** A protocol that ends a stream with a message of its
own can carry the next one on the same connection, and the host keeps the
connection for it (ABI minor 3). The plugin sets
`StreamEngineSpec.ReusesConnections`; the engine reports `StateReusable` once a
stream is over and implements `Reopener`. `ConnEngine` does both when given a
`ConnReuse`, which says how to get the next stream's conn; `anytls-cabi-go` is
the example. Do it only when `CreateArgs.HostReuses`: an older host waits for
the socket to end. `enginetest.Driver.Reopen` starts the next stream the way the
host does.

**host_ctx.** The host's context pointer is opaque, and leaf puts an instance
number in it rather than an address. The SDK holds it as an integer throughout
and turns it back into a pointer only in C. Held as a Go pointer, a value like
`1` stops the process the first time the runtime copies a stack that holds it.

## Bundles: several plugins linked into an application

iOS will not load code from a file, and Android will not from anywhere an app
can write, so there leaf runs plugins linked in at build time, named by
`builtin`. A Go plugin brings the Go runtime with it, and one binary can hold
only one, so the Go plugins an application ships are linked in together, as
one bundle: a main package that registers them all,

```go
func init() {
    leafabi.RegisterBundle(
        leafabi.BundleEntry{Builtin: "anytls", Plugin: anytls.Plugin()},
        leafabi.BundleEntry{Builtin: "shadowtls", Plugin: shadowtls.Plugin()},
    )
}
```

built with `go build -buildmode=c-archive -tags leafabi_bundle`. Each plugin
gets a descriptor of its own, which is all the host ever sees, so the ABI is
the one a c-shared plugin speaks; the shims that tell the plugins apart are the
SDK's. The application registers each one under its `Builtin` name:

```c
for (size_t i = 0; i < leafabi_bundle_count(); i++) {
    const char* name;
    leafabi_descriptor_fn get_descriptor;
    leafabi_bundle_entry(i, &name, &get_descriptor);
    leaf_register_plugin(name, get_descriptor);
}
```

which is what leaf-ffi's `plugin-go-bundle` feature does. Neither call enters
Go, for the reason the section above gives. The tag leaves out
`leaf_plugin_get_descriptor`, so the bundle exports nothing a C plugin linked
beside it could collide with. A bundle holds up to 16 plugins.

A plugin that is to go into a bundle keeps its code in a package other than
`main`, exporting a function that returns its `leafabi.Plugin`, and keeps a
`main` of a few lines that registers it for the c-shared build.
`../go-bundle` is the bundle of the in-tree plugins.

## Libraries with a client of their own

`SharedLogger` is a logger for state that outlives any one engine instance: a
protocol client kept per outbound because the protocol has state that must
carry from one connection to the next. Each instance attaches its `Host` while
it is alive, and a line goes to whichever is attached. Its methods match the
logger interface of sing and the libraries built on it, so it can be passed to
them as it is. `anytls-cabi-go` and `shadowtls-cabi-go` both use it.

## Testing a plugin

`enginetest.Driver` drives an engine the way the host does -- poll the state,
push what it asks for, pull what it offers -- with the network side wired to any
`net.Conn`: a pipe to an in-process server, or a TCP connection to a real one.
A plugin's own tests can then exercise the same loop leaf runs, short pushes
and end-of-stream included, without loading it into leaf:

```go
engine, _ := newEngine(leafabi.CreateArgs{Args: args, Destination: dest})
driver := enginetest.Start(engine, conn)
defer func() { driver.Stop(); engine.Destroy() }()
_ = driver.Write([]byte("hello"), 10*time.Second)
reply, err := driver.ReadFull(5, 10*time.Second)
```

## Tests

```sh
go test -race ./...
```

They drive `ConnEngine` through a real TLS handshake the way the host drives an
engine -- one call at a time, the network side wired to a conn -- and cover the
address encoding every SOCKS-shaped protocol shares.
