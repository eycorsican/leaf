// Package plugin is an AnyTLS client plugin for the leaf C ABI.
//
// It does not implement AnyTLS. The protocol -- the session and stream framing,
// the padding scheme and its updates from the server -- is
// github.com/anytls/sing-anytls, the AnyTLS author's own library, used as it
// is. What lives here is the adapter between that library and the ABI: the
// arguments, the TLS configuration, the authentication message, the address
// conversion, and the one ConnEngine that turns a blocking net.Conn
// implementation into an engine the host can drive without blocking.
//
// A session carries one stream after another, as the reference client's does.
// The host keeps the connection between them; see leafabi.ConnReuse.
//
// The engine uses leafabi.ConnectProxyTCP, so the outbound sets host and port
// to the AnyTLS server. TLS is part of the plugin rather than a separate
// outbound in a chain, and has to be: the padding scheme is defined over TLS
// records, which only the code writing the records can control. A TLS layer
// below the plugin would merge and split the writes the scheme is made of.
//
// There is no datagram engine. AnyTLS carries UDP as udp-over-tcp inside a
// stream, behind the same TLS handshake, and a datagram engine cannot run a
// handshake: it produces output only when it is handed a datagram. See the
// README.
//
// args is JSON:
//
//	{
//	  "password": "...",
//	  "server_name": "example.com",
//	  "alpn": ["h2"],
//	  "certificate": "/path/to/ca.pem",
//	  "insecure": false,
//	  "fingerprint": "chrome"
//	}
//
// password is required, and so is server_name unless insecure is set.
package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/anytls/sing-anytls/padding"
	"github.com/anytls/sing-anytls/session"
	"github.com/sagernet/sing/common/atomic"
	M "github.com/sagernet/sing/common/metadata"

	leafabi "leaf-plugins/leaf-abi-go"
)

// Plugin is what this plugin registers: its c-shared build passes it to
// leafabi.Register, and a bundle to leafabi.RegisterBundle.
func Plugin() leafabi.Plugin {
	return leafabi.Plugin{
		Name:      "leaf-anytls-cabi-go-plugin",
		Version:   "0.1.0",
		LogTarget: "leaf.plugin.anytls",
		Stream: &leafabi.StreamEngineSpec{
			ConnectType: leafabi.ConnectProxyTCP,
			New:         newEngine,

			ReusesConnections: true,
		},
	}
}

type pluginArgs struct {
	Password    string   `json:"password"`
	ServerName  string   `json:"server_name"`
	ALPN        []string `json:"alpn"`
	Certificate string   `json:"certificate"`
	Insecure    bool     `json:"insecure"`
	Fingerprint string   `json:"fingerprint"`
}

func parsePluginArgs(input string) (pluginArgs, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return pluginArgs{}, errors.New("anytls plugin args must not be empty")
	}
	if !strings.HasPrefix(trimmed, "{") {
		// No bare-password shorthand: it could not carry server_name, and an
		// AnyTLS client that cannot check its server's certificate is one any
		// middlebox can impersonate.
		return pluginArgs{}, errors.New("anytls plugin args must be a JSON object")
	}
	var args pluginArgs
	decoder := json.NewDecoder(strings.NewReader(trimmed))
	// A misspelt key would otherwise be a setting that silently does nothing,
	// and the ones here are about whether the server is authenticated.
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&args); err != nil {
		return pluginArgs{}, fmt.Errorf("anytls plugin args: %w", err)
	}
	if args.Password == "" {
		return pluginArgs{}, errors.New("anytls plugin args missing password")
	}
	if args.ServerName == "" && !args.Insecure {
		// The engine never learns which server the host dialled, so there is
		// nothing to check the certificate against unless it is named here.
		return pluginArgs{}, errors.New("anytls plugin args need server_name unless insecure is set")
	}
	return args, nil
}

// outbound is everything that belongs to one outbound rather than to one
// connection: the TLS configuration, the password and the padding scheme.
//
// The scheme is shared on purpose. AnyTLS servers can send one of their own,
// and the protocol has the client use it on every later session to the same
// server. State per connection would forget it each time, and keep sending the
// default scheme to a server that has said it wants another.
type outbound struct {
	handshake tlsHandshake
	password  [sha256.Size]byte
	padding   atomic.TypedValue[*padding.PaddingFactory]
	logger    *leafabi.SharedLogger
}

var (
	outboundsMu sync.Mutex
	outbounds   = map[string]*outbound{}
)

// outboundFor returns the shared state for one args string, building it the
// first time. Building it may read a certificate from disk, which is why it is
// done once rather than on every connection.
func outboundFor(raw string) (*outbound, error) {
	outboundsMu.Lock()
	defer outboundsMu.Unlock()
	if existing, ok := outbounds[raw]; ok {
		return existing, nil
	}
	args, err := parsePluginArgs(raw)
	if err != nil {
		return nil, err
	}
	handshake, err := newTLSHandshake(args)
	if err != nil {
		return nil, err
	}
	o := &outbound{
		handshake: handshake,
		password:  sha256.Sum256([]byte(args.Password)),
		logger:    leafabi.NewSharedLogger(),
	}
	padding.UpdatePaddingScheme(padding.DefaultPaddingScheme, &o.padding)
	outbounds[raw] = o
	return o, nil
}

// authenticate sends what comes before the first session frame: the password's
// hash, and padding of the length the scheme gives packet 0. The library does
// this only inside its own client, which also wants to own the pool of idle
// sessions; here the host owns the connections, and with them the pool.
func (o *outbound) authenticate(conn net.Conn) error {
	size := 0
	if sizes := o.padding.Load().GenerateRecordPayloadSizes(0); len(sizes) > 0 {
		size = sizes[0]
	}
	// One write: the scheme is about records.
	message := make([]byte, len(o.password)+2+size)
	copy(message, o.password[:])
	binary.BigEndian.PutUint16(message[len(o.password):], uint16(size))
	_, err := conn.Write(message)
	return err
}

func newEngine(args leafabi.CreateArgs) (leafabi.StreamEngine, error) {
	o, err := outboundFor(args.Args)
	if err != nil {
		return nil, leafabi.Errorf(leafabi.StatusInvalidArgument, "%v", err)
	}
	destination, err := socksaddr(args.Destination)
	if err != nil {
		return nil, err
	}
	host := args.Host
	host.Logf(leafabi.LevelDebug, "creating AnyTLS engine for %s", destination)

	link := &link{outbound: o, reuse: args.HostReuses()}
	link.ctx, link.cancel = context.WithCancel(context.Background())
	var reuse *leafabi.ConnReuse
	if link.reuse {
		reuse = &leafabi.ConnReuse{
			Alive: link.alive,
			Next: func(args leafabi.CreateArgs) (net.Conn, error) {
				destination, err := socksaddr(args.Destination)
				if err != nil {
					return nil, err
				}
				host.Logf(leafabi.LevelDebug, "reusing an AnyTLS session for %s", destination)
				return &streamConn{link: link, destination: destination}, nil
			},
			Release: link.close,
		}
	}
	return leafabi.NewConnEngine(leafabi.ConnEngineConfig{
		Host: host,
		Wrap: func(inner net.Conn) (net.Conn, error) {
			link.inner = inner
			o.logger.Attach(link, host)
			return &streamConn{link: link, destination: destination}, nil
		},
		Reuse:         reuse,
		AppOutputSize: 16 * 1024,
		NetOutputSize: 18 * 1024,
		ReadChunk:     16 * 1024,
		// A stream's Write frames the data, encrypts it and writes it to the
		// conn underneath. The session's write lock is held over nothing more
		// than that, and newTLSHandshake rules out renegotiation.
		InlineWriteMax: 128 * 1024,
	})
}

// socksaddr converts the host's destination into the library's.
func socksaddr(address leafabi.Address) (M.Socksaddr, error) {
	if err := address.Validate(); err != nil {
		return M.Socksaddr{}, err
	}
	switch address.Kind {
	case leafabi.AddressDomain:
		return M.ParseSocksaddrHostPort(string(address.Bytes), address.Port), nil
	default:
		return M.SocksaddrFrom(M.AddrFromIP(net.IP(address.Bytes)), address.Port), nil
	}
}

// link is one engine instance's connection to the server: the conn the host
// carries, and the AnyTLS session on it once there is one.
type link struct {
	outbound *outbound
	inner    net.Conn
	// reuse is whether the session outlives its stream. It does not for a host
	// that could not start another on it.
	reuse bool

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	session *session.Session
	closed  bool
}

// open starts a stream to destination, and the session first if there is none:
// the TLS handshake, the authentication and the settings.
func (l *link) open(destination M.Socksaddr) (net.Conn, error) {
	l.mu.Lock()
	current := l.session
	l.mu.Unlock()
	if current == nil {
		conn, err := l.outbound.handshake(l.ctx, l.inner)
		if err != nil {
			return nil, err
		}
		if err := l.outbound.authenticate(conn); err != nil {
			return nil, err
		}
		current = session.NewClientSession(conn, &l.outbound.padding, l.outbound.logger)
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		l.session = current
		l.mu.Unlock()
		current.Run()
	}
	stream, err := current.OpenStream()
	if err != nil {
		return nil, err
	}
	if err := M.SocksaddrSerializer.WriteAddrPort(stream, destination); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

// alive reports whether the session is up. The engine calls it with its lock
// held, so nothing here may touch the conn while holding l.mu.
func (l *link) alive() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return !l.closed && l.session != nil && !l.session.IsClosed()
}

// close ends the session and the connection, or the handshake that was to
// bring one up, by closing the conn it is running on.
func (l *link) close() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	current := l.session
	l.mu.Unlock()

	l.cancel()
	if current != nil {
		_ = current.Close()
	}
	_ = l.inner.Close()
	l.outbound.logger.Detach(l)
}

// streamConn is the conn ConnEngine drives: Handshake opens an AnyTLS stream,
// and Read and Write are the stream's from then on.
type streamConn struct {
	link        *link
	destination M.Socksaddr

	mu     sync.Mutex
	stream net.Conn
	closed bool
}

// Handshake opens the stream, with the destination as its first bytes.
func (c *streamConn) Handshake() error {
	stream, err := c.link.open(c.destination)
	if err != nil {
		return fmt.Errorf("anytls: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		_ = stream.Close()
		return net.ErrClosed
	}
	c.stream = stream
	return nil
}

func (c *streamConn) current() (net.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream == nil {
		return nil, errors.New("anytls: stream used before the handshake")
	}
	return c.stream, nil
}

func (c *streamConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *streamConn) Read(p []byte) (int, error) {
	stream, err := c.current()
	if err != nil {
		return 0, err
	}
	n, err := stream.Read(p)
	// net.ErrClosed is how the library puts the server's FIN, and the loss of
	// the session. Any other error is the server refusing the destination,
	// which goes to the host as the failure it is.
	if errors.Is(err, net.ErrClosed) && c.link.alive() {
		if c.link.reuse {
			err = io.EOF
		} else if !c.isClosed() {
			// The stream is all the session was for. If it was Close that
			// ended it, that has a FIN to send before it ends the session.
			c.link.close()
		}
	}
	return n, err
}

func (c *streamConn) Write(p []byte) (int, error) {
	stream, err := c.current()
	if err != nil {
		return 0, err
	}
	return stream.Write(p)
}

// Close ends the stream, and the session with it unless that is reused.
func (c *streamConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	stream := c.stream
	c.mu.Unlock()

	if stream != nil {
		_ = stream.Close()
	}
	if !c.link.reuse {
		c.link.close()
	}
	return nil
}

func (c *streamConn) LocalAddr() net.Addr  { return c.link.inner.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.link.inner.RemoteAddr() }

// Deadlines are the host's business: it owns the socket and its timeouts.
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }
