package leafabi

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// driver runs an engine the way the plugin host does: one call at a time, the
// network side wired to a real conn, and everything else driven from the state
// the engine reports.
//
// It exists so that these tests exercise the same loop leaf runs rather than a
// convenient shortcut around it. It polls where the host would wait on the wake
// callback, which a test cannot install: wake is a C function pointer.
type driver struct {
	// calls is the host's promise that no two calls on one instance overlap.
	calls  sync.Mutex
	engine StreamEngine
	wire   net.Conn
	// wireMu covers network output from the pull that takes it to the write
	// that puts it on the wire, so that a shutdown cannot slip in between.
	wireMu sync.Mutex

	appMu sync.Mutex
	app   bytes.Buffer

	stopOnce sync.Once
	stopped  chan struct{}
	wg       sync.WaitGroup
}

const drivePeriod = 200 * time.Microsecond

func newDriver(engine StreamEngine, wire net.Conn) *driver {
	d := &driver{engine: engine, wire: wire, stopped: make(chan struct{})}
	d.wg.Add(2)
	go func() {
		defer d.wg.Done()
		d.readWire()
	}()
	go func() {
		defer d.wg.Done()
		d.drain()
	}()
	return d
}

// readWire is the host reading the socket and handing the bytes to the engine.
func (d *driver) readWire() {
	buf := make([]byte, 4096)
	for {
		n, err := d.wire.Read(buf)
		if n > 0 {
			d.calls.Lock()
			_, _ = d.engine.Push(SideNet, buf[:n])
			d.calls.Unlock()
		}
		if err != nil {
			d.calls.Lock()
			_ = d.engine.Close(CloseNet)
			d.calls.Unlock()
			return
		}
		select {
		case <-d.stopped:
			return
		default:
		}
	}
}

// drain is the host moving whatever the engine offers: network output to the
// socket, application output to the reader.
func (d *driver) drain() {
	out := make([]byte, 16*1024)
	for {
		select {
		case <-d.stopped:
			return
		default:
		}

		d.wireMu.Lock()
		d.calls.Lock()
		flags := d.engine.PollState()
		var netOut, appOut int
		if flags.Has(StateHasNetOutput) {
			netOut, _ = d.engine.Pull(SideNet, out)
		}
		var netBytes []byte
		if netOut > 0 {
			netBytes = append([]byte(nil), out[:netOut]...)
		}
		if flags.Has(StateHasAppOutput) {
			appOut, _ = d.engine.Pull(SideApp, out)
			if appOut > 0 {
				d.appMu.Lock()
				d.app.Write(out[:appOut])
				d.appMu.Unlock()
			}
		}
		d.calls.Unlock()

		if len(netBytes) > 0 {
			if _, err := d.wire.Write(netBytes); err != nil {
				d.wireMu.Unlock()
				return
			}
		}
		d.wireMu.Unlock()
		if netOut == 0 && appOut == 0 {
			time.Sleep(drivePeriod)
		}
	}
}

// writeApp pushes until the engine has taken everything, which is how the host
// deals with a short count.
func (d *driver) writeApp(t *testing.T, data []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(data) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the engine never took the last %d bytes", len(data))
		}
		d.calls.Lock()
		n, err := d.engine.Push(SideApp, data)
		d.calls.Unlock()
		if err != nil {
			t.Fatalf("push(app) failed: %v", err)
		}
		data = data[n:]
		if n == 0 {
			time.Sleep(drivePeriod)
		}
	}
}

func (d *driver) readApp(t *testing.T, n int) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.appMu.Lock()
		have := d.app.Len()
		d.appMu.Unlock()
		if have >= n {
			d.appMu.Lock()
			defer d.appMu.Unlock()
			return d.app.Next(n)
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d of %d application bytes came back", have, n)
		}
		time.Sleep(drivePeriod)
	}
}

func (d *driver) closeApp() {
	d.calls.Lock()
	defer d.calls.Unlock()
	_ = d.engine.Close(CloseApp)
}

// shutdownApp is the host's half close: it tells the engine the application
// has finished, waits while the engine reports StateAppClosePending or still
// has output for the wire, and only then ends the socket's sending side. The
// wire has to be able to half close, as a TCP conn can.
func (d *driver) shutdownApp(t *testing.T) {
	t.Helper()
	d.closeApp()
	half, ok := d.wire.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("a %T cannot end only its sending side", d.wire)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.wireMu.Lock()
		flags := d.pollState()
		if !flags.Has(StateAppClosePending) && !flags.Has(StateHasNetOutput) {
			err := half.CloseWrite()
			d.wireMu.Unlock()
			if err != nil {
				t.Fatalf("closing the sending side of the wire: %v", err)
			}
			return
		}
		d.wireMu.Unlock()
		if flags.Has(StateFatal) {
			t.Fatalf("the engine went fatal while finishing after the application closed")
		}
		if time.Now().After(deadline) {
			t.Fatalf("the engine never finished after the application closed (state %#x)", uint32(flags))
		}
		time.Sleep(drivePeriod)
	}
}

func (d *driver) pollState() StateFlags {
	d.calls.Lock()
	defer d.calls.Unlock()
	return d.engine.PollState()
}

func (d *driver) stop() {
	d.stopOnce.Do(func() { close(d.stopped) })
	_ = d.wire.Close()
	d.wg.Wait()
}

// A real TLS handshake and a real exchange over it, driven exactly as the host
// drives an engine. This is the case ConnEngine exists for: crypto/tls insists
// on blocking, and the ABI forbids it.
func TestConnEngineCarriesATLSSession(t *testing.T) {
	serverConfig := testServerTLSConfig(t)
	clientSide, serverSide := net.Pipe()

	serverDone := make(chan error, 1)
	go func() {
		server := tls.Server(serverSide, serverConfig)
		if err := server.Handshake(); err != nil {
			serverDone <- err
			return
		}
		// Echo until the client half closes, then say goodbye.
		_, err := io.Copy(server, server)
		_ = server.Close()
		serverDone <- err
	}()

	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return tls.Client(inner, &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
			}), nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	d := newDriver(engine, clientSide)
	defer func() {
		d.stop()
		engine.Destroy()
	}()

	payload := []byte("hello over a real handshake")
	d.writeApp(t, payload)
	if got := d.readApp(t, len(payload)); !bytes.Equal(got, payload) {
		t.Fatalf("echoed %q, want %q", got, payload)
	}

	// A second exchange: a handshake that leaves the engine in a bad state
	// still passes the first.
	again := []byte("and again")
	d.writeApp(t, again)
	if got := d.readApp(t, len(again)); !bytes.Equal(got, again) {
		t.Fatalf("echoed %q, want %q", got, again)
	}

	if flags := d.pollState(); !flags.Has(StateEstablished) {
		t.Fatalf("state = %#x, want StateEstablished once data is flowing", uint32(flags))
	}

	d.closeApp()
	select {
	case err := <-serverDone:
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("the server side ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the half close never reached the server")
	}
}

// A half close is the application saying it has finished sending, not that
// it has stopped listening. The server here replies only once it has seen the
// end of the request -- the shape of a request whose length is the
// connection -- so the reply exists only if the engine ends its sending side
// and goes on reading.
func TestConnEngineHalfCloseKeepsReading(t *testing.T) {
	serverConfig := testServerTLSConfig(t)
	clientSide, serverSide := net.Pipe()

	reply := bytes.Repeat([]byte("tail "), 4096)
	go func() {
		server := tls.Server(serverSide, serverConfig)
		defer server.Close()
		if _, err := io.ReadAll(server); err != nil {
			return
		}
		_, _ = server.Write(reply)
	}()

	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return tls.Client(inner, &tls.Config{InsecureSkipVerify: true}), nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	d := newDriver(engine, clientSide)
	defer func() {
		d.stop()
		engine.Destroy()
	}()

	d.writeApp(t, []byte("the whole request"))
	d.closeApp()
	if got := d.readApp(t, len(reply)); !bytes.Equal(got, reply) {
		t.Fatalf("got %d bytes of the reply after a half close, want all %d", len(got), len(reply))
	}
}

// tcpPair is a loopback TCP connection, for the tests that need a wire that
// can half close: net.Pipe cannot end one direction alone.
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- conn
	}()
	client, err = net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	server = <-accepted
	if server == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// A request written and half-closed at once, while the handshake is still
// under way, is the case the host's half close has to wait for: everything
// the application wrote, then the close notify, comes out of the write loop
// only after the handshake, and a socket shut before then loses all of it
// along with the rest of the handshake. The server answers only once it has
// the whole request and its end, so the answer exists only if nothing was
// lost.
func TestConnEngineHalfCloseRightAfterTheRequest(t *testing.T) {
	serverConfig := testServerTLSConfig(t)
	clientSide, serverSide := tcpPair(t)

	request := bytes.Repeat([]byte("request "), 8192)
	verdict := make(chan string, 1)
	go func() {
		server := tls.Server(serverSide, serverConfig)
		defer server.Close()
		got, err := io.ReadAll(server)
		switch {
		case err != nil:
			verdict <- "read failed: " + err.Error()
		case !bytes.Equal(got, request):
			verdict <- "the request arrived altered or cut short"
		default:
			verdict <- ""
			_, _ = server.Write([]byte("whole request received"))
		}
	}()

	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return tls.Client(inner, &tls.Config{InsecureSkipVerify: true}), nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	d := newDriver(engine, clientSide)
	defer func() {
		d.stop()
		engine.Destroy()
	}()

	d.writeApp(t, request)
	d.shutdownApp(t)
	select {
	case problem := <-verdict:
		if problem != "" {
			t.Fatalf("server: %s", problem)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw the end of the request")
	}
	if got := d.readApp(t, len("whole request received")); string(got) != "whole request received" {
		t.Fatalf("answer = %q", got)
	}
}

// The flag says exactly one thing: the application has closed and the write
// loop has not carried that out yet. It is not there before the close, it is
// there for as long as the handshake holds the loop up, and it goes once the
// loop has put the application's last bytes where the host pulls from.
func TestConnEngineReportsAppClosePendingUntilItsCloseIsCarriedOut(t *testing.T) {
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: identityWrap,
		Handshake: func(net.Conn) error {
			<-release
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	if _, err := engine.Push(SideApp, []byte("the last request")); err != nil {
		t.Fatalf("push(app) failed: %v", err)
	}
	if flags := engine.PollState(); flags.Has(StateAppClosePending) {
		t.Fatalf("state = %#x before the application closed, want no StateAppClosePending", uint32(flags))
	}
	if err := engine.Close(CloseApp); err != nil {
		t.Fatalf("close(app) failed: %v", err)
	}
	flags := engine.PollState()
	if !flags.Has(StateAppClosePending) {
		t.Fatalf("state = %#x with the handshake still running, want StateAppClosePending", uint32(flags))
	}
	// The handshake is waiting on the peer, so the host has to go on reading
	// it rather than park.
	if flags.Has(StateBlocked) || !flags.Has(StateWantNetInput) {
		t.Fatalf("state = %#x during the handshake, want StateWantNetInput and no StateBlocked", uint32(flags))
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for engine.PollState().Has(StateAppClosePending) {
		if time.Now().After(deadline) {
			t.Fatal("StateAppClosePending never cleared once the handshake was done")
		}
		time.Sleep(drivePeriod)
	}
	out := make([]byte, 64)
	n, err := engine.Pull(SideNet, out)
	if err != nil || string(out[:n]) != "the last request" {
		t.Fatalf("pull(net) = %q, %v once the flag cleared; want the whole request", out[:n], err)
	}
}

// Once the peer has gone the host has nothing left to read, so an engine
// still finishing has to say it is busy, or the host takes it for one that
// wants nothing and can never finish.
func TestConnEngineIsBlockedWhileFinishingAfterThePeerHasGone(t *testing.T) {
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) { return &stallingConn{Conn: inner, release: release}, nil },
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for !engine.PollState().Has(StateEstablished) {
		if time.Now().After(deadline) {
			t.Fatal("the engine never reported itself established")
		}
		time.Sleep(drivePeriod)
	}
	if _, err := engine.Push(SideApp, []byte("tail")); err != nil {
		t.Fatalf("push(app) failed: %v", err)
	}
	if err := engine.Close(CloseNet | CloseApp); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if flags := engine.PollState(); !flags.Has(StateAppClosePending) || !flags.Has(StateBlocked) {
		t.Fatalf("state = %#x with the writer busy and the peer gone, want StateAppClosePending and StateBlocked", uint32(flags))
	}

	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for engine.PollState().Has(StateAppClosePending) {
		if time.Now().After(deadline) {
			t.Fatal("StateAppClosePending never cleared once the writer moved on")
		}
		time.Sleep(drivePeriod)
	}
	out := make([]byte, 16)
	if n, _ := engine.Pull(SideNet, out); string(out[:n]) != "tail" {
		t.Fatalf("pull(net) = %q, want \"tail\"", out[:n])
	}
}

// A close the engine can no longer carry out is a failure, and FATAL is how
// the host hears about it. The flag must not outlive it and keep the host
// waiting for something that will not come.
func TestConnEngineAppClosePendingEndsWithAFailedHandshake(t *testing.T) {
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: identityWrap,
		Handshake: func(net.Conn) error {
			<-release
			return errors.New("no common cipher")
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	// Destroy joins the handshake, so it must not be left waiting when an
	// assertion ends the test early.
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	if err := engine.Close(CloseApp); err != nil {
		t.Fatalf("close(app) failed: %v", err)
	}
	if flags := engine.PollState(); !flags.Has(StateAppClosePending) {
		t.Fatalf("state = %#x, want StateAppClosePending during the handshake", uint32(flags))
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for {
		flags := engine.PollState()
		if flags.Has(StateFatal) {
			if flags.Has(StateAppClosePending) {
				t.Fatalf("state = %#x, want StateAppClosePending gone with the failure", uint32(flags))
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the failed handshake never showed up as StateFatal")
		}
		time.Sleep(drivePeriod)
	}
}

// identityWrap is a transport that adds nothing, which is what the tests that
// are about the engine's own bookkeeping want.
func identityWrap(inner net.Conn) (net.Conn, error) { return inner, nil }

// An engine that has taken all it can hold must say so by consuming less, not
// by growing without limit: a short count is the only backpressure signal the
// host acts on.
func TestConnEngineReportsBackpressureOnApplicationInput(t *testing.T) {
	const capacity = 1024
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return &stallingConn{Conn: inner, release: release}, nil
		},
		MaxPendingAppInput: capacity,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer close(release)

	// The write loop takes one buffer's worth and sits in Write with it, so a
	// second is the most that can go in behind it.
	total := 0
	input := make([]byte, capacity)
	deadline := time.Now().Add(2 * time.Second)
	for total < 2*capacity {
		n, err := engine.Push(SideApp, input)
		if err != nil {
			t.Fatalf("push(app) failed: %v", err)
		}
		total += n
		if time.Now().After(deadline) {
			t.Fatalf("the engine took only %d bytes", total)
		}
		if n == 0 {
			time.Sleep(drivePeriod)
		}
	}
	if n, err := engine.Push(SideApp, input); n != 0 || err != nil {
		t.Fatalf("push(app) on a full engine = %d, %v; want it refused", n, err)
	}
	if engine.PollState().Has(StateWantAppInput) {
		t.Fatal("the engine asks for application input while full")
	}
}

// BLOCKED means "I have everything I can use and am working on it"; it is only
// safe to report when something will actually arrive to un-block it. Reporting
// it with nothing in hand would park the host forever.
func TestConnEngineReportsBlockedOnlyWithInputInHand(t *testing.T) {
	engine, err := NewConnEngine(ConnEngineConfig{Wrap: identityWrap})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()

	if flags := engine.PollState(); flags.Has(StateBlocked) {
		t.Fatalf("state = %#x, want no StateBlocked on a fresh engine", uint32(flags))
	}
	if flags := engine.PollState(); !flags.Has(StateWantNetInput) {
		t.Fatalf("state = %#x, want StateWantNetInput while waiting on the peer", uint32(flags))
	}

	// Bytes the read loop has not picked up yet are exactly the state BLOCKED
	// describes, and it must clear again once they turn into output.
	if _, err := engine.Push(SideNet, []byte("payload")); err != nil {
		t.Fatalf("push(net) failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if engine.PollState().Has(StateHasAppOutput) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pushed network input never became application output")
		}
		time.Sleep(drivePeriod)
	}
	if flags := engine.PollState(); flags.Has(StateBlocked) {
		t.Fatalf("state = %#x, want no StateBlocked once there is output to take", uint32(flags))
	}
}

// A full application buffer behind a busy write loop is the engine's own work
// in progress, and BLOCKED is the only way to say so. Without it the host
// reads a refused write as an engine waiting for its output to be taken: it
// decodes the peer's bytes into a buffer of its own to make room, and when a
// reader saturated in the other direction cannot keep up with that, it fails
// the connection as stalled. Two bulk transfers at once against sing-box did
// exactly that, about one run in ten.
//
// Once the handshake is done the write loop needs nothing from the host to
// take what is waiting -- and it wakes the host when it does -- so the flag
// always clears on its own.
func TestConnEngineReportsBlockedWhileItsWriterIsBusy(t *testing.T) {
	release := make(chan struct{})
	const capacity = 1024
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap:               func(inner net.Conn) (net.Conn, error) { return &stallingConn{Conn: inner, release: release}, nil },
		MaxPendingAppInput: capacity,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	// The first push is taken by the write loop, which then sits in Write;
	// the next ones fill the buffer behind it.
	chunk := bytes.Repeat([]byte("x"), capacity)
	deadline := time.Now().Add(2 * time.Second)
	for {
		n, err := engine.Push(SideApp, chunk)
		if err != nil {
			t.Fatalf("push(app) failed: %v", err)
		}
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the engine never refused input behind a stalled writer")
		}
		time.Sleep(drivePeriod)
	}
	if flags := engine.PollState(); !flags.Has(StateBlocked) {
		t.Fatalf("state = %#x with a full buffer and a busy writer, want StateBlocked", uint32(flags))
	}

	close(release)
	deadline = time.Now().Add(2 * time.Second)
	for engine.PollState().Has(StateBlocked) {
		if time.Now().After(deadline) {
			t.Fatal("StateBlocked never cleared once the writer moved on")
		}
		time.Sleep(drivePeriod)
	}
	if n, _ := engine.Push(SideApp, chunk); n == 0 {
		t.Fatal("the engine still refuses input after the writer took the buffer")
	}
}

// The peer's last bytes can arrive together with its end. memConn hands them
// to the wrapped conn before it has decoded them, so for a while netIn is
// empty and appOut is too, though a record is still on its way. If the host
// closes the network side then and the engine says nothing is in progress,
// the host takes that for the end of the stream and the record is lost: a
// shadowsocks layer over ShadowTLS failed with "early eof" a few times in a
// hundred against sing-box. The engine stays busy until its read side ends.
func TestConnEngineKeepsTheTailAfterThePeerCloses(t *testing.T) {
	took := make(chan struct{})
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return &slowDecodingConn{Conn: inner, took: took, release: release}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	if _, err := engine.Push(SideNet, []byte("tail")); err != nil {
		t.Fatalf("push(net) failed: %v", err)
	}
	select {
	case <-took:
	case <-time.After(2 * time.Second):
		t.Fatal("the read loop never took the pushed input")
	}
	if err := engine.Close(CloseNet); err != nil {
		t.Fatalf("close(net) failed: %v", err)
	}
	if flags := engine.PollState(); !flags.Has(StateBlocked) || flags.Has(StateHasAppOutput) {
		t.Fatalf("state = %#x with input still being decoded, want StateBlocked", uint32(flags))
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for !engine.PollState().Has(StateHasAppOutput) {
		if time.Now().After(deadline) {
			t.Fatal("the decoded tail never became application output")
		}
		time.Sleep(drivePeriod)
	}
	out := make([]byte, 16)
	n, err := engine.Pull(SideApp, out)
	if err != nil || string(out[:n]) != "tail" {
		t.Fatalf("pull(app) = %q, %v; want \"tail\"", out[:n], err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for engine.PollState().Has(StateBlocked) {
		if time.Now().After(deadline) {
			t.Fatal("StateBlocked never cleared once the read side ended")
		}
		time.Sleep(drivePeriod)
	}
}

// slowDecodingConn's reads take the input, say so on took, then hold it until
// release is closed: a decoder still working on a record.
type slowDecodingConn struct {
	net.Conn
	took    chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *slowDecodingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.once.Do(func() { close(c.took) })
		<-c.release
	}
	return n, err
}

// stallingConn's writes wait until release is closed.
type stallingConn struct {
	net.Conn
	release chan struct{}
}

func (c *stallingConn) Write(p []byte) (int, error) {
	<-c.release
	return c.Conn.Write(p)
}

// The ABI lets destroy block, and requires it to: once it returns, nothing the
// plugin owns may still be able to call the host back.
func TestConnEngineDestroyJoinsItsGoroutinesEvenMidHandshake(t *testing.T) {
	before := runtime.NumGoroutine()
	started := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: identityWrap,
		// A handshake that can only end when the conn under it is closed,
		// which is what destroy has to be able to do.
		Handshake: func(c net.Conn) error {
			close(started)
			_, err := io.ReadAll(c)
			return err
		},
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	<-started

	done := make(chan struct{})
	go func() {
		engine.Destroy()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Destroy did not return while the handshake was still running")
	}

	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > before+2 {
		if time.Now().After(deadline) {
			t.Fatalf("goroutines went from %d to %d and stayed there",
				before, runtime.NumGoroutine())
		}
		time.Sleep(drivePeriod)
	}
}

// A handshake that fails has to reach the host as a fatal engine, not as a
// connection that hangs.
func TestConnEngineReportsAFailedHandshakeAsFatal(t *testing.T) {
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap:      identityWrap,
		Handshake: func(net.Conn) error { return errors.New("no common cipher") },
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()

	deadline := time.Now().Add(2 * time.Second)
	for !engine.PollState().Has(StateFatal) {
		if time.Now().After(deadline) {
			t.Fatal("a failed handshake never showed up as StateFatal")
		}
		time.Sleep(drivePeriod)
	}
	if _, err := engine.Pull(SideApp, make([]byte, 16)); err == nil {
		t.Fatal("pull succeeded on a fatal engine")
	} else if statusOf(err) != StatusPluginFailure {
		t.Fatalf("pull reported %v, want a plugin failure", statusOf(err))
	}
}

func TestNewConnEngineRefusesAConfigItCannotUse(t *testing.T) {
	if _, err := NewConnEngine(ConnEngineConfig{}); err == nil {
		t.Fatal("expected an error when Wrap is nil")
	}
	if _, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(net.Conn) (net.Conn, error) { return nil, nil },
	}); err == nil {
		t.Fatal("expected an error when Wrap returns no conn")
	}
	sentinel := errors.New("cannot build the config")
	if _, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(net.Conn) (net.Conn, error) { return nil, sentinel },
	}); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the error Wrap returned", err)
	}
}

func TestConnEngineRejectsAnUnknownSide(t *testing.T) {
	engine, err := NewConnEngine(ConnEngineConfig{Wrap: identityWrap})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()

	if _, err := engine.Push(Side(9), []byte("x")); statusOf(err) != StatusInvalidArgument {
		t.Errorf("push status = %v, want %v", statusOf(err), StatusInvalidArgument)
	}
	if _, err := engine.Pull(Side(9), make([]byte, 8)); statusOf(err) != StatusInvalidArgument {
		t.Errorf("pull status = %v, want %v", statusOf(err), StatusInvalidArgument)
	}
}

func testServerTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating a key failed: %v", err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "leafabi-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"leafabi-test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating a certificate failed: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

func newInlineEngine(t *testing.T, max int, wrap func(net.Conn) (net.Conn, error)) *ConnEngine {
	t.Helper()
	engine, err := NewConnEngine(ConnEngineConfig{Wrap: wrap, InlineWriteMax: max})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !engine.PollState().Has(StateEstablished) {
		if time.Now().After(deadline) {
			t.Fatal("the engine never became established")
		}
		time.Sleep(drivePeriod)
	}
	return engine
}

func pushAll(t *testing.T, engine *ConnEngine, data string) {
	t.Helper()
	n, err := engine.Push(SideApp, []byte(data))
	if err != nil || n != len(data) {
		t.Fatalf("push(app, %q) = %d, %v; want all of it taken", data, n, err)
	}
}

// pullNetUntil pulls network output until n bytes have arrived.
func pullNetUntil(t *testing.T, engine *ConnEngine, n int) string {
	t.Helper()
	var got []byte
	out := make([]byte, 1024)
	deadline := time.Now().Add(2 * time.Second)
	for len(got) < n {
		taken, err := engine.Pull(SideNet, out)
		if err != nil {
			t.Fatalf("pull(net) failed: %v", err)
		}
		got = append(got, out[:taken]...)
		if time.Now().After(deadline) {
			t.Fatalf("only %q came out, want %d bytes", got, n)
		}
		if taken == 0 {
			time.Sleep(drivePeriod)
		}
	}
	return string(got)
}

// The point of an inline write: the output is there when Push returns, with no
// goroutine to wait for.
func TestConnEngineInlineWriteIsDoneWhenPushReturns(t *testing.T) {
	engine := newInlineEngine(t, 16, identityWrap)
	defer engine.Destroy()
	for range 1000 {
		pushAll(t, engine, "hello")
		out := make([]byte, 16)
		if n, err := engine.Pull(SideNet, out); err != nil || string(out[:n]) != "hello" {
			t.Fatalf("pull(net) right after push = %q, %v", out[:n], err)
		}
	}
}

// Input from before the handshake was done goes to the write loop, and what
// follows queues behind it: neither overtakes, and neither holds up Push.
func TestConnEngineInlineWriteDoesNotOvertakeTheWriteLoop(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unstall := func() { once.Do(func() { close(release) }) }
	handshake := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return &stallingConn{Conn: inner, release: release}, nil
		},
		Handshake: func(net.Conn) error {
			<-handshake
			return nil
		},
		InlineWriteMax: 1024,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()
	defer unstall()

	pushAll(t, engine, "early-")
	close(handshake)
	// Wait for the loop to take it, so that appIn is empty and only `writing`
	// says there is something ahead.
	deadline := time.Now().Add(2 * time.Second)
	for {
		engine.mu.Lock()
		taken := engine.writing && engine.appIn.Len() == 0
		engine.mu.Unlock()
		if taken {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the write loop never took the input")
		}
		time.Sleep(drivePeriod)
	}
	pushAll(t, engine, "ab")
	pushAll(t, engine, "cd")
	unstall()
	if got := pullNetUntil(t, engine, 10); got != "early-abcd" {
		t.Fatalf("network output = %q, want %q", got, "early-abcd")
	}
}

// writeFuncConn replaces a conn's Write.
type writeFuncConn struct {
	net.Conn
	write func(inner net.Conn, p []byte) (int, error)
}

func (c *writeFuncConn) Write(p []byte) (int, error) { return c.write(c.Conn, p) }

// Input over the limit is not a reason to go the slow way: the engine takes the
// limit at once and leaves the rest with the host.
func TestConnEngineInlineWriteTakesUpToTheLimit(t *testing.T) {
	engine := newInlineEngine(t, 4, func(inner net.Conn) (net.Conn, error) { return inner, nil })
	defer engine.Destroy()
	for _, step := range []struct{ input, want string }{
		{"0123456789", "0123"}, {"456789", "4567"}, {"89", "89"},
	} {
		n, err := engine.Push(SideApp, []byte(step.input))
		if err != nil || n != len(step.want) {
			t.Fatalf("push(app, %q) = %d, %v; want %d", step.input, n, err, len(step.want))
		}
		out := make([]byte, 16)
		n, err = engine.Pull(SideNet, out)
		if err != nil || string(out[:n]) != step.want {
			t.Fatalf("pull(net) = %q, %v; want %q at once", out[:n], err, step.want)
		}
	}
}

func TestConnEngineInlineWriteFailureIsFatal(t *testing.T) {
	engine := newInlineEngine(t, 16, func(inner net.Conn) (net.Conn, error) {
		return &writeFuncConn{inner, func(net.Conn, []byte) (int, error) {
			return 0, io.ErrClosedPipe
		}}, nil
	})
	defer engine.Destroy()
	pushAll(t, engine, "hello")
	if flags := engine.PollState(); !flags.Has(StateFatal) {
		t.Fatalf("state = %#x after a failed write, want StateFatal", uint32(flags))
	}
}

// A conn that takes less than it was given keeps its place: the rest goes out
// through the write loop, ahead of whatever is pushed next.
func TestConnEngineInlineShortWriteKeepsTheRest(t *testing.T) {
	engine := newInlineEngine(t, 16, func(inner net.Conn) (net.Conn, error) {
		return &writeFuncConn{inner, func(inner net.Conn, p []byte) (int, error) {
			return inner.Write(p[:min(len(p), 2)])
		}}, nil
	})
	defer engine.Destroy()
	pushAll(t, engine, "hello")
	pushAll(t, engine, "world")
	if got := pullNetUntil(t, engine, 10); got != "helloworld" {
		t.Fatalf("network output = %q, want %q", got, "helloworld")
	}
}

// The export layer turns a panic into an error and the host then destroys the
// instance, which needs the lock to have been left as it was found.
func TestConnEngineInlineWritePanicLeavesTheEngineUsable(t *testing.T) {
	engine := newInlineEngine(t, 16, func(inner net.Conn) (net.Conn, error) {
		return &writeFuncConn{inner, func(net.Conn, []byte) (int, error) { panic("boom") }}, nil
	})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic did not reach the caller")
			}
		}()
		_, _ = engine.Push(SideApp, []byte("hello"))
	}()
	engine.PollState()
	engine.Destroy()
}

// Writes on both sides of the limit, over a real TLS session with the
// echo coming back at the same time: the bytes arrive in order and nothing
// waits for ever.
func TestConnEngineInlineWritesOfAnySizeKeepTheirOrder(t *testing.T) {
	client, server := tcpPair(t)
	defer server.Close()
	go func() {
		conn := tls.Server(server, testServerTLSConfig(t))
		_, _ = io.Copy(conn, conn)
	}()
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return tls.Client(inner, &tls.Config{InsecureSkipVerify: true}), nil
		},
		InlineWriteMax: 1024,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	d := newDriver(engine, client)
	defer engine.Destroy()
	defer d.stop()

	var sent []byte
	for i := range 600 {
		size := 1 + (i*37)%1024
		if i%5 == 0 {
			size += 1024
		}
		chunk := make([]byte, size)
		for j := range chunk {
			chunk[j] = byte(len(sent) + j + i)
		}
		d.writeApp(t, chunk)
		sent = append(sent, chunk...)
	}
	if got := d.readApp(t, len(sent)); !bytes.Equal(got, sent) {
		t.Fatal("the echo came back altered")
	}
}

// --- one stream after another ----------------------------------------------

// lineSession is the least a reusable connection can be: streams of lines, one
// at a time, each ended by a "." from either side that the other answers.
type lineSession struct {
	inner  net.Conn
	reader *bufio.Reader
	dead   atomic.Bool
}

type lineStream struct {
	session *lineSession
	closed  atomic.Bool
}

func (s *lineSession) open() net.Conn { return &lineStream{session: s} }

func (s *lineStream) Read(p []byte) (int, error) {
	line, err := s.session.reader.ReadString('\n')
	if err != nil {
		s.session.dead.Store(true)
		return 0, err
	}
	if line == ".\n" {
		if s.closed.Load() {
			return 0, net.ErrClosed
		}
		return 0, io.EOF
	}
	return copy(p, line), nil
}

func (s *lineStream) Write(p []byte) (int, error) { return s.session.inner.Write(p) }
func (s *lineStream) Close() error {
	if !s.closed.Swap(true) {
		_, _ = s.session.inner.Write([]byte(".\n"))
	}
	return nil
}
func (s *lineStream) LocalAddr() net.Addr              { return s.session.inner.LocalAddr() }
func (s *lineStream) RemoteAddr() net.Addr             { return s.session.inner.RemoteAddr() }
func (s *lineStream) SetDeadline(time.Time) error      { return nil }
func (s *lineStream) SetReadDeadline(time.Time) error  { return nil }
func (s *lineStream) SetWriteDeadline(time.Time) error { return nil }

func newLineEngine(t *testing.T) *ConnEngine {
	t.Helper()
	session := &lineSession{}
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			session.inner, session.reader = inner, bufio.NewReader(inner)
			return session.open(), nil
		},
		Reuse: &ConnReuse{
			Alive:   func() bool { return !session.dead.Load() },
			Next:    func(CreateArgs) (net.Conn, error) { return session.open(), nil },
			Release: func() { _ = session.inner.Close() },
		},
		InlineWriteMax: 1024,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	t.Cleanup(engine.Destroy)
	return engine
}

func waitState(t *testing.T, engine *ConnEngine, what string, ok func(StateFlags) bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !ok(engine.PollState()) {
		if time.Now().After(deadline) {
			t.Fatalf("%s (state %#x)", what, uint32(engine.PollState()))
		}
		time.Sleep(drivePeriod)
	}
}

func reusable(flags StateFlags) bool { return flags.Has(StateReusable) }

// The application ends the stream. Until the engine is reusable the host must
// see StateAppClosePending, whatever it catches in between: without it the
// host shuts the socket down, and there is nothing left to reuse.
func TestConnEngineIsClosePendingUntilItIsReusable(t *testing.T) {
	engine := newLineEngine(t)
	for range 200 {
		pushAll(t, engine, "hello\n")
		if got := pullNetUntil(t, engine, 6); got != "hello\n" {
			t.Fatalf("network output = %q", got)
		}
		if err := engine.Close(CloseApp); err != nil {
			t.Fatal(err)
		}
		answered := false
		deadline := time.Now().Add(2 * time.Second)
		for {
			flags := engine.PollState()
			if reusable(flags) {
				break
			}
			if !flags.Has(StateAppClosePending) {
				t.Fatalf("state = %#x: neither finishing nor reusable", uint32(flags))
			}
			if !answered && flags.Has(StateHasNetOutput) {
				if got := pullNetUntil(t, engine, 2); got != ".\n" {
					t.Fatalf("the stream ended with %q", got)
				}
				_, _ = engine.Push(SideNet, []byte(".\n"))
				answered = true
			}
			if time.Now().After(deadline) {
				t.Fatalf("never reusable (state %#x)", uint32(flags))
			}
		}
		if err := engine.Reopen(CreateArgs{}); err != nil {
			t.Fatalf("reopen: %v", err)
		}
		if reusable(engine.PollState()) {
			t.Fatal("still reusable right after reopen")
		}
	}
}

// The peer ends the stream, with bytes just before the end. They are there to
// pull, what the application goes on writing is dropped, and the next stream
// starts clean.
func TestConnEngineIsReusableAfterThePeerEndsTheStream(t *testing.T) {
	engine := newLineEngine(t)
	for range 200 {
		_, _ = engine.Push(SideNet, []byte("tail\n.\n"))
		waitState(t, engine, "never reusable", reusable)
		pushAll(t, engine, "too late\n")
		out := make([]byte, 16)
		if n, err := engine.Pull(SideApp, out); err != nil || string(out[:n]) != "tail\n" {
			t.Fatalf("pull(app) = %q, %v", out[:n], err)
		}
		if got := pullNetUntil(t, engine, 2); got != ".\n" {
			t.Fatalf("network output = %q, want only the stream's end", got)
		}
		if err := engine.Reopen(CreateArgs{}); err != nil {
			t.Fatalf("reopen: %v", err)
		}
	}
}

func TestConnEngineReopenIsRefusedUnlessReusable(t *testing.T) {
	engine := newLineEngine(t)
	if err := engine.Reopen(CreateArgs{}); err == nil {
		t.Fatal("reopened in the middle of a stream")
	}
	_, _ = engine.Push(SideNet, []byte(".\n"))
	waitState(t, engine, "never reusable", reusable)
	_ = engine.Close(CloseNet)
	if reusable(engine.PollState()) {
		t.Fatal("reusable with the connection gone")
	}
	if err := engine.Reopen(CreateArgs{}); err == nil {
		t.Fatal("reopened on a connection that is gone")
	}
}

// endlessConn hands out bytes as fast as it is read, counting them, as a peer
// sending faster than the application reads does.
type endlessConn struct {
	net.Conn
	read   atomic.Int64
	closed atomic.Bool
}

func (c *endlessConn) Read(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	c.read.Add(int64(len(p)))
	return len(p), nil
}

func (c *endlessConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestConnEngineStopsReadingWhileTheHostLeavesItsOutput(t *testing.T) {
	const chunk, limit = 1024, 8 * 1024
	conn := &endlessConn{}
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			conn.Conn = inner
			return conn, nil
		},
		ReadChunk:           chunk,
		MaxPendingAppOutput: limit,
	})
	if err != nil {
		t.Fatalf("NewConnEngine failed: %v", err)
	}
	defer engine.Destroy()

	waitState(t, engine, "no output arrived", func(f StateFlags) bool { return f.Has(StateHasAppOutput) })
	time.Sleep(100 * time.Millisecond)
	// The loop stops at the limit, having read at most one chunk past it.
	held := conn.read.Load()
	if held > limit+chunk {
		t.Fatalf("the engine read %d bytes the host has not taken; want at most %d", held, limit+chunk)
	}

	// Taking output lets it read on.
	out := make([]byte, limit)
	if n, err := engine.Pull(SideApp, out); n != limit || err != nil {
		t.Fatalf("pull(app) = %d, %v; want %d", n, err, limit)
	}
	deadline := time.Now().Add(2 * time.Second)
	for conn.read.Load() <= held {
		if time.Now().After(deadline) {
			t.Fatal("the read loop did not resume once the host took its output")
		}
		time.Sleep(drivePeriod)
	}
}
