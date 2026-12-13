package leafabi

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

// The queue against the buffer it stands in for, whatever the sizes.
func TestChunkQueueKeepsTheBytesInOrder(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	var queue chunkQueue
	var want bytes.Buffer
	chunk := make([]byte, 64)
	for range 20000 {
		if random.Intn(2) == 0 {
			n := random.Intn(len(chunk) + 1)
			random.Read(chunk[:n])
			want.Write(chunk[:n])
			chunk = queue.Put(chunk, n)
			if len(chunk) != 64 {
				t.Fatalf("got a buffer of %d back", len(chunk))
			}
		} else {
			out := make([]byte, random.Intn(200))
			n, _ := queue.Read(out)
			if expected := want.Next(len(out)); !bytes.Equal(out[:n], expected) {
				t.Fatalf("read %x, want %x", out[:n], expected)
			}
		}
		if queue.Len() != want.Len() {
			t.Fatalf("length %d, want %d", queue.Len(), want.Len())
		}
	}
}

// With less than a full buffer pending the host is free to read the socket; at
// the limit it waits, and is woken when the read loop takes some.
func TestConnEngineTakesNetworkInputAheadOfTheReadLoop(t *testing.T) {
	release := make(chan struct{})
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return &gatedReadConn{Conn: inner, release: release}, nil
		},
		MaxPendingNetInput: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Destroy()
	_, _ = engine.Push(SideNet, make([]byte, 99))
	if flags := engine.PollState(); flags.Has(StateBlocked) {
		t.Fatalf("state %#x: waiting with room for more input", uint32(flags))
	}
	_, _ = engine.Push(SideNet, make([]byte, 1))
	if flags := engine.PollState(); !flags.Has(StateBlocked) {
		t.Fatalf("state %#x: not waiting with the buffer full", uint32(flags))
	}
	close(release)
	waitState(t, engine, "still waiting", func(flags StateFlags) bool { return !flags.Has(StateBlocked) })
}

type gatedReadConn struct {
	net.Conn
	release chan struct{}
}

func (c *gatedReadConn) Read(p []byte) (int, error) {
	<-c.release
	return c.Conn.Read(p)
}

// inlineTLS brings up an engine that reads a tls.Conn inline, and returns the
// server's end and the bytes the server has for the client: the test hands
// those to the engine itself, as it likes.
func inlineTLS(t *testing.T) (*ConnEngine, *tls.Conn, net.Conn) {
	t.Helper()
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return tls.Client(inner, &tls.Config{InsecureSkipVerify: true}), nil
		},
		InlineRead: &InlineRead{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Destroy)
	wire, far := tcpPair(t)
	server := tls.Server(far, testServerTLSConfig(t))
	failed := make(chan error, 1)
	go func() { failed <- server.Handshake() }()
	buf := make([]byte, 4096)
	deadline := time.Now().Add(5 * time.Second)
	for done := false; !done || !engine.PollState().Has(StateEstablished); {
		if n, _ := engine.Pull(SideNet, buf); n > 0 {
			_, _ = wire.Write(buf[:n])
		}
		_ = wire.SetReadDeadline(time.Now().Add(time.Millisecond))
		if n, _ := wire.Read(buf); n > 0 {
			_, _ = engine.Push(SideNet, buf[:n])
		}
		select {
		case err := <-failed:
			if err != nil {
				t.Fatal(err)
			}
			done = true
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the handshake did not finish")
		}
	}
	_ = wire.SetReadDeadline(time.Time{})
	return engine, server, wire
}

// The records arrive a few bytes at a time and are pulled into buffers smaller
// and larger than a record. Nothing is waited for: what can be decoded is there
// in the pull that follows the push.
func TestConnEngineInlineReadDecodesInPull(t *testing.T) {
	engine, server, wire := inlineTLS(t)
	random := rand.New(rand.NewSource(2))
	want := make([]byte, 300_000)
	random.Read(want)
	go func() {
		_, _ = server.Write(want)
		_ = server.Close()
	}()
	var got []byte
	in := make([]byte, 40_000)
	out := make([]byte, 40_000)
	for ended := false; !ended; {
		n, err := wire.Read(in[:1+random.Intn(len(in))])
		if random.Intn(3) == 0 {
			// In pieces: most end in the middle of a record or its header.
			for i := range n {
				if i >= 30 {
					_, _ = engine.Push(SideNet, in[i:n])
					break
				}
				_, _ = engine.Push(SideNet, in[i:i+1])
				if random.Intn(4) == 0 {
					m, err := engine.Pull(SideApp, out[:1+random.Intn(10)])
					if err != nil {
						t.Fatal(err)
					}
					got = append(got, out[:m]...)
				}
			}
		} else {
			_, _ = engine.Push(SideNet, in[:n])
		}
		if err != nil {
			_ = engine.Close(CloseNet)
			ended = true
		}
		for size := 1 + random.Intn(len(out)); ; {
			m, err := engine.Pull(SideApp, out[:size])
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, out[:m]...)
			if m == 0 {
				break
			}
		}
		if flags := engine.PollState(); flags.Has(StateHasAppOutput) || flags.Has(StateBlocked) {
			t.Fatalf("state %#x after a pull that came back empty", uint32(flags))
		}
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d", len(got), len(want))
	}
	if flags := engine.PollState(); !flags.Has(StatePeerClosed) || flags.Has(StateFatal) {
		t.Fatalf("state %#x at the end, want the peer closed", uint32(flags))
	}
}

// The end of the stream can be found by a pull that produces nothing: a TLS
// close notify is read only when the host pulls after it arrives. The host
// counts such a pull as no change, so the engine wakes it; without the wake it
// went on believing the state from before and waited on a peer that keeps the
// connection open until the client closes, as sing-box's Trojan server does.
func TestConnEngineInlineReadWakesTheHostForTheEndOfTheStream(t *testing.T) {
	engine, server, wire := inlineTLS(t)
	readRecord := func() []byte {
		var got []byte
		buf := make([]byte, 4096)
		_ = wire.SetReadDeadline(time.Now().Add(5 * time.Second))
		for TLSRecordReady(got) == 0 || len(got) < TLSRecordReady(got) {
			n, err := wire.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, buf[:n]...)
		}
		return got
	}
	go func() { _, _ = server.Write([]byte("the last reply")) }()
	if _, err := engine.Push(SideNet, readRecord()); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 100)
	if n, err := engine.Pull(SideApp, out); err != nil || string(out[:n]) != "the last reply" {
		t.Fatalf("pulled %q, %v", out[:n], err)
	}
	go func() { _ = server.CloseWrite() }()
	if _, err := engine.Push(SideNet, readRecord()); err != nil {
		t.Fatal(err)
	}
	// The host looks, as it does after a push, and then pulls.
	_ = engine.PollState()
	if n, err := engine.Pull(SideApp, out); n != 0 || err != nil {
		t.Fatalf("pulled %d bytes, %v; want the end alone", n, err)
	}
	engine.mu.Lock()
	woken := engine.wakePending
	engine.mu.Unlock()
	if !woken {
		t.Fatal("the end of the stream was found in a pull and the host was not woken")
	}
	if flags := engine.PollState(); !flags.Has(StatePeerClosed) {
		t.Fatalf("state %#x, want the peer closed", uint32(flags))
	}
}

// A connection cut off inside a record is a failure, not an end.
func TestConnEngineInlineReadReportsBrokenInput(t *testing.T) {
	engine, _, _ := inlineTLS(t)
	_, _ = engine.Push(SideNet, []byte{23, 3, 3, 0, 32, 1, 2, 3})
	out := make([]byte, 100)
	if n, err := engine.Pull(SideApp, out); n != 0 || err != nil {
		t.Fatalf("pull on half a record = %d, %v", n, err)
	}
	_, _ = engine.Push(SideNet, make([]byte, 29))
	if _, err := engine.Pull(SideApp, out); err == nil {
		t.Fatal("a record that does not authenticate was accepted")
	}
	if !engine.PollState().Has(StateFatal) {
		t.Fatal("the engine did not fail")
	}
}

// recordConn reads whole TLS records from the conn underneath, as ShadowTLS
// does: none of it can be resumed. Records of type 0 are skipped.
type recordConn struct {
	net.Conn
	rest []byte
	torn bool
}

func (c *recordConn) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			c.torn = c.torn || !errors.Is(err, io.EOF)
			return 0, err
		}
		body := make([]byte, binary.BigEndian.Uint16(header[3:]))
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			c.torn = true
			return 0, err
		}
		if header[0] != 0 {
			c.rest = body
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func record(kind byte, body []byte) []byte {
	return append([]byte{kind, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestConnEngineInlineReadWaitsForWholeFrames(t *testing.T) {
	random := rand.New(rand.NewSource(3))
	for round := range 50 {
		conn := &recordConn{}
		engine, err := NewConnEngine(ConnEngineConfig{
			Wrap: func(inner net.Conn) (net.Conn, error) {
				conn.Conn = inner
				return conn, nil
			},
			// Smaller than some first records, which then take more than one
			// Read of the loop's.
			ReadChunk:  1000,
			InlineRead: &InlineRead{Ready: TLSRecordReady},
		})
		if err != nil {
			t.Fatal(err)
		}
		var wire, want []byte
		for range random.Intn(4) {
			wire = append(wire, record(0, make([]byte, random.Intn(50)))...)
		}
		for range 30 {
			body := make([]byte, 1+random.Intn(3000))
			random.Read(body)
			want = append(want, body...)
			wire = append(wire, record(23, body)...)
		}
		var got []byte
		out := make([]byte, 5000)
		pull := func() {
			for {
				n, err := engine.Pull(SideApp, out[:1+random.Intn(len(out))])
				if err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				got = append(got, out[:n]...)
				if n == 0 {
					return
				}
			}
		}
		for len(wire) > 0 {
			n := min(len(wire), 1+random.Intn(2000))
			_, _ = engine.Push(SideNet, wire[:n])
			wire = wire[n:]
			pull()
		}
		_ = engine.Close(CloseNet)
		waitState(t, engine, "never ended", func(flags StateFlags) bool {
			pull()
			return flags.Has(StatePeerClosed)
		})
		pull()
		engine.Destroy()
		if conn.torn {
			t.Fatalf("round %d: Read was called without a whole frame to read", round)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d: got %d bytes, want %d", round, len(got), len(want))
		}
	}
}

func TestConnEngineInlineReadPanicLeavesTheLockInOrder(t *testing.T) {
	engine, err := NewConnEngine(ConnEngineConfig{
		Wrap:       func(inner net.Conn) (net.Conn, error) { return &panickyReadConn{inner}, nil },
		InlineRead: &InlineRead{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Destroy()
	waitState(t, engine, "never established", func(flags StateFlags) bool { return flags.Has(StateEstablished) })
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the panic did not reach the caller")
			}
		}()
		_, _ = engine.Pull(SideApp, make([]byte, 10))
	}()
	engine.PollState()
}

type panickyReadConn struct{ net.Conn }

func (panickyReadConn) Read([]byte) (int, error) { panic("read") }

func TestConnEngineInlineReadIsNotForReuse(t *testing.T) {
	_, err := NewConnEngine(ConnEngineConfig{
		Wrap:       identityWrap,
		InlineRead: &InlineRead{},
		Reuse: &ConnReuse{
			Alive:   func() bool { return true },
			Next:    func(CreateArgs) (net.Conn, error) { return nil, nil },
			Release: func() {},
		},
	})
	if err == nil {
		t.Fatal("accepted a combination it does not support")
	}
}
