package plugin

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	leafabi "leaf-plugins/leaf-abi-go"
	"leaf-plugins/leaf-abi-go/enginetest"
)

const step = 10 * time.Second

// startEcho listens on loopback and echoes each connection until the client
// ends its side, then ends its own.
func startEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				_ = conn.(*net.TCPConn).CloseWrite()
			}()
		}
	}()
	return listener.Addr().String()
}

func dial(t *testing.T, addr string) *enginetest.Driver {
	t.Helper()
	wire, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	engine, err := newEngine(leafabi.CreateArgs{})
	if err != nil {
		t.Fatalf("newEngine: %v", err)
	}
	driver := enginetest.Start(engine, wire)
	t.Cleanup(func() {
		driver.Stop()
		engine.Destroy()
	})
	return driver
}

func TestBytesComeBackUnchanged(t *testing.T) {
	driver := dial(t, startEcho(t))
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	go func() { _ = driver.Write(payload, step) }()
	got, err := driver.ReadFull(len(payload), step)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the echo came back altered")
	}
}

// The application ends its side and goes on reading: the end has to reach the
// far side, and the reply has to come back after it. Without a CloseWrite on
// the conn the engine drives, ConnEngine closes it whole and the reply is lost.
func TestHalfCloseKeepsTheReply(t *testing.T) {
	driver := dial(t, startEcho(t))
	payload := make([]byte, 64<<10)
	_, _ = rand.Read(payload)
	if err := driver.Write(payload, step); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := driver.ShutdownApp(step); err != nil {
		t.Fatalf("half close: %v", err)
	}
	got, err := driver.ReadToEnd(step)
	if err != nil {
		t.Fatalf("read after the half close: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed %d of %d bytes after the half close", len(got), len(payload))
	}
}
