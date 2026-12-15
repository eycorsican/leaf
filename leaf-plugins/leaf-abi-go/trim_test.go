package leafabi

import (
	"bytes"
	"testing"
)

func TestOnlyAQuietEngineIsTrimmed(t *testing.T) {
	e := &ConnEngine{}
	e.netOut.Write(make([]byte, 40*1024))
	out := make([]byte, 64*1024)
	_, _ = e.netOut.Read(out)
	e.activity = 1

	// It moved data since the last look: kept.
	e.trimIdle()
	if e.netOut.Cap() == 0 {
		t.Fatal("an engine that moved data was trimmed")
	}
	// Nothing since: given back.
	e.trimIdle()
	if e.netOut.Cap() != 0 {
		t.Fatalf("a quiet engine kept %d bytes", e.netOut.Cap())
	}

	// Bytes still queued are never let go of.
	e.netIn.Write(make([]byte, 40*1024))
	e.trimIdle()
	e.trimIdle()
	if e.netIn.Len() != 40*1024 {
		t.Fatalf("queued input lost: %d bytes left", e.netIn.Len())
	}
}

func TestADrainedBufferIsDetachedWhole(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(make([]byte, 64*1024))
	if _, err := buf.Read(make([]byte, 64*1024)); err != nil {
		t.Fatal(err)
	}
	want := buf.Cap()
	b := detachBuffer(&buf)
	if buf.Cap() != 0 {
		t.Fatalf("the buffer kept %d bytes after being detached", buf.Cap())
	}
	if len(b) != 0 || cap(b) != want {
		t.Fatalf("detached %d of %d bytes, holding %d; want all of them, empty", cap(b), want, len(b))
	}
}

func TestNetInKeepsOnlyWhatAPartialFrameNeeds(t *testing.T) {
	e := &ConnEngine{}
	input := make([]byte, 96*1024)
	for i := range input {
		input[i] = byte(i)
	}
	e.pushNetInLocked(input[:64*1024])
	e.pushNetInLocked(input[64*1024:])
	if e.netIn.Len() != len(input) {
		t.Fatalf("holding %d bytes; want %d", e.netIn.Len(), len(input))
	}

	// The wrapped conn takes all but the start of a frame.
	taken := make([]byte, len(input)-1000)
	if n, _ := e.netIn.Read(taken); n != len(taken) {
		t.Fatalf("read %d bytes; want %d", n, len(taken))
	}
	e.netInTakenLocked()
	if e.netIn.Cap() != smallNetIn {
		t.Fatalf("holds %d bytes of memory for a %d-byte partial frame; want %d", e.netIn.Cap(), e.netIn.Len(), smallNetIn)
	}

	// The rest of the frame arrives behind it, in order.
	e.pushNetInLocked(input[:48*1024])
	want := append(append([]byte{}, input[len(input)-1000:]...), input[:48*1024]...)
	if !bytes.Equal(e.netIn.Bytes(), want) {
		t.Fatal("the network input lost or reordered bytes when it moved")
	}

	// Taking all of it leaves the engine holding nothing.
	_, _ = e.netIn.Read(make([]byte, len(want)))
	e.netInTakenLocked()
	if e.netIn.Cap() != 0 {
		t.Fatalf("an engine with no network input holds %d bytes", e.netIn.Cap())
	}
}
