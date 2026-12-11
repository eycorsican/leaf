package leafabi

import "testing"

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
