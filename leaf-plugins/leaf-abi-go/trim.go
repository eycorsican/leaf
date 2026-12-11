package leafabi

import (
	"bytes"
	"runtime/debug"
	"sync"
	"time"
)

// keptBuffer is the most an idle engine's emptied buffer keeps for what comes
// next.
const keptBuffer = 4 * 1024

// releaseIfEmpty lets go of an emptied buffer's memory, unless it is small,
// and returns how much that was.
func releaseIfEmpty(buf *bytes.Buffer) int {
	if buf.Len() != 0 || buf.Cap() <= keptBuffer {
		return 0
	}
	released := buf.Cap()
	*buf = bytes.Buffer{}
	return released
}

// An engine keeps its buffers while it moves data: one that let go of them
// each time it emptied them would grow them again many times a second on a
// bulk transfer, and the garbage that leaves behind makes the collector run
// far more often. Once a connection goes quiet they go, so that the many idle
// connections a client keeps hold none.
//
// The trimmer looks at every engine once a period, and trims one that moved
// nothing since it last looked: a quiet engine is trimmed within two periods.
// It runs only while there are engines.
const trimPeriod = time.Second

// releaseToOS is how much a pass has to let go of for the memory to be handed
// back to the system there and then. An idle process allocates nothing, so
// its collector would not run, and what the engines let go of would stay
// resident for minutes.
const releaseToOS = 1 << 20

var trimmer struct {
	mu      sync.Mutex
	engines map[*ConnEngine]struct{}
	running bool
}

func trackEngine(e *ConnEngine) {
	trimmer.mu.Lock()
	defer trimmer.mu.Unlock()
	if trimmer.engines == nil {
		trimmer.engines = make(map[*ConnEngine]struct{})
	}
	trimmer.engines[e] = struct{}{}
	if !trimmer.running {
		trimmer.running = true
		go trimLoop()
	}
}

func untrackEngine(e *ConnEngine) {
	trimmer.mu.Lock()
	delete(trimmer.engines, e)
	trimmer.mu.Unlock()
}

func trimLoop() {
	var engines []*ConnEngine
	for {
		time.Sleep(trimPeriod)
		trimmer.mu.Lock()
		if len(trimmer.engines) == 0 {
			trimmer.running = false
			trimmer.mu.Unlock()
			return
		}
		engines = engines[:0]
		for e := range trimmer.engines {
			engines = append(engines, e)
		}
		trimmer.mu.Unlock()
		released := 0
		for i, e := range engines {
			released += e.trimIdle()
			engines[i] = nil
		}
		if released >= releaseToOS {
			debug.FreeOSMemory()
		}
	}
}

// trimIdle lets go of the engine's buffers if it moved nothing since the
// trimmer last looked, and returns how much memory that was.
func (e *ConnEngine) trimIdle() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.activity != e.trimmedAt {
		e.trimmedAt = e.activity
		return 0
	}
	released := releaseIfEmpty(&e.netIn) + releaseIfEmpty(&e.netOut)
	// The write loop takes appIn's bytes while it holds the lock, so an
	// empty appIn is not in use.
	released += releaseIfEmpty(&e.appIn)
	if e.appOut.Len() == 0 {
		released += e.appOut.SpareSize()
		e.appOut.Trim()
	}
	return released
}
