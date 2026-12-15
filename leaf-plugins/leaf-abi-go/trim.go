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

// Network input is the exception. Most of the time it holds nothing, or only
// the start of a frame the wrapped conn cannot decode before more arrives. An
// engine that kept its buffer anyway would keep, for as long as its
// connection is busy, the most it ever held -- a few hundred KiB after one
// burst, on every busy connection of a client that has many. So the memory
// is kept for whichever engine needs it next: an emptied buffer goes back whole, and a
// partial frame moves into a small buffer while the large one goes back. A
// push the buffer has no room for takes a large one again. Nothing is left
// for the collector on a bulk transfer, and an engine holds no more than the
// input it has.
const (
	// smallNetIn holds the start of one frame: a TLS record is at most 16 KiB
	// of payload and a little overhead.
	smallNetIn = 20 * 1024
	// maxKeptNetIn is the largest buffer kept for later; a larger one came
	// of a rare burst and is left to the collector.
	maxKeptNetIn = 256 * 1024
)

// netInSpare holds emptied buffers for the next push of any engine: small
// ones, of exactly smallNetIn, and large ones. A list of its own rather than a
// sync.Pool, which empties at every collection -- and a bulk transfer collects
// often enough that a push would then find nothing there and allocate.
var netInSpare struct {
	mu    sync.Mutex
	lists [2][][]byte
}

// maxSpareNetIn is how many buffers of each size the list keeps: enough for
// the connections busy at any one moment, which are few even in a client with
// many open.
var maxSpareNetIn = [2]int{64, 16}

// takeNetIn returns spare memory for at least n bytes, or nil.
func takeNetIn(n int) []byte {
	class := 0
	if n > smallNetIn {
		class = 1
	}
	netInSpare.mu.Lock()
	defer netInSpare.mu.Unlock()
	list := netInSpare.lists[class]
	for i := len(list) - 1; i >= 0; i-- {
		if b := list[i]; cap(b) >= n {
			last := len(list) - 1
			list[i] = list[last]
			list[last] = nil
			netInSpare.lists[class] = list[:last]
			return b[:0]
		}
	}
	return nil
}

// putNetIn keeps memory for a later push, unless it is no size the list keeps
// or the list is full.
func putNetIn(b []byte) {
	class := 1
	switch c := cap(b); {
	case c == smallNetIn:
		class = 0
	case c <= smallNetIn || c > maxKeptNetIn:
		return
	}
	netInSpare.mu.Lock()
	defer netInSpare.mu.Unlock()
	if len(netInSpare.lists[class]) < maxSpareNetIn[class] {
		netInSpare.lists[class] = append(netInSpare.lists[class], b[:0])
	}
}

// releaseNetInLocked empties the network input and gives its memory back.
func (e *ConnEngine) releaseNetInLocked() {
	putNetIn(detachBuffer(&e.netIn))
}

// refitNetInLocked moves the pending network input into memory for need bytes,
// from what was kept when there is some, and gives back what it was in.
func (e *ConnEngine) refitNetInLocked(need int) {
	b := takeNetIn(need)
	if b == nil {
		if need <= smallNetIn {
			b = make([]byte, 0, smallNetIn)
		} else {
			b = make([]byte, 0, 2*need)
		}
	}
	b = append(b, e.netIn.Bytes()...)
	putNetIn(detachBuffer(&e.netIn))
	e.netIn = *bytes.NewBuffer(b)
}

// pushNetInLocked appends input to the network input, in memory taken from
// what was kept when the buffer has no room for it.
func (e *ConnEngine) pushNetInLocked(input []byte) {
	if e.netIn.Available() < len(input) {
		e.refitNetInLocked(e.netIn.Len() + len(input))
	}
	_, _ = e.netIn.Write(input)
}

// netInTakenLocked lets go of memory the network input no longer needs once
// the wrapped conn has read from it.
func (e *ConnEngine) netInTakenLocked() {
	switch n := e.netIn.Len(); {
	case n == 0:
		e.releaseNetInLocked()
	case n <= smallNetIn && e.netIn.Cap() > smallNetIn:
		e.refitNetInLocked(n)
	}
}

// detachBuffer empties buf and returns the whole of the memory it had.
func detachBuffer(buf *bytes.Buffer) []byte {
	// Reset first: a drained buffer's bytes start where its reads ended.
	buf.Reset()
	b := buf.Bytes()
	*buf = bytes.Buffer{}
	return b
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
