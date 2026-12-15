//go:build leafabi_debug

package leafabi

/*
#include <stdint.h>
*/
import "C"

import "runtime"

// leafabi_debug_stats is for test builds only: the leafabi_debug tag puts it
// in, and nothing that ships sets the tag. It is outside the ABI, and a host
// never calls it; a test opens the library a second time and reads it, the way
// leaf-e2e reads the conformance plugin's counters.
//
// What it answers is what the host's own accounting cannot see. The host
// counts engine instances and the memory its allocator hands out, but a Go
// plugin's goroutines and heap belong to the Go runtime: a goroutine left
// behind by a closed connection, or a reader goroutine draining a socket into
// Go memory while the application has stopped reading, is invisible from the
// Rust side.
//
// It collects first, so the heap figure is what is still reachable rather
// than what the collector has not got to yet.
//
//export leafabi_debug_stats
func leafabi_debug_stats(goroutines *C.uint64_t, heapLive *C.uint64_t) {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	*goroutines = C.uint64_t(runtime.NumGoroutine())
	*heapLive = C.uint64_t(stats.HeapAlloc)
}
