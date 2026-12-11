package leafabi

import "io"

// chunkQueue is a byte queue filled a buffer at a time: the writer hands over
// the buffer it has just read into and gets another to read into next, so the
// bytes are copied once, on their way out.
type chunkQueue struct {
	// chunks holds what is queued, oldest first, and off is how much of the
	// first has been taken.
	chunks [][]byte
	off    int
	size   int
	// spare is a buffer that has been emptied. One is enough while the reader
	// keeps up, and more would be memory a quiet connection sits on; Trim lets
	// it go once the connection is quiet.
	spare []byte
}

func (q *chunkQueue) Len() int { return q.size }

// Put queues buf[:n] and returns a buffer as large as buf for the next read:
// buf itself if its bytes were few enough to copy, another if the queue kept it.
func (q *chunkQueue) Put(buf []byte, n int) []byte {
	if n == 0 {
		return buf
	}
	q.size += n
	// A queue of small reads would otherwise hold a whole buffer for each.
	if last := len(q.chunks) - 1; last >= 0 && n <= cap(q.chunks[last])-len(q.chunks[last]) {
		q.chunks[last] = append(q.chunks[last], buf[:n]...)
		return buf
	}
	q.chunks = append(q.chunks, buf[:n])
	if next := q.spare; len(next) == len(buf) {
		q.spare = nil
		return next
	}
	return make([]byte, len(buf))
}

// Read takes as much as fits into p.
func (q *chunkQueue) Read(p []byte) (int, error) {
	if q.size == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	total := 0
	for total < len(p) && q.size > 0 {
		n := copy(p[total:], q.chunks[0][q.off:])
		total += n
		q.off += n
		q.size -= n
		if q.off < len(q.chunks[0]) {
			continue
		}
		q.spare = q.chunks[0][:cap(q.chunks[0])]
		q.off = 0
		// Moved down rather than resliced, so that the slice of chunks is
		// used again. There are rarely more than a few.
		last := copy(q.chunks, q.chunks[1:])
		q.chunks[last] = nil
		q.chunks = q.chunks[:last]
	}
	return total, nil
}

// Trim lets go of the spare buffer, for when the connection is quiet.
func (q *chunkQueue) Trim() { q.spare = nil }

// SpareSize is how much memory the spare buffer holds.
func (q *chunkQueue) SpareSize() int { return cap(q.spare) }

// Reset drops what is queued.
func (q *chunkQueue) Reset() { *q = chunkQueue{spare: q.spare} }
