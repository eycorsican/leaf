package leafabi

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"time"
)

// ConnEngine adapts an implementation that insists on a blocking net.Conn to
// the engine contract, which forbids blocking.
//
// Most of Go's protocol and transport libraries -- crypto/tls above all -- are
// written against a net.Conn and expect to block on it. An engine may not, so
// this runs that code on goroutines of its own over an in-memory pipe, and
// reports StateBlocked with a call to Host.Wake when those goroutines are what
// it is waiting on. Destroy joins them before returning, which is what the ABI
// requires of a plugin holding threads of its own.
//
// An engine that is a pure state machine over buffers -- most protocol codecs
// are -- wants none of this and should implement StreamEngine directly.
type ConnEngine struct {
	mu   sync.Mutex
	cond sync.Cond
	wg   sync.WaitGroup

	host  Host
	outer net.Conn
	inner *memConn

	handshake  func(net.Conn) error
	reuse      *ConnReuse
	readChunk  int
	maxAppIn   int
	inlineMax  int
	inlineRead *InlineRead
	maxNetIn   int
	maxAppOut  int

	appHint   int
	netHint   int
	batchHint int

	netIn  bytes.Buffer
	netOut bytes.Buffer
	appIn  bytes.Buffer
	appOut chunkQueue

	handshakeDone bool
	closedAppIn   bool
	closedNetIn   bool
	peerClosed    bool
	readDone      bool
	// readLoopFull is set while the read loop waits for the host to take
	// output before it reads more.
	readLoopFull bool
	// writeDone is set once the write loop has carried out the application's
	// close: everything it wrote, then the protocol's end of stream.
	writeDone       bool
	transportClosed bool
	fatal           error

	// wakePending is set when the host has been woken and has not yet read
	// the state. Until it does, another wake would only repeat the call across
	// the boundary: the host reads everything that changed when it polls.
	wakePending bool

	// writing is set while the write loop is in the wrapped conn's Write with
	// input it has taken out of appIn. Input that arrives then has to queue
	// behind it, even though appIn is empty.
	writing bool
	// inlineWrite is set while Push is in the wrapped conn's Write on the
	// host's own thread; see writeInlineLocked.
	inlineWrite bool

	// streamOver is set, on an engine that reuses its connection, once the
	// peer has ended the stream. Nothing can be sent on it any more, so the
	// write loop stops and further application input is dropped.
	streamOver bool
	// destroyed tells a transport closed by Destroy from one the wrapped conn
	// closed itself.
	destroyed bool

	// netInAwaited is set while the host has been told to wait because netIn is
	// full. Only then does taking from it have to wake the host.
	netInAwaited bool

	// inlineReading is set once the wrapped conn is read in Pull, on the host's
	// thread, and no longer by the read loop; see InlineRead. mayRead is then
	// whether a Read could return something: there was input since the last one
	// that ran out, or that one filled the buffer it was given.
	inlineReading bool
	mayRead       bool

	// writerWaits is set while the write loop waits for input or a close, and
	// readersWaiting counts the goroutines waiting in memConn.Read for network
	// input. A push wakes only a goroutine that waits for what it brought:
	// waking one that does not -- the write loop on every push of network
	// input, say -- costs a thread switch in the Go runtime and finds nothing
	// to do.
	writerWaits    bool
	readersWaiting int

	// activity counts the host's calls that moved data, and trimmedAt is its
	// value when the trimmer last looked; see trimIdle.
	activity  uint64
	trimmedAt uint64
}

// Handshaker is implemented by conns that have a handshake to finish before
// application data moves; *tls.Conn is one. ConnEngine calls it automatically
// unless ConnEngineConfig.Handshake says otherwise.
type Handshaker interface {
	Handshake() error
}

// CloseWriter is implemented by conns that can end their sending side and go
// on receiving; *tls.Conn and *net.TCPConn are two. ConnEngine uses it for the
// application's half close when the wrapped conn has it, and closes the conn
// whole when it does not.
type CloseWriter interface {
	CloseWrite() error
}

// ConnEngineConfig describes one ConnEngine.
type ConnEngineConfig struct {
	// Host is the instance's host handle, from CreateArgs.
	Host Host

	// Wrap layers the plugin's protocol over the network side. It is handed a
	// net.Conn carrying the bytes on the socket and returns the conn that
	// carries application bytes -- for TLS, tls.Client(inner, config).
	//
	// Required.
	Wrap func(inner net.Conn) (net.Conn, error)

	// Handshake, if set, runs once on the wrapped conn before application data
	// moves. When it is nil and the wrapped conn implements Handshaker, that is
	// used instead; when neither applies the engine reports itself established
	// straight away.
	Handshake func(outer net.Conn) error

	// Reuse, if set, has the engine carry one stream after another on its
	// connection: it reports StateReusable at the end of each, and Reopen
	// starts the next. Set it only when CreateArgs.HostReuses, in a plugin
	// that sets StreamEngineSpec.ReusesConnections.
	Reuse *ConnReuse

	// ReadChunk is how much is read from the wrapped conn at a time.
	// Defaults to 4096.
	ReadChunk int

	// MaxPendingAppInput caps how much application input the engine buffers
	// before it starts reporting backpressure. Defaults to 256 KiB.
	MaxPendingAppInput int

	// InlineWriteMax lets the engine call the wrapped conn's Write on the
	// host's thread, inside Push, rather than handing application input to a
	// goroutine. That saves two thread handoffs a write, which is most of what
	// a small write costs. It is the most one Push takes; the host offers the
	// rest again, so a value below what the host relays at a time costs extra
	// calls. Input that arrives before the handshake is done or while earlier
	// input is still queued takes the goroutine as before.
	//
	// Set it only for a conn whose Write, once the handshake is done, waits
	// for nothing but the conn underneath, which never blocks: not for the
	// peer, not for a Read, not for a lock held across either. A Write that
	// does wait would hold up the host's thread, and for ever if it waits for
	// something only the host can supply. *tls.Conn qualifies; a conn with
	// flow control of its own does not.
	//
	// Zero, the default, never writes on the host's thread.
	InlineWriteMax int

	// InlineRead, if set, has the engine call the wrapped conn's Read on the
	// host's thread, inside Pull and straight into the host's buffer, once the
	// handshake is done. That saves the thread handoffs and the copies a read
	// loop costs, which for a transfer is more than the decoding.
	//
	// It is not for an engine with Reuse, nor for a conn that reads from a
	// goroutine of its own.
	InlineRead *InlineRead

	// MaxPendingNetInput is how much network input the engine takes ahead of
	// the read loop before it has the host wait. Below it the host goes on
	// reading the socket while the loop decodes. Defaults to 128 KiB, and to
	// 32 KiB on iOS.
	MaxPendingNetInput int

	// MaxPendingAppOutput is how much decoded output the read loop gets ahead
	// of the host before it stops reading the wrapped conn until the host
	// takes some. Past it, the bytes are better left where they were -- in
	// the wrapped conn's own buffers and, behind them, the socket's -- than
	// copied into memory the engine holds for a reader that is not keeping
	// up. Defaults to 128 KiB, and to 32 KiB on iOS.
	MaxPendingAppOutput int

	// AppOutputSize, NetOutputSize and OutputBatch are the hints the engine
	// gives the host. Zero means the SDK's default.
	AppOutputSize int
	NetOutputSize int
	OutputBatch   int
}

// InlineRead says when the wrapped conn's Read can be called without waiting.
type InlineRead struct {
	// Ready is for a conn that cannot resume a Read which ran out of input
	// halfway. Given the network input not read yet, it returns how large a
	// buffer takes everything the next Read can return, or 0 if that Read would
	// need more input than there is. The conn must read no further than the
	// frame it returns. Its first Read that returns data still runs on the read
	// loop, and may skip frames; none after that may.
	//
	// Nil is for a conn whose Read can be called again after a timeout and goes
	// on where it was, which is what *tls.Conn does. When the input runs out,
	// the conn underneath returns os.ErrDeadlineExceeded.
	Ready func(input []byte) int
}

// TLSRecordReady is InlineRead.Ready for a conn that reads one TLS record at a
// time.
func TLSRecordReady(input []byte) int {
	const header = 5
	if len(input) < header {
		return 0
	}
	size := int(binary.BigEndian.Uint16(input[3:header]))
	if len(input) < header+size {
		return 0
	}
	return header + size
}

// ConnReuse is how a ConnEngine gets from one stream to the next.
//
// The wrapped conn is then one stream, and what it runs on -- a session over
// the conn Wrap was given -- outlives it. Closing the wrapped conn must end the
// stream towards the peer and unblock its Read, and leave the session up. Its
// Read returns io.EOF when the peer has ended the stream, and any other error
// when the session has failed; its Write returns net.ErrClosed once the peer
// has ended the stream. It has no half close, so it must not implement
// CloseWriter.
type ConnReuse struct {
	// Alive reports whether the session can carry another stream. Called with
	// the engine locked, so it must be quick and must not touch the conn.
	Alive func() bool
	// Next returns the conn for another stream, which then gets a handshake of
	// its own as the first did. It runs on the host's thread, so anything that
	// waits belongs in that handshake.
	Next func(CreateArgs) (net.Conn, error)
	// Release ends the session, when the engine is destroyed.
	Release func()
}

const (
	defaultConnReadChunk  = 4096
	defaultMaxPendingApp  = 256 * 1024
	connEngineNetworkName = "leaf-plugin-memory"
)

// defaultMaxPendingNet is small on iOS, where every connection's buffers count
// against a network extension's memory limit.
func defaultMaxPendingNet() int {
	if runtime.GOOS == "ios" {
		return 32 * 1024
	}
	return 128 * 1024
}

// defaultMaxPendingAppOut is small on iOS for the same reason.
func defaultMaxPendingAppOut() int {
	if runtime.GOOS == "ios" {
		return 32 * 1024
	}
	return 128 * 1024
}

// NewConnEngine builds a ConnEngine and starts the goroutines that drive it.
//
// The returned engine is a StreamEngine; the caller hands it straight back from
// StreamEngineSpec.New.
func NewConnEngine(cfg ConnEngineConfig) (*ConnEngine, error) {
	if cfg.Wrap == nil {
		return nil, Errorf(StatusInvalidArgument, "ConnEngineConfig.Wrap must not be nil")
	}
	if r := cfg.Reuse; r != nil && (r.Alive == nil || r.Next == nil || r.Release == nil) {
		return nil, Errorf(StatusInvalidArgument, "ConnReuse needs Alive, Next and Release")
	}
	if cfg.InlineRead != nil && cfg.Reuse != nil {
		return nil, Errorf(StatusInvalidArgument, "InlineRead cannot be combined with Reuse")
	}
	e := &ConnEngine{
		host:       cfg.Host,
		handshake:  cfg.Handshake,
		reuse:      cfg.Reuse,
		readChunk:  cfg.ReadChunk,
		maxAppIn:   cfg.MaxPendingAppInput,
		inlineMax:  cfg.InlineWriteMax,
		inlineRead: cfg.InlineRead,
		maxNetIn:   cfg.MaxPendingNetInput,
		maxAppOut:  cfg.MaxPendingAppOutput,
		appHint:    cfg.AppOutputSize,
		netHint:    cfg.NetOutputSize,
		batchHint:  cfg.OutputBatch,
	}
	if e.readChunk <= 0 {
		e.readChunk = defaultConnReadChunk
	}
	if e.maxAppIn <= 0 {
		e.maxAppIn = defaultMaxPendingApp
	}
	if e.maxNetIn <= 0 {
		e.maxNetIn = defaultMaxPendingNet()
	}
	if e.maxAppOut <= 0 {
		e.maxAppOut = defaultMaxPendingAppOut()
	}
	if e.appHint <= 0 {
		e.appHint = defaultAppOutputSize
	}
	if e.netHint <= 0 {
		e.netHint = defaultNetOutputSize
	}
	if e.batchHint <= 0 {
		e.batchHint = defaultOutputBatch
	}
	e.cond.L = &e.mu
	e.inner = &memConn{engine: e}

	outer, err := cfg.Wrap(e.inner)
	if err != nil {
		return nil, err
	}
	if outer == nil {
		return nil, Errorf(StatusPluginFailure, "ConnEngineConfig.Wrap returned no conn")
	}
	if _, ok := outer.(CloseWriter); ok && e.reuse != nil {
		return nil, Errorf(StatusInvalidArgument, "a conn with a half close cannot be reused")
	}
	e.outer = outer
	e.start()
	trackEngine(e)
	return e, nil
}

// start runs the goroutines for the stream e.outer is.
func (e *ConnEngine) start() {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.run()
	}()
}

// Reopen implements Reopener for an engine with ConnEngineConfig.Reuse.
func (e *ConnEngine) Reopen(args CreateArgs) error {
	e.mu.Lock()
	reusable := e.reusableLocked()
	e.mu.Unlock()
	if !reusable {
		return Errorf(StatusPluginFailure, "the connection cannot carry another stream")
	}
	outer, err := e.reuse.Next(args)
	if err != nil {
		return err
	}
	if outer == nil {
		return Errorf(StatusPluginFailure, "ConnReuse.Next returned no conn")
	}
	// Both loops of the last stream are done, or it would not be reusable, so
	// nothing else is looking at these.
	e.mu.Lock()
	e.outer = outer
	e.appIn.Reset()
	e.appOut.Reset()
	e.handshakeDone = false
	e.closedAppIn = false
	e.peerClosed = false
	e.readDone = false
	e.writeDone = false
	e.streamOver = false
	e.mu.Unlock()
	e.start()
	return nil
}

// reusableLocked reports whether the stream is over and another can follow it.
func (e *ConnEngine) reusableLocked() bool {
	return e.reuse != nil && e.readDone && e.writeDone && e.fatal == nil &&
		!e.transportClosed && !e.closedNetIn && e.reuse.Alive()
}

// Conn is the wrapped conn, for a plugin that needs to look at it once the
// handshake is done -- the negotiated ALPN, say.
func (e *ConnEngine) Conn() net.Conn { return e.outer }

// --- the StreamEngine side -------------------------------------------------

func (e *ConnEngine) PollState() StateFlags {
	e.mu.Lock()
	defer e.mu.Unlock()
	// The host is reading the state, so anything that changes from here on
	// has to wake it again.
	e.wakePending = false

	var flags StateFlags
	// The host gives up as soon as it sees the flag. An engine that reuses its
	// connection can lose the session right after a stream ended on it, so
	// there the application gets what was decoded before the failure first.
	if e.fatal != nil && (e.reuse == nil || e.appOut.Len() == 0) {
		flags |= StateFatal
	}
	if e.handshakeDone {
		flags |= StateEstablished
	} else {
		flags |= StateHandshaking
	}
	if e.netOut.Len() > 0 {
		flags |= StateHasNetOutput
	}
	// For an inline reader this is only a guess until it has tried, and the
	// host goes by what a pull returns.
	if e.appOut.Len() > 0 || (e.inlineReading && e.mayRead && !e.readDone) {
		flags |= StateHasAppOutput
	}
	if !e.closedAppIn && e.appIn.Len() < e.maxAppIn {
		flags |= StateWantAppInput
	}
	if !e.closedNetIn {
		flags |= StateWantNetInput
	}
	if e.peerClosed {
		flags |= StatePeerClosed
	}
	// The read loop is a full buffer of network input behind, or has the last
	// of it to go through. Feeding more would not help; consuming it wakes the
	// host, which is what gets it polling again. With less than that pending
	// the host goes on to the socket, so that reading it and decoding overlap;
	// output wakes it from there as well.
	//
	// Only netIn counts. Pending application input does not mean progress is
	// coming: the write loop may be waiting on a handshake that is itself
	// waiting for the host to read from the peer, and reporting BLOCKED then
	// would park the host on a wake that can never arrive.
	if e.fatal == nil && !e.transportClosed && !e.inlineReading &&
		e.netOut.Len() == 0 && e.appOut.Len() == 0 && e.netIn.Len() > 0 &&
		(e.closedNetIn || e.netIn.Len() >= e.maxNetIn) {
		flags |= StateBlocked
		e.netInAwaited = true
	}
	// The application has filled the input buffer while the write loop is
	// still busy with what it took before. That is work of the engine's own,
	// and BLOCKED is how the host learns it: without it, a refused write reads
	// as an engine waiting for its output to be taken, and the host decodes
	// the peer's bytes into a buffer of its own to make room -- a buffer it
	// bounds, and fails the connection at, when a reader saturated in the
	// other direction cannot keep up.
	//
	// After the handshake the write loop needs nothing from the host to take
	// the input, and it wakes the host when it does, so the flag always clears
	// on its own. Before the handshake it might be waiting on the peer, which
	// is the case the paragraph above rules out, so it is not reported then.
	if e.fatal == nil && !e.transportClosed && e.handshakeDone &&
		!e.closedAppIn && e.appIn.Len() >= e.maxAppIn {
		flags |= StateBlocked
	}
	// The peer has closed, but the goroutines may still hold the last of its
	// bytes: memConn hands input over before the wrapped conn has decoded it,
	// so netIn can be empty while a final record is still on its way to
	// appOut. A host that saw no output and nothing pending would take that
	// for the end of the stream and lose the record. So the engine is busy
	// until the read side has finished, which wakes the host. An inline reader
	// finishes in the host's next pull instead.
	if e.fatal == nil && !e.transportClosed && !e.inlineReading && e.closedNetIn && !e.readDone &&
		e.netOut.Len() == 0 && e.appOut.Len() == 0 {
		flags |= StateBlocked
	}
	// The application has closed, but the write loop has not carried that out
	// yet: the handshake may still be running, with what the application wrote
	// waiting behind it, or the loop may still be encoding. Its output is the
	// end of the stream, and a host that shut the socket's sending side now
	// would have nowhere to put it -- ShadowTLS lost a request written and
	// half-closed at once that way, with the rest of its handshake. So the
	// host is told to hold the socket open until the loop is done, which wakes
	// it.
	//
	// An engine that reuses its connection waits for the read loop as well,
	// which the close has ended too: it is reusable only then, and the host
	// would shut the socket down in between.
	closeDone := e.writeDone && (e.reuse == nil || e.readDone)
	appClosePending := e.fatal == nil && !e.transportClosed && e.closedAppIn && !closeDone
	if appClosePending {
		flags |= StateAppClosePending
	}
	// After the handshake the write loop needs nothing from the host to
	// finish. While the peer is still there the host goes on reading it, which
	// is harmless; once the peer has gone there is nothing left to read, and
	// without BLOCKED the host would take an engine that wants nothing for one
	// that can never finish. Before the handshake the peer is what it is
	// waiting on, which the read side's own rule above covers.
	if appClosePending && e.handshakeDone && e.closedNetIn && e.netOut.Len() == 0 {
		flags |= StateBlocked
	}
	if e.reusableLocked() {
		flags |= StateReusable
	}
	return flags
}

func (e *ConnEngine) Push(side Side, input []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activity++

	switch side {
	case SideApp:
		if e.closedAppIn {
			return 0, Errorf(StatusPluginFailure, "push(app) after the application side was closed")
		}
		if e.streamOver {
			return len(input), nil
		}
		room := e.maxAppIn - e.appIn.Len()
		if room <= 0 {
			// Backpressure: the host keeps the bytes and offers them again.
			return 0, nil
		}
		n := min(room, len(input))
		if n > 0 && e.inlineMax > 0 && e.canWriteInlineLocked() {
			// The host offers what is beyond the limit again.
			n = min(n, e.inlineMax)
			e.writeInlineLocked(input[:n])
			return n, nil
		}
		if n > 0 {
			_, _ = e.appIn.Write(input[:n])
			e.wakeWriterLocked()
		}
		return n, nil
	case SideNet:
		if len(input) > 0 {
			e.pushNetInLocked(input)
			e.mayRead = true
			e.wakeReadersLocked()
		}
		return len(input), nil
	default:
		return 0, Errorf(StatusInvalidArgument, "invalid stream side for push: %d", uint32(side))
	}
}

// canWriteInlineLocked reports whether nothing is ahead of new application
// input: the handshake is over, and the write loop neither holds input nor has
// any waiting.
func (e *ConnEngine) canWriteInlineLocked() bool {
	return e.handshakeDone && !e.writing && e.appIn.Len() == 0 &&
		e.fatal == nil && !e.transportClosed
}

// writeInlineLocked writes input to the wrapped conn on the calling thread,
// which is the host's. Called with e.mu held, and returns with it held; it is
// released for the write itself, which comes back in through memConn.
//
// The write loop stays out of the way meanwhile: it acts only on queued input
// or a close, and both come from the host, which is here.
func (e *ConnEngine) writeInlineLocked(input []byte) {
	var n int
	var err error
	e.inlineWrite = true
	func() {
		e.mu.Unlock()
		// Deferred, so that a panic in the wrapped conn unwinds through Push
		// with the lock in the state Push expects.
		defer func() {
			e.mu.Lock()
			e.inlineWrite = false
		}()
		n, err = e.outer.Write(input)
	}()
	if err != nil {
		e.writeFailedLocked(err)
		return
	}
	if n < len(input) {
		_, _ = e.appIn.Write(input[n:])
		e.wakeWriterLocked()
	}
}

// readInlineLocked fills output from the wrapped conn on the calling thread,
// which is the host's, until the conn runs out of input. Called with e.mu held,
// and returns with it held; it is released for the reads, which come back in
// through memConn.
func (e *ConnEngine) readInlineLocked(output []byte) int {
	total := 0
	for total < len(output) {
		if e.appOut.Len() > 0 {
			n, _ := e.appOut.Read(output[total:])
			total += n
			continue
		}
		if e.readDone || !e.mayRead {
			break
		}
		into := output[total:]
		var chunk []byte
		// Once the input has ended a Read waits for nothing, and is how the
		// conn finds out.
		if ready := e.inlineRead.Ready; ready != nil && !e.closedNetIn && !e.transportClosed {
			need := ready(e.netIn.Bytes())
			if need <= 0 {
				e.mayRead = false
				break
			}
			if need > len(into) {
				chunk = make([]byte, need)
				into = chunk
			}
		}
		n, err := e.readOuterLocked(into)
		if chunk != nil {
			e.appOut.Put(chunk, n)
		} else {
			total += n
		}
		if err == nil && n > 0 {
			continue
		}
		if err == nil || (e.inlineRead.Ready == nil && errors.Is(err, os.ErrDeadlineExceeded)) {
			e.mayRead = false
			break
		}
		e.readEndedLocked(err)
		e.readDone = true
		// The host learns of a change from a call only when the call produced
		// something; a pull that found nothing but the end of the stream -- a
		// TLS close notify read after the last record -- would otherwise leave
		// it believing the state from before, waiting on a peer that keeps the
		// connection open until this side closes. So the host is woken too.
		e.notifyLocked()
	}
	return total
}

func (e *ConnEngine) readOuterLocked(p []byte) (int, error) {
	e.mu.Unlock()
	// Deferred for a panic in the wrapped conn, as in writeInlineLocked.
	defer e.mu.Lock()
	return e.outer.Read(p)
}

func (e *ConnEngine) Pull(side Side, output []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.activity++

	if side == SideApp && e.inlineReading {
		if n := e.readInlineLocked(output); n > 0 || e.fatal == nil {
			return n, nil
		}
	}
	var source interface {
		Len() int
		Read([]byte) (int, error)
	}
	switch side {
	case SideApp:
		source = &e.appOut
	case SideNet:
		source = &e.netOut
	default:
		return 0, Errorf(StatusInvalidArgument, "invalid stream side for pull: %d", uint32(side))
	}
	// Output the peer already produced outlives a failure: the host is entitled
	// to drain what is there before the error takes the connection down.
	if source.Len() == 0 && e.fatal != nil {
		return 0, &Error{Status: StatusPluginFailure, Message: e.fatal.Error()}
	}
	n, _ := source.Read(output)
	if side == SideApp && e.readLoopFull && e.appOut.Len() <= e.maxAppOut/2 {
		// Not before half of it has gone: woken for every chunk the host
		// takes, the loop would read one and stop again, and a transfer would
		// go at the pace of the hand-offs between them. The host is in a
		// call and reads the state again; only the read loop needs waking.
		e.signalLocked()
	}
	return n, nil
}

func (e *ConnEngine) Close(flags CloseFlags) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if flags.Has(CloseApp) {
		e.closedAppIn = true
	}
	if flags.Has(CloseNet) {
		e.closedNetIn = true
		e.mayRead = true
	}
	e.signalLocked()
	return nil
}

func (e *ConnEngine) Destroy() {
	untrackEngine(e)
	e.mu.Lock()
	e.destroyed = true
	e.transportClosed = true
	e.notifyLocked()
	e.mu.Unlock()

	_ = e.outer.Close()
	if e.reuse != nil {
		e.reuse.Release()
	}
	// The ABI lets destroy block, and only destroy: nothing here may still be
	// running once it returns.
	e.wg.Wait()
}

func (e *ConnEngine) SuggestOutputSize(side Side) int {
	switch side {
	case SideApp:
		return e.appHint
	case SideNet:
		return e.netHint
	default:
		return fallbackOutputSize
	}
}

func (e *ConnEngine) SuggestOutputBatch(Side) int { return e.batchHint }

// --- the goroutines --------------------------------------------------------

// notifyLocked wakes both the engine's goroutines and the host. Called with
// e.mu held wherever the goroutines change host-visible state.
//
// A wake is a call across the boundary and a task scheduled on the host's
// side, so it is made once per look the host takes: after one, the next is
// made only once the host has read the state again. The host wakes both its
// directions on every wake, so one is enough for whichever is waiting.
func (e *ConnEngine) notifyLocked() {
	e.cond.Broadcast()
	e.wakeHostLocked()
}

// signalLocked wakes the engine's goroutines only. For changes the host made
// itself -- a push, a close -- in a call it is still in: it reads the state
// again before it waits, so waking it would only schedule it once more.
func (e *ConnEngine) signalLocked() {
	e.cond.Broadcast()
}

// wakeWriterLocked wakes the write loop for input the host queued.
func (e *ConnEngine) wakeWriterLocked() {
	if e.writerWaits {
		e.cond.Broadcast()
	}
}

// wakeReadersLocked wakes a goroutine waiting in memConn.Read for the network
// input the host pushed.
func (e *ConnEngine) wakeReadersLocked() {
	if e.readersWaiting > 0 {
		e.cond.Broadcast()
	}
}

// wakeHostLocked wakes the host only, for a change no goroutine of the engine
// waits for: output, or room for input.
func (e *ConnEngine) wakeHostLocked() {
	if !e.wakePending {
		e.wakePending = true
		e.host.Wake()
	}
}

func (e *ConnEngine) setFatalLocked(err error) {
	if err == nil || e.fatal != nil {
		return
	}
	e.fatal = err
	e.host.Log(LevelError, err.Error())
	e.notifyLocked()
}

// writeFailedLocked deals with an error from the wrapped conn's Write.
func (e *ConnEngine) writeFailedLocked(err error) {
	if e.reuse != nil && errors.Is(err, net.ErrClosed) {
		// The peer ended the stream, or the session went. The read loop is
		// about to find out which, and may have the last of the peer's bytes
		// to deliver first.
		e.streamOver = true
		e.appIn.Reset()
		e.cond.Broadcast()
		return
	}
	if !e.destroyed {
		e.setFatalLocked(err)
	}
}

func (e *ConnEngine) run() {
	// However the read side ends -- the peer's end, a failure, a failed
	// handshake -- the host may be waiting on it; see PollState. It has not
	// ended if it is the host's thread that reads from here on.
	defer func() {
		e.mu.Lock()
		if !e.inlineReading {
			e.readDone = true
		}
		e.notifyLocked()
		e.mu.Unlock()
	}()
	handshake := e.handshake
	if handshake == nil {
		if h, ok := e.outer.(Handshaker); ok {
			handshake = func(net.Conn) error { return h.Handshake() }
		}
	}
	if handshake != nil {
		if err := handshake(e.outer); err != nil {
			e.mu.Lock()
			// On a reused connection the session can have closed the transport
			// itself, and the host has to hear that the stream never opened.
			if !e.transportClosed || (e.reuse != nil && !e.destroyed) {
				e.setFatalLocked(err)
			}
			e.mu.Unlock()
			return
		}
	}

	e.mu.Lock()
	if e.transportClosed {
		e.mu.Unlock()
		return
	}
	e.handshakeDone = true
	if e.inlineRead != nil && e.inlineRead.Ready == nil {
		e.startInlineReadingLocked()
	}
	inline := e.inlineReading
	e.notifyLocked()
	e.mu.Unlock()

	if inline {
		e.writeLoop()
		return
	}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.writeLoop()
	}()
	e.readLoop()
}

func (e *ConnEngine) startInlineReadingLocked() {
	e.inlineReading = true
	// The conn may hold input it read along with the end of the handshake.
	e.mayRead = true
}

func (e *ConnEngine) writeLoop() {
	for {
		e.mu.Lock()
		for e.appIn.Len() == 0 && !e.closedAppIn && !e.streamOver && e.fatal == nil && !e.transportClosed {
			e.writerWaits = true
			e.cond.Wait()
			e.writerWaits = false
		}
		if e.fatal != nil || e.transportClosed {
			e.mu.Unlock()
			return
		}
		if e.streamOver {
			e.appIn.Reset()
			e.writeDone = true
			e.notifyLocked()
			e.mu.Unlock()
			return
		}
		if e.appIn.Len() == 0 && e.closedAppIn {
			e.mu.Unlock()
			// The application is done writing, so whatever the protocol says
			// about that -- a TLS close notify, say -- goes out now.
			//
			// That is a half close, and the host treats it as one: it shuts
			// down the socket's sending side and goes on reading. A conn
			// that can end its sending side alone does so here, and the read
			// loop carries on until the peer ends too. One that cannot is
			// closed whole, which is the best a protocol with no half close
			// can do -- and ends the read loop with it.
			if half, ok := e.outer.(CloseWriter); ok {
				if err := half.CloseWrite(); err != nil {
					e.mu.Lock()
					e.setFatalLocked(err)
					e.mu.Unlock()
				}
			} else {
				_ = e.outer.Close()
			}
			// Whatever ending the sending side produced is in netOut by now:
			// memConn's writes land there before they return. Only then may
			// the host shut the socket, and it may be parked waiting to.
			e.mu.Lock()
			e.writeDone = true
			e.notifyLocked()
			e.mu.Unlock()
			return
		}
		data := append([]byte(nil), e.appIn.Bytes()...)
		e.appIn.Reset()
		e.writing = true
		// Taking the input is what makes room, so the host has to be told even
		// though nothing was produced yet.
		e.wakeHostLocked()
		e.mu.Unlock()

		n, err := e.outer.Write(data)
		e.mu.Lock()
		// Cleared together with putting back what was not written, so that no
		// inline write can get in between.
		e.writing = false
		if n < len(data) {
			prependBuffer(&e.appIn, data[n:])
		}
		if err != nil {
			e.writeFailedLocked(err)
			if !e.streamOver {
				e.mu.Unlock()
				return
			}
		}
		e.mu.Unlock()
	}
}

func (e *ConnEngine) readLoop() {
	chunk := make([]byte, e.readChunk)
	for {
		n, err := e.outer.Read(chunk)
		if n > 0 {
			e.mu.Lock()
			chunk = e.appOut.Put(chunk, n)
			// A chunk that came back full may not be all of the frame.
			inline := e.inlineRead != nil && err == nil && n < len(chunk)
			if inline {
				e.startInlineReadingLocked()
			}
			e.wakeHostLocked()
			if inline {
				e.mu.Unlock()
				return
			}
			// The host is not taking output as fast as the loop decodes it.
			// Reading on would only move the backlog out of the wrapped
			// conn's buffers and the socket's into the engine's.
			if e.appOut.Len() >= e.maxAppOut {
				for e.appOut.Len() > e.maxAppOut/2 && !e.transportClosed && e.fatal == nil {
					e.readLoopFull = true
					e.cond.Wait()
				}
			}
			e.readLoopFull = false
			e.mu.Unlock()
		}
		if err != nil {
			e.mu.Lock()
			e.readEndedLocked(err)
			e.notifyLocked()
			e.mu.Unlock()
			if e.reuse != nil {
				// Over either way. Closing it is how the conn lets go of what
				// it holds for this stream.
				_ = e.outer.Close()
			}
			return
		}
	}
}

// readEndedLocked records why the wrapped conn's Read will return no more.
func (e *ConnEngine) readEndedLocked(err error) {
	if errors.Is(err, io.EOF) {
		e.peerClosed = true
		e.streamOver = e.reuse != nil
	} else if !e.closedNetIn && !e.closedAppIn &&
		(!e.transportClosed || (e.reuse != nil && !e.destroyed)) {
		e.setFatalLocked(err)
	}
}

func prependBuffer(buf *bytes.Buffer, data []byte) {
	if len(data) == 0 {
		return
	}
	var next bytes.Buffer
	_, _ = next.Write(data)
	_, _ = next.Write(buf.Bytes())
	*buf = next
}

// --- the in-memory socket --------------------------------------------------

// memConn is the net.Conn the wrapped implementation thinks it is talking to.
// Reads block until the host pushes network input, unless it is the host's own
// thread that reads; writes land in the buffer
// the host pulls network output from.
type memConn struct {
	engine *ConnEngine
}

func (c *memConn) Read(p []byte) (int, error) {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()

	for e.netIn.Len() == 0 && !e.closedNetIn && !e.transportClosed {
		if e.inlineReading {
			return 0, os.ErrDeadlineExceeded
		}
		e.readersWaiting++
		e.cond.Wait()
		e.readersWaiting--
	}
	if e.netIn.Len() > 0 {
		n, err := e.netIn.Read(p)
		e.netInTakenLocked()
		// The host was told to wait for this, so it has to be told again even
		// though nothing was produced yet.
		if e.netInAwaited && (e.closedNetIn || e.netIn.Len() < e.maxNetIn) {
			e.netInAwaited = false
			e.wakeHostLocked()
		}
		return n, err
	}
	return 0, io.EOF
}

func (c *memConn) Write(p []byte) (int, error) {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.transportClosed {
		return 0, io.ErrClosedPipe
	}
	_, _ = e.netOut.Write(p)
	// During an inline write the host is in Push, and takes network output
	// before it next waits -- this, and anything the read side adds
	// meanwhile. Nothing in the engine waits for netOut to grow.
	if !e.inlineWrite {
		e.wakeHostLocked()
	}
	return len(p), nil
}

func (c *memConn) Close() error {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	e.transportClosed = true
	e.mayRead = true
	e.notifyLocked()
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return memAddr("local") }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr("remote") }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr string

func (a memAddr) Network() string { return connEngineNetworkName }
func (a memAddr) String() string  { return string(a) }
