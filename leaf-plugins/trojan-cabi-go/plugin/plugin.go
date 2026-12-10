// Package plugin is a Trojan protocol plugin for the leaf C ABI, built
// as a Go c-shared library on top of the leaf-abi-go SDK.
//
// It exports both engines. The stream engine uses leafabi.ConnectProxyTCP and
// writes the Trojan header -- the hashed password, the command and the
// destination address -- ahead of the application's first bytes, so the
// outbound must set host and port. The datagram engine is
// leafabi.TransportReliable: Trojan carries UDP in length-prefixed frames over
// the same stream, so the host runs it over the stream transport the chain
// already established and this engine frames each datagram itself. That is what
// DecodePacket's consumed count is for, and framing_test.go covers the partial
// and batched cases.
//
// args is either a bare password or JSON, {"password": "..."}. Both the stream
// and the datagram engine of one outbound read the same args.
//
// Everything the engines do is computation over buffers the host supplies --
// apart from one timer, which releases the stream header when the application
// has not written in time -- so unlike the TLS plugin they need no goroutines
// of their own and never report leafabi.StateBlocked. That is also why they
// implement leafabi.StreamEngine directly instead of going through
// leafabi.ConnEngine.
package plugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	leafabi "leaf-plugins/leaf-abi-go"
)

const (
	commandTCP byte = 0x01
	commandUDP byte = 0x03
	// The length prefix of a UDP frame is two bytes, so a datagram cannot be
	// larger than this whatever the transport under it would allow.
	maxDatagramPayload = 65535
)

// Plugin is what this plugin registers: its c-shared build passes it to
// leafabi.Register, and a bundle to leafabi.RegisterBundle.
func Plugin() leafabi.Plugin {
	return leafabi.Plugin{
		Name:      "leaf-trojan-cabi-go-plugin",
		Version:   "0.2.0",
		LogTarget: "leaf.plugin.trojan.go",
		Stream: &leafabi.StreamEngineSpec{
			ConnectType: leafabi.ConnectProxyTCP,
			New:         newStreamEngine,
		},
		Datagram: &leafabi.DatagramEngineSpec{
			TransportType: leafabi.TransportReliable,
			New:           newDatagramEngine,
		},
	}
}

type pluginArgs struct {
	Password string `json:"password"`
}

func parsePluginArgs(input string) (pluginArgs, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return pluginArgs{}, errors.New("trojan plugin args must not be empty")
	}
	if !strings.HasPrefix(trimmed, "{") {
		return pluginArgs{Password: trimmed}, nil
	}
	var args pluginArgs
	if err := json.Unmarshal([]byte(trimmed), &args); err != nil {
		return pluginArgs{}, err
	}
	args.Password = strings.TrimSpace(args.Password)
	if args.Password == "" {
		return pluginArgs{}, errors.New("trojan plugin args missing password")
	}
	return args, nil
}

// buildHeader assembles hex(sha224(password)) CRLF CMD ADDR CRLF, which is what
// Trojan puts in front of a session in both directions.
func buildHeader(args leafabi.CreateArgs, command byte) ([]byte, error) {
	parsed, err := parsePluginArgs(args.Args)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum224([]byte(parsed.Password))
	password := hex.EncodeToString(digest[:])

	header := make([]byte, 0, len(password)+2+1+leafabi.MaxSocksAddressLen+2)
	header = append(header, password...)
	header = append(header, '\r', '\n')
	header = append(header, command)
	header, err = leafabi.AppendSocksAddress(header, args.Destination)
	if err != nil {
		return nil, err
	}
	return append(header, '\r', '\n'), nil
}

// --- stream engine ---------------------------------------------------------

// headerWait is how long the stream engine holds the header back for the
// application's first bytes, so the two go out in one piece: one record on the
// wire rather than a header-sized one that marks the connection. The native
// Trojan outbound waits as long.
const headerWait = 10 * time.Millisecond

// waitForFirstPayload is leaf's TCP_FIRST_PAYLOAD_WAIT, read from the
// environment of the process the plugin is loaded into: the same switch the
// host's own shadowsocks and trojan outbounds follow. Off sends the header as
// soon as the engine exists.
var waitForFirstPayload = envBool("TCP_FIRST_PAYLOAD_WAIT", true)

// envBool parses a boolean the way leaf's options do.
func envBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// streamEngine is a pass-through with a header in front of it: once the header
// is out, Trojan adds nothing to the stream in either direction.
//
// The header waits up to headerWait for the application's first bytes and then
// goes out on its own. Most clients speak first, and their request rides with
// the header. A protocol in which the server speaks first -- SMTP, SSH, a
// download that starts on connect -- has the client send nothing until it has
// read, and the server cannot connect anywhere until it has the header; without
// the deadline both ends would wait for ever. The timer is the one thing here
// that runs on a goroutine of its own, so the engine's state is under a lock,
// and it calls Host.Wake so that the host pulls a header nobody pushed for.
type streamEngine struct {
	host leafabi.Host
	// wake tells the host there is output it did not ask for. Host.Wake in a
	// plugin; a test's own function in tests.
	wake func()

	mu         sync.Mutex
	header     []byte
	headerSent bool
	deadline   *time.Timer

	netOut bytes.Buffer
	appOut bytes.Buffer

	closedAppIn bool
	closedNetIn bool
	peerClosed  bool
}

func newStreamEngine(args leafabi.CreateArgs) (leafabi.StreamEngine, error) {
	// Without the wait there is no timer, and so nothing to wake the host for.
	return newStreamEngineWaking(args, waitForFirstPayload && args.Host.CanWake(), args.Host.Wake)
}

// newStreamEngineWaking is newStreamEngine with the host's wake spelled out.
// A host that cannot be woken would never come back for a header the timer
// released, so against one -- or with the wait switched off -- the header is
// queued at once instead.
func newStreamEngineWaking(args leafabi.CreateArgs, canWake bool, wake func()) (*streamEngine, error) {
	header, err := buildHeader(args, commandTCP)
	if err != nil {
		return nil, err
	}
	args.Host.Logf(leafabi.LevelDebug, "created Trojan stream engine for %s", args.Destination)
	e := &streamEngine{host: args.Host, wake: wake, header: header}
	if canWake {
		// Under the lock: the timer's goroutine reads deadline too.
		e.mu.Lock()
		e.deadline = time.AfterFunc(headerWait, e.headerDeadline)
		e.mu.Unlock()
	} else {
		e.emitHeaderLocked()
	}
	return e, nil
}

// headerDeadline runs on the timer's goroutine when the application has
// written nothing in time.
func (e *streamEngine) headerDeadline() {
	e.mu.Lock()
	emitted := e.emitHeaderLocked()
	e.mu.Unlock()
	if emitted {
		e.host.Log(leafabi.LevelDebug, "sent the Trojan request header alone: the application wrote nothing in time")
		e.wake()
	}
}

// emitHeaderLocked queues the header if it has not been, and reports whether
// it did. The caller holds mu, or owns the engine outright.
func (e *streamEngine) emitHeaderLocked() bool {
	if e.headerSent {
		return false
	}
	e.netOut.Write(e.header)
	e.headerSent = true
	e.header = nil
	if e.deadline != nil {
		e.deadline.Stop()
	}
	return true
}

func (e *streamEngine) PollState() leafabi.StateFlags {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Nothing here ever waits on work the host could see, so ESTABLISHED from
	// the start and never BLOCKED: a header held back is waiting on the
	// application, which the host is reading anyway.
	flags := leafabi.StateEstablished
	if e.netOut.Len() > 0 {
		flags |= leafabi.StateHasNetOutput
	}
	if e.appOut.Len() > 0 {
		flags |= leafabi.StateHasAppOutput
	}
	if !e.closedAppIn {
		flags |= leafabi.StateWantAppInput
	}
	if !e.closedNetIn {
		flags |= leafabi.StateWantNetInput
	}
	if e.peerClosed {
		flags |= leafabi.StatePeerClosed
	}
	return flags
}

func (e *streamEngine) Push(side leafabi.Side, input []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch side {
	case leafabi.SideApp:
		if e.closedAppIn {
			return 0, leafabi.Errorf(leafabi.StatusPluginFailure,
				"push(app) after the application side was closed")
		}
		if len(input) > 0 && e.emitHeaderLocked() {
			e.host.Log(leafabi.LevelDebug, "sent the Trojan request header with the first bytes")
		}
		e.netOut.Write(input)
		return len(input), nil
	case leafabi.SideNet:
		if e.closedNetIn {
			return 0, leafabi.Errorf(leafabi.StatusPluginFailure,
				"push(net) after the network side was closed")
		}
		e.appOut.Write(input)
		return len(input), nil
	default:
		return 0, leafabi.Errorf(leafabi.StatusInvalidArgument,
			"invalid stream side for push: %d", uint32(side))
	}
}

func (e *streamEngine) Pull(side leafabi.Side, output []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch side {
	case leafabi.SideApp:
		n, _ := e.appOut.Read(output)
		return n, nil
	case leafabi.SideNet:
		n, _ := e.netOut.Read(output)
		return n, nil
	default:
		return 0, leafabi.Errorf(leafabi.StatusInvalidArgument,
			"invalid stream side for pull: %d", uint32(side))
	}
}

func (e *streamEngine) Close(flags leafabi.CloseFlags) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if flags.Has(leafabi.CloseApp) {
		// An application that ends without writing still opened a connection
		// to somewhere; the server learns where only from the header, and
		// there is nothing left to wait for.
		e.emitHeaderLocked()
		e.closedAppIn = true
		e.host.Log(leafabi.LevelDebug, "marked application input as closed")
	}
	if flags.Has(leafabi.CloseNet) {
		e.closedNetIn = true
		e.peerClosed = true
		e.host.Log(leafabi.LevelDebug, "marked network input as closed")
	}
	return nil
}

func (e *streamEngine) Destroy() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.deadline != nil {
		e.deadline.Stop()
	}
}

// --- datagram engine -------------------------------------------------------

// datagramEngine frames datagrams as ADDR || uint16 length || CRLF || payload,
// with the session header in front of the first one.
type datagramEngine struct {
	host leafabi.Host

	header     []byte
	headerSent bool
}

func newDatagramEngine(args leafabi.CreateArgs) (leafabi.DatagramEngine, error) {
	header, err := buildHeader(args, commandUDP)
	if err != nil {
		return nil, err
	}
	args.Host.Logf(leafabi.LevelDebug, "created Trojan datagram engine for %s", args.Destination)
	return &datagramEngine{host: args.Host, header: header}, nil
}

func (e *datagramEngine) EncodePacket(payload []byte, target leafabi.Address, output []byte) (int, error) {
	if len(payload) > maxDatagramPayload {
		return 0, leafabi.Errorf(leafabi.StatusInvalidArgument,
			"datagram of %d bytes does not fit a Trojan length prefix", len(payload))
	}
	required := leafabi.SocksAddressLen(target) + 2 + 2 + len(payload)
	if !e.headerSent {
		required += len(e.header)
	}
	if len(output) < required {
		// Consuming nothing here is what lets the host grow the buffer and
		// offer the same datagram again.
		return 0, fmt.Errorf("encoded datagram needs %d bytes, got %d: %w",
			required, len(output), leafabi.ErrBufferTooSmall)
	}

	frame := output[:0]
	if !e.headerSent {
		frame = append(frame, e.header...)
	}
	frame, err := leafabi.AppendSocksAddress(frame, target)
	if err != nil {
		return 0, err
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
	frame = append(frame, '\r', '\n')
	frame = append(frame, payload...)

	if !e.headerSent {
		e.headerSent = true
		e.host.Log(leafabi.LevelDebug, "emitted Trojan UDP session header")
	}
	return len(frame), nil
}

func (e *datagramEngine) DecodePacket(input, payload []byte) (int, int, leafabi.Address, error) {
	address, decoded, frameLen, err := decodeUDPFrame(input)
	if err != nil {
		return 0, 0, leafabi.Address{}, err
	}
	if len(payload) < len(decoded) {
		return 0, 0, leafabi.Address{}, fmt.Errorf("decoded datagram needs %d bytes, got %d: %w",
			len(decoded), len(payload), leafabi.ErrBufferTooSmall)
	}
	copy(payload, decoded)
	return frameLen, len(decoded), address, nil
}

func (e *datagramEngine) MaxOutputSize(inputLen int, direction leafabi.Direction) int {
	if direction != leafabi.DirectionEncode {
		return inputLen
	}
	size := inputLen + leafabi.MaxSocksAddressLen + 4
	if !e.headerSent {
		size += len(e.header)
	}
	return size
}

func (e *datagramEngine) MaxAddressSize(leafabi.Direction) int { return leafabi.MaxDomainLength }

func (e *datagramEngine) Destroy() {}

// decodeUDPFrame parses the leading frame out of a reliable-transport buffer.
// Trojan carries UDP over the TCP stream as ADDR || uint16 length || CRLF ||
// payload, so input may stop anywhere inside that and may hold more than one
// frame; only the first is parsed and its total length is returned so the
// caller can drop exactly those bytes.
//
// A buffer that stops mid-frame yields leafabi.ErrIncomplete, which the SDK
// turns into "consumed nothing" rather than into a failure.
func decodeUDPFrame(input []byte) (leafabi.Address, []byte, int, error) {
	address, addressLen, err := leafabi.ParseSocksAddress(input)
	if err != nil {
		return leafabi.Address{}, nil, 0, err
	}
	if len(input) < addressLen+4 {
		return leafabi.Address{}, nil, 0, leafabi.ErrIncomplete
	}
	size := int(binary.BigEndian.Uint16(input[addressLen : addressLen+2]))
	if input[addressLen+2] != '\r' || input[addressLen+3] != '\n' {
		return leafabi.Address{}, nil, 0, leafabi.Errorf(leafabi.StatusPluginFailure,
			"invalid trojan datagram separator")
	}
	start := addressLen + 4
	frameLen := start + size
	if len(input) < frameLen {
		return leafabi.Address{}, nil, 0, leafabi.ErrIncomplete
	}
	return address, input[start:frameLen], frameLen, nil
}
