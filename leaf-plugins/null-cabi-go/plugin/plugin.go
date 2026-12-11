// Package plugin is a stream engine that passes bytes through unchanged,
// built on the SDK's ConnEngine.
//
// It has no protocol, so what it costs is what every Go plugin built on
// ConnEngine pays before its protocol does anything: the cgo calls across the
// ABI, and the goroutines that turn the host's push and pull into the blocking
// reads and writes of a net.Conn. AnyTLS, ShadowTLS and tls-go are all built
// this way. The end-to-end suite puts it in front of a native shadowsocks
// outbound (chain[null, shadowsocks]) and measures that against the native
// outbound alone, beside the Rust passthrough, which has no runtime to bridge.
//
// It is ConnectNext and takes no arguments.
package plugin

import (
	"net"

	leafabi "leaf-plugins/leaf-abi-go"
)

// Plugin is what this plugin registers.
func Plugin() leafabi.Plugin {
	return leafabi.Plugin{
		Name:      "leaf-null-cabi-go-plugin",
		Version:   "0.1.0",
		LogTarget: "leaf.plugin.null.go",
		Stream: &leafabi.StreamEngineSpec{
			ConnectType: leafabi.ConnectNext,
			New:         newEngine,
		},
	}
}

func newEngine(args leafabi.CreateArgs) (leafabi.StreamEngine, error) {
	return leafabi.NewConnEngine(leafabi.ConnEngineConfig{
		Host: args.Host,
		Wrap: func(inner net.Conn) (net.Conn, error) {
			return passthrough{inner}, nil
		},
		// The sizes tls-go uses, so that the two differ only in the protocol.
		ReadChunk:     16 * 1024,
		AppOutputSize: 16 * 1024,
		NetOutputSize: 16 * 1024,
		// As tls-go and the other plugins do. Reads stay on the read loop, which
		// is what a conn with goroutines of its own, such as anytls's, costs.
		InlineWriteMax: 128 * 1024,
	})
}

// passthrough is the conn the engine drives: the network side itself, with a
// half close. There is nothing to send to end a direction, so CloseWrite does
// nothing and the host shuts the socket's sending side down itself; without
// it ConnEngine would close the conn whole and stop reading the reply.
type passthrough struct {
	net.Conn
}

func (passthrough) CloseWrite() error { return nil }
