# null-cabi-go

A stream engine that passes bytes through unchanged, built on the Go SDK's
`ConnEngine` the way the TLS, AnyTLS and ShadowTLS plugins are. With no
protocol in it, what it costs is what every such plugin pays before its
protocol does anything: the cgo calls and the goroutines that turn the host's
push and pull into a `net.Conn`.

`ConnectNext`, no arguments, stream only. The end-to-end suite's `null/go`
candidate measures it beside `null-cabi-rs`.

```sh
go test -race ./...
go build -buildmode=c-shared -o libnull_cabi_go.dylib .
```
