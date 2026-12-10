# null-cabi-rs

A stream engine that passes bytes through unchanged. It has no protocol, so
what it costs is what the plugin boundary costs: the host's calls across the C
ABI, the copies into and out of the engine, and the state machine driving them.

`connect_type = Next`, no arguments, no datagram engine. Each direction holds
at most 64 KiB and stops asking for input when full.

The end-to-end suite's `null/rs` candidate puts it in front of a native
shadowsocks outbound, `chain[null, shadowsocks]`, and measures that against
the shadowsocks outbound alone. `null-cabi-go` is the same on the Go SDK; the
difference between the two is what the bridge into Go costs.

```sh
cargo test -p null-cabi-rs
```
