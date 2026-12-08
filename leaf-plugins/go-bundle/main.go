// Command go-bundle links leaf's in-tree Go plugins into one library, for an
// application that cannot load a plugin from a file: iOS, and Android. One
// binary can hold only one Go runtime, so the Go plugins an application ships
// go in together, and each is registered with leaf as a builtin under its own
// name. A configuration's `builtin=` then picks the one an outbound uses; the
// others cost their code and nothing else, since no engine of theirs is made.
//
// Built with the leafabi_bundle tag, as a c-archive:
//
//	go build -buildmode=c-archive -tags leafabi_bundle -o libleafgo.a .
//
// scripts/build-go-bundle.sh does that for iOS, Android and the host. Each
// plugin is in a file of its own behind a no_<name> tag, so that
// `-tags leafabi_bundle,no_trojan` leaves Trojan out.
package main

import leafabi "leaf-plugins/leaf-abi-go"

// entries is filled by the plugin files' package-level variables, which Go
// initializes, every one of them, before any init function runs.
var entries []leafabi.BundleEntry

func add(builtin string, plugin leafabi.Plugin) struct{} {
	entries = append(entries, leafabi.BundleEntry{Builtin: builtin, Plugin: plugin})
	return struct{}{}
}

func main() {}

func init() {
	leafabi.RegisterBundle(entries...)
}
