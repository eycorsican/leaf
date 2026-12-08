// Command shadowtls-cabi-go builds the ShadowTLS v3 plugin as a Go c-shared library leaf
// loads from a file. The plugin itself is package plugin, which is also what a
// bundle links into an application that cannot load one.
package main

import (
	leafabi "leaf-plugins/leaf-abi-go"
	"leaf-plugins/shadowtls-cabi-go/plugin"
)

func main() {}

func init() {
	leafabi.Register(plugin.Plugin())
}
