// Command anytls-cabi-go builds the AnyTLS plugin as a Go c-shared library leaf
// loads from a file. The plugin itself is package plugin, which is also what a
// bundle links into an application that cannot load one.
package main

import (
	"leaf-plugins/anytls-cabi-go/plugin"
	leafabi "leaf-plugins/leaf-abi-go"
)

func main() {}

func init() {
	leafabi.Register(plugin.Plugin())
}
