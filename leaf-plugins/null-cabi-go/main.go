// Command null-cabi-go builds the passthrough plugin as a Go c-shared library
// leaf loads from a file. The plugin itself is package plugin.
package main

import (
	leafabi "leaf-plugins/leaf-abi-go"
	"leaf-plugins/null-cabi-go/plugin"
)

func main() {}

func init() {
	leafabi.Register(plugin.Plugin())
}
