//go:build !no_anytls

package main

import anytls "leaf-plugins/anytls-cabi-go/plugin"

var _ = add("anytls", anytls.Plugin())
