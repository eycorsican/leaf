//go:build !no_tls

package main

import tls "leaf-plugins/tls-cabi-go/plugin"

var _ = add("tls-go", tls.Plugin())
