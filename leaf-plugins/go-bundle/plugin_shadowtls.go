//go:build !no_shadowtls

package main

import shadowtls "leaf-plugins/shadowtls-cabi-go/plugin"

var _ = add("shadowtls", shadowtls.Plugin())
