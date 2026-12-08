//go:build !no_trojan

package main

import trojan "leaf-plugins/trojan-cabi-go/plugin"

var _ = add("trojan-go", trojan.Plugin())
