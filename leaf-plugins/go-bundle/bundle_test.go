package main

import (
	"slices"
	"testing"
)

// The bundle registered at init -- a test binary that got here had a valid
// one -- and carries the plugins its tags asked for, under the names a
// configuration's builtin= uses. The test tags are those of a full bundle.
func TestBundleCarriesEveryPlugin(t *testing.T) {
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Builtin)
	}
	slices.Sort(names)
	want := []string{"anytls", "shadowtls", "tls-go", "trojan-go"}
	if !slices.Equal(names, want) {
		t.Errorf("the bundle carries %v, want %v", names, want)
	}
}
