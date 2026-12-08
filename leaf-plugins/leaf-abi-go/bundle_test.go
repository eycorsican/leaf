package leafabi

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

type stubStream struct{}

func (stubStream) PollState() StateFlags          { return StateWantAppInput }
func (stubStream) Push(Side, []byte) (int, error) { return 0, nil }
func (stubStream) Pull(Side, []byte) (int, error) { return 0, nil }
func (stubStream) Close(CloseFlags) error         { return nil }
func (stubStream) Destroy()                       {}

type stubDatagram struct{}

func (stubDatagram) EncodePacket([]byte, Address, []byte) (int, error) { return 0, nil }
func (stubDatagram) DecodePacket([]byte, []byte) (int, int, Address, error) {
	return 0, 0, Address{}, ErrIncomplete
}
func (stubDatagram) MaxOutputSize(n int, _ Direction) int { return n }
func (stubDatagram) MaxAddressSize(Direction) int         { return MaxDomainLength }
func (stubDatagram) Destroy()                             {}

func streamPlugin(name string, made *[]string, mu *sync.Mutex) Plugin {
	return Plugin{
		Name:      name,
		Version:   "1.0.0",
		LogTarget: "test." + name,
		Stream: &StreamEngineSpec{
			ConnectType: ConnectProxyTCP,
			New: func(args CreateArgs) (StreamEngine, error) {
				mu.Lock()
				*made = append(*made, name)
				mu.Unlock()
				if args.Args == "fail" {
					return nil, errors.New(name + " refused its args")
				}
				args.Host.Log(LevelInfo, "created")
				return stubStream{}, nil
			},
		},
	}
}

// A bundle's validation runs before anything is claimed, so these may panic
// as often as they like and the registration in the next test still goes
// through.
func TestRegisterBundleRefusesWhatLeafWould(t *testing.T) {
	var made []string
	var mu sync.Mutex
	good := func(builtin string) BundleEntry {
		return BundleEntry{Builtin: builtin, Plugin: streamPlugin(builtin, &made, &mu)}
	}
	tooMany := make([]BundleEntry, MaxBundlePlugins+1)
	for i := range tooMany {
		tooMany[i] = good(string(rune('a'+i%26)) + strings.Repeat("x", i))
	}
	broken := good("broken")
	broken.Plugin.Version = ""

	cases := map[string][]BundleEntry{
		"empty":         nil,
		"too many":      tooMany,
		"no name":       {good("")},
		"space in name": {good("any tls")},
		"slash in name": {good("any/tls")},
		"repeated name": {good("anytls"), good("anytls")},
		"broken plugin": {good("anytls"), broken},
	}
	for name, entries := range cases {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: RegisterBundle accepted it", name)
				}
			}()
			RegisterBundle(entries...)
		}()
	}
}

// Every plugin of a bundle is its own descriptor: create_instance reaches its
// own constructor, a failed create is reported against its own slot and no
// other, and its messages carry its own log target.
func TestBundleKeepsEachPluginToItsSlot(t *testing.T) {
	var made []string
	var mu sync.Mutex
	datagramOnly := Plugin{
		Name:    "dgram",
		Version: "1.0.0",
		Datagram: &DatagramEngineSpec{
			TransportType: TransportUnreliable,
			New: func(CreateArgs) (DatagramEngine, error) {
				mu.Lock()
				made = append(made, "dgram")
				mu.Unlock()
				return stubDatagram{}, nil
			},
		},
	}
	RegisterBundle(
		BundleEntry{Builtin: "alpha", Plugin: streamPlugin("alpha-plugin", &made, &mu)},
		BundleEntry{Builtin: "beta", Plugin: streamPlugin("beta-plugin", &made, &mu)},
		BundleEntry{Builtin: "gamma.1", Plugin: datagramOnly},
	)

	if got := testBundleCount(); got != 3 {
		t.Fatalf("leafabi_bundle_count() = %d, want 3", got)
	}
	want := []struct{ builtin, name string }{
		{"alpha", "alpha-plugin"}, {"beta", "beta-plugin"}, {"gamma.1", "dgram"},
	}
	entries := make([]testDescriptor, len(want))
	for i, w := range want {
		entry, ok := testBundleEntry(i)
		if !ok {
			t.Fatalf("leafabi_bundle_entry(%d) failed", i)
		}
		if entry.builtin != w.builtin || entry.name() != w.name {
			t.Errorf("entry %d = %q/%q, want %q/%q", i, entry.builtin, entry.name(), w.builtin, w.name)
		}
		entries[i] = entry
	}
	if !testBundleEntryPastEnd(3) || !testBundleEntryPastEnd(MaxBundlePlugins) {
		t.Error("leafabi_bundle_entry accepted an index past the last plugin")
	}
	if !testBundleEntryRejectsNulls() {
		t.Error("leafabi_bundle_entry accepted a NULL out pointer")
	}
	if !entries[0].hasStream() || entries[0].hasDatagram() || entries[2].hasStream() || !entries[2].hasDatagram() {
		t.Fatal("a descriptor reports engines its plugin did not register")
	}

	// Each create reaches its own plugin.
	if !entries[1].create(false, "") || !entries[0].create(false, "") || !entries[2].create(true, "") {
		t.Fatal("a create through the bundle failed")
	}
	if got := strings.Join(made, ","); got != "beta-plugin,alpha-plugin,dgram" {
		t.Errorf("constructors ran in the order %q", got)
	}
	if got := testLastLogTarget(); got != "test.alpha-plugin" {
		t.Errorf("alpha logged under %q", got)
	}

	// A failure is beta's alone.
	if entries[1].create(false, "fail") {
		t.Fatal("beta made an engine from args it refuses")
	}
	if status, text := entries[1].createError(false); status != StatusPluginFailure || text != "beta-plugin refused its args" {
		t.Errorf("beta's create error = %v %q", status, text)
	}
	if status, text := entries[0].createError(false); status != StatusOK || text != "" {
		t.Errorf("alpha reports beta's failure: %v %q", status, text)
	}
	if got := testLastLogTarget(); got != "test.beta-plugin" {
		t.Errorf("beta's failure was logged under %q", got)
	}
}
