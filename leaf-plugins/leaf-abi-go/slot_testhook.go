package leafabi

/*
#cgo CFLAGS: -I${SRCDIR}/../../leaf-plugin-abi/include
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "abi.h"

// Helpers for the bundle tests, which cannot define C functions: they drive a
// bundle's plugins the way leaf does, through leafabi_bundle_entry and the
// descriptor's vtables, so that what is tested is the per-slot shims and not
// a Go shortcut past them.

static char leafabi_test_last_target[128];

static void leafabi_test_record_log(
    void* host_ctx,
    leaf_log_level_t level,
    const char* target,
    const uint8_t* message,
    size_t message_len) {
    (void)host_ctx; (void)level; (void)message; (void)message_len;
    strncpy(leafabi_test_last_target, target ? target : "", sizeof leafabi_test_last_target - 1);
}

static const char* leafabi_test_last_log_target(void) {
    return leafabi_test_last_target;
}

static const PluginDescriptor* leafabi_test_entry(size_t index, const char** name) {
    leafabi_descriptor_fn get = NULL;
    if (leafabi_bundle_entry(index, name, &get) != 0 || get == NULL) {
        return NULL;
    }
    return get();
}

static int leafabi_test_entry_rejects_nulls(void) {
    const char* name = NULL;
    leafabi_descriptor_fn get = NULL;
    return leafabi_bundle_entry(0, NULL, &get) == -1 && leafabi_bundle_entry(0, &name, NULL) == -1;
}

static int leafabi_test_entry_past_end(size_t index) {
    const char* name = NULL;
    leafabi_descriptor_fn get = NULL;
    return leafabi_bundle_entry(index, &name, &get) == -1;
}

static void* leafabi_test_create(const PluginDescriptor* d, int datagram, const char* args) {
    static const uint8_t ip[4] = {127, 0, 0, 1};
    PluginAddress destination = {LEAF_ADDRESS_KIND_IPV4, 443, ip, sizeof ip};
    HostCallbacks callbacks = {sizeof(HostCallbacks), leafabi_test_record_log, NULL, (void*)1};
    EngineCreateArgs create = {
        sizeof(EngineCreateArgs), args, &destination, &callbacks,
        LEAF_PLUGIN_ABI_MAJOR, LEAF_PLUGIN_ABI_MINOR,
    };
    return datagram ? d->datagram->create_instance(&create) : d->stream->create_instance(&create);
}

static void leafabi_test_destroy(const PluginDescriptor* d, int datagram, void* instance) {
    if (datagram) {
        d->datagram->destroy_instance(instance);
    } else {
        d->stream->destroy_instance(instance);
    }
}

// The message get_last_error reports with no instance, as the host asks after
// a create that returned NULL.
static size_t leafabi_test_create_error(
    const PluginDescriptor* d, int datagram, leaf_engine_status_t* code, uint8_t* out, size_t cap) {
    size_t written = 0;
    if (datagram) {
        d->datagram->get_last_error(NULL, code, out, cap, &written);
    } else {
        d->stream->get_last_error(NULL, code, out, cap, &written);
    }
    return written;
}
*/
import "C"

import "unsafe"

// testDescriptor is a bundle entry as the tests see it.
type testDescriptor struct {
	builtin string
	d       *C.PluginDescriptor
}

func (t testDescriptor) name() string {
	if t.d == nil || t.d.name == nil {
		return ""
	}
	return C.GoString(t.d.name)
}

func (t testDescriptor) hasStream() bool   { return t.d != nil && t.d.stream != nil }
func (t testDescriptor) hasDatagram() bool { return t.d != nil && t.d.datagram != nil }

func testBundleCount() int { return int(C.leafabi_bundle_count()) }

func testBundleEntry(index int) (testDescriptor, bool) {
	var name *C.char
	d := C.leafabi_test_entry(C.size_t(index), &name)
	if d == nil {
		return testDescriptor{}, false
	}
	return testDescriptor{builtin: C.GoString(name), d: d}, true
}

func testBundleEntryRejectsNulls() bool { return C.leafabi_test_entry_rejects_nulls() != 0 }

func testBundleEntryPastEnd(index int) bool {
	return C.leafabi_test_entry_past_end(C.size_t(index)) != 0
}

// create makes an instance through the descriptor's own create_instance and
// destroys it again, reporting whether one was made.
func (t testDescriptor) create(datagram bool, args string) bool {
	cargs := C.CString(args)
	defer C.free(unsafe.Pointer(cargs))
	instance := C.leafabi_test_create(t.d, C.int(cbool(datagram)), cargs)
	if instance == nil {
		return false
	}
	C.leafabi_test_destroy(t.d, C.int(cbool(datagram)), instance)
	return true
}

func (t testDescriptor) createError(datagram bool) (Status, string) {
	var code C.leaf_engine_status_t
	buf := make([]byte, 256)
	n := C.leafabi_test_create_error(
		t.d, C.int(cbool(datagram)), &code,
		(*C.uint8_t)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)),
	)
	return Status(code), string(buf[:n])
}

func testLastLogTarget() string { return C.GoString(C.leafabi_test_last_log_target()) }
