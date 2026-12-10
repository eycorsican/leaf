/*
 * The C surface of the Go SDK: the entry points cgo exports from Go, and the
 * few helpers Go calls back into.
 *
 * A plugin never includes this. It exists so that descriptor.c can build the
 * static vtables the host reads, and so that every .go file in this package can
 * share one set of declarations -- a file carrying //export may only contribute
 * declarations to the preamble, never definitions.
 */

#ifndef LEAF_ABI_GO_H
#define LEAF_ABI_GO_H

#include <leaf_plugin_abi.h>

/* Exported from Go by export.go. The ABI passes several buffers as `const`,
 * which cgo cannot express in an exported signature, so descriptor.c wraps
 * these in shims that cast the constness away and never write through them. */
/* How many plugins one library can carry: one for a c-shared plugin, several
 * for a bundle that links a number of them into an application. */
#define LEAFABI_MAX_PLUGINS 16

/* The entries that are per plugin rather than per instance take the plugin's
 * slot: create_instance has no instance to say which plugin it belongs to, and
 * neither does get_last_error after a failed create. descriptor.c gives each
 * slot its own shims, which pass it in. */
extern void* leafabi_stream_create(int slot, EngineCreateArgs* args);
extern void leafabi_stream_destroy(void* instance);
extern leaf_engine_status_t leafabi_stream_poll_state(
    void* instance,
    leaf_stream_state_flags_t* state_flags);
extern leaf_engine_status_t leafabi_stream_push(
    void* instance,
    leaf_stream_side_t side,
    uint8_t* input,
    size_t input_len,
    size_t* consumed);
extern leaf_engine_status_t leafabi_stream_pull(
    void* instance,
    leaf_stream_side_t side,
    uint8_t* output,
    size_t output_cap,
    size_t* produced);
extern leaf_engine_status_t leafabi_stream_close(
    void* instance,
    leaf_stream_close_flags_t close_flags);
extern leaf_engine_status_t leafabi_stream_last_error(
    int slot,
    void* instance,
    leaf_engine_status_t* code,
    uint8_t* output,
    size_t output_cap,
    size_t* written);
extern size_t leafabi_stream_output_size(void* instance, leaf_stream_side_t side);
extern size_t leafabi_stream_output_batch(void* instance, leaf_stream_side_t side);
extern leaf_engine_status_t leafabi_stream_reopen(void* instance, EngineCreateArgs* args);

extern void* leafabi_datagram_create(int slot, EngineCreateArgs* args);
extern void leafabi_datagram_destroy(void* instance);
extern leaf_engine_status_t leafabi_datagram_encode(
    void* instance,
    uint8_t* payload,
    size_t payload_len,
    PluginAddress* target,
    uint8_t* output,
    size_t output_cap,
    size_t* produced);
extern leaf_engine_status_t leafabi_datagram_decode(
    void* instance,
    uint8_t* input,
    size_t input_len,
    size_t* consumed,
    uint8_t* payload_out,
    size_t payload_cap,
    size_t* payload_len,
    PluginAddress* address_out);
extern size_t leafabi_datagram_max_output_size(
    void* instance,
    size_t input_len,
    leaf_datagram_direction_t direction);
extern size_t leafabi_datagram_max_address_size(
    void* instance,
    leaf_datagram_direction_t direction);
extern leaf_engine_status_t leafabi_datagram_last_error(
    int slot,
    void* instance,
    leaf_engine_status_t* code,
    uint8_t* output,
    size_t output_cap,
    size_t* written);

/* Called from Go, from the plugin's init: configure once per plugin, then seal
 * once. Sealing releases leaf_plugin_get_descriptor and the bundle entries
 * below, which wait for it.
 *
 * The direction matters. Go calling out to C costs nothing; C calling into Go
 * binds the calling thread to the Go runtime for good, and a thread bound that
 * way can never exit -- it parks forever in its own TLS destructor. The thread
 * that loads a plugin belongs to the host and may well be a short-lived one
 * from a blocking pool, so nothing here may drag it into Go.
 *
 * `name` and `version` must outlive the library, so Go hands over strings it
 * never frees. A NULL vtable is how a plugin says it has no engine of that
 * kind. */
void leafabi_descriptor_configure(
    int slot,
    const char* name,
    const char* version,
    int has_stream,
    leaf_stream_connect_type_t connect_type,
    int reuses_connections,
    int has_datagram,
    leaf_datagram_transport_type_t transport_type);

/* `builtin_names` holds `count` names that outlive the library, one per
 * configured slot, or is NULL for a single c-shared plugin. */
void leafabi_descriptor_seal(size_t count, const char* const* builtin_names);

/* A bundle's plugins, for whoever links the bundle in: how many there are, and
 * for each the name to register it under and the descriptor function to
 * register (leaf_register_plugin in leaf-ffi). Both wait for the Go runtime to
 * seal the registration, and neither calls into Go. leafabi_bundle_entry
 * returns 0, or -1 for an index past the end or a NULL out pointer. */
typedef const PluginDescriptor* (*leafabi_descriptor_fn)(void);
LEAF_PLUGIN_EXPORT size_t leafabi_bundle_count(void);
LEAF_PLUGIN_EXPORT int leafabi_bundle_entry(
    size_t index,
    const char** name,
    leafabi_descriptor_fn* get_descriptor);

/* Calling a host callback through a Go function pointer variable is not
 * something cgo will do directly, and a NULL check belongs on this side of the
 * boundary anyway.
 *
 * host_ctx crosses into Go as an integer and only becomes a pointer again here.
 * It is opaque, and leaf puts an instance number in it rather than an address;
 * held in Go as a pointer, a value like 1 is what the runtime finds when it
 * copies a goroutine's stack, and it stops the process for it. */
uintptr_t leafabi_host_ctx(const HostCallbacks* callbacks);
void leafabi_host_log(
    leaf_host_log_fn fn,
    uintptr_t host_ctx,
    leaf_log_level_t level,
    const char* target,
    const uint8_t* message,
    size_t message_len);
void leafabi_host_wake(leaf_host_wake_fn fn, uintptr_t host_ctx);

#endif /* LEAF_ABI_GO_H */
