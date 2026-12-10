/*
 * The descriptor and the two vtables the host reads, plus the shims that let
 * cgo-exported Go functions sit in them.
 *
 * The ABI wants a descriptor that is static and immutable for as long as the
 * library is loaded. These structures are static; what is not known at compile
 * time -- the plugin's name, which engines it has -- is filled in once by
 * leafabi_descriptor_configure, which the plugin's Go init calls.
 *
 * That leaves one thing to arrange. With -buildmode=c-shared the Go runtime
 * starts on a thread of its own and dlopen returns without waiting for it, so
 * the host can ask for the descriptor before any Go code has run. The obvious
 * fix -- calling into Go from leaf_plugin_get_descriptor to force the wait --
 * is the one thing that must not happen: a thread that enters Go is bound to
 * the Go runtime from then on and can never exit, it parks forever in its own
 * TLS destructor, and the thread that loads a plugin belongs to the host. A
 * host that loads its configuration on a pooled thread would then hang on
 * shutdown, waiting to join a thread that cannot finish.
 *
 * So the wait goes the other way round: this file waits for Go rather than
 * calling it. leaf_plugin_get_descriptor spins on a flag that Go sets from its
 * own thread, which costs the loading thread a few milliseconds once and binds
 * nothing.
 *
 * One library can carry several plugins: a bundle, built as a c-archive and
 * linked into an application that cannot load code from a file, holds every Go
 * plugin it ships, because one binary can hold only one Go runtime. Everything
 * below is therefore per slot. The ABI's create_instance says nothing about
 * which plugin it is asking, so each slot gets shims of its own that say it;
 * the entries that take an instance find their plugin through it. A c-shared
 * plugin is slot 0, and leaf_plugin_get_descriptor reports it.
 */

#include "abi.h"

#include <stdatomic.h>
#include <stddef.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <time.h>
#endif

/* cgo cannot export a Go function whose parameter is a `const` pointer, so
 * every ABI entry that takes one goes through a shim. None of them writes
 * through the pointer it casts. */

static leaf_engine_status_t stream_push_shim(
    void* instance,
    leaf_stream_side_t side,
    const uint8_t* input,
    size_t input_len,
    size_t* consumed) {
    return leafabi_stream_push(instance, side, (uint8_t*)input, input_len, consumed);
}

static leaf_engine_status_t stream_reopen_shim(void* instance, const EngineCreateArgs* args) {
    return leafabi_stream_reopen(instance, (EngineCreateArgs*)args);
}

static leaf_engine_status_t datagram_encode_shim(
    void* instance,
    const uint8_t* payload,
    size_t payload_len,
    const PluginAddress* target,
    uint8_t* output,
    size_t output_cap,
    size_t* produced) {
    return leafabi_datagram_encode(
        instance,
        (uint8_t*)payload,
        payload_len,
        (PluginAddress*)target,
        output,
        output_cap,
        produced);
}

static leaf_engine_status_t datagram_decode_shim(
    void* instance,
    const uint8_t* input,
    size_t input_len,
    size_t* consumed,
    uint8_t* payload_out,
    size_t payload_cap,
    size_t* payload_len,
    PluginAddress* address_out) {
    return leafabi_datagram_decode(
        instance,
        (uint8_t*)input,
        input_len,
        consumed,
        payload_out,
        payload_cap,
        payload_len,
        address_out);
}

/* One set of these per slot, generated: create_instance for both engines,
 * get_last_error for both (a failed create leaves no instance to ask, so the
 * slot is what says whose failure it was), and the descriptor function a
 * bundle hands out for the slot. */
static const PluginDescriptor* descriptor_at(int slot);

#define LEAFABI_SLOTS(X) \
    X(0) X(1) X(2) X(3) X(4) X(5) X(6) X(7) \
    X(8) X(9) X(10) X(11) X(12) X(13) X(14) X(15)

#define LEAFABI_DEFINE_SLOT(i)                                                  \
    static void* stream_create_##i(const EngineCreateArgs* args) {              \
        return leafabi_stream_create(i, (EngineCreateArgs*)args);               \
    }                                                                           \
    static void* datagram_create_##i(const EngineCreateArgs* args) {            \
        return leafabi_datagram_create(i, (EngineCreateArgs*)args);             \
    }                                                                           \
    static leaf_engine_status_t stream_last_error_##i(                          \
        void* instance, leaf_engine_status_t* code, uint8_t* output,            \
        size_t output_cap, size_t* written) {                                   \
        return leafabi_stream_last_error(i, instance, code, output, output_cap, \
                                         written);                              \
    }                                                                           \
    static leaf_engine_status_t datagram_last_error_##i(                        \
        void* instance, leaf_engine_status_t* code, uint8_t* output,            \
        size_t output_cap, size_t* written) {                                   \
        return leafabi_datagram_last_error(i, instance, code, output,           \
                                           output_cap, written);                \
    }                                                                           \
    static const PluginDescriptor* descriptor_##i(void) { return descriptor_at(i); }

LEAFABI_SLOTS(LEAFABI_DEFINE_SLOT)

typedef void* (*create_fn)(const EngineCreateArgs*);
typedef leaf_engine_status_t (*last_error_fn)(
    void*, leaf_engine_status_t*, uint8_t*, size_t, size_t*);

#define LEAFABI_STREAM_CREATE(i) stream_create_##i,
#define LEAFABI_DATAGRAM_CREATE(i) datagram_create_##i,
#define LEAFABI_STREAM_LAST_ERROR(i) stream_last_error_##i,
#define LEAFABI_DATAGRAM_LAST_ERROR(i) datagram_last_error_##i,
#define LEAFABI_DESCRIPTOR(i) descriptor_##i,

static const create_fn STREAM_CREATE[LEAFABI_MAX_PLUGINS] = {LEAFABI_SLOTS(LEAFABI_STREAM_CREATE)};
static const create_fn DATAGRAM_CREATE[LEAFABI_MAX_PLUGINS] = {LEAFABI_SLOTS(LEAFABI_DATAGRAM_CREATE)};
static const last_error_fn STREAM_LAST_ERROR[LEAFABI_MAX_PLUGINS] = {LEAFABI_SLOTS(LEAFABI_STREAM_LAST_ERROR)};
static const last_error_fn DATAGRAM_LAST_ERROR[LEAFABI_MAX_PLUGINS] = {LEAFABI_SLOTS(LEAFABI_DATAGRAM_LAST_ERROR)};
static const leafabi_descriptor_fn DESCRIPTOR_FN[] = {LEAFABI_SLOTS(LEAFABI_DESCRIPTOR)};

/* LEAFABI_SLOTS has to list exactly LEAFABI_MAX_PLUGINS slots: one short and a
 * slot would have null shims; the tables above are sized by the constant, so
 * only this one, sized by its initializer, can tell. */
_Static_assert(
    sizeof(DESCRIPTOR_FN) / sizeof(DESCRIPTOR_FN[0]) == LEAFABI_MAX_PLUGINS,
    "LEAFABI_SLOTS does not list LEAFABI_MAX_PLUGINS slots");

/* Filled in by leafabi_descriptor_configure, before the seal. */
static StreamEnginePlugin STREAM_ENGINES[LEAFABI_MAX_PLUGINS];
static DatagramEnginePlugin DATAGRAM_ENGINES[LEAFABI_MAX_PLUGINS];

/* Every slot starts out as a descriptor with a null name, which is what the
 * host refuses, by name: that is what a slot nobody configured reports, and
 * what slot 0 reports if the Go runtime never comes up.
 *
 * The flag is unconditional, and set here rather than left to each plugin:
 * every library this SDK builds carries the Go runtime, whose threads outlive
 * anything the host can hold the library for. Without it the host unmaps the
 * library when the last handler goes and those threads fault on code that is
 * no longer there -- at once on Windows, where FreeLibrary really unmaps. The
 * same reasoning as the thread-pinning note at the top of this file, one step
 * further on. */
#define LEAFABI_BLANK_DESCRIPTOR(i)        \
    {                                      \
        .size = sizeof(PluginDescriptor),  \
        .abi_major = LEAF_PLUGIN_ABI_MAJOR, \
        .abi_minor = LEAF_PLUGIN_ABI_MINOR, \
        .name = NULL,                      \
        .version = NULL,                   \
        .stream = NULL,                    \
        .datagram = NULL,                  \
        .flags = LEAF_PLUGIN_FLAG_EMBEDS_RUNTIME, \
    },
static PluginDescriptor DESCRIPTORS[LEAFABI_MAX_PLUGINS] = {LEAFABI_SLOTS(LEAFABI_BLANK_DESCRIPTOR)};

/* How many slots were configured, and the names a bundle registers them
 * under. Written before the seal and never again. */
static size_t COUNT;
static const char* const* BUILTIN_NAMES;

/* Set by leafabi_descriptor_seal once every descriptor is complete. */
static atomic_int SEALED;

/* How long a reader waits for the Go runtime to come up. A runtime that has
 * not started by then is not going to. */
#define CONFIGURE_TIMEOUT_MS 10000

static void sleep_a_millisecond(void) {
#if defined(_WIN32)
    Sleep(1);
#else
    struct timespec interval = {0, 1000000};
    nanosleep(&interval, NULL);
#endif
}

/* Safe to call concurrently, and pure once it has returned true: everything
 * the readers report is written once, before the flag is set. */
static int wait_for_seal(void) {
    for (int waited = 0; waited < CONFIGURE_TIMEOUT_MS; waited++) {
        if (atomic_load_explicit(&SEALED, memory_order_acquire)) {
            return 1;
        }
        sleep_a_millisecond();
    }
    return atomic_load_explicit(&SEALED, memory_order_acquire);
}

static const PluginDescriptor* descriptor_at(int slot) {
    wait_for_seal();
    return &DESCRIPTORS[slot];
}

void leafabi_descriptor_configure(
    int slot,
    const char* name,
    const char* version,
    int has_stream,
    leaf_stream_connect_type_t connect_type,
    int reuses_connections,
    int has_datagram,
    leaf_datagram_transport_type_t transport_type) {
    if (slot < 0 || slot >= LEAFABI_MAX_PLUGINS) {
        return;
    }
    PluginDescriptor* d = &DESCRIPTORS[slot];
    d->name = name;
    d->version = version;
    if (has_stream) {
        StreamEnginePlugin* e = &STREAM_ENGINES[slot];
        e->size = sizeof(StreamEnginePlugin);
        e->connect_type = connect_type;
        e->create_instance = STREAM_CREATE[slot];
        e->destroy_instance = leafabi_stream_destroy;
        e->poll_state = leafabi_stream_poll_state;
        e->push = stream_push_shim;
        e->pull = leafabi_stream_pull;
        e->close = leafabi_stream_close;
        e->get_last_error = STREAM_LAST_ERROR[slot];
        e->suggest_output_size = leafabi_stream_output_size;
        e->suggest_output_batch = leafabi_stream_output_batch;
        e->reopen = reuses_connections ? stream_reopen_shim : NULL;
        d->stream = e;
    } else {
        d->stream = NULL;
    }
    if (has_datagram) {
        DatagramEnginePlugin* e = &DATAGRAM_ENGINES[slot];
        e->size = sizeof(DatagramEnginePlugin);
        e->transport_type = transport_type;
        e->create_instance = DATAGRAM_CREATE[slot];
        e->destroy_instance = leafabi_datagram_destroy;
        e->encode_packet = datagram_encode_shim;
        e->decode_packet = datagram_decode_shim;
        e->max_output_size = leafabi_datagram_max_output_size;
        e->max_address_size = leafabi_datagram_max_address_size;
        e->get_last_error = DATAGRAM_LAST_ERROR[slot];
        d->datagram = e;
    } else {
        d->datagram = NULL;
    }
}

void leafabi_descriptor_seal(size_t count, const char* const* builtin_names) {
    COUNT = count > LEAFABI_MAX_PLUGINS ? LEAFABI_MAX_PLUGINS : count;
    BUILTIN_NAMES = builtin_names;
    /* Released last, so a reader that sees it sees finished descriptors. */
    atomic_store_explicit(&SEALED, 1, memory_order_release);
}

size_t leafabi_bundle_count(void) {
    if (!wait_for_seal() || BUILTIN_NAMES == NULL) {
        return 0;
    }
    return COUNT;
}

int leafabi_bundle_entry(
    size_t index,
    const char** name,
    leafabi_descriptor_fn* get_descriptor) {
    if (name == NULL || get_descriptor == NULL || index >= leafabi_bundle_count()) {
        return -1;
    }
    *name = BUILTIN_NAMES[index];
    *get_descriptor = DESCRIPTOR_FN[index];
    return 0;
}

uintptr_t leafabi_host_ctx(const HostCallbacks* callbacks) {
    return callbacks == NULL ? 0 : (uintptr_t)callbacks->host_ctx;
}

void leafabi_host_log(
    leaf_host_log_fn fn,
    uintptr_t host_ctx,
    leaf_log_level_t level,
    const char* target,
    const uint8_t* message,
    size_t message_len) {
    if (fn != NULL) {
        fn((void*)host_ctx, level, target, message, message_len);
    }
}

void leafabi_host_wake(leaf_host_wake_fn fn, uintptr_t host_ctx) {
    if (fn != NULL) {
        fn((void*)host_ctx);
    }
}

/* A bundle leaves this out: it is linked into an application next to leaf and
 * perhaps next to C plugins, and hands its plugins out through
 * leafabi_bundle_entry instead, so the ABI's one well-known name would only be
 * a symbol to collide on. */
#if !defined(LEAFABI_BUNDLE)
LEAF_PLUGIN_EXPORT const PluginDescriptor* leaf_plugin_get_descriptor(void) {
    /* Safe to call concurrently, as the ABI requires: see descriptor_at. */
    return descriptor_at(0);
}
#endif
