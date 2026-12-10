//! A stream engine that passes bytes through unchanged.
//!
//! It has no protocol, so whatever it costs is what the plugin boundary costs:
//! the host's calls through the C ABI, the copies into and out of the engine's
//! buffers, and the state machine that drives them. The end-to-end suite puts
//! it in front of a native shadowsocks outbound (`chain[null, shadowsocks]`)
//! and measures that against the native outbound alone.
//!
//! It is `connect_type = Next`: it layers over whatever stream the previous
//! actor of the chain produced, like a TLS transport would, and names no
//! endpoint of its own. It takes no arguments.
//!
//! The two buffers are bounded. An engine that took everything it was offered
//! would turn a reader that stops into memory that grows, and the measurement
//! would be of a plugin nobody should write.

use std::ffi::{c_char, c_void};
use std::mem::size_of;

use leaf_plugin_abi::*;

static NAME: &[u8] = b"leaf-null-cabi-rs-plugin\0";
static VERSION: &[u8] = b"0.1.0\0";

/// How much each direction holds before it stops asking for input.
const CAPACITY: usize = 64 * 1024;
/// What the engine suggests the host pulls at a time, and how many pulls a
/// batch. Four of these fill one direction.
const OUTPUT_SIZE: usize = 16 * 1024;
const OUTPUT_BATCH: usize = 4;

/// Bytes on their way through one direction.
///
/// A vector with a read position rather than a ring: a pull copies one
/// contiguous run, and once the reader catches up the vector starts over.
#[derive(Default)]
struct Pipe {
    bytes: Vec<u8>,
    start: usize,
}

impl Pipe {
    fn len(&self) -> usize {
        self.bytes.len() - self.start
    }

    fn room(&self) -> usize {
        CAPACITY.saturating_sub(self.len())
    }

    fn push(&mut self, input: &[u8]) -> usize {
        let take = input.len().min(self.room());
        if take == 0 {
            return 0;
        }
        // Reclaim what has been read before growing past the capacity.
        if self.start > 0 && self.bytes.len() + take > CAPACITY {
            self.bytes.drain(..self.start);
            self.start = 0;
        }
        self.bytes.extend_from_slice(&input[..take]);
        take
    }

    fn pull(&mut self, output: &mut [u8]) -> usize {
        let take = self.len().min(output.len());
        output[..take].copy_from_slice(&self.bytes[self.start..self.start + take]);
        self.start += take;
        if self.start == self.bytes.len() {
            self.bytes.clear();
            self.start = 0;
        }
        take
    }
}

#[derive(Default)]
struct Engine {
    /// From the application, on its way to the network.
    to_net: Pipe,
    /// From the network, on its way to the application.
    to_app: Pipe,
    app_closed: bool,
    net_closed: bool,
}

impl Engine {
    fn state(&self) -> u32 {
        let mut flags = STREAM_ENGINE_STATE_ESTABLISHED;
        if self.to_net.len() > 0 {
            flags |= STREAM_ENGINE_STATE_HAS_NET_OUTPUT;
        }
        if self.to_app.len() > 0 {
            flags |= STREAM_ENGINE_STATE_HAS_APP_OUTPUT;
        }
        if !self.app_closed && self.to_net.room() > 0 {
            flags |= STREAM_ENGINE_STATE_WANT_APP_INPUT;
        }
        if !self.net_closed && self.to_app.room() > 0 {
            flags |= STREAM_ENGINE_STATE_WANT_NET_INPUT;
        }
        if self.net_closed {
            flags |= STREAM_ENGINE_STATE_PEER_CLOSED;
        }
        flags
    }
}

unsafe fn engine<'a>(instance: *mut c_void) -> Option<&'a mut Engine> {
    (!instance.is_null()).then(|| &mut *(instance as *mut Engine))
}

unsafe extern "C" fn create_instance(_args: *const EngineCreateArgs) -> *mut c_void {
    Box::into_raw(Box::<Engine>::default()) as *mut c_void
}

unsafe extern "C" fn destroy_instance(instance: *mut c_void) {
    if !instance.is_null() {
        drop(Box::from_raw(instance as *mut Engine));
    }
}

unsafe extern "C" fn poll_state(instance: *mut c_void, state_flags: *mut u32) -> i32 {
    let Some(engine) = engine(instance) else {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    };
    if state_flags.is_null() {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    }
    *state_flags = engine.state();
    ENGINE_STATUS_OK
}

unsafe extern "C" fn push(
    instance: *mut c_void,
    side: u32,
    input: *const u8,
    input_len: usize,
    consumed: *mut usize,
) -> i32 {
    let Some(engine) = engine(instance) else {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    };
    if consumed.is_null() || (input.is_null() && input_len > 0) {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    }
    let input = if input_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(input, input_len)
    };
    *consumed = match side {
        STREAM_SIDE_APP => engine.to_net.push(input),
        STREAM_SIDE_NET => engine.to_app.push(input),
        _ => return ENGINE_STATUS_INVALID_ARGUMENT,
    };
    ENGINE_STATUS_OK
}

unsafe extern "C" fn pull(
    instance: *mut c_void,
    side: u32,
    output: *mut u8,
    output_cap: usize,
    produced: *mut usize,
) -> i32 {
    let Some(engine) = engine(instance) else {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    };
    if produced.is_null() || (output.is_null() && output_cap > 0) {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    }
    let output = if output_cap == 0 {
        &mut [][..]
    } else {
        std::slice::from_raw_parts_mut(output, output_cap)
    };
    *produced = match side {
        STREAM_SIDE_APP => engine.to_app.pull(output),
        STREAM_SIDE_NET => engine.to_net.pull(output),
        _ => return ENGINE_STATUS_INVALID_ARGUMENT,
    };
    ENGINE_STATUS_OK
}

unsafe extern "C" fn close(instance: *mut c_void, flags: u32) -> i32 {
    let Some(engine) = engine(instance) else {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    };
    // Nothing to finish on either side: a close is only a flag, and what is
    // still buffered drains through pulls as before.
    if flags & STREAM_ENGINE_CLOSE_APP != 0 {
        engine.app_closed = true;
    }
    if flags & STREAM_ENGINE_CLOSE_NET != 0 {
        engine.net_closed = true;
    }
    ENGINE_STATUS_OK
}

/// This engine never fails, so it never has anything to explain.
unsafe extern "C" fn get_last_error(
    _instance: *mut c_void,
    _code: *mut i32,
    _output: *mut u8,
    _output_cap: usize,
    required: *mut usize,
) -> i32 {
    if required.is_null() {
        return ENGINE_STATUS_INVALID_ARGUMENT;
    }
    *required = 0;
    ENGINE_STATUS_OK
}

unsafe extern "C" fn suggest_output_size(_instance: *mut c_void, _side: u32) -> usize {
    OUTPUT_SIZE
}

unsafe extern "C" fn suggest_output_batch(_instance: *mut c_void, _side: u32) -> usize {
    OUTPUT_BATCH
}

static STREAM: StreamEnginePlugin = StreamEnginePlugin {
    size: size_of::<StreamEnginePlugin>(),
    connect_type: STREAM_CONNECT_TYPE_NEXT,
    create_instance: Some(create_instance),
    destroy_instance: Some(destroy_instance),
    poll_state: Some(poll_state),
    push: Some(push),
    pull: Some(pull),
    close: Some(close),
    get_last_error: Some(get_last_error),
    suggest_output_size: Some(suggest_output_size),
    suggest_output_batch: Some(suggest_output_batch),
    reopen: None,
};

static DESCRIPTOR: PluginDescriptor = PluginDescriptor {
    size: size_of::<PluginDescriptor>(),
    abi_major: PLUGIN_ABI_MAJOR,
    abi_minor: PLUGIN_ABI_MINOR,
    name: NAME.as_ptr() as *const c_char,
    version: VERSION.as_ptr() as *const c_char,
    stream: &STREAM,
    datagram: std::ptr::null(),
    flags: 0,
};

#[no_mangle]
pub extern "C" fn leaf_plugin_get_descriptor() -> *const PluginDescriptor {
    &DESCRIPTOR
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Instance(*mut c_void);

    impl Instance {
        fn new() -> Self {
            Self(unsafe { create_instance(std::ptr::null()) })
        }

        fn state(&self) -> u32 {
            let mut flags = 0;
            assert_eq!(unsafe { poll_state(self.0, &mut flags) }, ENGINE_STATUS_OK);
            flags
        }

        fn push(&self, side: u32, input: &[u8]) -> usize {
            let mut consumed = 0;
            let status = unsafe { push(self.0, side, input.as_ptr(), input.len(), &mut consumed) };
            assert_eq!(status, ENGINE_STATUS_OK);
            consumed
        }

        fn pull(&self, side: u32, cap: usize) -> Vec<u8> {
            let mut output = vec![0u8; cap];
            let mut produced = 0;
            let status = unsafe { pull(self.0, side, output.as_mut_ptr(), cap, &mut produced) };
            assert_eq!(status, ENGINE_STATUS_OK);
            output.truncate(produced);
            output
        }

        fn close(&self, flags: u32) {
            assert_eq!(unsafe { close(self.0, flags) }, ENGINE_STATUS_OK);
        }
    }

    impl Drop for Instance {
        fn drop(&mut self) {
            unsafe { destroy_instance(self.0) };
        }
    }

    fn has(flags: u32, flag: u32) -> bool {
        flags & flag != 0
    }

    #[test]
    fn the_descriptor_is_a_next_stream_engine_of_this_abi() {
        let descriptor = unsafe { &*leaf_plugin_get_descriptor() };
        assert_eq!(descriptor.abi_major, PLUGIN_ABI_MAJOR);
        assert!(descriptor.datagram.is_null());
        let stream = unsafe { &*descriptor.stream };
        assert_eq!(stream.connect_type, STREAM_CONNECT_TYPE_NEXT);
    }

    #[test]
    fn each_direction_comes_out_as_it_went_in() {
        let engine = Instance::new();
        assert!(has(engine.state(), STREAM_ENGINE_STATE_ESTABLISHED));

        assert_eq!(engine.push(STREAM_SIDE_APP, b"request"), 7);
        assert_eq!(engine.push(STREAM_SIDE_NET, b"answer"), 6);
        let flags = engine.state();
        assert!(has(flags, STREAM_ENGINE_STATE_HAS_NET_OUTPUT));
        assert!(has(flags, STREAM_ENGINE_STATE_HAS_APP_OUTPUT));

        // In pieces smaller than what is there, to cross the read position.
        let mut to_net = engine.pull(STREAM_SIDE_NET, 3);
        to_net.extend(engine.pull(STREAM_SIDE_NET, 64));
        assert_eq!(to_net, b"request");
        assert_eq!(engine.pull(STREAM_SIDE_APP, 64), b"answer");

        let flags = engine.state();
        assert!(!has(flags, STREAM_ENGINE_STATE_HAS_NET_OUTPUT));
        assert!(!has(flags, STREAM_ENGINE_STATE_HAS_APP_OUTPUT));
    }

    /// A direction nobody drains stops asking for input at its capacity, and
    /// asks again as soon as a pull makes room: backpressure, rather than a
    /// buffer that grows for as long as the writer does.
    #[test]
    fn a_full_direction_stops_asking_until_it_is_drained() {
        let engine = Instance::new();
        let chunk = vec![0x5a; 24 * 1024];
        let mut taken = 0;
        loop {
            let consumed = engine.push(STREAM_SIDE_APP, &chunk);
            if consumed == 0 {
                break;
            }
            taken += consumed;
        }
        assert_eq!(taken, CAPACITY);
        assert!(!has(engine.state(), STREAM_ENGINE_STATE_WANT_APP_INPUT));
        // The other direction is independent.
        assert!(has(engine.state(), STREAM_ENGINE_STATE_WANT_NET_INPUT));

        assert_eq!(engine.pull(STREAM_SIDE_NET, 1000).len(), 1000);
        assert!(has(engine.state(), STREAM_ENGINE_STATE_WANT_APP_INPUT));
        assert_eq!(engine.push(STREAM_SIDE_APP, &chunk), 1000);

        // What went in at the capacity comes out whole and in order.
        let mut drained = 1000;
        loop {
            let pulled = engine.pull(STREAM_SIDE_NET, OUTPUT_SIZE).len();
            if pulled == 0 {
                break;
            }
            drained += pulled;
        }
        assert_eq!(drained, CAPACITY + 1000);
    }

    #[test]
    fn a_close_ends_only_its_own_side_and_keeps_what_is_buffered() {
        let engine = Instance::new();
        engine.push(STREAM_SIDE_APP, b"last words");
        engine.close(STREAM_ENGINE_CLOSE_APP);
        let flags = engine.state();
        assert!(!has(flags, STREAM_ENGINE_STATE_WANT_APP_INPUT));
        assert!(has(flags, STREAM_ENGINE_STATE_WANT_NET_INPUT));
        assert!(!has(flags, STREAM_ENGINE_STATE_APP_CLOSE_PENDING));
        assert_eq!(engine.pull(STREAM_SIDE_NET, 64), b"last words");

        engine.push(STREAM_SIDE_NET, b"reply");
        engine.close(STREAM_ENGINE_CLOSE_NET);
        let flags = engine.state();
        assert!(has(flags, STREAM_ENGINE_STATE_PEER_CLOSED));
        assert!(!has(flags, STREAM_ENGINE_STATE_WANT_NET_INPUT));
        assert_eq!(engine.pull(STREAM_SIDE_APP, 64), b"reply");
    }

    #[test]
    fn calls_on_nothing_or_an_unknown_side_are_refused() {
        let mut flags = 0;
        assert_eq!(
            unsafe { poll_state(std::ptr::null_mut(), &mut flags) },
            ENGINE_STATUS_INVALID_ARGUMENT
        );
        let engine = Instance::new();
        let mut consumed = 0;
        let status = unsafe { push(engine.0, 7, b"x".as_ptr(), 1, &mut consumed) };
        assert_eq!(status, ENGINE_STATUS_INVALID_ARGUMENT);
    }
}
