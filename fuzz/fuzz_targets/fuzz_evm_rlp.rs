#![no_main]
use libfuzzer_sys::fuzz_target;

/// Upper bound on input size; RLP headers can declare huge payload lengths,
/// which the decoder must reject without allocating.
const MAX_INPUT: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }

    // Decode a single RLP item (string or list). Malformed headers, huge
    // declared lengths, truncated payloads and long-length overflow must all
    // return Err, never panic.
    if let Ok((item, rest)) = plugin_evm::rlp_decode_item(data) {
        // Re-decode the extracted item and the trailing bytes.
        let _ = plugin_evm::rlp_decode_item(&item);
        let _ = plugin_evm::rlp_decode_item(rest);

        // Walk the remainder as a sequence of consecutive items, bounded so
        // pathological zero-length progress cannot loop forever.
        let mut cursor = rest;
        for _ in 0..64 {
            match plugin_evm::rlp_decode_item(cursor) {
                Ok((_, next)) if next.len() < cursor.len() => cursor = next,
                _ => break,
            }
        }
    }
});
