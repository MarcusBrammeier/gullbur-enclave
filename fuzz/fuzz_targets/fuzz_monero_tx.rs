#![no_main]
use libfuzzer_sys::fuzz_target;

/// Upper bound on input size: the Monero transaction/format parsers are
/// quadratic-free but a multi-megabyte blob only slows the fuzzer down.
const MAX_INPUT: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT {
        return;
    }

    // Deepest non-network Monero byte-level parser: full RCT type-6
    // (CLSAG + Bulletproofs+) transaction deserialization. Malformed input
    // must return a TxError, never panic.
    if let Ok(tx) = plugin_xmr::tx_format::Transaction::deserialize(data) {
        // Exercise everything reachable once a header/body parsed.
        let _ = tx.validate();
        let _ = tx.serialize_checked();
        let _ = plugin_xmr::tx_format::parse_extra_pubkeys(&tx.extra);
        let _ = tx.transaction_hash();
        let _ = tx.clsag_message();
    }

    // tx-extra parser directly (arbitrary tag/length/varint combinations).
    let _ = plugin_xmr::tx_format::parse_extra_pubkeys(data);

    // crypto-core Bulletproofs+ proof decoders: flat layout and Monero's
    // on-chain length-prefixed layout.
    let _ = crypto_core::monero_bp::deserialize_proof(data);
    let _ = crypto_core::monero_bp::deserialize_proof_with_lengths(data);
});
