//! Protocol-level tests for the Ledger crate (no hardware required).

use gullbur_ledger::apdu::{Apdu, exchange};
use gullbur_ledger::btc;
use gullbur_ledger::eth;
use gullbur_ledger::framing::{
    BLOCK_PAYLOAD, PACKET_SIZE, RESPONSE_FIRST_PAYLOAD, ResponseAccumulator, frame_response,
    make_blocks,
};
use gullbur_ledger::mock::MockTransport;
use gullbur_ledger::path::{
    HARDENED_BIT, encode_bip32_path, encode_path_components, parse_bip32_path,
};
use gullbur_ledger::{LedgerError, SW_DENY};
use sha3::Digest;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn hex_bytes(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn assert_malformed<T: std::fmt::Debug>(result: Result<T, LedgerError>) {
    match result {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
}

/// Decodes the request reports written by the client into the APDU byte
/// strings that were sent. A new APDU starts whenever the sequence resets to 0.
fn decode_written_apdus(frames: &[[u8; PACKET_SIZE]]) -> Vec<Vec<u8>> {
    let mut apdus = Vec::new();
    let mut stream = Vec::new();
    let mut expected_seq: u16 = 0;
    let mut declared: Option<usize> = None;

    let flush = |stream: &mut Vec<u8>, apdus: &mut Vec<Vec<u8>>, declared: &mut Option<usize>| {
        let len = declared.take().unwrap_or(0);
        let apdu = stream[2..2 + len].to_vec();
        apdus.push(apdu);
        stream.clear();
    };

    for frame in frames {
        assert_eq!(u16::from_be_bytes([frame[0], frame[1]]), 0x0101);
        assert_eq!(frame[2], 0x05);
        let seq = u16::from_be_bytes([frame[3], frame[4]]);
        if seq == 0 && !stream.is_empty() {
            flush(&mut stream, &mut apdus, &mut declared);
            expected_seq = 0;
        }
        assert_eq!(seq, expected_seq, "request sequence must be contiguous");
        expected_seq = seq + 1;
        stream.extend_from_slice(&frame[5..]);
        if declared.is_none() && stream.len() >= 2 {
            declared = Some(usize::from(u16::from_be_bytes([stream[0], stream[1]])));
        }
        if let Some(len) = declared {
            if stream.len() >= 2 + len {
                flush(&mut stream, &mut apdus, &mut declared);
                expected_seq = 0;
            }
        }
    }
    if !stream.is_empty() {
        flush(&mut stream, &mut apdus, &mut declared);
    }
    apdus
}

fn synthetic_xpub(version: [u8; 4], depth: u8) -> Vec<u8> {
    let mut raw = Vec::with_capacity(78);
    raw.extend_from_slice(&version);
    raw.push(depth);
    raw.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    raw.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    raw.extend_from_slice(&[0x55; 32]);
    raw.push(0x02);
    raw.extend_from_slice(&[0xAB; 32]);
    raw
}

fn synthetic_eth_address(suffix: u8) -> (Vec<u8>, Vec<u8>) {
    let mut pubkey = vec![0x04u8];
    pubkey.extend((0..64u8).map(|i| i.wrapping_add(suffix)));
    // Derive the expected address the same way Ethereum does:
    // last 20 bytes of keccak256(pubkey[1..65]) as 40 lowercase hex chars.
    let hash = sha3::Keccak256::digest(&pubkey[1..65]);
    let address = hex::encode(&hash[12..32]).into_bytes();
    (pubkey, address)
}

fn eth_address_response(pubkey: &[u8], address: &[u8], chain_code: Option<[u8; 32]>) -> Vec<u8> {
    let mut response = Vec::new();
    response.push(pubkey.len() as u8);
    response.extend_from_slice(pubkey);
    response.push(address.len() as u8);
    response.extend_from_slice(address);
    if let Some(code) = chain_code {
        response.extend_from_slice(&code);
    }
    response
}

// ---------------------------------------------------------------------------
// BIP-32 paths
// ---------------------------------------------------------------------------

#[test]
fn path_encodes_bip84_testnet() -> TestResult {
    let encoded = encode_bip32_path("m/84'/1'/0'/0/0")?;
    assert_eq!(
        hex_bytes(&encoded),
        "058000005480000001800000000000000000000000"
    );
    Ok(())
}

#[test]
fn path_encodes_bip44_ethereum() -> TestResult {
    let encoded = encode_bip32_path("m/44'/60'/0'/0/0")?;
    assert_eq!(
        hex_bytes(&encoded),
        "058000002c8000003c800000000000000000000000"
    );
    Ok(())
}

#[test]
fn path_accepts_apostrophe_h_and_uppercase_h() -> TestResult {
    let a = parse_bip32_path("m/44'/60'/0'/0/0")?;
    let b = parse_bip32_path("m/44h/60H/0'/0/0")?;
    let c = parse_bip32_path("44'/60'/0'/0/0")?;
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_eq!(a[0], 44 | HARDENED_BIT);
    assert_eq!(a[1], 60 | HARDENED_BIT);
    assert_eq!(a[2], HARDENED_BIT);
    assert_eq!(a[3], 0);
    assert_eq!(a[4], 0);
    Ok(())
}

#[test]
fn path_m_is_empty() -> TestResult {
    assert!(parse_bip32_path("m")?.is_empty());
    assert_eq!(encode_bip32_path("m")?, vec![0]);
    Ok(())
}

#[test]
fn path_rejects_invalid_forms() {
    for bad in [
        "",
        "m/",
        "m//0",
        "m/1'/",
        "m/x",
        "m/-1",
        "m/1''",
        "m/ 0",
        "m/0x10",
        "m/2147483648",
        "m/4294967295'",
        "m/1/2/a",
    ] {
        match parse_bip32_path(bad) {
            Err(LedgerError::BadPath(_)) => {}
            other => panic!("expected BadPath for {bad:?}, got {other:?}"),
        }
    }
}

#[test]
fn path_components_counts_are_checked() -> TestResult {
    let many: Vec<u32> = vec![0; 256];
    match encode_path_components(&many) {
        Err(LedgerError::BadPath(_)) => {}
        other => panic!("expected BadPath, got {other:?}"),
    }
    let four = encode_path_components(&[1, 2, 3, 4])?;
    assert_eq!(four[0], 4);
    assert_eq!(four.len(), 17);
    Ok(())
}

// ---------------------------------------------------------------------------
// APDU + HID framing
// ---------------------------------------------------------------------------

#[test]
fn apdu_short_form_encoding() -> TestResult {
    let empty = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
    assert_eq!(hex_bytes(&empty.to_bytes()?), "e006000000");
    let with_data = Apdu::new(0xE0, 0x02, 0x01, 0x00, vec![0xDE, 0xAD]);
    assert_eq!(hex_bytes(&with_data.to_bytes()?), "e002010002dead");
    Ok(())
}

#[test]
fn apdu_rejects_data_over_255_bytes() {
    let too_long = Apdu::new(0xE0, 0x04, 0x00, 0x00, vec![0x00; 256]);
    match too_long.to_bytes() {
        Err(LedgerError::ApduTooLong(256)) => {}
        other => panic!("expected ApduTooLong(256), got {other:?}"),
    }
}

#[test]
fn make_blocks_packs_exactly_57_bytes_into_one_frame() -> TestResult {
    let payload = vec![0xAAu8; 57];
    let blocks = make_blocks(&payload)?;
    assert_eq!(blocks.len(), 1);
    let block = &blocks[0];
    assert_eq!(&block[0..5], &[0x01, 0x01, 0x05, 0x00, 0x00]);
    assert_eq!(&block[5..7], &57u16.to_be_bytes());
    assert_eq!(&block[7..64], &payload[..]);
    Ok(())
}

#[test]
fn make_blocks_splits_58_bytes_into_two_frames() -> TestResult {
    let payload = vec![0xAAu8; 58];
    let blocks = make_blocks(&payload)?;
    assert_eq!(blocks.len(), 2);

    assert_eq!(&blocks[0][0..5], &[0x01, 0x01, 0x05, 0x00, 0x00]);
    assert_eq!(&blocks[0][5..7], &58u16.to_be_bytes());
    assert_eq!(&blocks[0][7..64], &payload[..57]);

    assert_eq!(&blocks[1][0..5], &[0x01, 0x01, 0x05, 0x00, 0x01]);
    assert_eq!(blocks[1][5], 0xAA);
    assert!(
        blocks[1][6..].iter().all(|b| *b == 0),
        "tail is zero padded"
    );
    Ok(())
}

#[test]
fn make_blocks_splits_59_and_60_byte_apdus() -> TestResult {
    assert_eq!(make_blocks(&[0u8; 57])?.len(), 1);
    assert_eq!(make_blocks(&[0u8; 58])?.len(), 2);
    assert_eq!(make_blocks(&[0u8; 116])?.len(), 2);
    assert_eq!(make_blocks(&[0u8; 117])?.len(), 3);
    assert_eq!(BLOCK_PAYLOAD, 59);
    Ok(())
}

#[test]
fn frame_response_boundaries_roundtrip() -> TestResult {
    assert_eq!(RESPONSE_FIRST_PAYLOAD, 57);
    for data_len in [0usize, 1, 54, 55, 56, 57, 100, 114, 115, 300] {
        let mut data = (0..data_len).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        data.extend_from_slice(&[0x90, 0x00]);
        let frames = frame_response(&data)?;
        let expected_frames = if data_len + 2 <= RESPONSE_FIRST_PAYLOAD {
            1
        } else {
            1 + (data_len + 2 - RESPONSE_FIRST_PAYLOAD).div_ceil(BLOCK_PAYLOAD)
        };
        assert_eq!(frames.len(), expected_frames, "data_len={data_len}");

        let mut acc = ResponseAccumulator::new();
        for (index, frame) in frames.iter().enumerate() {
            let done = acc.push(frame)?;
            assert_eq!(done, index + 1 == frames.len(), "data_len={data_len}");
        }
        assert_eq!(acc.finish(), data);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// exchange() with the mock transport
// ---------------------------------------------------------------------------

#[test]
fn exchange_frames_request_and_checks_status() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x01, 0x09, 0x12, 0x90, 0x00])?;
    let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());

    let data = exchange(&mut mock, &apdu)?;
    assert_eq!(data, vec![0x01, 0x09, 0x12]);
    assert_eq!(mock.pending_reads(), 0);

    assert_eq!(mock.written().len(), 1);
    let frame = &mock.written()[0];
    assert_eq!(&frame[0..5], &[0x01, 0x01, 0x05, 0x00, 0x00]);
    // 2-byte length (5) + APDU (e0 06 00 00 00)
    assert_eq!(&frame[5..12], &[0x00, 0x05, 0xE0, 0x06, 0x00, 0x00, 0x00]);
    assert!(frame[12..].iter().all(|b| *b == 0));
    Ok(())
}

#[test]
fn exchange_handles_multi_frame_request_and_response() -> TestResult {
    // 100-byte data => 105-byte APDU => 107-byte stream => 2 HID frames.
    let apdu = Apdu::new(0xE0, 0x02, 0x00, 0x00, vec![0x42; 100]);
    // 130-byte response data => 132-byte stream => first frame 57, second 59,
    // third 16.
    let mut response_data: Vec<u8> = (0..130).map(|i| (i % 253) as u8).collect();
    response_data.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&response_data)?;
    let got = exchange(&mut mock, &apdu)?;
    assert_eq!(got, response_data[..130]);

    assert_eq!(mock.written().len(), 2);
    assert_eq!(&mock.written()[0][0..5], &[0x01, 0x01, 0x05, 0x00, 0x00]);
    assert_eq!(&mock.written()[1][0..5], &[0x01, 0x01, 0x05, 0x00, 0x01]);
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 1);
    assert_eq!(apdus[0].len(), 105);
    assert_eq!(&apdus[0][..5], &[0xE0, 0x02, 0x00, 0x00, 100]);
    Ok(())
}

#[test]
fn exchange_does_not_write_when_apdu_too_long() {
    let mut mock = MockTransport::new();
    let apdu = Apdu::new(0xE0, 0x04, 0x00, 0x00, vec![0x11; 256]);
    match exchange(&mut mock, &apdu) {
        Err(LedgerError::ApduTooLong(256)) => {}
        other => panic!("expected ApduTooLong, got {other:?}"),
    }
    assert!(mock.written().is_empty());
}

#[test]
fn exchange_user_rejection_is_status_6985() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x69, 0x85])?;
    let apdu = Apdu::new(0xE1, 0x00, 0x00, 0x01, vec![0x00]);

    match exchange(&mut mock, &apdu) {
        Err(err) => {
            assert_eq!(err.status(), Some(SW_DENY));
            assert!(err.is_user_rejected());
            assert!(err.to_string().contains("0x6985"));
            assert!(err.to_string().contains("DENY"));
        }
        other => panic!("expected Status(0x6985), got {other:?}"),
    }
    Ok(())
}

#[test]
fn exchange_unknown_status_word_is_returned_verbatim() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x6A, 0x80])?;
    let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
    match exchange(&mut mock, &apdu) {
        Err(LedgerError::Status(0x6A80)) => {}
        other => panic!("expected Status(0x6A80), got {other:?}"),
    }
    assert_eq!(gullbur_ledger::status_name(0x6A80), "INCORRECT_DATA");
    assert_eq!(gullbur_ledger::status_name(0x1234), "UNKNOWN_STATUS_WORD");
    Ok(())
}

#[test]
fn exchange_success_with_status_only() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x90, 0x00])?;
    let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
    assert_eq!(exchange(&mut mock, &apdu)?, Vec::<u8>::new());
    Ok(())
}

#[test]
fn exchange_rejects_response_shorter_than_status_word() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x90])?;
    let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
    match exchange(&mut mock, &apdu) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
    Ok(())
}

#[test]
fn exchange_rejects_bad_channel_tag_and_sequence() -> TestResult {
    let frames = frame_response(&[0xAA, 0xBB, 0x90, 0x00])?;

    let cases: [(usize, u8, &str); 3] = [
        (0, 0x00, "channel"),
        (2, 0x04, "tag"),
        (4, 0x01, "sequence"),
    ];
    for (index, value, label) in cases {
        let mut bad = frames.clone();
        bad[0][index] = value;
        let mut mock = MockTransport::with_frames(bad);
        let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
        match exchange(&mut mock, &apdu) {
            Err(LedgerError::Malformed(_)) => {}
            other => panic!("expected Malformed for {label}, got {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn exchange_reports_exhausted_script_as_io() -> TestResult {
    // First frame declares a 100-byte response; only one frame is scripted.
    let mut payload = vec![0x11; 100];
    payload.extend_from_slice(&[0x90, 0x00]);
    let frames = frame_response(&payload)?;
    let mut mock = MockTransport::with_frames(vec![frames[0]]);
    let apdu = Apdu::new(0xE0, 0x06, 0x00, 0x00, Vec::new());
    match exchange(&mut mock, &apdu) {
        Err(LedgerError::Io(_)) => {}
        other => panic!("expected Io from exhausted mock, got {other:?}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bitcoin app
// ---------------------------------------------------------------------------

#[test]
fn btc_get_extended_pubkey_request_and_parse() -> TestResult {
    let path = "m/84'/1'/0'/0/0";
    let xpub = synthetic_xpub([0x04, 0x35, 0x87, 0xCF], 5);
    let mut payload = xpub.clone();
    payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;

    let parsed = btc::get_extended_pubkey(&mut mock, path, false)?;
    assert_eq!(parsed.to_bytes().to_vec(), xpub);
    assert!(parsed.is_testnet());
    assert!(!parsed.is_mainnet());
    assert_eq!(parsed.depth, 5);
    assert_eq!(parsed.parent_fingerprint, [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(parsed.child_number, 0);
    assert_eq!(parsed.chain_code, [0x55; 32]);
    assert_eq!(parsed.pubkey[0], 0x02);
    assert_eq!(parsed.pubkey[1..], [0xAB; 32]);

    assert_eq!(mock.pending_reads(), 0);
    // APDU: E1 00 00 01 Lc=22, data = 00 05 + five components.
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 1);
    assert_eq!(
        hex_bytes(&apdus[0]),
        concat!(
            "e100000116",
            "0005",
            "80000054",
            "80000001",
            "80000000",
            "00000000",
            "00000000"
        )
    );
    assert_eq!(mock.written().len(), 1);
    Ok(())
}

#[test]
fn btc_display_flag_sets_first_data_byte() -> TestResult {
    let xpub = synthetic_xpub([0x04, 0x88, 0xB2, 0x1E], 3);
    let mut payload = xpub;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;

    let parsed = btc::get_extended_pubkey(&mut mock, "m/84'/0'/0'", true)?;
    assert!(parsed.is_mainnet());
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus[0][4], 1 + 1 + 12);
    assert_eq!(apdus[0][5], 0x01, "display flag");
    assert_eq!(apdus[0][6], 0x03, "component count");
    Ok(())
}

#[test]
fn btc_get_extended_pubkey_or_address_shape() -> TestResult {
    let xpub = synthetic_xpub([0x04, 0x35, 0x87, 0xCF], 5);
    let mut payload = xpub;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;

    let result = btc::get_extended_pubkey_or_address(&mut mock, "m/84'/1'/0'/0/0", false)?;
    assert_eq!(result.pubkey.len(), 33);
    assert_eq!(result.pubkey[0], 0x02);
    assert_eq!(result.address, None);
    Ok(())
}

#[test]
fn btc_get_extended_pubkey_malformed_responses() -> TestResult {
    // Wrong length.
    let mut payload = vec![0u8; 77];
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(btc::get_extended_pubkey(&mut mock, "m/84'/1'/0'", false));

    // Depth mismatch (depth 4 for a 5-component path).
    let xpub = synthetic_xpub([0x04, 0x35, 0x87, 0xCF], 4);
    let mut payload = xpub;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(btc::get_extended_pubkey(
        &mut mock,
        "m/84'/1'/0'/0/0",
        false,
    ));

    // Bad compressed-key prefix.
    let mut xpub = synthetic_xpub([0x04, 0x35, 0x87, 0xCF], 3);
    xpub[45] = 0x04;
    let mut payload = xpub;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(btc::get_extended_pubkey(&mut mock, "m/84'/1'/0'", false));
    Ok(())
}

#[test]
fn btc_invalid_paths_are_rejected_without_writing() {
    for bad in ["m", "m/84'/1'/0'/0/0/0/0/0/0"] {
        let mut mock = MockTransport::new();
        match btc::get_extended_pubkey(&mut mock, bad, false) {
            Err(LedgerError::BadPath(_)) => {}
            other => panic!("expected BadPath for {bad:?}, got {other:?}"),
        }
        assert!(mock.written().is_empty());
    }
}

#[test]
fn btc_get_master_fingerprint() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0xDE, 0xAD, 0xBE, 0xEF, 0x90, 0x00])?;
    let fingerprint = btc::get_master_fingerprint(&mut mock)?;
    assert_eq!(fingerprint, [0xDE, 0xAD, 0xBE, 0xEF]);
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus, vec![vec![0xE1, 0x05, 0x00, 0x01, 0x00]]);
    Ok(())
}

#[test]
fn btc_sign_psbt_is_unsupported() {
    let mut mock = MockTransport::new();
    match btc::sign_psbt(&mut mock, &[0x70, 0x73, 0x62, 0x74]) {
        Err(LedgerError::Unsupported(message)) => {
            assert_eq!(message, "BTC PSBT signing protocol not implemented yet");
        }
        other => panic!("expected Unsupported, got {other:?}"),
    }
    assert!(mock.written().is_empty());
}

#[test]
fn btc_user_rejection_propagates() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x69, 0x85])?;
    match btc::get_extended_pubkey(&mut mock, "m/84'/1'/0'", false) {
        Err(err) => assert!(err.is_user_rejected()),
        other => panic!("expected rejection, got {other:?}"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ethereum app
// ---------------------------------------------------------------------------

#[test]
fn eth_get_address_parses_response_and_requests_path() -> TestResult {
    let (pubkey, address) = synthetic_eth_address(0);
    let response = eth_address_response(&pubkey, &address, None);
    let mut payload = response.clone();
    payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;

    let result = eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false)?;
    assert_eq!(
        result.address,
        format!("0x{}", std::str::from_utf8(&address).expect("address utf8"))
    );
    assert_eq!(result.pubkey.to_vec(), pubkey);
    assert_eq!(result.chain_code, None);

    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 1);
    assert_eq!(
        hex_bytes(&apdus[0]),
        concat!(
            "e002000015",
            "05",
            "8000002c",
            "8000003c",
            "80000000",
            "00000000",
            "00000000"
        )
    );
    assert_eq!(mock.pending_reads(), 0);
    Ok(())
}

#[test]
fn eth_get_address_display_and_chain_code_flags() -> TestResult {
    let (pubkey, address) = synthetic_eth_address(7);
    let chain_code = [0xCC; 32];
    let response = eth_address_response(&pubkey, &address, Some(chain_code));
    let mut payload = response;
    payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    let result = eth::get_address_with_chain_code(&mut mock, "m/44'/60'/0'/0/3", true)?;
    assert_eq!(result.chain_code, Some(chain_code));
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(&apdus[0][..5], &[0xE0, 0x02, 0x01, 0x01, 21]);
    Ok(())
}

#[test]
fn eth_get_address_malformed_responses() -> TestResult {
    let (pubkey, address) = synthetic_eth_address(0);

    // Public key length is 64 instead of 65.
    let mut response = eth_address_response(&pubkey, &address, None);
    response[0] = 64;
    let mut payload = response;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Public key is not prefixed with 0x04.
    let mut bad_key = pubkey.clone();
    bad_key[0] = 0x02;
    let mut payload = eth_address_response(&bad_key, &address, None);
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Address length is 39.
    let mut response = eth_address_response(&pubkey, &address, None);
    response[66] = 39;
    let mut payload = response;
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Non-hex address byte.
    let mut bad_address = address.clone();
    bad_address[0] = b'z';
    let mut payload = eth_address_response(&pubkey, &bad_address, None);
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Trailing bytes when no chain code was requested.
    let mut payload = eth_address_response(&pubkey, &address, Some([0u8; 32]));
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Chain code requested but missing.
    let mut payload = eth_address_response(&pubkey, &address, None);
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address_with_chain_code(
        &mut mock,
        "m/44'/60'/0'/0/0",
        false,
    ));

    // Address is valid hex but does not match keccak256(pubkey[1..])[12..].
    let wrong_address = b"00112233445566778899aabbccddeeff00112233".to_vec();
    let mut payload = eth_address_response(&pubkey, &wrong_address, None);
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));

    // Truncated before the address length.
    let mut payload = vec![65u8];
    payload.extend_from_slice(&pubkey);
    payload.extend_from_slice(&[0x90, 0x00]);
    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    assert_malformed(eth::get_address(&mut mock, "m/44'/60'/0'/0/0", false));
    Ok(())
}

#[test]
fn eth_get_app_configuration() -> TestResult {
    let mut mock = MockTransport::new();
    mock.script_response(&[0x0B, 1, 9, 18, 0x90, 0x00])?;
    let config = eth::get_app_configuration(&mut mock)?;
    assert_eq!(config.flags, 0x0B);
    assert!(config.arbitrary_data_enabled());
    assert!(config.erc20_provisioning_necessary());
    assert!(!config.stark_enabled());
    assert!(config.starkv2_supported());
    assert_eq!(
        (
            config.version_major,
            config.version_minor,
            config.version_patch
        ),
        (1, 9, 18)
    );
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus, vec![vec![0xE0, 0x06, 0x00, 0x00, 0x00]]);
    Ok(())
}

#[test]
fn eth_get_app_configuration_bad_length() {
    let mut mock = MockTransport::new();
    let scripted = mock.script_response(&[0x00, 1, 9, 0x90, 0x00]);
    assert!(scripted.is_ok());
    match eth::get_app_configuration(&mut mock) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
}

#[test]
fn eth_sign_single_chunk_and_parse_65_byte_signature() -> TestResult {
    let mut raw_tx = vec![0x02];
    raw_tx.extend_from_slice(&[0xAB; 60]);

    let mut signature = vec![0x01];
    signature.extend_from_slice(&[0x11; 32]);
    signature.extend_from_slice(&[0x22; 32]);
    let mut payload = signature.clone();
    payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;

    let sig = eth::sign_transaction(&mut mock, "m/44'/60'/0'/0/0", &raw_tx)?;
    assert_eq!(sig.v, 1);
    assert_eq!(sig.r, [0x11; 32]);
    assert_eq!(sig.s, [0x22; 32]);

    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 1);
    assert_eq!(&apdus[0][..5], &[0xE0, 0x04, 0x00, 0x00, 82]);
    assert_eq!(apdus[0][5], 5, "path component count");
    let path_data = encode_bip32_path("m/44'/60'/0'/0/0")?;
    assert_eq!(path_data.len(), 21);
    assert_eq!(&apdus[0][5..26], &path_data[..]);
    assert_eq!(&apdus[0][26..], &raw_tx[..]);
    Ok(())
}

#[test]
fn eth_sign_splits_into_255_byte_chunks() -> TestResult {
    let mut raw_tx = vec![0x02];
    raw_tx.extend_from_slice(&[0xCD; 299]);
    // path data = 21 bytes; total payload = 321 => chunks 255 + 66.

    let mut signature = vec![0x00];
    signature.extend_from_slice(&[0x33; 32]);
    signature.extend_from_slice(&[0x44; 32]);
    let mut final_payload = signature;
    final_payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&[0x90, 0x00])?;
    mock.script_response(&final_payload)?;

    let sig = eth::sign_transaction(&mut mock, "m/44'/60'/0'/0/0", &raw_tx)?;
    assert_eq!(sig.v, 0);
    assert_eq!(sig.r, [0x33; 32]);
    assert_eq!(sig.s, [0x44; 32]);

    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 2);
    assert_eq!(apdus[0][0..5], [0xE0, 0x04, 0x00, 0x00, 255]);
    assert_eq!(apdus[0][5], 5);
    assert_eq!(apdus[0].len(), 260);
    assert_eq!(apdus[1][0..5], [0xE0, 0x04, 0x80, 0x00, 66]);
    assert_eq!(apdus[1].len(), 71);

    // Reassemble the stream minus the path and check it is the raw tx.
    let mut stream = apdus[0][5..].to_vec();
    stream.extend_from_slice(&apdus[1][5..]);
    assert_eq!(&stream[..21], &encode_bip32_path("m/44'/60'/0'/0/0")?[..]);
    assert_eq!(&stream[21..], &raw_tx[..]);
    Ok(())
}

#[test]
fn eth_sign_user_rejection_stops_after_first_chunk() -> TestResult {
    let mut raw_tx = vec![0x02];
    raw_tx.extend_from_slice(&[0xEE; 299]);
    let mut mock = MockTransport::new();
    mock.script_response(&[0x69, 0x85])?;

    match eth::sign_transaction(&mut mock, "m/44'/60'/0'/0/0", &raw_tx) {
        Err(err) => assert!(err.is_user_rejected()),
        other => panic!("expected user rejection, got {other:?}"),
    }
    let apdus = decode_written_apdus(mock.written());
    assert_eq!(apdus.len(), 1, "no second chunk after a rejection");
    Ok(())
}

#[test]
fn eth_sign_rejects_empty_tx_without_writing() {
    let mut mock = MockTransport::new();
    match eth::sign_transaction(&mut mock, "m/44'/60'/0'/0/0", &[]) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
    assert!(mock.written().is_empty());
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let mut body = value.to_vec();
    while body.len() > 1 && body[0] == 0 {
        body.remove(0);
    }
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    let mut out = vec![0x02, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

fn der_signature(r: &[u8], s: &[u8], parity: u8) -> Vec<u8> {
    let r_der = der_integer(r);
    let s_der = der_integer(s);
    let seq_len = r_der.len() + s_der.len();
    let mut out = vec![0x30, seq_len as u8];
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    out.push(parity);
    out
}

#[test]
fn eth_sign_accepts_legacy_der_signature_with_parity() -> TestResult {
    let mut r = [0x7Fu8; 32];
    r[0] = 0x7F;
    // Must be canonically low-S (<= n/2).
    let mut s = [0x40u8; 32];
    s[0] = 0x40;

    let der = der_signature(&r, &s, 0x01);
    let mut payload = der.clone();
    payload.extend_from_slice(&[0x90, 0x00]);

    let mut mock = MockTransport::new();
    mock.script_response(&payload)?;
    let sig = eth::sign_transaction(&mut mock, "m/44'/60'/0'/0/0", &[0x02, 0x01])?;
    assert_eq!(sig.v, 1);
    assert_eq!(sig.r, r);
    assert_eq!(sig.s, s);
    Ok(())
}

#[test]
fn eth_parse_signature_enforces_low_s_and_handles_odd_y_tag() {
    let r = [0x11u8; 32];
    let s = [0x22u8; 32];

    // SDK odd-y variant: SEQUENCE tag ORed with parity 1, trailing parity 1.
    let mut odd_y = der_signature(&r, &s, 1);
    odd_y[0] = 0x31;
    let sig = eth::parse_signature_response(&odd_y).expect("odd-y DER signature");
    assert_eq!(sig.v, 1);
    assert_eq!(sig.r, r);
    assert_eq!(sig.s, s);

    // 0x31 tag with even trailing parity disagrees and must be rejected.
    let mut inconsistent = der_signature(&r, &s, 0);
    inconsistent[0] = 0x31;
    match eth::parse_signature_response(&inconsistent) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }

    // High-S is rejected in both the 65-byte and DER forms (EIP-2).
    let mut high_s_65 = vec![0u8];
    high_s_65.extend_from_slice(&r);
    high_s_65.extend_from_slice(&[0x80u8; 32]);
    match eth::parse_signature_response(&high_s_65) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed for high-S 65-byte, got {other:?}"),
    }
    let high_s_der = der_signature(&r, &[0x80u8; 32], 0);
    match eth::parse_signature_response(&high_s_der) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed for high-S DER, got {other:?}"),
    }

    // S == n/2 is the inclusive low-S boundary and is accepted.
    let half_n = [
        0x7Fu8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B,
        0x20, 0xA0,
    ];
    let mut boundary = vec![0u8];
    boundary.extend_from_slice(&r);
    boundary.extend_from_slice(&half_n);
    let sig = eth::parse_signature_response(&boundary).expect("s == n/2 accepted");
    assert_eq!(sig.s, half_n);

    // Zero r / zero s are rejected.
    let mut zero_r = vec![0u8];
    zero_r.extend_from_slice(&[0u8; 32]);
    zero_r.extend_from_slice(&s);
    assert!(matches!(
        eth::parse_signature_response(&zero_r),
        Err(LedgerError::Malformed(_))
    ));
    let mut zero_s = vec![0u8];
    zero_s.extend_from_slice(&r);
    zero_s.extend_from_slice(&[0u8; 32]);
    assert!(matches!(
        eth::parse_signature_response(&zero_s),
        Err(LedgerError::Malformed(_))
    ));
}

#[test]
fn eth_parse_signature_rejects_bad_shapes() {
    // 64 bytes with no DER header is not a valid response.
    match eth::parse_signature_response(&[0u8; 64]) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
    // DER with parity byte 2.
    let der = der_signature(&[0x01; 32], &[0x02; 32], 2);
    match eth::parse_signature_response(&der) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
    // DER with a truncated trailing byte.
    let mut der = der_signature(&[0x01; 32], &[0x02; 32], 1);
    let _ = der.pop();
    match eth::parse_signature_response(&der) {
        Err(LedgerError::Malformed(_)) => {}
        other => panic!("expected Malformed, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Linux hidraw discovery (pure sysfs fixture, no device nodes)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn hidraw_discovery_matches_only_ledger_vendor_id() -> TestResult {
    use std::fs;
    use std::path::PathBuf;

    let root = std::env::temp_dir().join(format!(
        "gullbur-ledger-discovery-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    fs::create_dir_all(&root)?;

    // Empty tree: no device.
    match gullbur_ledger::discover_hidraw(&root) {
        Err(LedgerError::NoDevice) => {}
        other => panic!("expected NoDevice, got {other:?}"),
    }

    // Missing tree: no device.
    match gullbur_ledger::discover_hidraw(&root.join("missing")) {
        Err(LedgerError::NoDevice) => {}
        other => panic!("expected NoDevice, got {other:?}"),
    }

    let write_uevent = |name: &str, contents: &str| -> TestResult {
        let dir: PathBuf = root.join(name).join("device");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("uevent"), contents)?;
        Ok(())
    };
    let write_descriptor = |name: &str, descriptor: &[u8]| -> TestResult {
        let dir: PathBuf = root.join(name).join("device");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("report_descriptor"), descriptor)?;
        Ok(())
    };

    // Ledger vendor-defined HID interface: Usage Page 0xFFA0.
    const LEDGER_DESCRIPTOR: &[u8] = &[0x06, 0xA0, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0xC0];
    // A sibling FIDO/U2F interface on the same device uses usage page 0xF1D0.
    const FIDO_DESCRIPTOR: &[u8] = &[0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0xC0];

    write_uevent(
        "hidraw0",
        "DRIVER=hid-generic\nHID_ID=0003:00001234:00010000\nHID_NAME=Not a Ledger\n",
    )?;
    write_descriptor("hidraw0", LEDGER_DESCRIPTOR)?;
    write_uevent(
        "hidraw2",
        "DRIVER=hid-generic\nHID_ID=0003:00002C97:00020000\nHID_NAME=Ledger Nano X\n",
    )?;
    write_descriptor("hidraw2", LEDGER_DESCRIPTOR)?;
    write_uevent(
        "hidraw1",
        "DRIVER=hid-generic\nHID_ID=0003:00002c97:00010000\nHID_NAME=Ledger Nano S\n",
    )?;
    write_descriptor("hidraw1", LEDGER_DESCRIPTOR)?;
    // Ledger vendor id but the sibling FIDO interface: must be skipped.
    write_uevent(
        "hidraw4",
        "DRIVER=hid-generic\nHID_ID=0003:00002C97:00040000\nHID_NAME=Ledger FIDO\n",
    )?;
    write_descriptor("hidraw4", FIDO_DESCRIPTOR)?;
    // Ledger vendor id but no report descriptor: cannot prove usage page.
    write_uevent(
        "hidraw5",
        "DRIVER=hid-generic\nHID_ID=0003:00002C97:00050000\nHID_NAME=Ledger unknown\n",
    )?;
    // A directory without a uevent must be ignored, not fatal.
    fs::create_dir_all(root.join("hidraw3").join("device"))?;
    // A non-hidraw entry must be ignored.
    fs::create_dir_all(root.join("event4"))?;

    let found = gullbur_ledger::discover_hidraw(&root)?;
    assert_eq!(found, "hidraw1", "sorted first matching Ledger interface");

    fs::remove_dir_all(&root)?;
    Ok(())
}
