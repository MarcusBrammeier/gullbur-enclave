//! Live hardware checks. Ignored by default: they need a real Ledger device.
//!
//! Run with:
//! `LEDGER_LIVE=1 cargo test --locked -p gullbur-ledger -- --ignored live_ledger`
//!
//! The device has to be unlocked. The Ethereum app must be open for the first
//! half; the test then pauses and asks you to open the Bitcoin app (the two
//! apps cannot be queried over the same APDU session).

use gullbur_ledger::btc;
use gullbur_ledger::eth;
use gullbur_ledger::transport::LinuxHidraw;

#[test]
#[ignore = "requires a Ledger device over USB"]
fn live_ledger_reads_btc_and_eth_addresses() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("LEDGER_LIVE").ok().as_deref() != Some("1") {
        eprintln!("skipping live Ledger check: set LEDGER_LIVE=1 and connect a device");
        return Ok(());
    }

    let mut transport = LinuxHidraw::open()?;
    assert!(!transport.path().as_os_str().is_empty());

    // Ethereum app: address for m/44'/60'/0'/0/0 (no on-device confirmation).
    let eth_address = eth::get_address(&mut transport, "m/44'/60'/0'/0/0", false)?;
    assert_eq!(eth_address.address.len(), 42);
    assert!(eth_address.address.starts_with("0x"));
    assert_eq!(eth_address.pubkey[0], 0x04);
    println!(
        "ETH m/44'/60'/0'/0/0 = {} (pubkey {} bytes)",
        eth_address.address,
        eth_address.pubkey.len()
    );

    // The Bitcoin app answers only while it is the active app on the device.
    println!("Open the Bitcoin app on the Ledger, then press Enter...");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);

    // Bitcoin app: account xpub for BIP-84 mainnet m/84'/0'/0'. The Bitcoin
    // app only returns an address through the wallet-policy command, which is
    // not implemented yet; the xpub's compressed key is read here.
    let btc_result = btc::get_extended_pubkey_or_address(&mut transport, "m/84'/0'/0'", false)?;
    assert_eq!(btc_result.pubkey.len(), 33);
    assert!(btc_result.pubkey[0] == 0x02 || btc_result.pubkey[0] == 0x03);
    assert_eq!(btc_result.address, None);

    // Exercise a status-word rejection path: an unsupported INS in the Bitcoin
    // app must fail with a non-0x9000 status word rather than a protocol panic.
    let probe = gullbur_ledger::Apdu::new(0xE1, 0xFF, 0x00, 0x01, Vec::new());
    match gullbur_ledger::exchange(&mut transport, &probe) {
        Err(gullbur_ledger::LedgerError::Status(_)) => {}
        other => panic!("expected Status from unknown INS, got {other:?}"),
    }

    println!(
        "BTC m/84'/0'/0' pubkey = {}",
        hex_or_bytes(&btc_result.pubkey)
    );
    Ok(())
}

fn hex_or_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}
