//! Bitcoin scripts: [`ScriptBuf`] and a minimal output-script builder.

use std::borrow::Borrow;
use std::fmt;

use crate::consensus::{Decodable, Encodable, Error, MAX_VEC_SIZE, Reader};
use crate::key::{CompressedPublicKey, PublicKey};

/// Script opcodes used by this workspace's Bitcoin/Litecoin code.
pub mod opcodes {
    /// All opcode constants defined here.
    pub mod all {
        /// Push an empty array / false.
        pub const OP_0: u8 = 0x00;
        /// Push the next `n` bytes (inclusive range 1..=75).
        pub const OP_PUSHBYTES_1: u8 = 0x01;
        /// Push the next 20 bytes.
        pub const OP_PUSHBYTES_20: u8 = 0x14;
        /// Push the next 33 bytes.
        pub const OP_PUSHBYTES_33: u8 = 0x21;
        /// Push `-1`.
        pub const OP_1NEGATE: u8 = 0x4f;
        /// Push the next byte as a length.
        pub const OP_PUSHDATA1: u8 = 0x4c;
        /// Push the next two bytes (LE) as a length.
        pub const OP_PUSHDATA2: u8 = 0x4d;
        /// Push the next four bytes (LE) as a length.
        pub const OP_PUSHDATA4: u8 = 0x4e;
        /// Push `1`.
        pub const OP_1: u8 = 0x51;
        /// Push `2`.
        pub const OP_2: u8 = 0x52;
        /// Push `3`.
        pub const OP_3: u8 = 0x53;
        /// Push `4`.
        pub const OP_4: u8 = 0x54;
        /// Push `5`.
        pub const OP_5: u8 = 0x55;
        /// Push `6`.
        pub const OP_6: u8 = 0x56;
        /// Push `7`.
        pub const OP_7: u8 = 0x57;
        /// Push `8`.
        pub const OP_8: u8 = 0x58;
        /// Push `9`.
        pub const OP_9: u8 = 0x59;
        /// Push `10`.
        pub const OP_10: u8 = 0x5a;
        /// Push `11`.
        pub const OP_11: u8 = 0x5b;
        /// Push `12`.
        pub const OP_12: u8 = 0x5c;
        /// Push `13`.
        pub const OP_13: u8 = 0x5d;
        /// Push `14`.
        pub const OP_14: u8 = 0x5e;
        /// Push `15`.
        pub const OP_15: u8 = 0x5f;
        /// Push `16`.
        pub const OP_16: u8 = 0x60;
        /// Conditional branch.
        pub const OP_IF: u8 = 0x63;
        /// Negated conditional branch.
        pub const OP_NOTIF: u8 = 0x64;
        /// Else branch.
        pub const OP_ELSE: u8 = 0x67;
        /// End conditional.
        pub const OP_ENDIF: u8 = 0x68;
        /// Mark invalid / unspendable output.
        pub const OP_RETURN: u8 = 0x6a;
        /// Duplicate top stack item.
        pub const OP_DUP: u8 = 0x76;
        /// Pop two items, push equality result.
        pub const OP_EQUAL: u8 = 0x87;
        /// Pop two items, fail unless equal.
        pub const OP_EQUALVERIFY: u8 = 0x88;
        /// Pop item, push HASH160.
        pub const OP_HASH160: u8 = 0xa9;
        /// Pop pubkey and signature, verify signature.
        pub const OP_CHECKSIG: u8 = 0xac;
        /// Pop `k`, `n` and `n` signatures/pubkeys, verify multisig.
        pub const OP_CHECKMULTISIG: u8 = 0xae;
        /// Like `OP_CHECKMULTISIG` but fail instead of pushing false.
        pub const OP_CHECKMULTISIGVERIFY: u8 = 0xaf;
    }
}

/// A Bitcoin script byte sequence.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScriptBuf(Vec<u8>);

impl ScriptBuf {
    /// An empty script.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Wrap raw script bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the raw script bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Copy the raw script bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    /// Script length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when the script has no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True for a 25-byte P2PKH script:
    /// `OP_DUP OP_HASH160 <20:pubkey_hash> OP_EQUALVERIFY OP_CHECKSIG`.
    pub fn is_p2pkh(&self) -> bool {
        self.0.len() == 25 && self.0[0..3] == [0x76, 0xa9, 0x14] && self.0[23..25] == [0x88, 0xac]
    }

    /// True for a 22-byte P2WPKH script:
    /// `OP_0 <20:pubkey_hash>`.
    pub fn is_p2wpkh(&self) -> bool {
        self.0.len() == 22 && self.0[0] == 0x00 && self.0[1] == 0x14
    }

    /// True for a 23-byte P2SH script:
    /// `OP_HASH160 <20:script_hash> OP_EQUAL`.
    pub fn is_p2sh(&self) -> bool {
        self.0.len() == 23 && self.0[0] == 0xa9 && self.0[1] == 0x14 && self.0[22] == 0x87
    }

    /// True for a 34-byte P2WSH script:
    /// `OP_0 <32:sha256(witness_script)>`.
    pub fn is_p2wsh(&self) -> bool {
        self.0.len() == 34 && self.0[0] == 0x00 && self.0[1] == 0x20
    }

    /// Build a P2WSH scriptPubKey from a 32-byte witness script hash.
    pub fn p2wsh_script(hash: &[u8; 32]) -> Self {
        let mut script = Vec::with_capacity(34);
        script.push(0x00);
        script.push(0x20);
        script.extend_from_slice(hash);
        Self(script)
    }

    /// Build a P2WSH scriptPubKey from the witness script it commits to.
    pub fn p2wsh_script_from_witness_script(witness_script: &ScriptBuf) -> Self {
        let hash = crate::hash::sha256(witness_script.as_bytes());
        Self::p2wsh_script(&hash)
    }

    /// Build a P2WPKH scriptPubKey from a 20-byte pubkey hash.
    pub fn p2wpkh_script(hash160: &[u8; 20]) -> Self {
        let mut script = Vec::with_capacity(22);
        script.push(0x00);
        script.push(0x14);
        script.extend_from_slice(hash160);
        Self(script)
    }

    /// Build a P2WPKH scriptPubKey from a compressed public key.
    pub fn p2wpkh_script_from_pubkey(pubkey: &CompressedPublicKey) -> Self {
        Self::p2wpkh_script(pubkey.wpubkey_hash().as_byte_array())
    }

    /// Build a P2PKH scriptPubKey from a 20-byte pubkey hash.
    pub fn p2pkh_script(hash160: &[u8; 20]) -> Self {
        let mut script = Vec::with_capacity(25);
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(hash160);
        script.extend_from_slice(&[0x88, 0xac]);
        Self(script)
    }

    /// Build a P2SH scriptPubKey from a 20-byte script hash.
    pub fn p2sh_script(hash160: &[u8; 20]) -> Self {
        let mut script = Vec::with_capacity(23);
        script.push(0xa9);
        script.push(0x14);
        script.extend_from_slice(hash160);
        script.push(0x87);
        Self(script)
    }
}

impl AsRef<[u8]> for ScriptBuf {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for ScriptBuf {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for ScriptBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(&self.0))
    }
}

impl fmt::Debug for ScriptBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ScriptBuf({})", hex::encode(&self.0))
    }
}

impl Encodable for ScriptBuf {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        crate::consensus::write_compact_size(out, self.0.len() as u64);
        out.extend_from_slice(&self.0);
    }
}

impl Decodable for ScriptBuf {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self(r.read_var_bytes(MAX_VEC_SIZE)?))
    }
}

/// Builder for scripts (used to construct P2PKH scriptSigs and output scripts).
///
/// `push_slice` uses minimal push encoding: `OP_PUSHBYTES_n` for lengths up to
/// 75, then `OP_PUSHDATA1` for up to 255, `OP_PUSHDATA2` for up to 65535, and
/// `OP_PUSHDATA4` above that.
#[derive(Clone, Debug, Default)]
pub struct Builder {
    buf: Vec<u8>,
}

impl Builder {
    /// Start an empty script.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Push an opcode byte.
    pub fn push_opcode(mut self, opcode: u8) -> Self {
        self.buf.push(opcode);
        self
    }

    /// Push an arbitrary byte slice with the minimal push opcode.
    pub fn push_slice<T: AsRef<[u8]>>(mut self, data: T) -> Self {
        let data = data.as_ref();
        let len = data.len();
        if len == 0 {
            self.buf.push(0x00); // OP_0
        } else if len <= 75 {
            self.buf.push(len as u8);
            self.buf.extend_from_slice(data);
        } else if len <= 0xff {
            self.buf.push(0x4c); // OP_PUSHDATA1
            self.buf.push(len as u8);
            self.buf.extend_from_slice(data);
        } else if len <= 0xffff {
            self.buf.push(0x4d); // OP_PUSHDATA2
            self.buf.extend_from_slice(&(len as u16).to_le_bytes());
            self.buf.extend_from_slice(data);
        } else {
            self.buf.push(0x4e); // OP_PUSHDATA4
            self.buf.extend_from_slice(&(len as u32).to_le_bytes());
            self.buf.extend_from_slice(data);
        }
        self
    }

    /// Push a public key in compressed SEC1 form (33 bytes).
    pub fn push_key<K: Borrow<PublicKey>>(mut self, key: K) -> Self {
        self = self.push_slice(key.borrow().to_bytes());
        self
    }

    /// Push a compressed public key (33 bytes).
    pub fn push_compressed_key(mut self, key: &CompressedPublicKey) -> Self {
        self = self.push_slice(key.to_bytes());
        self
    }

    /// Push a script integer: `OP_0`, `OP_1`..`OP_16`, `OP_1NEGATE`, or a
    /// minimally-encoded script number via `push_slice`.
    pub fn push_int(mut self, n: i64) -> Self {
        if n == 0 {
            self.buf.push(0x00);
        } else if n == -1 {
            self.buf.push(0x4f);
        } else if (1..=16).contains(&n) {
            self.buf.push(0x50 + n as u8);
        } else {
            let negative = n < 0;
            let mut abs = n.unsigned_abs();
            let mut bytes = Vec::new();
            while abs > 0 {
                bytes.push((abs & 0xff) as u8);
                abs >>= 8;
            }
            if bytes.is_empty() {
                bytes.push(0);
            }
            // If the high bit is set, add a sign byte to keep the value positive,
            // or append 0x80 to mark negative.
            if bytes.last().is_some_and(|b| b & 0x80 != 0) {
                bytes.push(if negative { 0x80 } else { 0x00 });
            } else if negative && let Some(last) = bytes.last_mut() {
                *last |= 0x80;
            }
            self = self.push_slice(bytes);
        }
        self
    }

    /// Finish and return the script.
    pub fn into_script(self) -> ScriptBuf {
        ScriptBuf(self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::opcodes::all::*;
    use super::*;
    use crate::hash::{PubkeyHash, ScriptHash, hash160};

    #[test]
    fn builder_minimal_pushes() {
        let empty = Builder::new().push_slice([]).into_script();
        assert_eq!(empty.as_bytes(), &[0x00]);

        let small = Builder::new().push_slice([0xaa; 33]).into_script();
        assert_eq!(small.as_bytes()[0], 33);
        assert_eq!(&small.as_bytes()[1..], &[0xaa; 33]);
        assert_eq!(small.len(), 34);

        // 75 bytes uses a direct push byte, 76 bytes uses OP_PUSHDATA1.
        let at_limit = Builder::new().push_slice([0x01; 75]).into_script();
        assert_eq!(at_limit.as_bytes()[0], 75);
        let over_limit = Builder::new().push_slice([0x01; 76]).into_script();
        assert_eq!(&over_limit.as_bytes()[..2], &[0x4c, 76]);
        assert_eq!(over_limit.len(), 78);

        // 255 bytes still fits OP_PUSHDATA1; 256 uses OP_PUSHDATA2.
        let p255 = Builder::new().push_slice([0x02; 255]).into_script();
        assert_eq!(&p255.as_bytes()[..2], &[0x4c, 0xff]);
        let p256 = Builder::new().push_slice([0x02; 256]).into_script();
        assert_eq!(&p256.as_bytes()[..3], &[0x4d, 0x00, 0x01]);
    }

    #[test]
    fn builder_push_int_minimal_encoding() {
        assert_eq!(Builder::new().push_int(0).into_script().as_bytes(), &[OP_0]);
        assert_eq!(Builder::new().push_int(1).into_script().as_bytes(), &[OP_1]);
        assert_eq!(
            Builder::new().push_int(16).into_script().as_bytes(),
            &[OP_16]
        );
        assert_eq!(
            Builder::new().push_int(-1).into_script().as_bytes(),
            &[OP_1NEGATE]
        );
        assert_eq!(
            Builder::new().push_int(17).into_script().as_bytes(),
            &[0x01, 17]
        );
        assert_eq!(
            Builder::new().push_int(127).into_script().as_bytes(),
            &[0x01, 127]
        );
        assert_eq!(
            Builder::new().push_int(128).into_script().as_bytes(),
            &[0x02, 0x80, 0x00]
        );
        assert_eq!(
            Builder::new().push_int(-128).into_script().as_bytes(),
            &[0x02, 0x80, 0x80]
        );
    }

    #[test]
    fn script_output_predicates() {
        let hash = [0x11u8; 20];
        let p2pkh = ScriptBuf::p2pkh_script(&hash);
        assert_eq!(p2pkh.len(), 25);
        assert!(p2pkh.is_p2pkh());
        assert!(!p2pkh.is_p2wpkh());
        assert!(!p2pkh.is_p2sh());
        assert_eq!(
            p2pkh.as_bytes(),
            &[
                0x76, 0xa9, 0x14, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x88, 0xac
            ]
        );

        let p2wpkh = ScriptBuf::p2wpkh_script(&hash);
        assert_eq!(p2wpkh.len(), 22);
        assert!(p2wpkh.is_p2wpkh());
        assert!(!p2wpkh.is_p2pkh());
        assert_eq!(&p2wpkh.as_bytes()[..2], &[0x00, 0x14]);
        assert_eq!(&p2wpkh.as_bytes()[2..], &hash);
        assert_eq!(p2wpkh.to_string(), hex::encode(p2wpkh.as_bytes()));

        let p2sh = ScriptBuf::p2sh_script(&hash);
        assert_eq!(p2sh.len(), 23);
        assert!(p2sh.is_p2sh());
        assert_eq!(p2sh.as_bytes()[0], 0xa9);
        assert_eq!(p2sh.as_bytes()[1], 0x14);
        assert_eq!(p2sh.as_bytes()[22], 0x87);

        assert!(ScriptBuf::new().is_empty());
        assert!(!ScriptBuf::from_bytes(vec![0u8; 25]).is_p2pkh());
    }

    #[test]
    fn script_constructors_from_keys_and_hashes() {
        let pk_bytes =
            hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
                .expect("test vector");
        let cpk = CompressedPublicKey::from_slice(&pk_bytes).expect("valid key");
        let expected_hash = hash160(&pk_bytes);
        assert_eq!(cpk.wpubkey_hash().as_byte_array(), &expected_hash);
        assert_eq!(
            ScriptBuf::p2wpkh_script_from_pubkey(&cpk),
            ScriptBuf::p2wpkh_script(&expected_hash)
        );
        assert_eq!(
            ScriptBuf::p2pkh_script(PubkeyHash::from_byte_array(expected_hash).as_byte_array()),
            ScriptBuf::p2pkh_script(&expected_hash)
        );
        assert_eq!(
            ScriptBuf::p2sh_script(ScriptHash::from_byte_array([3u8; 20]).as_byte_array()),
            ScriptBuf::p2sh_script(&[3u8; 20])
        );
    }

    #[test]
    fn builder_p2pkh_scriptsig_shape() {
        let sig = vec![0x30, 0x44, 0x02, 0x20]; // fake DER prefix
        let sk = k256::SecretKey::from_slice(&[1u8; 32]).expect("test key");
        let pk = PublicKey::from_secret_key(&sk);
        let script = Builder::new().push_slice(&sig).push_key(pk).into_script();
        let bytes = script.as_bytes();
        assert_eq!(bytes[0], sig.len() as u8);
        assert_eq!(&bytes[1..1 + sig.len()], sig.as_slice());
        let key_off = 1 + sig.len();
        assert_eq!(bytes[key_off], 0x21);
        assert_eq!(bytes.len(), key_off + 1 + 33);
        assert_eq!(&bytes[key_off + 1..], pk.to_bytes().as_slice());
    }

    #[test]
    fn opcode_constants_match_bitcoin() {
        assert_eq!(OP_DUP, 0x76);
        assert_eq!(OP_HASH160, 0xa9);
        assert_eq!(OP_EQUALVERIFY, 0x88);
        assert_eq!(OP_CHECKSIG, 0xac);
        assert_eq!(OP_0, 0x00);
        assert_eq!(OP_1, 0x51);
        assert_eq!(OP_2, 0x52);
        assert_eq!(OP_3, 0x53);
        assert_eq!(OP_7, 0x57);
        assert_eq!(OP_15, 0x5f);
        assert_eq!(OP_16, 0x60);
        assert_eq!(OP_EQUAL, 0x87);
        assert_eq!(OP_CHECKMULTISIG, 0xae);
        assert_eq!(OP_CHECKMULTISIGVERIFY, 0xaf);
    }

    #[test]
    fn p2wsh_script_shape_and_predicate() {
        let hash = [0xab; 32];
        let script = ScriptBuf::p2wsh_script(&hash);
        assert_eq!(script.len(), 34);
        assert_eq!(&script.as_bytes()[..2], &[OP_0, OP_PUSHBYTES_33 - 1]);
        assert_eq!(&script.as_bytes()[2..], &hash);
        assert!(script.is_p2wsh());
        assert!(!script.is_p2wpkh());
        assert!(!script.is_p2sh());
        assert!(!ScriptBuf::from_bytes(vec![0u8; 34]).is_p2wsh());
        let witness_script = Builder::new()
            .push_int(2)
            .push_slice([0x02; 33])
            .push_slice([0x03; 33])
            .push_int(2)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();
        let from_ws = ScriptBuf::p2wsh_script_from_witness_script(&witness_script);
        assert_eq!(
            from_ws,
            ScriptBuf::p2wsh_script(&crate::hash::sha256(witness_script.as_bytes()))
        );
        assert!(from_ws.is_p2wsh());
    }

    #[test]
    fn script_consensus_roundtrip() {
        let script = ScriptBuf::from_bytes(vec![0x51, 0x21, 0x02]);
        let encoded = crate::consensus::serialize(&script);
        assert_eq!(encoded, vec![0x03, 0x51, 0x21, 0x02]);
        assert_eq!(
            crate::consensus::deserialize::<ScriptBuf>(&encoded).expect("roundtrip"),
            script
        );
    }
}
