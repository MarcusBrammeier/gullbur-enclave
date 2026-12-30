//! BIP-39 mnemonic phrases (English wordlist).
//!
//! Encoding: ENT bits of entropy followed by the first `ENT / 32` bits of
//! SHA-256(entropy) are split into 11-bit groups that index the 2048-word
//! English list. Valid word counts are 12/15/18/21/24 (ENT = 128/160/192/
//! 224/256 bits).
//!
//! Seed derivation: PBKDF2-HMAC-SHA512, 2048 iterations, password = the
//! mnemonic sentence with single spaces, salt = `"mnemonic"` + passphrase.
//!
//! NFKD normalization is **not** implemented (that would need a Unicode
//! normalization crate). Words and passphrases must be ASCII; ASCII is
//! invariant under NFKD, so all ASCII inputs give the canonical BIP-39
//! output. Anything else is rejected with [`MnemonicError::NonAscii`].

use crate::wordlist::WORDS;
use hmac::{Hmac, KeyInit, Mac};
use rand::TryRngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use zeroize::Zeroizing;

/// PBKDF2-HMAC-SHA512 iteration count mandated by BIP-39.
const PBKDF2_ROUNDS: u32 = 2048;

/// Errors from BIP-39 parsing, generation and seed derivation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MnemonicError {
    /// The phrase did not contain 12, 15, 18, 21 or 24 words.
    #[error("invalid BIP-39 word count: {0} (expected 12, 15, 18, 21 or 24)")]
    WordCount(usize),
    /// A word was not in the BIP-39 English wordlist.
    #[error("word {position} ({word:?}) is not in the BIP-39 English wordlist")]
    UnknownWord {
        /// Zero-based position of the offending word.
        position: usize,
        /// The offending word.
        word: String,
    },
    /// Non-ASCII input was supplied; NFKD normalization is not implemented.
    #[error("non-ASCII {0} is not supported (NFKD normalization is not implemented)")]
    NonAscii(&'static str),
    /// The checksum bits did not match SHA-256 of the decoded entropy.
    #[error("invalid BIP-39 checksum")]
    Checksum,
    /// Entropy length was not 16, 20, 24, 28 or 32 bytes.
    #[error("invalid entropy length: {0} bytes (expected 16, 20, 24, 28 or 32)")]
    EntropyLength(usize),
    /// The OS CSPRNG could not produce entropy.
    #[error("the OS entropy source failed: {0}")]
    EntropySource(&'static str),
    /// HMAC key initialization failed (unreachable for SHA-512).
    #[error("internal HMAC-SHA512 key initialization failed")]
    HmacInit,
}

/// A validated BIP-39 mnemonic phrase.
///
/// Constructed only through [`Mnemonic::parse`], [`Mnemonic::from_entropy`] or
/// [`Mnemonic::generate`], so the word list and checksum are always valid.
#[derive(Clone, PartialEq, Eq)]
pub struct Mnemonic {
    words: Vec<&'static str>,
}

impl Mnemonic {
    /// Parse and validate a BIP-39 English mnemonic phrase.
    ///
    /// Words are split on ASCII whitespace, so stray spaces or a trailing
    /// newline are tolerated; the `Display` impl always emits single spaces.
    pub fn parse(phrase: &str) -> Result<Self, MnemonicError> {
        if !phrase.is_ascii() {
            return Err(MnemonicError::NonAscii("mnemonic phrase"));
        }
        let supplied: Vec<&str> = phrase.split_whitespace().collect();
        let count = supplied.len();
        if !is_valid_word_count(count) {
            return Err(MnemonicError::WordCount(count));
        }

        let mut words: Vec<&'static str> = Vec::with_capacity(count);
        let mut bits: Vec<bool> = Vec::with_capacity(count * 11);
        for (position, word) in supplied.iter().enumerate() {
            let index = index_of(word).ok_or_else(|| MnemonicError::UnknownWord {
                position,
                word: (*word).to_string(),
            })?;
            words.push(WORDS[index]);
            for shift in (0..11usize).rev() {
                bits.push(((index >> shift) & 1) == 1);
            }
        }

        let entropy_len = entropy_bytes_for_word_count(count);
        let mut entropy = vec![0u8; entropy_len];
        for (i, bit) in bits.iter().take(entropy_len * 8).enumerate() {
            if *bit {
                entropy[i / 8] |= 1 << (7 - (i % 8));
            }
        }

        let checksum_bits = count * 11 - entropy_len * 8;
        let digest = Sha256::digest(&entropy);
        for i in 0..checksum_bits {
            let expected = ((digest[i / 8] >> (7 - (i % 8))) & 1) == 1;
            if bits[entropy_len * 8 + i] != expected {
                return Err(MnemonicError::Checksum);
            }
        }

        Ok(Self { words })
    }

    /// Encode `entropy` (16, 20, 24, 28 or 32 bytes) as a mnemonic phrase.
    pub fn from_entropy(entropy: &[u8]) -> Result<Self, MnemonicError> {
        if !is_valid_entropy_len(entropy.len()) {
            return Err(MnemonicError::EntropyLength(entropy.len()));
        }
        let checksum_bits = entropy.len() / 4; // ENT / 32
        let digest = Sha256::digest(entropy);

        let mut bits: Vec<bool> = Vec::with_capacity(entropy.len() * 8 + checksum_bits);
        for byte in entropy {
            for shift in (0..8usize).rev() {
                bits.push(((*byte >> shift) & 1) == 1);
            }
        }
        for i in 0..checksum_bits {
            bits.push(((digest[i / 8] >> (7 - (i % 8))) & 1) == 1);
        }

        let mut words: Vec<&'static str> = Vec::with_capacity(bits.len() / 11);
        for chunk in bits.as_chunks::<11>().0 {
            let mut index = 0usize;
            for bit in chunk {
                index = (index << 1) | usize::from(*bit);
            }
            words.push(WORDS[index]);
        }
        Ok(Self { words })
    }

    /// Generate a fresh mnemonic from OS entropy.
    ///
    /// `entropy_bytes` must be 16, 20, 24, 28 or 32 (12 to 24 words).
    pub fn generate(entropy_bytes: usize) -> Result<Self, MnemonicError> {
        if !is_valid_entropy_len(entropy_bytes) {
            return Err(MnemonicError::EntropyLength(entropy_bytes));
        }
        let mut entropy = Zeroizing::new(vec![0u8; entropy_bytes]);
        OsRng
            .try_fill_bytes(entropy.as_mut_slice())
            .map_err(|_| MnemonicError::EntropySource("OsRng failed to produce entropy"))?;
        Self::from_entropy(entropy.as_slice())
    }

    /// Recover the entropy bytes encoded by this phrase.
    pub fn to_entropy(&self) -> Vec<u8> {
        let entropy_len = entropy_bytes_for_word_count(self.words.len());
        let mut entropy = vec![0u8; entropy_len];
        let mut bit_pos = 0usize;
        'words: for word in &self.words {
            let Some(index) = index_of(word) else {
                continue;
            };
            for shift in (0..11usize).rev() {
                if bit_pos >= entropy_len * 8 {
                    break 'words;
                }
                if ((index >> shift) & 1) == 1 {
                    entropy[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
                }
                bit_pos += 1;
            }
        }
        entropy
    }

    /// Derive the 64-byte BIP-39 seed with an optional passphrase.
    ///
    /// PBKDF2-HMAC-SHA512, 2048 rounds, password = the phrase with single
    /// spaces, salt = `"mnemonic"` + `passphrase`. `passphrase` must be ASCII
    /// (NFKD normalization is not implemented).
    pub fn to_seed(&self, passphrase: &str) -> Result<Zeroizing<[u8; 64]>, MnemonicError> {
        if !passphrase.is_ascii() {
            return Err(MnemonicError::NonAscii("passphrase"));
        }
        let phrase = Zeroizing::new(self.to_string());
        let mut salt = Zeroizing::new(String::with_capacity(8 + passphrase.len()));
        salt.push_str("mnemonic");
        salt.push_str(passphrase);
        pbkdf2_hmac_sha512(phrase.as_bytes(), salt.as_bytes(), PBKDF2_ROUNDS).map(Zeroizing::new)
    }

    /// The phrase words, in order.
    pub fn words(&self) -> &[&'static str] {
        &self.words
    }

    /// Number of words in the phrase (12, 15, 18, 21 or 24).
    pub fn word_count(&self) -> usize {
        self.words.len()
    }
}

impl fmt::Display for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, word) in self.words.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            f.write_str(word)?;
        }
        Ok(())
    }
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mnemonic(<{} words redacted>)", self.words.len())
    }
}

/// PBKDF2-HMAC-SHA512 (RFC 8018 §5.2) producing one 64-byte block.
///
/// `rounds` must be at least 1. Since the output length equals the HMAC-SHA512
/// digest length, only one block is needed (`T_1`).
fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
) -> Result<[u8; 64], MnemonicError> {
    if rounds == 0 {
        return Err(MnemonicError::HmacInit);
    }
    let prf = |data: &[u8]| -> Result<[u8; 64], MnemonicError> {
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(password)
            .map_err(|_| MnemonicError::HmacInit)?;
        mac.update(data);
        let mut out = [0u8; 64];
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    };

    // U_1 = PRF(password, salt || INT_32_BE(1))
    let mut salt_block = Zeroizing::new(Vec::with_capacity(salt.len() + 4));
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = prf(&salt_block)?;
    let mut t = u;
    for _ in 1..rounds {
        u = prf(&u)?;
        for (t_byte, u_byte) in t.iter_mut().zip(u.iter()) {
            *t_byte ^= *u_byte;
        }
    }
    Ok(t)
}

fn index_of(word: &str) -> Option<usize> {
    WORDS.binary_search(&word).ok()
}

fn is_valid_word_count(count: usize) -> bool {
    matches!(count, 12 | 15 | 18 | 21 | 24)
}

fn is_valid_entropy_len(len: usize) -> bool {
    matches!(len, 16 | 20 | 24 | 28 | 32)
}

/// Entropy bytes for a valid word count: 12→16, 15→20, 18→24, 21→28, 24→32.
const fn entropy_bytes_for_word_count(word_count: usize) -> usize {
    word_count / 3 * 4
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_ABOUT: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const TREZOR_SEED_HEX: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

    fn seed_hex(mnemonic: &Mnemonic, passphrase: &str) -> String {
        let seed = mnemonic.to_seed(passphrase).expect("test invariant");
        hex::encode(seed.as_slice())
    }

    #[test]
    fn english_vector_12_words() {
        let entropy = [0u8; 16];
        let mnemonic = Mnemonic::from_entropy(&entropy).expect("test invariant");
        assert_eq!(mnemonic.to_string(), ABANDON_ABOUT);
        assert_eq!(mnemonic.word_count(), 12);
        assert_eq!(
            Mnemonic::parse(ABANDON_ABOUT).expect("test invariant"),
            mnemonic
        );
        assert_eq!(mnemonic.to_entropy(), entropy);
        assert_eq!(seed_hex(&mnemonic, "TREZOR"), TREZOR_SEED_HEX);
        // Well-known BIP-39 vector with an empty passphrase.
        assert_eq!(
            seed_hex(&mnemonic, ""),
            "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4"
        );
    }

    #[test]
    fn english_vector_24_words() {
        let entropy = [0xffu8; 32];
        let mnemonic = Mnemonic::from_entropy(&entropy).expect("test invariant");
        let expected = format!("{} vote", vec!["zoo"; 23].join(" "));
        assert_eq!(mnemonic.to_string(), expected);
        assert_eq!(mnemonic.word_count(), 24);
        assert_eq!(mnemonic.to_entropy(), entropy);
        assert_eq!(
            seed_hex(&mnemonic, "TREZOR"),
            "dd48c104698c30cfe2b6142103248622fb7bb0ff692eebb00089b32d22484e1613912f0a5b694407be899ffd31ed3992c456cdf60f5d4564b8ba3f05a69890ad"
        );
    }

    #[test]
    fn checksum_is_validated() {
        // Twelve "abandon" words decode to zero entropy but carry a zero
        // checksum, while SHA-256(0^16) starts with 0b0011...
        let bad = vec!["abandon"; 12].join(" ");
        assert_eq!(Mnemonic::parse(&bad), Err(MnemonicError::Checksum));

        // A single wrong word still in the wordlist must fail the checksum.
        let wrong = ABANDON_ABOUT.replace("about", "above");
        assert_eq!(Mnemonic::parse(&wrong), Err(MnemonicError::Checksum));
    }

    #[test]
    fn unknown_word_and_word_count_are_rejected() {
        let unknown = ABANDON_ABOUT.replace("about", "abandoned");
        assert_eq!(
            Mnemonic::parse(&unknown),
            Err(MnemonicError::UnknownWord {
                position: 11,
                word: "abandoned".to_string(),
            })
        );
        assert_eq!(
            Mnemonic::parse("abandon abandon abandon"),
            Err(MnemonicError::WordCount(3))
        );
        assert_eq!(Mnemonic::parse(""), Err(MnemonicError::WordCount(0)));
        // Uppercase is not in the wordlist.
        assert!(matches!(
            Mnemonic::parse(&ABANDON_ABOUT.to_uppercase()),
            Err(MnemonicError::UnknownWord { position: 0, .. })
        ));
    }

    #[test]
    fn non_ascii_input_is_rejected() {
        let accented = ABANDON_ABOUT.replace("about", "about\u{00e9}");
        assert_eq!(
            Mnemonic::parse(&accented),
            Err(MnemonicError::NonAscii("mnemonic phrase"))
        );
        let mnemonic = Mnemonic::parse(ABANDON_ABOUT).expect("test invariant");
        assert_eq!(
            mnemonic.to_seed("p\u{00e4}ssphrase").unwrap_err(),
            MnemonicError::NonAscii("passphrase")
        );
        // ASCII is identity under NFKD, so the ASCII passphrase still works.
        assert_ne!(seed_hex(&mnemonic, "passphrase"), seed_hex(&mnemonic, ""));
    }

    #[test]
    fn extra_whitespace_is_normalised_to_single_spaces() {
        let padded = format!("  {ABANDON_ABOUT}\n");
        let mnemonic = Mnemonic::parse(&padded).expect("test invariant");
        assert_eq!(mnemonic.to_string(), ABANDON_ABOUT);
    }

    #[test]
    fn from_entropy_rejects_bad_lengths() {
        for len in [0usize, 15, 17, 31, 33, 64] {
            assert_eq!(
                Mnemonic::from_entropy(&vec![0u8; len]),
                Err(MnemonicError::EntropyLength(len))
            );
        }
        assert_eq!(
            Mnemonic::generate(17),
            Err(MnemonicError::EntropyLength(17))
        );
    }

    #[test]
    fn roundtrip_all_entropy_lengths_and_word_counts() {
        for (len, words) in [(16, 12), (20, 15), (24, 18), (28, 21), (32, 24)] {
            let entropy: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                .collect();
            let mnemonic = Mnemonic::from_entropy(&entropy).expect("test invariant");
            assert_eq!(mnemonic.word_count(), words);
            assert_eq!(mnemonic.to_entropy(), entropy);
            let reparsed = Mnemonic::parse(&mnemonic.to_string()).expect("test invariant");
            assert_eq!(reparsed, mnemonic);
            assert_eq!(reparsed.to_entropy(), entropy);
            assert_eq!(mnemonic.words().len(), words);
        }
    }

    #[test]
    fn generate_produces_valid_phrases() {
        for (len, words) in [(16, 12), (32, 24)] {
            let mnemonic = Mnemonic::generate(len).expect("test invariant");
            assert_eq!(mnemonic.word_count(), words);
            assert_eq!(mnemonic.to_entropy().len(), len);
            let reparsed = Mnemonic::parse(&mnemonic.to_string()).expect("test invariant");
            assert_eq!(reparsed, mnemonic);
        }
        let a = Mnemonic::generate(32).expect("test invariant");
        let b = Mnemonic::generate(32).expect("test invariant");
        assert_ne!(a.to_entropy(), b.to_entropy());
    }

    #[test]
    fn pbkdf2_hmac_sha512_matches_rfc_style_vectors() {
        // PBKDF2-HMAC-SHA512, P="password", S="salt", dkLen=64.
        assert_eq!(
            hex::encode(pbkdf2_hmac_sha512(b"password", b"salt", 1).expect("test invariant")),
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
        );
        assert_eq!(
            hex::encode(pbkdf2_hmac_sha512(b"password", b"salt", 2).expect("test invariant")),
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"
        );
        assert_eq!(
            hex::encode(pbkdf2_hmac_sha512(b"password", b"salt", 2048).expect("test invariant")),
            "91be23564f09fc855c82ce84a223ebe7d63d8b49d69372593a0d9ed39e143c83e1ab2f722a5ddb969feefc88403f7e2afe1afb8b2f0e6b20add0fb7b28368807"
        );
        assert_eq!(
            pbkdf2_hmac_sha512(b"password", b"salt", 0),
            Err(MnemonicError::HmacInit)
        );
    }
}
