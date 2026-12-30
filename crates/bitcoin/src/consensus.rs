//! Bitcoin consensus encoding/decoding helpers.
//!
//! Implements compact-size integers, a small byte reader, and the
//! [`Encodable`]/[`Decodable`] traits used by transactions (and, later, PSBTs).

/// Maximum size of a consensus-decoded vector (matches Bitcoin block-size
/// scale limits used by rust-bitcoin's decoder).
pub const MAX_VEC_SIZE: usize = 4_000_000;

/// Consensus (de)serialization error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Ran out of input bytes.
    #[error("unexpected end of consensus input")]
    UnexpectedEof,
    /// Input bytes remained after decoding a complete value.
    #[error("trailing data after consensus value")]
    TrailingData,
    /// Compact-size integer was not minimally encoded or was malformed.
    #[error("invalid compact size: {0}")]
    InvalidCompactSize(String),
    /// A length-prefixed vector exceeded [`MAX_VEC_SIZE`] or the remaining input.
    #[error("vector length {0} exceeds limit")]
    OversizedVector(u64),
    /// Structurally invalid consensus data.
    #[error("invalid consensus data: {0}")]
    InvalidData(String),
}

/// A cursor over a byte slice with Bitcoin primitive readers.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Create a reader positioned at the start of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Number of bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Number of bytes left.
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// True when no bytes are left.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Look at the next byte without consuming it.
    pub fn peek_u8(&self) -> Result<u8, Error> {
        self.data.get(self.pos).copied().ok_or(Error::UnexpectedEof)
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> Result<u8, Error> {
        let byte = self.peek_u8()?;
        self.pos += 1;
        Ok(byte)
    }

    /// Read exactly `len` bytes.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(len).ok_or(Error::UnexpectedEof)?;
        let slice = self.data.get(self.pos..end).ok_or(Error::UnexpectedEof)?;
        self.pos = end;
        Ok(slice)
    }

    /// Read a little-endian `u16`.
    pub fn read_u16_le(&mut self) -> Result<u16, Error> {
        let bytes = self.read_exact(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32_le(&mut self) -> Result<u32, Error> {
        let bytes = self.read_exact(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a little-endian `i32`.
    pub fn read_i32_le(&mut self) -> Result<i32, Error> {
        let bytes = self.read_exact(4)?;
        Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64_le(&mut self) -> Result<u64, Error> {
        let bytes = self.read_exact(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Read a Bitcoin compact-size integer (canonical encoding required).
    pub fn read_compact_size(&mut self) -> Result<u64, Error> {
        let first = self.read_u8()?;
        match first {
            0..=0xfc => Ok(u64::from(first)),
            0xfd => {
                let value = u64::from(self.read_u16_le()?);
                if value < 0xfd {
                    return Err(Error::InvalidCompactSize(format!(
                        "{value} encoded with 0xfd prefix"
                    )));
                }
                Ok(value)
            }
            0xfe => {
                let value = u64::from(self.read_u32_le()?);
                if value <= 0xffff {
                    return Err(Error::InvalidCompactSize(format!(
                        "{value} encoded with 0xfe prefix"
                    )));
                }
                Ok(value)
            }
            0xff => {
                let value = self.read_u64_le()?;
                if value <= 0xffff_ffff {
                    return Err(Error::InvalidCompactSize(format!(
                        "{value} encoded with 0xff prefix"
                    )));
                }
                Ok(value)
            }
        }
    }

    /// Read a compact-size length followed by that many bytes.
    pub fn read_var_bytes(&mut self, max: usize) -> Result<Vec<u8>, Error> {
        let len = self.read_compact_size()?;
        if len > max as u64 || len > self.remaining() as u64 {
            return Err(Error::OversizedVector(len));
        }
        Ok(self.read_exact(len as usize)?.to_vec())
    }
}

/// Write a Bitcoin compact-size integer.
pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Serialize a value into a byte vector.
pub fn serialize<T: Encodable + ?Sized>(data: &T) -> Vec<u8> {
    let mut out = Vec::new();
    data.consensus_encode(&mut out);
    out
}

/// Deserialize a value, requiring the whole slice to be consumed.
pub fn deserialize<T: Decodable>(data: &[u8]) -> Result<T, Error> {
    let (value, consumed) = deserialize_partial(data)?;
    if consumed == data.len() {
        Ok(value)
    } else {
        Err(Error::TrailingData)
    }
}

/// Deserialize a value, returning it and the number of bytes consumed.
pub fn deserialize_partial<T: Decodable>(data: &[u8]) -> Result<(T, usize), Error> {
    let mut reader = Reader::new(data);
    let value = T::consensus_decode(&mut reader)?;
    Ok((value, reader.position()))
}

/// Consensus-encodable type.
pub trait Encodable {
    /// Append the consensus encoding to `out`.
    fn consensus_encode(&self, out: &mut Vec<u8>);
}

/// Consensus-decodable type.
pub trait Decodable: Sized {
    /// Decode from `r`.
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error>;
}

impl Encodable for u8 {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.push(*self);
    }
}

impl Decodable for u8 {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.read_u8()
    }
}

impl Encodable for u32 {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decodable for u32 {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.read_u32_le()
    }
}

impl Encodable for i32 {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decodable for i32 {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.read_i32_le()
    }
}

impl Encodable for u64 {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_le_bytes());
    }
}

impl Decodable for u64 {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.read_u64_le()
    }
}

impl<const N: usize> Encodable for [u8; N] {
    fn consensus_encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

impl<const N: usize> Decodable for [u8; N] {
    fn consensus_decode(r: &mut Reader<'_>) -> Result<Self, Error> {
        let bytes = r.read_exact(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded_compact_size(n: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write_compact_size(&mut out, n);
        out
    }

    #[test]
    fn compact_size_known_boundaries() {
        assert_eq!(encoded_compact_size(0), vec![0x00]);
        assert_eq!(encoded_compact_size(0xfc), vec![0xfc]);
        assert_eq!(encoded_compact_size(0xfd), vec![0xfd, 0xfd, 0x00]);
        assert_eq!(encoded_compact_size(0xffff), vec![0xfd, 0xff, 0xff]);
        assert_eq!(
            encoded_compact_size(0x1_0000),
            vec![0xfe, 0x00, 0x00, 0x01, 0x00]
        );
        assert_eq!(
            encoded_compact_size(0x1_0000_0000),
            vec![0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn compact_size_roundtrip_all_forms() {
        for n in [
            0u64,
            1,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ] {
            let bytes = encoded_compact_size(n);
            let mut reader = Reader::new(&bytes);
            assert_eq!(reader.read_compact_size().expect("decode"), n);
            assert!(reader.is_empty());
        }
    }

    #[test]
    fn compact_size_rejects_non_canonical() {
        let mut reader = Reader::new(&[0xfd, 0x01, 0x00]);
        assert!(matches!(
            reader.read_compact_size(),
            Err(Error::InvalidCompactSize(_))
        ));
        let mut reader = Reader::new(&[0xfe, 0xff, 0xff, 0x00, 0x00]);
        assert!(matches!(
            reader.read_compact_size(),
            Err(Error::InvalidCompactSize(_))
        ));
        let mut reader = Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
        assert!(matches!(
            reader.read_compact_size(),
            Err(Error::InvalidCompactSize(_))
        ));
    }

    #[test]
    fn primitive_roundtrips_and_eof() {
        let bytes = serialize(&0x1234_5678u32);
        assert_eq!(bytes, vec![0x78, 0x56, 0x34, 0x12]);
        assert_eq!(deserialize::<u32>(&bytes).expect("u32"), 0x1234_5678);
        assert_eq!(deserialize::<u32>(&[0x78, 0x56]), Err(Error::UnexpectedEof));
        let i = -2i32;
        assert_eq!(deserialize::<i32>(&serialize(&i)).expect("i32"), i);
        assert_eq!(
            deserialize::<u32>(&[1, 2, 3, 4, 5]),
            Err(Error::TrailingData)
        );
        let arr = [1u8, 2, 3, 4];
        assert_eq!(deserialize::<[u8; 4]>(&arr).expect("array"), arr);
    }

    #[test]
    fn var_bytes_roundtrip_and_limits() {
        let mut out = Vec::new();
        write_compact_size(&mut out, 3);
        out.extend_from_slice(b"abc");
        let mut reader = Reader::new(&out);
        assert_eq!(reader.read_var_bytes(10).expect("bytes"), b"abc");
        assert!(reader.is_empty());
        let mut reader = Reader::new(&out);
        assert!(matches!(
            reader.read_var_bytes(2),
            Err(Error::OversizedVector(3))
        ));
    }
}
