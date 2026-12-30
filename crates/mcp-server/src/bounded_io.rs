//! Bounded line readers for untrusted stdio and child-process logs.
//!
//! `BufRead::lines()` / `AsyncBufReadExt::lines()` allocate an entire line
//! before returning, so a peer that never sends a newline can exhaust memory.
//! These helpers stream into a capped buffer, drain any excess up to the next
//! newline, and report an error for the oversized line without allocating it.

use std::io;

/// Maximum accepted stdin JSON-RPC line length (1 MiB).
pub const MAX_STDIN_LINE_BYTES: usize = 1024 * 1024;

fn line_too_long(max_bytes: usize) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("line exceeds {max_bytes} bytes"),
    )
}

/// Read one newline-terminated line from an async buffered reader, accepting
/// at most `max_bytes` bytes (excluding the newline / trailing `\r`).
///
/// Returns `Ok(None)` at EOF with no pending bytes. An oversized line is
/// drained through its terminating newline and reported as
/// `InvalidData`, so the caller can keep reading after the error.
pub async fn read_bounded_line<R>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    use tokio::io::AsyncBufReadExt;

    let mut out = Vec::new();
    let mut saw_any = false;
    let mut overflow = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        saw_any = true;
        let newline = available.iter().position(|&byte| byte == b'\n');
        let chunk_end = newline.unwrap_or(available.len());
        if !overflow {
            let remaining = max_bytes.saturating_sub(out.len());
            if chunk_end > remaining {
                out.extend_from_slice(&available[..remaining]);
                overflow = true;
            } else {
                out.extend_from_slice(&available[..chunk_end]);
            }
        }
        let consume = newline.map(|pos| pos + 1).unwrap_or(available.len());
        reader.consume(consume);
        if newline.is_some() {
            break;
        }
    }
    if overflow {
        return Err(line_too_long(max_bytes));
    }
    if out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(Some(out))
}

/// Synchronous mirror of [`read_bounded_line`], used for child-process logs.
pub fn read_bounded_line_sync<R>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>>
where
    R: std::io::BufRead,
{
    let mut out = Vec::new();
    let mut saw_any = false;
    let mut overflow = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(None);
            }
            break;
        }
        saw_any = true;
        let newline = available.iter().position(|&byte| byte == b'\n');
        let chunk_end = newline.unwrap_or(available.len());
        if !overflow {
            let remaining = max_bytes.saturating_sub(out.len());
            if chunk_end > remaining {
                out.extend_from_slice(&available[..remaining]);
                overflow = true;
            } else {
                out.extend_from_slice(&available[..chunk_end]);
            }
        }
        let consume = newline.map(|pos| pos + 1).unwrap_or(available.len());
        reader.consume(consume);
        if newline.is_some() {
            break;
        }
    }
    if overflow {
        return Err(line_too_long(max_bytes));
    }
    if out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn async_reader_reads_lines_and_reports_eof() {
        let data: &[u8] = b"first\r\nsecond\n";
        let mut reader = tokio::io::BufReader::new(data);
        assert_eq!(
            read_bounded_line(&mut reader, 32)
                .await
                .expect("line 1")
                .expect("some"),
            b"first"
        );
        assert_eq!(
            read_bounded_line(&mut reader, 32)
                .await
                .expect("line 2")
                .expect("some"),
            b"second"
        );
        assert!(
            read_bounded_line(&mut reader, 32)
                .await
                .expect("eof")
                .is_none()
        );
    }

    #[tokio::test]
    async fn async_reader_rejects_oversized_line_and_drains_to_next_line() {
        let data: &[u8] = b"0123456789\nok\n";
        let mut reader = tokio::io::BufReader::new(data);
        let err = read_bounded_line(&mut reader, 4)
            .await
            .expect_err("oversized line must error");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds 4 bytes"));
        // The oversized line was drained through its newline; the next line
        // is still readable.
        assert_eq!(
            read_bounded_line(&mut reader, 4)
                .await
                .expect("next line")
                .expect("some"),
            b"ok"
        );
    }

    #[tokio::test]
    async fn async_reader_accepts_exact_limit_and_no_trailing_newline() {
        let data: &[u8] = b"abcd";
        let mut reader = tokio::io::BufReader::new(data);
        assert_eq!(
            read_bounded_line(&mut reader, 4)
                .await
                .expect("exact limit")
                .expect("some"),
            b"abcd"
        );
    }

    #[test]
    fn sync_reader_caps_and_drains_oversized_line() {
        let data: &[u8] = b"too-long-line\nshort\n";
        let mut reader = std::io::BufReader::new(data);
        let err = read_bounded_line_sync(&mut reader, 4).expect_err("oversized line");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            read_bounded_line_sync(&mut reader, 32)
                .expect("next line")
                .expect("some"),
            b"short"
        );
        assert!(
            read_bounded_line_sync(&mut reader, 32)
                .expect("eof")
                .is_none()
        );
    }
}
