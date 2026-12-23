//! The wire between a gateway and Core on its local socket.
//!
//! A frame is one kind byte, a 4-byte big-endian length and the payload:
//! `J` a JSON document, `B` bytes of a response body, `E` the end of a body, `X` an error (JSON
//! `{"kind", "message"}`). A request is one `J` frame `{"op": ..., ...}`; the answer is one `J`
//! frame (the result) or one `X` frame. A `forward` is answered by a `J` frame (status, headers,
//! what Core did), then the body as `B` frames up to `E` (or `X` if the upstream failed midway).
//! A connection carries one request after another.

use std::io::{Read, Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const JSON: u8 = b'J';
pub const BYTES: u8 = b'B';
pub const END: u8 = b'E';
pub const ERROR: u8 = b'X';

/// The largest frame either side accepts (a request body is bounded by the gateway's own limit).
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

fn check(kind: u8, len: usize) -> std::io::Result<()> {
    if !matches!(kind, JSON | BYTES | END | ERROR) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("unknown frame kind {kind}")));
    }
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("frame of {len} bytes is too large")));
    }
    Ok(())
}

pub fn write_frame(w: &mut impl Write, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    check(kind, payload.len())?;
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head)?;
    w.write_all(payload)?;
    w.flush()
}

pub fn read_frame(r: &mut impl Read) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    check(head[0], len)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok((head[0], buf))
}

pub async fn write_frame_async(w: &mut (impl tokio::io::AsyncWrite + Unpin), kind: u8, payload: &[u8]) -> std::io::Result<()> {
    check(kind, payload.len())?;
    let mut head = [0u8; 5];
    head[0] = kind;
    head[1..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&head).await?;
    w.write_all(payload).await?;
    w.flush().await
}

/// `None` at a clean end of the connection (before a frame began).
pub async fn read_frame_async(r: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0u8; 5];
    match r.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    check(head[0], len)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(Some((head[0], buf)))
}

/// `Option<Vec<u8>>` as base64 in JSON (a raw upload in a forward).
pub mod b64opt {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&base64::engine::general_purpose::STANDARD.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let v: Option<String> = Option::deserialize(d)?;
        v.map(|s| base64::engine::general_purpose::STANDARD.decode(s).map_err(serde::de::Error::custom)).transpose()
    }
}
