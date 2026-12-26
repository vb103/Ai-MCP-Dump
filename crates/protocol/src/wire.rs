use anyhow::{Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{Read, Write};

/// Upper bound for a single length-prefixed RPC frame (4 MiB).
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Reads a single 4-byte little-endian length-prefixed JSON frame.
/// Returns `Ok(None)` on clean EOF before the header begins.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    ensure!(len > 0 && len <= MAX_FRAME_BYTES, "RPC frame length out of bounds: {len}");
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let msg = serde_json::from_slice(&payload)?;
    Ok(Some(msg))
}

/// Writes a single 4-byte little-endian length-prefixed JSON frame and flushes.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    ensure!(
        !payload.is_empty() && payload.len() <= MAX_FRAME_BYTES,
        "RPC frame length out of bounds: {}",
        payload.len()
    );
    let len = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RpcRequest, RpcResponse};
    use std::io::Cursor;

    #[test]
    fn roundtrip_frame() {
        let req = RpcRequest::Ping;
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).unwrap();
        let mut cursor = Cursor::new(buf);
        let decoded: Option<RpcRequest> = read_frame(&mut cursor).unwrap();
        assert!(matches!(decoded, Some(RpcRequest::Ping)));
        assert!(read_frame::<_, RpcResponse>(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_frame() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
        let mut cursor = Cursor::new(buf);
        assert!(read_frame::<_, RpcRequest>(&mut cursor).is_err());
    }
}
