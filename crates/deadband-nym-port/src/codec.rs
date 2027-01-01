//! Erlang {packet, 4} big-endian length-prefixed stdio frame codec with strict 65,536-byte cap.

use std::io::{self, Read, Write};

pub const MAX_FRAME_BYTES: usize = 65_536;

pub fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} outside 1..={MAX_FRAME_BYTES}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "outbound frame exceeds MAX_FRAME_BYTES",
        ));
    }
    let len = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len)?;
    writer.write_all(payload)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrips_length_prefixed_frame() {
        let mut buf = Vec::new();
        let msg = br#"{"cmd":"ping","id":1}"#;
        write_frame(&mut buf, msg).unwrap();
        assert_eq!(&buf[..4], &(msg.len() as u32).to_be_bytes());
        let mut cur = Cursor::new(buf);
        let decoded = read_frame(&mut cur).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_frame(&mut cur).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized_and_zero_length_frames() {
        let mut zero = Cursor::new(0u32.to_be_bytes().to_vec());
        assert!(read_frame(&mut zero).is_err());

        let mut huge = Cursor::new((MAX_FRAME_BYTES as u32 + 1).to_be_bytes().to_vec());
        assert!(read_frame(&mut huge).is_err());
    }
}
