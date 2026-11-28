//! Proxmark3 "NG" frame format (see `include/pm3_cmd.h` in the proxmark3 repo).
//!
//! Host -> device (command):
//! ```text
//! u32 magic 'PM3a' | u16 len:15 + ng:1 | u16 cmd | data[len] | u16 crc
//! ```
//! Device -> host (response):
//! ```text
//! u32 magic 'PM3b' | u16 len:15 + ng:1 | i8 status | i8 reason | u16 cmd | data[len] | u16 crc
//! ```
//! All integers are little-endian. Over USB the CRC is normally replaced by
//! the postamble magic ('a3' / 'b3'); the device accepts either.

pub const CMD_MAGIC: u32 = 0x6133_4d50; // "PM3a"
pub const CMD_POSTAMBLE: u16 = 0x3361; // "a3"
pub const RESP_MAGIC: u32 = 0x6233_4d50; // "PM3b"
pub const RESP_POSTAMBLE: u16 = 0x3362; // "b3"

pub const CMD_PREAMBLE_LEN: usize = 8;
pub const RESP_PREAMBLE_LEN: usize = 10;
/// Conservative payload limit that every PM3 firmware accepts.
pub const MAX_DATA: usize = 512;

/// CRC-16/ISO-IEC-14443-3-A (poly 0x1021 reflected, init 0x6363).
pub fn crc16_a(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x6363;
    for &b in data {
        let mut ch = b ^ (crc as u8);
        ch ^= ch << 4;
        let ch = u16::from(ch);
        crc = (crc >> 8) ^ (ch << 8) ^ (ch << 3) ^ (ch >> 4);
    }
    crc
}

/// The frame CRC as the firmware stores it: `(lo << 8) | hi` in a
/// little-endian u16, i.e. the CRC-A high byte comes first on the wire.
fn frame_crc_bytes(covered: &[u8]) -> [u8; 2] {
    crc16_a(covered).to_be_bytes()
}

/// Build an NG command frame.
pub fn encode_command(cmd: u16, data: &[u8], with_crc: bool) -> Vec<u8> {
    assert!(data.len() <= MAX_DATA, "payload too large for a PM3 frame");
    let mut f = Vec::with_capacity(CMD_PREAMBLE_LEN + data.len() + 2);
    f.extend_from_slice(&CMD_MAGIC.to_le_bytes());
    let len_ng = (data.len() as u16) | 0x8000; // ng = true
    f.extend_from_slice(&len_ng.to_le_bytes());
    f.extend_from_slice(&cmd.to_le_bytes());
    f.extend_from_slice(data);
    if with_crc {
        let crc = frame_crc_bytes(&f);
        f.extend_from_slice(&crc);
    } else {
        f.extend_from_slice(&CMD_POSTAMBLE.to_le_bytes());
    }
    f
}

/// Parsed response preamble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RespHeader {
    pub len: usize,
    pub ng: bool,
    pub status: i8,
    pub reason: i8,
    pub cmd: u16,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("bad response magic {0:#010x} (very old firmware or not a Proxmark3?)")]
    BadMagic(u32),
    #[error("response frame CRC mismatch")]
    BadCrc,
}

pub fn parse_resp_header(p: &[u8; RESP_PREAMBLE_LEN]) -> Result<RespHeader, FrameError> {
    let magic = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    if magic != RESP_MAGIC {
        return Err(FrameError::BadMagic(magic));
    }
    let len_ng = u16::from_le_bytes([p[4], p[5]]);
    Ok(RespHeader {
        len: usize::from(len_ng & 0x7fff),
        ng: len_ng & 0x8000 != 0,
        status: p[6] as i8,
        reason: p[7] as i8,
        cmd: u16::from_le_bytes([p[8], p[9]]),
    })
}

/// Check the postamble: either the magic placeholder or a valid CRC over
/// preamble + data.
pub fn check_postamble(preamble: &[u8], data: &[u8], post: [u8; 2]) -> Result<(), FrameError> {
    if u16::from_le_bytes(post) == RESP_POSTAMBLE {
        return Ok(());
    }
    let mut covered = Vec::with_capacity(preamble.len() + data.len());
    covered.extend_from_slice(preamble);
    covered.extend_from_slice(data);
    if frame_crc_bytes(&covered) == post {
        Ok(())
    } else {
        Err(FrameError::BadCrc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_a_check_value() {
        // Catalogue check value for CRC-16/ISO-IEC-14443-3-A.
        assert_eq!(crc16_a(b"123456789"), 0xBF05);
        // Classic ISO 14443-3 example: REQA-less "50 00" (HLTA) -> 57 CD.
        assert_eq!(crc16_a(&[0x50, 0x00]).to_le_bytes(), [0x57, 0xCD]);
    }

    #[test]
    fn encode_ping() {
        let f = encode_command(0x0109, &[1, 2, 3], false);
        assert_eq!(
            f,
            [
                b'P', b'M', b'3', b'a', 0x03, 0x80, 0x09, 0x01, 1, 2, 3, b'a', b'3'
            ]
        );
    }

    #[test]
    fn crc_roundtrip() {
        let mut pre = [0u8; RESP_PREAMBLE_LEN];
        pre[..4].copy_from_slice(&RESP_MAGIC.to_le_bytes());
        pre[4..6].copy_from_slice(&(0x8002u16).to_le_bytes());
        pre[8..10].copy_from_slice(&0x0109u16.to_le_bytes());
        let data = [0xAA, 0xBB];
        let mut covered = pre.to_vec();
        covered.extend_from_slice(&data);
        let post = frame_crc_bytes(&covered);
        assert_eq!(check_postamble(&pre, &data, post), Ok(()));
        assert_eq!(
            check_postamble(&pre, &data, [post[0] ^ 1, post[1]]),
            Err(FrameError::BadCrc)
        );
        assert_eq!(check_postamble(&pre, &data, *b"b3"), Ok(()));
        let h = parse_resp_header(&pre).unwrap();
        assert_eq!((h.len, h.ng, h.cmd), (2, true, 0x0109));
    }
}
