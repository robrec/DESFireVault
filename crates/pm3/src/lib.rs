//! Minimal Proxmark3 driver over USB-CDC.
//!
//! We speak the device's NG frame protocol directly instead of driving the
//! `pm3` client. That way no key material ever ends up in a command line,
//! the pm3 history file or a log, and the binary stays small enough for the
//! Flipper One.
//!
//! The firmware only relays ISO 14443-4 blocks; all DESFire cryptography runs
//! on the host (in the `desfire` crate).

pub mod frame;

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use desfire::{Transport, TransportError};
use frame::{RESP_PREAMBLE_LEN, RespHeader};

// Command IDs from include/pm3_cmd.h
pub const CMD_DEBUG_PRINT_STRING: u16 = 0x0100;
pub const CMD_VERSION: u16 = 0x0107;
pub const CMD_PING: u16 = 0x0109;
pub const CMD_CAPABILITIES: u16 = 0x0112;
pub const CMD_ACK: u16 = 0x00ff;
pub const CMD_HF_ISO14443A_READER: u16 = 0x0385;
pub const CMD_HF_DROPFIELD: u16 = 0x0430;
pub const CMD_WTX: u16 = 0x0116;

// iso14a_command_t flags from include/mifare.h
pub const ISO14A_CONNECT: u32 = 1 << 0;
pub const ISO14A_NO_DISCONNECT: u32 = 1 << 1;
pub const ISO14A_APDU: u32 = 1 << 2;
pub const ISO14A_RAW: u32 = 1 << 3;
pub const ISO14A_APPEND_CRC: u32 = 1 << 5;
pub const ISO14A_CLEARTRACE: u32 = 1 << 17;

/// Capabilities struct version this driver was written against.
pub const CAPABILITIES_VERSION: u8 = 13;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("serial port: {0}")]
    Serial(#[from] serialport::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Frame(#[from] frame::FrameError),
    #[error("no answer from Proxmark3 within {0:?}")]
    Timeout(Duration),
    #[error("Proxmark3 reported status {status} for command {cmd:#06x}")]
    Status { cmd: u16, status: i8 },
    #[error(
        "firmware answered in the old (pre-NG) format; flash the firmware that matches \
         this client (pm3-flash-all)"
    )]
    OldFirmware,
    #[error("unexpected response: {0}")]
    Protocol(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// One response frame.
#[derive(Debug)]
pub struct Response {
    pub header: RespHeader,
    pub data: Vec<u8>,
}

/// What the card returned on anticollision/select (`iso14a_card_select_t`).
#[derive(Debug, Clone)]
pub struct CardInfo {
    pub uid: Vec<u8>,
    pub atqa: [u8; 2],
    pub sak: u8,
    pub ats: Vec<u8>,
}

/// An open Proxmark3.
pub struct Proxmark3 {
    port: Box<dyn serialport::SerialPort>,
    field_on: bool,
    /// Card's maximum frame size (FSC) from its ATS.
    fsc: usize,
}

/// FSCI (low nibble of ATS T0) to frame size in bytes, ISO 14443-4.
const FSC_TABLE: [usize; 9] = [16, 24, 32, 40, 48, 64, 96, 128, 256];

impl Proxmark3 {
    /// Open the device, e.g. `/dev/ttyACM0`, and check that it answers.
    pub fn open(path: &str) -> Result<Self> {
        let port = serialport::new(path, 115_200)
            .timeout(Duration::from_millis(100))
            .open()?;
        let mut pm3 = Self {
            port,
            field_on: false,
            fsc: 32,
        };
        pm3.drain();
        pm3.ping()?;
        Ok(pm3)
    }

    /// Discard anything still buffered from an earlier session.
    fn drain(&mut self) {
        let _ = self.port.clear(serialport::ClearBuffer::All);
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            match self.port.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => continue,
            }
        }
    }

    fn send(&mut self, cmd: u16, data: &[u8]) -> Result<()> {
        let f = frame::encode_command(cmd, data, false);
        self.port.write_all(&f)?;
        self.port.flush()?;
        Ok(())
    }

    fn read_exact_until(
        &mut self,
        buf: &mut [u8],
        deadline: Instant,
        total: Duration,
    ) -> Result<()> {
        let mut off = 0;
        while off < buf.len() {
            if Instant::now() > deadline {
                return Err(Error::Timeout(total));
            }
            match self.port.read(&mut buf[off..]) {
                Ok(0) => {}
                Ok(n) => off += n,
                Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn recv_frame(&mut self, deadline: Instant, total: Duration) -> Result<Response> {
        let mut pre = [0u8; RESP_PREAMBLE_LEN];
        self.read_exact_until(&mut pre, deadline, total)?;
        let header = frame::parse_resp_header(&pre)?;
        let mut data = vec![0u8; header.len];
        self.read_exact_until(&mut data, deadline, total)?;
        let mut post = [0u8; 2];
        self.read_exact_until(&mut post, deadline, total)?;
        frame::check_postamble(&pre, &data, post)?;
        Ok(Response { header, data })
    }

    /// Wait for the reply to `cmd`, skipping debug prints and keep-alives.
    fn recv_reply(&mut self, cmd: u16, timeout: Duration) -> Result<Response> {
        let mut deadline = Instant::now() + timeout;
        loop {
            let r = self.recv_frame(deadline, timeout)?;
            match r.header.cmd {
                c if c == cmd => return Ok(r),
                CMD_DEBUG_PRINT_STRING => continue,
                // Waiting-time extension: the device needs longer.
                CMD_WTX => {
                    deadline += Duration::from_millis(u64::from(le16(&r.data, 0).unwrap_or(0)));
                    continue;
                }
                CMD_ACK if !r.header.ng => return Err(Error::OldFirmware),
                other => {
                    return Err(Error::Protocol(format!(
                        "expected reply to {cmd:#06x}, got {other:#06x}"
                    )));
                }
            }
        }
    }

    /// Send a command and wait for its NG reply; non-success status is an error.
    pub fn call(&mut self, cmd: u16, data: &[u8], timeout: Duration) -> Result<Response> {
        self.send(cmd, data)?;
        let r = self.recv_reply(cmd, timeout)?;
        if r.header.status != 0 {
            return Err(Error::Status {
                cmd,
                status: r.header.status,
            });
        }
        Ok(r)
    }

    /// Echo test.
    pub fn ping(&mut self) -> Result<()> {
        let probe: Vec<u8> = (0u8..32).collect();
        let r = self.call(CMD_PING, &probe, Duration::from_secs(2))?;
        if r.data != probe {
            return Err(Error::Protocol("ping echo mismatch".into()));
        }
        Ok(())
    }

    /// Firmware version string as reported by `hw version`.
    pub fn version(&mut self) -> Result<String> {
        let r = self.call(CMD_VERSION, &[], Duration::from_secs(2))?;
        let n =
            le32(&r.data, 8).ok_or_else(|| Error::Protocol("short version reply".into()))? as usize;
        let s = r
            .data
            .get(12..12 + n)
            .ok_or_else(|| Error::Protocol("short version string".into()))?;
        let s = String::from_utf8_lossy(s);
        Ok(strip_ansi(s.trim_end_matches('\0')).trim_end().to_string())
    }

    /// Version byte of the firmware's `capabilities_t`.
    pub fn capabilities_version(&mut self) -> Result<u8> {
        let r = self.call(CMD_CAPABILITIES, &[], Duration::from_secs(2))?;
        r.data
            .first()
            .copied()
            .ok_or_else(|| Error::Protocol("empty capabilities reply".into()))
    }

    /// Send one `CMD_HF_ISO14443A_READER` (`iso14a_raw_cmd_t`) and return
    /// `(sel, data)` from the `iso14a_raw_resp_t` reply.
    fn iso14a(&mut self, flags: u32, data: &[u8], timeout: Duration) -> Result<(u8, Vec<u8>)> {
        let mut p = Vec::with_capacity(16 + data.len());
        p.extend_from_slice(&flags.to_le_bytes());
        p.extend_from_slice(&0u32.to_le_bytes()); // timeout (ETU), unused
        p.extend_from_slice(&0u32.to_le_bytes()); // wait_us, unused
        p.extend_from_slice(&(data.len() as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes()); // lenbits
        p.extend_from_slice(data);
        let r = self.call(CMD_HF_ISO14443A_READER, &p, timeout)?;
        let len =
            usize::from(le16(&r.data, 0).ok_or_else(|| Error::Protocol("short 14a reply".into()))?);
        let sel = r.data[2];
        let body = r
            .data
            .get(4..4 + len)
            .ok_or_else(|| Error::Protocol("14a reply length mismatch".into()))?
            .to_vec();
        Ok((sel, body))
    }

    /// Switch the field on, run anticollision, select the card and get its ATS.
    ///
    /// Anticollision is sensitive to card placement: a card at the edge of the
    /// field often yields bit errors (BCC mismatch, false collisions, garbage
    /// SAK). We therefore retry a few times and only accept a result that
    /// looks like a proper ISO 14443-4 card (SAK bit 0x20 and an ATS).
    pub fn connect(&mut self) -> std::result::Result<CardInfo, TransportError> {
        self.connect_attempts(6)
    }

    /// [`Proxmark3::connect`] with a given number of attempts (1 = a single
    /// anticollision; used by polling loops to keep the field off most of
    /// the time and the reader's current draw low).
    pub fn connect_attempts(
        &mut self,
        attempts: usize,
    ) -> std::result::Result<CardInfo, TransportError> {
        let attempts = attempts.max(1);
        let mut last = TransportError::NoCard;
        for _ in 0..attempts {
            match self.connect_once() {
                Ok(info) if info.sak & 0x20 != 0 && !info.ats.is_empty() => {
                    // ATS: TL T0 ...; FSCI is the low nibble of T0 (default 2 = 32 bytes).
                    let fsci = info.ats.get(1).map_or(2, |t0| usize::from(t0 & 0x0F));
                    self.fsc = FSC_TABLE.get(fsci).copied().unwrap_or(256);
                    return Ok(info);
                }
                Ok(_) => last = TransportError::NotIso14443_4,
                Err(e @ TransportError::Reader(_)) => return Err(e),
                Err(e) => last = e,
            }
            // Field off long enough for the card to reset, then try again.
            self.drop_field();
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(last)
    }

    fn connect_once(&mut self) -> std::result::Result<CardInfo, TransportError> {
        let (sel, body) = self
            .iso14a(
                ISO14A_CONNECT | ISO14A_NO_DISCONNECT | ISO14A_CLEARTRACE,
                &[],
                Duration::from_secs(2),
            )
            .map_err(reader_err)?;
        self.field_on = true;
        match sel {
            0 => {
                self.drop_field();
                return Err(TransportError::NoCard);
            }
            1 | 2 => {}
            _ => {
                self.drop_field();
                return Err(TransportError::NotIso14443_4);
            }
        }
        // iso14a_card_select_t: uid[10] uidlen atqa[2] sak ats_len ats[256]
        if body.len() < 15 {
            return Err(TransportError::Reader("short card select data".into()));
        }
        let uidlen = usize::from(body[10]).min(10);
        let mut info = CardInfo {
            uid: body[..uidlen].to_vec(),
            atqa: [body[11], body[12]],
            sak: body[13],
            ats: body
                .get(15..15 + usize::from(body[14]))
                .unwrap_or(&[])
                .to_vec(),
        };
        if sel == 2 {
            // Card selected but firmware did not fetch the ATS: send RATS.
            let (_, ats) = self
                .iso14a(
                    ISO14A_RAW | ISO14A_APPEND_CRC | ISO14A_NO_DISCONNECT,
                    &[0xE0, 0x80],
                    Duration::from_millis(1500),
                )
                .map_err(reader_err)?;
            if ats.is_empty() {
                self.drop_field();
                return Err(TransportError::NotIso14443_4);
            }
            info.ats = ats;
        }
        Ok(info)
    }

    /// Switch the RF field off (also ends the card session).
    pub fn drop_field(&mut self) {
        if self.field_on {
            // Best effort: no reply is expected for CMD_HF_DROPFIELD.
            let _ = self.send(CMD_HF_DROPFIELD, &[]);
            self.field_on = false;
        }
    }

    fn apdu_once(&mut self, data: &[u8]) -> std::result::Result<(u8, Vec<u8>), TransportError> {
        let (res, mut body) = self
            .iso14a(
                ISO14A_APDU | ISO14A_NO_DISCONNECT,
                data,
                Duration::from_millis(2500),
            )
            .map_err(reader_err)?;
        if body.is_empty() {
            return Err(TransportError::Timeout);
        }
        // The firmware returns the I-block payload plus its 2 CRC bytes.
        if body.len() < 2 {
            return Err(TransportError::Reader("APDU response too short".into()));
        }
        body.truncate(body.len() - 2);
        Ok((res, body))
    }
}

impl Transport for Proxmark3 {
    fn max_apdu_len(&self) -> usize {
        // One I-block: PCB + APDU + CRC16 must fit into FSC. Measured on a
        // DESFire EV3 (FSC 64): native commands are refused one byte before
        // that (61-byte APDU -> LENGTH_ERROR, 60 bytes ok), so keep 4 spare.
        self.fsc.saturating_sub(4).min(250)
    }

    fn reconnect(&mut self) -> std::result::Result<(), TransportError> {
        self.drop_field();
        std::thread::sleep(Duration::from_millis(100));
        self.connect().map(|_| ())
    }

    fn transceive(&mut self, apdu: &[u8]) -> std::result::Result<Vec<u8>, TransportError> {
        if !self.field_on {
            return Err(TransportError::Reader(
                "no card selected (call connect first)".into(),
            ));
        }
        if apdu.len() > 250 {
            return Err(TransportError::Reader(
                "APDU too long for a single I-block".into(),
            ));
        }
        let (mut pcb, mut out) = self.apdu_once(apdu)?;
        // ISO 14443-4 response chaining: PCB bit 4 set = more blocks follow.
        while pcb & 0x10 != 0 {
            let (p, more) = self.apdu_once(&[])?;
            out.extend_from_slice(&more);
            pcb = p;
        }
        if out.len() < 2 {
            return Err(TransportError::Reader(
                "APDU response without status word".into(),
            ));
        }
        Ok(out)
    }
}

impl Drop for Proxmark3 {
    fn drop(&mut self) {
        self.drop_field();
    }
}

fn reader_err(e: Error) -> TransportError {
    match e {
        Error::Timeout(_) => TransportError::Timeout,
        other => TransportError::Reader(other.to_string()),
    }
}

/// Remove ANSI colour sequences (`ESC [ ... m`) the firmware puts into its
/// version string.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // skip until the final byte of the CSI sequence (a letter)
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
