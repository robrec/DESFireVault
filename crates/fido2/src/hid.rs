//! CTAP2 over USB HID (CTAPHID), Linux `/dev/hidraw*`, no libudev needed.
//!
//! FIDO devices are recognised by the FIDO Alliance usage page (0xF1D0) at
//! the start of their HID report descriptor. Packets are 64 bytes:
//! - init:         CID(4) CMD|0x80(1) BCNT(2) DATA(57)
//! - continuation: CID(4) SEQ(1) DATA(59)
//!
//! On Linux distributions with systemd, the logged-in user may open FIDO
//! hidraw devices (uaccess); no root needed.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::Error;
use crate::nfc::Ctap;

const PACKET: usize = 64;
const BROADCAST: [u8; 4] = [0xFF; 4];
const CMD_INIT: u8 = 0x86;
const CMD_CBOR: u8 = 0x90;
const CMD_KEEPALIVE: u8 = 0xBB;
const CMD_ERROR: u8 = 0xBF;

/// A FIDO HID device found on this machine.
#[derive(Debug, Clone)]
pub struct HidInfo {
    pub path: PathBuf,
    pub name: String,
}

/// All FIDO security keys attached via USB.
pub fn list() -> Vec<HidInfo> {
    let Ok(dir) = std::fs::read_dir("/sys/class/hidraw") else {
        return vec![];
    };
    let mut out = Vec::new();
    for e in dir.flatten() {
        let sys = e.path();
        let Ok(desc) = std::fs::read(sys.join("device/report_descriptor")) else {
            continue;
        };
        if !is_fido_descriptor(&desc) {
            continue;
        }
        let name = std::fs::read_to_string(sys.join("device/uevent"))
            .ok()
            .and_then(|u| {
                u.lines()
                    .find_map(|l| l.strip_prefix("HID_NAME=").map(str::to_string))
            })
            .unwrap_or_else(|| "FIDO device".into());
        out.push(HidInfo {
            path: Path::new("/dev").join(e.file_name()),
            name,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Usage Page (FIDO Alliance) = `06 D0 F1` appears in the descriptor.
fn is_fido_descriptor(d: &[u8]) -> bool {
    d.windows(3).any(|w| w == [0x06, 0xD0, 0xF1])
}

/// An open CTAPHID channel.
pub struct Hid {
    f: File,
    cid: [u8; 4],
    /// Called while the key waits for a touch (keep-alive "user presence needed").
    pub on_touch_needed: Option<Box<dyn FnMut()>>,
    touch_hinted: bool,
}

impl Hid {
    pub fn open(path: &Path) -> Result<Self, Error> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| Error::Usb(format!("opening {}: {e}", path.display())))?;
        let mut h = Self {
            f,
            cid: BROADCAST,
            on_touch_needed: None,
            touch_hinted: false,
        };
        h.init()?;
        Ok(h)
    }

    /// Open the first FIDO key found.
    pub fn open_first() -> Result<Self, Error> {
        let d = list().into_iter().next().ok_or(Error::NoUsbKey)?;
        Self::open(&d.path)
    }

    fn write_packet(&mut self, pkt: &[u8; PACKET]) -> Result<(), Error> {
        // hidraw expects the report ID (0) in front.
        let mut buf = [0u8; PACKET + 1];
        buf[1..].copy_from_slice(pkt);
        self.f
            .write_all(&buf)
            .map_err(|e| Error::Usb(e.to_string()))
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<[u8; PACKET], Error> {
        let mut pfd = libc::pollfd {
            fd: self.f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, ms) };
        if r == 0 {
            return Err(Error::Timeout);
        }
        if r < 0 {
            return Err(Error::Usb(std::io::Error::last_os_error().to_string()));
        }
        let mut buf = [0u8; PACKET];
        let n = self
            .f
            .read(&mut buf)
            .map_err(|e| Error::Usb(e.to_string()))?;
        if n < 7 {
            return Err(Error::Protocol("short HID packet"));
        }
        Ok(buf)
    }

    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<(), Error> {
        let mut pkt = [0u8; PACKET];
        pkt[..4].copy_from_slice(&self.cid);
        pkt[4] = cmd;
        pkt[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let first = data.len().min(PACKET - 7);
        pkt[7..7 + first].copy_from_slice(&data[..first]);
        self.write_packet(&pkt)?;
        for (seq, chunk) in data[first..].chunks(PACKET - 5).enumerate() {
            let mut pkt = [0u8; PACKET];
            pkt[..4].copy_from_slice(&self.cid);
            pkt[4] = seq as u8;
            pkt[5..5 + chunk.len()].copy_from_slice(chunk);
            self.write_packet(&pkt)?;
        }
        Ok(())
    }

    fn recv(&mut self, deadline: Instant) -> Result<(u8, Vec<u8>), Error> {
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            let p = self.read_packet(left)?;
            if p[..4] != self.cid || p[4] & 0x80 == 0 {
                continue; // other channel or stray continuation
            }
            let cmd = p[4];
            let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
            if cmd == CMD_KEEPALIVE {
                if p[7] == 2 && !self.touch_hinted {
                    self.touch_hinted = true;
                    if let Some(cb) = self.on_touch_needed.as_mut() {
                        cb();
                    }
                }
                continue;
            }
            let mut data = p[7..7 + len.min(PACKET - 7)].to_vec();
            let mut seq = 0u8;
            while data.len() < len {
                let left = deadline.saturating_duration_since(Instant::now());
                let c = self.read_packet(left)?;
                if c[..4] != self.cid || c[4] != seq {
                    return Err(Error::Protocol("CTAPHID continuation out of order"));
                }
                let take = (len - data.len()).min(PACKET - 5);
                data.extend_from_slice(&c[5..5 + take]);
                seq = seq.wrapping_add(1);
            }
            if cmd == CMD_ERROR {
                return Err(Error::Protocol("CTAPHID error from the key"));
            }
            return Ok((cmd, data));
        }
    }

    /// CTAPHID_INIT: get our own channel.
    fn init(&mut self) -> Result<(), Error> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).expect("OS RNG");
        self.cid = BROADCAST;
        self.send(CMD_INIT, &nonce)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let (cmd, d) = self.recv(deadline)?;
            if cmd == CMD_INIT && d.len() >= 12 && d[..8] == nonce {
                self.cid.copy_from_slice(&d[8..12]);
                return Ok(());
            }
        }
    }
}

impl Ctap for Hid {
    fn ctap(&mut self, cmd: u8, cbor: &[u8]) -> Result<Vec<u8>, Error> {
        let mut msg = Vec::with_capacity(1 + cbor.len());
        msg.push(cmd);
        msg.extend_from_slice(cbor);
        self.touch_hinted = false;
        self.send(CMD_CBOR, &msg)?;
        // Touch can take a while; YubiKeys time out after ~30 s themselves.
        let (rcmd, out) = self.recv(Instant::now() + Duration::from_secs(35))?;
        if rcmd != CMD_CBOR {
            return Err(Error::Protocol("unexpected CTAPHID answer"));
        }
        let Some((&status, body)) = out.split_first() else {
            return Err(Error::Protocol("empty CTAP response"));
        };
        if status != 0 {
            return Err(Error::Ctap(status));
        }
        Ok(body.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_fido_descriptor() {
        // Start of a YubiKey FIDO interface descriptor.
        assert!(is_fido_descriptor(&[
            0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01
        ]));
        assert!(!is_fido_descriptor(&[0x05, 0x01, 0x09, 0x06]));
    }
}
