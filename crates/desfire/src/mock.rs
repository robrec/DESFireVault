//! A software DESFire EV2/EV3 card (subset) for tests and CI.
//!
//! Implements the card side of EV2 secure messaging and the commands used by
//! DESFireVault, with the behaviour observed on a real EV3:
//! - new applications have all-zero AES keys,
//! - deleted applications do not give their memory back,
//! - long responses come in additional frames,
//! - "access denied" while authenticated is AUTHENTICATION_ERROR (AE),
//! - backup files only change on CommitTransaction (all files together).
//!
//! It is a test double, not a security reference: it follows the protocol as
//! this crate understands it, so it catches framing and state bugs, while the
//! NXP test vectors and the hardware self-test check the cryptography.

use std::collections::BTreeMap;

use crate::commands::cmd;
use crate::crypto::{self, AesKey, TdesKey};
use crate::ev1::{self, Ev1Session};
use crate::ev2::{self, Session};
use crate::{Transport, TransportError};

const OK: u8 = 0x00;
const AF: u8 = 0xAF;
const INTEGRITY_ERROR: u8 = 0x1E;
const NO_SUCH_KEY: u8 = 0x40;
const LENGTH_ERROR: u8 = 0x7E;
const PERMISSION_DENIED: u8 = 0x9D;
const PARAMETER_ERROR: u8 = 0x9E;
const APPLICATION_NOT_FOUND: u8 = 0xA0;
const AUTHENTICATION_ERROR: u8 = 0xAE;
const BOUNDARY_ERROR: u8 = 0xBE;
const ILLEGAL_COMMAND: u8 = 0x1C;
const DUPLICATE_ERROR: u8 = 0xDE;
const OUT_OF_EEPROM: u8 = 0x0E;
const FILE_NOT_FOUND: u8 = 0xF0;

/// Payload bytes per response frame before the card switches to AF chaining.
const FRAME: usize = 59;
const FREE: u8 = 0xE;

#[derive(Clone)]
struct File {
    backup: bool,
    comm: u8,
    access: [u8; 2],
    data: Vec<u8>,
    pending: Option<Vec<u8>>,
}

impl File {
    fn read_key(&self) -> u8 {
        self.access[1] >> 4
    }
    fn write_key(&self) -> u8 {
        self.access[1] & 0x0F
    }
    fn rw_key(&self) -> u8 {
        self.access[0] >> 4
    }
}

struct App {
    key_settings: u8,
    keys: Vec<(AesKey, u8)>,
    files: BTreeMap<u8, File>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthKind {
    /// AuthenticateEV2First (0x71)
    Ev2,
    /// AuthenticateAES (0xAA)
    Ev1Aes,
    /// AuthenticateISO (0x1A), Triple DES
    Iso,
}

#[derive(Clone)]
enum AnyKey {
    Aes(AesKey),
    Tdes(TdesKey),
}

/// Pending second half of an authentication.
struct AuthPending {
    key_no: u8,
    kind: AuthKind,
    key: AnyKey,
    rnd_b: Vec<u8>,
    /// E(RndB): EV1/ISO CBC continues from it.
    e_rnd_b: Vec<u8>,
}

/// The card's side of a session.
enum CardSession {
    Ev2(Session),
    Ev1(Ev1Session),
}

impl CardSession {
    fn key_no(&self) -> u8 {
        match self {
            CardSession::Ev2(s) => s.key_no,
            CardSession::Ev1(s) => s.key_no,
        }
    }
}

/// The software card. Plug it in wherever a [`Transport`] is expected.
pub struct MockCard {
    apps: BTreeMap<u32, App>,
    selected: u32,
    session: Option<CardSession>,
    auth: Option<AuthPending>,
    /// Behave like a DESFire EV1: no AuthenticateEV2First, EV1 GetVersion.
    ev1: bool,
    /// PICC master key (factory: DES, all zero) and its version.
    picc_key: AnyKey,
    picc_key_version: u8,
    /// PICC key settings (factory 0x0F).
    pub picc_settings: u8,
    /// SetConfiguration random UID (irreversible on a real card).
    pub random_uid: bool,
    memory: u32,
    /// Remaining response frames of a chained answer.
    out_frames: Vec<Vec<u8>>,
    free: u32,
    /// Count of APDUs seen (for tests).
    pub apdus: usize,
    /// Fault injection: lose the field when APDU number `n` arrives (once).
    pub drop_at: Option<usize>,
    /// The field is lost until the reader reconnects.
    lost: bool,
    /// Fault injection: the card is taken away for good (every APDU and
    /// every reconnect fails until this is cleared).
    pub removed: bool,
}

impl Default for MockCard {
    fn default() -> Self {
        Self::new(8192)
    }
}

impl MockCard {
    pub fn new(memory: u32) -> Self {
        Self {
            apps: BTreeMap::new(),
            selected: 0,
            session: None,
            auth: None,
            ev1: false,
            picc_key: AnyKey::Tdes(TdesKey([0; 16])),
            picc_key_version: 0,
            picc_settings: 0x0F,
            random_uid: false,
            memory,
            out_frames: Vec::new(),
            free: memory,
            apdus: 0,
            drop_at: None,
            lost: false,
            removed: false,
        }
    }

    /// A software DESFire **EV1** (only EV1 secure messaging).
    pub fn new_ev1(memory: u32) -> Self {
        Self {
            ev1: true,
            ..Self::new(memory)
        }
    }

    /// Raw content of a file as the card holds it (for tests).
    pub fn file_bytes(&self, aid: u32, file: u8) -> Option<&[u8]> {
        self.apps
            .get(&aid)?
            .files
            .get(&file)
            .map(|f| f.data.as_slice())
    }

    /// Whether the PICC master key is an AES key now.
    pub fn picc_key_is_aes(&self) -> bool {
        matches!(self.picc_key, AnyKey::Aes(_))
    }

    pub fn has_app(&self, aid: u32) -> bool {
        self.apps.contains_key(&aid)
    }

    /// The card left the field: session gone, uncommitted writes discarded.
    fn power_loss(&mut self) {
        self.lost = true;
        self.reset_auth();
        self.out_frames.clear();
        for app in self.apps.values_mut() {
            for f in app.files.values_mut() {
                f.pending = None;
            }
        }
    }

    fn reset_auth(&mut self) {
        self.session = None;
        self.auth = None;
    }

    fn app(&mut self) -> Option<&mut App> {
        let sel = self.selected;
        self.apps.get_mut(&sel)
    }

    /// Run one native command; returns `(status, response payload)` with
    /// secure messaging applied.
    fn process(&mut self, ins: u8, data: &[u8]) -> (u8, Vec<u8>) {
        // Continuation of a chained response.
        if ins == AF && self.auth.is_none() {
            if self.out_frames.is_empty() {
                return (ILLEGAL_COMMAND, vec![]);
            }
            let f = self.out_frames.remove(0);
            let st = if self.out_frames.is_empty() { OK } else { AF };
            return (st, f);
        }
        self.out_frames.clear();

        match ins {
            cmd::SELECT_APPLICATION => {
                self.reset_auth();
                if data.len() != 3 {
                    return (LENGTH_ERROR, vec![]);
                }
                let aid = le24(data);
                if aid != 0 && !self.apps.contains_key(&aid) {
                    return (APPLICATION_NOT_FOUND, vec![]);
                }
                self.selected = aid;
                (OK, vec![])
            }
            0x71 if self.ev1 => (ILLEGAL_COMMAND, vec![]),
            0x71 => self.auth_first(data, AuthKind::Ev2),
            0xAA => self.auth_first(data, AuthKind::Ev1Aes),
            0x1A => self.auth_first(data, AuthKind::Iso),
            // Read_Sig answers status 0x90; this card has no NXP signature.
            0x3C => (0x90, vec![0u8; 56]),
            AF => self.auth_second(data),
            _ => self.secured(ins, data),
        }
    }

    fn auth_first(&mut self, data: &[u8], kind: AuthKind) -> (u8, Vec<u8>) {
        self.reset_auth();
        let Some(&key_no) = data.first() else {
            return (LENGTH_ERROR, vec![]);
        };
        let key = if self.selected == 0 {
            if key_no != 0 {
                return (NO_SUCH_KEY, vec![]);
            }
            self.picc_key.clone()
        } else {
            let Some(app) = self.app() else {
                return (PERMISSION_DENIED, vec![]);
            };
            let Some((key, _)) = app.keys.get(usize::from(key_no)) else {
                return (NO_SUCH_KEY, vec![]);
            };
            AnyKey::Aes(key.clone())
        };
        // The authentication command must fit the key type.
        let e = match (&key, kind) {
            (AnyKey::Tdes(k), AuthKind::Iso) => {
                let rnd_b: [u8; 8] = crypto::random();
                let e = ev1::SessionCipher::Tdes(k.clone()).cbc_encrypt(&[0; 8], &rnd_b);
                self.auth = Some(AuthPending {
                    key_no,
                    kind,
                    key: key.clone(),
                    rnd_b: rnd_b.to_vec(),
                    e_rnd_b: e.clone(),
                });
                e
            }
            (AnyKey::Aes(k), AuthKind::Ev2 | AuthKind::Ev1Aes) => {
                let rnd_b: [u8; 16] = crypto::random();
                let e = crypto::cbc_encrypt(k, &[0; 16], &rnd_b);
                self.auth = Some(AuthPending {
                    key_no,
                    kind,
                    key: key.clone(),
                    rnd_b: rnd_b.to_vec(),
                    e_rnd_b: e.clone(),
                });
                e
            }
            _ => return (AUTHENTICATION_ERROR, vec![]),
        };
        (AF, e)
    }

    fn auth_second(&mut self, data: &[u8]) -> (u8, Vec<u8>) {
        let Some(p) = self.auth.take() else {
            return (ILLEGAL_COMMAND, vec![]);
        };
        let rot = |x: &[u8]| -> Vec<u8> { [&x[1..], &x[..1]].concat() };
        match (&p.key, p.kind) {
            (AnyKey::Tdes(k), AuthKind::Iso) => {
                if data.len() != 16 {
                    return (LENGTH_ERROR, vec![]);
                }
                let c = ev1::SessionCipher::Tdes(k.clone());
                let dec = c.cbc_decrypt(&p.e_rnd_b, data);
                if !crypto::ct_eq(&dec[8..], &rot(&p.rnd_b)) {
                    return (AUTHENTICATION_ERROR, vec![]);
                }
                let rnd_a: [u8; 8] = dec[..8].try_into().unwrap();
                let rnd_b: [u8; 8] = p.rnd_b[..8].try_into().unwrap();
                let out = c.cbc_encrypt(&data[8..16], &rot(&rnd_a));
                let sk = ev1::session_key_tdes(&rnd_a, &rnd_b, k.is_single_des());
                self.session = Some(CardSession::Ev1(Ev1Session::new_tdes(sk, p.key_no)));
                (OK, out)
            }
            (AnyKey::Aes(key), kind) => {
                if data.len() != 32 {
                    return (LENGTH_ERROR, vec![]);
                }
                let rnd_b: [u8; 16] = p.rnd_b[..16].try_into().unwrap();
                let iv: [u8; 16] = if kind == AuthKind::Ev1Aes {
                    p.e_rnd_b[..16].try_into().unwrap()
                } else {
                    [0; 16]
                };
                let dec = crypto::cbc_decrypt(key, &iv, data);
                let rnd_a: [u8; 16] = dec[..16].try_into().unwrap();
                if !crypto::ct_eq(&dec[16..], &ev2::rotl1(&rnd_b)) {
                    return (AUTHENTICATION_ERROR, vec![]);
                }
                if kind == AuthKind::Ev1Aes {
                    let iv: [u8; 16] = data[16..32].try_into().unwrap();
                    let out = crypto::cbc_encrypt(key, &iv, &ev2::rotl1(&rnd_a));
                    self.session = Some(CardSession::Ev1(Ev1Session::new(
                        ev1::session_key(&rnd_a, &rnd_b),
                        p.key_no,
                    )));
                    return (OK, out);
                }
                let ti: [u8; 4] = crypto::random();
                let mut msg = Vec::with_capacity(32);
                msg.extend_from_slice(&ti);
                msg.extend_from_slice(&ev2::rotl1(&rnd_a));
                msg.extend_from_slice(&[0u8; 12]); // PDcap2 || PCDcap2
                let (enc, mac) = ev2::session_keys(key, &rnd_a, &rnd_b);
                self.session = Some(CardSession::Ev2(Session::new(enc, mac, ti, p.key_no)));
                (OK, crypto::cbc_encrypt(key, &[0; 16], &msg))
            }
            _ => (AUTHENTICATION_ERROR, vec![]),
        }
    }

    /// EV1 secure messaging, card side.
    fn secured_ev1(&mut self, ins: u8, data: &[u8]) -> (u8, Vec<u8>) {
        let mode = self.command_mode(ins, data);
        let enc_request = matches!(mode, Mode::Full { hdr } if data.len() > hdr);
        let Some(CardSession::Ev1(s)) = self.session.as_mut() else {
            unreachable!()
        };
        let plain: Vec<u8> = if let (true, Mode::Full { hdr }) = (enc_request, mode) {
            let enc = &data[hdr..];
            if enc.len() % s.block() != 0 {
                self.reset_auth();
                return (LENGTH_ERROR, vec![]);
            }
            let p = s.decrypt(enc);
            let auth = s.key_no;
            let crc_ok = |covered: &[u8], at: &[u8]| crypto::crc32(covered).to_le_bytes() == at;
            match ins {
                cmd::CHANGE_KEY => {
                    let key_no = data[0];
                    let mut covered = vec![ins, key_no];
                    covered.extend_from_slice(&p[..17]);
                    if !crc_ok(&covered, &p[17..21]) {
                        self.reset_auth();
                        return (INTEGRITY_ERROR, vec![]);
                    }
                    let mut v = vec![key_no];
                    v.extend_from_slice(&p[..17]);
                    if key_no & 0x3F != auth {
                        v.extend_from_slice(&p[21..25]); // CRC32(new key), checked in execute
                    }
                    v
                }
                cmd::WRITE_DATA => {
                    let len = le24(&data[4..7]) as usize;
                    let covered = [&[ins][..], &data[..hdr], &p[..len.min(p.len())]].concat();
                    if len + 4 > p.len() || !crc_ok(&covered, &p[len..len + 4]) {
                        self.reset_auth();
                        return (INTEGRITY_ERROR, vec![]);
                    }
                    [&data[..hdr], &p[..len]].concat()
                }
                // One data byte: ChangeKeySettings, SetConfiguration.
                0x54 | 0x5C => {
                    let covered = [&[ins][..], &data[..hdr], &p[..1]].concat();
                    if p.len() < 5 || !crc_ok(&covered, &p[1..5]) {
                        self.reset_auth();
                        return (INTEGRITY_ERROR, vec![]);
                    }
                    [&data[..hdr], &p[..1]].concat()
                }
                _ => {
                    self.reset_auth();
                    return (ILLEGAL_COMMAND, vec![]);
                }
            }
        } else {
            let with_mac = matches!(mode, Mode::Mac) && ev1::transmits_mac(ins);
            if with_mac && data.len() < 8 {
                self.reset_auth();
                return (LENGTH_ERROR, vec![]);
            }
            let (body, mac) = if with_mac {
                data.split_at(data.len() - 8)
            } else {
                (data, &[][..])
            };
            let m = s.cmac(&[&[ins][..], body].concat());
            if with_mac && !crypto::ct_eq(&m[..8], mac) {
                self.reset_auth();
                return (INTEGRITY_ERROR, vec![]);
            }
            body.to_vec()
        };

        let (st, resp, _resp_mode, ends) = self.execute(ins, &plain, true);
        if st != OK {
            self.reset_auth();
            return (st, vec![]);
        }
        if ends {
            self.session = None;
            return (OK, vec![]);
        }
        let Some(CardSession::Ev1(s)) = self.session.as_mut() else {
            unreachable!()
        };
        let out = if matches!(mode, Mode::Full { .. }) && !enc_request && !resp.is_empty() {
            // data ‖ CRC32(data ‖ status) ‖ zeros, encrypted
            let mut v = resp.clone();
            v.extend_from_slice(&crypto::crc32(&[resp.as_slice(), &[OK]].concat()).to_le_bytes());
            while v.len() % s.block() != 0 {
                v.push(0);
            }
            s.encrypt(&v)
        } else {
            let m = s.cmac(&[resp.as_slice(), &[OK]].concat());
            [resp.as_slice(), &m[..8]].concat()
        };
        (OK, out)
    }

    /// Commands that go through secure messaging when a session is active.
    fn secured(&mut self, ins: u8, data: &[u8]) -> (u8, Vec<u8>) {
        if matches!(self.session, Some(CardSession::Ev1(_))) {
            return self.secured_ev1(ins, data);
        }
        let authenticated = self.session.is_some();
        let mode = self.command_mode(ins, data);

        // Unwrap the command.
        let plain: Vec<u8> = if let Some(CardSession::Ev2(s)) = &self.session {
            match mode {
                Mode::Plain => data.to_vec(),
                Mode::Mac | Mode::Full { .. } => {
                    if data.len() < 8 {
                        self.reset_auth();
                        return (LENGTH_ERROR, vec![]);
                    }
                    let (body, mac) = data.split_at(data.len() - 8);
                    if !crypto::ct_eq(&s.mac(ins, body), mac) {
                        self.reset_auth();
                        return (INTEGRITY_ERROR, vec![]);
                    }
                    if let Mode::Full { hdr } = mode {
                        if body.len() > hdr {
                            let iv = s.iv(true);
                            let dec = crypto::cbc_decrypt(&s.enc, &iv, &body[hdr..]);
                            let Some(p) = crypto::unpad(&dec) else {
                                self.reset_auth();
                                return (INTEGRITY_ERROR, vec![]);
                            };
                            let mut v = body[..hdr].to_vec();
                            v.extend_from_slice(p);
                            v
                        } else {
                            body.to_vec()
                        }
                    } else {
                        body.to_vec()
                    }
                }
            }
        } else {
            data.to_vec()
        };

        let (st, resp, resp_mode, ends) = self.execute(ins, &plain, authenticated);
        if st != OK {
            self.reset_auth();
            return (st, vec![]);
        }

        // Wrap the response.
        let Some(CardSession::Ev2(s)) = self.session.as_mut() else {
            return (OK, resp);
        };
        s.ctr = s.ctr.wrapping_add(1);
        if ends {
            self.session = None;
            return (OK, vec![]);
        }
        let Some(CardSession::Ev2(s)) = self.session.as_ref() else {
            unreachable!()
        };
        let out = match resp_mode {
            Mode::Plain => resp,
            Mode::Mac => {
                let mut r = resp;
                let m = s.mac(OK, &r);
                r.extend_from_slice(&m);
                r
            }
            Mode::Full { .. } => {
                let mut r = if resp.is_empty() {
                    vec![]
                } else {
                    crypto::cbc_encrypt(&s.enc, &s.iv(false), &crypto::pad(&resp))
                };
                let m = s.mac(OK, &r);
                r.extend_from_slice(&m);
                r
            }
        };
        (OK, out)
    }

    /// Communication mode of a command (as the card sees it).
    fn command_mode(&self, ins: u8, data: &[u8]) -> Mode {
        match ins {
            cmd::CHANGE_KEY => Mode::Full { hdr: 1 },
            0x54 | 0x51 => Mode::Full { hdr: 0 }, // ChangeKeySettings, GetCardUID
            0x5C => Mode::Full { hdr: 1 },        // SetConfiguration
            cmd::READ_DATA | cmd::WRITE_DATA => {
                let comm = self.file_for(data).map_or(0, |f| f.comm);
                let free = self.file_for(data).is_some_and(|f| {
                    if ins == cmd::READ_DATA {
                        f.read_key() == FREE || f.rw_key() == FREE
                    } else {
                        f.write_key() == FREE || f.rw_key() == FREE
                    }
                });
                if free {
                    Mode::Plain
                } else {
                    match comm {
                        0x01 => Mode::Mac,
                        0x03 => Mode::Full { hdr: 7 },
                        _ => Mode::Plain,
                    }
                }
            }
            _ => Mode::Mac,
        }
    }

    fn file_for(&self, data: &[u8]) -> Option<&File> {
        self.apps.get(&self.selected)?.files.get(data.first()?)
    }

    fn may(&self, key: u8) -> bool {
        key == FREE || self.session.as_ref().is_some_and(|s| s.key_no() == key)
    }

    /// Execute a decoded command. Returns status, response, the response's
    /// protection and whether the session ends.
    fn execute(&mut self, ins: u8, d: &[u8], authenticated: bool) -> (u8, Vec<u8>, Mode, bool) {
        let mac = Mode::Mac;
        let fail = |st| (st, vec![], Mode::Plain, false);
        let auth_key = self.session.as_ref().map(CardSession::key_no);
        // A session established at card level is a PICC master key session.
        let picc_session = self.selected == 0 && auth_key == Some(0);
        let ev1_card = self.ev1;
        match ins {
            0x60 => {
                let (hw, sw) = if ev1_card { (0x01, 0x01) } else { (0x33, 0x03) };
                let mut v = vec![0x04, 1, 1, hw, 0, 0x1A, 5, 0x04, 1, 1, sw, 0, 0x1A, 5];
                v.extend_from_slice(&[
                    0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 1, 2, 3, 4, 5, 0x28, 0x23,
                ]);
                (OK, v, mac, false)
            }
            cmd::GET_APPLICATION_IDS => {
                if self.selected != 0 {
                    return fail(PERMISSION_DENIED);
                }
                if self.picc_settings & 0x02 == 0 && !picc_session {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                let mut r = vec![];
                for aid in self.apps.keys() {
                    r.extend_from_slice(&aid.to_le_bytes()[..3]);
                }
                (OK, r, mac, false)
            }
            cmd::GET_FREE_MEMORY => (OK, self.free.to_le_bytes()[..3].to_vec(), mac, false),
            cmd::CREATE_APPLICATION => {
                if self.selected != 0 || d.len() < 5 {
                    return fail(PARAMETER_ERROR);
                }
                if self.picc_settings & 0x04 == 0 && !picc_session {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                let aid = le24(d);
                if self.apps.contains_key(&aid) {
                    return fail(DUPLICATE_ERROR);
                }
                let n = usize::from(d[4] & 0x0F);
                let cost = 64 + 32 * n as u32;
                if cost > self.free {
                    return fail(OUT_OF_EEPROM);
                }
                self.free -= cost;
                let keys = (0..n).map(|_| (AesKey([0; 16]), 0u8)).collect();
                self.apps.insert(
                    aid,
                    App {
                        key_settings: d[3],
                        keys,
                        files: BTreeMap::new(),
                    },
                );
                (OK, vec![], mac, false)
            }
            cmd::DELETE_APPLICATION => {
                let aid = le24(d);
                let allowed = self.selected == aid && auth_key == Some(0);
                if !allowed {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                // Memory is NOT returned (real card behaviour).
                self.apps.remove(&aid);
                self.selected = 0;
                (OK, vec![], mac, true)
            }
            cmd::GET_KEY_SETTINGS if self.selected == 0 => {
                if self.picc_settings & 0x02 == 0 && !picc_session {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                let kt = if matches!(self.picc_key, AnyKey::Aes(_)) {
                    0x80
                } else {
                    0x00
                };
                (OK, vec![self.picc_settings, kt | 0x01], mac, false)
            }
            // --- card level (needs a session with the PICC master key) ---
            cmd::CHANGE_KEY if self.selected == 0 => {
                if !picc_session {
                    return fail(PERMISSION_DENIED);
                }
                if self.picc_settings & 0x01 == 0 {
                    return fail(PERMISSION_DENIED);
                }
                // key no 0 with the new key type in bits 7-6; the authenticated key itself.
                if d.len() != 18 || d[0] & 0x3F != 0 {
                    return fail(LENGTH_ERROR);
                }
                let new: [u8; 16] = d[1..17].try_into().unwrap();
                self.picc_key = if d[0] & 0xC0 == 0x80 {
                    AnyKey::Aes(AesKey(new))
                } else {
                    AnyKey::Tdes(TdesKey(new))
                };
                self.picc_key_version = d[17];
                (OK, vec![], Mode::Plain, true)
            }
            0x54 => {
                if self.selected != 0 || !picc_session {
                    return fail(PERMISSION_DENIED);
                }
                if self.picc_settings & 0x08 == 0 {
                    return fail(PERMISSION_DENIED);
                }
                self.picc_settings = d[0] & 0x0F;
                (OK, vec![], mac, false)
            }
            0x5C => {
                if self.selected != 0 || !picc_session || d.len() < 2 {
                    return fail(PERMISSION_DENIED);
                }
                if d[0] == 0x00 && d[1] & 0x02 != 0 {
                    self.random_uid = true;
                }
                (OK, vec![], mac, false)
            }
            0x51 => {
                if !authenticated {
                    return fail(PERMISSION_DENIED);
                }
                (
                    OK,
                    vec![0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                    Mode::Full { hdr: 0 },
                    false,
                )
            }
            0xFC => {
                if self.selected != 0 || !picc_session {
                    return fail(PERMISSION_DENIED);
                }
                self.apps.clear();
                self.free = self.memory;
                (OK, vec![], mac, false)
            }
            cmd::GET_KEY_SETTINGS => {
                let Some(app) = self.app() else {
                    return fail(PERMISSION_DENIED);
                };
                let r = vec![app.key_settings, 0x80 | app.keys.len() as u8];
                (OK, r, mac, false)
            }
            cmd::GET_KEY_VERSION => {
                let Some(app) = self.app() else {
                    return fail(PERMISSION_DENIED);
                };
                match app.keys.get(usize::from(*d.first().unwrap_or(&0xFF))) {
                    Some((_, v)) => (OK, vec![*v], mac, false),
                    None => fail(NO_SUCH_KEY),
                }
            }
            cmd::CHANGE_KEY => {
                let Some(auth) = auth_key else {
                    return fail(PERMISSION_DENIED);
                };
                let key_no = d[0];
                // key settings 0x0_: changing keys needs the master key, key 0 itself needs key 0.
                if auth != 0 {
                    return fail(AUTHENTICATION_ERROR);
                }
                let app = self.app().unwrap();
                let Some(slot) = app.keys.get_mut(usize::from(key_no)) else {
                    return fail(NO_SUCH_KEY);
                };
                if key_no == auth {
                    if d.len() != 18 {
                        return fail(LENGTH_ERROR);
                    }
                    slot.0 = AesKey(d[1..17].try_into().unwrap());
                    slot.1 = d[17];
                    (OK, vec![], Mode::Plain, true)
                } else {
                    if d.len() != 22 {
                        return fail(LENGTH_ERROR);
                    }
                    let mut new = [0u8; 16];
                    for i in 0..16 {
                        new[i] = d[1 + i] ^ slot.0.0[i];
                    }
                    let crc = u32::from_le_bytes(d[18..22].try_into().unwrap());
                    if crc != crypto::crc32(&new) {
                        return fail(INTEGRITY_ERROR);
                    }
                    *slot = (AesKey(new), d[17]);
                    (OK, vec![], mac, false)
                }
            }
            cmd::GET_FILE_IDS => {
                let Some(app) = self.app() else {
                    return fail(PERMISSION_DENIED);
                };
                (OK, app.files.keys().copied().collect(), mac, false)
            }
            cmd::GET_FILE_SETTINGS => {
                let Some(app) = self.app() else {
                    return fail(PERMISSION_DENIED);
                };
                let Some(f) = app.files.get(d.first().unwrap_or(&0xFF)) else {
                    return fail(FILE_NOT_FOUND);
                };
                let mut r = vec![
                    if f.backup { 1 } else { 0 },
                    f.comm,
                    f.access[0],
                    f.access[1],
                ];
                r.extend_from_slice(&(f.data.len() as u32).to_le_bytes()[..3]);
                (OK, r, mac, false)
            }
            cmd::CREATE_STD_DATA_FILE | cmd::CREATE_BACKUP_DATA_FILE => {
                if auth_key != Some(0) {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                if d.len() < 7 {
                    return fail(LENGTH_ERROR);
                }
                let backup = ins == cmd::CREATE_BACKUP_DATA_FILE;
                let size = le24(&d[4..]) as usize;
                let alloc = size.div_ceil(32) as u32 * 32 * if backup { 2 } else { 1 };
                if alloc > self.free {
                    return fail(OUT_OF_EEPROM);
                }
                let app = self.app().unwrap();
                if app.files.contains_key(&d[0]) {
                    return fail(DUPLICATE_ERROR);
                }
                app.files.insert(
                    d[0],
                    File {
                        backup,
                        comm: d[1] & 3,
                        access: [d[2], d[3]],
                        data: vec![0; size],
                        pending: None,
                    },
                );
                self.free -= alloc;
                (OK, vec![], mac, false)
            }
            cmd::READ_DATA => {
                let Some(f) = self.file_for(d).cloned() else {
                    return fail(FILE_NOT_FOUND);
                };
                if !(self.may(f.read_key()) || self.may(f.rw_key())) {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                let off = le24(&d[1..]) as usize;
                let mut len = le24(&d[4..]) as usize;
                if len == 0 {
                    len = f.data.len().saturating_sub(off);
                }
                if off + len > f.data.len() {
                    return fail(BOUNDARY_ERROR);
                }
                let resp_mode = self.command_mode(ins, d);
                (OK, f.data[off..off + len].to_vec(), resp_mode, false)
            }
            cmd::WRITE_DATA => {
                let Some(f) = self.file_for(d).cloned() else {
                    return fail(FILE_NOT_FOUND);
                };
                if !(self.may(f.write_key()) || self.may(f.rw_key())) {
                    return fail(if authenticated {
                        AUTHENTICATION_ERROR
                    } else {
                        PERMISSION_DENIED
                    });
                }
                let off = le24(&d[1..]) as usize;
                let len = le24(&d[4..]) as usize;
                if d.len() != 7 + len || off + len > f.data.len() {
                    return fail(BOUNDARY_ERROR);
                }
                let resp_mode = match self.command_mode(ins, d) {
                    Mode::Full { .. } => Mode::Mac, // write responses carry only a MAC
                    m => m,
                };
                let file = self.app().unwrap().files.get_mut(&d[0]).unwrap();
                let target = if file.backup {
                    file.pending.get_or_insert_with(|| file.data.clone())
                } else {
                    &mut file.data
                };
                target[off..off + len].copy_from_slice(&d[7..]);
                (OK, vec![], resp_mode, false)
            }
            cmd::COMMIT_TRANSACTION | cmd::ABORT_TRANSACTION => {
                let commit = ins == cmd::COMMIT_TRANSACTION;
                let Some(app) = self.app() else {
                    return fail(PERMISSION_DENIED);
                };
                for f in app.files.values_mut() {
                    if let Some(p) = f.pending.take() {
                        if commit {
                            f.data = p;
                        }
                    }
                }
                (OK, vec![], mac, false)
            }
            _ => fail(ILLEGAL_COMMAND),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Mode {
    Plain,
    Mac,
    Full { hdr: usize },
}

fn le24(b: &[u8]) -> u32 {
    u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16)
}

impl Transport for MockCard {
    fn reconnect(&mut self) -> Result<(), TransportError> {
        if self.removed {
            return Err(TransportError::Timeout);
        }
        self.lost = false;
        self.reset_auth();
        self.out_frames.clear();
        self.selected = 0;
        Ok(())
    }

    fn transceive(&mut self, apdu: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.apdus += 1;
        if self.drop_at == Some(self.apdus) {
            self.drop_at = None;
            self.power_loss();
        }
        if self.lost || self.removed {
            return Err(TransportError::Timeout);
        }
        if apdu.len() > self.max_apdu_len() {
            return Err(TransportError::Reader(
                "APDU longer than card frame size".into(),
            ));
        }
        if apdu.len() < 5 || apdu[0] != 0x90 {
            return Ok(vec![0x6E, 0x00]); // class not supported
        }
        let ins = apdu[1];
        let data: &[u8] = if apdu.len() > 5 {
            let lc = usize::from(apdu[4]);
            if apdu.len() != 5 + lc + 1 {
                return Ok(vec![0x67, 0x00]);
            }
            &apdu[5..5 + lc]
        } else {
            &[]
        };
        let (mut st, mut resp) = self.process(ins, data);
        // Split long answers into additional frames.
        if st == OK && resp.len() > FRAME {
            let rest = resp.split_off(FRAME);
            self.out_frames = rest.chunks(FRAME).map(<[u8]>::to_vec).collect();
            st = AF;
        }
        resp.extend_from_slice(&[0x91, st]);
        Ok(resp)
    }

    fn max_apdu_len(&self) -> usize {
        60 // like the EV3: FSC 64, native commands one byte short of it
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AccessRights, Aid, CommMode, Desfire, Error};

    const AID: Aid = Aid(0xF0DF7E);

    /// The same sequence as the hardware self-test, against the mock card.
    #[test]
    fn full_flow_against_mock() {
        full_flow(MockCard::new(8192), crate::SecureChannel::Ev2);
    }

    #[test]
    fn full_flow_against_ev1_mock() {
        full_flow(MockCard::new_ev1(8192), crate::SecureChannel::Ev1);
    }

    fn full_flow(card: MockCard, want: crate::SecureChannel) {
        let mut d = Desfire::new(card);
        let zero = AesKey([0; 16]);

        d.select_application(Aid::PICC).unwrap();
        assert!(d.get_application_ids().unwrap().is_empty());
        d.create_application(AID, 0x0B, 3).unwrap();
        d.select_application(AID).unwrap();
        assert_eq!(d.authenticate(0, &zero).unwrap(), want);
        assert_eq!(d.get_key_settings().unwrap(), (0x0B, 0x83));

        let acc = AccessRights {
            read: 1,
            write: 2,
            read_write: 0,
            change: 0,
        };
        d.create_backup_data_file(1, CommMode::Full, acc, 300)
            .unwrap();

        // Long data: several WriteData chunks, several response frames.
        let data: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
        d.write_data(1, 0, &data, CommMode::Full).unwrap();
        d.commit_transaction().unwrap();
        assert_eq!(d.read_data(1, 0, 0, CommMode::Full).unwrap(), data);

        // Abort keeps the old content.
        d.write_data(1, 0, &[0xFF; 10], CommMode::Full).unwrap();
        d.abort_transaction().unwrap();
        assert_eq!(d.read_data(1, 0, 10, CommMode::Full).unwrap(), data[..10]);

        // Key changes and access rights.
        let k1 = AesKey(crypto::random());
        let k2 = AesKey(crypto::random());
        d.change_key(1, &k1, 1, Some(&zero)).unwrap();
        d.change_key(2, &k2, 1, Some(&zero)).unwrap();
        d.authenticate(1, &k1).unwrap();
        assert_eq!(d.read_data(1, 0, 4, CommMode::Full).unwrap(), data[..4]);
        assert!(matches!(
            d.write_data(1, 0, &[1], CommMode::Full),
            Err(Error::Status { sw2: 0xAE, .. })
        ));
        d.select_application(AID).unwrap();
        assert!(matches!(
            d.authenticate(2, &zero),
            Err(Error::Status { sw2: 0xAE, .. })
        ));

        // Change key 0 (session ends), delete with the new key.
        d.select_application(AID).unwrap();
        d.authenticate(0, &zero).unwrap();
        let k0 = AesKey(crypto::random());
        d.change_key(0, &k0, 1, None).unwrap();
        assert_eq!(d.authenticated_key(), None);
        d.select_application(AID).unwrap();
        d.authenticate(0, &k0).unwrap();
        d.delete_application(AID).unwrap();
        d.select_application(Aid::PICC).unwrap();
        assert!(d.get_application_ids().unwrap().is_empty());
        // Memory is not reclaimed, as on the real card.
        assert!(d.free_memory().unwrap() < 8192);
    }

    #[test]
    fn tampered_mac_is_rejected_by_card() {
        let mut card = MockCard::new(8192);
        let zero = AesKey([0; 16]);
        {
            let mut d = Desfire::new(&mut card);
            d.create_application(AID, 0x0B, 1).unwrap();
            d.select_application(AID).unwrap();
            d.authenticate_ev2_first(0, &zero).unwrap();
        }
        // A forged MACed GetKeySettings must fail with INTEGRITY_ERROR.
        let r = card
            .transceive(&[0x90, 0x45, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(r, vec![0x91, INTEGRITY_ERROR]);
    }
}
