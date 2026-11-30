//! MIFARE DESFire protocol over an abstract ISO 14443-4 transport.
//!
//! This crate knows nothing about Proxmark3, PC/SC or USB. Anything that can
//! send an ISO 7816-4 APDU to a card and return the answer implements
//! [`Transport`]; everything DESFire-specific is built on top of that.
//!
//! (Python analogy: `Transport` is an abstract base class with a single
//! method `transceive(apdu: bytes) -> bytes`.)

pub mod commands;
pub mod crypto;
pub mod ev1;
pub mod ev2;
#[cfg(any(test, feature = "mock"))]
pub mod mock;
pub mod picc;
pub mod version;

pub use commands::{AccessRights, Aid, FileSettings};
pub use crypto::AesKey;
pub use ev2::CommMode;

pub use version::{CardVersion, Feature};

use ev1::Ev1Session;
use ev2::Session;

/// Errors a transport (reader driver) can report.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("no card in the field")]
    NoCard,
    #[error("card does not speak ISO 14443-4")]
    NotIso14443_4,
    #[error("reader did not answer in time")]
    Timeout,
    #[error("reader error: {0}")]
    Reader(String),
}

/// Something that can exchange APDUs with an ISO 14443-4 card.
pub trait Transport {
    /// Send one command APDU and return the full response, *including* the
    /// two status bytes SW1 SW2 at the end.
    fn transceive(&mut self, apdu: &[u8]) -> std::result::Result<Vec<u8>, TransportError>;

    /// Longest command APDU the card accepts in one ISO 14443-4 block
    /// (FSC from the ATS minus framing). Default: FSC 64.
    fn max_apdu_len(&self) -> usize {
        60
    }

    /// Re-establish the card session after the field was lost: switch the
    /// field off and on, select the card again. Needed to recover from a
    /// card that was briefly moved away from the reader.
    fn reconnect(&mut self) -> std::result::Result<(), TransportError> {
        Err(TransportError::Reader(
            "reconnect not supported by this reader".into(),
        ))
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn transceive(&mut self, apdu: &[u8]) -> std::result::Result<Vec<u8>, TransportError> {
        (**self).transceive(apdu)
    }
    fn max_apdu_len(&self) -> usize {
        (**self).max_apdu_len()
    }
    fn reconnect(&mut self) -> std::result::Result<(), TransportError> {
        (**self).reconnect()
    }
}

/// Errors on the DESFire protocol level.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("card answered with status {sw1:02X}{sw2:02X} ({})", status_name(*.sw2))]
    Status { sw1: u8, sw2: u8 },
    #[error("malformed response from card: {0}")]
    Malformed(&'static str),
    #[error("response MAC is wrong (data tampered with or session out of sync)")]
    BadMac,
    #[error("authentication failed: {0}")]
    Auth(&'static str),
    #[error("this operation needs an authenticated session")]
    NotAuthenticated,
    #[error("invalid argument: {0}")]
    InvalidArgument(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// DESFire status codes (SW2 when SW1 = 0x91).
pub mod status {
    pub const OPERATION_OK: u8 = 0x00;
    pub const ADDITIONAL_FRAME: u8 = 0xAF;
}

impl Error {
    /// A radio glitch rather than an answer: the reader lost the card for a
    /// moment, or a command reached the card out of order (it answers
    /// ILLEGAL_COMMAND_CODE, e.g. a continuation frame after the card was
    /// reset, or COMMAND_ABORTED / LENGTH_ERROR for a broken frame). Worth
    /// a reconnect and a second try. Not included: AUTHENTICATION_ERROR,
    /// which may mean a wrong key - retrying that only counts as more
    /// failed attempts.
    pub fn is_glitch(&self) -> bool {
        matches!(
            self,
            Error::Transport(_)
                | Error::Malformed(_)
                | Error::Status {
                    sw2: 0x1C | 0x7E | 0xCA,
                    ..
                }
        )
    }
}

/// Human-readable name for a DESFire status byte.
pub fn status_name(sw2: u8) -> &'static str {
    match sw2 {
        0x00 => "OPERATION_OK",
        0x0C => "NO_CHANGES",
        0x0E => "OUT_OF_EEPROM_ERROR",
        0x1C => "ILLEGAL_COMMAND_CODE",
        0x1E => "INTEGRITY_ERROR",
        0x40 => "NO_SUCH_KEY",
        0x7E => "LENGTH_ERROR",
        0x9D => "PERMISSION_DENIED",
        0x9E => "PARAMETER_ERROR",
        0xA0 => "APPLICATION_NOT_FOUND",
        0xA1 => "APPL_INTEGRITY_ERROR",
        0xAE => "AUTHENTICATION_ERROR",
        0xAF => "ADDITIONAL_FRAME",
        0xBE => "BOUNDARY_ERROR",
        0xC1 => "PICC_INTEGRITY_ERROR",
        0xCA => "COMMAND_ABORTED",
        0xCD => "PICC_DISABLED_ERROR",
        0xCE => "COUNT_ERROR",
        0xDE => "DUPLICATE_ERROR",
        0xEE => "EEPROM_ERROR",
        0xF0 => "FILE_NOT_FOUND",
        0xF1 => "FILE_INTEGRITY_ERROR",
        _ => "unknown",
    }
}

/// What to expect from the response of a secured command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespKind {
    /// Normal: response carries a MAC (and is encrypted in full mode).
    Secured,
    /// The command ends the session (e.g. ChangeKey of the authenticated
    /// key, DeleteApplication of the selected application). The card may
    /// answer without a MAC; if one is present it is still verified.
    EndsSession,
}

/// Which secure messaging protects the current session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecureChannel {
    /// AuthenticateEV2First + EV2 secure messaging (EV2, EV3).
    Ev2,
    /// AuthenticateAES + EV1 secure messaging (EV1 fallback).
    Ev1,
}

pub(crate) enum Channel {
    Ev2(Session),
    Ev1(Ev1Session),
}

impl Channel {
    fn key_no(&self) -> u8 {
        match self {
            Channel::Ev2(s) => s.key_no,
            Channel::Ev1(s) => s.key_no,
        }
    }
}

/// A DESFire card reached through some [`Transport`].
pub struct Desfire<T: Transport> {
    transport: T,
    session: Option<Channel>,
    /// `GetVersion` of the card, read once per connection.
    version: Option<CardVersion>,
    trace: bool,
}

impl<T: Transport> Desfire<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            session: None,
            version: None,
            trace: std::env::var_os("DESFIRE_TRACE").is_some(),
        }
    }

    /// Whether an authenticated session is active, and with which key number.
    pub fn authenticated_key(&self) -> Option<u8> {
        self.session.as_ref().map(Channel::key_no)
    }

    /// Secure messaging of the active session.
    pub fn secure_channel(&self) -> Option<SecureChannel> {
        self.session.as_ref().map(|c| match c {
            Channel::Ev2(_) => SecureChannel::Ev2,
            Channel::Ev1(_) => SecureChannel::Ev1,
        })
    }

    /// Block size of an active EV1 session (16 AES, 8 Triple DES).
    pub(crate) fn ev1_block(&self) -> Option<usize> {
        match &self.session {
            Some(Channel::Ev1(s)) => Some(s.block()),
            _ => None,
        }
    }

    pub(crate) fn transport_max_apdu(&self) -> usize {
        self.transport.max_apdu_len()
    }

    /// Reconnect to the card (field off/on, select). Ends the session.
    pub fn reconnect(&mut self) -> Result<()> {
        self.session = None;
        self.version = None; // it may be a different card now
        self.transport.reconnect()?;
        Ok(())
    }

    /// Forget the session (the card forgets it on the next select anyway).
    pub fn clear_session(&mut self) {
        self.session = None;
    }

    /// Give the transport back (e.g. to switch the field off).
    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Send one native DESFire command wrapped in an ISO 7816-4 APDU
    /// (`90 <cmd> 00 00 Lc <data> 00`) and return `(status, data)`.
    fn exchange_frame(&mut self, cmd: u8, data: &[u8]) -> Result<(u8, Vec<u8>)> {
        let lc = u8::try_from(data.len()).map_err(|_| Error::Malformed("command too long"))?;
        let mut apdu = Vec::with_capacity(data.len() + 6);
        apdu.extend_from_slice(&[0x90, cmd, 0x00, 0x00]);
        if !data.is_empty() {
            apdu.push(lc);
            apdu.extend_from_slice(data);
        }
        apdu.push(0x00); // Le

        let mut resp = self.transport.transceive(&apdu)?;
        if self.trace {
            // Command code, lengths and status only - never payload bytes.
            let st = resp.last().copied().unwrap_or(0);
            eprintln!(
                "[desfire] cmd {cmd:02X} out {:>3} B  <- status {st:02X} in {:>3} B  {:?}",
                data.len(),
                resp.len().saturating_sub(2),
                self.session.as_ref().map(|c| match c {
                    Channel::Ev2(s) => format!("ctr {}", s.ctr),
                    Channel::Ev1(_) => "ev1".to_string(),
                })
            );
        }
        if resp.len() < 2 {
            return Err(Error::Malformed("response shorter than status word"));
        }
        let sw2 = resp.pop().unwrap();
        let sw1 = resp.pop().unwrap();
        if sw1 != 0x91 {
            return Err(Error::Status { sw1, sw2 });
        }
        Ok((sw2, resp))
    }

    /// Exchange exactly one frame and return `(status, data)` without
    /// following additional frames (diagnostics only).
    pub fn exchange(&mut self, cmd: u8, data: &[u8]) -> Result<(u8, Vec<u8>)> {
        self.session = None;
        self.exchange_frame(cmd, data)
    }

    /// Send a native command and collect all `ADDITIONAL_FRAME` (0xAF)
    /// continuation frames until the card says `OPERATION_OK`.
    pub fn command(&mut self, cmd: u8, data: &[u8]) -> Result<Vec<u8>> {
        let (mut st, mut out) = self.exchange_frame(cmd, data)?;
        while st == status::ADDITIONAL_FRAME {
            let (s, more) = self.exchange_frame(status::ADDITIONAL_FRAME, &[])?;
            out.extend_from_slice(&more);
            st = s;
        }
        if st != status::OPERATION_OK {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        Ok(out)
    }

    /// Send a command through the secure channel.
    ///
    /// `header` is sent in clear (it is MACed), `data` is encrypted in
    /// [`CommMode::Full`]. Without a session the command goes out plain;
    /// asking for `Full` without a session is an error.
    pub(crate) fn secure(
        &mut self,
        cmd: u8,
        header: &[u8],
        data: &[u8],
        mode: CommMode,
        kind: RespKind,
    ) -> Result<Vec<u8>> {
        self.secure_ex(cmd, header, data, mode, kind, None)
    }

    /// [`Desfire::secure`] with the expected response length (EV1 full mode
    /// uses it to find the CRC behind the data).
    pub(crate) fn secure_ex(
        &mut self,
        cmd: u8,
        header: &[u8],
        data: &[u8],
        mode: CommMode,
        kind: RespKind,
        expected: Option<usize>,
    ) -> Result<Vec<u8>> {
        match &self.session {
            None => {
                if mode == CommMode::Full {
                    return Err(Error::NotAuthenticated);
                }
                let mut p = header.to_vec();
                p.extend_from_slice(data);
                self.command(cmd, &p)
            }
            Some(Channel::Ev2(_)) => self.secure_ev2(cmd, header, data, mode, kind),
            Some(Channel::Ev1(s)) => {
                let block = s.block();
                let plain = if mode == CommMode::Full && !data.is_empty() {
                    let mut prefix = vec![cmd];
                    prefix.extend_from_slice(header);
                    Some(ev1::with_crc(&prefix, data, block))
                } else {
                    None
                };
                self.secure_ev1(cmd, header, data, plain, mode, kind, expected)
            }
        }
    }

    /// Run `cmd` and drop the session if the card reports an error (it
    /// forgets the authentication on any error).
    fn command_in_session(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>> {
        if payload.len() + 6 > self.transport.max_apdu_len() {
            return Err(Error::InvalidArgument("command too long for one frame"));
        }
        self.command(cmd, payload)
            .inspect_err(|_| self.session = None)
    }

    fn fail<R>(&mut self, e: Error) -> Result<R> {
        self.session = None;
        Err(e)
    }

    fn secure_ev2(
        &mut self,
        cmd: u8,
        header: &[u8],
        data: &[u8],
        mode: CommMode,
        kind: RespKind,
    ) -> Result<Vec<u8>> {
        let Some(Channel::Ev2(s)) = self.session.as_ref() else {
            unreachable!()
        };
        let mut payload = header.to_vec();
        match mode {
            CommMode::Plain => payload.extend_from_slice(data),
            CommMode::Mac => {
                payload.extend_from_slice(data);
                let m = s.mac(cmd, &payload);
                payload.extend_from_slice(&m);
            }
            CommMode::Full => {
                if !data.is_empty() {
                    payload.extend_from_slice(&s.encrypt_command_data(data));
                }
                let m = s.mac(cmd, &payload);
                payload.extend_from_slice(&m);
            }
        }
        let payload = zeroize::Zeroizing::new(payload);
        let resp = self.command_in_session(cmd, &payload)?;

        let Some(Channel::Ev2(s)) = self.session.as_mut() else {
            unreachable!()
        };
        s.ctr = s.ctr.wrapping_add(1);

        if kind == RespKind::EndsSession && resp.is_empty() {
            self.session = None;
            return Ok(resp);
        }
        if mode == CommMode::Plain {
            return Ok(resp);
        }
        if resp.len() < 8 {
            return self.fail(Error::Malformed("secured response without MAC"));
        }
        let (body, mac) = resp.split_at(resp.len() - 8);
        if !crypto::ct_eq(&s.mac(status::OPERATION_OK, body), mac) {
            return self.fail(Error::BadMac);
        }
        let out = if mode == CommMode::Full && !body.is_empty() {
            match s.decrypt_response_data(body) {
                Some(p) => p,
                None => return self.fail(Error::Malformed("bad padding in encrypted response")),
            }
        } else {
            body.to_vec()
        };
        if kind == RespKind::EndsSession {
            self.session = None;
        }
        Ok(out)
    }

    /// EV1 secure messaging. `encrypted` is the block-aligned plaintext to
    /// encrypt (already with CRC and padding) for full-mode commands with data.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn secure_ev1(
        &mut self,
        cmd: u8,
        header: &[u8],
        data: &[u8],
        encrypted: Option<Vec<u8>>,
        mode: CommMode,
        kind: RespKind,
        expected: Option<usize>,
    ) -> Result<Vec<u8>> {
        let Some(Channel::Ev1(s)) = self.session.as_mut() else {
            unreachable!()
        };
        let request_has_data = encrypted.is_some();
        let mut payload = header.to_vec();
        match encrypted {
            Some(plain) => {
                let plain = zeroize::Zeroizing::new(plain);
                payload.extend_from_slice(&s.encrypt(&plain));
            }
            None => {
                payload.extend_from_slice(data);
                let mut m = vec![cmd];
                m.extend_from_slice(&payload);
                let mac = s.cmac(&m);
                if mode == CommMode::Mac && ev1::transmits_mac(cmd) {
                    payload.extend_from_slice(&mac[..8]);
                }
            }
        }
        let payload = zeroize::Zeroizing::new(payload);
        let resp = self.command_in_session(cmd, &payload)?;
        let Some(Channel::Ev1(s)) = self.session.as_mut() else {
            unreachable!()
        };

        if kind == RespKind::EndsSession && resp.is_empty() {
            self.session = None;
            return Ok(resp);
        }
        let out = if mode == CommMode::Full && !request_has_data {
            // Encrypted answer: data ‖ CRC32(data ‖ status) ‖ zero padding.
            if resp.is_empty() {
                resp
            } else if resp.len() % s.block() != 0 {
                return self.fail(Error::Malformed("encrypted response not block aligned"));
            } else {
                let block = s.block();
                let plain = zeroize::Zeroizing::new(s.decrypt(&resp));
                match ev1::strip_crc(&plain, status::OPERATION_OK, expected, block) {
                    Some(d) => d,
                    None => return self.fail(Error::BadMac),
                }
            }
        } else {
            // MACed answer: data ‖ MAC(data ‖ status)[..8].
            if resp.len() < 8 {
                return self.fail(Error::Malformed("secured response without MAC"));
            }
            let (body, mac) = resp.split_at(resp.len() - 8);
            let mut m = body.to_vec();
            m.push(status::OPERATION_OK);
            if !crypto::ct_eq(&s.cmac(&m)[..8], mac) {
                return self.fail(Error::BadMac);
            }
            body.to_vec()
        };
        if kind == RespKind::EndsSession {
            self.session = None;
        }
        Ok(out)
    }

    /// MACed if a session is active, plain otherwise.
    pub(crate) fn maced(&mut self, cmd: u8, data: &[u8]) -> Result<Vec<u8>> {
        self.secure(cmd, data, &[], CommMode::Mac, RespKind::Secured)
    }

    /// `GetVersion` (0x60): hardware/software info, UID and production data.
    /// Works without authentication on a card in its default configuration.
    pub fn get_version(&mut self) -> Result<CardVersion> {
        let raw = self.maced(0x60, &[])?;
        let v = CardVersion::parse(&raw)?;
        self.version = Some(v.clone());
        Ok(v)
    }

    /// The card's version, read once per connection (needs no session: if
    /// one is active it is ended).
    pub fn card_version(&mut self) -> Result<CardVersion> {
        if let Some(v) = &self.version {
            return Ok(v.clone());
        }
        self.session = None;
        self.get_version()
    }

    /// Authenticate with an AES key using the best secure messaging the card
    /// supports: EV2 on EV2/EV3, EV1 on EV1. The original DESFire (EV0,
    /// MF3ICD40) is refused: its protection is broken.
    ///
    /// Note: an EV1 fallback ends the current selection's session state;
    /// call this right after `select_application` as usual.
    pub fn authenticate(&mut self, key_no: u8, key: &AesKey) -> Result<SecureChannel> {
        let v = match &self.version {
            Some(v) => v.clone(),
            None => {
                // GetVersion works at any selection level; it does not change it.
                self.session = None;
                self.get_version()?
            }
        };
        if v.hw.vendor == 0x04 && v.hw.major == 0x00 {
            return Err(Error::InvalidArgument(
                "original MIFARE DESFire (EV0, MF3ICD40) is not supported: its security is broken",
            ));
        }
        if v.supports_ev2_secure_messaging() {
            self.authenticate_ev2_first(key_no, key)?;
            Ok(SecureChannel::Ev2)
        } else {
            self.authenticate_aes_ev1(key_no, key)?;
            Ok(SecureChannel::Ev1)
        }
    }

    /// `AuthenticateISO` (0x1A): three-pass authentication with a 2-key
    /// Triple-DES key, e.g. the factory PICC master key; sets up EV1 secure
    /// messaging with Triple DES.
    ///
    /// For a key with equal halves (single DES, like the factory key) the
    /// card derives a *single-DES* session key - verified on an EV3: with the
    /// 2-key rule the first response MAC does not match.
    pub fn authenticate_iso(&mut self, key_no: u8, key: &crate::crypto::TdesKey) -> Result<()> {
        let single_des_session = key.is_single_des();
        use zeroize::Zeroizing;
        let c = ev1::SessionCipher::Tdes(key.clone());
        self.session = None;

        // 1. card -> E(K, RndB), 8 bytes, IV 0
        let (st, e_rnd_b) = self.exchange_frame(0x1A, &[key_no])?;
        if st != status::ADDITIONAL_FRAME {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if e_rnd_b.len() != 8 {
            return Err(Error::Malformed("AuthenticateISO: RndB not 8 bytes"));
        }
        let rnd_b: Zeroizing<[u8; 8]> = Zeroizing::new(
            c.cbc_decrypt(&[0u8; 8], &e_rnd_b)
                .try_into()
                .expect("8 bytes"),
        );

        // 2. reader -> E(K, RndA ‖ RndB'), CBC continuing from E(RndB)
        let rnd_a: Zeroizing<[u8; 8]> = Zeroizing::new(crypto::random());
        let mut rot = [0u8; 8];
        rot[..7].copy_from_slice(&rnd_b[1..]);
        rot[7] = rnd_b[0];
        let mut msg = Zeroizing::new(Vec::with_capacity(16));
        msg.extend_from_slice(&*rnd_a);
        msg.extend_from_slice(&rot);
        let enc = c.cbc_encrypt(&e_rnd_b, &msg);
        let (st, resp) = self.exchange_frame(status::ADDITIONAL_FRAME, &enc)?;
        if st != status::OPERATION_OK {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if resp.len() != 8 {
            return Err(Error::Malformed(
                "AuthenticateISO: final answer not 8 bytes",
            ));
        }

        // 3. card -> E(K, RndA'), CBC continuing from our last block
        let dec = Zeroizing::new(c.cbc_decrypt(&enc[8..16], &resp));
        let mut rot_a = [0u8; 8];
        rot_a[..7].copy_from_slice(&rnd_a[1..]);
        rot_a[7] = rnd_a[0];
        if !crypto::ct_eq(&dec, &rot_a) {
            return Err(Error::Auth(
                "card did not prove knowledge of the key (RndA' mismatch)",
            ));
        }
        let sk = ev1::session_key_tdes(&rnd_a, &rnd_b, single_des_session);
        self.session = Some(Channel::Ev1(Ev1Session::new_tdes(sk, key_no)));
        Ok(())
    }

    /// `AuthenticateAES` (0xAA): EV1 three-pass authentication with an AES
    /// key; sets up EV1 secure messaging.
    pub fn authenticate_aes_ev1(&mut self, key_no: u8, key: &AesKey) -> Result<()> {
        use zeroize::Zeroizing;
        self.session = None;

        // 1. card -> E(K, RndB), IV 0
        let (st, e_rnd_b) = self.exchange_frame(0xAA, &[key_no])?;
        if st != status::ADDITIONAL_FRAME {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if e_rnd_b.len() != 16 {
            return Err(Error::Malformed("AuthenticateAES: RndB not 16 bytes"));
        }
        let rnd_b: Zeroizing<[u8; 16]> = Zeroizing::new(
            crypto::cbc_decrypt(key, &[0u8; 16], &e_rnd_b)
                .try_into()
                .expect("16 bytes"),
        );

        // 2. reader -> E(K, RndA ‖ RndB'), CBC continuing from E(RndB)
        let rnd_a: Zeroizing<[u8; 16]> = Zeroizing::new(crypto::random());
        let mut msg = Zeroizing::new(Vec::with_capacity(32));
        msg.extend_from_slice(&*rnd_a);
        msg.extend_from_slice(&ev2::rotl1(&rnd_b));
        let iv: [u8; 16] = e_rnd_b[..16].try_into().expect("16 bytes");
        let enc = crypto::cbc_encrypt(key, &iv, &msg);
        let (st, resp) = self.exchange_frame(status::ADDITIONAL_FRAME, &enc)?;
        if st != status::OPERATION_OK {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if resp.len() != 16 {
            return Err(Error::Malformed(
                "AuthenticateAES: final answer not 16 bytes",
            ));
        }

        // 3. card -> E(K, RndA'), CBC continuing from our last block
        let iv: [u8; 16] = enc[16..32].try_into().expect("16 bytes");
        let dec = Zeroizing::new(crypto::cbc_decrypt(key, &iv, &resp));
        if !crypto::ct_eq(&dec, &ev2::rotl1(&rnd_a)) {
            return Err(Error::Auth(
                "card did not prove knowledge of the key (RndA' mismatch)",
            ));
        }
        self.session = Some(Channel::Ev1(Ev1Session::new(
            ev1::session_key(&rnd_a, &rnd_b),
            key_no,
        )));
        Ok(())
    }

    /// `AuthenticateEV2First` (0x71) with an AES-128 key.
    ///
    /// Proves knowledge of `key` to the card (and vice versa) and sets up EV2
    /// secure messaging. The key itself never leaves this process.
    pub fn authenticate_ev2_first(&mut self, key_no: u8, key: &AesKey) -> Result<()> {
        use zeroize::Zeroizing;
        self.session = None;

        // 1. card -> E(K, RndB)
        let (st, e_rnd_b) = self.exchange_frame(0x71, &[key_no, 0x00])?;
        if st != status::ADDITIONAL_FRAME {
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if e_rnd_b.len() != 16 {
            return Err(Error::Malformed("AuthenticateEV2First: RndB not 16 bytes"));
        }
        let rnd_b: Zeroizing<[u8; 16]> = Zeroizing::new(
            crypto::cbc_decrypt(key, &[0u8; 16], &e_rnd_b)
                .try_into()
                .expect("16 bytes"),
        );

        // 2. reader -> E(K, RndA || RndB')
        let rnd_a: Zeroizing<[u8; 16]> = Zeroizing::new(crypto::random());
        let mut msg = Zeroizing::new(Vec::with_capacity(32));
        msg.extend_from_slice(&*rnd_a);
        msg.extend_from_slice(&ev2::rotl1(&rnd_b));
        let enc = crypto::cbc_encrypt(key, &[0u8; 16], &msg);
        let (st, resp) = self.exchange_frame(status::ADDITIONAL_FRAME, &enc)?;
        if st != status::OPERATION_OK {
            // 0xAE here means: wrong key.
            return Err(Error::Status { sw1: 0x91, sw2: st });
        }
        if resp.len() != 32 {
            return Err(Error::Malformed(
                "AuthenticateEV2First: final answer not 32 bytes",
            ));
        }

        // 3. card -> E(K, TI || RndA' || PDcap2 || PCDcap2)
        let dec = Zeroizing::new(crypto::cbc_decrypt(key, &[0u8; 16], &resp));
        if !crypto::ct_eq(&dec[4..20], &ev2::rotl1(&rnd_a)) {
            return Err(Error::Auth(
                "card did not prove knowledge of the key (RndA' mismatch)",
            ));
        }
        let ti: [u8; 4] = dec[0..4].try_into().expect("4 bytes");
        let (enc_key, mac_key) = ev2::session_keys(key, &rnd_a, &rnd_b);
        self.session = Some(Channel::Ev2(Session::new(enc_key, mac_key, ti, key_no)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Replays canned responses and records what was sent.
    struct Script {
        expect: VecDeque<(Vec<u8>, Vec<u8>)>,
    }

    impl Transport for Script {
        fn transceive(&mut self, apdu: &[u8]) -> std::result::Result<Vec<u8>, TransportError> {
            let (want, resp) = self.expect.pop_front().expect("unexpected APDU");
            assert_eq!(apdu, want.as_slice());
            Ok(resp)
        }
    }

    fn h(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn get_version_collects_additional_frames() {
        // A DESFire EV3 8K, response as documented by NXP (UID made up).
        let t = Script {
            expect: VecDeque::from(vec![
                (h("9060000000"), h("04010133001A0591AF")),
                (h("90AF000000"), h("04010103001A0591AF")),
                (h("90AF000000"), h("04112233445566BA54E35E5017219100")),
            ]),
        };
        let mut d = Desfire::new(t);
        let v = d.get_version().unwrap();
        assert_eq!(v.hw.major, 0x33);
        assert_eq!(v.generation(), "EV3");
        assert_eq!(v.storage_bytes(), Some(8192));
        assert_eq!(v.uid, h("04112233445566"));
        assert_eq!(v.batch, [0xBA, 0x54, 0xE3, 0x5E, 0x50]);
        assert_eq!(v.production_week, 0x17);
        assert_eq!(v.production_year, 0x21);
    }

    #[test]
    fn error_status_is_reported() {
        let t = Script {
            expect: VecDeque::from(vec![(h("9060000000"), h("91AE"))]),
        };
        let mut d = Desfire::new(t);
        match d.get_version() {
            Err(Error::Status {
                sw1: 0x91,
                sw2: 0xAE,
            }) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }
}
