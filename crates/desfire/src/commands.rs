//! DESFire card commands (applications, keys, files).
//!
//! Communication modes follow the MF3D(H)x3 data sheet: management commands
//! are MACed while authenticated, key changes and file data use full
//! (encrypted) mode where the file is configured for it.

use crate::crypto::{self, AesKey};
use crate::{CommMode, Desfire, Error, RespKind, Result, Transport};

/// 3-byte DESFire application identifier. `Aid(0)` is the card (PICC) level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aid(pub u32);

impl Aid {
    pub const PICC: Aid = Aid(0);

    fn bytes(self) -> [u8; 3] {
        let b = self.0.to_le_bytes();
        [b[0], b[1], b[2]]
    }

    fn from_bytes(b: &[u8]) -> Self {
        Aid(u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16))
    }
}

impl std::fmt::Display for Aid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:06X}", self.0)
    }
}

/// File access rights. Each value is a key number (0..=13),
/// [`AccessRights::FREE`] (no authentication) or [`AccessRights::DENY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessRights {
    pub read: u8,
    pub write: u8,
    pub read_write: u8,
    pub change: u8,
}

impl AccessRights {
    pub const FREE: u8 = 0xE;
    pub const DENY: u8 = 0xF;

    pub fn to_bytes(self) -> [u8; 2] {
        [
            (self.read_write << 4) | (self.change & 0x0F),
            (self.read << 4) | (self.write & 0x0F),
        ]
    }

    pub fn from_bytes(b: [u8; 2]) -> Self {
        Self {
            read_write: b[0] >> 4,
            change: b[0] & 0x0F,
            read: b[1] >> 4,
            write: b[1] & 0x0F,
        }
    }
}

/// Parsed `GetFileSettings` for data files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSettings {
    pub file_type: u8,
    pub comm: u8,
    pub access: AccessRights,
    pub size: u32,
}

fn comm_byte(mode: CommMode) -> u8 {
    match mode {
        CommMode::Plain => 0x00,
        CommMode::Mac => 0x01,
        CommMode::Full => 0x03,
    }
}

fn le24(v: u32) -> [u8; 3] {
    let b = v.to_le_bytes();
    [b[0], b[1], b[2]]
}

pub mod cmd {
    pub const SELECT_APPLICATION: u8 = 0x5A;
    pub const GET_APPLICATION_IDS: u8 = 0x6A;
    pub const CREATE_APPLICATION: u8 = 0xCA;
    pub const DELETE_APPLICATION: u8 = 0xDA;
    pub const GET_KEY_SETTINGS: u8 = 0x45;
    pub const GET_KEY_VERSION: u8 = 0x64;
    pub const CHANGE_KEY: u8 = 0xC4;
    pub const GET_FREE_MEMORY: u8 = 0x6E;
    pub const GET_FILE_IDS: u8 = 0x6F;
    pub const GET_FILE_SETTINGS: u8 = 0xF5;
    pub const CREATE_STD_DATA_FILE: u8 = 0xCD;
    pub const CREATE_BACKUP_DATA_FILE: u8 = 0xCB;
    pub const DELETE_FILE: u8 = 0xDF;
    pub const READ_DATA: u8 = 0xBD;
    pub const WRITE_DATA: u8 = 0x3D;
    pub const COMMIT_TRANSACTION: u8 = 0xC7;
    pub const ABORT_TRANSACTION: u8 = 0xA7;
}

impl<T: Transport> Desfire<T> {
    /// `SelectApplication`. Ends any authenticated session.
    pub fn select_application(&mut self, aid: Aid) -> Result<()> {
        self.clear_session();
        self.command(cmd::SELECT_APPLICATION, &aid.bytes())?;
        Ok(())
    }

    /// `GetApplicationIDs` (PICC level).
    pub fn get_application_ids(&mut self) -> Result<Vec<Aid>> {
        let r = self.maced(cmd::GET_APPLICATION_IDS, &[])?;
        if r.len() % 3 != 0 {
            return Err(Error::Malformed("application ID list"));
        }
        Ok(r.chunks_exact(3).map(Aid::from_bytes).collect())
    }

    /// `GetFreeMemory` in bytes.
    pub fn free_memory(&mut self) -> Result<u32> {
        let r = self.maced(cmd::GET_FREE_MEMORY, &[])?;
        if r.len() != 3 {
            return Err(Error::Malformed("free memory"));
        }
        Ok(u32::from(r[0]) | (u32::from(r[1]) << 8) | (u32::from(r[2]) << 16))
    }

    /// `CreateApplication` with `n_keys` AES keys (PICC level must be selected).
    ///
    /// All keys of a new application are 16 zero bytes; change them right away.
    pub fn create_application(&mut self, aid: Aid, key_settings: u8, n_keys: u8) -> Result<()> {
        if !(1..=14).contains(&n_keys) {
            return Err(Error::InvalidArgument("an application has 1..=14 keys"));
        }
        let mut d = aid.bytes().to_vec();
        d.push(key_settings);
        d.push(0x80 | n_keys); // 0x80 = AES
        self.maced(cmd::CREATE_APPLICATION, &d)?;
        Ok(())
    }

    /// `DeleteApplication`. Needs the PICC master key, or the application's
    /// own master key while that application is selected.
    pub fn delete_application(&mut self, aid: Aid) -> Result<()> {
        self.secure(
            cmd::DELETE_APPLICATION,
            &aid.bytes(),
            &[],
            CommMode::Mac,
            RespKind::EndsSession,
        )?;
        self.clear_session();
        Ok(())
    }

    /// `GetKeySettings`: `(key_settings, key_count_and_type)`.
    pub fn get_key_settings(&mut self) -> Result<(u8, u8)> {
        let r = self.maced(cmd::GET_KEY_SETTINGS, &[])?;
        if r.len() < 2 {
            return Err(Error::Malformed("key settings"));
        }
        Ok((r[0], r[1]))
    }

    /// `GetKeyVersion`.
    pub fn get_key_version(&mut self, key_no: u8) -> Result<u8> {
        let r = self.maced(cmd::GET_KEY_VERSION, &[key_no])?;
        r.first().copied().ok_or(Error::Malformed("key version"))
    }

    /// `ChangeKey` for an AES key of the selected application.
    ///
    /// - Changing the key the session was authenticated with: only the new key
    ///   is needed; the session ends afterwards.
    /// - Changing another key: the current value of that key (`old`) is needed
    ///   too, because the card expects `new XOR old` plus a CRC of the new key.
    pub fn change_key(
        &mut self,
        key_no: u8,
        new: &AesKey,
        version: u8,
        old: Option<&AesKey>,
    ) -> Result<()> {
        let auth = self.authenticated_key().ok_or(Error::NotAuthenticated)?;
        if self.secure_channel() == Some(crate::SecureChannel::Ev1) {
            return self.change_key_ev1(key_no, auth, new, version, old);
        }
        let mut data = zeroize::Zeroizing::new(Vec::with_capacity(21));
        let kind = if key_no == auth {
            data.extend_from_slice(&new.0);
            data.push(version);
            RespKind::EndsSession
        } else {
            let old = old.ok_or(Error::InvalidArgument(
                "changing another key needs its old value",
            ))?;
            data.extend(new.0.iter().zip(old.0.iter()).map(|(n, o)| n ^ o));
            data.push(version);
            data.extend_from_slice(&crypto::crc32(&new.0).to_le_bytes());
            RespKind::Secured
        };
        self.secure(cmd::CHANGE_KEY, &[key_no], &data, CommMode::Full, kind)?;
        Ok(())
    }

    /// EV1 form of ChangeKey: `key' ‖ version ‖ CRC32(cmd ‖ keyNo ‖ key' ‖ version)
    /// [‖ CRC32(new key)]`, zero-padded and encrypted, where `key'` is the new
    /// key or (for another key) `new XOR old`.
    fn change_key_ev1(
        &mut self,
        key_no: u8,
        auth: u8,
        new: &AesKey,
        version: u8,
        old: Option<&AesKey>,
    ) -> Result<()> {
        let mut data = zeroize::Zeroizing::new(Vec::with_capacity(32));
        let same = key_no == auth;
        if same {
            data.extend_from_slice(&new.0);
        } else {
            let old = old.ok_or(Error::InvalidArgument(
                "changing another key needs its old value",
            ))?;
            data.extend(new.0.iter().zip(old.0.iter()).map(|(n, o)| n ^ o));
        }
        data.push(version);
        let mut c = zeroize::Zeroizing::new(vec![cmd::CHANGE_KEY, key_no]);
        c.extend_from_slice(&data);
        data.extend_from_slice(&crypto::crc32(&c).to_le_bytes());
        if !same {
            data.extend_from_slice(&crypto::crc32(&new.0).to_le_bytes());
        }
        let block = self.ev1_block().unwrap_or(crypto::BLOCK);
        while data.len() % block != 0 {
            data.push(0);
        }
        let kind = if same {
            RespKind::EndsSession
        } else {
            RespKind::Secured
        };
        self.secure_ev1(
            cmd::CHANGE_KEY,
            &[key_no],
            &[],
            Some(data.to_vec()),
            CommMode::Full,
            kind,
            None,
        )?;
        Ok(())
    }

    /// `GetFileIDs` of the selected application.
    pub fn get_file_ids(&mut self) -> Result<Vec<u8>> {
        self.maced(cmd::GET_FILE_IDS, &[])
    }

    /// `GetFileSettings` for a standard or backup data file.
    pub fn get_file_settings(&mut self, file_no: u8) -> Result<FileSettings> {
        let r = self.maced(cmd::GET_FILE_SETTINGS, &[file_no])?;
        if r.len() < 7 {
            return Err(Error::Malformed("file settings"));
        }
        Ok(FileSettings {
            file_type: r[0],
            comm: r[1] & 0x03,
            access: AccessRights::from_bytes([r[2], r[3]]),
            size: u32::from(r[4]) | (u32::from(r[5]) << 8) | (u32::from(r[6]) << 16),
        })
    }

    fn create_data_file(
        &mut self,
        command: u8,
        file_no: u8,
        comm: CommMode,
        access: AccessRights,
        size: u32,
    ) -> Result<()> {
        if size == 0 || size > 0x00FF_FFFF {
            return Err(Error::InvalidArgument("file size"));
        }
        let mut d = vec![file_no, comm_byte(comm)];
        d.extend_from_slice(&access.to_bytes());
        d.extend_from_slice(&le24(size));
        self.maced(command, &d)?;
        Ok(())
    }

    /// `CreateStdDataFile`.
    pub fn create_std_data_file(
        &mut self,
        file_no: u8,
        comm: CommMode,
        access: AccessRights,
        size: u32,
    ) -> Result<()> {
        self.create_data_file(cmd::CREATE_STD_DATA_FILE, file_no, comm, access, size)
    }

    /// `CreateBackupDataFile`: writes only take effect on `CommitTransaction`,
    /// so a torn write (card pulled away) leaves the old content intact.
    pub fn create_backup_data_file(
        &mut self,
        file_no: u8,
        comm: CommMode,
        access: AccessRights,
        size: u32,
    ) -> Result<()> {
        self.create_data_file(cmd::CREATE_BACKUP_DATA_FILE, file_no, comm, access, size)
    }

    /// `DeleteFile`.
    pub fn delete_file(&mut self, file_no: u8) -> Result<()> {
        self.maced(cmd::DELETE_FILE, &[file_no])?;
        Ok(())
    }

    /// Largest data chunk per `WriteData` command that fits into one frame.
    fn write_chunk(&self, mode: CommMode) -> usize {
        // APDU = 4 header + Lc + Le, then 7 bytes command header.
        let room = self.transport_max_apdu().saturating_sub(6 + 7);
        let ev1 = self.secure_channel() == Some(crate::SecureChannel::Ev1);
        match mode {
            CommMode::Plain => room,
            CommMode::Mac => room.saturating_sub(8),
            // EV1: padded(n + CRC32) without a MAC.
            CommMode::Full if ev1 => (room / 16 * 16).saturating_sub(4),
            // EV2: padded(n + 0x80) plus MAC: largest multiple of 16 minus one.
            CommMode::Full => (room.saturating_sub(8) / 16 * 16).saturating_sub(1),
        }
        .max(1)
    }

    /// `WriteData`, split into as many commands as needed. For backup files
    /// nothing is visible until [`Desfire::commit_transaction`].
    pub fn write_data(
        &mut self,
        file_no: u8,
        offset: u32,
        data: &[u8],
        mode: CommMode,
    ) -> Result<()> {
        let chunk = self.write_chunk(mode);
        let mut pos = 0usize;
        while pos < data.len() {
            let n = chunk.min(data.len() - pos);
            let mut hdr = vec![file_no];
            hdr.extend_from_slice(&le24(offset + pos as u32));
            hdr.extend_from_slice(&le24(n as u32));
            self.secure(
                cmd::WRITE_DATA,
                &hdr,
                &data[pos..pos + n],
                mode,
                RespKind::Secured,
            )?;
            pos += n;
        }
        Ok(())
    }

    /// `ReadData`. `len = 0` reads to the end of the file.
    pub fn read_data(
        &mut self,
        file_no: u8,
        offset: u32,
        len: u32,
        mode: CommMode,
    ) -> Result<Vec<u8>> {
        // EV1 full mode needs the length to find the CRC behind the data.
        let len = if len == 0
            && mode == CommMode::Full
            && self.secure_channel() == Some(crate::SecureChannel::Ev1)
        {
            self.get_file_settings(file_no)?.size.saturating_sub(offset)
        } else {
            len
        };
        let mut hdr = vec![file_no];
        hdr.extend_from_slice(&le24(offset));
        hdr.extend_from_slice(&le24(len));
        // The command itself carries no data; in full mode only the
        // response is encrypted, the command is MACed.
        let expected = (len > 0).then_some(len as usize);
        self.secure_ex(cmd::READ_DATA, &hdr, &[], mode, RespKind::Secured, expected)
    }

    /// `CommitTransaction`: make pending backup-file writes permanent.
    pub fn commit_transaction(&mut self) -> Result<()> {
        self.maced(cmd::COMMIT_TRANSACTION, &[])?;
        Ok(())
    }

    /// `AbortTransaction`: discard pending backup-file writes.
    pub fn abort_transaction(&mut self) -> Result<()> {
        self.maced(cmd::ABORT_TRANSACTION, &[])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_rights_bytes() {
        let a = AccessRights {
            read: 1,
            write: 2,
            read_write: 2,
            change: 0,
        };
        assert_eq!(a.to_bytes(), [0x20, 0x12]);
        assert_eq!(AccessRights::from_bytes([0x20, 0x12]), a);
    }

    #[test]
    fn aid_bytes() {
        let a = Aid(0xF0DF7E);
        assert_eq!(a.bytes(), [0x7E, 0xDF, 0xF0]);
        assert_eq!(Aid::from_bytes(&[0x7E, 0xDF, 0xF0]), a);
        assert_eq!(a.to_string(), "F0DF7E");
    }
}
