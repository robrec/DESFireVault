//! Hardened memory for secrets.
//!
//! - [`harden_process`]: no core dumps, no ptrace by same-user processes.
//! - [`Locked`]: a page-aligned heap buffer that is `mlock`ed (never swapped),
//!   excluded from core dumps (`MADV_DONTDUMP`) and zeroed on drop.
//! - [`SealedStore`]: secrets kept encrypted in RAM under a per-session key;
//!   only the entry being looked at is decrypted, into a short-lived buffer.
//!
//! None of this stops root or the kernel. It closes the usual side channels:
//! swap, hibernation images, core dumps, crash reporters, memory scraping by
//! other processes of the same user, and stale copies after use.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::ptr::NonNull;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

/// Make the process harder to inspect. Call once, first thing in `main`.
///
/// - `PR_SET_DUMPABLE = 0`: other processes of the same user can no longer
///   attach with ptrace or read `/proc/<pid>/mem`; no core dumps.
/// - `RLIMIT_CORE = 0`: belt and braces against core files.
pub fn harden_process() -> std::io::Result<()> {
    // SAFETY: plain syscalls with constant arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &lim) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if p > 0 { p as usize } else { 4096 }
}

/// A fixed-size, page-locked, zero-on-drop buffer for key material.
pub struct Locked {
    ptr: NonNull<u8>,
    len: usize,
    layout: Layout,
    locked: bool,
}

// The buffer is uniquely owned; moving it between threads is fine.
unsafe impl Send for Locked {}
unsafe impl Sync for Locked {}

impl Locked {
    /// Allocate `len` zero bytes in locked memory.
    pub fn new(len: usize) -> Self {
        let page = page_size();
        let size = len.max(1).div_ceil(page) * page;
        let layout = Layout::from_size_align(size, page).expect("valid layout");
        // SAFETY: layout has non-zero size.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).expect("out of memory");
        // SAFETY: ptr/size describe the allocation above. Failure (e.g. a
        // low RLIMIT_MEMLOCK) is tolerated: the buffer still works and is
        // still zeroed on drop, it may just be swapped out.
        let locked = unsafe {
            libc::madvise(raw.cast(), size, libc::MADV_DONTDUMP);
            libc::mlock(raw.cast(), size) == 0
        };
        Self {
            ptr,
            len,
            layout,
            locked,
        }
    }

    /// Copy `data` into a new locked buffer.
    pub fn from_slice(data: &[u8]) -> Self {
        let mut l = Self::new(data.len());
        l.as_mut().copy_from_slice(data);
        l
    }

    /// Whether `mlock` succeeded.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for Locked {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: ptr is valid for len bytes for the lifetime of self.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for Locked {
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self guarantees exclusive access.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: we own the allocation; zero the whole region, unlock, free.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.layout.size()).zeroize();
            if self.locked {
                libc::munlock(self.ptr.as_ptr().cast(), self.layout.size());
            }
            dealloc(self.ptr.as_ptr(), self.layout);
        }
    }
}

impl std::fmt::Debug for Locked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Locked({} bytes, <redacted>)", self.len)
    }
}

/// Secrets kept encrypted in memory under a random per-session key.
///
/// The session key lives in [`Locked`] memory and disappears with the store,
/// e.g. when the card is removed. Plaintext only exists inside the
/// [`Zeroizing`] buffer returned by [`SealedStore::reveal`].
pub struct SealedStore {
    key: Locked,
    items: Vec<(Vec<u8>, [u8; 24])>,
}

impl Default for SealedStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SealedStore {
    pub fn new() -> Self {
        let mut key = Locked::new(32);
        getrandom_fill(key.as_mut());
        Self {
            key,
            items: Vec::new(),
        }
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(self.key.as_ref()).expect("32-byte key")
    }

    /// Seal `secret` and return its handle.
    pub fn seal(&mut self, secret: &[u8]) -> usize {
        let mut nonce = [0u8; 24];
        getrandom_fill(&mut nonce);
        let aad = self.items.len().to_le_bytes();
        let ct = self
            .cipher()
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .expect("encryption cannot fail");
        self.items.push((ct, nonce));
        self.items.len() - 1
    }

    /// Decrypt one secret. Drop the result as soon as possible.
    pub fn reveal(&self, handle: usize) -> Option<Zeroizing<Vec<u8>>> {
        let (ct, nonce) = self.items.get(handle)?;
        let aad = handle.to_le_bytes();
        self.cipher()
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .ok()
            .map(Zeroizing::new)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Fill `buf` from the operating system's CSPRNG.
pub(crate) fn getrandom_fill(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random number generator failed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_roundtrip() {
        let mut l = Locked::new(32);
        assert_eq!(l.as_ref(), &[0u8; 32]);
        l.as_mut()[0] = 7;
        assert_eq!(l.as_ref()[0], 7);
        assert_eq!(l.len(), 32);
        let l2 = Locked::from_slice(b"secret");
        assert_eq!(l2.as_ref(), b"secret");
        assert!(format!("{l2:?}").contains("redacted"));
    }

    #[test]
    fn sealed_store() {
        let mut s = SealedStore::new();
        let a = s.seal(b"alpha");
        let b = s.seal(b"beta");
        assert_eq!(s.reveal(a).unwrap().as_slice(), b"alpha");
        assert_eq!(s.reveal(b).unwrap().as_slice(), b"beta");
        assert!(s.reveal(9).is_none());
        // Ciphertext does not contain the plaintext.
        assert!(!s.items[a].0.windows(5).any(|w| w == b"alpha"));
    }
}
