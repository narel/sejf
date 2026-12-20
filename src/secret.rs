//! Key storage and in-memory sealing.
//!
//! The data key and a random session key live in one page that cannot be
//! swapped. Entry contents are kept encrypted under the session key and are
//! opened only for the operation that needs them.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, Zeroizing};

const PAGE: usize = 4096;
const DATA_KEY: usize = 0;
const SESSION_KEY: usize = 32;
const NONCE: usize = 24;

struct Page(*mut u8);
// The page is only read and written through the functions below.
unsafe impl Send for Page {}
unsafe impl Sync for Page {}

static KEYS: OnceLock<Page> = OnceLock::new();
static SECRETMEM: AtomicBool = AtomicBool::new(false);
static WIPED: AtomicBool = AtomicBool::new(false);

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Without random bytes nothing here is safe, so do not continue.
    getrandom::fill(&mut b).expect("the system random generator failed");
    b
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn fingerprint(key: &[u8; 32]) -> String {
    use blake2::{Blake2s256, Digest};
    hex(&Blake2s256::digest(key)[..16])
}

fn map_page() -> *mut u8 {
    use libc::*;
    unsafe {
        let fd = syscall(SYS_memfd_secret, O_CLOEXEC as c_uint) as c_int;
        if fd >= 0 {
            let p = if ftruncate(fd, PAGE as off_t) == 0 {
                mmap(std::ptr::null_mut(), PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0)
            } else {
                MAP_FAILED
            };
            close(fd);
            if p != MAP_FAILED {
                SECRETMEM.store(true, Ordering::Relaxed);
                return p as *mut u8;
            }
        }
        // No secretmem (old kernel or disabled): a locked private page.
        let p = mmap(std::ptr::null_mut(), PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert!(p != MAP_FAILED, "cannot allocate the key page");
        assert!(mlock(p, PAGE) == 0, "cannot lock the key page in memory");
        assert_eq!(madvise(p, PAGE, MADV_DONTDUMP), 0);
        assert_eq!(madvise(p, PAGE, MADV_WIPEONFORK), 0);
        p as *mut u8
    }
}

fn page() -> *mut u8 {
    KEYS.get_or_init(|| {
        let p = map_page();
        let k = Zeroizing::new(random::<32>());
        unsafe { std::ptr::copy_nonoverlapping(k.as_ptr(), p.add(SESSION_KEY), 32) };
        Page(p)
    })
    .0
}

fn key_at(offset: usize) -> Zeroizing<[u8; 32]> {
    // After a wipe the page is all zeros. Never encrypt with that.
    assert!(!WIPED.load(Ordering::Relaxed), "keys were wiped");
    let mut k = Zeroizing::new([0u8; 32]);
    unsafe { std::ptr::copy_nonoverlapping(page().add(offset), k.as_mut_ptr(), 32) };
    k
}

pub fn set_data_key(k: &[u8; 32]) {
    unsafe { std::ptr::copy_nonoverlapping(k.as_ptr(), page().add(DATA_KEY), 32) };
}

pub fn data_key() -> Zeroizing<[u8; 32]> {
    key_at(DATA_KEY)
}

/// True when the key page comes from memfd_secret(2).
pub fn uses_secretmem() -> bool {
    page();
    SECRETMEM.load(Ordering::Relaxed)
}

/// Destroys both keys. Every `Sealed` value is unreadable after this.
pub fn wipe() {
    WIPED.store(true, Ordering::Relaxed);
    if let Some(p) = KEYS.get() {
        unsafe { std::slice::from_raw_parts_mut(p.0, PAGE).zeroize() };
    }
}

fn session_cipher() -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new((&*key_at(SESSION_KEY)).into())
}

/// Text encrypted in RAM under the session key: nonce, then ciphertext.
#[derive(Clone)]
pub struct Sealed(Vec<u8>);

impl Sealed {
    pub fn new(plain: &[u8]) -> Self {
        let nonce = random::<NONCE>();
        let ct = session_cipher().encrypt((&nonce).into(), plain).expect("sealing cannot fail");
        let mut v = nonce.to_vec();
        v.extend(ct);
        Sealed(v)
    }

    pub fn open(&self) -> Zeroizing<String> {
        // A failure means our own memory was changed or the keys were wiped.
        let (nonce, ct) = self.0.split_first_chunk::<NONCE>().expect("sealed memory is damaged");
        let plain = session_cipher().decrypt(nonce.into(), ct).expect("sealed memory is damaged");
        Zeroizing::new(String::from_utf8(plain).expect("sealed text is UTF-8"))
    }

    /// Length of the plain text in bytes.
    pub fn len(&self) -> usize {
        self.0.len() - NONCE - 16
    }
}

impl Serialize for Sealed {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.open())
    }
}

impl<'de> Deserialize<'de> for Sealed {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = Zeroizing::new(String::deserialize(d)?);
        Ok(Sealed::new(s.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_round_trip_and_hides_text() {
        let s = Sealed::new("pass: hunter2".as_bytes());
        assert_eq!(&*s.open(), "pass: hunter2");
        assert_eq!(s.len(), 13);
        assert!(!s.0.windows(7).any(|w| w == b"hunter2"));
        let again = Sealed::new("pass: hunter2".as_bytes());
        assert_ne!(s.0, again.0);
    }

    #[test]
    fn data_key_round_trip() {
        set_data_key(&[7u8; 32]);
        assert_eq!(*data_key(), [7u8; 32]);
    }
}
