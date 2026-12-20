//! Vault file format, version 1. See docs/DESIGN.md section 3. No I/O here.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::secret::random;

const MAGIC: &[u8; 4] = b"SEJF";
const VERSION: u8 = 1;
const SLOT_PASSWORD: u8 = 1;
/// Password plus a device secret that never leaves the user's devices.
const SLOT_DEVICE: u8 = 2;
const PASSWORD_SLOT_LEN: usize = 100;
const NONCE: usize = 24;
const TAG: usize = 16;
const PAD: usize = 4096;
/// More slots than this is not a file we wrote. It also limits how often a
/// hostile file can make us run the KDF.
const MAX_SLOTS: u8 = 8;
pub const WRONG_PASSWORD: &str = "wrong password";
pub const WRONG_PASSWORD_OR_SECRET: &str = "wrong password or device secret";
pub const NEEDS_DEVICE_SECRET: &str = "this vault needs the device secret";
pub const OTHER_KEY: &str = "vault file is damaged or was written with another key";
/// Upper limit for any vault file we read, local or remote.
pub const MAX_FILE: usize = 64 << 20;

#[derive(Clone, Copy)]
struct Kdf {
    m_kib: u32,
    t: u32,
    p: u32,
}

// Tests use a tiny KDF so they stay fast. Real builds never accept it.
const DEFAULT_KDF: Kdf = if cfg!(test) { Kdf { m_kib: 64, t: 1, p: 1 } } else { Kdf { m_kib: 256 * 1024, t: 3, p: 4 } };
const MIN_M_KIB: u32 = if cfg!(test) { 8 } else { 64 * 1024 };
const MAX_M_KIB: u32 = 1024 * 1024;

impl Kdf {
    /// Limits stop a downgrade and a file that asks for huge memory or time.
    fn in_range(&self) -> bool {
        (MIN_M_KIB..=MAX_M_KIB).contains(&self.m_kib) && (1..=8).contains(&self.t) && (1..=16).contains(&self.p)
    }

    /// `secret` is the Argon2 secret input (RFC 9106 "K"). Without it the
    /// password alone gives the key.
    fn derive(&self, password: &[u8], salt: &[u8], secret: Option<&[u8; 32]>) -> Result<Zeroizing<[u8; 32]>, String> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| e.to_string())?;
        let mut key = Zeroizing::new([0u8; 32]);
        let argon = match secret {
            Some(k) => {
                Argon2::new_with_secret(k, Algorithm::Argon2id, Version::V0x13, params).map_err(|e| e.to_string())?
            }
            None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
        };
        argon.hash_password_into(password, salt, &mut *key).map_err(|e| format!("key derivation failed: {e}"))?;
        Ok(key)
    }
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

/// Associated data that binds a wrapped key to its slot parameters.
fn wrap_aad(kind: u8, params_and_salt: &[u8]) -> Vec<u8> {
    let mut aad = MAGIC.to_vec();
    aad.push(VERSION);
    aad.push(kind);
    aad.extend_from_slice(params_and_salt);
    aad
}

/// The authenticated header: magic, version and key slots.
#[derive(Clone)]
pub struct Header(Vec<u8>);

impl Header {
    /// A new header with one slot that wraps `dk`: password only, or
    /// password plus device secret.
    pub fn create(password: &[u8], device: Option<&[u8; 32]>, dk: &[u8; 32]) -> Result<Header, String> {
        Header::build(password, device, dk, &[])
    }

    /// The same header with a new password slot. There is never a
    /// password-only slot next to a device-secret slot: the weaker slot
    /// would decide the strength. Slots of unknown types are kept.
    pub fn with_password(&self, password: &[u8], device: Option<&[u8; 32]>, dk: &[u8; 32]) -> Result<Header, String> {
        let other: Vec<_> =
            self.slots().into_iter().filter(|(kind, _)| *kind != SLOT_PASSWORD && *kind != SLOT_DEVICE).collect();
        Header::build(password, device, dk, &other)
    }

    /// True when the vault cannot be opened with the password alone.
    pub fn needs_device_secret(&self) -> bool {
        let kinds: Vec<u8> = self.slots().iter().map(|(kind, _)| *kind).collect();
        kinds.contains(&SLOT_DEVICE) && !kinds.contains(&SLOT_PASSWORD)
    }

    fn build(
        password: &[u8],
        device: Option<&[u8; 32]>,
        dk: &[u8; 32],
        other: &[(u8, &[u8])],
    ) -> Result<Header, String> {
        let slot_kind = if device.is_some() { SLOT_DEVICE } else { SLOT_PASSWORD };
        let kdf = DEFAULT_KDF;
        let mut body = Vec::with_capacity(PASSWORD_SLOT_LEN);
        body.extend_from_slice(&kdf.m_kib.to_le_bytes());
        body.extend_from_slice(&kdf.t.to_le_bytes());
        body.extend_from_slice(&kdf.p.to_le_bytes());
        body.extend_from_slice(&random::<16>());
        let kek = kdf.derive(password, &body[12..28], device)?;
        let nonce = random::<NONCE>();
        let wrapped = cipher(&kek)
            .encrypt((&nonce).into(), Payload { msg: dk, aad: &wrap_aad(slot_kind, &body) })
            .map_err(|_| "cannot wrap the data key")?;
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&wrapped);

        let mut h = MAGIC.to_vec();
        h.extend_from_slice(&[VERSION, 1 + other.len() as u8]);
        for (kind, slot) in std::iter::once((slot_kind, &body[..])).chain(other.iter().copied()) {
            h.push(kind);
            h.extend_from_slice(&(slot.len() as u16).to_le_bytes());
            h.extend_from_slice(slot);
        }
        Ok(Header(h))
    }

    /// Splits a file into header and body. Checks structure only; nothing is
    /// trusted until `unwrap_key` or `open` succeeds.
    pub fn parse(file: &[u8]) -> Result<(Header, &[u8]), String> {
        if file.len() > MAX_FILE {
            return Err("vault file is too large".into());
        }
        if file.len() < 6 || &file[..4] != MAGIC {
            return Err("not a sejf vault file".into());
        }
        if file[4] != VERSION {
            return Err(format!("unsupported vault format version {}", file[4]));
        }
        let mut pos = 6;
        for _ in 0..file[5].min(MAX_SLOTS) {
            let head = file.get(pos..pos + 3).ok_or("vault header is cut short")?;
            pos += 3 + u16::from_le_bytes([head[1], head[2]]) as usize;
        }
        if file[5] > MAX_SLOTS {
            return Err("vault header has too many key slots".into());
        }
        if file[5] == 0 || file.len() < pos + NONCE + TAG {
            return Err("vault header is cut short".into());
        }
        Ok((Header(file[..pos].to_vec()), &file[pos..]))
    }

    fn slots(&self) -> Vec<(u8, &[u8])> {
        let h = &self.0;
        let mut out = Vec::new();
        let mut pos = 6;
        while pos + 3 <= h.len() {
            let len = u16::from_le_bytes([h[pos + 1], h[pos + 2]]) as usize;
            out.push((h[pos], &h[pos + 3..pos + 3 + len]));
            pos += 3 + len;
        }
        out
    }

    pub fn cost_notice(&self) -> Option<String> {
        self.slots().into_iter().find_map(|(kind, slot)| {
            if !matches!(kind, SLOT_PASSWORD | SLOT_DEVICE) || slot.len() != PASSWORD_SLOT_LEN { return None; }
            let memory = u32::from_le_bytes(slot[..4].try_into().ok()?);
            let passes = u32::from_le_bytes(slot[4..8].try_into().ok()?);
            (memory > DEFAULT_KDF.m_kib || passes > DEFAULT_KDF.t).then(||
                format!("This file requests an unusually expensive password check ({memory} KiB, {passes} passes). Press Esc to cancel."))
        })
    }

    /// Tries every slot we can use. Unknown slot types are skipped.
    pub fn unwrap_key(&self, password: &[u8], device: Option<&[u8; 32]>) -> Result<Zeroizing<[u8; 32]>, String> {
        let (mut tried, mut tried_device, mut missing_device) = (false, false, false);
        // One password slot only. More would give someone who can replace
        // the file several password guesses, or a very slow unlock, per try.
        let ours = |kind: u8| kind == SLOT_PASSWORD || kind == SLOT_DEVICE;
        if self.slots().iter().filter(|(kind, _)| ours(*kind)).count() > 1 {
            return Err("the vault has more than one password slot".into());
        }
        for (kind, body) in self.slots() {
            if !(kind == SLOT_PASSWORD || kind == SLOT_DEVICE) || body.len() != PASSWORD_SLOT_LEN {
                continue;
            }
            if kind == SLOT_DEVICE && device.is_none() {
                missing_device = true;
                continue;
            }
            let secret = if kind == SLOT_DEVICE { device } else { None };
            tried_device |= kind == SLOT_DEVICE;
            let num = |i: usize| u32::from_le_bytes(body[i..i + 4].try_into().unwrap());
            let kdf = Kdf { m_kib: num(0), t: num(4), p: num(8) };
            if !kdf.in_range() {
                return Err("key derivation parameters in the vault are out of range".into());
            }
            tried = true;
            let kek = kdf.derive(password, &body[12..28], secret)?;
            let opened = cipher(&kek).decrypt(
                <&[u8; NONCE]>::try_from(&body[28..52]).unwrap().into(),
                Payload { msg: &body[52..], aad: &wrap_aad(kind, &body[..28]) },
            );
            if let Ok(dk) = opened {
                let dk = Zeroizing::new(dk);
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&dk);
                return Ok(key);
            }
        }
        Err(match (tried, tried_device, missing_device) {
            (true, true, _) => WRONG_PASSWORD_OR_SECRET,
            (true, false, _) => WRONG_PASSWORD,
            (false, _, true) => NEEDS_DEVICE_SECRET,
            (false, _, false) => "the vault has no password slot",
        }
        .into())
    }
}

/// Encrypts `plain` and returns the whole file.
pub fn seal(header: &Header, dk: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    assert!(plain.len() < MAX_FILE, "payload too large");
    let total = (4 + plain.len()).div_ceil(PAD) * PAD;
    let mut padded = Zeroizing::new(Vec::with_capacity(total));
    padded.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    padded.extend_from_slice(plain);
    padded.resize(total, 0);

    let nonce = random::<NONCE>();
    let ct = cipher(dk)
        .encrypt((&nonce).into(), Payload { msg: &padded, aad: &header.0 })
        .expect("payload encryption cannot fail");
    let mut file = header.0.clone();
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&ct);
    file
}

/// Decrypts a file body. Fails if the header or the body was changed.
pub fn open(header: &Header, dk: &[u8; 32], body: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let Some((nonce, ct)) = body.split_first_chunk::<NONCE>().filter(|(_, ct)| ct.len() >= TAG) else {
        return Err("vault file is cut short".into());
    };
    let padded =
        Zeroizing::new(cipher(dk).decrypt(nonce.into(), Payload { msg: ct, aad: &header.0 }).map_err(|_| OTHER_KEY)?);
    let len = padded.get(..4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    match len.and_then(|len| len.checked_add(4).and_then(|end| padded.get(4..end))) {
        Some(plain) => Ok(Zeroizing::new(plain.to_vec())),
        None => Err("vault payload has a bad length".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Computed with argon2 0.5.3, chacha20poly1305 0.10.1 and blake2 0.10.6.
    /// A library update must not change what is in existing files.
    #[test]
    fn crypto_output_matches_earlier_libraries() {
        let kdf = Kdf { m_kib: 64, t: 1, p: 1 };
        let plain = kdf.derive(b"password", &[7; 16], None).unwrap();
        let with_secret = kdf.derive(b"password", &[7; 16], Some(&[9; 32])).unwrap();
        let ct = cipher(&plain).encrypt((&[5; NONCE]).into(), Payload { msg: b"data", aad: b"aad" }).unwrap();
        assert_eq!(crate::secret::hex(&*plain), "0c942bca9ed020b5e04d9a95ac32b2b0cbfa78e2635489e9455d5a5d07b3de83");
        assert_eq!(
            crate::secret::hex(&*with_secret),
            "49c31b1e1290da61b7c3a3ee4bf306b554b5f1ab088f8fd07a7718717c1a7d3b"
        );
        assert_eq!(crate::secret::hex(&ct), "7872a02e08f01857f0a962f7f818233483a4fceb");
        assert_eq!(crate::secret::fingerprint(&[1; 32]), "5da8bcf5e934a097c5a5a62fa8dd942d");
    }

    fn sample() -> (Header, [u8; 32], Vec<u8>) {
        let dk = [9u8; 32];
        let header = Header::create(b"correct horse", None, &dk).unwrap();
        let file = seal(&header, &dk, b"{\"secret\":1}");
        (header, dk, file)
    }

    #[test]
    fn round_trip() {
        let (_, dk, file) = sample();
        let (header, body) = Header::parse(&file).unwrap();
        assert_eq!(*header.unwrap_key(b"correct horse", None).unwrap(), dk);
        assert_eq!(&**open(&header, &dk, body).unwrap(), b"{\"secret\":1}");
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (header, ..) = sample();
        assert_eq!(header.unwrap_key(b"wrong", None).unwrap_err(), "wrong password");
    }

    #[test]
    fn any_changed_byte_is_detected() {
        let (_, dk, file) = sample();
        for i in 0..file.len() {
            let mut bad = file.clone();
            bad[i] ^= 1;
            let ok = Header::parse(&bad)
                .is_ok_and(|(h, body)| h.unwrap_key(b"correct horse", None).is_ok() && open(&h, &dk, body).is_ok());
            assert!(!ok, "change at byte {i} was not detected");
        }
    }

    #[test]
    fn truncated_files_do_not_panic() {
        let (_, dk, file) = sample();
        for len in 0..file.len() {
            if let Ok((h, body)) = Header::parse(&file[..len]) {
                assert!(open(&h, &dk, body).is_err());
            }
        }
    }

    #[test]
    fn size_is_padded_and_nonce_is_fresh() {
        let (header, dk, file) = sample();
        let longer = seal(&header, &dk, &[b'x'; 3000]);
        assert_eq!(file.len(), longer.len());
        assert_ne!(file, seal(&header, &dk, b"{\"secret\":1}"));
    }

    #[test]
    fn weak_kdf_parameters_are_refused() {
        let (header, ..) = sample();
        let mut raw = header.0.clone();
        raw[9..13].copy_from_slice(&1u32.to_le_bytes());
        assert!(Header(raw).unwrap_key(b"correct horse", None).unwrap_err().contains("out of range"));
    }

    #[test]
    fn password_change_keeps_other_slots() {
        let (header, dk, _) = sample();
        let mut raw = header.0.clone();
        raw[5] = 2;
        raw.extend_from_slice(&[77, 3, 0, 1, 2, 3]);
        let changed = Header(raw).with_password(b"new one", None, &dk).unwrap();
        assert_eq!(*changed.unwrap_key(b"new one", None).unwrap(), dk);
        assert!(changed.unwrap_key(b"correct horse", None).is_err());
        assert!(changed.slots().contains(&(77, &[1u8, 2, 3][..])));
    }

    #[test]
    fn device_secret_slot() {
        let (dk, dev) = ([9u8; 32], [5u8; 32]);
        let header = Header::create(b"pw", Some(&dev), &dk).unwrap();
        assert!(header.needs_device_secret());
        assert_eq!(*header.unwrap_key(b"pw", Some(&dev)).unwrap(), dk);
        assert_eq!(header.unwrap_key(b"pw", None).unwrap_err(), NEEDS_DEVICE_SECRET);
        assert_eq!(header.unwrap_key(b"pw", Some(&[6u8; 32])).unwrap_err(), WRONG_PASSWORD_OR_SECRET);
        assert_eq!(header.unwrap_key(b"no", Some(&dev)).unwrap_err(), WRONG_PASSWORD_OR_SECRET);
        // Changing the slot type byte must not turn it into a password-only slot.
        let mut raw = header.0.clone();
        raw[6] = SLOT_PASSWORD;
        assert!(Header(raw).unwrap_key(b"pw", None).is_err());
        // Back to password only: the device slot is gone, not kept beside it.
        let plain = header.with_password(b"pw2", None, &dk).unwrap();
        assert!(!plain.needs_device_secret() && plain.slots().len() == 1);
        assert_eq!(*plain.unwrap_key(b"pw2", None).unwrap(), dk);
    }

    #[test]
    fn too_many_slots_are_refused() {
        let (_, _, mut file) = sample();
        file[5] = 200;
        assert!(Header::parse(&file).is_err());
    }

    #[test]
    fn unknown_slots_are_skipped() {
        let (header, dk, _) = sample();
        let mut raw = header.0[..5].to_vec();
        raw.extend_from_slice(&[2, 77, 3, 0, 1, 2, 3]);
        raw.extend_from_slice(&header.0[6..]);
        // The wrapped key does not cover the slot list, so it still opens.
        assert_eq!(*Header(raw).unwrap_key(b"correct horse", None).unwrap(), dk);
    }
}
