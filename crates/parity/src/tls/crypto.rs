//! Криптография пробного клиента: выработка ключей TLS 1.0–1.3, защита
//! записей и обмен ключами.
//!
//! Клиент проверяет чужой сервер и не передаёт секретов, поэтому операции с
//! большими числами не защищены от замеров времени. Для защиты реального
//! трафика этот код не предназначен.
#![allow(clippy::indexing_slicing)] // индексы ограничены размерами массивов фиксированной длины

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use ml_kem::{Decapsulate, KeyExport};
use num_bigint::BigUint;
use ring::{aead, agreement, rand::SecureRandom};
use sha1::Digest;

use crate::data;

/// Хеш рукопожатия.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    /// MD5 и SHA-1 вместе: TLS 1.0 и 1.1.
    Md5Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

impl Hash {
    /// Хеш от данных.
    #[must_use]
    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5Sha1 => [md5(bytes), sha1(bytes)].concat(),
            Self::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
            Self::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
        }
    }

    /// Длина хеша.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Md5Sha1 => 36,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// HMAC; для MD5+SHA-1 не определён и возвращает пусто.
    #[must_use]
    pub fn hmac(self, key: &[u8], bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Md5Sha1 => Vec::new(),
            Self::Sha256 => MacAlg::Sha256.mac(key, bytes),
            Self::Sha384 => MacAlg::Sha384.mac(key, bytes),
        }
    }
}

/// MD5.
#[must_use]
pub fn md5(bytes: &[u8]) -> Vec<u8> {
    md5::Md5::digest(bytes).to_vec()
}

/// SHA-1.
#[must_use]
pub fn sha1(bytes: &[u8]) -> Vec<u8> {
    sha1::Sha1::digest(bytes).to_vec()
}

/// SHA-256.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    sha2::Sha256::digest(bytes).to_vec()
}

/// Код аутентификации записей.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum MacAlg {
    Null,
    Md5,
    Sha1,
    Sha256,
    Sha384,
}

macro_rules! hmac_with {
    ($digest:ty, $key:expr, $bytes:expr) => {
        <Hmac<$digest> as Mac>::new_from_slice($key)
            .map(|mut mac| {
                mac.update($bytes);
                mac.finalize().into_bytes().to_vec()
            })
            .unwrap_or_default()
    };
}

impl MacAlg {
    /// HMAC от данных.
    #[must_use]
    pub fn mac(self, key: &[u8], bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Null => Vec::new(),
            Self::Md5 => hmac_with!(md5::Md5, key, bytes),
            Self::Sha1 => hmac_with!(sha1::Sha1, key, bytes),
            Self::Sha256 => hmac_with!(sha2::Sha256, key, bytes),
            Self::Sha384 => hmac_with!(sha2::Sha384, key, bytes),
        }
    }

    /// Длина ключа и результата.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Null => 0,
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// MAC из SSLv3 (RFC 6101, 5.2.3.1).
    fn ssl3(self, key: &[u8], bytes: &[u8]) -> Vec<u8> {
        let pad = if self == Self::Md5 { 48 } else { 40 };
        let hash = |bytes: &[u8]| {
            if self == Self::Md5 {
                md5(bytes)
            } else {
                sha1(bytes)
            }
        };
        let inner = hash(&[key, &vec![0x36; pad], bytes].concat());
        hash(&[key, &vec![0x5c; pad], &inner].concat())
    }
}

fn p_hash(alg: MacAlg, secret: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 48);
    let mut a = alg.mac(secret, seed);
    while out.len() < len {
        out.extend(alg.mac(secret, &[a.as_slice(), seed].concat()));
        a = alg.mac(secret, &a);
    }
    out.truncate(len);
    out
}

/// PRF из TLS 1.0–1.2 и KDF из SSLv3 (метка в SSLv3 не участвует).
#[must_use]
pub fn prf(ssl3: bool, hash: Hash, secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    if ssl3 {
        let mut out = Vec::new();
        let mut round = 0u8;
        while out.len() < len {
            let salt = vec![b'A' + round; usize::from(round) + 1];
            out.extend(md5(
                &[secret, &sha1(&[&salt, secret, seed].concat())].concat()
            ));
            round += 1;
        }
        out.truncate(len);
        return out;
    }
    let seed = [label.as_bytes(), seed].concat();
    match hash {
        Hash::Md5Sha1 => {
            let half = secret.len().div_ceil(2);
            let left = p_hash(MacAlg::Md5, &secret[..half], &seed, len);
            let right = p_hash(MacAlg::Sha1, &secret[secret.len() - half..], &seed, len);
            left.iter().zip(right).map(|(a, b)| a ^ b).collect()
        }
        Hash::Sha256 => p_hash(MacAlg::Sha256, secret, &seed, len),
        Hash::Sha384 => p_hash(MacAlg::Sha384, secret, &seed, len),
    }
}

/// HKDF-Expand-Label из TLS 1.3. `prefix` отличает черновики до 20-го.
#[must_use]
pub fn expand_label(hash: Hash, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let label = [b"tls13 ", label.as_bytes()].concat();
    let mut info = u16::try_from(len).unwrap_or(0).to_be_bytes().to_vec();
    info.push(u8::try_from(label.len()).unwrap_or(0));
    info.extend(&label);
    info.push(u8::try_from(context.len()).unwrap_or(0));
    info.extend(context);
    let (mut out, mut block, mut counter) = (Vec::new(), Vec::new(), 1u8);
    while out.len() < len {
        block = hash.hmac(secret, &[block.as_slice(), &info, &[counter]].concat());
        out.extend(&block);
        counter += 1;
    }
    out.truncate(len);
    out
}

/// Случайные байты.
#[must_use]
pub fn random(len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    let _ = ring::rand::SystemRandom::new().fill(&mut out);
    out
}

/// Алгоритм защиты записей.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Bulk {
    Null,
    Rc4,
    TripleDes,
    AesCbc,
    AesGcm,
    AesCcm {
        tag: usize,
    },
    ChaCha20,
    /// Наборы TLS 1.3 без шифрования, только HMAC (RFC 9150).
    Integrity,
}

/// Параметры набора шифров, которые нужны клиенту.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Suite {
    pub code: u16,
    pub bulk: Bulk,
    pub key: usize,
    pub mac: MacAlg,
    pub hash: Hash,
    pub kx: Kx,
}

/// Обмен ключами набора.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Kx {
    Rsa,
    Dhe,
    Ecdhe,
    Tls13,
}

impl Suite {
    /// Набор по коду; `None`, если клиент не умеет довести его до конца.
    #[must_use]
    pub fn new(code: u16) -> Option<Self> {
        let info = data::cipher(code)?;
        let kx = match (info.kx, info.au) {
            ("any", _) => Kx::Tls13,
            ("RSA", "RSA") => Kx::Rsa,
            ("DH", "RSA" | "DSS" | "None") => Kx::Dhe,
            ("ECDH", "RSA" | "ECDSA" | "None") => Kx::Ecdhe,
            _ => return None,
        };
        if info.rfc.ends_with("_OLD") || info.export {
            return None;
        }
        let bits = info.bits().unwrap_or(0);
        let (bulk, key) = match (info.enc_name(), bits) {
            ("None", _) if kx == Kx::Tls13 => (Bulk::Integrity, 0),
            ("None", _) => (Bulk::Null, 0),
            ("RC4", 128) => (Bulk::Rc4, 16),
            ("3DES", _) => (Bulk::TripleDes, 24),
            ("AES", 128) => (Bulk::AesCbc, 16),
            ("AES", 256) => (Bulk::AesCbc, 32),
            ("AESGCM", 128) => (Bulk::AesGcm, 16),
            ("AESGCM", 256) => (Bulk::AesGcm, 32),
            ("AESCCM", 128) => (Bulk::AesCcm { tag: 16 }, 16),
            ("AESCCM", 256) => (Bulk::AesCcm { tag: 16 }, 32),
            ("AESCCM8", 128) => (Bulk::AesCcm { tag: 8 }, 16),
            ("AESCCM8", 256) => (Bulk::AesCcm { tag: 8 }, 32),
            ("ChaCha20", 256) => (Bulk::ChaCha20, 32),
            _ => return None,
        };
        let mac = match info.mac {
            "MD5" => MacAlg::Md5,
            "SHA1" => MacAlg::Sha1,
            "SHA256" => MacAlg::Sha256,
            "SHA384" => MacAlg::Sha384,
            _ => MacAlg::Null,
        };
        let hash = if info.rfc.ends_with("SHA384") {
            Hash::Sha384
        } else {
            Hash::Sha256
        };
        Some(Self {
            code,
            bulk,
            key,
            mac,
            hash,
            kx,
        })
    }

    /// Длина фиксированной части IV в блоке ключей TLS 1.0–1.2.
    #[must_use]
    pub const fn iv(&self, explicit: bool) -> usize {
        match self.bulk {
            Bulk::AesGcm | Bulk::AesCcm { .. } => 4,
            Bulk::ChaCha20 => 12,
            Bulk::AesCbc if !explicit => 16,
            Bulk::TripleDes if !explicit => 8,
            _ => 0,
        }
    }
}

/// Защита одного направления соединения.
pub struct Protector {
    suite: Suite,
    version: u16,
    key: Vec<u8>,
    iv: Vec<u8>,
    mac_key: Vec<u8>,
    seq: u64,
    rc4: Option<Rc4>,
    aad: bool,
}

impl Protector {
    /// Состояние для TLS 1.0–1.2 и SSLv3.
    #[must_use]
    pub fn legacy(suite: Suite, version: u16, mac_key: Vec<u8>, key: Vec<u8>, iv: Vec<u8>) -> Self {
        let rc4 = (suite.bulk == Bulk::Rc4).then(|| Rc4::new(&key));
        Self {
            suite,
            version,
            key,
            iv,
            mac_key,
            seq: 0,
            rc4,
            aad: true,
        }
    }

    /// Состояние для TLS 1.3 из секрета направления. `aad` выключается для
    /// черновиков до 25-го: там заголовок записи не проверялся.
    #[must_use]
    pub fn tls13(suite: Suite, secret: &[u8], aad: bool) -> Self {
        let (key_len, iv_len) = match suite.bulk {
            Bulk::Integrity => (suite.hash.size(), suite.hash.size()),
            _ => (suite.key, 12),
        };
        let key = expand_label(suite.hash, secret, "key", &[], key_len);
        let iv = expand_label(suite.hash, secret, "iv", &[], iv_len);
        Self {
            suite,
            version: 0x0304,
            key,
            iv,
            mac_key: Vec::new(),
            seq: 0,
            rc4: None,
            aad,
        }
    }

    fn header(&self, kind: u8, len: usize) -> Vec<u8> {
        let mut out = self.seq.to_be_bytes().to_vec();
        out.push(kind);
        if self.version > 0x0300 {
            out.extend(self.version.to_be_bytes());
        }
        out.extend(u16::try_from(len).unwrap_or(0).to_be_bytes());
        out
    }

    fn mac(&self, kind: u8, body: &[u8]) -> Vec<u8> {
        let bytes = [self.header(kind, body.len()).as_slice(), body].concat();
        if self.version == 0x0300 {
            self.suite.mac.ssl3(&self.mac_key, &bytes)
        } else {
            self.suite.mac.mac(&self.mac_key, &bytes)
        }
    }

    fn nonce_xor(&self) -> Vec<u8> {
        let mut nonce = self.iv.clone();
        let start = nonce.len().saturating_sub(8);
        for (slot, byte) in nonce.iter_mut().skip(start).zip(self.seq.to_be_bytes()) {
            *slot ^= byte;
        }
        nonce
    }

    fn aead_seal(&self, nonce: &[u8], aad: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        match self.suite.bulk {
            Bulk::AesCcm { tag } => ccm(&self.key, nonce, aad, body, tag, true),
            Bulk::Integrity => {
                let tag = self
                    .suite
                    .hash
                    .hmac(&self.key, &[nonce, aad, body].concat());
                Some([body, &tag].concat())
            }
            _ => {
                let mut out = body.to_vec();
                let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
                self.ring_key()?
                    .seal_in_place_append_tag(nonce, aead::Aad::from(aad), &mut out)
                    .ok()?;
                Some(out)
            }
        }
    }

    fn aead_open(&self, nonce: &[u8], aad: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        match self.suite.bulk {
            Bulk::AesCcm { tag } => ccm(&self.key, nonce, aad, body, tag, false),
            Bulk::Integrity => {
                let (text, tag) =
                    body.split_at_checked(body.len().checked_sub(self.suite.hash.size())?)?;
                (self
                    .suite
                    .hash
                    .hmac(&self.key, &[nonce, aad, text].concat())
                    == tag)
                    .then(|| text.to_vec())
            }
            _ => {
                let mut out = body.to_vec();
                let nonce = aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
                let len = self
                    .ring_key()?
                    .open_in_place(nonce, aead::Aad::from(aad), &mut out)
                    .ok()?
                    .len();
                out.truncate(len);
                Some(out)
            }
        }
    }

    fn ring_key(&self) -> Option<aead::LessSafeKey> {
        let alg = match (self.suite.bulk, self.suite.key) {
            (Bulk::AesGcm, 16) => &aead::AES_128_GCM,
            (Bulk::AesGcm, 32) => &aead::AES_256_GCM,
            (Bulk::ChaCha20, _) => &aead::CHACHA20_POLY1305,
            _ => return None,
        };
        Some(aead::LessSafeKey::new(
            aead::UnboundKey::new(alg, &self.key).ok()?,
        ))
    }

    /// Шифрует фрагмент и возвращает тело записи и внешний тип.
    pub fn seal(&mut self, kind: u8, body: &[u8]) -> Option<(u8, Vec<u8>)> {
        let explicit = self.seq.to_be_bytes();
        let sealed = if self.version == 0x0304 {
            let inner = [body, &[kind]].concat();
            let tag = match self.suite.bulk {
                Bulk::AesCcm { tag } => tag,
                Bulk::Integrity => self.suite.hash.size(),
                _ => 16,
            };
            let len = u16::try_from(inner.len() + tag).ok()?.to_be_bytes();
            let header = [0x17, 3, 3, len[0], len[1]];
            let header = if self.aad { &header[..] } else { &[] };
            let out = self.aead_seal(&self.nonce_xor(), header, &inner)?;
            self.seq += 1;
            return Some((0x17, out));
        } else {
            match self.suite.bulk {
                Bulk::AesGcm | Bulk::AesCcm { .. } => {
                    let nonce = [self.iv.as_slice(), &explicit].concat();
                    let out = self.aead_seal(&nonce, &self.header(kind, body.len()), body)?;
                    [explicit.as_slice(), &out].concat()
                }
                Bulk::ChaCha20 => {
                    self.aead_seal(&self.nonce_xor(), &self.header(kind, body.len()), body)?
                }
                Bulk::Null | Bulk::Integrity => [body, &self.mac(kind, body)].concat(),
                Bulk::Rc4 => {
                    let mut out = [body, &self.mac(kind, body)].concat();
                    self.rc4.as_mut()?.apply(&mut out);
                    out
                }
                Bulk::AesCbc | Bulk::TripleDes => {
                    let block = if self.suite.bulk == Bulk::AesCbc {
                        16
                    } else {
                        8
                    };
                    let mut plain = [body, &self.mac(kind, body)].concat();
                    let pad = block - 1 - plain.len() % block;
                    plain.extend(vec![u8::try_from(pad).ok()?; pad + 1]);
                    let iv = if self.version >= 0x0302 {
                        random(block)
                    } else {
                        self.iv.clone()
                    };
                    let out = cbc(&self.key, &iv, &plain, block, true)?;
                    if self.version >= 0x0302 {
                        [iv, out].concat()
                    } else {
                        self.iv = out[out.len() - block..].to_vec();
                        out
                    }
                }
            }
        };
        self.seq += 1;
        Some((kind, sealed))
    }

    /// Расшифровывает тело записи и возвращает настоящий тип и содержимое.
    pub fn open(&mut self, kind: u8, version: [u8; 2], body: &[u8]) -> Option<(u8, Vec<u8>)> {
        if self.version == 0x0304 {
            let len = u16::try_from(body.len()).ok()?.to_be_bytes();
            let header = [kind, version[0], version[1], len[0], len[1]];
            let header = if self.aad { &header[..] } else { &[] };
            let mut plain = self.aead_open(&self.nonce_xor(), header, body)?;
            self.seq += 1;
            while plain.last() == Some(&0) {
                plain.pop();
            }
            let kind = plain.pop()?;
            return Some((kind, plain));
        }
        let plain = match self.suite.bulk {
            Bulk::AesGcm | Bulk::AesCcm { .. } => {
                let (explicit, sealed) = body.split_at_checked(8)?;
                let tag = if let Bulk::AesCcm { tag } = self.suite.bulk {
                    tag
                } else {
                    16
                };
                let nonce = [self.iv.as_slice(), explicit].concat();
                self.aead_open(
                    &nonce,
                    &self.header(kind, sealed.len().checked_sub(tag)?),
                    sealed,
                )?
            }
            Bulk::ChaCha20 => self.aead_open(
                &self.nonce_xor(),
                &self.header(kind, body.len().checked_sub(16)?),
                body,
            )?,
            _ => {
                let mut plain = match self.suite.bulk {
                    Bulk::Rc4 => {
                        let mut out = body.to_vec();
                        self.rc4.as_mut()?.apply(&mut out);
                        out
                    }
                    Bulk::AesCbc | Bulk::TripleDes => {
                        let block = if self.suite.bulk == Bulk::AesCbc {
                            16
                        } else {
                            8
                        };
                        let (iv, sealed) = if self.version >= 0x0302 {
                            body.split_at_checked(block)?
                        } else {
                            (self.iv.as_slice(), body)
                        };
                        let mut out = cbc(&self.key, iv, sealed, block, false)?;
                        self.iv = sealed.get(sealed.len().checked_sub(block)?..)?.to_vec();
                        let pad = usize::from(*out.last()?);
                        out.truncate(out.len().checked_sub(pad + 1)?);
                        out
                    }
                    _ => body.to_vec(),
                };
                let tag = plain.split_off(plain.len().checked_sub(self.suite.mac.size())?);
                (self.mac(kind, &plain) == tag).then_some(plain)?
            }
        };
        self.seq += 1;
        Some((kind, plain))
    }
}

struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut state: [u8; 256] = std::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, usize::from(j));
        }
        Self { state, i: 0, j: 0 }
    }

    fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.state[usize::from(self.i)]);
            self.state.swap(usize::from(self.i), usize::from(self.j));
            let sum = self.state[usize::from(self.i)].wrapping_add(self.state[usize::from(self.j)]);
            *byte ^= self.state[usize::from(sum)];
        }
    }
}

enum BlockCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
    Des3(Box<des::TdesEde3>),
}

impl BlockCipher {
    fn new(key: &[u8], block: usize) -> Option<Self> {
        Some(match (block, key.len()) {
            (16, 16) => Self::Aes128(Box::new(aes::Aes128::new_from_slice(key).ok()?)),
            (16, 32) => Self::Aes256(Box::new(aes::Aes256::new_from_slice(key).ok()?)),
            (8, 24) => Self::Des3(Box::new(des::TdesEde3::new_from_slice(key).ok()?)),
            _ => return None,
        })
    }

    fn apply(&self, block: &mut [u8], encrypt: bool) {
        match (self, encrypt) {
            (Self::Aes128(c), true) => c.encrypt_block(GenericArray::from_mut_slice(block)),
            (Self::Aes128(c), false) => c.decrypt_block(GenericArray::from_mut_slice(block)),
            (Self::Aes256(c), true) => c.encrypt_block(GenericArray::from_mut_slice(block)),
            (Self::Aes256(c), false) => c.decrypt_block(GenericArray::from_mut_slice(block)),
            (Self::Des3(c), true) => c.encrypt_block(GenericArray::from_mut_slice(block)),
            (Self::Des3(c), false) => c.decrypt_block(GenericArray::from_mut_slice(block)),
        }
    }
}

fn cbc(key: &[u8], iv: &[u8], input: &[u8], block: usize, encrypt: bool) -> Option<Vec<u8>> {
    if input.is_empty() || !input.len().is_multiple_of(block) || iv.len() != block {
        return None;
    }
    let cipher = BlockCipher::new(key, block)?;
    let mut out = input.to_vec();
    let mut prev = iv.to_vec();
    for chunk in out.chunks_exact_mut(block) {
        if encrypt {
            chunk.iter_mut().zip(&prev).for_each(|(a, b)| *a ^= b);
            cipher.apply(chunk, true);
            prev.copy_from_slice(chunk);
        } else {
            let sealed = chunk.to_vec();
            cipher.apply(chunk, false);
            chunk.iter_mut().zip(&prev).for_each(|(a, b)| *a ^= b);
            prev = sealed;
        }
    }
    Some(out)
}

/// AES-CCM (RFC 3610) с нонсом 12 байт и трёхбайтовой длиной.
fn ccm(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    input: &[u8],
    tag: usize,
    encrypt: bool,
) -> Option<Vec<u8>> {
    let cipher = BlockCipher::new(key, 16)?;
    let (body, received) = if encrypt {
        (input, &[][..])
    } else {
        input.split_at_checked(input.len().checked_sub(tag)?)?
    };
    let counter = |index: usize| {
        let mut block = [0u8; 16];
        block[0] = 2;
        block[1..13].copy_from_slice(nonce);
        block[13..].copy_from_slice(&u32::try_from(index).unwrap_or(0).to_be_bytes()[1..]);
        cipher.apply(&mut block, true);
        block
    };
    if nonce.len() != 12 {
        return None;
    }
    let mut out = body.to_vec();
    for (index, chunk) in out.chunks_mut(16).enumerate() {
        chunk
            .iter_mut()
            .zip(counter(index + 1))
            .for_each(|(a, b)| *a ^= b);
    }
    let plain = if encrypt { body } else { &out };
    let mut state = [0u8; 16];
    state[0] = 0x40 | u8::try_from((tag - 2) / 2).ok()? << 3 | 2;
    state[1..13].copy_from_slice(nonce);
    state[13..].copy_from_slice(&u32::try_from(plain.len()).ok()?.to_be_bytes()[1..]);
    cipher.apply(&mut state, true);
    let aad = [&u16::try_from(aad.len()).ok()?.to_be_bytes()[..], aad].concat();
    for chunk in aad.chunks(16).chain(plain.chunks(16)) {
        state.iter_mut().zip(chunk).for_each(|(a, b)| *a ^= b);
        cipher.apply(&mut state, true);
    }
    let mask = counter(0);
    let computed: Vec<u8> = state
        .iter()
        .zip(mask)
        .take(tag)
        .map(|(a, b)| a ^ b)
        .collect();
    if encrypt {
        out.extend(computed);
        return Some(out);
    }
    (computed == received).then_some(out)
}

struct Curve {
    group: u16,
    len: usize,
    p: &'static str,
    a: &'static str,
    gx: &'static str,
    gy: &'static str,
    n: &'static str,
}

/// Простые кривые. Обмен ключами на P-256 и P-384 делает ring, здесь они
/// нужны для проверки подписей. Параметры выданы
/// `openssl ecparam -param_enc explicit`.
const CURVES: [Curve; 9] = [
    Curve {
        group: 0x17,
        len: 32,
        p: "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        a: "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
        gx: "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        gy: "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        n: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    },
    Curve {
        group: 0x18,
        len: 48,
        p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        a: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
        gx: "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        gy: "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        n: "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
    },
    Curve {
        group: 0x13,
        len: 24,
        p: "fffffffffffffffffffffffffffffffeffffffffffffffff",
        a: "fffffffffffffffffffffffffffffffefffffffffffffffc",
        gx: "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
        gy: "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
        n: "ffffffffffffffffffffffff99def836146bc9b1b4d22831",
    },
    Curve {
        group: 0x15,
        len: 28,
        p: "ffffffffffffffffffffffffffffffff000000000000000000000001",
        a: "fffffffffffffffffffffffffffffffefffffffffffffffffffffffe",
        gx: "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        gy: "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
        n: "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
    },
    Curve {
        group: 0x16,
        len: 32,
        p: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        a: "0",
        gx: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        gy: "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        n: "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    },
    Curve {
        group: 0x19,
        len: 66,
        p: "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        a: "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
        gx: "c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        gy: "11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
        n: "1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
    },
    Curve {
        group: 0x1a,
        len: 32,
        p: "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
        a: "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
        gx: "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
        gy: "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
        n: "a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7",
    },
    Curve {
        group: 0x1b,
        len: 48,
        p: "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
        a: "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
        gx: "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
        gy: "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
        n: "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
    },
    Curve {
        group: 0x1c,
        len: 64,
        p: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
        a: "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
        gx: "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
        gy: "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
        n: "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069",
    },
];

fn big(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.as_bytes(), 16).unwrap_or_default()
}

fn fixed(value: &BigUint, len: usize) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    let mut out = vec![0; len.saturating_sub(bytes.len())];
    out.extend(bytes);
    out
}

/// Точка в координатах Якоби; `z = 0` означает бесконечность.
#[derive(Clone)]
struct Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

struct Field {
    p: BigUint,
    a: BigUint,
}

impl Field {
    fn sub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        (a + &self.p - b % &self.p) % &self.p
    }

    fn double(&self, q: &Point) -> Point {
        let p = &self.p;
        if q.z == BigUint::ZERO || q.y == BigUint::ZERO {
            return Point {
                x: 1u8.into(),
                y: 1u8.into(),
                z: BigUint::ZERO,
            };
        }
        let yy = &q.y * &q.y % p;
        let s = 4u8 * &q.x * &yy % p;
        let zz = &q.z * &q.z % p;
        let m = (3u8 * &q.x * &q.x + &self.a * (&zz * &zz % p)) % p;
        let x = self.sub(&(&m * &m % p), &(2u8 * &s));
        let y = self.sub(&(&m * self.sub(&s, &x) % p), &(8u8 * &yy * &yy % p));
        let z = 2u8 * &q.y * &q.z % p;
        Point { x, y, z }
    }

    /// Сложение с точкой, у которой `z = 1`.
    fn add_affine(&self, q: &Point, x2: &BigUint, y2: &BigUint) -> Point {
        let p = &self.p;
        if q.z == BigUint::ZERO {
            return Point {
                x: x2.clone(),
                y: y2.clone(),
                z: 1u8.into(),
            };
        }
        let zz = &q.z * &q.z % p;
        let u2 = x2 * &zz % p;
        let s2 = y2 * (&zz * &q.z % p) % p;
        let h = self.sub(&u2, &q.x);
        let r = self.sub(&s2, &q.y);
        if h == BigUint::ZERO {
            return if r == BigUint::ZERO {
                self.double(q)
            } else {
                Point {
                    x: 1u8.into(),
                    y: 1u8.into(),
                    z: BigUint::ZERO,
                }
            };
        }
        let hh = &h * &h % p;
        let hhh = &hh * &h % p;
        let v = &q.x * &hh % p;
        let x = self.sub(&(&r * &r % p), &(&hhh + 2u8 * &v));
        let y = self.sub(&(&r * self.sub(&v, &x) % p), &(&q.y * &hhh % p));
        let z = &h * &q.z % p;
        Point { x, y, z }
    }

    fn mul(&self, k: &BigUint, x: &BigUint, y: &BigUint) -> Option<(BigUint, BigUint)> {
        let mut acc = Point {
            x: 1u8.into(),
            y: 1u8.into(),
            z: BigUint::ZERO,
        };
        for bit in (0..k.bits()).rev() {
            acc = self.double(&acc);
            if k.bit(bit) {
                acc = self.add_affine(&acc, x, y);
            }
        }
        if acc.z == BigUint::ZERO {
            return None;
        }
        let inv = acc.z.modpow(&(&self.p - 2u8), &self.p);
        let inv2 = &inv * &inv % &self.p;
        Some((
            &acc.x * &inv2 % &self.p,
            &acc.y * (&inv2 * &inv % &self.p) % &self.p,
        ))
    }
}

/// Проверяет подпись ECDSA. `None` означает неподдерживаемую кривую или
/// запись точки.
#[must_use]
pub fn ecdsa(group: u16, public: &[u8], digest: &[u8], r: &[u8], s: &[u8]) -> Option<bool> {
    let curve = CURVES.iter().find(|c| c.group == group)?;
    if public.len() != 2 * curve.len + 1 || public.first() != Some(&4) {
        return None;
    }
    let field = Field {
        p: big(curve.p),
        a: big(curve.a),
    };
    let n = big(curve.n);
    let (r, s) = (BigUint::from_bytes_be(r), BigUint::from_bytes_be(s));
    if [&r, &s].iter().any(|v| **v == BigUint::ZERO || **v >= n) {
        return Some(false);
    }
    let extra = (8 * u64::try_from(digest.len()).ok()?).saturating_sub(n.bits());
    let z = BigUint::from_bytes_be(digest) >> extra;
    let w = s.modinv(&n)?;
    let x = BigUint::from_bytes_be(&public[1..=curve.len]);
    let y = BigUint::from_bytes_be(&public[curve.len + 1..]);
    let left = field.mul(&(z * &w % &n), &big(curve.gx), &big(curve.gy));
    let Some((x2, y2)) = field.mul(&(&r * w % &n), &x, &y) else {
        return Some(false);
    };
    let sum = match left {
        Some((x, y)) => field.add_affine(
            &Point {
                x,
                y,
                z: 1u8.into(),
            },
            &x2,
            &y2,
        ),
        None => Point {
            x: x2,
            y: y2,
            z: 1u8.into(),
        },
    };
    if sum.z == BigUint::ZERO {
        return Some(false);
    }
    let inv = sum.z.modinv(&field.p)?;
    Some(sum.x * (&inv * &inv % &field.p) % &field.p % &n == r)
}

/// X448 (RFC 7748) на лестнице Монтгомери.
fn x448(scalar: &[u8], u: &[u8]) -> Vec<u8> {
    let p: BigUint = (BigUint::from(1u8) << 448u32) - (BigUint::from(1u8) << 224u32) - 1u8;
    let mut k = scalar.to_vec();
    k[0] &= 252;
    k[55] |= 128;
    let k = BigUint::from_bytes_le(&k);
    let x1 = BigUint::from_bytes_le(u) % &p;
    let sub = |a: &BigUint, b: &BigUint| (a + &p - b) % &p;
    let (mut x2, mut z2): (BigUint, BigUint) = (1u8.into(), BigUint::ZERO);
    let (mut x3, mut z3): (BigUint, BigUint) = (x1.clone(), 1u8.into());
    let mut swap = false;
    for bit in (0..448).rev() {
        let set = k.bit(bit);
        if swap != set {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = set;
        let a = (&x2 + &z2) % &p;
        let b = sub(&x2, &z2);
        let (aa, bb) = (&a * &a % &p, &b * &b % &p);
        let e = sub(&aa, &bb);
        let da = sub(&x3, &z3) * &a % &p;
        let cb = (&x3 + &z3) * &b % &p;
        let sum = (&da + &cb) % &p;
        let diff = sub(&da, &cb);
        x3 = &sum * &sum % &p;
        z3 = &x1 * (&diff * &diff % &p) % &p;
        x2 = &aa * &bb % &p;
        z2 = &e * (&aa + 39081u32 * &e) % &p;
    }
    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    let mut out = (x2 * z2.modpow(&(&p - 2u8), &p) % &p).to_bytes_le();
    out.resize(56, 0);
    out
}

/// Ключ ML-KEM одного из трёх размеров.
enum Lattice {
    K512(Box<ml_kem::DecapsulationKey512>),
    K768(Box<ml_kem::DecapsulationKey768>),
    K1024(Box<ml_kem::DecapsulationKey1024>),
}

impl Lattice {
    fn generate(size: usize) -> Option<(Self, Vec<u8>)> {
        let seed = ml_kem::Seed::try_from(random(64).as_slice()).ok()?;
        Some(match size {
            512 => {
                let key = ml_kem::DecapsulationKey512::from_seed(seed);
                let public = key.encapsulation_key().to_bytes().to_vec();
                (Self::K512(Box::new(key)), public)
            }
            768 => {
                let key = ml_kem::DecapsulationKey768::from_seed(seed);
                let public = key.encapsulation_key().to_bytes().to_vec();
                (Self::K768(Box::new(key)), public)
            }
            _ => {
                let key = ml_kem::DecapsulationKey1024::from_seed(seed);
                let public = key.encapsulation_key().to_bytes().to_vec();
                (Self::K1024(Box::new(key)), public)
            }
        })
    }

    fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::K512(key) => key.decapsulate_slice(sealed).ok().map(|s| s.to_vec()),
            Self::K768(key) => key.decapsulate_slice(sealed).ok().map(|s| s.to_vec()),
            Self::K1024(key) => key.decapsulate_slice(sealed).ok().map(|s| s.to_vec()),
        }
    }
}

enum Secret {
    /// Гибрид: ключ на кривой, длина его открытой части у сервера, ключ
    /// ML-KEM и порядок частей.
    Hybrid {
        classic: Box<Share>,
        point: usize,
        lattice: Lattice,
        lattice_first: bool,
    },
    Lattice(Lattice),
    Ring(
        agreement::EphemeralPrivateKey,
        &'static agreement::Algorithm,
    ),
    Curve(usize, BigUint),
    X448(Vec<u8>),
    Dh(BigUint, BigUint),
}

/// Эфемерный ключ клиента.
pub struct Share {
    /// Группа.
    pub group: u16,
    /// Открытый ключ в формате key_share.
    pub public: Vec<u8>,
    secret: Secret,
}

/// Группы, для которых клиент умеет вычислить общий секрет.
#[must_use]
pub fn computable(group: u16) -> bool {
    matches!(group, 0x17 | 0x18 | 0x1d | 0x1e | 0x1f..=0x21 | 0x100..=0x104 | 0x200..=0x202)
        || matches!(group, 0x11eb..=0x11ed)
        || CURVES.iter().any(|c| c.group == group)
}

impl Share {
    /// Создаёт ключ для группы.
    #[must_use]
    pub fn generate(group: u16) -> Option<Self> {
        let ring_alg = match group {
            0x17 => Some(&agreement::ECDH_P256),
            0x18 => Some(&agreement::ECDH_P384),
            0x1d => Some(&agreement::X25519),
            _ => None,
        };
        if let Some(alg) = ring_alg {
            let key =
                agreement::EphemeralPrivateKey::generate(alg, &ring::rand::SystemRandom::new())
                    .ok()?;
            let public = key.compute_public_key().ok()?.as_ref().to_vec();
            return Some(Self {
                group,
                public,
                secret: Secret::Ring(key, alg),
            });
        }
        if group == 0x1e {
            let key = random(56);
            let mut base = vec![0; 56];
            base[0] = 5;
            return Some(Self {
                group,
                public: x448(&key, &base),
                secret: Secret::X448(key),
            });
        }
        if let Some(size) = match group {
            0x200 => Some(512),
            0x201 => Some(768),
            0x202 => Some(1024),
            _ => None,
        } {
            let (key, public) = Lattice::generate(size)?;
            return Some(Self {
                group,
                public,
                secret: Secret::Lattice(key),
            });
        }
        if let Some((curve, size, lattice_first)) = match group {
            0x11eb => Some((0x17, 768, false)),
            0x11ec => Some((0x1d, 768, true)),
            0x11ed => Some((0x18, 1024, false)),
            _ => None,
        } {
            let classic = Box::new(Self::generate(curve)?);
            let (lattice, sealed) = Lattice::generate(size)?;
            let point = classic.public.len();
            let parts = [sealed, classic.public.clone()];
            let public = if lattice_first {
                parts.concat()
            } else {
                [&*parts[1], &*parts[0]].concat()
            };
            let secret = Secret::Hybrid {
                classic,
                point,
                lattice,
                lattice_first,
            };
            return Some(Self {
                group,
                public,
                secret,
            });
        }
        if let Some(name) = ffdhe_name(group) {
            return Self::dh(group, &ffdhe_prime(name)?, &[2]);
        }
        // Группы brainpool для TLS 1.3 (0x1f–0x21) используют те же кривые.
        let plain = if (0x1f..=0x21).contains(&group) {
            group - 5
        } else {
            group
        };
        let index = CURVES.iter().position(|c| c.group == plain)?;
        let curve = &CURVES[index];
        let key = BigUint::from_bytes_be(&random(curve.len)) % (big(curve.n) - 1u8) + 1u8;
        let (x, y) = Field {
            p: big(curve.p),
            a: big(curve.a),
        }
        .mul(&key, &big(curve.gx), &big(curve.gy))?;
        let public = [vec![4], fixed(&x, curve.len), fixed(&y, curve.len)].concat();
        Some(Self {
            group,
            public,
            secret: Secret::Curve(index, key),
        })
    }

    /// Ключ для произвольных параметров DH.
    #[must_use]
    pub fn dh(group: u16, p: &[u8], g: &[u8]) -> Option<Self> {
        let prime = BigUint::from_bytes_be(p);
        if prime <= BigUint::from(3u8) || p.len() > 2048 {
            return None;
        }
        let key = BigUint::from_bytes_be(&random(p.len().min(48))) + 2u8;
        let public = fixed(&BigUint::from_bytes_be(g).modpow(&key, &prime), p.len());
        Some(Self {
            group,
            public,
            secret: Secret::Dh(key, prime),
        })
    }

    /// Общий секрет с открытым ключом сервера. `strip` убирает ведущие нули,
    /// как требует DHE в TLS 1.0–1.2.
    #[must_use]
    pub fn agree(self, peer: &[u8], strip: bool) -> Option<Vec<u8>> {
        match self.secret {
            Secret::Lattice(key) => key.open(peer),
            Secret::Hybrid {
                classic,
                point,
                lattice,
                lattice_first,
            } => {
                if lattice_first {
                    let (sealed, tail) = peer.split_at_checked(peer.len().checked_sub(point)?)?;
                    Some([lattice.open(sealed)?, classic.agree(tail, false)?].concat())
                } else {
                    let (head, sealed) = peer.split_at_checked(point)?;
                    Some([classic.agree(head, false)?, lattice.open(sealed)?].concat())
                }
            }
            Secret::Ring(key, alg) => agreement::agree_ephemeral(
                key,
                &agreement::UnparsedPublicKey::new(alg, peer),
                <[u8]>::to_vec,
            )
            .ok(),
            Secret::Curve(index, key) => {
                let curve = &CURVES[index];
                if peer.len() != 2 * curve.len + 1 || peer.first() != Some(&4) {
                    return None;
                }
                let x = BigUint::from_bytes_be(&peer[1..=curve.len]);
                let y = BigUint::from_bytes_be(&peer[curve.len + 1..]);
                let (x, _) = Field {
                    p: big(curve.p),
                    a: big(curve.a),
                }
                .mul(&key, &x, &y)?;
                Some(fixed(&x, curve.len))
            }
            Secret::X448(key) => (peer.len() == 56).then(|| x448(&key, peer)),
            Secret::Dh(key, prime) => {
                let shared = BigUint::from_bytes_be(peer).modpow(&key, &prime);
                Some(if strip {
                    shared.to_bytes_be()
                } else {
                    fixed(&shared, prime.to_bytes_be().len())
                })
            }
        }
    }
}

/// Имя группы FFDHE по коду.
#[must_use]
pub const fn ffdhe_name(group: u16) -> Option<&'static str> {
    Some(match group {
        0x100 => "ffdhe2048",
        0x101 => "ffdhe3072",
        0x102 => "ffdhe4096",
        0x103 => "ffdhe6144",
        0x104 => "ffdhe8192",
        _ => return None,
    })
}

/// Простое число группы FFDHE из RFC 7919.
#[must_use]
pub fn ffdhe_prime(name: &str) -> Option<Vec<u8>> {
    let line = include_str!("../../data/common-primes.tsv")
        .lines()
        .find(|line| {
            line.split_once('\t')
                .is_some_and(|(_, label)| label.trim_matches('"') == format!("RFC7919/{name}"))
        })?;
    data::unhex(line.split('\t').next()?)
}

/// Шифрует premaster открытым ключом RSA (PKCS#1 v1.5).
#[must_use]
pub fn rsa_encrypt(modulus: &[u8], exponent: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let modulus = BigUint::from_bytes_be(modulus);
    let len = usize::try_from(modulus.bits().div_ceil(8)).ok()?;
    let pad = len.checked_sub(message.len() + 3)?;
    let filler: Vec<u8> = random(pad).into_iter().map(|b| b.max(1)).collect();
    let block = [&[0, 2][..], &filler, &[0], message].concat();
    Some(fixed(
        &BigUint::from_bytes_be(&block).modpow(&BigUint::from_bytes_be(exponent), &modulus),
        len,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        data::unhex(text).unwrap()
    }

    #[test]
    fn x448_matches_rfc7748() {
        let scalar = hex(concat!(
            "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121",
            "700a779c984c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"
        ));
        let u = hex(concat!(
            "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9",
            "814dc031ddbdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"
        ));
        let out = hex(concat!(
            "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239f",
            "e14fbaadeb445fc66a01b0779d98223961111e21766282f73dd96b6f"
        ));
        assert_eq!(x448(&scalar, &u), out);
    }

    #[test]
    fn every_group_agrees_with_itself() {
        for group in [
            0x13, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x100, 0x101,
        ] {
            let (a, b) = (
                Share::generate(group).unwrap(),
                Share::generate(group).unwrap(),
            );
            let (pa, pb) = (a.public.clone(), b.public.clone());
            assert_eq!(
                a.agree(&pb, false).unwrap(),
                b.agree(&pa, false).unwrap(),
                "группа {group:#x}"
            );
        }
    }

    #[test]
    fn rc4_known_vector() {
        let mut text = b"Plaintext".to_vec();
        Rc4::new(b"Key").apply(&mut text);
        assert_eq!(text, hex("bbf316e8d940af0ad3"));
    }

    #[test]
    fn ccm_round_trip() {
        for (key, tag) in [(vec![7; 16], 16), (vec![9; 32], 8)] {
            let sealed = ccm(&key, &[1; 12], b"aad", b"payload of odd size", tag, true).unwrap();
            assert_eq!(sealed.len(), 19 + tag);
            assert_eq!(
                ccm(&key, &[1; 12], b"aad", &sealed, tag, false).unwrap(),
                b"payload of odd size"
            );
            assert!(ccm(&key, &[2; 12], b"aad", &sealed, tag, false).is_none());
        }
    }

    #[test]
    fn records_round_trip() {
        for code in [
            0x002f, 0x000a, 0x0005, 0x009c, 0xc030, 0xcca8, 0xc09c, 0x1301, 0x1303, 0x1304, 0xc0b4,
        ] {
            let suite = Suite::new(code).unwrap();
            for version in [0x0300, 0x0301, 0x0302, 0x0303] {
                let make = || {
                    if suite.kx == Kx::Tls13 {
                        Protector::tls13(suite, &[3; 32], true)
                    } else {
                        let explicit = version >= 0x0302;
                        Protector::legacy(
                            suite,
                            version,
                            vec![1; suite.mac.size()],
                            vec![2; suite.key],
                            vec![4; suite.iv(explicit)],
                        )
                    }
                };
                let (mut tx, mut rx) = (make(), make());
                for text in [
                    &b"hello"[..],
                    b"",
                    b"a longer record body that spans blocks",
                ] {
                    let (kind, body) = tx.seal(0x17, text).unwrap();
                    let (kind, plain) = rx.open(kind, [3, 3], &body).unwrap();
                    assert_eq!(
                        (kind, plain.as_slice()),
                        (0x17, text),
                        "{code:#x} {version:#x}"
                    );
                }
            }
        }
    }
}
