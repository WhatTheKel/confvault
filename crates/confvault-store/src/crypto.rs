//! Encryption of device secrets at rest with a 32-byte master key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("master key must be 32 bytes, base64-encoded (generate one with `confvault keygen`)")]
    BadKey,
    #[error("cannot decrypt secret: wrong master key or corrupted data")]
    Decrypt,
}

#[derive(Clone)]
pub struct Crypto {
    cipher: XChaCha20Poly1305,
}

impl Crypto {
    pub fn from_base64(key: &str) -> Result<Crypto, CryptoError> {
        let bytes = B64.decode(key.trim()).map_err(|_| CryptoError::BadKey)?;
        let key = Key::<XChaCha20Poly1305>::try_from(bytes.as_slice())
            .map_err(|_| CryptoError::BadKey)?;
        Ok(Crypto {
            cipher: XChaCha20Poly1305::new(&key),
        })
    }

    /// A new random master key, base64-encoded.
    pub fn generate_key() -> String {
        B64.encode(Key::<XChaCha20Poly1305>::generate())
    }

    /// `nonce || ciphertext`, with a fresh random nonce per call.
    pub fn encrypt(&self, plaintext: &str) -> Vec<u8> {
        let nonce = XNonce::generate();
        let ct = self
            .cipher
            .encrypt(&nonce, plaintext.as_bytes())
            .expect("encryption cannot fail");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        out
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<String, CryptoError> {
        if data.len() < NONCE_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (nonce, ct) = data.split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
        let pt = self
            .cipher
            .decrypt(&nonce, ct)
            .map_err(|_| CryptoError::Decrypt)?;
        String::from_utf8(pt).map_err(|_| CryptoError::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_wrong_key() {
        let a = Crypto::from_base64(&Crypto::generate_key()).unwrap();
        let b = Crypto::from_base64(&Crypto::generate_key()).unwrap();
        let ct = a.encrypt("s3cret");
        assert_eq!(a.decrypt(&ct).unwrap(), "s3cret");
        assert!(b.decrypt(&ct).is_err());
        assert_ne!(a.encrypt("s3cret"), ct, "nonce must be random");
    }

    #[test]
    fn rejects_short_key() {
        assert!(Crypto::from_base64("c2hvcnQ=").is_err());
    }
}
