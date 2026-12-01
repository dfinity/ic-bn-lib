use thiserror::Error;

/// Errors that can occur during encryption/decryption operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CipherError {
    /// Encryption operation failed
    #[error("Failed to encrypt data: {0}")]
    EncryptionFailed(String),

    /// Decryption operation failed
    #[error("Failed to decrypt data: {0}")]
    DecryptionFailed(String),

    /// Invalid input data format
    #[error("Invalid input data: {0}")]
    InvalidInput(String),
}

/// Trait for encrypting and decrypting certificate data.
///
/// `aad` is the associated data that the ciphertext is bound to: decryption of data encrypted
/// by `encrypt` must only succeed when given the same `aad` that was used for encryption.
///
/// Migration exception: an implementation may be configured to also write or accept legacy data
/// that is encrypted without any associated data (see `CertificateCipher::new`). Such data is NOT
/// bound to `aad` and decrypts with any value of it.
pub trait CiphersCertificates: Send + Sync + std::fmt::Debug {
    /// Encrypts the provided data, binding it to `aad`.
    fn encrypt(&self, data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError>;

    /// Decrypts the provided encrypted data, which must have been bound to `aad`
    /// (except for legacy unbound data, if the implementation accepts it).
    fn decrypt(&self, encrypted_data: &[u8], aad: &[u8]) -> Result<Vec<u8>, CipherError>;

    /// Whether the encrypted data is in a legacy format that is not bound to its context.
    /// Only used to report the migration progress.
    fn is_legacy(&self, _encrypted_data: &[u8]) -> bool {
        false
    }
}
