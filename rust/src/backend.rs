use rand_core::{CryptoRng, RngCore, TryRngCore};
use aes_gcm::aead::{self, Aead, Nonce};
use aes_gcm::{Aes256Gcm, KeyInit, Key};
use hkdf::Hkdf;
use sha2::Sha256;

use super::AesKey;
use super::Error;
use super::AES_IV_LENGTH;

pub(crate) fn hkdf_sha256(master: &[u8], hkdf_info: &[u8]) -> AesKey {
  let h = Hkdf::<Sha256>::new(None, master);
  let mut out = [0u8; 32];
  h.expand(hkdf_info, &mut out)
    .expect("ecies-ed25519: unexpected error in rust hkdf_sha256");

  out
}

pub(crate) fn aes_encrypt<R: CryptoRng + RngCore>(
  key: &AesKey,
  msg: &[u8],
  rng: &mut R,
) -> Result<Vec<u8>, Error> {
  let key: &Key<Aes256Gcm> = key.into();
  let aead = Aes256Gcm::new(key);

  let mut nonce = [0u8; AES_IV_LENGTH];
  rng
    .try_fill_bytes(&mut nonce)
    .map_err(|_| Error::EncryptionFailedRng)?;
  let nonce: Nonce<Aes256Gcm> = nonce.into();

  let ciphertext = aead
    .encrypt(&nonce, msg)
    .map_err(|_| Error::EncryptionFailed)?;

  let mut output = Vec::with_capacity(AES_IV_LENGTH + ciphertext.len());

  output.extend_from_slice(&nonce);
  output.extend(ciphertext);

  Ok(output)
}

pub(crate) fn aes_decrypt(key: &AesKey, ciphertext: &[u8]) -> Result<Vec<u8>, aead::Error> {
  let key: &Key<Aes256Gcm> = key.into();
  let aead = Aes256Gcm::new(key);

  let nonce = Nonce::<Aes256Gcm>::try_from(&ciphertext[..AES_IV_LENGTH])
    .map_err(|_| aead::Error)?;
  let encrypted = &ciphertext[AES_IV_LENGTH..];

  let decrypted = aead.decrypt(&nonce, encrypted)?;

  Ok(decrypted)
}
