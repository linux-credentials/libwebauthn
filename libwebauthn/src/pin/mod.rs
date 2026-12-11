//! PIN and user-verification interaction for CTAP2 authenticators. This module
//! implements the PIN/UV authentication protocols (`PinUvAuthProtocolOne` and
//! `PinUvAuthProtocolTwo`), which perform ECDH key agreement and AES-CBC
//! encryption with HMAC authentication. These are the primitives used to derive
//! a shared secret, encrypt a PIN, and produce the authentication parameters
//! sent during registration and assertion.
//!
//! The public surface exposes [`PinRequestReason`] and [`PinNotSetReason`] so a
//! caller can tell why a PIN is being requested or why setting one failed, and
//! [`PinManagement`] for initiating PIN changes. In normal use a caller does not
//! touch this module directly. PIN requests reach the application through the
//! [`UvUpdate`](crate::UvUpdate) flow in the crate root, delivered as
//! [`PinRequiredUpdate`](crate::PinRequiredUpdate) and
//! [`PinNotSetUpdate`](crate::PinNotSetUpdate).

use std::time::Duration;

use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt};
use async_trait::async_trait;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use cosey as cose;
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use icu_normalizer::ComposingNormalizerBorrowed;
use p256::{
    ecdh::EphemeralSecret,
    elliptic_curve::{sec1::FromSec1Point, Generate},
    PublicKey as P256PublicKey, Sec1Point,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng, RngExt, SeedableRng};
use sha2::{Digest, Sha256};
use tracing::{error, instrument, warn, Level};
use x509_parser::nom::AsBytes;

pub mod persistent_token;
use persistent_token::recognize_authenticator;

use crate::{
    proto::{
        ctap2::{Ctap2, Ctap2ClientPinRequest, Ctap2GetInfoResponse, Ctap2PinUvAuthProtocol},
        CtapError,
    },
    transport::Channel,
    webauthn::{
        error::{PlatformError, WebAuthnError},
        pin_uv_auth_token::{obtain_pin, obtain_shared_secret, select_uv_proto},
    },
};

type Aes256CbcEncryptor = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDecryptor = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = hmac::Hmac<Sha256>;

#[derive(Default, Debug)]
pub struct PinUvAuthToken {
    pub rpid: Option<String>,
    pub user_verified: bool,
    pub user_present: bool,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PinRequestReason {
    /// The RP required a PIN
    RelyingPartyRequest,
    /// The device is configured to require a PIN
    AuthenticatorPolicy,
    /// Buitin UV failed and is temporarily blocked, and we have to enter a valid PIN to unblock it
    FallbackFromUV,
    // Passkey
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum PinNotSetReason {
    /// Device does not have a PIN set, but needs one
    PinNotSet,
    /// PIN too short
    PinTooShort,
    /// PIN too long
    PinTooLong,
    /// PIN violates PinPolicy
    PinPolicyViolation,
    /// Authenticator policy forces a PIN change before the operation can proceed
    PinChangeRequired,
}

pub trait PinUvAuthProtocol: Send + Sync {
    fn version(&self) -> Ctap2PinUvAuthProtocol;

    /// encapsulate(peerCoseKey) → (coseKey, sharedSecret) | error
    ///   Generates an encapsulation for the authenticator’s public key and returns the message to transmit and the
    ///   shared secret.
    fn encapsulate(
        &self,
        peer_public_key: &cose::PublicKey,
    ) -> Result<(cose::PublicKey, Vec<u8>), PlatformError>;

    // encrypt(key, demPlaintext) → ciphertext
    //   Encrypts a plaintext to produce a ciphertext, which may be longer than the plaintext.
    //   The plaintext is restricted to being a multiple of the AES block size (16 bytes) in length.
    fn encrypt(&self, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PlatformError>;

    // decrypt(key, ciphertext) → plaintext | error
    //   Decrypts a ciphertext and returns the plaintext.
    fn decrypt(&self, key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError>;

    // authenticate(key, message) → signature
    //   Computes a MAC of the given message.
    fn authenticate(&self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, PlatformError>;
}

trait ECPrivateKeyPinUvAuthProtocol {
    fn private_key(&self) -> &EphemeralSecret;
    fn public_key(&self) -> &P256PublicKey;
    fn kdf(&self, bytes: &[u8]) -> Result<Vec<u8>, PlatformError>;
}

/// Common functionality between ECDH-based PIN/UV auth protocols (1 & 2)
trait ECDHPinUvAuthProtocol {
    fn ecdh(&self, peer_public_key: &cose::PublicKey) -> Result<Vec<u8>, PlatformError>;
    fn encapsulate(
        &self,
        peer_public_key: &cose::PublicKey,
    ) -> Result<(cose::PublicKey, Vec<u8>), PlatformError>;
    fn get_public_key(&self) -> Result<cose::PublicKey, PlatformError>;
}

pub struct PinUvAuthProtocolOne {
    private_key: EphemeralSecret,
    public_key: P256PublicKey,
}

impl Default for PinUvAuthProtocolOne {
    fn default() -> Self {
        Self::new()
    }
}

impl PinUvAuthProtocolOne {
    pub fn new() -> Self {
        let private_key = if cfg!(test) {
            // For testing only!!
            // We need a deterministic, seedable RNG to be able to "predict" crypto-operations
            let mut rng = rand::rngs::StdRng::seed_from_u64(42);
            EphemeralSecret::generate_from_rng(&mut rng)
        } else {
            EphemeralSecret::generate_from_rng(&mut UnwrapErr(SysRng))
        };
        let public_key = private_key.public_key();
        Self {
            private_key,
            public_key,
        }
    }
}

impl ECPrivateKeyPinUvAuthProtocol for PinUvAuthProtocolOne {
    fn private_key(&self) -> &EphemeralSecret {
        &self.private_key
    }

    fn public_key(&self) -> &P256PublicKey {
        &self.public_key
    }

    /// kdf(Z) → sharedSecret
    fn kdf(&self, bytes: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let mut hasher = Sha256::default();
        hasher.update(bytes);
        Ok(hasher.finalize().to_vec())
    }
}

impl<P> ECDHPinUvAuthProtocol for P
where
    P: ECPrivateKeyPinUvAuthProtocol,
{
    #[instrument(level = Level::DEBUG, skip_all)]
    fn encapsulate(
        &self,
        peer_public_key: &cose::PublicKey,
    ) -> Result<(cose::PublicKey, Vec<u8>), PlatformError> {
        // Let sharedSecret be the result of calling ecdh(peerCoseKey). Return any resulting error.
        let shared_secret = self.ecdh(peer_public_key)?;

        // Return(getPublicKey(), sharedSecret)
        Ok((self.get_public_key()?, shared_secret))
    }

    /// ecdh(peerCoseKey) → sharedSecret | error
    fn ecdh(&self, peer_public_key: &cose::PublicKey) -> Result<Vec<u8>, PlatformError> {
        // Parse peerCoseKey as specified for getPublicKey, below, and produce a P-256 point, Y.
        // If unsuccessful, or if the resulting point is not on the curve, return error.
        let cose::PublicKey::EcdhEsHkdf256Key(peer_public_key) = peer_public_key else {
            warn!(
                ?peer_public_key,
                "Unsupported peerCoseKey format, only EcdhEsHkdf256Key is supported"
            );
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        // x and y must be exactly 32 bytes (P-256 field size). `cosey` accepts
        // any length up to 32; validate before converting to `&FieldBytes`.
        let x: &[u8; 32] = peer_public_key.x.as_bytes().try_into().map_err(|_| {
            warn!(
                x_len = peer_public_key.x.as_bytes().len(),
                "Peer public key x coordinate is not 32 bytes"
            );
            PlatformError::CryptoError(String::from("pin/uv crypto operation failed"))
        })?;
        let y: &[u8; 32] = peer_public_key.y.as_bytes().try_into().map_err(|_| {
            warn!(
                y_len = peer_public_key.y.as_bytes().len(),
                "Peer public key y coordinate is not 32 bytes"
            );
            PlatformError::CryptoError(String::from("pin/uv crypto operation failed"))
        })?;
        let encoded_point = Sec1Point::from_affine_coordinates(x.into(), y.into(), false);
        let Some(peer_public_key) = P256PublicKey::from_sec1_point(&encoded_point).into() else {
            warn!("Failed to parse public key");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };

        // Calculate xY, the shared point. (I.e. the scalar-multiplication of the peer’s point, Y, with the
        // local private key agreement key.)
        let shared = self.private_key().diffie_hellman(&peer_public_key);

        // Return kdf(Z).
        self.kdf(shared.raw_secret_bytes().as_bytes())
    }

    /// getPublicKey()
    fn get_public_key(&self) -> Result<cose::PublicKey, PlatformError> {
        let point = Sec1Point::from(self.public_key());
        let x_bytes = point.x().ok_or_else(|| {
            error!("Public key is the identity point");
            PlatformError::CryptoError("public key is the identity point".into())
        })?;
        let y_bytes = point.y().ok_or_else(|| {
            error!("Public key is identity or compressed");
            PlatformError::CryptoError("public key is identity or compressed".into())
        })?;
        let x = cose::Bytes::<32>::try_from(x_bytes.as_bytes())
            .map_err(|_| PlatformError::CryptoError("x coordinate exceeds 32 bytes".into()))?;
        let y = cose::Bytes::<32>::try_from(y_bytes.as_bytes())
            .map_err(|_| PlatformError::CryptoError("y coordinate exceeds 32 bytes".into()))?;
        Ok(cose::PublicKey::EcdhEsHkdf256Key(
            cose::EcdhEsHkdf256PublicKey { x, y },
        ))
    }
}

impl PinUvAuthProtocol for PinUvAuthProtocolOne {
    fn version(&self) -> Ctap2PinUvAuthProtocol {
        Ctap2PinUvAuthProtocol::One
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    fn encrypt(&self, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // Return the AES-256-CBC encryption of demPlaintext using an all-zero IV.
        // (No padding is performed as the size of demPlaintext is required to be a multiple of the AES block length.)
        let iv: &[u8] = &[0; 16];
        let Ok(enc) = Aes256CbcEncryptor::new_from_slices(key, iv) else {
            error!(key_len = key.len(), "Invalid key for AES-256 encryption");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        Ok(enc.encrypt_padded_vec_mut::<NoPadding>(plaintext))
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    fn authenticate(&self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // Return the first 16 bytes of the result of computing HMAC-SHA-256 with the given key and message.
        let hmac = hmac_sha256(key, message)?;
        // HMAC-SHA-256 produces 32 bytes, so this slice is always valid.
        let truncated = hmac.get(..16).ok_or_else(|| {
            error!(len = hmac.len(), "HMAC output shorter than 16 bytes");
            PlatformError::CryptoError("HMAC output shorter than 16 bytes".into())
        })?;
        Ok(Vec::from(truncated))
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    fn decrypt(&self, key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // If the size of demCiphertext is not a multiple of the AES block length, return error.
        // Otherwise return the AES-256-CBC decryption of demCiphertext using an all-zero IV.
        if !ciphertext.len().is_multiple_of(16) {
            warn!(
                len = ciphertext.len(),
                "Ciphertext length is not a multiple of AES block length"
            );
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        }

        let iv: &[u8] = &[0; 16];
        let Ok(dec) = Aes256CbcDecryptor::new_from_slices(key, iv) else {
            error!(key_len = key.len(), "Invalid key for AES-256 decryption");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        let Ok(plaintext) = dec.decrypt_padded_vec_mut::<NoPadding>(ciphertext) else {
            warn!("Unpad error while decrypting");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        Ok(plaintext)
    }

    fn encapsulate(
        &self,
        peer_public_key: &cose::PublicKey,
    ) -> Result<(cose::PublicKey, Vec<u8>), PlatformError> {
        <Self as ECDHPinUvAuthProtocol>::encapsulate(self, peer_public_key)
    }
}

pub struct PinUvAuthProtocolTwo {
    private_key: EphemeralSecret,
    public_key: P256PublicKey,
}

impl Default for PinUvAuthProtocolTwo {
    fn default() -> Self {
        Self::new()
    }
}

impl PinUvAuthProtocolTwo {
    pub fn new() -> Self {
        let private_key = if cfg!(test) {
            // For testing only!!
            // We need a deterministic, seedable RNG to be able to "predict" crypto-operations
            let mut rng = rand::rngs::StdRng::seed_from_u64(42);
            EphemeralSecret::generate_from_rng(&mut rng)
        } else {
            EphemeralSecret::generate_from_rng(&mut UnwrapErr(SysRng))
        };
        let public_key = private_key.public_key();
        Self {
            private_key,
            public_key,
        }
    }
}

impl ECPrivateKeyPinUvAuthProtocol for PinUvAuthProtocolTwo {
    fn private_key(&self) -> &EphemeralSecret {
        &self.private_key
    }

    fn public_key(&self) -> &P256PublicKey {
        &self.public_key
    }

    /// kdf(Z) → sharedSecret
    fn kdf(&self, ikm: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // Returns:
        //   HKDF-SHA-256(salt = 32 zero bytes, IKM = Z, L = 32, info = "CTAP2 HMAC key") ||
        //   HKDF-SHA-256(salt = 32 zero bytes, IKM = Z, L = 32, info = "CTAP2 AES key")
        let salt: &[u8] = &[0u8; 32];
        let mut output = hkdf_sha256(Some(salt), ikm, "CTAP2 HMAC key".as_bytes())?;
        output.extend(hkdf_sha256(Some(salt), ikm, "CTAP2 AES key".as_bytes())?);
        Ok(output)
    }
}

impl PinUvAuthProtocol for PinUvAuthProtocolTwo {
    fn version(&self) -> Ctap2PinUvAuthProtocol {
        Ctap2PinUvAuthProtocol::Two
    }

    #[instrument(level = Level::DEBUG, skip_all)]
    fn encapsulate(
        &self,
        peer_public_key: &cose::PublicKey,
    ) -> Result<(cose::PublicKey, Vec<u8>), PlatformError> {
        <Self as ECDHPinUvAuthProtocol>::encapsulate(self, peer_public_key)
    }

    fn encrypt(&self, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // Discard the first 32 bytes of key. (This selects the AES-key portion of the shared secret.)
        let key = key.get(32..).ok_or_else(|| {
            error!(
                key_len = key.len(),
                "Key shorter than 32 bytes, cannot select AES-key portion"
            );
            PlatformError::CryptoError(String::from("pin/uv crypto operation failed"))
        })?;

        // Let iv be a 16-byte, random bytestring.
        let iv: [u8; 16] = rand::rng().random();

        // Let ct be the AES-256-CBC encryption of demPlaintext using key and iv.
        // (No padding is performed as the size of demPlaintext is required to be a multiple of the AES block length.)
        let Ok(enc) = Aes256CbcEncryptor::new_from_slices(key, &iv) else {
            error!(key_len = key.len(), "Invalid key for AES-256 encryption");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        let ct = enc.encrypt_padded_vec_mut::<NoPadding>(plaintext);

        // Return iv || ct.
        let mut out = Vec::from(iv);
        out.extend(ct);
        Ok(out)
    }

    fn decrypt(&self, key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // Discard the first 32 bytes of key. (This selects the AES-key portion of the shared secret.)
        let key = key.get(32..).ok_or_else(|| {
            error!(
                key_len = key.len(),
                "Key shorter than 32 bytes, cannot select AES-key portion"
            );
            PlatformError::CryptoError(String::from("pin/uv crypto operation failed"))
        })?;

        // If demPlaintext is less than 16 bytes in length, return an error
        if ciphertext.len() < 16 {
            warn!(len = ciphertext.len(), "Invalid length for ciphertext");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };

        // Split demPlaintext after the 16th byte to produce two subspans, iv and ct.
        let (iv, ciphertext) = ciphertext.split_at(16);

        // Return the AES-256-CBC decryption of ct using key and iv.
        let Ok(dec) = Aes256CbcDecryptor::new_from_slices(key, iv) else {
            error!(key_len = key.len(), "Invalid key for AES-256 decryption");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        let Ok(plaintext) = dec.decrypt_padded_vec_mut::<NoPadding>(ciphertext) else {
            warn!("Unpad error while decrypting");
            return Err(PlatformError::CryptoError(String::from(
                "pin/uv crypto operation failed",
            )));
        };
        Ok(plaintext)
    }

    fn authenticate(&self, key: &[u8], message: &[u8]) -> Result<Vec<u8>, PlatformError> {
        // If key is longer than 32 bytes, discard the excess. (This selects the HMAC-key portion of the shared secret.
        // When key is the pinUvAuthToken, it is exactly 32 bytes long and thus this step has no effect.)
        let key = key.get(..32).ok_or_else(|| {
            error!(
                key_len = key.len(),
                "Key shorter than 32 bytes, cannot select HMAC-key portion"
            );
            PlatformError::CryptoError(String::from("pin/uv crypto operation failed"))
        })?;

        // Return the result of computing HMAC-SHA-256 on key and message.
        hmac_sha256(key, message)
    }
}

/// hash(pin) -> LEFT(SHA-256(pin), 16)
pub fn pin_hash(pin: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::default();
    hasher.update(pin);
    let hashed = hasher.finalize();
    // SHA-256 output is fixed at 32 bytes; keep only the first 16 per the spec.
    hashed.into_iter().take(16).collect()
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let mut hmac = HmacSha256::new_from_slice(key).map_err(|e| {
        error!(?e, "HMAC key error");
        PlatformError::CryptoError(format!("HMAC key error: {e}"))
    })?;
    hmac.update(message);
    Ok(hmac.finalize().into_bytes().to_vec())
}

pub fn hkdf_sha256(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = [0u8; 32]; // fixed L = 32
    hk.expand(info, &mut okm).map_err(|e| {
        error!(?e, "HKDF expand error");
        PlatformError::CryptoError(format!("HKDF expand error: {e}"))
    })?;
    Ok(Vec::from(okm))
}

// Defining a sealed trait for the internal API that is only visible within the crate
// while not touching/extending the external API
pub(crate) mod internal {
    use super::*;

    #[async_trait]
    pub trait PinManagementInternal: Channel {
        async fn change_pin_internal(
            &mut self,
            get_info_response: &Ctap2GetInfoResponse,
            new_pin: String,
            timeout: Duration,
        ) -> Result<(), WebAuthnError<Self::TransportError>>;
    }

    #[async_trait]
    impl<C> PinManagementInternal for C
    where
        C: Channel,
    {
        async fn change_pin_internal(
            &mut self,
            get_info_response: &Ctap2GetInfoResponse,
            new_pin: String,
            timeout: Duration,
        ) -> Result<(), WebAuthnError<Self::TransportError>> {
            // CTAP 2.1 sends the PIN as UTF-8 in Unicode Normalization Form C.
            let new_pin = ComposingNormalizerBorrowed::new_nfc()
                .normalize(&new_pin)
                .into_owned();

            // If the minPINLength member of the authenticatorGetInfo response is absent, then let platformMinPINLengthInCodePoints be 4.
            if new_pin.chars().count() < get_info_response.min_pin_length.unwrap_or(4) as usize {
                // If platformCollectedPinLengthInCodePoints is less than platformMinPINLengthInCodePoints then the platform SHOULD display a "PIN too short" error message to the user.
                return Err(WebAuthnError::Platform(PlatformError::PinTooShort));
            }

            // If the byte length of "newPin" is greater than the max UTF-8 representation limit of 63 bytes, then the platform SHOULD display a "PIN too long" error message to the user.
            if new_pin.len() >= 64 {
                return Err(WebAuthnError::Platform(PlatformError::PinTooLong));
            }

            // A successful PIN set/change invalidates this authenticator's persistent token
            // (resetPersistentPinUvAuthToken). Identify our record now, while the current
            // token still matches encIdentifier, so we can evict it once the change succeeds.
            let persistent_record_id = match self.persistent_token_store() {
                Some(store) => recognize_authenticator(store.as_ref(), get_info_response)
                    .await
                    .map(|(id, _)| id),
                None => None,
            };

            let Some(uv_proto) = select_uv_proto(
                #[cfg(feature = "virt")]
                self.get_forced_pin_protocol(),
                get_info_response,
            )
            .await
            else {
                warn!("No supported PIN/UV auth protocols found");
                return Err(WebAuthnError::Ctap(CtapError::Other));
            };

            let current_pin = match get_info_response
                .options
                .as_ref()
                .ok_or(WebAuthnError::Platform(
                    PlatformError::InvalidDeviceResponse,
                ))?
                .get("clientPin")
            {
                // Obtaining the current PIN, if one is set
                Some(true) => Some(
                    obtain_pin(
                        self,
                        get_info_response,
                        uv_proto.version(),
                        PinRequestReason::AuthenticatorPolicy,
                        timeout,
                    )
                    .await?,
                ),

                // No PIN set yet
                Some(false) => None,

                // Device does not support PIN
                None => {
                    return Err(WebAuthnError::Platform(PlatformError::PinNotSupported));
                }
            };

            // In preparation for obtaining pinUvAuthToken, the platform:
            // * Obtains a shared secret.
            let (public_key, shared_secret) =
                obtain_shared_secret(self, uv_proto.as_ref(), timeout).await?;

            // paddedPin is newPin padded on the right with 0x00 bytes to make it 64 bytes long. (Since the maximum length of newPin is 63 bytes, there is always at least one byte of padding.)
            let mut padded_new_pin = new_pin.as_bytes().to_vec();
            padded_new_pin.resize(64, 0x00);

            // newPinEnc: the result of calling encrypt(shared secret, paddedPin) where
            let new_pin_enc = uv_proto.encrypt(&shared_secret, &padded_new_pin)?;

            let req = match current_pin {
                Some(curr_pin) => {
                    // pinHashEnc: The result of calling encrypt(shared secret, LEFT(SHA-256(curPin), 16)).
                    let pin_hash = pin_hash(&curr_pin);
                    let pin_hash_enc = uv_proto.encrypt(&shared_secret, &pin_hash)?;

                    // pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc || pinHashEnc)
                    let uv_auth_param = uv_proto.authenticate(
                        &shared_secret,
                        &[new_pin_enc.as_slice(), pin_hash_enc.as_slice()].concat(),
                    )?;

                    Ctap2ClientPinRequest::new_change_pin(
                        uv_proto.version(),
                        &new_pin_enc,
                        &pin_hash_enc,
                        public_key,
                        &uv_auth_param,
                    )
                }
                None => {
                    // pinUvAuthParam: the result of calling authenticate(shared secret, newPinEnc).
                    let uv_auth_param = uv_proto.authenticate(&shared_secret, &new_pin_enc)?;

                    Ctap2ClientPinRequest::new_set_pin(
                        uv_proto.version(),
                        &new_pin_enc,
                        public_key,
                        &uv_auth_param,
                    )
                }
            };

            // On success, this is an all-empty Ctap2ClientPinResponse
            let _ = self.ctap2_client_pin(&req, timeout).await?;

            // The PIN set/change cleared the persistent token; drop our now-stale record.
            if let Some(id) = persistent_record_id {
                if let Some(store) = self.persistent_token_store() {
                    store.delete(&id).await;
                }
            }
            Ok(())
        }
    }
}

use internal::PinManagementInternal;

#[async_trait]
pub trait PinManagement: PinManagementInternal {
    async fn change_pin(
        &mut self,
        new_pin: String,
        timeout: Duration,
    ) -> Result<(), WebAuthnError<Self::TransportError>>;
}

#[async_trait]
impl<C> PinManagement for C
where
    C: Channel,
{
    async fn change_pin(
        &mut self,
        new_pin: String,
        timeout: Duration,
    ) -> Result<(), WebAuthnError<Self::TransportError>> {
        let get_info_response = self.ctap2_get_info().await?;
        self.change_pin_internal(&get_info_response, new_pin, timeout)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cosey::{Bytes, EcdhEsHkdf256PublicKey};

    fn make_peer_key(x: &[u8], y: &[u8]) -> cose::PublicKey {
        cose::PublicKey::EcdhEsHkdf256Key(EcdhEsHkdf256PublicKey {
            x: Bytes::try_from(x).unwrap(),
            y: Bytes::try_from(y).unwrap(),
        })
    }

    #[test]
    fn ecdh_rejects_short_x() {
        let proto = PinUvAuthProtocolOne::new();
        let x = vec![0x01u8; 31];
        let y = vec![0x02u8; 32];
        let key = make_peer_key(&x, &y);

        let result = PinUvAuthProtocol::encapsulate(&proto, &key);
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn ecdh_rejects_empty_x() {
        let proto = PinUvAuthProtocolOne::new();
        let x: Vec<u8> = Vec::new();
        let y = vec![0x02u8; 32];
        let key = make_peer_key(&x, &y);

        let result = PinUvAuthProtocol::encapsulate(&proto, &key);
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn ecdh_rejects_short_y() {
        let proto = PinUvAuthProtocolTwo::new();
        let x = vec![0x01u8; 32];
        let y = vec![0x02u8; 16];
        let key = make_peer_key(&x, &y);

        let result = PinUvAuthProtocol::encapsulate(&proto, &key);
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn proto_two_authenticate_rejects_empty_key() {
        let proto = PinUvAuthProtocolTwo::new();
        let result = proto.authenticate(&[], b"clientDataHash");
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn proto_two_authenticate_rejects_short_key() {
        let proto = PinUvAuthProtocolTwo::new();
        let short_key = [0u8; 16];
        let result = proto.authenticate(&short_key, b"hello");
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn proto_two_encrypt_rejects_short_key() {
        let proto = PinUvAuthProtocolTwo::new();
        let short_key = [0u8; 16];
        let plaintext = [0u8; 16];
        let result = proto.encrypt(&short_key, &plaintext);
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }

    #[test]
    fn proto_two_decrypt_rejects_short_key() {
        let proto = PinUvAuthProtocolTwo::new();
        let short_key = [0u8; 16];
        let ct = [0u8; 32];
        let result = proto.decrypt(&short_key, &ct);
        assert!(matches!(result, Err(PlatformError::CryptoError(_))));
    }
}
