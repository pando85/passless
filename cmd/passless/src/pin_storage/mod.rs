//! PIN storage backends for FIDO2 authenticator
//!
//! This module provides storage backends for persisting PIN state.

pub mod local;
pub mod pass;
#[cfg(feature = "tpm")]
pub mod tpm;

pub use local::LocalPinStorage;
pub use pass::PassPinStorage;
#[cfg(feature = "tpm")]
pub use tpm::TpmPinStorage;

use soft_fido2::{PinState, StatusCode};

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use log::error;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Serializable PIN config for storage (synced across machines)
///
/// Contains PIN configuration that should be synchronized across all machines
/// using the same password-store. Changes to this file are committed to git.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SerializablePinConfig {
    /// PIN hash as raw bytes (None if no PIN set)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_hash: Option<Vec<u8>>,
    /// Minimum PIN length (4-63)
    #[serde(default = "default_min_pin_length")]
    pub min_pin_length: u8,
    /// State version for rollback detection
    #[serde(default)]
    pub version: u64,
    /// Force PIN change flag
    #[serde(default)]
    pub force_pin_change: bool,
    /// Credential wrapping generation, incremented on reset to invalidate wrapped credentials
    #[serde(default)]
    pub credential_wrapping_generation: u64,
    /// Modification timestamp in milliseconds since Unix epoch
    /// Used for conflict resolution when syncing across machines
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<u64>,
}

fn default_min_pin_length() -> u8 {
    4
}

impl Default for SerializablePinConfig {
    fn default() -> Self {
        Self {
            pin_hash: None,
            min_pin_length: default_min_pin_length(),
            version: 0,
            force_pin_change: false,
            credential_wrapping_generation: 0,
            modified_at: None,
        }
    }
}

impl SerializablePinConfig {
    /// Convert to JSON bytes
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StatusCode> {
        serde_json::to_vec(self).map_err(|_| StatusCode::Other)
    }

    /// Convert from JSON bytes
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StatusCode> {
        serde_json::from_slice(bytes).map_err(|_| StatusCode::InvalidParameter)
    }

    /// Check if PIN is set
    pub fn is_pin_set(&self) -> bool {
        self.pin_hash.is_some()
    }
}

impl From<&PinState> for SerializablePinConfig {
    fn from(state: &PinState) -> Self {
        let modified_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .ok();
        Self {
            pin_hash: state.pin_hash.as_ref().map(|h| h.as_array().to_vec()),
            min_pin_length: state.min_pin_length,
            version: state.version,
            force_pin_change: state.force_pin_change,
            credential_wrapping_generation: state.credential_wrapping_generation,
            modified_at,
        }
    }
}

/// Serializable PIN retry state for storage (local-only, not synced)
///
/// Contains retry counters and lock state that are machine-specific.
/// These should NOT be synced to git to avoid conflicts and commit spam.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializablePinRetries {
    /// Remaining PIN retry attempts (0-8)
    #[serde(default = "default_retries")]
    pub retries: u8,
    /// Remaining UV retry attempts
    ///
    /// The serde default of 3 maintains backward compatibility with existing stored state.
    /// The actual maximum is enforced by the configured `pin.max_uv_retries` value,
    /// which is applied by the PinStorageWrapper during load/save operations.
    #[serde(default = "default_uv_retries")]
    pub uv_retries: u8,
    /// Auto-lock timestamp in milliseconds since Unix epoch (None = not locked)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<u64>,
}

fn default_retries() -> u8 {
    8
}

/// Serde default for UV retries - preserves backward compatibility with existing stored state.
/// The configured maximum is applied separately by PinStorageWrapper.
fn default_uv_retries() -> u8 {
    3
}

impl Default for SerializablePinRetries {
    fn default() -> Self {
        Self {
            retries: 8,
            uv_retries: 8,
            locked_until: None,
        }
    }
}

impl SerializablePinRetries {
    /// Create new retry state with configured maximums
    pub fn new(max_retries: u8, max_uv_retries: u8) -> Self {
        Self {
            retries: max_retries,
            uv_retries: max_uv_retries,
            locked_until: None,
        }
    }

    /// Convert to JSON bytes
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StatusCode> {
        serde_json::to_vec(self).map_err(|_| StatusCode::Other)
    }

    /// Convert from JSON bytes
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StatusCode> {
        serde_json::from_slice(bytes).map_err(|_| StatusCode::InvalidParameter)
    }
}

impl From<&PinState> for SerializablePinRetries {
    fn from(state: &PinState) -> Self {
        Self {
            retries: state.retries,
            uv_retries: state.uv_retries,
            locked_until: state.locked_until,
        }
    }
}

/// Serializable PIN state for storage (legacy, single-file format)
///
/// This struct represents the PIN state in a format suitable for serialization
/// to JSON or other formats. It contains the PIN hash as raw bytes (if set),
/// retry counters, and configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializablePinState {
    /// PIN hash as raw bytes (None if no PIN set)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_hash: Option<Vec<u8>>,
    /// Remaining PIN retry attempts (0-8)
    pub retries: u8,
    /// Remaining UV retry attempts
    ///
    /// The serde default of 3 maintains backward compatibility with existing stored state.
    /// The actual maximum is enforced by the configured `pin.max_uv_retries` value.
    #[serde(default = "default_uv_retries")]
    pub uv_retries: u8,
    /// Minimum PIN length (4-63)
    pub min_pin_length: u8,
    /// State version for rollback detection
    pub version: u64,
    /// Force PIN change flag
    #[serde(default)]
    pub force_pin_change: bool,
    /// Credential wrapping generation, incremented on reset to invalidate wrapped credentials
    #[serde(default)]
    pub credential_wrapping_generation: u64,
    /// Auto-lock timestamp in milliseconds since Unix epoch (None = not locked)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<u64>,
}

impl Default for SerializablePinState {
    fn default() -> Self {
        Self {
            pin_hash: None,
            retries: 8,
            uv_retries: 8,
            min_pin_length: 4,
            version: 0,
            force_pin_change: false,
            credential_wrapping_generation: 0,
            locked_until: None,
        }
    }
}

impl From<&PinState> for SerializablePinState {
    fn from(state: &PinState) -> Self {
        Self {
            pin_hash: state.pin_hash.as_ref().map(|h| h.as_array().to_vec()),
            retries: state.retries,
            uv_retries: state.uv_retries,
            min_pin_length: state.min_pin_length,
            version: state.version,
            force_pin_change: state.force_pin_change,
            locked_until: state.locked_until,
            credential_wrapping_generation: state.credential_wrapping_generation,
        }
    }
}

impl TryFrom<SerializablePinState> for PinState {
    type Error = StatusCode;

    fn try_from(state: SerializablePinState) -> Result<Self, StatusCode> {
        use soft_fido2_ctap::SecPinHash;

        let pin_hash = match state.pin_hash.map(Zeroizing::new) {
            Some(hash) => {
                let hash: [u8; 32] = hash.as_slice().try_into().map_err(|_| {
                    error!("The stored PIN hash has {} bytes instead of 32", hash.len());
                    StatusCode::InvalidParameter
                })?;
                Some(SecPinHash::new(hash))
            }
            None => None,
        };
        Ok(Self {
            pin_hash,
            retries: state.retries,
            uv_retries: state.uv_retries,
            min_pin_length: state.min_pin_length.clamp(4, 63),
            version: state.version,
            force_pin_change: state.force_pin_change,
            locked_until: state.locked_until,
            credential_wrapping_generation: state.credential_wrapping_generation,
        })
    }
}

impl SerializablePinState {
    /// Convert to JSON bytes
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StatusCode> {
        serde_json::to_vec(self).map_err(|_| StatusCode::Other)
    }

    /// Convert from JSON bytes
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StatusCode> {
        serde_json::from_slice(bytes).map_err(|_| StatusCode::InvalidParameter)
    }

    /// Create from config and retries parts
    pub fn from_parts(config: &SerializablePinConfig, retries: &SerializablePinRetries) -> Self {
        Self {
            pin_hash: config.pin_hash.clone(),
            retries: retries.retries,
            uv_retries: retries.uv_retries,
            min_pin_length: config.min_pin_length,
            version: config.version,
            force_pin_change: config.force_pin_change,
            locked_until: retries.locked_until,
            credential_wrapping_generation: config.credential_wrapping_generation,
        }
    }
}

/// Lock the human authenticator's PIN storage, recovering a poisoned lock.
///
/// The agent runtime holds this mutex in its backend handle, so a poisoned lock must not disable
/// the human PIN path (ADR 0014 invariant 23). Recovering is sound: every `PinStorage` method takes
/// `&self`, so the mutex only serializes calls and never guards a value a panicking thread could
/// have left half-written. The PIN state lives in the backend's files, and a backend's interior
/// state (pass: its `RwLock` caches) has its own synchronization. Agent ceremonies never take this
/// lock today; it is recovered all the same so that the guarantee does not depend on that.
pub fn lock_pin_storage<P: ?Sized>(storage: &Mutex<P>) -> MutexGuard<'_, P> {
    storage.lock().unwrap_or_else(|poisoned| {
        log::warn!("PIN storage lock was poisoned by a panicked thread; recovering");
        storage.clear_poison();
        poisoned.into_inner()
    })
}

/// The stored PIN state at `path`, or `None` when there is none: a store without a PIN.
///
/// Whatever else keeps it from being read (rights, a broken disk, a link to somewhere that is not
/// mounted) is an error, because a PIN may be set.
fn read_stored(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, StatusCode> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(path).is_err() => {
            Ok(None)
        }
        Err(e) => {
            error!("Cannot read the PIN state {}: {e}", path.display());
            Err(StatusCode::Other)
        }
    }
}

/// Which version of the file with the PIN is stored, without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStamp {
    /// The backend cannot tell: read the state to know.
    Unknown,
    /// Nothing is stored.
    Missing,
    /// A file, which another one or a change in place gives another value.
    File {
        dev: u64,
        ino: u64,
        size: u64,
        modified: (i64, i64),
        changed: (i64, i64),
    },
}

impl PinStamp {
    /// Of the file at `path`. An error when it is out of reach, as in [`read_stored`].
    fn of(path: &Path) -> Result<Self, StatusCode> {
        match fs::metadata(path) {
            Ok(meta) => Ok(Self::File {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.size(),
                modified: (meta.mtime(), meta.mtime_nsec()),
                changed: (meta.ctime(), meta.ctime_nsec()),
            }),
            Err(e) if e.kind() == ErrorKind::NotFound && fs::symlink_metadata(path).is_err() => {
                Ok(Self::Missing)
            }
            Err(e) => {
                error!("Cannot read the PIN state {}: {e}", path.display());
                Err(StatusCode::Other)
            }
        }
    }

    /// Whether both are surely the same version.
    pub fn is_same(&self, other: &Self) -> bool {
        *self != Self::Unknown && self == other
    }
}

/// Trait for PIN storage backends
///
/// This trait is implemented by storage backends that can persist PIN state.
/// The soft-fido2 library calls these methods when PIN state changes.
pub trait PinStorage: Send + Sync {
    /// Load PIN state from storage
    ///
    /// Returns default state if no state is stored. A state that is stored but cannot be read is an
    /// error, never the default state.
    fn load_pin_state(&self) -> Result<PinState, StatusCode>;

    /// Save PIN state to storage, whatever is stored. Whoever holds a state for long compares
    /// [`Self::stamp`] after [`Self::before_save`] first.
    fn save_pin_state(&self, state: &PinState) -> Result<(), StatusCode>;

    /// Which version is stored now. Cheap: it is asked on every request.
    fn stamp(&self) -> Result<PinStamp, StatusCode> {
        Ok(PinStamp::Unknown)
    }

    /// Bring in what others stored, as far as saving `state` would replace it.
    fn before_save(&self, _state: &PinState) -> Result<(), StatusCode> {
        Ok(())
    }

    /// Why the state can't be saved, with the fix, when that is a directory other users can write to.
    fn write_blocked(&self) -> Option<String> {
        None
    }

    /// Discard cached state when externally managed storage is unavailable.
    fn cleanup_cache(&self) {}
}

/// No-op PIN storage implementation
impl PinStorage for () {
    fn load_pin_state(&self) -> Result<PinState, StatusCode> {
        Ok(PinState::new())
    }

    fn save_pin_state(&self, _state: &PinState) -> Result<(), StatusCode> {
        Ok(())
    }
}

impl PinStorage for Box<dyn PinStorage> {
    fn load_pin_state(&self) -> Result<PinState, StatusCode> {
        (**self).load_pin_state()
    }

    fn save_pin_state(&self, state: &PinState) -> Result<(), StatusCode> {
        (**self).save_pin_state(state)
    }

    fn stamp(&self) -> Result<PinStamp, StatusCode> {
        (**self).stamp()
    }

    fn before_save(&self, state: &PinState) -> Result<(), StatusCode> {
        (**self).before_save(state)
    }

    fn write_blocked(&self) -> Option<String> {
        (**self).write_blocked()
    }

    fn cleanup_cache(&self) {
        (**self).cleanup_cache();
    }
}
/// No PIN: for a store only agents use, which never verify one.
#[cfg(feature = "agent")]
pub struct NoPinStorage;

#[cfg(feature = "agent")]
impl PinStorage for NoPinStorage {
    fn load_pin_state(&self) -> Result<PinState, StatusCode> {
        SerializablePinState::default().try_into()
    }

    fn save_pin_state(&self, _state: &PinState) -> Result<(), StatusCode> {
        Err(StatusCode::NotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_hash_of_the_wrong_length_is_an_error() {
        for length in [0, 16, 31, 33] {
            let state = SerializablePinState {
                pin_hash: Some(vec![0; length]),
                ..Default::default()
            };
            assert!(PinState::try_from(state).is_err(), "{length}");
        }
    }

    #[test]
    fn the_minimum_pin_length_is_never_below_four() {
        let fresh = SerializablePinState::from_parts(
            &SerializablePinConfig::default(),
            &SerializablePinRetries::default(),
        );
        let stored = SerializablePinState {
            min_pin_length: 0,
            ..Default::default()
        };
        for state in [fresh, stored] {
            assert_eq!(PinState::try_from(state).unwrap().min_pin_length, 4);
        }
    }
}
