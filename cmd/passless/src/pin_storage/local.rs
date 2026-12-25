//! Local file system PIN storage

use crate::pin_storage::{PinStamp, PinStorage, SerializablePinState, read_stored};
use crate::storage::envelope::{Record, StoreCipher, check_files, open_record, seal_record};
use crate::util::{atomic_write, remove_interrupted_writes_of};

use soft_fido2::{PinState, StatusCode};

use std::path::PathBuf;

use log::{debug, error, info, warn};
use zeroize::Zeroizing;

pub const PIN_STATE_FILENAME: &str = "pin_state.json";

/// Local file system PIN storage
///
/// Stores PIN state as a JSON file in the storage directory.
pub struct LocalPinStorage {
    path: PathBuf,
    cipher: Option<StoreCipher>,
}

impl LocalPinStorage {
    /// Create a new local PIN storage
    pub fn new(storage_dir: PathBuf) -> Self {
        let path = storage_dir.join(PIN_STATE_FILENAME);
        debug!("Local PIN storage path: {}", path.display());
        remove_interrupted_writes_of(&path);
        // The temporary file of older versions.
        let _ = std::fs::remove_file(path.with_extension("json.new"));
        Self { path, cipher: None }
    }

    /// Encrypt the state file with `cipher`. An existing file must match it.
    pub fn with_cipher(mut self, cipher: Option<StoreCipher>) -> passless_core::Result<Self> {
        check_files(cipher.as_ref(), [self.path.as_path()])?;
        self.cipher = cipher;
        Ok(self)
    }

    fn load_state(&self) -> Result<SerializablePinState, StatusCode> {
        debug!("Loading PIN state from: {}", self.path.display());

        let Some(contents) = read_stored(&self.path)? else {
            debug!("PIN state file does not exist, returning default state");
            return Ok(SerializablePinState::default());
        };

        let contents =
            open_record(self.cipher.as_ref(), Record::PinState, contents).map_err(|e| {
                error!("Cannot open PIN state {}: {e}", self.path.display());
                StatusCode::Other
            })?;

        SerializablePinState::from_json_bytes(&contents).map_err(|e| {
            error!("The PIN state {} is damaged: {e:?}", self.path.display());
            StatusCode::InvalidParameter
        })
    }

    fn save_state(&self, state: &SerializablePinState) -> Result<(), StatusCode> {
        debug!("Saving PIN state to: {}", self.path.display());

        let bytes = seal_record(
            self.cipher.as_ref(),
            Record::PinState,
            Zeroizing::new(state.to_json_bytes()?.to_vec()),
        );

        atomic_write(&self.path, &bytes).map_err(|e| {
            warn!("Failed to write PIN state file: {}", e);
            StatusCode::Other
        })?;

        debug!("PIN state saved successfully");
        Ok(())
    }
}

impl PinStorage for LocalPinStorage {
    fn load_pin_state(&self) -> Result<PinState, StatusCode> {
        self.load_state()?.try_into().inspect_err(|_| {
            error!("The PIN state {} is damaged", self.path.display());
        })
    }

    fn stamp(&self) -> Result<PinStamp, StatusCode> {
        PinStamp::of(&self.path)
    }

    fn save_pin_state(&self, state: &PinState) -> Result<(), StatusCode> {
        let serializable = SerializablePinState::from(state);

        if state.is_pin_set() {
            info!(
                "Saving PIN state (PIN is set, {} retries remaining)",
                state.retries
            );
        } else {
            info!("Saving PIN state (no PIN set)");
        }

        self.save_state(&serializable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_save_replaces_the_file_as_a_whole() {
        let dir = tempfile::tempdir().unwrap();
        // As older versions made the store.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join(PIN_STATE_FILENAME);
        let old_leftover = dir.path().join("pin_state.json.new");
        let leftover = dir.path().join(".tmp.1.00000000.pin_state.json");
        fs::write(&old_leftover, b"x").unwrap();
        fs::write(&leftover, b"x").unwrap();
        fs::write(&path, b"previous").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let previous = dir.path().join("previous");
        fs::hard_link(&path, &previous).unwrap();

        let storage = LocalPinStorage::new(dir.path().to_path_buf());
        storage.save_pin_state(&PinState::new()).unwrap();

        assert_eq!(fs::read(&previous).unwrap(), b"previous", "not overwritten");
        assert!(!storage.load_pin_state().unwrap().is_pin_set());
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }
}
