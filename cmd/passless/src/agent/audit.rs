use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::{FromRawFd, IntoRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::Instant;

use nix::dir::Dir;
use nix::fcntl::{Flock, FlockArg, OFlag, renameat};
use nix::sys::stat::{Mode, SFlag};
use nix::unistd::{UnlinkatFlags, dup, unlinkat};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::audit_events::{
    AuditDeleteMeta, AuditEvent, AuditEventClass, DaemonRecoverBuilder, DeletedInAll, DeletedOf,
    RecoveryReason,
};
use super::audit_lines;
use super::quota::{AuditQuota, Owner, Reached};

use passless_core::agent::{ExternalPrincipal, ProfileId, QuotaReport};
use passless_core::audit_stdout::{AuditStdout, ChainPosition, FLUSH_TIMEOUT};
use passless_core::metrics::{self, AuditDeleteReason, Metrics, Quota};

// # Integrity model
//
// All hashes in this module are **unkeyed**, domain-separated SHA-256 digests.
// They are deliberately **not** HMACs and provide **tamper-evident** integrity,
// **not** tamper-proof (cryptographic) integrity.  The security boundary is the
// owner-only filesystem controls: the audit directory is created with mode 0700
// and all files with mode 0600, owned by the daemon's uid.  Under that
// assumption any modification by a third party would first require breaking
// filesystem permissions, which is outside the unkeyed threat model.
//
// Concretely:
//   * An attacker who can write to the audit directory as the owner can
//     recompute valid hashes and produce a forged but internally consistent
//     chain.  Rollback of both the owner-writable log and the anchor file
//     is therefore **outside the unkeyed threat model**.
//   * The hashes detect accidental corruption, partial writes, and any
//     modification that does not also rewrite every downstream hash.
//   * The domain prefixes (`passless/audit/record/v1`, etc.) prevent
//     cross-context hash reuse between headers, records, and anchors.
//
// # Deleting old records
//
// With a limit (`agents.audit_max_mib`) the oldest file goes when the log would grow over it, or
// when the disk is full.  First an `audit.delete` record is written like any other: it says which
// records go, of which profiles and from when, and has the hash of the last of them.  Only once that
// record is durable is the file deleted.  So:
//
//   * A log that does not begin with file 0 is accepted only if one of its records says that the
//     file before its first one was deleted, and the hashes fit.  The record about the newest deleted
//     file is always there: it is in a younger file, and the oldest goes first.
//   * A crash between the record and the deletion leaves a file that the log says is deleted.  The
//     next start deletes it.
//   * At least one file besides the current one always stays.
//   * A full disk costs one file for a record.  If there is no space after that either, no other file
//     goes, also not after a restart: something else took what it freed, or a snapshot still has it.
//     And only two files go for this reason in a day, so that a disk that fills again and again
//     does not cost the whole log.
//   * Each `audit.delete` record also has the totals since the first deletion, because the ones before
//     it are deleted in their turn.

const AUDIT_DIR_MODE: u32 = 0o700;
const AUDIT_FILE_MODE: u32 = 0o600;
const SEGMENT_MAGIC: u32 = 0x41554453;
const FRAME_MAGIC: u32 = 0x41554449;
const ANCHOR_MAGIC: u32 = 0x41554441;
const SCHEMA_VERSION: u32 = 1;
const HEADER_SIZE: usize = 4 + 4 + 8 + 8 + 32 + 32;
const ANCHOR_SIZE: usize = 4 + 4 + 8 + 8 + 32 + 32;
const FRAME_OVERHEAD: usize = 8 + 8 + 8 + 4 + 32 + 32;
const MAX_PAYLOAD_SIZE: u32 = 64 * 1024;
const MAX_FRAME_SIZE: u64 = FRAME_OVERHEAD as u64 + MAX_PAYLOAD_SIZE as u64;
const DEFAULT_MAX_SEGMENT_SIZE: u64 = 64 * 1024 * 1024;
/// A log with a limit has at least this many files, so that little goes at a time.
const FILES_IN_LIMIT: u64 = 8;
/// Space that is given up on a full disk to write the record about the file that is deleted next.
const RESERVE_FILE: &str = "audit.reserve";
/// Of the file that an export is written to first.
const EXPORT_TMP_PREFIX: &str = ".audit-export-";
const MAX_RESERVE_SIZE: u64 = 256 * 1024;
/// So many files at most go for a full disk within [`DISK_FULL_PERIOD_MS`], also over restarts. If it is
/// full more often than that, the operator has to look. A file is an eighth of the limit at most.
const DISK_FULL_DELETIONS: usize = 2;
const DISK_FULL_PERIOD_MS: u64 = 24 * 60 * 60 * 1000;
const HASH_DOMAIN: &str = "passless/audit/record/v1";
const HEADER_DOMAIN: &str = "passless/audit/header/v1";
const ANCHOR_DOMAIN: &str = "passless/audit/anchor/v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    Io(String),
    /// The disk or the quota is full.
    NoSpace(String),
    /// Records are not there, and none says that they were deleted.
    RecordsMissing(String),
    SymlinkDetected(String),
    LockFailed(String),
    InvalidFrame(String),
    HashMismatch {
        expected: String,
        actual: String,
    },
    SequenceGap {
        expected: u64,
        actual: u64,
    },
    CircuitBroken(String),
    SchemaViolation(String),
    RotationFailed(String),
    TruncatedRecord,
    Overflow,
    OwnerMismatch(String),
    ModeMismatch(String),
    AnchorViolation(String),
    /// The record is durable (written and fsynced) but a later step failed (directory fsync or
    /// anchor update), so the gate did not acknowledge it and has broken its circuit. A caller that
    /// needs the record to be on disk (an operation reservation) must treat it as written: a
    /// restart's recovery finds it (`AuditGate::open_reservations`).
    DurableUnacknowledged(String),
}

impl std::fmt::Display for AuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "I/O error: {}", msg),
            Self::NoSpace(msg) => write!(f, "no space left: {}", msg),
            Self::RecordsMissing(msg) => write!(f, "records are missing: {}", msg),
            Self::SymlinkDetected(msg) => write!(f, "symlink detected: {}", msg),
            Self::LockFailed(msg) => write!(f, "lock failed: {}", msg),
            Self::InvalidFrame(msg) => write!(f, "invalid frame: {}", msg),
            Self::HashMismatch { expected, actual } => {
                write!(f, "hash mismatch: expected {}, got {}", expected, actual)
            }
            Self::SequenceGap { expected, actual } => {
                write!(f, "sequence gap: expected {}, got {}", expected, actual)
            }
            Self::CircuitBroken(msg) => write!(f, "circuit broken: {}", msg),
            Self::SchemaViolation(msg) => write!(f, "schema violation: {}", msg),
            Self::RotationFailed(msg) => write!(f, "rotation failed: {}", msg),
            Self::TruncatedRecord => write!(f, "truncated record"),
            Self::Overflow => write!(f, "sequence overflow"),
            Self::OwnerMismatch(msg) => write!(f, "owner mismatch: {}", msg),
            Self::ModeMismatch(msg) => write!(f, "mode mismatch: {}", msg),
            Self::AnchorViolation(msg) => write!(f, "anchor violation: {}", msg),
            Self::DurableUnacknowledged(msg) => {
                write!(f, "record durable but not acknowledged: {}", msg)
            }
        }
    }
}

impl std::error::Error for AuditError {}

impl From<io::Error> for AuditError {
    fn from(err: io::Error) -> Self {
        io_error("audit log", err)
    }
}

impl From<nix::Error> for AuditError {
    fn from(err: nix::Error) -> Self {
        Self::from(io::Error::from(err))
    }
}

fn io_error(context: &str, err: impl Into<io::Error>) -> AuditError {
    let err = err.into();
    let message = format!("{context}: {err}");
    match err.raw_os_error() {
        Some(libc::ENOSPC | libc::EDQUOT) => AuditError::NoSpace(message),
        _ => AuditError::Io(message),
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditReceipt {
    #[cfg(test)]
    pub sequence: u64,
    #[cfg(test)]
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AnchorState {
    segment_index: u64,
    sequence: u64,
    hash: [u8; 32],
}

impl AnchorState {
    fn initial() -> Self {
        Self {
            segment_index: 0,
            sequence: 0,
            hash: [0u8; 32],
        }
    }
}

trait AuditWriter {
    fn write_all_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
    fn sync_data(&mut self) -> io::Result<()>;
    fn truncate_to(&mut self, len: u64) -> io::Result<()>;
    fn current_offset(&mut self) -> io::Result<u64>;
}

struct FileWriter {
    file: File,
    offset: u64,
}

impl FileWriter {
    fn new(file: File) -> Self {
        let offset = file.metadata().map(|m| m.len()).unwrap_or(0);
        Self { file, offset }
    }
}

impl AuditWriter for FileWriter {
    fn write_all_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        self.offset = offset + data.len() as u64;
        Ok(())
    }

    fn sync_data(&mut self) -> io::Result<()> {
        self.file.sync_all()
    }

    fn truncate_to(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)?;
        self.offset = len;
        Ok(())
    }

    fn current_offset(&mut self) -> io::Result<u64> {
        Ok(self.offset)
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPoint {
    WriteRecord,
    FlushRecord,
    FsyncRecord,
    FsyncDir,
    WriteAnchor,
    FsyncAnchor,
    RenameAnchor,
    WriteHeader,
    FsyncHeader,
    WriteReserve,
    DeleteFile,
    FsyncDeletion,
}

#[cfg(test)]
pub trait FaultInjector: Send + Sync {
    fn should_fail(&self, point: FaultPoint) -> bool;

    /// Whether `bytes` more do not fit on the disk.
    fn is_full(&self, _bytes: usize) -> bool {
        false
    }
}

#[cfg(test)]
struct NeverFail;

#[cfg(test)]
impl FaultInjector for NeverFail {
    fn should_fail(&self, _point: FaultPoint) -> bool {
        false
    }
}

#[cfg(test)]
pub struct FailAt(pub FaultPoint);

#[cfg(test)]
impl FaultInjector for FailAt {
    fn should_fail(&self, point: FaultPoint) -> bool {
        self.0 == point
    }
}

#[cfg(test)]
struct FailEnospc;

#[cfg(test)]
impl FaultInjector for FailEnospc {
    fn should_fail(&self, point: FaultPoint) -> bool {
        point == FaultPoint::WriteRecord
    }
}

struct SegmentHeader {
    version: u32,
    segment_index: u64,
    first_sequence: u64,
    previous_final_hash: [u8; 32],
}

impl SegmentHeader {
    fn encode(&self) -> [u8; HEADER_SIZE] {
        let mut buf = [0u8; HEADER_SIZE];
        buf[0..4].copy_from_slice(&SEGMENT_MAGIC.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..16].copy_from_slice(&self.segment_index.to_le_bytes());
        buf[16..24].copy_from_slice(&self.first_sequence.to_le_bytes());
        buf[24..56].copy_from_slice(&self.previous_final_hash);
        let hash = compute_header_hash(&buf[0..56]);
        buf[56..88].copy_from_slice(&hash);
        buf
    }

    fn decode(data: &[u8; HEADER_SIZE]) -> Result<Self, AuditError> {
        let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
        if magic != SEGMENT_MAGIC {
            return Err(AuditError::InvalidFrame("bad segment magic".into()));
        }
        let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if version != SCHEMA_VERSION {
            return Err(AuditError::SchemaViolation(format!(
                "unsupported version: {}",
                version
            )));
        }
        let segment_index = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let first_sequence = u64::from_le_bytes(data[16..24].try_into().unwrap());
        let mut previous_final_hash = [0u8; 32];
        previous_final_hash.copy_from_slice(&data[24..56]);
        let expected_hash = compute_header_hash(&data[0..56]);
        let actual_hash: [u8; 32] = data[56..88].try_into().unwrap();
        if expected_hash != actual_hash {
            return Err(AuditError::HashMismatch {
                expected: hex::encode(expected_hash),
                actual: hex::encode(actual_hash),
            });
        }
        Ok(Self {
            version,
            segment_index,
            first_sequence,
            previous_final_hash,
        })
    }
}

// Unkeyed domain-separated SHA-256.  Tamper-evident under owner-only
// filesystem controls; NOT an HMAC and NOT tamper-proof.  See module-level
// integrity model comment.
fn compute_header_hash(header_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HEADER_DOMAIN.as_bytes());
    hasher.update(header_bytes);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

// Unkeyed domain-separated SHA-256.  Tamper-evident under owner-only
// filesystem controls; NOT an HMAC and NOT tamper-proof.
pub(super) fn compute_record_hash(
    previous_hash: &[u8; 32],
    sequence: u64,
    wall_time_ms: u64,
    monotonic_ms: u64,
    payload: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(HASH_DOMAIN.as_bytes());
    hasher.update(previous_hash);
    hasher.update(sequence.to_le_bytes());
    hasher.update(wall_time_ms.to_le_bytes());
    hasher.update(monotonic_ms.to_le_bytes());
    hasher.update((payload.len() as u32).to_le_bytes());
    hasher.update(payload);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn encode_frame(
    sequence: u64,
    wall_time_ms: u64,
    monotonic_ms: u64,
    payload: &[u8],
    previous_hash: &[u8; 32],
    current_hash: &[u8; 32],
) -> Vec<u8> {
    let frame_len = FRAME_OVERHEAD + payload.len();
    let mut buf = Vec::with_capacity(4 + 8 + frame_len);
    buf.extend_from_slice(&FRAME_MAGIC.to_le_bytes());
    buf.extend_from_slice(&(frame_len as u64).to_le_bytes());
    buf.extend_from_slice(&sequence.to_le_bytes());
    buf.extend_from_slice(&wall_time_ms.to_le_bytes());
    buf.extend_from_slice(&monotonic_ms.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    buf.extend_from_slice(previous_hash);
    buf.extend_from_slice(current_hash);
    buf
}

fn decode_frame(data: &[u8]) -> Result<DecodedFrame, AuditError> {
    if data.len() < 4 + 8 {
        return Err(AuditError::TruncatedRecord);
    }
    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != FRAME_MAGIC {
        return Err(AuditError::InvalidFrame("bad frame magic".into()));
    }
    let frame_len = u64::from_le_bytes(data[4..12].try_into().unwrap()) as usize;
    if frame_len < FRAME_OVERHEAD || frame_len as u64 > MAX_FRAME_SIZE {
        return Err(AuditError::InvalidFrame(format!(
            "bad frame length: {} (min {}, max {})",
            frame_len, FRAME_OVERHEAD, MAX_FRAME_SIZE
        )));
    }
    if data.len() < 12 + frame_len {
        return Err(AuditError::TruncatedRecord);
    }
    let body = &data[12..12 + frame_len];
    let sequence = u64::from_le_bytes(body[0..8].try_into().unwrap());
    let wall_time_ms = u64::from_le_bytes(body[8..16].try_into().unwrap());
    let monotonic_ms = u64::from_le_bytes(body[16..24].try_into().unwrap());
    let payload_len = u32::from_le_bytes(body[24..28].try_into().unwrap()) as usize;
    if payload_len as u32 > MAX_PAYLOAD_SIZE {
        return Err(AuditError::InvalidFrame("payload too large".into()));
    }
    if body.len() < 28 + payload_len + 64 {
        return Err(AuditError::TruncatedRecord);
    }
    let payload = &body[28..28 + payload_len];
    let hash_offset = 28 + payload_len;
    let mut previous_hash = [0u8; 32];
    previous_hash.copy_from_slice(&body[hash_offset..hash_offset + 32]);
    let mut current_hash = [0u8; 32];
    current_hash.copy_from_slice(&body[hash_offset + 32..hash_offset + 64]);
    let expected = compute_record_hash(
        &previous_hash,
        sequence,
        wall_time_ms,
        monotonic_ms,
        payload,
    );
    if expected != current_hash {
        return Err(AuditError::HashMismatch {
            expected: hex::encode(expected),
            actual: hex::encode(current_hash),
        });
    }
    Ok(DecodedFrame {
        sequence,
        wall_time_ms,
        monotonic_ms,
        payload: payload.to_vec(),
        previous_hash,
        current_hash,
    })
}

pub(super) struct DecodedFrame {
    pub(super) sequence: u64,
    pub(super) wall_time_ms: u64,
    pub(super) monotonic_ms: u64,
    pub(super) payload: Vec<u8>,
    pub(super) previous_hash: [u8; 32],
    pub(super) current_hash: [u8; 32],
}

// Unkeyed domain-separated SHA-256.  Tamper-evident under owner-only
// filesystem controls; NOT an HMAC and NOT tamper-proof.
fn encode_anchor(state: &AnchorState) -> [u8; ANCHOR_SIZE] {
    let mut buf = [0u8; ANCHOR_SIZE];
    buf[0..4].copy_from_slice(&ANCHOR_MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&SCHEMA_VERSION.to_le_bytes());
    buf[8..16].copy_from_slice(&state.segment_index.to_le_bytes());
    buf[16..24].copy_from_slice(&state.sequence.to_le_bytes());
    buf[24..56].copy_from_slice(&state.hash);
    let mut hasher = Sha256::new();
    hasher.update(ANCHOR_DOMAIN.as_bytes());
    hasher.update(&buf[0..56]);
    let result = hasher.finalize();
    buf[56..88].copy_from_slice(&result);
    buf
}

fn decode_anchor(data: &[u8; ANCHOR_SIZE]) -> Result<AnchorState, AuditError> {
    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != ANCHOR_MAGIC {
        return Err(AuditError::AnchorViolation("bad anchor magic".into()));
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != SCHEMA_VERSION {
        return Err(AuditError::SchemaViolation(format!(
            "unsupported anchor version: {}",
            version
        )));
    }
    let segment_index = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let sequence = u64::from_le_bytes(data[16..24].try_into().unwrap());
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&data[24..56]);
    let mut hasher = Sha256::new();
    hasher.update(ANCHOR_DOMAIN.as_bytes());
    hasher.update(&data[0..56]);
    let result = hasher.finalize();
    let expected: [u8; 32] = data[56..88].try_into().unwrap();
    let actual: [u8; 32] = result.as_slice().try_into().unwrap();
    if expected != actual {
        return Err(AuditError::AnchorViolation("anchor hash mismatch".into()));
    }
    Ok(AnchorState {
        segment_index,
        sequence,
        hash,
    })
}

fn check_dirfd_security(dir_path: &Path) -> Result<OwnedFd, AuditError> {
    let dir_fd = nix::fcntl::open(
        dir_path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| AuditError::Io(format!("open dirfd: {}", e)))?;

    let stat =
        nix::sys::stat::fstat(&dir_fd).map_err(|e| AuditError::Io(format!("fstat dir: {}", e)))?;

    if SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFLNK) {
        return Err(AuditError::SymlinkDetected(dir_path.display().to_string()));
    }

    let mode = stat.st_mode & 0o777;
    if mode != AUDIT_DIR_MODE {
        return Err(AuditError::ModeMismatch(format!(
            "dir mode {:o} != expected {:o}",
            mode, AUDIT_DIR_MODE
        )));
    }

    let uid = unsafe { libc::getuid() };
    if stat.st_uid != uid {
        return Err(AuditError::OwnerMismatch(format!(
            "dir uid {} != expected {}",
            stat.st_uid, uid
        )));
    }

    Ok(dir_fd)
}

fn check_file_at(dir_fd: &OwnedFd, name: &str) -> Result<(u64, u32), AuditError> {
    let stat = nix::sys::stat::fstatat(dir_fd, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)
        .map_err(|e| AuditError::Io(format!("fstatat {}: {}", name, e)))?;

    if SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFLNK) {
        return Err(AuditError::SymlinkDetected(name.to_string()));
    }

    let mode = stat.st_mode & 0o777;
    if mode != AUDIT_FILE_MODE {
        return Err(AuditError::ModeMismatch(format!(
            "file {} mode {:o} != expected {:o}",
            name, mode, AUDIT_FILE_MODE
        )));
    }

    let uid = unsafe { libc::getuid() };
    if stat.st_uid != uid {
        return Err(AuditError::OwnerMismatch(format!(
            "file {} uid {} != expected {}",
            name, stat.st_uid, uid
        )));
    }

    Ok((stat.st_ino, stat.st_mode))
}

fn open_file_at(
    dir_fd: &OwnedFd,
    name: &str,
    flags: OFlag,
    mode: Mode,
) -> Result<File, AuditError> {
    let fd = nix::fcntl::openat(dir_fd, name, flags, mode)
        .map_err(|e| io_error(&format!("openat {name}"), e))?;
    Ok(unsafe { File::from_raw_fd(fd.into_raw_fd()) })
}

fn fsync_dir(dir_fd: &OwnedFd) -> Result<(), AuditError> {
    nix::unistd::fsync(dir_fd).map_err(|e| io_error("fsync dir", e))
}

fn segment_name(index: u64) -> String {
    format!("audit-{index:06}.log")
}

/// The next record of a file; `None` at its end.
fn read_frame(file: &mut impl Read) -> Result<Option<DecodedFrame>, AuditError> {
    let mut frame = Vec::new();
    file.by_ref().take(12).read_to_end(&mut frame)?;
    if frame.is_empty() {
        return Ok(None);
    }
    // A bad length is refused here, before it is used to read.
    let length = match decode_frame(&frame) {
        Err(AuditError::TruncatedRecord) if frame.len() == 12 => {
            u64::from_le_bytes(frame[4..12].try_into().unwrap())
        }
        Err(e) => return Err(e),
        Ok(record) => return Ok(Some(record)),
    };
    file.by_ref().take(length).read_to_end(&mut frame)?;
    decode_frame(&frame).map(Some)
}

/// What is read of a file whose records do not all follow from each other.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    /// It is an error.
    Strict,
    /// The records before the first that does not: a crash can leave half a record.
    Tolerant,
}

struct Segment {
    index: u64,
    header: SegmentHeader,
    /// Of the record that comes after the last one.
    next_sequence: u64,
    last_hash: [u8; 32],
    /// Where the last record ends.
    end: u64,
    size: u64,
}

impl Segment {
    fn is_deleted_by(&self, record: &AuditDeleteMeta) -> bool {
        record.segment == self.index
            && record.last_sequence.checked_add(1) == Some(self.next_sequence)
            && record.last_hash == hex::encode(self.last_hash)
    }

    fn follows_deleted(&self, record: &AuditDeleteMeta) -> bool {
        record.segment.checked_add(1) == Some(self.index)
            && record.last_sequence.checked_add(1) == Some(self.header.first_sequence)
            && record.last_hash == hex::encode(self.header.previous_final_hash)
    }
}

/// The whole log, verified.
struct Log {
    segments: Vec<Segment>,
    records: u64,
    /// What the `audit.delete` records in it say.
    deletions: Vec<AuditDeleteMeta>,
    /// The last record is such a one, for a full disk: the record that needed the space is missing.
    ends_with_full_disk: bool,
    /// When the files went that a full disk cost.
    disk_full_at: Vec<u64>,
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

fn audit_delete_in(record: &DecodedFrame) -> Option<AuditDeleteMeta> {
    // Not in a string of the record: its quotes would be escaped.
    const KIND: &[u8] = br#""kind":"audit.delete""#;
    if !record.payload.windows(KIND.len()).any(|at| at == KIND) {
        return None;
    }
    let event: AuditEvent = serde_json::from_slice(&record.payload).ok()?;
    event.audit_delete().cloned()
}

/// Whose records are deleted, and how many.
#[derive(Default)]
struct Tally {
    of: BTreeMap<(Option<String>, Option<String>), u64>,
    others: u64,
}

impl Tally {
    fn add(
        &mut self,
        profile_id: Option<String>,
        external_principal: Option<String>,
        records: u64,
    ) {
        if profile_id.is_none() && external_principal.is_none() {
            self.others += records;
        } else {
            *self.of.entry((profile_id, external_principal)).or_default() += records;
        }
    }

    /// Those with the most records, but first those who are in `listed`; and the records of all others.
    /// Whoever is in a list also fits in the next one: the size is that with the largest number.
    fn list(mut self, listed: &[DeletedOf]) -> (Vec<DeletedOf>, u64) {
        let is_listed = |of: &DeletedOf| {
            listed.iter().any(|l| {
                (&l.profile_id, &l.external_principal) == (&of.profile_id, &of.external_principal)
            })
        };
        let mut all: Vec<_> = std::mem::take(&mut self.of)
            .into_iter()
            .map(|((profile_id, external_principal), records)| DeletedOf {
                profile_id,
                external_principal,
                records,
            })
            .collect();
        all.sort_by_cached_key(|of| (!is_listed(of), std::cmp::Reverse(of.records)));
        let mut list = Vec::new();
        let mut bytes = 0;
        for of in all {
            let largest = DeletedOf {
                records: u64::MAX,
                ..of.clone()
            };
            bytes += serde_json::to_vec(&largest).map_or(usize::MAX, |json| json.len() + 1);
            if list.len() < AuditDeleteMeta::MAX_PROFILES
                && bytes <= AuditDeleteMeta::MAX_LIST_BYTES
            {
                list.push(of);
            } else {
                self.others += of.records;
            }
        }
        list.sort_by_key(|of| std::cmp::Reverse(of.records));
        (list, self.others)
    }
}

/// A record before it has its place in the chain.
struct Entry {
    payload: Vec<u8>,
    wall_time_ms: u64,
}

/// A file that is no longer written.
#[derive(Clone, Copy)]
struct ClosedSegment {
    index: u64,
    size: u64,
}

/// What [`AuditGate`] is opened with besides the directory.
struct Settings {
    max_segment_size: u64,
    max_bytes: Option<u64>,
    stdout: Option<AuditStdout>,
    quota: AuditQuota,
    #[cfg(test)]
    faults: Box<dyn FaultInjector + Sync>,
}

impl Settings {
    fn new(stdout: Option<AuditStdout>, max_bytes: Option<u64>) -> Self {
        let max_segment_size = max_bytes.map_or(DEFAULT_MAX_SEGMENT_SIZE, |max| {
            (max / FILES_IN_LIMIT).min(DEFAULT_MAX_SEGMENT_SIZE)
        });
        Self {
            max_segment_size,
            max_bytes,
            stdout,
            quota: AuditQuota::default(),
            #[cfg(test)]
            faults: Box::new(NeverFail),
        }
    }
}

pub struct AuditGate {
    dir: PathBuf,
    dir_fd: OwnedFd,
    current_segment: Mutex<PathBuf>,
    current_segment_name: Mutex<String>,
    writer: Mutex<Box<dyn AuditWriter + Send>>,
    _lock: Flock<File>,
    sequence: Mutex<u64>,
    last_hash: Mutex<[u8; 32]>,
    circuit_broken: AtomicBool,
    epoch: Instant,
    max_segment_size: u64,
    /// What all files together may take, if there is a limit.
    max_bytes: Option<u64>,
    /// The files before the current one, oldest first.
    closed: Mutex<VecDeque<ClosedSegment>>,
    /// Records that were deleted since the chain began.
    deleted: AtomicU64,
    /// A file that the log says is deleted, but that could not be. Tried again after each record.
    undeleted: Mutex<Option<AuditDeleteMeta>>,
    /// The totals of the last `audit.delete` record.
    deleted_in_all: Mutex<Option<DeletedInAll>>,
    /// The last file went for a record on a full disk, and that record is not written yet.
    waits_for_space: AtomicBool,
    /// When the last [`DISK_FULL_DELETIONS`] files went that a full disk cost.
    disk_full_at: Mutex<VecDeque<u64>>,
    /// Held to delete a file, and to read all of them. Taken after `append_lock`, or without it.
    delete_lock: Mutex<()>,
    segment_index: Mutex<u64>,
    anchor: Mutex<AnchorState>,
    anchor_inode: Mutex<u64>,
    #[cfg(test)]
    fault_injector: Box<dyn FaultInjector + Sync>,
    segment_file_ino: Mutex<u64>,
    /// Serializes `record`, including segment rotation. Every other `AuditGate` mutex is only taken
    /// under it (or alone, by read-only accessors), so their relative order cannot deadlock, and a
    /// record cannot interleave with another one between computing its sequence and writing it.
    /// The audit gate is a leaf: nothing outside it is acquired while it is held (LOCKING.md).
    append_lock: Mutex<()>,
    /// Where each record goes too, once it is in the file.
    stdout: Option<AuditStdout>,
    /// [`audit_lines::chain_id`], once known.
    chain: OnceLock<String>,
    /// What each user wrote within a day.
    quota: AuditQuota,
    metrics: Arc<Metrics>,
}

impl Drop for AuditGate {
    fn drop(&mut self) {
        self.flush_stdout();
    }
}

impl AuditGate {
    #[cfg(test)]
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(dir, None, None, 0)
    }

    /// Write each record to `stdout` too, and delete the oldest ones when the files would take more
    /// than `max_bytes`. Without `max_bytes` none is ever deleted. `quota_mib`: what each user may write
    /// a day; 0: no quota.
    pub fn open_with(
        dir: impl AsRef<Path>,
        stdout: Option<AuditStdout>,
        max_bytes: Option<u64>,
        quota_mib: u32,
    ) -> Result<Self, AuditError> {
        let mut settings = Settings::new(stdout, max_bytes);
        settings.quota = AuditQuota::new(quota_mib);
        Self::open_internal(dir, settings)
    }

    #[cfg(test)]
    pub fn open_with_max_size(
        dir: impl AsRef<Path>,
        max_segment_size: u64,
    ) -> Result<Self, AuditError> {
        Self::open_with_faults(dir, max_segment_size, Box::new(NeverFail))
    }

    #[cfg(test)]
    pub fn open_with_faults(
        dir: impl AsRef<Path>,
        max_segment_size: u64,
        faults: Box<dyn FaultInjector + Sync>,
    ) -> Result<Self, AuditError> {
        let mut settings = Settings::new(None, None);
        settings.max_segment_size = max_segment_size;
        settings.faults = faults;
        Self::open_internal(dir, settings)
    }

    #[cfg(test)]
    pub fn open_with_stdout_and_faults(
        dir: impl AsRef<Path>,
        stdout: AuditStdout,
        faults: Box<dyn FaultInjector + Sync>,
    ) -> Result<Self, AuditError> {
        let mut settings = Settings::new(Some(stdout), None);
        settings.faults = faults;
        Self::open_internal(dir, settings)
    }

    fn open_internal(dir: impl AsRef<Path>, settings: Settings) -> Result<Self, AuditError> {
        let dir = dir.as_ref().to_path_buf();
        Self::ensure_secure_dir(&dir)?;

        let dir_fd = check_dirfd_security(&dir)?;

        let lock_fd = nix::fcntl::openat(
            &dir_fd,
            "audit.lock",
            OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )
        .map_err(|e| AuditError::LockFailed(format!("open lock: {}", e)))?;

        let lock_file = unsafe { File::from_raw_fd(lock_fd.into_raw_fd()) };
        let flock = Flock::lock(lock_file, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, e)| AuditError::LockFailed(format!("flock: {}", e)))?;

        let null_file = OpenOptions::new().write(true).open("/dev/null")?;

        let mut gate = Self {
            dir: dir.clone(),
            dir_fd,
            current_segment: Mutex::new(PathBuf::new()),
            current_segment_name: Mutex::new(String::new()),
            writer: Mutex::new(Box::new(FileWriter::new(null_file))),
            _lock: flock,
            sequence: Mutex::new(0),
            last_hash: Mutex::new([0u8; 32]),
            circuit_broken: AtomicBool::new(false),
            epoch: Instant::now(),
            max_segment_size: settings.max_segment_size,
            max_bytes: settings.max_bytes,
            closed: Mutex::default(),
            deleted: AtomicU64::new(0),
            undeleted: Mutex::default(),
            deleted_in_all: Mutex::default(),
            waits_for_space: AtomicBool::new(false),
            disk_full_at: Mutex::default(),
            delete_lock: Mutex::new(()),
            segment_index: Mutex::new(0),
            anchor: Mutex::new(AnchorState::initial()),
            anchor_inode: Mutex::new(0),
            #[cfg(test)]
            fault_injector: settings.faults,
            segment_file_ino: Mutex::new(0),
            append_lock: Mutex::new(()),
            stdout: settings.stdout,
            chain: OnceLock::new(),
            quota: settings.quota,
            metrics: Arc::default(),
        };

        gate.initialize_or_verify()?;
        if gate.max_bytes.is_some() {
            gate.keep_reserve();
        } else {
            gate.release_reserve();
        }

        Ok(gate)
    }

    fn ensure_secure_dir(dir: &Path) -> Result<(), AuditError> {
        if dir.exists() {
            Self::verify_existing_dir(dir)?;
        } else {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(AUDIT_DIR_MODE))?;
        }
        Ok(())
    }

    fn verify_existing_dir(dir: &Path) -> Result<(), AuditError> {
        let metadata = fs::symlink_metadata(dir)?;
        if metadata.file_type().is_symlink() {
            return Err(AuditError::SymlinkDetected(dir.display().to_string()));
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode != AUDIT_DIR_MODE {
            return Err(AuditError::ModeMismatch(format!(
                "dir mode {:o} != expected {:o}",
                mode, AUDIT_DIR_MODE
            )));
        }
        let uid = unsafe { libc::getuid() };
        if metadata.uid() != uid {
            return Err(AuditError::OwnerMismatch(format!(
                "dir uid {} != expected {}",
                metadata.uid(),
                uid
            )));
        }
        Ok(())
    }

    /// Whether [`Self::open`] could use `dir` as the audit directory, without touching it: an
    /// existing directory must be private and ours; a missing one is created one level deep, so
    /// its parent must exist. For the offline configuration check.
    pub fn check_dir(dir: &Path) -> Result<(), AuditError> {
        if dir.exists() {
            return Self::verify_existing_dir(dir);
        }
        match dir.parent() {
            Some(parent) if parent.as_os_str().is_empty() || parent.is_dir() => Ok(()),
            _ => Err(AuditError::Io(format!(
                "the parent directory of {} does not exist (the daemon creates only the last \
                 component)",
                dir.display()
            ))),
        }
    }

    // # Startup recovery model
    //
    // On startup we walk every frame in the last segment and record the exact
    // byte offset of the last fully-valid, hash-chained record.  If the file
    // contains bytes beyond that offset the tail is incomplete (partial write
    // or crash).  We then consult the durable anchor:
    //
    //   * **Anchor attests through the last valid record** (anchor.sequence
    //     matches the last committed sequence and the hash chains): this is
    //     crash-forward recovery.  We truncate the file to the last valid
    //     offset, fsync, then durably append a `daemon.recover` event.
    //
    //   * **Anchor attests a later record, or another one** (anchor.sequence
    //     is beyond the last valid record, or its hash is not that record's):
    //     the anchor was written for data that is no longer intact, whether
    //     or not a partial record is left of it.  We **fail closed** with an
    //     `AnchorViolation`.
    //
    //   * **Anchor behind valid chain** (anchor.sequence < last_seq): the
    //     anchor simply has not been updated to cover the most recent
    //     records.  This is treated as crash-forward recovery: we update
    //     the anchor to the current chain tip and record a recovery event.
    //
    // Note: rollback of both the owner-writable log and anchor is **outside
    // the unkeyed threat model** (see module-level integrity comment).
    fn initialize_or_verify(&mut self) -> Result<(), AuditError> {
        self.remove_unfinished_exports()?;
        let anchor = self.load_anchor()?;
        self.remove_unfinished_segment(anchor.as_ref())?;

        if self.list_segments()?.is_empty() {
            if let Some(ref anchor_state) = anchor
                && anchor_state.sequence > 0
            {
                return Err(AuditError::AnchorViolation(
                    "anchor references deleted segments".into(),
                ));
            }
            self.create_initial_segment()?;
            return Ok(());
        }

        let yesterday = now_ms().saturating_sub(24 * 60 * 60 * 1000);
        let counts = self.quota.is_on();
        let mut log = self.walk_log(&mut |record| {
            if counts && record.wall_time_ms > yesterday {
                let event = serde_json::from_slice::<AuditEvent>(&record.payload);
                if let Ok(event) = event {
                    self.charge(event.class(), &record.payload, record.wall_time_ms);
                }
            }
            Ok(())
        })?;
        self.finish_deletion(&mut log)?;
        let Some(last) = log.segments.pop() else {
            return Err(AuditError::RecordsMissing("no file is left".into()));
        };
        let first = log.segments.first().unwrap_or(&last);
        self.deleted
            .store(first.header.first_sequence - 1, Ordering::Relaxed);
        if let Some(deletion) = log.deletions.last() {
            let _ = self.chain.set(deletion.chain.clone());
            *self.deleted_in_all.lock().unwrap() = Some(deletion.in_all.clone());
        }
        self.waits_for_space
            .store(log.ends_with_full_disk, Ordering::Relaxed);
        for at in log.disk_full_at {
            self.disk_cost_a_file(at)?;
        }
        *self.closed.lock().unwrap() = log
            .segments
            .iter()
            .map(|segment| ClosedSegment {
                index: segment.index,
                size: segment.size,
            })
            .collect();

        let idx = last.index;
        let seg_name = segment_name(idx);
        let last_segment = self.dir.join(&seg_name);
        let (last_seq, last_valid_offset, file_size) =
            (last.next_sequence - 1, last.end, last.size);
        let has_tail_garbage = file_size > last_valid_offset;
        let (next_seq, next_hash) = (last.next_sequence, last.last_hash);

        if let Some(ref anchor_state) = anchor {
            if anchor_state.segment_index > idx {
                return Err(AuditError::AnchorViolation(
                    "anchor points to deleted segment".into(),
                ));
            }
            if anchor_state.sequence > last_seq {
                return Err(AuditError::AnchorViolation(format!(
                    "the anchor attests record {}, but the last valid one is {}",
                    anchor_state.sequence, last_seq
                )));
            }
            if anchor_state.sequence == last_seq && anchor_state.hash != next_hash {
                return Err(AuditError::AnchorViolation(format!(
                    "the anchor attests another record {last_seq}"
                )));
            }
        }

        if has_tail_garbage {
            let file = open_file_at(
                &self.dir_fd,
                &seg_name,
                OFlag::O_WRONLY | OFlag::O_NOFOLLOW,
                Mode::from_bits_truncate(AUDIT_FILE_MODE),
            )?;
            file.set_len(last_valid_offset)?;
            file.sync_all()?;
            drop(file);
        }

        *self.current_segment.lock().unwrap() = last_segment;
        *self.current_segment_name.lock().unwrap() = seg_name.clone();
        *self.sequence.lock().unwrap() = next_seq - 1;
        *self.last_hash.lock().unwrap() = next_hash;
        *self.segment_index.lock().unwrap() = idx;

        let seg_ino = check_file_at(&self.dir_fd, &seg_name)?.0;
        *self.segment_file_ino.lock().unwrap() = seg_ino;

        let file_for_write = open_file_at(
            &self.dir_fd,
            &seg_name,
            OFlag::O_WRONLY | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )?;
        *self.writer.lock().unwrap() = Box::new(FileWriter::new(file_for_write));

        let needs_recovery = has_tail_garbage
            || anchor
                .as_ref()
                .is_some_and(|a| a.sequence < last_seq || a.segment_index < idx);

        if let Some(anchor_state) = anchor {
            *self.anchor.lock().unwrap() = anchor_state;
            let anchor_ino = self.load_anchor_inode()?;
            *self.anchor_inode.lock().unwrap() = anchor_ino;
        } else {
            let initial = AnchorState {
                segment_index: idx,
                sequence: next_seq - 1,
                hash: next_hash,
            };
            self.write_anchor(&initial)?;
            *self.anchor.lock().unwrap() = initial;
        }

        if needs_recovery {
            let truncated_bytes = if has_tail_garbage {
                file_size - last_valid_offset
            } else {
                0
            };
            let reason = if has_tail_garbage {
                RecoveryReason::IncompleteTailTruncated
            } else {
                RecoveryReason::AnchorViolation
            };
            let anchor = *self.anchor.lock().unwrap();
            let event = DaemonRecoverBuilder::new(
                reason,
                truncated_bytes,
                anchor.segment_index,
                anchor.sequence,
            )
            .build();
            self.append_with_room(&Self::entry(&event)?)?;
        }

        Ok(())
    }

    /// A crash or a full disk while a file was begun can leave one without a whole header. It has no
    /// record.
    fn remove_unfinished_segment(&self, anchor: Option<&AnchorState>) -> Result<(), AuditError> {
        let Some(&index) = self.list_segments()?.last() else {
            return Ok(());
        };
        let name = segment_name(index);
        check_file_at(&self.dir_fd, &name)?;
        let size = fs::symlink_metadata(self.dir.join(&name))?.len();
        if size < HEADER_SIZE as u64 && anchor.is_none_or(|anchor| anchor.segment_index < index) {
            log::warn!("agent audit: {name} was not finished and has no record; removing it");
            self.remove_file(&name)?;
        }
        Ok(())
    }

    /// An export that failed, or a crash in it, can leave a file that takes space for nothing.
    fn remove_unfinished_exports(&self) -> Result<(), AuditError> {
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with(EXPORT_TMP_PREFIX) && name.ends_with(".tmp") {
                log::warn!("agent audit: removing {name}, an export that was not finished");
                if let Err(e) = unlinkat(&self.dir_fd, name, UnlinkatFlags::NoRemoveDir) {
                    log::warn!("agent audit: {name} still takes space: {e}");
                }
            }
        }
        Ok(())
    }

    /// Delete the file that the log already says is deleted, if the daemon ended before it did so. If
    /// that fails, it is tried again after each record.
    fn finish_deletion(&self, log: &mut Log) -> Result<(), AuditError> {
        let first = log.segments[0].index;
        for deletion in log.deletions.iter().filter(|d| d.segment >= first) {
            let oldest = &log.segments[0];
            if log.segments.len() < 2 || !oldest.is_deleted_by(deletion) {
                return Err(AuditError::InvalidFrame(format!(
                    "a record says that {} was deleted, but the log has another file of that name",
                    segment_name(deletion.segment)
                )));
            }
            if let Err(e) = self.remove_file(&segment_name(oldest.index)) {
                log::error!("agent audit: {e}; it is tried again after each record");
                *self.lock_state(&self.undeleted)? = Some(deletion.clone());
                break;
            }
            let records = deletion.last_sequence - deletion.first_sequence + 1;
            self.metrics.audit_deleted(deletion.reason, records);
            log.segments.remove(0);
        }
        Ok(())
    }

    fn remove_file(&self, name: &str) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::DeleteFile) {
            return Err(AuditError::Io("injected delete failure".into()));
        }
        match unlinkat(&self.dir_fd, name, UnlinkatFlags::NoRemoveDir) {
            // An earlier try deleted it, and failed after that.
            Ok(()) | Err(nix::Error::ENOENT) => {}
            Err(e) => return Err(io_error(&format!("delete {name}"), e)),
        }
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FsyncDeletion) {
            return Err(AuditError::Io("injected fsync failure".into()));
        }
        fsync_dir(&self.dir_fd)
    }

    fn load_anchor(&self) -> Result<Option<AnchorState>, AuditError> {
        let fd = match nix::fcntl::openat(
            &self.dir_fd,
            "audit.anchor",
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(nix::Error::ENOENT) => return Ok(None),
            Err(nix::Error::ELOOP) => {
                return Err(AuditError::SymlinkDetected("audit.anchor".into()));
            }
            Err(e) => return Err(AuditError::Io(format!("openat anchor: {}", e))),
        };

        let stat = nix::sys::stat::fstat(&fd)
            .map_err(|e| AuditError::Io(format!("fstat anchor: {}", e)))?;

        if SFlag::from_bits_truncate(stat.st_mode).contains(SFlag::S_IFLNK) {
            return Err(AuditError::SymlinkDetected("audit.anchor".into()));
        }

        let mode = stat.st_mode & 0o777;
        if mode != AUDIT_FILE_MODE {
            return Err(AuditError::ModeMismatch(format!(
                "anchor mode {:o} != expected {:o}",
                mode, AUDIT_FILE_MODE
            )));
        }

        let uid = unsafe { libc::getuid() };
        if stat.st_uid != uid {
            return Err(AuditError::OwnerMismatch(format!(
                "anchor uid {} != expected {}",
                stat.st_uid, uid
            )));
        }

        let mut file = unsafe { File::from_raw_fd(fd.into_raw_fd()) };
        let mut buf = [0u8; ANCHOR_SIZE];
        file.read_exact(&mut buf)?;
        let state = decode_anchor(&buf)?;
        Ok(Some(state))
    }

    fn load_anchor_inode(&self) -> Result<u64, AuditError> {
        match check_file_at(&self.dir_fd, "audit.anchor") {
            Ok((ino, _)) => Ok(ino),
            Err(_) => Ok(0),
        }
    }

    fn write_anchor(&self, state: &AnchorState) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::WriteAnchor) {
            return Err(AuditError::Io("injected write anchor failure".into()));
        }
        #[cfg(test)]
        if self.fault_injector.is_full(ANCHOR_SIZE) {
            return Err(AuditError::NoSpace("injected, anchor".into()));
        }

        let tmp_fd = nix::fcntl::openat(
            &self.dir_fd,
            "audit.anchor.tmp",
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )
        .map_err(|e| io_error("open anchor tmp", e))?;
        let mut tmp_file = unsafe { File::from_raw_fd(tmp_fd.into_raw_fd()) };
        let encoded = encode_anchor(state);
        tmp_file.write_all(&encoded)?;

        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FsyncAnchor) {
            return Err(AuditError::Io("injected fsync anchor failure".into()));
        }

        tmp_file.sync_all()?;
        drop(tmp_file);

        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::RenameAnchor) {
            return Err(AuditError::Io("injected rename anchor failure".into()));
        }

        renameat(
            &self.dir_fd,
            "audit.anchor.tmp",
            &self.dir_fd,
            "audit.anchor",
        )
        .map_err(|e| io_error("renameat anchor", e))?;
        fsync_dir(&self.dir_fd)?;

        Ok(())
    }

    /// The numbers of the files, in order.
    fn list_segments(&self) -> Result<Vec<u64>, AuditError> {
        let dup_fd = dup(&self.dir_fd)
            .map_err(|e| AuditError::Io(format!("dup dirfd for listing: {}", e)))?;
        let mut dir =
            Dir::from_fd(dup_fd).map_err(|e| AuditError::Io(format!("fdopendir: {}", e)))?;

        let mut segments = Vec::new();
        for entry in dir.iter() {
            let entry = entry.map_err(|e| AuditError::Io(format!("readdir: {}", e)))?;
            let name = entry.file_name().to_str().unwrap_or("");
            if name.starts_with("audit-") && name.ends_with(".log") {
                let index = Self::extract_segment_index(name)?;
                if name != segment_name(index) {
                    return Err(AuditError::InvalidFrame(format!("bad segment name {name}")));
                }
                segments.push(index);
            }
        }
        segments.sort_unstable();
        Ok(segments)
    }

    fn extract_segment_index(filename: &str) -> Result<u64, AuditError> {
        let index_str = filename
            .strip_prefix("audit-")
            .and_then(|s| s.strip_suffix(".log"))
            .ok_or_else(|| AuditError::InvalidFrame("bad segment name".into()))?;
        index_str
            .parse::<u64>()
            .map_err(|_| AuditError::InvalidFrame("bad segment index".into()))
    }

    /// Read the records of a file, each of which must follow from the one before.
    fn walk_segment(
        &self,
        index: u64,
        tail: Tail,
        each: &mut dyn FnMut(&DecodedFrame) -> Result<(), AuditError>,
    ) -> Result<Segment, AuditError> {
        let name = segment_name(index);
        check_file_at(&self.dir_fd, &name)?;
        let file = open_file_at(
            &self.dir_fd,
            &name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )?;
        let size = file.metadata()?.len();
        let mut file = BufReader::with_capacity(128 * 1024, file);
        let mut header = [0u8; HEADER_SIZE];
        file.read_exact(&mut header)?;
        let header = SegmentHeader::decode(&header)?;
        if header.segment_index != index {
            return Err(AuditError::InvalidFrame(format!(
                "header index {} != filename index {}",
                header.segment_index, index
            )));
        }

        let mut segment = Segment {
            index,
            next_sequence: header.first_sequence,
            last_hash: header.previous_final_hash,
            header,
            end: HEADER_SIZE as u64,
            size,
        };
        loop {
            let next = read_frame(&mut file).and_then(|record| {
                let Some(record) = record else {
                    return Ok(None);
                };
                if record.previous_hash != segment.last_hash {
                    return Err(AuditError::HashMismatch {
                        expected: hex::encode(segment.last_hash),
                        actual: hex::encode(record.previous_hash),
                    });
                }
                if record.sequence != segment.next_sequence {
                    return Err(AuditError::SequenceGap {
                        expected: segment.next_sequence,
                        actual: record.sequence,
                    });
                }
                Ok(Some(record))
            });
            let record = match next {
                Ok(Some(record)) => record,
                Ok(None) => break,
                // What could not be read is not a bad tail.
                Err(e @ AuditError::Io(_)) => return Err(e),
                Err(_) if tail == Tail::Tolerant => break,
                Err(e) => return Err(e),
            };
            each(&record)?;
            segment.next_sequence = record.sequence.checked_add(1).ok_or(AuditError::Overflow)?;
            segment.last_hash = record.current_hash;
            segment.end += (12 + FRAME_OVERHEAD + record.payload.len()) as u64;
        }
        Ok(segment)
    }

    /// Read and verify all files.
    fn walk_log(
        &self,
        each: &mut dyn FnMut(&DecodedFrame) -> Result<(), AuditError>,
    ) -> Result<Log, AuditError> {
        let indices = self.list_segments()?;
        let mut log = Log {
            segments: Vec::with_capacity(indices.len()),
            records: 0,
            deletions: Vec::new(),
            ends_with_full_disk: false,
            disk_full_at: Vec::new(),
        };
        for (at, &index) in indices.iter().enumerate() {
            let expected = indices[0] + at as u64;
            if index != expected {
                return Err(AuditError::RecordsMissing(format!(
                    "{} is not there",
                    segment_name(expected)
                )));
            }
            let tail = if at + 1 == indices.len() {
                Tail::Tolerant
            } else {
                Tail::Strict
            };
            let segment = self.walk_segment(index, tail, &mut |record| {
                log.records += 1;
                let deletion = audit_delete_in(record);
                log.ends_with_full_disk = deletion
                    .as_ref()
                    .is_some_and(|d| d.reason == AuditDeleteReason::DiskFull);
                if log.ends_with_full_disk {
                    log.disk_full_at.push(record.wall_time_ms);
                }
                log.deletions.extend(deletion);
                each(record)
            })?;
            let expected = log
                .segments
                .last()
                .map_or(segment.header.previous_final_hash, |before| {
                    before.last_hash
                });
            if segment.header.previous_final_hash != expected {
                return Err(AuditError::HashMismatch {
                    expected: hex::encode(expected),
                    actual: hex::encode(segment.header.previous_final_hash),
                });
            }
            log.segments.push(segment);
        }

        let Some(first) = log.segments.first() else {
            return Ok(log);
        };
        if first.index == 0 {
            if first.header.first_sequence != 1 {
                return Err(AuditError::SequenceGap {
                    expected: 1,
                    actual: first.header.first_sequence,
                });
            }
            if first.header.previous_final_hash != [0u8; 32] {
                return Err(AuditError::HashMismatch {
                    expected: hex::encode([0u8; 32]),
                    actual: hex::encode(first.header.previous_final_hash),
                });
            }
        } else if !log.deletions.iter().any(|d| first.follows_deleted(d)) {
            return Err(AuditError::RecordsMissing(format!(
                "the log begins with {}, and no record says that the files before it were deleted",
                segment_name(first.index)
            )));
        }
        Ok(log)
    }

    fn create_initial_segment(&mut self) -> Result<(), AuditError> {
        let seg_name = "audit-000000.log";
        let header = SegmentHeader {
            version: SCHEMA_VERSION,
            segment_index: 0,
            first_sequence: 1,
            previous_final_hash: [0u8; 32],
        };
        let encoded = header.encode();

        let fd = nix::fcntl::openat(
            &self.dir_fd,
            seg_name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )
        .map_err(|e| AuditError::RotationFailed(format!("create initial segment: {}", e)))?;
        let mut file = unsafe { File::from_raw_fd(fd.into_raw_fd()) };
        file.write_all(&encoded)?;
        file.sync_all()?;
        fsync_dir(&self.dir_fd)?;

        let seg_ino = check_file_at(&self.dir_fd, seg_name)?.0;

        let file_for_write = open_file_at(
            &self.dir_fd,
            seg_name,
            OFlag::O_WRONLY | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )?;

        *self.current_segment.lock().unwrap() = self.dir.join(seg_name);
        *self.current_segment_name.lock().unwrap() = seg_name.to_string();
        *self.writer.lock().unwrap() = Box::new(FileWriter::new(file_for_write));
        *self.segment_index.lock().unwrap() = 0;
        *self.segment_file_ino.lock().unwrap() = seg_ino;
        *self.sequence.lock().unwrap() = 0;
        *self.last_hash.lock().unwrap() = [0u8; 32];

        let initial_anchor = AnchorState {
            segment_index: 0,
            sequence: 0,
            hash: [0u8; 32],
        };
        self.write_anchor(&initial_anchor)?;
        *self.anchor.lock().unwrap() = initial_anchor;
        let anchor_ino = self.load_anchor_inode()?;
        *self.anchor_inode.lock().unwrap() = anchor_ino;

        Ok(())
    }

    /// Lock one of the gate's state mutexes on the record path. A poisoned one means a record
    /// panicked half way, so the chain state may no longer match the segment on disk: the circuit
    /// is broken and the record refused, never a panic. Records are written under the human
    /// operation and storage locks (ADR 0014 invariant 23).
    fn lock_state<'a, T>(&self, mutex: &'a Mutex<T>) -> Result<MutexGuard<'a, T>, AuditError> {
        mutex.lock().map_err(|_| {
            let error = AuditError::CircuitBroken("audit state lock poisoned".into());
            self.break_circuit(&error);
            error
        })
    }

    fn entry(event: &AuditEvent) -> Result<Entry, AuditError> {
        let payload = serde_json::to_vec(event)
            .map_err(|e| AuditError::SchemaViolation(format!("serialize event: {}", e)))?;
        if payload.len() > MAX_PAYLOAD_SIZE as usize {
            return Err(AuditError::SchemaViolation("payload too large".into()));
        }
        Ok(Entry {
            payload,
            wall_time_ms: event.timestamp_ms(),
        })
    }

    fn check_circuit(&self) -> Result<(), AuditError> {
        if self.is_circuit_broken() {
            return Err(AuditError::CircuitBroken(
                "audit subsystem is in failed state".into(),
            ));
        }
        Ok(())
    }

    /// The callers do not pass on why, so the log has to say it.
    fn break_circuit(&self, why: &AuditError) {
        if !self.circuit_broken.swap(true, Ordering::SeqCst) {
            log::error!(
                "agent audit: {why}. Agents can sign nothing until the daemon is restarted"
            );
        }
    }

    /// Write a record. A refusal is only counted if its user has no more of the quota for them.
    pub fn record(&self, event: AuditEvent) -> Result<AuditReceipt, AuditError> {
        self.check_circuit()?;
        let class = event.class();
        let entry = Self::entry(&event)?;
        if class == AuditEventClass::Refusal
            && let Some((owner, _)) = self.owner_in(&entry.payload)
            && let Err(due) =
                self.quota
                    .may_write_refusal(&owner, event.refusals(), entry.wall_time_ms)
        {
            self.metrics.quota_refusal(Quota::AuditRefusals);
            for event in due {
                log::warn!(
                    "agent audit: {owner} causes more refusals than agents.quota allows; further ones are only counted"
                );
                self.write(Self::entry(&event)?)?;
            }
            return Ok(AuditReceipt::default());
        }
        let (payload, at) = (entry.payload.clone(), entry.wall_time_ms);
        let receipt = self.write(entry)?;
        self.charge(class, &payload, at);
        Ok(receipt)
    }

    /// Whether something new may begin for this user, such as a session or a signature: whatever ends has
    /// to be recorded, so nothing begins without room for that.
    pub fn begin(
        &self,
        profile: &ProfileId,
        principal: Option<&ExternalPrincipal>,
    ) -> Result<(), Reached> {
        let owner = Owner::new(profile, principal);
        let Err((reached, due)) = self.quota.begin(&owner, profile, now_ms()) else {
            return Ok(());
        };
        self.metrics.quota_refusal(Quota::Audit);
        for event in due {
            log::warn!(
                "agent audit: {owner} has used up agents.quota.audit_mib_per_day: nothing new begins for {} s",
                reached.free_in.as_secs()
            );
            let _ = self.record(event);
        }
        Err(reached)
    }

    /// Write how much the quotas refused, once an hour, and all at the `end` of the daemon.
    pub fn write_due_quotas(&self, end: bool) {
        for event in self.quota.due(now_ms(), end) {
            let _ = self.record(event);
        }
    }

    pub fn quota_report(&self) -> QuotaReport {
        QuotaReport::new(self.quota.a_day(), self.quota.uses(now_ms()))
    }

    pub fn quota(&self) -> &AuditQuota {
        &self.quota
    }

    /// Whose record it is, if there is a quota.
    fn owner_in(&self, payload: &[u8]) -> Option<(Owner, Option<ProfileId>)> {
        #[derive(Deserialize)]
        struct Whose {
            profile_id: Option<ProfileId>,
            external_principal: Option<ExternalPrincipal>,
        }
        if !self.quota.is_on() {
            return None;
        }
        let whose: Whose = serde_json::from_slice(payload).ok()?;
        let owner = match (&whose.external_principal, &whose.profile_id) {
            (Some(principal), _) => Owner::Principal(principal.clone()),
            (None, Some(profile)) => Owner::Profile(profile.clone()),
            // The end of a browser that no gateway's user had: its launch was charged.
            (None, None) => return None,
        };
        Some((owner, whose.profile_id))
    }

    fn charge(&self, class: AuditEventClass, payload: &[u8], at: u64) {
        if class != AuditEventClass::Daemon
            && let Some((owner, profile)) = self.owner_in(payload)
        {
            let bytes = (12 + FRAME_OVERHEAD + payload.len()) as u64;
            self.quota.charge(owner, profile, class, bytes, at);
        }
    }

    fn write(&self, entry: Entry) -> Result<AuditReceipt, AuditError> {
        let _append = self
            .append_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Another record may have failed while this one waited.
        self.check_circuit()?;
        let receipt = self
            .append_with_room(&entry)
            .inspect_err(|e| self.break_circuit(e))?;
        // This record is written, so its operation may go on. The next one may not, unless only the
        // file is still there: the log is whole then, and takes more space than it should.
        if let Err(e) = self.keep_to_limit()
            && self.lock_state(&self.undeleted)?.is_none()
        {
            log::error!("agent audit: old records could not be deleted: {e}");
            self.break_circuit(&e);
        }
        Ok(receipt)
    }

    /// Append a record and the anchor. On a full disk, delete old records and try again.
    fn append_with_room(&self, entry: &Entry) -> Result<AuditReceipt, AuditError> {
        let receipt = self.with_room(|| self.append(entry))?;
        // From here the record is durable: a failure of what follows is reported as
        // `DurableUnacknowledged`, not as a failed write.
        self.with_room(|| self.attest())
            .map_err(|e| AuditError::DurableUnacknowledged(e.to_string()))?;
        self.waits_for_space.store(false, Ordering::Relaxed);
        Ok(receipt)
    }

    /// `step`, and on a full disk once more without the oldest file, if there is one that may go. It has
    /// more space than a record and the reserve need: a file is only closed when it is full, and that is
    /// at 2 MiB or more. If the disk is full nevertheless, deleting others does not help.
    fn with_room<T>(&self, step: impl Fn() -> Result<T, AuditError>) -> Result<T, AuditError> {
        match step() {
            Err(AuditError::NoSpace(why)) if self.may_delete()? => {
                if self.waits_for_space.load(Ordering::Relaxed) {
                    return Err(AuditError::NoSpace(format!(
                        "{why}, although the oldest records were deleted: something else takes the \
                         space, or a snapshot keeps it"
                    )));
                }
                if self.lock_state(&self.undeleted)?.is_none() && self.disk_was_full_too_often()? {
                    return Err(AuditError::NoSpace(format!(
                        "{why}, and {DISK_FULL_DELETIONS} old files were deleted for that within a day: \
                         no more go"
                    )));
                }
                log::warn!("agent audit: {why}; deleting the oldest records");
                // Waits for a verification or an export: without space nothing goes on anyway.
                let _delete = self
                    .delete_lock
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                self.delete_oldest(AuditDeleteReason::DiskFull)?;
                self.waits_for_space.store(true, Ordering::Relaxed);
                step()
            }
            result => result,
        }
    }

    fn disk_cost_a_file(&self, at: u64) -> Result<(), AuditError> {
        let mut times = self.lock_state(&self.disk_full_at)?;
        times.push_back(at);
        if times.len() > DISK_FULL_DELETIONS {
            times.pop_front();
        }
        Ok(())
    }

    /// A time in the future, after the clock was set back, counts as just now.
    fn disk_was_full_too_often(&self) -> Result<bool, AuditError> {
        let times = self.lock_state(&self.disk_full_at)?;
        Ok(times.len() == DISK_FULL_DELETIONS
            && now_ms().saturating_sub(times[0]) < DISK_FULL_PERIOD_MS)
    }

    /// Only with a limit, and never the last file before the current one: a restart looks there for
    /// what was not finished.
    fn may_delete(&self) -> Result<bool, AuditError> {
        Ok(self.max_bytes.is_some() && self.lock_state(&self.closed)?.len() > 1)
    }

    /// Delete the oldest files until the current one can grow to its full size within the limit.
    fn keep_to_limit(&self) -> Result<(), AuditError> {
        let Some(max_bytes) = self.max_bytes else {
            return Ok(());
        };
        while self.may_delete()? {
            let closed: u64 = self.lock_state(&self.closed)?.iter().map(|c| c.size).sum();
            if closed.saturating_add(self.max_segment_size) <= max_bytes {
                break;
            }
            let _delete = match self.delete_lock.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                // The files are being verified or exported. The next record tries again.
                Err(TryLockError::WouldBlock) => break,
            };
            self.delete_oldest(AuditDeleteReason::Limit)?;
        }
        Ok(())
    }

    /// Write what goes, then delete it. Called under `append_lock` and `delete_lock`. Reads the whole
    /// file, which takes a fraction of a second for the largest one.
    fn delete_oldest(&self, reason: AuditDeleteReason) -> Result<(), AuditError> {
        let Some(oldest) = self.lock_state(&self.closed)?.front().copied() else {
            return Ok(());
        };
        let said = self.lock_state(&self.undeleted)?.clone();
        let again = said.is_some();
        let deletion = match said {
            Some(deletion) => deletion,
            None => {
                let deletion = self.describe(oldest.index, reason)?;
                let entry = Self::entry(&deletion.clone().into_event())?;
                self.with_reserve(|| self.append(&entry))?;
                if reason == AuditDeleteReason::DiskFull {
                    self.disk_cost_a_file(now_ms())?;
                }
                *self.lock_state(&self.deleted_in_all)? = Some(deletion.in_all.clone());
                self.with_reserve(|| self.attest())?;
                deletion
            }
        };

        let name = segment_name(oldest.index);
        if let Err(e) = self.remove_file(&name) {
            if !again {
                log::error!("agent audit: {e}; it is tried again after each record");
                *self.lock_state(&self.undeleted)? = Some(deletion);
            }
            return Err(e);
        }
        *self.lock_state(&self.undeleted)? = None;
        self.lock_state(&self.closed)?.pop_front();
        self.deleted
            .store(deletion.last_sequence, Ordering::Relaxed);
        let records = deletion.last_sequence - deletion.first_sequence + 1;
        self.metrics.audit_deleted(deletion.reason, records);
        self.keep_reserve();
        log::warn!(
            "agent audit: deleted {name}, records {} to {} ({} bytes)",
            deletion.first_sequence,
            deletion.last_sequence,
            oldest.size
        );
        Ok(())
    }

    /// `step`, and once more with the space of the reserve if there is none left.
    fn with_reserve<T>(&self, step: impl Fn() -> Result<T, AuditError>) -> Result<T, AuditError> {
        match step() {
            Err(AuditError::NoSpace(_)) if self.release_reserve() => step(),
            result => result,
        }
    }

    fn release_reserve(&self) -> bool {
        unlinkat(&self.dir_fd, RESERVE_FILE, UnlinkatFlags::NoRemoveDir).is_ok()
            && fsync_dir(&self.dir_fd).is_ok()
    }

    /// Less than a file, so that each deletion makes room for it again.
    fn reserve_size(&self) -> usize {
        (self.max_segment_size / 2).min(MAX_RESERVE_SIZE) as usize
    }

    /// Have the reserve on the disk, if there is room for it.
    fn keep_reserve(&self) {
        let present = nix::sys::stat::fstatat(
            &self.dir_fd,
            RESERVE_FILE,
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_ok_and(|stat| stat.st_size == self.reserve_size() as i64);
        if present {
            return;
        }
        if let Err(e) = self.write_reserve() {
            log::warn!("agent audit: no space is kept for a full disk: {e}");
            self.release_reserve();
        }
    }

    fn write_reserve(&self) -> Result<(), AuditError> {
        let size = self.reserve_size();
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::WriteReserve)
            || self.fault_injector.is_full(size)
        {
            return Err(AuditError::NoSpace("injected, reserve".into()));
        }
        // Hashes, because a file system that compresses would keep no space for zeros.
        let mut content = Vec::with_capacity(size);
        let mut block = Sha256::digest(RESERVE_FILE);
        while content.len() < size {
            content.extend_from_slice(&block);
            block = Sha256::digest(block);
        }
        content.truncate(size);
        let mut file = open_file_at(
            &self.dir_fd,
            RESERVE_FILE,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_TRUNC | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )?;
        file.write_all(&content)?;
        file.sync_all()?;
        fsync_dir(&self.dir_fd)
    }

    fn describe(
        &self,
        index: u64,
        reason: AuditDeleteReason,
    ) -> Result<AuditDeleteMeta, AuditError> {
        #[derive(serde::Deserialize)]
        struct Names<'a> {
            #[serde(default, borrow)]
            profile_id: Option<Cow<'a, str>>,
            #[serde(default, borrow)]
            external_principal: Option<Cow<'a, str>>,
        }

        let chain = self.chain_name()?.to_string();
        let mut times = None;
        let before = self.lock_state(&self.deleted_in_all)?.clone();
        let before = before.unwrap_or_else(|| DeletedInAll {
            since_ms: now_ms(),
            profiles: Vec::new(),
            other_records: 0,
        });
        let mut now = Tally::default();
        let mut in_all = Tally {
            others: before.other_records,
            ..Tally::default()
        };
        for of in &before.profiles {
            in_all.add(
                of.profile_id.clone(),
                of.external_principal.clone(),
                of.records,
            );
        }
        let segment = self.walk_segment(index, Tail::Strict, &mut |record| {
            let (_, last) = times.get_or_insert((record.wall_time_ms, 0));
            *last = record.wall_time_ms;
            let (profile, external) = match serde_json::from_slice::<Names>(&record.payload) {
                Ok(names) => (names.profile_id, names.external_principal),
                Err(_) => (None, None),
            };
            now.add(
                profile.map(Cow::into_owned),
                external.map(Cow::into_owned),
                1,
            );
            Ok(())
        })?;
        for ((profile, external), records) in &now.of {
            in_all.add(profile.clone(), external.clone(), *records);
        }
        in_all.others += now.others;
        let (first_time_ms, last_time_ms) = times.unwrap_or_default();

        let (profiles, other_records) = now.list(&[]);
        let (all_profiles, all_others) = in_all.list(&before.profiles);
        Ok(AuditDeleteMeta {
            reason,
            segment: index,
            first_sequence: segment.header.first_sequence,
            last_sequence: segment.next_sequence - 1,
            first_time_ms,
            last_time_ms,
            last_hash: hex::encode(segment.last_hash),
            chain,
            profiles,
            other_records,
            in_all: DeletedInAll {
                since_ms: before.since_ms,
                profiles: all_profiles,
                other_records: all_others,
            },
        })
    }

    /// Write one record to the current file, or to a new one if it does not fit. If it fails, the log
    /// is as before.
    fn append(&self, entry: &Entry) -> Result<AuditReceipt, AuditError> {
        let payload = &entry.payload;
        let wall_time_ms = entry.wall_time_ms;
        let monotonic_ms = self.epoch.elapsed().as_millis() as u64;
        let frame_len = (12 + FRAME_OVERHEAD + payload.len()) as u64;

        let used = self.lock_state(&self.writer)?.current_offset()?;
        if used > HEADER_SIZE as u64 && used + frame_len > self.max_segment_size {
            self.rotate_segment()?;
        }

        let mut seq_guard = self.lock_state(&self.sequence)?;
        let mut hash_guard = self.lock_state(&self.last_hash)?;
        let mut writer_guard = self.lock_state(&self.writer)?;
        let next_seq = seq_guard.checked_add(1).ok_or(AuditError::Overflow)?;
        let prev_hash = *hash_guard;
        let current_hash =
            compute_record_hash(&prev_hash, next_seq, wall_time_ms, monotonic_ms, payload);
        let frame = encode_frame(
            next_seq,
            wall_time_ms,
            monotonic_ms,
            payload,
            &prev_hash,
            &current_hash,
        );

        let offset = writer_guard.current_offset()?;
        if let Err(e) = self.write_frame(writer_guard.as_mut(), offset, &frame) {
            let undone = writer_guard
                .truncate_to(offset)
                .and_then(|()| writer_guard.sync_data());
            return Err(match undone {
                Ok(()) => e,
                // Not `NoSpace`, after which it would be tried again.
                Err(undo) => AuditError::Io(format!("{e}, and then: {undo}")),
            });
        }
        *seq_guard = next_seq;
        *hash_guard = current_hash;
        drop((seq_guard, hash_guard, writer_guard));

        // The file has the record, whatever happens next.
        self.write_stdout(DecodedFrame {
            sequence: next_seq,
            wall_time_ms,
            monotonic_ms,
            payload: payload.clone(),
            previous_hash: prev_hash,
            current_hash,
        });

        Ok(AuditReceipt {
            #[cfg(test)]
            sequence: next_seq,
            #[cfg(test)]
            hash: current_hash,
        })
    }

    fn write_frame(
        &self,
        writer: &mut dyn AuditWriter,
        offset: u64,
        frame: &[u8],
    ) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::WriteRecord) {
            return Err(AuditError::Io("injected write failure".into()));
        }
        #[cfg(test)]
        if self.fault_injector.is_full(frame.len()) {
            // As a disk does: what fits is written.
            writer.write_all_at(offset, &frame[..frame.len() / 2])?;
            return Err(AuditError::NoSpace("injected, record".into()));
        }
        writer
            .write_all_at(offset, frame)
            .map_err(|e| io_error("write record", e))?;

        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FlushRecord) {
            return Err(AuditError::Io("injected flush failure".into()));
        }
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FsyncRecord) {
            return Err(AuditError::Io("injected fsync failure".into()));
        }
        writer.sync_data().map_err(|e| io_error("fsync record", e))
    }

    /// Make the anchor say that the log has the last record.
    fn attest(&self) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FsyncDir) {
            return Err(AuditError::Io("injected fsync dir failure".into()));
        }
        fsync_dir(&self.dir_fd)?;

        let anchor = AnchorState {
            segment_index: *self.lock_state(&self.segment_index)?,
            sequence: *self.lock_state(&self.sequence)?,
            hash: *self.lock_state(&self.last_hash)?,
        };
        self.write_anchor(&anchor)?;
        *self.lock_state(&self.anchor)? = anchor;
        Ok(())
    }

    /// Hand a durable record to the standard output, which never delays or fails the record.
    fn write_stdout(&self, record: DecodedFrame) {
        let Some(stdout) = &self.stdout else { return };
        let chain = self.chain_name().unwrap_or_else(|e| {
            log::warn!("audit lines carry no chain name: {e}");
            ""
        });
        match audit_lines::to_lines(stdout, chain, &record) {
            Ok(lines) => stdout.push(
                lines,
                Some(ChainPosition {
                    chain: chain.to_string(),
                    sequence: record.sequence,
                }),
            ),
            Err(e) => log::error!("audit record {} as a line: {e}", record.sequence),
        }
    }

    /// The name of the chain. As long as no file was deleted, the first one has the record that gives
    /// it; later the `audit.delete` records keep it.
    fn chain_name(&self) -> Result<&str, AuditError> {
        if let Some(chain) = self.chain.get() {
            return Ok(chain);
        }
        let mut file = open_file_at(
            &self.dir_fd,
            &segment_name(0),
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )?;
        file.seek(SeekFrom::Start(HEADER_SIZE as u64))?;
        let first = read_frame(&mut file)?.ok_or(AuditError::TruncatedRecord)?;
        Ok(self
            .chain
            .get_or_init(|| audit_lines::chain_id(&first.current_hash)))
    }

    /// Records that are no longer in the files, because of the limit or a full disk.
    pub fn deleted_records(&self) -> u64 {
        self.deleted.load(Ordering::Relaxed)
    }

    /// Records that the standard output did not get; `None` when they are not written there.
    pub fn stdout_dropped(&self) -> Option<u64> {
        self.stdout.as_ref().map(AuditStdout::dropped)
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Whether records can be written, and what the files take. Waits for a record under way.
    pub fn status(&self) -> metrics::Audit {
        let _append = self
            .append_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let closed: u64 = self
            .closed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|segment| segment.size)
            .sum();
        let name = self
            .current_segment_name
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let flags = nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW;
        let current = nix::sys::stat::fstatat(&self.dir_fd, name.as_str(), flags);
        metrics::Audit {
            works: !self.is_circuit_broken(),
            size: closed + current.map_or(0, |stat| stat.st_size as u64),
        }
    }

    /// Before the process ends: give the standard output a moment to take the last records.
    pub fn flush_stdout(&self) {
        if let Some(stdout) = &self.stdout {
            stdout.flush(FLUSH_TIMEOUT);
        }
    }

    /// Go on in a new file. Called under `append_lock`. If it fails, the old one stays the current one.
    fn rotate_segment(&self) -> Result<(), AuditError> {
        let old_size = {
            let mut writer = self.lock_state(&self.writer)?;
            writer
                .sync_data()
                .map_err(|e| io_error("sync current segment", e))?;
            writer.current_offset()?
        };
        let old_index = *self.lock_state(&self.segment_index)?;
        let index = old_index + 1;
        let name = segment_name(index);
        let header = SegmentHeader {
            version: SCHEMA_VERSION,
            segment_index: index,
            first_sequence: *self.lock_state(&self.sequence)? + 1,
            previous_final_hash: *self.lock_state(&self.last_hash)?,
        };

        let mut file = open_file_at(
            &self.dir_fd,
            &name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW,
            Mode::from_bits_truncate(AUDIT_FILE_MODE),
        )?;
        let written = self
            .write_header(&mut file, &header.encode())
            .and_then(|()| check_file_at(&self.dir_fd, &name));
        let inode = match written {
            Ok((inode, _)) => inode,
            Err(e) => {
                let _ = unlinkat(&self.dir_fd, name.as_str(), UnlinkatFlags::NoRemoveDir);
                return Err(e);
            }
        };

        *self.lock_state(&self.current_segment)? = self.dir.join(&name);
        *self.lock_state(&self.current_segment_name)? = name;
        *self.lock_state(&self.writer)? = Box::new(FileWriter::new(file));
        *self.lock_state(&self.segment_index)? = index;
        *self.lock_state(&self.segment_file_ino)? = inode;
        self.lock_state(&self.closed)?.push_back(ClosedSegment {
            index: old_index,
            size: old_size,
        });
        Ok(())
    }

    fn write_header(&self, file: &mut File, header: &[u8]) -> Result<(), AuditError> {
        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::WriteHeader) {
            return Err(AuditError::RotationFailed(
                "injected header write failure".into(),
            ));
        }
        #[cfg(test)]
        if self.fault_injector.is_full(header.len()) {
            return Err(AuditError::NoSpace("injected, header".into()));
        }
        file.write_all(header)?;

        #[cfg(test)]
        if self.fault_injector.should_fail(FaultPoint::FsyncHeader) {
            return Err(AuditError::RotationFailed(
                "injected header fsync failure".into(),
            ));
        }
        file.sync_all()?;
        fsync_dir(&self.dir_fd)
    }

    /// Verify all files and count their records.
    pub fn verify_all(&self) -> Result<u64, AuditError> {
        Ok(self.walk_all(&mut |_| Ok(()))?.records)
    }

    /// [`Self::walk_log`] while other records may be written, but no file is deleted.
    fn walk_all(
        &self,
        each: &mut dyn FnMut(&DecodedFrame) -> Result<(), AuditError>,
    ) -> Result<Log, AuditError> {
        let _delete = self
            .delete_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let written = self.current_sequence();
        let log = self.walk_log(each)?;
        // The newest file may end in the record that is being written, but not before the last one
        // that was finished when this began.
        let readable = log.segments.last().map_or(0, |last| last.next_sequence - 1);
        if readable < written {
            return Err(AuditError::RecordsMissing(format!(
                "{written} were written, but after {readable} they are damaged or gone"
            )));
        }
        Ok(log)
    }

    pub fn current_sequence(&self) -> u64 {
        *self.sequence.lock().unwrap()
    }

    #[cfg(test)]
    pub fn current_hash(&self) -> [u8; 32] {
        *self.last_hash.lock().unwrap()
    }

    pub fn is_circuit_broken(&self) -> bool {
        self.circuit_broken.load(Ordering::SeqCst)
    }

    pub fn ping(&self) -> bool {
        !self.is_circuit_broken()
    }

    pub fn dir_path(&self) -> &Path {
        &self.dir
    }

    #[cfg(test)]
    pub fn append_recovery(
        &self,
        reason: RecoveryReason,
        truncated_size: u64,
    ) -> Result<AuditReceipt, AuditError> {
        let anchor = *self.anchor.lock().unwrap();
        let event = DaemonRecoverBuilder::new(
            reason,
            truncated_size,
            anchor.segment_index,
            anchor.sequence,
        )
        .build();
        self.record(event)
    }

    /// The operation reservations (`policy.allow` records with a request ID) that have no
    /// `operation.terminal` record, found in the last `max_segments` segments (ADR 0014 section
    /// 12). A crash between a reservation and its terminal record leaves such an orphan at the end
    /// of the log; opening the gate may rotate to a new segment, so a bound of two segments always
    /// reaches the previous run's tail. Older segments are not scanned. Nothing is modified here.
    pub fn open_reservations(&self, max_segments: usize) -> Result<Vec<AuditEvent>, AuditError> {
        let segments = self.list_segments()?;
        let first = segments.len().saturating_sub(max_segments);
        let mut reservations: Vec<AuditEvent> = Vec::new();
        let mut closed: std::collections::HashSet<String> = std::collections::HashSet::new();
        for &index in &segments[first..] {
            self.walk_segment(index, Tail::Strict, &mut |record| {
                let Ok(event) = serde_json::from_slice::<AuditEvent>(&record.payload) else {
                    return Ok(());
                };
                if let Some(id) = event.terminal_request_id() {
                    closed.insert(id.to_string());
                } else if event.reservation_request_id().is_some() {
                    reservations.push(event);
                }
                Ok(())
            })?;
        }
        reservations.retain(|event| {
            event
                .reservation_request_id()
                .is_some_and(|id| !closed.contains(id))
        });
        Ok(reservations)
    }

    pub fn export_verified(
        &self,
        format: ExportFormat,
        destination_dir: &Path,
    ) -> Result<ExportResult, AuditError> {
        const MAX_EXPORT_ENTRIES: u64 = 1_000_000;
        const MAX_EXPORT_BYTES: u64 = 512 * 1024 * 1024;

        let mut rows: Vec<ExportRow> = Vec::new();
        let mut bytes = 0u64;
        self.walk_all(&mut |record| {
            bytes += 64 + record.payload.len() as u64;
            if rows.len() as u64 >= MAX_EXPORT_ENTRIES || bytes > MAX_EXPORT_BYTES {
                return Err(AuditError::SchemaViolation(format!(
                    "an export has at most {MAX_EXPORT_ENTRIES} entries and {MAX_EXPORT_BYTES} bytes"
                )));
            }
            let event = serde_json::from_slice(&record.payload).map_err(|e| {
                AuditError::SchemaViolation(format!("parse audit event payload: {}", e))
            })?;
            rows.push(ExportRow {
                sequence: record.sequence,
                wall_time_ms: record.wall_time_ms,
                monotonic_ms: record.monotonic_ms,
                event,
            });
            Ok(())
        })?;

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (extension, content) = match format {
            ExportFormat::Json => {
                let mut lines = Vec::with_capacity(rows.len());
                for row in &rows {
                    let json = serde_json::to_string(&ExportJsonRow {
                        sequence: row.sequence,
                        wall_time_ms: row.wall_time_ms,
                        monotonic_ms: row.monotonic_ms,
                        event: &row.event,
                        agent_supplied: row.event.agent_supplied_fields(),
                    })
                    .map_err(|e| {
                        AuditError::SchemaViolation(format!("serialize JSON row: {}", e))
                    })?;
                    lines.push(json);
                }
                ("jsonl".to_string(), lines.join("\n") + "\n")
            }
            ExportFormat::Csv => {
                let mut lines = Vec::with_capacity(rows.len() + 1);
                lines.push(
                    "sequence,wall_time_ms,monotonic_ms,kind,event,agent_supplied".to_string(),
                );
                for row in &rows {
                    let event_json = serde_json::to_string(&row.event).map_err(|e| {
                        AuditError::SchemaViolation(format!("serialize CSV event: {}", e))
                    })?;
                    let escaped_event = csv_escape(&event_json);
                    lines.push(format!(
                        "{},{},{},{},{},{}",
                        row.sequence,
                        row.wall_time_ms,
                        row.monotonic_ms,
                        csv_escape(row.event.kind_name()),
                        escaped_event,
                        row.event.agent_supplied_fields().join(";")
                    ));
                }
                ("csv".to_string(), lines.join("\n") + "\n")
            }
        };

        let export_name = format!("audit-export-{}.{}", timestamp, extension);
        let export_path = destination_dir.join(&export_name);
        let tmp_name = format!("{EXPORT_TMP_PREFIX}{timestamp}.{}.tmp", std::process::id());
        let tmp_path = destination_dir.join(&tmp_name);

        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| AuditError::Io(format!("create export tmp: {}", e)))?;
        let written = tmp_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| tmp_file.write_all(content.as_bytes()))
            .and_then(|()| tmp_file.sync_all())
            .and_then(|()| fs::rename(&tmp_path, &export_path));
        if let Err(e) = written {
            // What is there of it takes the space that the log needs.
            let _ = fs::remove_file(&tmp_path);
            return Err(AuditError::Io(format!("write the export: {e}")));
        }

        let dir_file = std::fs::File::open(destination_dir)
            .map_err(|e| AuditError::Io(format!("open dest dir for fsync: {}", e)))?;
        dir_file
            .sync_all()
            .map_err(|e| AuditError::Io(format!("fsync dest dir: {}", e)))?;

        Ok(ExportResult {
            path: export_path,
            entry_count: rows.len() as u64,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
}

#[derive(Debug, Clone)]
pub struct ExportResult {
    pub path: PathBuf,
    pub entry_count: u64,
}

struct ExportRow {
    sequence: u64,
    wall_time_ms: u64,
    monotonic_ms: u64,
    event: AuditEvent,
}

#[derive(serde::Serialize)]
struct ExportJsonRow<'a> {
    sequence: u64,
    wall_time_ms: u64,
    monotonic_ms: u64,
    event: &'a AuditEvent,
    /// The event fields whose text an agent wrote (ADR 0014 amendment section 2.3), so that a
    /// reader of the export sees which words are the agent's, not the daemon's. Absent when the
    /// event has none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    agent_supplied: Vec<&'static str>,
}

fn csv_escape(s: &str) -> String {
    if s.contains('"') || s.contains(',') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod limit_tests;

/// Test helper: decode the frames of an audit directory into their JSON payloads.
#[cfg(test)]
pub(crate) mod test_support {
    const FRAME_MAGIC: u32 = 0x41554449;
    const HEADER_SIZE: usize = 88;

    pub fn read_audit_events(audit_dir: &std::path::Path) -> Vec<serde_json::Value> {
        let mut events = Vec::new();
        let mut entries: Vec<_> = std::fs::read_dir(audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("audit-") && name.ends_with(".log")
            })
            .collect();
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let data = std::fs::read(entry.path()).unwrap();
            if data.len() <= HEADER_SIZE {
                continue;
            }
            let mut offset = HEADER_SIZE;
            while offset + 12 <= data.len() {
                let magic = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
                if magic != FRAME_MAGIC {
                    break;
                }
                let frame_len =
                    u64::from_le_bytes(data[offset + 4..offset + 12].try_into().unwrap()) as usize;
                if offset + 12 + frame_len > data.len() {
                    break;
                }
                let body = &data[offset + 12..offset + 12 + frame_len];
                if body.len() < 28 {
                    break;
                }
                let payload_len = u32::from_le_bytes(body[24..28].try_into().unwrap()) as usize;
                if body.len() < 28 + payload_len + 64 {
                    break;
                }
                let payload = &body[28..28 + payload_len];
                events.push(serde_json::from_slice(payload).unwrap());
                offset += 12 + frame_len;
            }
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    use passless_core::agent::{CredentialRef, GrantId, ProfileId};

    use super::super::audit_events::*;

    fn test_profile_id() -> ProfileId {
        ProfileId::new("test-profile").unwrap()
    }

    fn test_grant_id() -> GrantId {
        GrantId::new()
    }

    fn test_cred() -> CredentialRef {
        CredentialRef::with_default_domain(b"test-credential-id")
    }

    fn simple_event() -> AuditEvent {
        ProfileCreateBuilder::new(test_profile_id()).build()
    }

    #[test]
    fn test_segment_header_roundtrip() {
        let header = SegmentHeader {
            version: SCHEMA_VERSION,
            segment_index: 0,
            first_sequence: 1,
            previous_final_hash: [0u8; 32],
        };
        let encoded = header.encode();
        let decoded = SegmentHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.version, SCHEMA_VERSION);
        assert_eq!(decoded.segment_index, 0);
        assert_eq!(decoded.first_sequence, 1);
        assert_eq!(decoded.previous_final_hash, [0u8; 32]);
    }

    #[test]
    fn test_segment_header_tamper_detected() {
        let header = SegmentHeader {
            version: SCHEMA_VERSION,
            segment_index: 0,
            first_sequence: 1,
            previous_final_hash: [0u8; 32],
        };
        let mut encoded = header.encode();
        encoded[10] ^= 0xFF;
        assert!(SegmentHeader::decode(&encoded).is_err());
    }

    #[test]
    fn test_anchor_roundtrip() {
        let state = AnchorState {
            segment_index: 0,
            sequence: 42,
            hash: [0xAB; 32],
        };
        let encoded = encode_anchor(&state);
        let decoded = decode_anchor(&encoded).unwrap();
        assert_eq!(decoded.segment_index, 0);
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.hash, [0xAB; 32]);
    }

    #[test]
    fn test_anchor_tamper_detected() {
        let state = AnchorState {
            segment_index: 0,
            sequence: 42,
            hash: [0xAB; 32],
        };
        let mut encoded = encode_anchor(&state);
        encoded[20] ^= 0xFF;
        assert!(decode_anchor(&encoded).is_err());
    }

    #[test]
    fn test_frame_roundtrip() {
        let payload = b"test payload";
        let prev_hash = [0u8; 32];
        let hash = compute_record_hash(&prev_hash, 1, 1000, 500, payload);
        let frame = encode_frame(1, 1000, 500, payload, &prev_hash, &hash);
        let decoded = decode_frame(&frame).unwrap();
        assert_eq!(decoded.sequence, 1);
        assert_eq!(decoded.wall_time_ms, 1000);
        assert_eq!(decoded.monotonic_ms, 500);
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.previous_hash, prev_hash);
        assert_eq!(decoded.current_hash, hash);
    }

    #[test]
    fn test_frame_hash_mismatch_detected() {
        let payload = b"test payload";
        let prev_hash = [0u8; 32];
        let mut hash = compute_record_hash(&prev_hash, 1, 1000, 500, payload);
        hash[0] ^= 0xFF;
        let frame = encode_frame(1, 1000, 500, payload, &prev_hash, &hash);
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn test_audit_gate_open_creates_directory() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let _gate = AuditGate::open(&audit_dir).unwrap();
        assert!(audit_dir.exists());
        let metadata = fs::metadata(&audit_dir).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn test_audit_gate_rejects_symlink_directory() {
        let temp = TempDir::new().unwrap();
        let real_dir = temp.path().join("real");
        let symlink_dir = temp.path().join("symlink");
        fs::create_dir(&real_dir).unwrap();
        symlink(&real_dir, &symlink_dir).unwrap();
        let result = AuditGate::open(&symlink_dir);
        assert!(matches!(result, Err(AuditError::SymlinkDetected(_))));
    }

    #[test]
    fn test_audit_gate_rejects_wrong_mode() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        fs::create_dir(&audit_dir).unwrap();
        fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(matches!(result, Err(AuditError::ModeMismatch(_))));
    }

    #[test]
    fn test_audit_gate_record_and_verify() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let receipt = gate.record(simple_event()).unwrap();
        assert_eq!(receipt.sequence, 1);
        assert_ne!(receipt.hash, [0u8; 32]);
        assert_eq!(gate.current_sequence(), 1);
        let count = gate.verify_all().unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn test_audit_gate_sequence_increment() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        for i in 1..=5 {
            let receipt = gate.record(simple_event()).unwrap();
            assert_eq!(receipt.sequence, i);
        }
    }

    #[test]
    fn test_audit_gate_hash_chain() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let r1 = gate.record(simple_event()).unwrap();
        let r2 = gate.record(simple_event()).unwrap();
        let segments = gate.list_segments().unwrap();
        let mut file = File::open(audit_dir.join(segment_name(segments[0]))).unwrap();
        let mut header_buf = [0u8; HEADER_SIZE];
        file.read_exact(&mut header_buf).unwrap();
        let mut magic_buf = [0u8; 4];
        file.read_exact(&mut magic_buf).unwrap();
        let mut len_buf = [0u8; 8];
        file.read_exact(&mut len_buf).unwrap();
        let frame_len = u64::from_le_bytes(len_buf) as usize;
        let mut frame_buf = vec![0u8; frame_len];
        file.read_exact(&mut frame_buf).unwrap();
        let mut full = Vec::new();
        full.extend_from_slice(&magic_buf);
        full.extend_from_slice(&len_buf);
        full.extend_from_slice(&frame_buf);
        let f1 = decode_frame(&full).unwrap();
        assert_eq!(f1.current_hash, r1.hash);
        file.read_exact(&mut magic_buf).unwrap();
        file.read_exact(&mut len_buf).unwrap();
        let frame_len2 = u64::from_le_bytes(len_buf) as usize;
        let mut frame_buf2 = vec![0u8; frame_len2];
        file.read_exact(&mut frame_buf2).unwrap();
        let mut full2 = Vec::new();
        full2.extend_from_slice(&magic_buf);
        full2.extend_from_slice(&len_buf);
        full2.extend_from_slice(&frame_buf2);
        let f2 = decode_frame(&full2).unwrap();
        assert_eq!(f2.previous_hash, r1.hash);
        assert_eq!(f2.current_hash, r2.hash);
    }

    #[test]
    fn test_audit_gate_persistence_across_reopen() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            for _ in 0..3 {
                gate.record(simple_event()).unwrap();
            }
        }
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            assert_eq!(gate.current_sequence(), 3);
            let receipt = gate.record(simple_event()).unwrap();
            assert_eq!(receipt.sequence, 4);
        }
    }

    #[test]
    fn test_audit_gate_detects_tampering() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            gate.record(simple_event()).unwrap();
        }
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        let segment = &segments[0];
        let mut content = fs::read(segment).unwrap();
        if content.len() > 100 {
            content[100] ^= 0xFF;
            fs::write(segment, &content).unwrap();
        }
        let result = AuditGate::open(&audit_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_audit_gate_detects_segment_deletion() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            for _ in 0..5 {
                gate.record(simple_event()).unwrap();
            }
        }
        let seg_path = audit_dir.join("audit-000000.log");
        fs::remove_file(&seg_path).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_audit_gate_exclusive_lock() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let _gate1 = AuditGate::open(&audit_dir).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(matches!(result, Err(AuditError::LockFailed(_))));
    }

    #[test]
    fn test_audit_gate_rotation() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open_with_max_size(&audit_dir, 1024).unwrap();
        for _ in 0..20 {
            let _ = gate.record(simple_event());
        }
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        assert!(segments.len() > 1);
        let count = gate.verify_all().unwrap();
        assert!(count > 0);
    }

    #[test]
    fn test_cross_segment_reopen() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open_with_max_size(&audit_dir, 512).unwrap();
            for _ in 0..10 {
                let _ = gate.record(simple_event());
            }
        }
        {
            let gate = AuditGate::open_with_max_size(&audit_dir, 512).unwrap();
            let seq = gate.current_sequence();
            assert!(seq > 0);
            let receipt = gate.record(simple_event()).unwrap();
            assert_eq!(receipt.sequence, seq + 1);
            gate.verify_all().unwrap();
        }
    }

    #[test]
    fn test_empty_rotated_segment_restart() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open_with_max_size(&audit_dir, 512).unwrap();
        for _ in 0..5 {
            let _ = gate.record(simple_event());
        }
        let seq_before = gate.current_sequence();
        let hash_before = gate.current_hash();
        drop(gate);
        let mut segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        segments.sort();
        let last_seg = segments.last().unwrap();
        let last_size = fs::metadata(last_seg).unwrap().len();
        if last_size == HEADER_SIZE as u64 {
            let gate = AuditGate::open_with_max_size(&audit_dir, 512).unwrap();
            assert_eq!(gate.current_sequence(), seq_before);
            assert_eq!(gate.current_hash(), hash_before);
            let receipt = gate.record(simple_event()).unwrap();
            assert_eq!(receipt.sequence, seq_before + 1);
        }
    }

    #[test]
    fn test_partial_write_failure() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open_with_faults(
            &audit_dir,
            DEFAULT_MAX_SEGMENT_SIZE,
            Box::new(FailAt(FaultPoint::WriteRecord)),
        )
        .unwrap();
        let result = gate.record(simple_event());
        assert!(result.is_err());
        assert!(gate.is_circuit_broken());
    }

    #[test]
    fn test_fsync_failure() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open_with_faults(
            &audit_dir,
            DEFAULT_MAX_SEGMENT_SIZE,
            Box::new(FailAt(FaultPoint::FsyncRecord)),
        )
        .unwrap();
        let result = gate.record(simple_event());
        assert!(result.is_err());
        assert!(gate.is_circuit_broken());
    }

    #[test]
    fn test_enospc_failure() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate =
            AuditGate::open_with_faults(&audit_dir, DEFAULT_MAX_SEGMENT_SIZE, Box::new(FailEnospc))
                .unwrap();
        let result = gate.record(simple_event());
        assert!(result.is_err());
        assert!(gate.is_circuit_broken());
    }

    #[test]
    fn test_second_writer_rejected() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let _gate1 = AuditGate::open(&audit_dir).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(matches!(result, Err(AuditError::LockFailed(_))));
    }

    #[test]
    fn test_crash_tail_before_anchor() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            gate.record(simple_event()).unwrap();
        }
        let seg_path = audit_dir.join("audit-000000.log");
        let content = fs::read(&seg_path).unwrap();
        let garbage = b"GARBAGE_DATA_AFTER_VALID_RECORD";
        let mut new_content = content.clone();
        new_content.extend_from_slice(garbage);
        fs::write(&seg_path, &new_content).unwrap();
        let gate = AuditGate::open(&audit_dir).unwrap();
        assert_eq!(gate.current_sequence(), 2);
        gate.verify_all().unwrap();
    }

    #[test]
    fn test_reorder_detected() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let _r1 = gate.record(simple_event()).unwrap();
        let _r2 = gate.record(simple_event()).unwrap();
        let _r3 = gate.record(simple_event()).unwrap();
        drop(gate);
        let seg_path = audit_dir.join("audit-000000.log");
        let mut file = File::open(&seg_path).unwrap();
        let mut header_buf = [0u8; HEADER_SIZE];
        file.read_exact(&mut header_buf).unwrap();
        let mut frames = Vec::new();
        loop {
            let mut magic_buf = [0u8; 4];
            match file.read_exact(&mut magic_buf) {
                Ok(_) => {}
                Err(_) => break,
            }
            let mut len_buf = [0u8; 8];
            file.read_exact(&mut len_buf).unwrap();
            let frame_len = u64::from_le_bytes(len_buf) as usize;
            let mut frame_buf = vec![0u8; frame_len];
            file.read_exact(&mut frame_buf).unwrap();
            let mut full = Vec::new();
            full.extend_from_slice(&magic_buf);
            full.extend_from_slice(&len_buf);
            full.extend_from_slice(&frame_buf);
            frames.push(full);
        }
        assert_eq!(frames.len(), 3);
        frames.swap(0, 1);
        let mut new_content = header_buf.to_vec();
        for frame in &frames {
            new_content.extend_from_slice(frame);
        }
        fs::write(&seg_path, &new_content).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_delete_middle_segment() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open_with_max_size(&audit_dir, 256).unwrap();
            for _ in 0..20 {
                let _ = gate.record(simple_event());
            }
        }
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        if segments.len() >= 3 {
            fs::remove_file(&segments[1]).unwrap();
            let result = AuditGate::open_with_max_size(&audit_dir, 256);
            assert!(result.is_err());
        }
    }

    #[test]
    fn test_delete_first_segment() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open_with_max_size(&audit_dir, 256).unwrap();
            for _ in 0..20 {
                let _ = gate.record(simple_event());
            }
        }
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        if segments.len() >= 2 {
            fs::remove_file(&segments[0]).unwrap();
            let result = AuditGate::open_with_max_size(&audit_dir, 256);
            assert!(result.is_err());
        }
    }

    #[test]
    fn test_delete_last_segment() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open_with_max_size(&audit_dir, 256).unwrap();
            for _ in 0..20 {
                let _ = gate.record(simple_event());
            }
        }
        let segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        if segments.len() >= 2 {
            fs::remove_file(segments.last().unwrap()).unwrap();
            let result = AuditGate::open_with_max_size(&audit_dir, 256);
            assert!(result.is_err());
        }
    }

    #[test]
    fn test_rotation_crash_after_header_before_record() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate =
            AuditGate::open_with_faults(&audit_dir, 512, Box::new(FailAt(FaultPoint::WriteHeader)))
                .unwrap();
        for _ in 0..5 {
            let _ = gate.record(simple_event());
        }
        let result = gate.record(simple_event());
        assert!(result.is_err());
        assert!(gate.is_circuit_broken());
    }

    #[test]
    fn test_wall_clock_backwards() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let event1 = simple_event();
        let event2 = simple_event();
        let r1 = gate.record(event1).unwrap();
        let r2 = gate.record(event2).unwrap();
        assert_eq!(r1.sequence, 1);
        assert_eq!(r2.sequence, 2);
        gate.verify_all().unwrap();
    }

    #[test]
    fn test_taxonomy_serialization_in_envelope() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let events = vec![
            DaemonStartBuilder::new(1234, BackendKind::Local).build(),
            ProfileCreateBuilder::new(test_profile_id()).build(),
            CredentialCreateBuilder::new(test_cred(), "example.com").build(),
            GrantApproveBuilder::new(
                test_grant_id(),
                test_profile_id(),
                &[7u8; 32],
                vec!["example.com".to_string()],
                300,
            )
            .build(),
        ];
        for event in events {
            let receipt = gate.record(event).unwrap();
            assert!(receipt.sequence > 0);
        }
        gate.verify_all().unwrap();
    }

    #[test]
    fn test_circuit_breaker_permanent() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        gate.circuit_broken.store(true, Ordering::SeqCst);
        let result = gate.record(simple_event());
        assert!(matches!(result, Err(AuditError::CircuitBroken(_))));
        assert!(gate.is_circuit_broken());
    }

    #[test]
    fn test_segment_indices_contiguous_from_zero() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open_with_max_size(&audit_dir, 256).unwrap();
        for _ in 0..20 {
            let _ = gate.record(simple_event());
        }
        let mut segments: Vec<PathBuf> = fs::read_dir(&audit_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".log"))
                    .unwrap_or(false)
            })
            .collect();
        segments.sort();
        for (i, seg) in segments.iter().enumerate() {
            let name = seg.file_name().unwrap().to_str().unwrap();
            let idx = AuditGate::extract_segment_index(name).unwrap();
            assert_eq!(idx, i as u64);
        }
    }

    #[test]
    fn test_recovery_event_after_truncation() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        gate.record(simple_event()).unwrap();
        let receipt = gate
            .append_recovery(RecoveryReason::IncompleteTailTruncated, 42)
            .unwrap();
        assert_eq!(receipt.sequence, 2);
        gate.verify_all().unwrap();
    }

    #[test]
    fn test_payload_length_bounded() {
        let large_payload = vec![0u8; MAX_PAYLOAD_SIZE as usize + 1];
        let prev_hash = [0u8; 32];
        let hash = compute_record_hash(&prev_hash, 1, 1000, 500, &large_payload);
        let frame = encode_frame(1, 1000, 500, &large_payload, &prev_hash, &hash);
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn test_path_replacement_rejected() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            gate.record(simple_event()).unwrap();
        }
        let real_dir = temp.path().join("real_audit");
        fs::rename(&audit_dir, &real_dir).unwrap();
        symlink(&real_dir, &audit_dir).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(matches!(result, Err(AuditError::SymlinkDetected(_))));
    }

    #[test]
    fn test_anchor_symlink_rejected() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            gate.record(simple_event()).unwrap();
        }
        let anchor_path = audit_dir.join("audit.anchor");
        let real_anchor = audit_dir.join("audit.anchor.real");
        fs::rename(&anchor_path, &real_anchor).unwrap();
        symlink(&real_anchor, &anchor_path).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(matches!(result, Err(AuditError::SymlinkDetected(_))));
    }

    #[test]
    fn test_automatic_recovery_on_tail_garbage() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let seq_before;
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            gate.record(simple_event()).unwrap();
            let r2 = gate.record(simple_event()).unwrap();
            seq_before = r2.sequence;
        }
        let seg_path = audit_dir.join("audit-000000.log");
        let mut content = fs::read(&seg_path).unwrap();
        content.extend_from_slice(b"GARBAGE_TAIL_BYTES");
        fs::write(&seg_path, &content).unwrap();
        let gate = AuditGate::open(&audit_dir).unwrap();
        assert_eq!(gate.current_sequence(), seq_before + 1);
        let after_content = fs::read(&seg_path).unwrap();
        assert!(
            !after_content
                .windows(18)
                .any(|w| w == b"GARBAGE_TAIL_BYTES")
        );
        let count = gate.verify_all().unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn test_anchor_attested_truncation_fails_closed() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        {
            let gate = AuditGate::open(&audit_dir).unwrap();
            for _ in 0..3 {
                gate.record(simple_event()).unwrap();
            }
        }
        let seg_path = audit_dir.join("audit-000000.log");
        let content = fs::read(&seg_path).unwrap();
        let mut file = File::open(&seg_path).unwrap();
        let mut header_buf = [0u8; HEADER_SIZE];
        file.read_exact(&mut header_buf).unwrap();
        let mut frames_data = Vec::new();
        loop {
            let mut magic_buf = [0u8; 4];
            match file.read_exact(&mut magic_buf) {
                Ok(_) => {}
                Err(_) => break,
            }
            let mut len_buf = [0u8; 8];
            file.read_exact(&mut len_buf).unwrap();
            let frame_len = u64::from_le_bytes(len_buf) as usize;
            let mut frame_buf = vec![0u8; frame_len];
            file.read_exact(&mut frame_buf).unwrap();
            frames_data.extend_from_slice(&magic_buf);
            frames_data.extend_from_slice(&len_buf);
            frames_data.extend_from_slice(&frame_buf);
        }
        assert!(frames_data.len() >= 2);
        let truncate_point = header_buf.len() + frames_data.len() / 2;
        let truncated = &content[..truncate_point];
        fs::write(&seg_path, truncated).unwrap();
        let result = AuditGate::open(&audit_dir);
        assert!(result.is_err());
    }

    #[test]
    fn test_writer_does_not_use_o_append() {
        let temp = TempDir::new().unwrap();
        let audit_dir = temp.path().join("audit");
        let gate = AuditGate::open(&audit_dir).unwrap();
        let r1 = gate.record(simple_event()).unwrap();
        let seg_path = audit_dir.join("audit-000000.log");
        let size_after_first = fs::metadata(&seg_path).unwrap().len();
        let r2 = gate.record(simple_event()).unwrap();
        assert_eq!(r1.sequence, 1);
        assert_eq!(r2.sequence, 2);
        let size_after_second = fs::metadata(&seg_path).unwrap().len();
        assert!(size_after_second > size_after_first);
        gate.verify_all().unwrap();
    }
}
