//! The limit of the audit log, and a full disk.

use super::*;

use crate::agent::audit_events::{
    AuditAction, BackendKind, DaemonStartBuilder, PolicyDenyBuilder, PolicyDenyReason,
    ProfileCreateBuilder,
};
use crate::agent::audit_lines::{CollectedLines, LinesReport};

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use passless_core::agent::{ExternalPrincipal, ProfileId};
use serde_json::Value;
use tempfile::TempDir;

const LIMIT: u64 = 16 * 1024;

fn profile_event(profile: &str) -> AuditEvent {
    ProfileCreateBuilder::new(ProfileId::new(profile).unwrap()).build()
}

/// A record of a user that a gateway named.
fn user_event(profile: &str, user: &str) -> AuditEvent {
    profile_event(profile).attributed_to(Some(&ExternalPrincipal::new(user).unwrap()))
}

fn names(of: &[DeletedOf]) -> Vec<(&str, u64)> {
    of.iter()
        .map(|of| {
            let name = of.external_principal.as_ref().or(of.profile_id.as_ref());
            (name.unwrap().as_str(), of.records)
        })
        .collect()
}

fn start_event() -> AuditEvent {
    DaemonStartBuilder::new(7, BackendKind::Local).build()
}

fn open(dir: &Path, max_bytes: Option<u64>) -> Result<AuditGate, AuditError> {
    AuditGate::open_with(dir, None, max_bytes, 0)
}

fn open_with(dir: &Path, faults: impl FaultInjector + 'static) -> Result<AuditGate, AuditError> {
    let mut settings = Settings::new(None, Some(LIMIT));
    settings.faults = Box::new(faults);
    AuditGate::open_internal(dir, settings)
}

fn files(dir: &Path) -> Vec<(u64, u64)> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter_map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            let index = name.strip_prefix("audit-")?.strip_suffix(".log")?;
            Some((index.parse().unwrap(), entry.metadata().unwrap().len()))
        })
        .collect();
    files.sort_unstable();
    files
}

fn size(dir: &Path) -> u64 {
    files(dir).iter().map(|(_, size)| size).sum()
}

fn first_file(dir: &Path) -> u64 {
    files(dir)[0].0
}

/// Records until `count` files are gone.
fn record_until_deleted(gate: &AuditGate, dir: &Path, count: u64) {
    while first_file(dir) < count {
        gate.record(start_event()).unwrap();
    }
}

fn deletions(gate: &AuditGate) -> Vec<AuditDeleteMeta> {
    gate.walk_all(&mut |_| Ok(())).unwrap().deletions
}

#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output {
    fn open(&self, dir: &Path) -> AuditGate {
        let stdout =
            AuditStdout::with_output("daemon", "pod".into(), self.clone(), 1 << 20).unwrap();
        AuditGate::open_with(dir, Some(stdout), Some(LIMIT), 0).unwrap()
    }

    fn lines(&self) -> Vec<Value> {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn report(&self) -> LinesReport {
        let mut lines = CollectedLines::default();
        lines.read(self.0.lock().unwrap().as_slice()).unwrap();
        lines.report()
    }
}

/// A disk that `capacity` bytes fit on, of which the files of the log take what they have.
struct Disk {
    dir: PathBuf,
    capacity: AtomicU64,
    /// Something else takes all but this much of what the log frees.
    left: Option<u64>,
}

impl FaultInjector for Disk {
    fn should_fail(&self, _point: FaultPoint) -> bool {
        false
    }

    fn is_full(&self, bytes: usize) -> bool {
        let used: u64 = fs::read_dir(&self.dir)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum();
        if let Some(left) = self.left {
            self.capacity.fetch_min(used + left, Ordering::SeqCst);
        }
        used + bytes as u64 > self.capacity.load(Ordering::SeqCst)
    }
}

#[test]
fn the_limit_decides_the_size_of_a_file() {
    let mib = 1 << 20;
    for (limit, file) in [
        (None, 64),
        (Some(16 * mib), 2),
        (Some(512 * mib), 64),
        (Some(1 << 40), 64),
    ] {
        assert_eq!(Settings::new(None, limit).max_segment_size, file * mib);
    }
}

#[test]
fn the_log_keeps_to_its_limit_and_says_what_went() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let output = Output::default();
    let mut gate = output.open(&dir);
    let mut deleted_before = 0;
    for at in 0..240 {
        // `noisy` writes three of four, and one in ten names no profile.
        let event = match at % 10 {
            0 => start_event(),
            1 | 5 => profile_event("quiet"),
            _ => profile_event("noisy"),
        };
        gate.record(event).unwrap();
        assert!(size(&dir) <= LIMIT, "{} bytes after {at}", size(&dir));
        if at == 150 {
            // It goes on after a restart, in the same chain.
            drop(gate);
            gate = output.open(&dir);
            deleted_before = gate.deleted_records();
        }
    }
    gate.flush_stdout();

    // The collected lines still have everything, in one chain.
    let report = output.report();
    assert!(report.integrity_ok && report.complete, "{report:?}");
    assert_eq!(report.chains.len(), 1);
    assert_eq!(report.chains[0].records, gate.current_sequence());

    let lines = output.lines();
    let payload = |line: &Value| -> Value {
        serde_json::from_str(line["payload"].as_str().unwrap()).unwrap()
    };
    let mut next = 1;
    let mut deleted = 0;
    let mut all = (0, 0, 0);
    let mut since = None;
    for line in &lines {
        let event = payload(line);
        if event["kind"] != "audit.delete" {
            continue;
        }
        let meta: AuditDeleteMeta = serde_json::from_value(event).unwrap();
        assert_eq!(meta.reason, AuditDeleteReason::Limit);
        assert_eq!((meta.segment, meta.first_sequence), (deleted, next));
        assert_eq!(meta.chain, line["chain"].as_str().unwrap());
        let gone = &lines[next as usize - 1..meta.last_sequence as usize];
        let of = |name: &str| {
            let named = |line: &&Value| payload(line)["profile_id"] == name;
            gone.iter().filter(named).count() as u64
        };
        let (noisy, quiet) = (of("noisy"), of("quiet"));
        assert_eq!(names(&meta.profiles), [("noisy", noisy), ("quiet", quiet)]);
        assert_eq!(meta.other_records, gone.len() as u64 - noisy - quiet);
        all = (all.0 + noisy, all.1 + quiet, all.2 + meta.other_records);
        assert_eq!(
            names(&meta.in_all.profiles),
            [("noisy", all.0), ("quiet", all.1)]
        );
        assert_eq!(meta.in_all.other_records, all.2);
        let since = *since.get_or_insert(meta.in_all.since_ms);
        assert_eq!(meta.in_all.since_ms, since);
        assert_eq!(meta.first_time_ms, gone[0]["wall_time_ms"]);
        assert_eq!(meta.last_time_ms, gone[gone.len() - 1]["wall_time_ms"]);
        assert_eq!(
            meta.last_hash,
            gone[gone.len() - 1]["hash"].as_str().unwrap()
        );
        next = meta.last_sequence + 1;
        deleted += 1;
    }
    assert!(deleted > 5, "{deleted}");
    assert_eq!(first_file(&dir), deleted);
    assert_eq!(gate.deleted_records(), next - 1);
    let counted = gate.metrics().snapshot().audit_deleted;
    let expected = BTreeMap::from([(AuditDeleteReason::Limit, next - 1 - deleted_before)]);
    assert_eq!(counted, expected);
    let files = std::fs::read_dir(&dir).unwrap().flatten();
    let size = files
        .filter(|file| file.file_name().to_str().unwrap().ends_with(".log"))
        .map(|file| file.metadata().unwrap().len())
        .sum();
    assert_eq!(gate.status(), metrics::Audit { works: true, size });

    // What is left verifies and can be exported, now and after a restart.
    let left = gate.current_sequence() - gate.deleted_records();
    assert_eq!(gate.verify_all().unwrap(), left);
    let export = gate.export_verified(ExportFormat::Json, temp.path());
    assert_eq!(export.unwrap().entry_count, left);
    drop(gate);
    let gate = open(&dir, Some(LIMIT)).unwrap();
    assert_eq!(gate.verify_all().unwrap(), left);
    assert_eq!(gate.deleted_records(), next - 1);
}

#[test]
fn nothing_is_deleted_without_a_limit() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = AuditGate::open_with_max_size(&dir, LIMIT / FILES_IN_LIMIT).unwrap();
    while size(&dir) < 2 * LIMIT {
        gate.record(start_event()).unwrap();
    }
    assert_eq!(first_file(&dir), 0);
    assert_eq!(gate.deleted_records(), 0);
    assert!(!dir.join(RESERVE_FILE).exists());
}

#[test]
fn a_limit_applies_to_a_log_that_is_already_larger() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    // As written by a daemon that has no limit.
    let gate = AuditGate::open_with_max_size(&dir, 5000).unwrap();
    while size(&dir) < 4 * LIMIT {
        gate.record(start_event()).unwrap();
    }
    let written = gate.current_sequence();
    drop(gate);

    let gate = open(&dir, Some(LIMIT)).unwrap();
    assert_eq!(first_file(&dir), 0, "opening it deletes nothing");
    gate.record(start_event()).unwrap();
    assert!(size(&dir) <= LIMIT);
    let deletions = deletions(&gate);
    assert_eq!(deletions.len() as u64, first_file(&dir));
    assert_eq!(gate.current_sequence(), written + 1 + first_file(&dir));
    drop(gate);

    // And without the limit again, the shortened log is still good.
    let gate = open(&dir, None).unwrap();
    gate.verify_all().unwrap();
    assert!(!dir.join(RESERVE_FILE).exists());
}

#[test]
fn a_file_that_no_record_says_was_deleted_is_missed() {
    for missing in 0..3 {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("audit");
        let gate = open(&dir, Some(LIMIT)).unwrap();
        record_until_deleted(&gate, &dir, 3);
        drop(gate);
        for at in 0..=missing {
            // The first ones, or one between others.
            if missing < 2 || at == missing {
                fs::remove_file(dir.join(segment_name(3 + at))).unwrap();
            }
        }
        let error = open(&dir, Some(LIMIT)).err().unwrap();
        assert!(matches!(error, AuditError::RecordsMissing(_)), "{error}");
    }
}

#[test]
fn a_record_is_about_one_file_only() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = AuditGate::open_with_max_size(&dir, 1024).unwrap();
    while files(&dir).len() < 3 {
        gate.record(start_event()).unwrap();
    }
    let log = gate.walk_all(&mut |_| Ok(())).unwrap();
    let [deleted, next, _] = &log.segments[..] else {
        panic!("three files");
    };
    let record = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    assert!(deleted.is_deleted_by(&record) && next.follows_deleted(&record));
    assert!(!next.is_deleted_by(&record) && !deleted.follows_deleted(&record));
    let changes: [fn(&mut AuditDeleteMeta); 3] = [
        |record| record.segment += 1,
        |record| record.last_sequence += 1,
        |record| record.last_hash = "00".repeat(32),
    ];
    for change in changes {
        let mut other = record.clone();
        change(&mut other);
        assert!(!deleted.is_deleted_by(&other), "{other:?}");
        assert!(!next.follows_deleted(&other), "{other:?}");
    }
}

#[test]
fn a_crash_before_the_deletion_is_made_good() {
    for limit in [Some(LIMIT), None] {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("audit");
        let gate = open_with(&dir, FailAt(FaultPoint::DeleteFile)).unwrap();
        while gate.undeleted.lock().unwrap().is_none() {
            gate.record(start_event()).unwrap();
        }
        assert_eq!(first_file(&dir), 0);
        let written = gate.current_sequence();
        assert_eq!(
            deletions(&gate).len(),
            1,
            "the log says that file 0 is gone"
        );
        drop(gate);

        let gate = open(&dir, limit).unwrap();
        assert_eq!(first_file(&dir), 1);
        assert_eq!(deletions(&gate).len(), 1, "it is not said twice");
        assert_eq!(gate.current_sequence(), written);
        assert_eq!(gate.verify_all().unwrap(), written - gate.deleted_records());
        gate.record(start_event()).unwrap();
    }
}

#[test]
fn only_the_file_that_the_record_means_is_deleted_at_the_start() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = AuditGate::open_with_max_size(&dir, 1024).unwrap();
    while files(&dir).len() < 4 {
        gate.record(start_event()).unwrap();
    }
    let mut wrong = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    wrong.last_hash = "00".repeat(32);
    gate.record(wrong.into_event()).unwrap();
    drop(gate);
    assert!(open(&dir, Some(LIMIT)).is_err());
    assert_eq!(first_file(&dir), 0);
}

#[test]
fn a_full_disk_costs_the_oldest_records_before_it_stops_the_daemon() {
    // Different sizes, so that the disk is full at a record, at a new file and at the anchor.
    let mut failed_at = BTreeSet::new();
    for more in (0..2048).step_by(223) {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("audit");
        let open = |capacity, left| {
            let mut settings = Settings::new(None, Some(1 << 40));
            settings.max_segment_size = 2048;
            settings.faults = Box::new(Disk {
                dir: dir.clone(),
                capacity: AtomicU64::new(capacity),
                left,
            });
            AuditGate::open_internal(&dir, settings).unwrap()
        };
        let gate = open((6 * 2048 + more) as u64, None);
        let mut written = 0;
        while first_file(&dir) < 2 {
            gate.record(profile_event("somebody")).unwrap();
            written += 1;
        }
        let found = deletions(&gate);
        assert!(!found.is_empty());
        assert!(
            found
                .iter()
                .all(|d| d.reason == AuditDeleteReason::DiskFull)
        );
        assert_eq!(gate.current_sequence(), written + 2);
        drop(gate);

        // Something else takes the space, and then nothing is signed.
        let gate = open(u64::MAX, Some((1300 + more / 7) as u64));
        // A day later.
        gate.disk_full_at.lock().unwrap().clear();
        let before = first_file(&dir);
        let error = loop {
            if let Err(e) = gate.record(profile_event("somebody")) {
                break e;
            }
        };
        assert!(gate.is_circuit_broken() && !gate.status().works);
        failed_at.insert(matches!(error, AuditError::DurableUnacknowledged(_)));
        let cost = first_file(&dir) - before;
        assert!((1..=DISK_FULL_DELETIONS as u64).contains(&cost), "{cost}");
        assert!(files(&dir).len() >= 2);
        gate.verify_all().unwrap();
        drop(gate);

        // With room again, a restart goes on.
        let gate = open(u64::MAX, None);
        gate.verify_all().unwrap();
        gate.record(start_event()).unwrap();
        assert!(dir.join(RESERVE_FILE).exists());
    }
    assert_eq!(failed_at.len(), 2, "at a record and at the anchor");
}

#[test]
fn a_full_disk_deletes_nothing_without_a_limit() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let disk = Disk {
        dir: dir.clone(),
        capacity: AtomicU64::new(6000),
        left: None,
    };
    let gate = AuditGate::open_with_faults(&dir, 1024, Box::new(disk)).unwrap();
    let error = loop {
        if let Err(e) = gate.record(start_event()) {
            break e;
        }
    };
    assert!(error.to_string().contains("no space left"), "{error}");
    assert!(gate.is_circuit_broken());
    assert!(files(&dir).len() > 3);
    assert_eq!(first_file(&dir), 0);
    assert!(!gate.may_delete().unwrap());
    gate.verify_all().unwrap();
}

#[test]
fn the_files_can_be_read_while_old_ones_go() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, Some(LIMIT)).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    let mut reads = 0;
                    while !done.load(Ordering::SeqCst) {
                        gate.verify_all().unwrap();
                        reads += 1;
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    reads
                })
            })
            .collect();
        for _ in 0..400 {
            gate.record(start_event()).unwrap();
        }
        done.store(true, Ordering::SeqCst);
        for reader in readers {
            assert!(reader.join().unwrap() > 0);
        }
    });
    // Whatever had to wait for a reader is made up for.
    gate.record(start_event()).unwrap();
    assert!(size(&dir) <= LIMIT);
    assert!(first_file(&dir) > 0);
}

#[test]
fn a_record_that_waited_for_one_that_failed_is_refused() {
    let temp = TempDir::new().unwrap();
    let gate = open(&temp.path().join("audit"), None).unwrap();
    std::thread::scope(|scope| {
        let writing = gate.append_lock.lock().unwrap();
        let waiting = scope.spawn(|| gate.record(start_event()));
        std::thread::sleep(Duration::from_millis(200));
        gate.break_circuit(&AuditError::Io("a failure".into()));
        drop(writing);
        let result = waiting.join().unwrap();
        assert!(matches!(result, Err(AuditError::CircuitBroken(_))));
    });
    assert_eq!(gate.current_sequence(), 0);
}

#[test]
fn a_change_in_the_newest_file_is_noticed() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, None).unwrap();
    for _ in 0..5 {
        gate.record(profile_event("somebody")).unwrap();
    }
    assert_eq!(gate.verify_all().unwrap(), 5);
    let path = dir.join(segment_name(0));
    let mut content = fs::read(&path).unwrap();
    let at = content.windows(8).rposition(|at| at == b"somebody");
    content[at.unwrap()] = b'x';
    fs::write(&path, content).unwrap();
    let error = gate.verify_all().unwrap_err();
    assert!(matches!(error, AuditError::RecordsMissing(_)), "{error}");
}

#[test]
fn a_log_that_ends_before_its_anchor_is_refused() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, None).unwrap();
    gate.record(start_event()).unwrap();
    let path = dir.join(segment_name(0));
    let shorter = fs::metadata(&path).unwrap().len();
    gate.record(start_event()).unwrap();
    drop(gate);
    // Whole records are gone, so that nothing is left of them in the file.
    let file = OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(shorter).unwrap();
    let error = open(&dir, None).err().unwrap();
    assert!(matches!(error, AuditError::AnchorViolation(_)), "{error}");
}

#[test]
fn a_log_with_another_last_record_than_its_anchor_is_refused() {
    let temp = TempDir::new().unwrap();
    let [dir, other] = ["audit", "other"].map(|name| temp.path().join(name));
    for (dir, profile) in [(&dir, "somebody"), (&other, "stranger")] {
        let gate = open(dir, None).unwrap();
        gate.record(profile_event(profile)).unwrap();
    }
    // A whole log that verifies, but not the one that the anchor is about.
    fs::copy(other.join(segment_name(0)), dir.join(segment_name(0))).unwrap();
    let error = open(&dir, None).err().unwrap();
    assert!(matches!(error, AuditError::AnchorViolation(_)), "{error}");
}

#[test]
fn a_file_without_a_whole_header_does_not_stop_the_next_start() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = AuditGate::open_with_max_size(&dir, 1024).unwrap();
    while files(&dir).len() < 2 {
        gate.record(start_event()).unwrap();
    }
    let written = gate.current_sequence();
    drop(gate);
    let unfinished = dir.join(segment_name(2));
    fs::write(&unfinished, [0; 40]).unwrap();
    fs::set_permissions(&unfinished, fs::Permissions::from_mode(0o600)).unwrap();
    let gate = AuditGate::open_with_max_size(&dir, 1024).unwrap();
    assert!(!unfinished.exists());
    assert_eq!(gate.current_sequence(), written);
    drop(gate);

    // But not if there were records in it.
    let last = dir.join(segment_name(1));
    let content = fs::read(&last).unwrap();
    fs::write(&last, &content[..40]).unwrap();
    assert!(AuditGate::open_with_max_size(&dir, 1024).is_err());
    assert!(last.exists());
}

#[test]
fn a_deletion_lists_the_profiles_with_the_most_records() {
    let temp = TempDir::new().unwrap();
    let gate = open(&temp.path().join("audit"), None).unwrap();
    for at in 0..AuditDeleteMeta::MAX_PROFILES + 20 {
        gate.record(profile_event(&format!("p{at}"))).unwrap();
    }
    gate.record(profile_event("p110")).unwrap();
    gate.record(start_event()).unwrap();
    let meta = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    assert_eq!(meta.profiles.len(), AuditDeleteMeta::MAX_PROFILES);
    assert_eq!(names(&meta.profiles)[0], ("p110", 2));
    assert_eq!(meta.other_records, 21);
}

/// A flood removes the records about what it removed first, but not who it was.
#[test]
fn whoever_was_deleted_once_stays_in_the_newest_record() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    // A record about a deletion has to be smaller than a file, as it is with every limit that can be set.
    let limit = Some(256 * 1024);
    let mut gate = open(&dir, limit).unwrap();
    for _ in 0..5 {
        gate.record(user_event("team", "oidc:victim")).unwrap();
    }
    // More names than a list has room for, until the first record about a deletion is gone too, and with
    // a restart after each part.
    let mut names = 0;
    for files in [2, 6, 12] {
        while first_file(&dir) < files {
            let user = format!("oidc:{names}");
            gate.record(user_event("team", &user)).unwrap();
            names += 1;
        }
        drop(gate);
        gate = open(&dir, limit).unwrap();
    }
    let deletions = deletions(&gate);
    assert!(deletions[0].segment > 1, "the first ones are gone");
    let last = deletions.last().unwrap();
    let of = &last.in_all.profiles;
    assert_eq!(of.len(), AuditDeleteMeta::MAX_PROFILES);
    assert_eq!(of[0].external_principal.as_deref(), Some("oidc:victim"));
    assert_eq!(of[0].profile_id.as_deref(), Some("team"));
    assert_eq!(of[0].records, 5);
    // Every deleted record is in the totals.
    let listed: u64 = of.iter().map(|of| of.records).sum();
    assert!(last.in_all.other_records > 0);
    assert_eq!(listed + last.in_all.other_records, last.last_sequence);
}

#[test]
fn the_records_of_two_users_with_one_profile_are_counted_apart() {
    let temp = TempDir::new().unwrap();
    let gate = open(&temp.path().join("audit"), None).unwrap();
    for user in ["oidc:a", "oidc:b", "oidc:b"] {
        gate.record(user_event("team", user)).unwrap();
    }
    gate.record(profile_event("team")).unwrap();
    let meta = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    assert_eq!(
        names(&meta.profiles),
        [("oidc:b", 2), ("team", 1), ("oidc:a", 1)]
    );
}

/// There is never space for a frame of this size, whatever was deleted.
struct NoRoomFor {
    frame: usize,
    can_delete: bool,
}

impl FaultInjector for NoRoomFor {
    fn should_fail(&self, point: FaultPoint) -> bool {
        point == FaultPoint::DeleteFile && !self.can_delete
    }

    fn is_full(&self, bytes: usize) -> bool {
        bytes == self.frame
    }
}

/// As with a snapshot, or another process that is always first.
#[test]
fn a_full_disk_costs_one_file_if_that_frees_nothing() {
    for can_delete in [true, false] {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("audit");
        let gate = open(&dir, Some(LIMIT)).unwrap();
        gate.record(start_event()).unwrap();
        let frame = size(&dir) as usize - HEADER_SIZE;
        while files(&dir).len() < 6 {
            gate.record(start_event()).unwrap();
        }
        drop(gate);

        // Without `can_delete` as if the daemon ended right before the deletion.
        let gate = open_with(&dir, NoRoomFor { frame, can_delete }).unwrap();
        gate.record(start_event()).unwrap_err();
        assert!(gate.is_circuit_broken());
        assert_eq!(first_file(&dir), u64::from(can_delete));
        drop(gate);
        // Kubernetes starts it again and again. The first start makes the deletion good.
        for _ in 0..3 {
            let can_delete = true;
            let gate = open_with(&dir, NoRoomFor { frame, can_delete }).unwrap();
            assert_eq!(first_file(&dir), 1);
            let error = gate.record(start_event()).unwrap_err();
            assert!(error.to_string().contains("were deleted"), "{error}");
            assert_eq!(first_file(&dir), 1);
            assert_eq!(deletions(&gate).len(), 1);
        }

        // With space it goes on, and a full disk may then cost a file again.
        let gate = open(&dir, Some(LIMIT)).unwrap();
        gate.record(start_event()).unwrap();
        gate.verify_all().unwrap();
        drop(gate);
        let can_delete = true;
        let gate = open_with(&dir, NoRoomFor { frame, can_delete }).unwrap();
        gate.record(start_event()).unwrap_err();
        assert_eq!(first_file(&dir), 2);
    }
}

/// Whatever fills it gets some space back each time, and fills it again.
#[test]
fn a_disk_that_fills_again_and_again_costs_a_few_files_a_day() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, None).unwrap();
    gate.record(start_event()).unwrap();
    let frame = size(&dir) as usize - HEADER_SIZE;
    drop(gate);
    let open_small = |faults: Box<dyn FaultInjector + Sync>| {
        let mut settings = Settings::new(None, Some(1 << 40));
        settings.max_segment_size = 4096;
        settings.faults = faults;
        AuditGate::open_internal(&dir, settings).unwrap()
    };
    let gate = open_small(Box::new(NeverFail));
    while files(&dir).len() < 12 {
        gate.record(start_event()).unwrap();
    }
    drop(gate);
    // Each time as after a restart: one record finds no space, then there is some again.
    let full = || {
        let can_delete = true;
        let gate = open_small(Box::new(NoRoomFor { frame, can_delete }));
        let error = gate.record(start_event()).unwrap_err().to_string();
        drop(gate);
        let gate = open_small(Box::new(NeverFail));
        gate.record(start_event()).unwrap();
        gate.verify_all().unwrap();
        error
    };
    let most = DISK_FULL_DELETIONS as u64;
    for gone in 1..=most {
        full();
        assert_eq!(first_file(&dir), gone);
    }
    for _ in 0..3 {
        let error = full();
        assert!(error.contains("within a day"), "{error}");
        assert_eq!(first_file(&dir), most);
    }

    // A day later, one for each that is long ago; and a clock that was set back is no way around it.
    let can_delete = true;
    let gate = open_small(Box::new(NoRoomFor { frame, can_delete }));
    gate.disk_full_at.lock().unwrap()[0] -= DISK_FULL_PERIOD_MS;
    assert!(!gate.disk_was_full_too_often().unwrap());
    gate.record(start_event()).unwrap_err();
    assert_eq!(first_file(&dir), most + 1);
    assert!(gate.disk_was_full_too_often().unwrap());
    gate.disk_full_at.lock().unwrap()[0] = u64::MAX;
    assert!(gate.disk_was_full_too_often().unwrap());
}

#[test]
fn the_record_about_a_deletion_always_fits() {
    let temp = TempDir::new().unwrap();
    let gate = open(&temp.path().join("audit"), None).unwrap();
    // The longest names, of characters that JSON makes longer.
    let long = |at: usize| format!("x:{at:03}{}", "\"".repeat(123));
    for at in 0..2 * AuditDeleteMeta::MAX_PROFILES {
        gate.record(user_event(&"p".repeat(64), &long(at))).unwrap();
    }
    let mut meta = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    for _ in 0..2 {
        assert!(meta.profiles.len() > 50 && meta.in_all.profiles.len() > 50);
        let in_all: u64 = meta.in_all.profiles.iter().map(|of| of.records).sum();
        assert_eq!((in_all + meta.in_all.other_records) % 200, 0);
        *gate.deleted_in_all.lock().unwrap() = Some(meta.in_all.clone());
        let payload = AuditGate::entry(&meta.into_event()).unwrap().payload;
        assert!(payload.len() < MAX_PAYLOAD_SIZE as usize);
        meta = gate.describe(0, AuditDeleteReason::Limit).unwrap();
    }
}

/// Fails the first times.
struct NotYet(FaultPoint, AtomicU64);

impl FaultInjector for NotYet {
    fn should_fail(&self, point: FaultPoint) -> bool {
        let left = |left: u64| left.checked_sub(1);
        point == self.0
            && self
                .1
                .try_update(Ordering::SeqCst, Ordering::SeqCst, left)
                .is_ok()
    }
}

fn about_first(gate: &AuditGate) -> usize {
    deletions(gate).iter().filter(|d| d.segment == 0).count()
}

#[test]
fn a_file_that_cannot_be_deleted_is_tried_again_and_stops_nothing() {
    for point in [FaultPoint::DeleteFile, FaultPoint::FsyncDeletion] {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("audit");
        let gate = open_with(&dir, NotYet(point, AtomicU64::new(30))).unwrap();
        while gate.undeleted.lock().unwrap().is_none() {
            gate.record(start_event()).unwrap();
        }
        let mut records = 0;
        while gate.undeleted.lock().unwrap().is_some() {
            gate.record(start_event()).unwrap();
            gate.verify_all().unwrap();
            records += 1;
        }
        assert_eq!(records, 30);
        assert!(first_file(&dir) > 0);
        assert_eq!(about_first(&gate), 1);
        assert!(size(&dir) <= LIMIT);
        record_until_deleted(&gate, &dir, 20);
    }
}

#[test]
fn a_start_goes_on_with_a_file_that_cannot_be_deleted() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let never = || NotYet(FaultPoint::DeleteFile, AtomicU64::new(u64::MAX));
    let gate = open_with(&dir, never()).unwrap();
    while gate.undeleted.lock().unwrap().is_none() {
        gate.record(start_event()).unwrap();
    }
    drop(gate);
    let gate = open_with(&dir, never()).unwrap();
    gate.record(start_event()).unwrap();
    gate.verify_all().unwrap();
    assert_eq!(first_file(&dir), 0);
    drop(gate);

    let gate = open_with(&dir, NotYet(FaultPoint::DeleteFile, AtomicU64::new(1))).unwrap();
    assert_eq!(first_file(&dir), 0);
    gate.record(start_event()).unwrap();
    assert!(first_file(&dir) > 0);
    assert_eq!(about_first(&gate), 1);
    gate.verify_all().unwrap();
}

#[test]
fn nobody_falls_out_of_a_list_when_the_numbers_grow() {
    let flood = |of: &mut Tally, records| {
        for at in 0..AuditDeleteMeta::MAX_PROFILES {
            let external = format!("x:{at:03}{}", "u".repeat(123));
            of.add(Some("p".repeat(64)), Some(external), records);
        }
    };
    let mut listed = Vec::new();
    for records in [0, 99, 9_999, 99_999_999] {
        let mut tally = Tally::default();
        tally.add(Some("p".repeat(64)), Some("v".repeat(128)), 3);
        if records > 0 {
            flood(&mut tally, records);
        }
        let (list, others) = tally.list(&listed);
        assert_eq!(list.last().unwrap().records, 3, "the victim stays");
        let all: u64 = list.iter().map(|of| of.records).sum();
        assert_eq!(all + others, 3 + 100 * records);
        listed = list;
    }
    assert!(listed.len() < AuditDeleteMeta::MAX_PROFILES);
}

#[test]
fn an_old_file_that_is_damaged_stops_the_daemon_instead_of_being_deleted() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, Some(LIMIT)).unwrap();
    while files(&dir).len() < 3 {
        gate.record(start_event()).unwrap();
    }
    let oldest = dir.join(segment_name(0));
    let mut content = fs::read(&oldest).unwrap();
    content[600] ^= 1;
    fs::write(&oldest, content).unwrap();
    let mut written = 0;
    while gate.record(start_event()).is_ok() {
        written += 1;
        assert!(written < 1000);
    }
    assert!(gate.is_circuit_broken());
    assert!(oldest.exists());
}

#[test]
fn an_export_that_fails_leaves_no_file() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("audit");
    let gate = open(&dir, None).unwrap();
    gate.record(start_event()).unwrap();
    // The new name is taken by a directory: everything but the last step works.
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for second in now..now + 60 {
        let taken = dir.join(format!("audit-export-{second}.jsonl"));
        fs::create_dir_all(taken.join("x")).unwrap();
    }
    gate.export_verified(ExportFormat::Json, &dir).unwrap_err();
    let tmp = |name: &str| name.starts_with(EXPORT_TMP_PREFIX);
    let left = || {
        fs::read_dir(&dir)
            .unwrap()
            .filter(|entry| tmp(entry.as_ref().unwrap().file_name().to_str().unwrap()))
            .count()
    };
    assert_eq!(left(), 0);
    drop(gate);

    // Nor does one that a crash cut short, after the next start.
    fs::write(dir.join(format!("{EXPORT_TMP_PREFIX}1.2.tmp")), "half").unwrap();
    open(&dir, None).unwrap();
    assert_eq!(left(), 0);
}

/// `PASSLESS_TEST_SMALL_DISK` is a directory on a file system of its own, of about 1 MiB:
/// `unshare -Urm sh -c 'mount -t tmpfs -o size=1m,mode=700 none DIR && PASSLESS_TEST_SMALL_DISK=DIR ...'`
#[test]
#[ignore = "needs a small file system"]
fn a_disk_that_is_really_full() {
    let disk = PathBuf::from(std::env::var_os("PASSLESS_TEST_SMALL_DISK").unwrap());
    let dir = disk.join("audit");
    let open = || {
        let mut settings = Settings::new(None, Some(1 << 40));
        settings.max_segment_size = 64 * 1024;
        AuditGate::open_internal(&dir, settings).unwrap()
    };
    let gate = open();
    while first_file(&dir) < 2 {
        gate.record(start_event()).unwrap();
    }
    assert!(
        deletions(&gate)
            .iter()
            .all(|d| d.reason == AuditDeleteReason::DiskFull)
    );
    // Now something else takes every byte that is freed.
    let mut other = File::create(disk.join("other")).unwrap();
    let error = loop {
        while other.write_all(&[1; 4096]).is_ok() {}
        if let Err(e) = gate.record(start_event()) {
            break e;
        }
    };
    println!("stopped with {} files: {error}", files(&dir).len());
    assert!(gate.is_circuit_broken());
    assert!(files(&dir).len() >= 2);
    gate.verify_all().unwrap();
    drop((gate, other));
    fs::remove_file(disk.join("other")).unwrap();
    let gate = open();
    gate.record(start_event()).unwrap();
    gate.verify_all().unwrap();
}

/// A quota of 1 MiB.
fn open_with_quota(dir: &Path) -> AuditGate {
    AuditGate::open_with(dir, None, None, 1).unwrap()
}

fn refusal(user: &ExternalPrincipal, suppressed: Option<u64>) -> AuditEvent {
    // Long, so that the test needs few of them.
    let rp_id = format!("{}.example", "a".repeat(8000));
    let profile = ProfileId::new("one").unwrap();
    let reason = PolicyDenyReason::DefaultDeny;
    let deny = PolicyDenyBuilder::new(profile, AuditAction::Authenticate, &rp_id, reason);
    let deny = match suppressed {
        Some(count) => deny.suppressed(count),
        None => deny,
    };
    deny.build().attributed_to(Some(user))
}

#[test]
fn refusals_over_their_part_of_the_quota_are_counted_also_after_a_restart() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path().join("audit");
    let profile = ProfileId::new("one").unwrap();
    let [alice, bob] =
        ["oidc:idp:alice", "oidc:idp:bob"].map(|user| ExternalPrincipal::new(user).unwrap());
    let refusals = |user: &str| {
        let events = test_support::read_audit_events(&dir);
        let of_user = events
            .iter()
            .filter(|event| event["external_principal"] == user);
        of_user
            .filter(|event| event["kind"] == "policy.deny")
            .count()
    };
    let gate = open_with_quota(&dir);
    for _ in 0..60 {
        gate.record(refusal(&alice, None)).unwrap();
    }
    let written = refusals(alice.as_str());
    assert!((28..=33).contains(&written), "a quarter: {written}");
    gate.record(refusal(&alice, Some(1000))).unwrap();
    gate.record(refusal(&bob, None)).unwrap();
    assert_eq!(refusals(bob.as_str()), 1, "only hers");
    gate.begin(&profile, Some(&alice)).unwrap();
    gate.write_due_quotas(true);
    drop(gate);

    let events = test_support::read_audit_events(&dir);
    let reached: Vec<_> = events
        .iter()
        .filter(|e| e["kind"] == "quota.reached")
        .collect();
    let count = |event: &Value| event["refused"].as_u64().unwrap();
    assert_eq!(reached.len(), 2);
    assert_eq!(count(reached[0]), 1);
    assert_eq!(count(reached[1]), 60 - written as u64 - 1 + 1000);
    assert_eq!(reached[0]["quota"], "audit_refusals");
    assert_eq!(reached[0]["external_principal"], alice.as_str());

    let gate = open_with_quota(&dir);
    gate.record(refusal(&alice, None)).unwrap();
    assert_eq!(
        refusals(alice.as_str()),
        written,
        "it knows what was written before"
    );
    let report = gate.quota_report();
    let users: Vec<_> = report.users.iter().map(|used| used.user.as_str()).collect();
    assert_eq!(users, [alice.as_str(), bob.as_str()]);
    drop(gate);
    open(&dir, None)
        .unwrap()
        .record(refusal(&alice, None))
        .unwrap();
    assert_eq!(refusals(alice.as_str()), written + 1, "no quota");
}
