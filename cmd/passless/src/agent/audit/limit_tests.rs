//! The limit of the audit log, and a full disk.

use super::*;

use crate::agent::audit_events::{BackendKind, DaemonStartBuilder, ProfileCreateBuilder};
use crate::agent::audit_lines::{CollectedLines, LinesReport};

use std::collections::BTreeSet;
use std::time::Duration;

use passless_core::agent::ProfileId;
use serde_json::Value;
use tempfile::TempDir;

const LIMIT: u64 = 16 * 1024;

fn profile_event(profile: &str) -> AuditEvent {
    ProfileCreateBuilder::new(ProfileId::new(profile).unwrap()).build()
}

fn start_event() -> AuditEvent {
    DaemonStartBuilder::new(7, BackendKind::Local).build()
}

fn open(dir: &Path, max_bytes: Option<u64>) -> Result<AuditGate, AuditError> {
    AuditGate::open_with(dir, None, max_bytes)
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
        AuditGate::open_with(dir, Some(stdout), Some(LIMIT)).unwrap()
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
        let names: Vec<_> = meta
            .profiles
            .iter()
            .map(|p| (p.profile_id.as_str(), p.records))
            .collect();
        assert_eq!(names, [("noisy", noisy), ("quiet", quiet)]);
        assert_eq!(meta.other_records, gone.len() as u64 - noisy - quiet);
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
        while !gate.is_circuit_broken() {
            // Also the last one is acknowledged: its own record was written.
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
        while first_file(&dir) < 3 {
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
        assert_eq!(gate.current_sequence(), written + 3);
        drop(gate);

        // Something else takes the space. The last two files stay, and then nothing is signed.
        let gate = open(u64::MAX, Some((1300 + more / 7) as u64));
        let error = loop {
            if let Err(e) = gate.record(profile_event("somebody")) {
                break e;
            }
        };
        assert!(gate.is_circuit_broken());
        failed_at.insert(matches!(error, AuditError::DurableUnacknowledged(_)));
        assert_eq!(files(&dir).len(), 2);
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
        gate.break_circuit();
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
    assert_eq!(meta.profiles[0].profile_id, "p110");
    assert_eq!(meta.profiles[0].records, 2);
    assert_eq!(meta.other_records, 21);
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
    while first_file(&dir) < 5 {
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
