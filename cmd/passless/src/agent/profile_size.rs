//! The space that the profile of a managed browser takes, and its limit (`agents.browser_profile_mib`).
//!
//! - Chromium itself keeps its cache, and what one site stores, below a part of the limit
//!   ([`space_args`]). A site then gets the error that the web has for this (`QuotaExceededError`).
//!   That is per origin, so several of them together can still store more.
//! - The daemon looks at the profiles ([`watch`]) and ends a browser that is over its limit. It
//!   counts the files in the profile, and those that are deleted but still open.
//!
//! The daemon asks every 25 ms how much of the volume is used, which costs a system call, and looks
//! through a profile when that grew, else once a second.
//!
//! A filesystem of its own for each browser would be a harder limit, but nobody can mount one without
//! privileges in the container: its seccomp profile, and AppArmor on many hosts, refuse `mount` in a
//! user namespace too.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use log::warn;
use passless_core::agent::BrowserLeaseId;
use passless_core::metrics::{Browsers, Volume};

use super::cdp_owner::numeric_proc_entries;
use super::safe_fs::{Dir, MAX_COUNT_DEPTH, Space};

/// What a session is told whose browser was over its limit; the MCP server knows the reason by it.
pub const OVER_LIMIT: &str =
    "the browser was closed: its websites stored more than one browser may";

/// How often the daemon asks how much of the volume is used while a browser runs.
const LOOK_INTERVAL: Duration = Duration::from_millis(25);
/// A profile is looked through at least this often, however little the volume grew.
const FULL_LOOK_INTERVAL: Duration = Duration::from_secs(1);
/// ... and when the volume grew by this part of the limit.
const GROWTH_PART: u64 = 16;
/// Looking through one profile takes at most this part of the time of one CPU, ...
const CPU_PART: u32 = 4;
/// ... unless the volume grew by this part of the limit.
const FAST_GROWTH_PART: u64 = 2;
/// After a look that took longer than this, the next profile has to wait for the next pass.
const SLOW_LOOK: Duration = Duration::from_millis(5);

/// A profile may have one file or directory for each so many bytes of its limit, and at most
/// [`MOST_FILES`]. They take time to look through, about 1 us each, in which other profiles can grow.
/// Chromium 159 has one for each entry of its cache: 10600 were the most at a limit of 128 MiB, which
/// allows 16384, and about 40000 are possible with [`MOST_CACHE`].
const LIMIT_PER_FILE: u64 = 8 << 10;
const MOST_FILES: u64 = 64 << 10;

/// With less than this left, a volume is full: a browser needs 3 MiB for a small page, and one that
/// starts without them is not ready in the time that an MCP server waits for it.
const FULL_VOLUME_LEFT: u64 = 8 << 20;

/// The part of the limit for the cache. Chromium has another one of about this size for compiled scripts,
/// and small files take more on the disk. All this and what one site stores must stay below the limit.
const CACHE_PART: u64 = 16;
const MOST_CACHE: u64 = 32 << 20;
/// The part of the limit that one site may store.
const SITE_PART: u64 = 2;

/// Chromium's switch for its experimental and internal settings.
const ENABLE_FEATURES: &str = "--enable-features=";

/// Chromium's arguments for a profile of at most `limit` bytes. `extra` are the operator's; they come
/// last and so win, but of `--enable-features` Chromium reads only the last one, so both are in it.
pub fn space_args(limit: u64, extra: &[String]) -> Vec<String> {
    let quota = format!("StorageQuotaSettings:PoolSizeBytes/{}", limit / SITE_PART);
    let mut args = vec![format!(
        "--disk-cache-size={}",
        (limit / CACHE_PART).min(MOST_CACHE)
    )];
    if !extra.iter().any(|arg| arg.starts_with(ENABLE_FEATURES)) {
        args.push(format!("{ENABLE_FEATURES}{quota}"));
    }
    args.extend(
        extra
            .iter()
            .map(|arg| match arg.strip_prefix(ENABLE_FEATURES) {
                Some(features) => format!("{ENABLE_FEATURES}{features},{quota}"),
                None => arg.clone(),
            }),
    );
    args
}

/// Whether the volume of `path` is full, or so nearly that a browser cannot start on it.
pub fn volume_is_full(path: &Path) -> bool {
    Dir::open_path(path)
        .and_then(|dir| dir.filesystem_free())
        .is_ok_and(|free| free < FULL_VOLUME_LEFT)
}

/// How full the volume of `path` is; `None` if there is no such directory yet.
pub fn volume(path: &Path) -> Option<Volume> {
    Dir::open_path(path).ok()?.filesystem().ok()
}

/// How many browsers run and what memory they take.
pub fn browsers(profiles: &[OpenProfile]) -> Browsers {
    let sessions = match profiles {
        [] => Sessions::new(),
        _ => sessions(),
    };
    let pids = profiles
        .iter()
        .filter_map(|profile| sessions.get(&profile.pid));
    Browsers {
        running: profiles.len() as u64,
        memory: pids.flatten().map(|pid| own_memory(*pid)).sum(),
    }
}

/// The memory in RAM that `pid` has for itself, in bytes: without files and what processes share, which
/// would count once for each of them. Unlike `smaps`, everybody may read this of Chromium's sandboxed
/// processes.
fn own_memory(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            let line = status.lines().find_map(|l| l.strip_prefix("RssAnon:"))?;
            line.trim().strip_suffix(" kB")?.parse::<u64>().ok()
        })
        .map_or(0, |kib| kib << 10)
}

/// The profile of a browser that runs.
pub struct OpenProfile {
    pub lease_id: BrowserLeaseId,
    /// The directory of the lease, with the profile in it.
    pub dir: Arc<Dir>,
    /// The first process of the browser, which leads the session of all.
    pub pid: u32,
    pub limit: u64,
}

/// The processes of each session, by its leader.
type Sessions = HashMap<u32, Vec<u32>>;

fn sessions() -> Sessions {
    let mut sessions = Sessions::new();
    for pid in numeric_proc_entries() {
        // SAFETY: a plain syscall; an error is -1, which no process has.
        let session = unsafe { libc::getsid(pid as i32) };
        if let Ok(session) = u32::try_from(session) {
            sessions.entry(session).or_default().push(pid);
        }
    }
    sessions
}

/// What `pid` has open.
fn open_files(pid: u32) -> io::Result<impl Iterator<Item = libc::stat>> {
    Dir::open_path(Path::new(&format!("/proc/{pid}/fd")))?.stat_entries()
}

/// Add the files on `dev` that have no name any more but take space, since one of `pids` has them open.
/// A process whose descriptors cannot be read, such as Chromium's sandboxed ones, does not count.
fn add_deleted_files(pids: &[u32], dev: libc::dev_t, limit: &Space, used: &mut Space) {
    let mut seen = HashSet::new();
    for pid in pids {
        for st in open_files(*pid).into_iter().flatten() {
            let deleted = st.st_mode & libc::S_IFMT == libc::S_IFREG && st.st_nlink == 0;
            if deleted && st.st_dev == dev && seen.insert(st.st_ino) {
                used.add(st.st_blocks as u64);
                if used.is_over(limit) {
                    return;
                }
            }
        }
    }
}

/// What was last seen of a profile.
struct Seen {
    at: Instant,
    volume: libc::dev_t,
    /// What was used of the volume then, or less if it shrank since.
    volume_used: u64,
    /// What its files with a name took of the volume.
    on_disk: u64,
    /// It is not looked through again before this.
    rest_until: Instant,
    /// It was logged that a part of it cannot be read.
    unread_logged: bool,
}

/// Until `shutdown`, call `end` once for each of the `open` profiles that is over its limit. That can
/// take seconds, so it has a thread of its own, and the others are watched meanwhile. Returns when all
/// of them are done.
pub fn watch(
    shutdown: &AtomicBool,
    open: impl Fn() -> Vec<OpenProfile>,
    end: impl Fn(&BrowserLeaseId) + Sync,
) {
    let end = &end;
    let mut watch = ProfileWatch::default();
    let mut ending: HashSet<BrowserLeaseId> = HashSet::new();
    std::thread::scope(|scope| {
        while !shutdown.load(Ordering::Acquire) {
            let mut profiles = open();
            ending.retain(|id| profiles.iter().any(|profile| profile.lease_id == *id));
            profiles.retain(|profile| !ending.contains(&profile.lease_id));
            for lease_id in watch.over_limit(&profiles) {
                ending.insert(lease_id.clone());
                let id = lease_id.clone();
                let thread = std::thread::Builder::new()
                    .name("agent-profile-end".to_string())
                    .spawn_scoped(scope, move || end(&id));
                if thread.is_err() {
                    end(&lease_id);
                }
            }
            std::thread::sleep(if profiles.is_empty() {
                10 * LOOK_INTERVAL
            } else {
                LOOK_INTERVAL
            });
        }
    });
}

/// Looks for profiles that are over their limit.
#[derive(Default)]
struct ProfileWatch {
    seen: HashMap<BrowserLeaseId, Seen>,
}

impl ProfileWatch {
    /// Those of `profiles`, all that are open, that are over their limit. It reads the disk, so the
    /// caller holds no lock.
    ///
    /// Profiles with many files must not delay the look at one that grows. So the others come first,
    /// and then one of those at most: the one that was not looked at for longest.
    fn over_limit(&mut self, profiles: &[OpenProfile]) -> Vec<BrowserLeaseId> {
        self.seen
            .retain(|id, _| profiles.iter().any(|profile| profile.lease_id == *id));
        let mut processes = None;
        let mut over_limit = Vec::new();
        let mut order: Vec<_> = profiles.iter().collect();
        order.sort_by_key(|profile| {
            let seen = self.seen.get(&profile.lease_id)?;
            (seen.rest_until - seen.at > SLOW_LOOK * CPU_PART).then_some(seen.at)
        });
        for profile in order {
            let start = Instant::now();
            let Some(volume_used) = self.is_due(profile, start) else {
                continue;
            };
            let limit = Space {
                bytes: profile.limit,
                entries: (profile.limit / LIMIT_PER_FILE).min(MOST_FILES),
            };
            let mut used = profile.dir.space_used(&limit);
            // Only if the volume has more than the files with a name take can this one be over the limit
            // with deleted ones: to look for them takes longer.
            let volume = profile.dir.stat().map_or(0, |st| st.st_dev);
            let others = self
                .seen
                .iter()
                .filter(|(id, seen)| **id != profile.lease_id && seen.volume == volume);
            let named = used.on_disk + others.map(|(_, seen)| seen.on_disk).sum::<u64>();
            let deleted = profile
                .dir
                .filesystem_used()
                .map_or(u64::MAX, |all| all.saturating_sub(named));
            if !used.space.is_over(&limit) && used.space.bytes.saturating_add(deleted) > limit.bytes
            {
                let sessions = processes.get_or_insert_with(sessions);
                let pids = sessions.get(&profile.pid).map_or(&[][..], Vec::as_slice);
                add_deleted_files(pids, volume, &limit, &mut used.space);
                // Chromium's main process has them. If `bwrap` started it, this is only `bwrap`,
                // and the log does not tell.
                if let Err(e) = open_files(profile.pid) {
                    used.not_read(e);
                }
            }
            let over = used.space.is_over(&limit);
            if used.too_deep {
                warn!(
                    "browser lease {}: its profile has directories nested deeper than \
                     {MAX_COUNT_DEPTH} levels, which are not counted, so the browser is ended",
                    profile.lease_id
                );
            }
            let unread = used.unread;
            let was_logged = self
                .seen
                .get(&profile.lease_id)
                .is_some_and(|seen| seen.unread_logged);
            if let Some(e) = &unread
                && !was_logged
            {
                warn!(
                    "browser lease {}: a part of its profile cannot be read and does not count \
                     towards agents.browser_profile_mib: {e}",
                    profile.lease_id
                );
            }
            let seen = Seen {
                at: start,
                volume,
                volume_used,
                on_disk: used.on_disk,
                rest_until: Instant::now() + start.elapsed() * (CPU_PART - 1),
                unread_logged: was_logged || unread.is_some(),
            };
            self.seen.insert(profile.lease_id.clone(), seen);
            if over {
                over_limit.push(profile.lease_id.clone());
            }
            if start.elapsed() > SLOW_LOOK {
                break;
            }
        }
        over_limit
    }

    /// Whether to look through `profile` now: what is used of its volume, 0 if that is not known.
    fn is_due(&mut self, profile: &OpenProfile, now: Instant) -> Option<u64> {
        let volume_used = profile.dir.filesystem_used();
        let Some(seen) = self.seen.get_mut(&profile.lease_id) else {
            return Some(volume_used.unwrap_or(0));
        };
        // Not known: it may grow.
        let mut grew = profile.limit / GROWTH_PART;
        if let Ok(used) = volume_used {
            seen.volume_used = seen.volume_used.min(used);
            grew = used - seen.volume_used;
        }
        let due = grew >= profile.limit / GROWTH_PART
            || now.duration_since(seen.at) >= FULL_LOOK_INTERVAL;
        let rested = now >= seen.rest_until || grew >= profile.limit / FAST_GROWTH_PART;
        (due && rested).then(|| volume_used.unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::Mutex;

    use super::*;

    const LIMIT: u64 = 1 << 20;

    /// In memory, where a file takes its space at once.
    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir_in("/dev/shm").unwrap()
    }

    fn open(dir: &tempfile::TempDir) -> OpenProfile {
        OpenProfile {
            lease_id: BrowserLeaseId::new(),
            dir: Arc::new(Dir::open_path(&dir.path().canonicalize().unwrap()).unwrap()),
            pid: std::process::id(),
            limit: LIMIT,
        }
    }

    /// After a pass for each profile: one may end after the first of them if this machine is busy.
    fn over_limit(profiles: &[OpenProfile]) -> Vec<BrowserLeaseId> {
        let mut watch = ProfileWatch::default();
        let passes = profiles.iter().map(|_| watch.over_limit(profiles));
        let mut over: Vec<_> = passes.flatten().collect();
        // Another test that writes to this filesystem makes the watch look again.
        over.dedup();
        over
    }

    #[test]
    fn only_the_profile_over_its_limit_is_named() {
        let (small, large) = (tempdir(), tempdir());
        fs::write(small.path().join("cache"), vec![1; LIMIT as usize / 2]).unwrap();
        fs::write(large.path().join("cache"), vec![1; LIMIT as usize / 2]).unwrap();
        let profiles = [open(&small), open(&large)];
        assert!(over_limit(&profiles).is_empty());

        fs::create_dir(large.path().join("Default")).unwrap();
        fs::write(
            large.path().join("Default/IndexedDB"),
            vec![1; LIMIT as usize / 2],
        )
        .unwrap();
        assert_eq!(over_limit(&profiles), [profiles[1].lease_id.clone()]);
    }

    #[test]
    fn a_profile_that_grows_is_seen_again_and_a_closed_one_is_forgotten() {
        let dir = tempdir();
        let profiles = [open(&dir)];
        let mut watch = ProfileWatch::default();
        assert!(watch.over_limit(&profiles).is_empty());
        fs::write(dir.path().join("cache"), vec![1; 2 * LIMIT as usize]).unwrap();
        let watch_again = Mutex::new(&mut watch);
        assert!(within_time(|| {
            let over = watch_again.lock().unwrap().over_limit(&profiles);
            !over.is_empty()
        }));
        watch.over_limit(&[]);
        assert!(watch.seen.is_empty());
    }

    #[test]
    fn a_profile_is_looked_through_when_the_volume_grew_or_time_passed() {
        let dir = tempdir();
        let mut profile = open(&dir);
        let id = profile.lease_id.clone();
        let now = Instant::now();
        let mut watch = ProfileWatch::default();
        assert!(watch.is_due(&profile, now).is_some(), "not seen yet");
        // Others use this volume too: far from what is measured below.
        let seen = |watch: &mut ProfileWatch, volume_used, rest_until| {
            let seen = Seen {
                at: now,
                volume: 0,
                volume_used,
                on_disk: 0,
                rest_until,
                unread_logged: false,
            };
            watch.seen.insert(id.clone(), seen);
        };
        seen(&mut watch, u64::MAX / 2, now);
        assert!(
            watch
                .is_due(&profile, now + FULL_LOOK_INTERVAL / 2)
                .is_none()
        );
        assert!(
            watch.seen[&profile.lease_id].volume_used < u64::MAX / 2,
            "growth counts from the least that was used"
        );
        seen(&mut watch, u64::MAX / 2, now);
        assert!(watch.is_due(&profile, now + FULL_LOOK_INTERVAL).is_some());

        fs::write(dir.path().join("cache"), vec![1; LIMIT as usize]).unwrap();
        seen(&mut watch, 0, now);
        assert!(watch.is_due(&profile, now).is_some(), "it grew");
        assert!(watch.is_due(&profile, now + LOOK_INTERVAL).is_some());

        let later = now + LOOK_INTERVAL;
        seen(&mut watch, 0, later);
        assert!(watch.is_due(&profile, now).is_some(), "it grew fast");
        // More than the other tests store meanwhile, which must not look like fast growth.
        fs::write(dir.path().join("cache"), vec![1; 16 * LIMIT as usize]).unwrap();
        let used = profile.dir.filesystem_used().unwrap();
        profile.limit = 4 * used;
        seen(&mut watch, 0, later);
        assert!(watch.is_due(&profile, now).is_none(), "it rests");
        assert!(watch.is_due(&profile, later).is_some());
    }

    /// A shell that leads a session of its own in `dir`, once `script` has printed a line.
    fn start_session(dir: &tempfile::TempDir, script: &str) -> std::process::Child {
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", script])
            .current_dir(dir.path())
            .stdout(std::process::Stdio::piped());
        // SAFETY: `setsid` is async-signal-safe.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, || {
                libc::setsid();
                Ok(())
            })
        };
        let mut child = command.spawn().unwrap();
        let mut line = String::new();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        child
    }

    #[test]
    fn the_memory_of_a_browser_is_that_of_its_whole_session() {
        assert_eq!(browsers(&[]), Browsers::default());
        let dir = tempdir();
        // The one with the memory is not the first process.
        let script =
            "(x=$(head -c 20000000 /dev/zero | tr '\\0' x); echo; sleep 60; echo $x) & wait";
        let mut browser = start_session(&dir, script);
        let mut profiles = [open(&dir), open(&dir)];
        profiles[0].pid = browser.id();
        profiles[1].pid = u32::MAX;
        let found = browsers(&profiles);
        crate::agent::browser::kill_with_descendants(browser.id());
        browser.wait().unwrap();
        assert_eq!(found.running, 2);
        assert!(
            (20_000_000..200_000_000).contains(&found.memory),
            "{found:?}"
        );
    }

    #[test]
    fn a_volume_has_a_size() {
        let dir = tempdir();
        let volume = volume(&dir.path().canonicalize().unwrap()).unwrap();
        assert!(volume.used <= volume.size && volume.size > 0);
        assert!((0.0..=1.0).contains(&volume.part_used()));
        assert_eq!(super::volume(Path::new("/nonexistent")), None);
    }

    #[test]
    fn a_deleted_file_counts_while_the_browser_has_it_open() {
        let (dir, other) = (tempdir(), tempdir());
        let mut browser = start_session(
            &dir,
            "exec 3>file 4<file; head -c 2097152 /dev/zero >&3; rm file; echo; exec sleep 60",
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

        let mut profiles = [open(&dir), open(&other)];
        profiles[0].pid = browser.id();
        let over = ProfileWatch::default().over_limit(&profiles);
        assert_eq!(over, [profiles[0].lease_id.clone()]);
        let volume = profiles[0].dir.stat().unwrap().st_dev;
        for (volume, over) in [(volume + 1, 1), (volume, 0)] {
            // What the files of the other one take explains the space, if it is on the same volume.
            let now = Instant::now();
            let seen = Seen {
                at: now + FULL_LOOK_INTERVAL,
                volume,
                volume_used: u64::MAX / 2,
                on_disk: u64::MAX / 2,
                rest_until: now,
                unread_logged: false,
            };
            let mut watch = ProfileWatch::default();
            watch.seen.insert(profiles[1].lease_id.clone(), seen);
            assert_eq!(watch.over_limit(&profiles).len(), over);
        }
        profiles[0].limit = 3 << 20;
        let over = ProfileWatch::default().over_limit(&profiles);
        assert!(over.is_empty(), "a file counts once");
        browser.kill().unwrap();
        browser.wait().unwrap();
    }

    /// Whether `condition` is met within 10 seconds.
    fn within_time(condition: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while !condition() {
            if start.elapsed() > Duration::from_secs(10) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    #[test]
    fn each_browser_is_ended_once_while_the_others_are_watched_and_shutdown_waits_for_it() {
        let dirs = [tempdir(), tempdir(), tempdir()];
        let ids = dirs.each_ref().map(|_| BrowserLeaseId::new());
        let (begun, done) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        // Also when an assertion fails, so that the test ends.
        struct Shutdown<'a>(&'a AtomicBool);
        impl Drop for Shutdown<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let flag = AtomicBool::new(false);
        // They stay open while they are ended.
        let open_all = || {
            let profiles = dirs.iter().zip(&ids).map(|(dir, id)| OpenProfile {
                lease_id: id.clone(),
                ..open(dir)
            });
            profiles.collect()
        };
        let end = |id: &BrowserLeaseId| {
            begun.lock().unwrap().push(id.clone());
            let both = within_time(|| begun.lock().unwrap().len() >= 2);
            // The end of each takes longer than some looks, and than the shutdown.
            within_time(|| flag.load(Ordering::Acquire));
            std::thread::sleep(4 * LOOK_INTERVAL);
            done.lock().unwrap().push(both);
        };
        std::thread::scope(|scope| {
            let shutdown = Shutdown(&flag);
            let watching = scope.spawn(|| watch(&flag, open_all, end));
            for (dir, id) in dirs.iter().zip(&ids).take(2) {
                fs::write(dir.path().join("cache"), vec![1; 2 * LIMIT as usize]).unwrap();
                assert!(within_time(|| begun.lock().unwrap().contains(id)));
            }
            std::thread::sleep(FULL_LOOK_INTERVAL + 4 * LOOK_INTERVAL);
            drop(shutdown);
            watching.join().unwrap();
            assert_eq!(*done.lock().unwrap(), [true, true], "at the same time");
        });
        assert_eq!(*begun.lock().unwrap(), ids[..2], "once each");
    }

    #[test]
    fn profiles_with_many_files_do_not_delay_the_others() {
        let dirs = [tempdir(), tempdir(), tempdir()];
        let profiles = dirs.each_ref().map(|dir| OpenProfile {
            limit: 1 << 30,
            ..open(dir)
        });
        // To look through these takes longer than `SLOW_LOOK`.
        for dir in &dirs[..2] {
            for i in 0..MOST_FILES / 2 {
                fs::write(dir.path().join(i.to_string()), "").unwrap();
            }
        }
        let mut watch = ProfileWatch::default();
        for looked in 1..=2 {
            watch.over_limit(&profiles);
            assert_eq!(watch.seen.len(), looked, "one of them in each pass");
        }
        watch.over_limit(&profiles);
        assert_eq!(watch.seen.len(), 3);

        // All are due again; the second one waits for longest.
        for (profile, passed) in profiles.iter().zip([2, 3, 2]) {
            let seen = watch.seen.get_mut(&profile.lease_id).unwrap();
            seen.at -= passed * FULL_LOOK_INTERVAL;
            seen.rest_until -= passed * FULL_LOOK_INTERVAL;
        }
        // Even if this machine was busy when it was looked through.
        let few_files = watch.seen.get_mut(&profiles[2].lease_id).unwrap();
        few_files.rest_until = few_files.at;
        let looked_at =
            |watch: &ProfileWatch| profiles.each_ref().map(|p| watch.seen[&p.lease_id].at);
        let before = looked_at(&watch);
        // One pass, or more if this machine is so busy that each look is slow.
        for _ in 0..10 {
            watch.over_limit(&profiles);
            if looked_at(&watch)[1] != before[1] {
                break;
            }
        }
        let after = looked_at(&watch);
        assert_eq!(
            [0, 1, 2].map(|n| before[n] != after[n]),
            [false, true, true],
            "the one with few files, and one of the others"
        );
    }

    #[test]
    fn a_profile_has_a_limited_number_of_files() {
        let dir = tempdir();
        let mut files = 0;
        for (mib, most) in [(128, 16_384), (512, 65_536), (4096, 65_536)] {
            let profiles = [OpenProfile {
                limit: mib << 20,
                ..open(&dir)
            }];
            for i in files..most {
                fs::write(dir.path().join(i.to_string()), "").unwrap();
            }
            files = most;
            let over = || ProfileWatch::default().over_limit(&profiles).len();
            assert_eq!(over(), 0, "{mib} MiB");
            let another = dir.path().join("another");
            fs::write(&another, "").unwrap();
            assert_eq!(over(), 1, "{mib} MiB");
            fs::remove_file(another).unwrap();
        }
    }

    #[test]
    fn chromium_is_told_a_part_of_the_limit() {
        let args = |extra: &[&str]| {
            let extra: Vec<String> = extra.iter().map(|arg| arg.to_string()).collect();
            space_args(128 << 20, &extra)
        };
        let cache = "--disk-cache-size=8388608";
        let quota = "StorageQuotaSettings:PoolSizeBytes/67108864";
        assert_eq!(
            args(&["--headless=new"]),
            [
                cache,
                &format!("--enable-features={quota}"),
                "--headless=new"
            ]
        );
        assert_eq!(
            args(&["--enable-features=A,B", "--disk-cache-size=1"]),
            [
                cache,
                &format!("--enable-features=A,B,{quota}"),
                "--disk-cache-size=1"
            ],
            "Chromium reads only the last one of a switch"
        );
    }

    #[test]
    fn a_volume_with_space_is_not_full() {
        let dir = tempdir();
        assert!(!volume_is_full(&dir.path().canonicalize().unwrap()));
        assert!(!volume_is_full(Path::new("/nonexistent")));
    }
}
