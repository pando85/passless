use super::engine::Notice;
use super::observe::Event;
use super::state::{Item, Mark, State, Status};
use super::*;

use crate::storage::local::LocalStorageAdapter;
use crate::storage::local::tests::credential;
use crate::storage::{CredentialFilter, credential_ref};

use passless_core::AppConfig;
use passless_core::sync::{decode_id, encode_id};

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const MINUTE: Duration = Duration::from_secs(60);
const DAY: Duration = Duration::from_secs(24 * 3600);
const CLOCK: u64 = 1_800_000_000;
pub(super) const LISTED: &str = "example.com";
pub(super) const LATER: &str = "example.net";

thread_local! {
    /// How many more steps go well before passless stops.
    static STEPS: Cell<Option<u32>> = const { Cell::new(None) };
}

/// A step after which a crash leaves something else on disk or at the server.
pub fn crash_point() {
    match STEPS.get() {
        Some(0) => {
            STEPS.set(None);
            resume_unwind(Box::new("crash"));
        }
        steps => STEPS.set(steps.map(|steps| steps - 1)),
    }
}

#[derive(Default)]
struct Server {
    /// The account names, by ID.
    copies: BTreeMap<String, String>,
    /// The requests that worked: machine, method and ID.
    log: Vec<(usize, &'static str, String)>,
    down: bool,
    /// Do what is asked, but do not answer.
    mute: bool,
    refuse: Option<SyncError>,
    /// How often it was asked for its list since [`World::log`].
    lists: u32,
    /// The passkey that it never answers for.
    stuck: Option<String>,
    /// Copies that its list lacks.
    unlisted: BTreeSet<String>,
    /// Copies without the mark that they came through the sync.
    unmarked: BTreeSet<String>,
    /// The time that it saw last in a record.
    sealed_at: u64,
}

/// The server as one machine reaches it.
#[derive(Clone)]
struct Link {
    server: Arc<Mutex<Server>>,
    pc: usize,
}

impl Link {
    fn change(
        &self,
        method: &'static str,
        id: &str,
        apply: impl FnOnce(&mut Server),
    ) -> Result<(), SyncError> {
        crash_point();
        let mut server = self.server.lock().unwrap();
        if server.down || server.stuck.as_deref() == Some(id) {
            return Err(SyncError::Unavailable);
        }
        if let Some(why) = server.refuse {
            return Err(why);
        }
        apply(&mut server);
        server.log.push((self.pc, method, id.to_string()));
        let mute = server.mute;
        drop(server);
        crash_point();
        if mute {
            return Err(SyncError::Unavailable);
        }
        Ok(())
    }
}

impl Remote for Link {
    fn list(&mut self) -> Result<BTreeMap<String, bool>, SyncError> {
        let mut server = self.server.lock().unwrap();
        server.lists += 1;
        if server.down || server.mute {
            return Err(SyncError::Unavailable);
        }
        let ids = server.copies.keys();
        let ids = ids.filter(|id| !server.unlisted.contains(*id));
        Ok(ids
            .map(|id| (id.clone(), !server.unmarked.contains(id)))
            .collect())
    }

    fn put(&mut self, id: &str, record: SyncRecordV1) -> Result<(), SyncError> {
        let sealed_at = record.sealed_at();
        let name = record.into_credential(decode_id(id).unwrap()).user.name;
        self.change("PUT", id, |server| {
            server.copies.insert(id.to_string(), name.unwrap());
            server.unmarked.remove(id);
            server.sealed_at = sealed_at;
        })
    }

    fn delete(&mut self, id: &str, _rp_id: &str) -> Result<(), SyncError> {
        {
            let server = self.server.lock().unwrap();
            if !server.down && server.unmarked.contains(id) {
                return Err(SyncError::NotSynced);
            }
        }
        self.change("DELETE", id, |server| {
            server.copies.remove(id);
        })
    }
}

pub(super) fn settings(sites: &[&str]) -> SyncConfig {
    SyncConfig {
        server: "https://passless.example.org".to_string(),
        sites: sites.iter().map(|site| site.to_string()).collect(),
        exclude: Vec::new(),
        issuer: "https://login.example.org/realms/home".to_string(),
        client_id: "passless-sync".to_string(),
        scopes: vec!["passless_sync".to_string()],
        open_login_page: false,
    }
}

fn key(id: u8) -> String {
    encode_id(&[id; 4])
}

pub(super) fn passkey(id: u8, rp_id: &str) -> soft_fido2::Credential {
    let mut passkey = credential(id);
    passkey.rp.id = rp_id.to_string();
    passkey
}

type OpenStore = Box<dyn Fn() -> Box<dyn CredentialStorage>>;

/// A machine with a store, and a sync that runs when the test says so.
struct Pc {
    backend: BackendConfig,
    open: OpenStore,
    home: PathBuf,
    config: SyncConfig,
    link: Link,
    store: SharedStorage,
    events: Receiver<Event>,
    engine: Engine,
    now: Instant,
    started: Instant,
    clock: u64,
}

impl Pc {
    fn new(root: &Path, pc: usize, server: &Arc<Mutex<Server>>) -> Self {
        let dir = root.join(format!("pc{pc}/fido2"));
        fs::create_dir_all(dir.parent().unwrap()).unwrap();
        let backend = BackendConfig::Local {
            path: dir.to_str().unwrap().to_string(),
        };
        let open = Box::new(move || {
            Box::new(LocalStorageAdapter::new(dir.clone()).unwrap()) as Box<dyn CredentialStorage>
        });
        let link = Link {
            server: server.clone(),
            pc,
        };
        Self::with_store(root, backend, open, link)
    }

    fn with_store(root: &Path, backend: BackendConfig, open: OpenStore, link: Link) -> Self {
        let home = root.join(format!("pc{}/state", link.pc));
        let config = settings(&[LISTED]);
        let (store, events, engine) = Self::start(&backend, &open, &home, &config, &link);
        let now = Instant::now();
        Self {
            backend,
            open,
            home,
            config,
            link,
            store,
            events,
            engine,
            now,
            started: now,
            clock: CLOCK,
        }
    }

    fn start(
        backend: &BackendConfig,
        open: &OpenStore,
        home: &Path,
        config: &SyncConfig,
        link: &Link,
    ) -> (SharedStorage, Receiver<Event>, Engine) {
        let inner = open();
        let reader = inner.sync_reader().unwrap();
        let (file, state) = StateFile::open(state_dir(home, backend)).unwrap();
        let sites = Arc::new(Sites::new(config));
        let (sender, events) = channel();
        let observed = Observed::new(inner, sites.clone(), sender);
        let store: SharedStorage = Arc::new(Mutex::new(Box::new(observed)));
        let weak = Arc::downgrade(&store);
        let take =
            Box::new(move |id: &[u8]| lock_shared_storage(&*weak.upgrade()?).take_written(id));
        let mut engine = Engine::new(sites, reader, take, Box::new(link.clone()), file, state);
        let _ = engine.scan();
        engine.notices.clear();
        (store, events, engine)
    }

    /// Stop at once, and start again. Events that the thread did not take are lost.
    fn restart(&mut self) {
        let (backend, open, home) = (&self.backend, &self.open, &self.home);
        (self.store, self.events, self.engine) =
            Self::start(backend, open, home, &self.config, &self.link);
    }

    fn list(&mut self, sites: &[&str]) {
        self.config = settings(sites);
        self.restart();
    }

    fn take_events(&mut self) {
        let events: Vec<_> = self.events.try_iter().collect();
        self.engine.take_events(events, self.now);
    }

    /// Let the thread work for `time`.
    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        for _ in 0..20_000 {
            self.take_events();
            let due = self.engine.due(self.now).max(self.now);
            if due > end {
                self.now = end;
                return;
            }
            self.now = due;
            let clock = self.clock + self.now.duration_since(self.started).as_secs();
            self.engine.work(self.now, clock);
        }
        panic!("the thread does not rest");
    }

    /// [`Self::run`] until passless stops after `steps`. Returns whether it did.
    fn run_until_crash(&mut self, steps: u32, time: Duration) -> bool {
        STEPS.set(Some(steps));
        let crashed = catch_unwind(AssertUnwindSafe(|| self.run(time))).is_err();
        STEPS.set(None);
        crashed
    }

    fn write(&self, passkey: &soft_fido2::Credential) {
        let mut store = lock_shared_storage(&self.store);
        store.write(credential_ref(passkey)).unwrap();
    }

    fn change(&self, id: u8, change: impl FnOnce(&mut soft_fido2::Credential)) {
        let mut passkey = lock_shared_storage(&self.store).read(&[id; 4]).unwrap();
        change(&mut passkey);
        self.write(&passkey);
    }

    fn rename(&self, id: u8, name: &str) {
        self.change(id, |passkey| passkey.user.name = Some(name.to_string()));
    }

    fn sign_in(&self, id: u8) {
        self.change(id, |passkey| passkey.sign_count += 1);
    }

    fn delete(&self, id: u8) {
        let mut store = lock_shared_storage(&self.store);
        store.delete(&[id; 4]).unwrap();
    }

    fn dir(&self) -> PathBuf {
        self.backend.state_path()
    }

    fn file(&self, id: u8, rp_id: &str) -> PathBuf {
        self.dir()
            .join(rp_id)
            .join(format!("{}.bin", hex::encode([id; 4])))
    }

    /// Make the files the ones of `other`, as `git pull` could, and open the store again.
    fn pull(&mut self, other: &Pc) {
        copy_store(&other.dir(), &self.dir());
        self.restart();
    }

    fn item(&self, id: u8) -> Option<&Item> {
        self.engine.state.items.get(&key(id))
    }

    fn status(&self, id: u8) -> Option<Status> {
        self.item(id).map(|item| item.status)
    }

    fn state_text(&self) -> String {
        let dir = state_dir(&self.home, &self.backend);
        fs::read_to_string(dir.join("items.json")).unwrap_or_default()
    }

    /// The user confirms the deletions they were shown, and that lost copies were deleted on purpose.
    fn confirm(&mut self, ids: &BTreeSet<String>) {
        let state = &mut self.engine.state;
        for id in ids {
            let Some(item) = state.items.get_mut(id) else {
                continue;
            };
            if state.lost.remove(id) {
                (item.status, item.mark) = (Status::Gone, None);
            } else if item.status == Status::Held {
                item.mark = Some(Mark::Deleted);
                if !self.config.sites.contains(&item.rp) {
                    item.status = Status::Withdrawn;
                }
            }
        }
    }

    fn held(&self) -> BTreeSet<String> {
        let items = self.engine.state.items.iter();
        items
            .filter(|(_, item)| item.status == Status::Held)
            .map(|(id, _)| id.clone())
            .collect()
    }
}

fn copy_store(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).unwrap();
    fs::set_permissions(to, fs::Permissions::from_mode(0o700)).unwrap();
    for site in fs::read_dir(from).unwrap() {
        let site = site.unwrap();
        let target = to.join(site.file_name());
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
        for file in fs::read_dir(site.path()).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), target.join(file.file_name())).unwrap();
        }
    }
}

struct World {
    root: tempfile::TempDir,
    server: Arc<Mutex<Server>>,
}

impl World {
    fn new() -> Self {
        Self {
            root: tempfile::tempdir().unwrap(),
            server: Arc::default(),
        }
    }

    fn pc(&self, pc: usize) -> Pc {
        Pc::new(self.root.path(), pc, &self.server)
    }

    /// A machine that has sent passkeys 1 to `count` of [`LISTED`].
    fn synced(&self, count: u8) -> Pc {
        let mut pc = self.pc(0);
        for id in 1..=count {
            pc.write(&passkey(id, LISTED));
        }
        pc.run(MINUTE);
        assert_eq!(self.copies(), (1..=count).map(key).collect());
        self.log();
        pc
    }

    fn server(&self) -> std::sync::MutexGuard<'_, Server> {
        self.server.lock().unwrap()
    }

    fn copies(&self) -> BTreeSet<String> {
        self.server().copies.keys().cloned().collect()
    }

    fn name(&self, id: u8) -> Option<String> {
        self.server().copies.get(&key(id)).cloned()
    }

    /// The requests since the last call.
    fn log(&self) -> Vec<(usize, &'static str, String)> {
        let mut server = self.server();
        server.lists = 0;
        std::mem::take(&mut server.log)
    }
}

// Which sites

#[test]
fn the_list_decides_which_sites_are_synced() {
    let named = Sites::new(&settings(&["example.com"]));
    assert!(named.contains("example.com") && named.contains("Example.COM"));
    assert!(!named.contains("www.example.com") && !named.contains("com"));

    let mut config = settings(&["*"]);
    config.exclude = vec!["bank.example".to_string()];
    let all = Sites::new(&config);
    assert!(all.contains("example.com") && !all.contains("bank.example"));
    // Whoever can sign in at the login provider can get any token of the user.
    assert!(!all.contains("login.example.org") && !all.contains("example.org"));
    assert!(all.contains("gin.example.org") && all.contains("www.login.example.org"));

    config.sites.push("login.example.org".to_string());
    config.sites.push("bank.example".to_string());
    let sites = Sites::new(&config);
    assert!(sites.contains("login.example.org"));
    assert!(!sites.contains("bank.example"), "exclude wins");
}

#[test]
fn a_site_that_is_not_listed_leaves_no_trace() {
    let world = World::new();
    let mut pc = world.pc(0);
    pc.write(&passkey(1, LATER));
    pc.rename(1, "bob");
    pc.run(DAY);
    pc.delete(1);
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert!(!pc.state_text().contains(LATER));
}

// Changes through passless

#[test]
fn what_changes_is_sent_and_a_sign_in_is_not() {
    let world = World::new();
    let mut pc = world.synced(1);
    pc.sign_in(1);
    pc.run(DAY);
    assert!(world.log().is_empty());

    pc.rename(1, "bob");
    pc.run(MINUTE);
    assert_eq!(world.name(1).unwrap(), "bob");

    pc.delete(1);
    pc.run(MINUTE);
    assert!(world.copies().is_empty());
    assert!(pc.item(1).is_none());
    let methods: Vec<_> = world
        .log()
        .into_iter()
        .map(|(_, method, _)| method)
        .collect();
    assert_eq!(methods, ["PUT", "DELETE"]);
}

#[test]
fn a_restore_is_one_change() {
    let world = World::new();
    let mut pc = world.synced(1);
    let backup = passkey(1, LISTED);
    pc.rename(1, "bob");
    pc.run(MINUTE);
    world.log();
    pc.delete(1);
    pc.write(&backup);
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
    assert_eq!(world.name(1).unwrap(), "alice");
}

#[test]
fn a_deletion_after_a_lost_answer_deletes_the_copy() {
    let world = World::new();
    let mut pc = world.pc(0);
    world.server().mute = true;
    pc.write(&passkey(1, LISTED));
    pc.run(Duration::from_secs(4));
    assert_eq!(world.copies().len(), 1);
    assert!(pc.item(1).unwrap().digest.is_none());
    pc.delete(1);
    pc.take_events();
    pc.restart();
    world.server().mute = false;
    pc.run(MINUTE * 20);
    assert!(world.copies().is_empty());
    assert!(pc.item(1).is_none());
}

#[test]
fn a_change_taken_back_after_a_lost_answer_is_sent() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().mute = true;
    pc.rename(1, "bob");
    pc.run(Duration::from_secs(4));
    assert_eq!(world.name(1).unwrap(), "bob");
    pc.rename(1, "alice");
    pc.take_events();
    pc.restart();
    world.server().mute = false;
    pc.run(MINUTE * 20);
    assert_eq!(world.name(1).unwrap(), "alice");
}

#[test]
fn a_deletion_waits_for_the_server_as_long_as_it_takes() {
    let world = World::new();
    let mut pc = world.synced(2);
    world.server().down = true;
    pc.delete(1);
    pc.run(DAY);
    pc.restart();
    pc.run(DAY);
    assert!(world.log().is_empty());
    world.server().down = false;
    pc.run(MINUTE * 20);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
}

/// For example of another volume. Only the answer to a DELETE says that there is no copy.
#[test]
fn a_deletion_is_sent_although_the_list_lacks_the_copy() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().down = true;
    pc.delete(1);
    pc.run(MINUTE);
    pc.restart();
    {
        let mut server = world.server();
        (server.down, server.unlisted) = (false, [key(1)].into());
    }
    pc.run(MINUTE * 20);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
    assert_eq!(pc.item(1), None);

    // The same for a site that is taken off the list.
    let world = World::new();
    let mut pc = world.synced(3);
    pc.list(&[LISTED, LATER]);
    pc.write(&passkey(4, LATER));
    pc.run(MINUTE);
    world.log();
    pc.list(&[LISTED]);
    // It is marked by one comparison, and the next one is before the request.
    assert!(pc.run_until_crash(2, MINUTE));
    pc.restart();
    assert_eq!(pc.item(4).unwrap().mark, Some(Mark::Deleted));
    world.server().unlisted = [key(4)].into();
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(4))]);
}

/// The mark is older than the file: a crash during a restore, or a file from Git.
#[test]
fn a_passkey_that_is_back_is_not_deleted() {
    let world = World::new();
    let mut pc = world.synced(1);
    let file = pc.file(1, LISTED);
    let content = fs::read(&file).unwrap();
    pc.delete(1);
    pc.take_events();
    fs::write(&file, content).unwrap();
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
    assert_eq!(pc.status(1), Some(Status::Sent));
}

#[test]
fn a_refused_passkey_is_sent_again_after_a_change_or_a_restart() {
    let world = World::new();
    let mut pc = world.pc(0);
    let why = SyncError::DeletedInVault;
    world.server().refuse = Some(why);
    pc.write(&passkey(1, LISTED));
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Refused(why)));
    assert!(pc.state_text().contains("deleted_in_vault"));
    world.server().refuse = None;
    pc.run(DAY);
    assert!(world.log().is_empty());
    pc.rename(1, "bob");
    pc.run(MINUTE);
    assert_eq!(world.name(1).unwrap(), "bob");

    world.server().refuse = Some(why);
    pc.rename(1, "carol");
    pc.run(MINUTE);
    world.server().refuse = None;
    pc.restart();
    pc.run(MINUTE);
    assert_eq!(world.name(1).unwrap(), "carol");
}

#[test]
fn a_busy_server_is_asked_again() {
    use SyncError::{Busy, Clock, Expired, Unavailable};
    for why in [Busy, Clock, Expired, Unavailable] {
        let world = World::new();
        let mut pc = world.pc(0);
        world.server().refuse = Some(why);
        pc.write(&passkey(1, LISTED));
        pc.run(MINUTE);
        world.server().refuse = None;
        pc.run(MINUTE * 20);
        assert_eq!(world.copies().len(), 1);
        // The record is made anew for each try.
        assert!(world.server().sealed_at > CLOCK + 60);
    }
}

/// Such as one that an agent registered: it may have no second copy.
#[test]
fn a_copy_without_the_mark_of_the_sync_is_not_deleted() {
    let world = World::new();
    let mut pc = world.synced(4);
    world.server().unmarked = [1, 2, 3].map(key).into();
    // Deleted here after the server dropped the mark, and missing here.
    pc.delete(1);
    fs::remove_file(pc.file(2, LISTED)).unwrap();
    pc.run(DAY);
    pc.restart();
    pc.run(DAY);
    assert_eq!(world.copies().len(), 4);
    assert!(pc.held().is_empty());
    assert_eq!(pc.item(1), None);
    // The one that is here gets its mark back.
    assert_eq!(world.log(), [(0, "PUT", key(3))]);

    // Somebody else deletes the copy, and then the file comes back.
    let file = pc.file(3, LISTED);
    let aside = pc.home.join("aside");
    fs::rename(&file, &aside).unwrap();
    world.server().unmarked.insert(key(3));
    pc.run(DAY);
    world.server().copies.remove(&key(3));
    pc.run(DAY);
    fs::rename(&aside, &file).unwrap();
    pc.run(DAY);
    assert_eq!(pc.status(3), Some(Status::Gone));
    assert!(world.log().is_empty());
}

#[test]
fn a_passkey_without_an_answer_does_not_hold_up_the_others() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().stuck = Some(key(1));
    pc.rename(1, "bob");
    pc.write(&passkey(2, LISTED));
    pc.write(&passkey(3, LISTED));
    pc.run(MINUTE * 5);
    assert_eq!(world.copies().len(), 3);
}

/// The first request worked, but its answer was lost. So there is a copy, whatever the next one says.
#[test]
fn a_refusal_after_a_lost_answer_does_not_hide_the_copy() {
    let world = World::new();
    let mut pc = world.synced(3);
    world.server().mute = true;
    pc.write(&passkey(4, LISTED));
    pc.rename(1, "bob");
    pc.run(MINUTE);
    assert_eq!(world.copies().len(), 4);
    {
        let mut server = world.server();
        (server.mute, server.refuse) = (false, Some(SyncError::TooMany));
    }
    pc.run(DAY);
    assert!(matches!(pc.status(4), Some(Status::Refused(_))));
    assert!(matches!(pc.status(1), Some(Status::Refused(_))));
    world.server().refuse = None;
    world.log();

    // What the server confirmed before "bob" is not what it has.
    pc.rename(1, "alice");
    pc.run(MINUTE);
    assert_eq!(world.name(1).unwrap(), "alice");

    fs::remove_file(pc.file(4, LISTED)).unwrap();
    pc.run(DAY);
    assert_eq!(pc.status(4), Some(Status::Held));
}

#[test]
fn only_software_passkeys_are_sent() {
    let world = World::new();
    let mut pc = world.pc(0);
    let mut not_discoverable = passkey(1, LISTED);
    not_discoverable.discoverable = false;
    pc.write(&not_discoverable);
    pc.run(DAY);
    assert!(matches!(pc.status(1), Some(Status::Refused(_))));
    assert!(world.log().is_empty());
}

#[test]
fn a_file_that_holds_another_passkey_is_not_sent() {
    let world = World::new();
    let mut pc = world.synced(1);
    fs::copy(pc.file(1, LISTED), pc.file(2, LISTED)).unwrap();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(world.copies().len(), 1);
}

// Signature counters

#[test]
fn a_counter_that_is_ahead_of_the_clock_is_sent_once() {
    let world = World::new();
    let mut pc = world.synced(1);
    pc.change(1, |passkey| passkey.sign_count = CLOCK as u32 + 30);
    pc.run(MINUTE * 5);
    assert!(
        world.log().is_empty(),
        "that is no more than an inexact clock"
    );
    pc.change(1, |passkey| passkey.sign_count = CLOCK as u32 + 5000);
    pc.run(MINUTE * 5);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
}

#[test]
fn a_counter_ahead_of_the_clock_does_not_bring_a_deleted_copy_back() {
    let world = World::new();
    let mut pc = world.synced(3);
    world.server().copies.remove(&key(1));
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Gone));
    pc.change(1, |passkey| passkey.sign_count = CLOCK as u32 + 500_000);
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(pc.status(1), Some(Status::Gone));
}

// What others did: the table of the comparison

#[test]
fn a_new_user_without_a_store_directory_starts_empty() {
    let world = World::new();
    let mut pc = world.pc(0);
    fs::remove_dir_all(pc.dir()).unwrap();
    pc.restart();
    fs::remove_dir_all(pc.dir()).unwrap();
    pc.run(DAY);
    assert!(pc.engine.notices.is_empty(), "{:?}", pc.engine.notices);
    assert!(world.log().is_empty());
}

#[test]
fn passkeys_from_before_the_sync_are_sent() {
    let world = World::new();
    let mut pc = world.pc(0);
    pc.write(&passkey(1, LISTED));
    pc.write(&passkey(2, LATER));
    pc.restart();
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
}

#[test]
fn a_change_by_git_is_sent_and_an_equal_file_is_not() {
    let world = World::new();
    let mut pc = world.synced(1);
    let mut other = world.pc(1);
    other.pull(&pc);
    other.sign_in(1);
    pc.pull(&other);
    pc.run(DAY);
    assert!(world.log().is_empty());
    other.rename(1, "bob");
    pc.pull(&other);
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
    assert_eq!(world.name(1).unwrap(), "bob");
}

#[test]
fn a_deletion_on_one_machine_is_not_undone_by_another() {
    let world = World::new();
    let mut pc = world.synced(3);
    let mut other = world.pc(1);
    other.pull(&pc);
    other.run(MINUTE);
    world.log();
    pc.delete(1);
    pc.run(MINUTE);
    other.run(DAY);
    // Not by a restart, a newer file or a sign-in either.
    other.sign_in(1);
    other.restart();
    other.run(DAY);
    assert_eq!(other.status(1), Some(Status::Gone));
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
}

/// As on a disk that is not mounted: its directory is there and empty.
#[test]
fn a_deletion_elsewhere_is_not_undone_when_the_files_come_back() {
    for seen_before in [true, false] {
        let world = World::new();
        let mut pc = world.synced(3);
        world.server().copies.remove(&key(1));
        if seen_before {
            pc.run(DAY);
            assert_eq!(pc.status(1), Some(Status::Gone));
        }
        let aside = pc.home.join("aside");
        fs::rename(pc.dir(), &aside).unwrap();
        fs::create_dir(pc.dir()).unwrap();
        pc.run(DAY);
        assert_eq!(pc.status(1), Some(Status::Gone));
        assert_eq!(pc.held().len(), 2);
        fs::remove_dir(pc.dir()).unwrap();
        fs::rename(&aside, pc.dir()).unwrap();
        pc.run(DAY);
        assert!(world.log().is_empty());
        assert_eq!(pc.status(1), Some(Status::Gone));
        assert_eq!(pc.status(2), Some(Status::Sent));
    }
}

/// A change that was not sent before its file was missing is sent when it is back.
#[test]
fn a_change_is_not_forgotten_while_the_file_is_missing() {
    let world = World::new();
    let mut pc = world.synced(3);
    world.server().down = true;
    pc.rename(1, "bob");
    pc.run(MINUTE);
    let aside = pc.home.join("aside");
    fs::rename(pc.file(1, LISTED), &aside).unwrap();
    world.server().down = false;
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Held));
    fs::rename(&aside, pc.file(1, LISTED)).unwrap();
    pc.run(DAY);
    assert_eq!(world.name(1).unwrap(), "bob");
}

#[test]
fn a_passkey_that_is_missing_here_is_deleted_only_after_the_confirmation() {
    let world = World::new();
    let mut pc = world.synced(3);
    fs::remove_file(pc.file(1, LISTED)).unwrap();
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Held));
    assert_eq!(pc.engine.notices, [Notice::Held(1)], "told once");
    pc.restart();
    pc.run(DAY);
    assert!(world.log().is_empty());

    // Another one that is missing since the user was asked is not confirmed.
    fs::remove_file(pc.file(2, LISTED)).unwrap();
    pc.confirm(&BTreeSet::from([key(1)]));
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
    assert_eq!(pc.status(2), Some(Status::Held));
    assert_eq!(pc.status(1), None);
}

#[test]
fn a_change_by_git_that_takes_a_moment_asks_nothing() {
    let world = World::new();
    let mut pc = world.synced(3);
    let file = pc.file(1, LISTED);
    let aside = pc.home.join("aside");
    pc.restart();
    fs::rename(&file, &aside).unwrap();
    // Long enough for one comparison.
    pc.run(Duration::from_secs(5));
    assert_eq!(world.server().lists, 1);
    assert_eq!(pc.status(1), Some(Status::Sent));
    fs::rename(&aside, &file).unwrap();
    pc.run(DAY);
    assert!(pc.engine.notices.is_empty(), "{:?}", pc.engine.notices);
    assert!(world.log().is_empty());

    // Held, and back later.
    fs::rename(&file, &aside).unwrap();
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Held));
    fs::rename(&aside, &file).unwrap();
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Sent));
    assert!(world.log().is_empty());
}

#[test]
fn a_held_passkey_that_is_back_when_the_user_confirms_is_not_deleted() {
    let world = World::new();
    let mut pc = world.synced(3);
    let aside = pc.home.join("aside");
    fs::rename(pc.file(1, LISTED), &aside).unwrap();
    pc.run(DAY);
    let held = pc.held();
    assert_eq!(held.len(), 1);
    fs::rename(&aside, pc.file(1, LISTED)).unwrap();
    pc.confirm(&held);
    pc.run(DAY);
    assert_eq!(world.copies().len(), 3);
    assert!(world.log().iter().all(|(_, method, _)| *method == "PUT"));
}

#[test]
fn copies_that_are_unknown_here_are_left_alone() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().copies.insert(key(9), "carol".to_string());
    // Also after this machine lost its state, and with it the way to know its own copies.
    fs::remove_dir_all(&pc.home).unwrap();
    fs::remove_file(pc.file(1, LISTED)).unwrap();
    pc.restart();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(world.copies().len(), 2);
}

// The guards

#[test]
fn nothing_is_compared_or_deleted_while_the_store_cannot_be_read() {
    let world = World::new();
    let mut pc = world.synced(3);
    pc.delete(1);
    pc.take_events();
    // A site that cannot be read looks like one without passkeys to who ignores errors.
    let (site, aside) = (pc.dir().join(LISTED), pc.home.join("aside"));
    fs::rename(&site, &aside).unwrap();
    std::os::unix::fs::symlink(&site, &site).unwrap();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(pc.status(2), Some(Status::Sent));
    assert_eq!(pc.engine.notices, [Notice::StoreUnreadable], "told once");

    fs::remove_file(&site).unwrap();
    fs::rename(&aside, &site).unwrap();
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
}

#[test]
fn a_store_directory_that_is_gone_is_not_an_empty_store() {
    let world = World::new();
    let mut pc = world.synced(3);
    pc.delete(1);
    pc.take_events();
    fs::remove_dir_all(pc.dir()).unwrap();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert!(pc.held().is_empty());
    assert_eq!(pc.engine.notices, [Notice::StoreUnreadable]);
}

#[test]
fn an_empty_store_directory_deletes_nothing() {
    let world = World::new();
    let mut pc = world.synced(3);
    fs::remove_dir_all(pc.dir()).unwrap();
    fs::create_dir(pc.dir()).unwrap();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(pc.held().len(), 3);
}

#[test]
fn another_store_has_no_records_of_this_one() {
    let world = World::new();
    let pc = world.synced(3);
    let mut moved = world.pc(1);
    moved.home = pc.home.clone();
    moved.restart();
    moved.run(DAY);
    assert!(world.log().is_empty());
    assert!(moved.engine.state.items.is_empty());

    let local = |path: &str| BackendConfig::Local {
        path: path.to_string(),
    };
    let pass = BackendConfig::Pass {
        store_path: "/store".to_string(),
        path: String::new(),
        gpg_backend: "gnupg-bin".to_string(),
    };
    let home = Path::new("/state");
    assert_eq!(
        state_dir(home, &local("/store")),
        state_dir(home, &local("/store/"))
    );
    assert_ne!(
        state_dir(home, &local("/store")),
        state_dir(home, &local("/other"))
    );
    assert_ne!(state_dir(home, &local("/store")), state_dir(home, &pass));
}

#[test]
fn a_server_without_most_copies_stops_the_sync() {
    let world = World::new();
    let mut pc = world.synced(5);
    let copies = std::mem::take(&mut world.server().copies);
    pc.run(DAY);
    assert_eq!(pc.engine.notices, [Notice::Lost(5)], "told once");
    // Nothing at all is sent, and nothing is taken for deleted elsewhere.
    pc.write(&passkey(6, LISTED));
    pc.delete(5);
    pc.take_events();
    pc.restart();
    pc.run(DAY);
    assert!(world.log().is_empty());
    assert_eq!(pc.status(1), Some(Status::Sent));

    // The right volume is back.
    world.server().copies = copies;
    pc.run(DAY);
    assert!(pc.engine.state.lost.is_empty());
    assert_eq!(world.copies(), [1, 2, 3, 4, 6].map(key).into());
}

#[test]
fn a_site_off_the_list_is_withdrawn_and_sent_again_when_it_is_back() {
    let world = World::new();
    let mut pc = world.pc(0);
    pc.list(&[LISTED, LATER]);
    for id in 1..=3 {
        pc.write(&passkey(id, LISTED));
    }
    pc.write(&passkey(4, LATER));
    pc.run(MINUTE);
    world.log();

    pc.list(&[LISTED]);
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(4))]);
    assert_eq!(pc.status(4), Some(Status::Withdrawn));
    // Another machine with another list has it: no quarrel.
    world.server().copies.insert(key(4), "alice".to_string());
    pc.run(DAY);
    assert!(world.log().is_empty());
    world.server().copies.remove(&key(4));

    pc.list(&[LISTED, LATER]);
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "PUT", key(4))]);
}

#[test]
fn a_list_that_would_withdraw_most_copies_needs_the_confirmation() {
    let world = World::new();
    let mut pc = world.synced(3);
    pc.list(&[LATER]);
    pc.run(DAY);
    pc.restart();
    pc.run(DAY);
    assert!(world.log().is_empty());
    let held = pc.held();
    assert_eq!(held.len(), 3);

    // It was a mistake.
    pc.list(&[LISTED]);
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Sent));
    assert!(world.log().is_empty());

    pc.list(&[LATER]);
    pc.run(DAY);
    pc.confirm(&held);
    pc.run(DAY);
    assert!(world.copies().is_empty());
    assert_eq!(pc.status(1), Some(Status::Withdrawn));
}

// Crashes

/// Stop passless after each step of `change`, start it again, and look at what is left.
fn crash_at_each_step(change: impl Fn(&Pc), check: impl Fn(&World, &mut Pc, u32)) {
    for events_are_lost in [true, false] {
        for steps in 0.. {
            let world = World::new();
            let mut pc = world.synced(4);
            change(&pc);
            let crashed = !events_are_lost && pc.run_until_crash(steps, MINUTE);
            pc.restart();
            pc.run(DAY);
            check(&world, &mut pc, steps);
            if !crashed {
                assert!(events_are_lost || steps >= 4, "only {steps} steps");
                break;
            }
        }
    }
}

#[test]
fn a_crash_while_a_change_is_sent_loses_nothing() {
    let change = |pc: &Pc| {
        pc.rename(1, "bob");
        pc.write(&passkey(5, LISTED));
    };
    crash_at_each_step(change, |world, pc, steps| {
        assert_eq!(world.copies().len(), 5, "step {steps}");
        assert_eq!(world.name(1).unwrap(), "bob", "step {steps}");
        assert_eq!(pc.status(5), Some(Status::Sent), "step {steps}");
        assert!(world.log().iter().all(|(_, method, _)| *method == "PUT"));
    });
}

#[test]
fn a_crash_while_a_deletion_is_sent_deletes_that_one_or_asks() {
    crash_at_each_step(
        |pc| pc.delete(1),
        |world, pc, steps| {
            if pc.status(1) == Some(Status::Held) {
                let held = pc.held();
                pc.confirm(&held);
                pc.run(DAY);
            }
            assert_eq!(world.copies(), [2, 3, 4].map(key).into(), "step {steps}");
            assert_eq!(pc.status(1), None, "step {steps}");
        },
    );
}

#[test]
fn a_crash_during_a_restore_deletes_nothing() {
    let change = |pc: &Pc| {
        pc.delete(1);
        pc.write(&passkey(1, LISTED));
    };
    crash_at_each_step(change, |world, pc, steps| {
        assert_eq!(world.copies().len(), 4, "step {steps}");
        assert_eq!(pc.status(1), Some(Status::Sent), "step {steps}");
        let log = world.log();
        assert!(log.iter().all(|(_, method, _)| *method == "PUT"), "{log:?}");
    });
}

// The state on disk

#[test]
fn the_state_is_private_and_names_no_account_or_key() {
    let world = World::new();
    let mut pc = world.synced(2);
    pc.rename(1, "bob");
    pc.run(MINUTE);
    pc.delete(2);
    pc.take_events();
    let dir = state_dir(&pc.home, &pc.backend);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("items.json")), 0o600);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    let text = pc.state_text();
    assert!(text.contains(LISTED) && text.contains(&key(1)));
    // The user ID is `[9; 16]` and the key `[7; 32]`, in any of the usual notations. Shorter parts of
    // them can be in a digest or a stamp by chance.
    let (user_hex, key_hex) = (hex::encode([9; 8]), hex::encode([7; 8]));
    let secrets = [
        "alice",
        "bob",
        "CQkJ",
        user_hex.as_str(),
        "9,9,",
        "BwcH",
        key_hex.as_str(),
        "7,7,",
    ];
    let compact: String = text.split_whitespace().collect();
    for secret in secrets {
        assert!(!compact.contains(secret), "{secret} in {text}");
    }
}

#[test]
fn a_damaged_state_is_not_an_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync");
    let (file, state) = StateFile::open(path.clone()).unwrap();
    assert_eq!(state, State::default());
    file.save(&state).unwrap();
    let text = fs::read_to_string(path.join("items.json")).unwrap();
    for damaged in [
        text.replace(": 1", ": 2"),
        text[..text.len() - 2].to_string(),
    ] {
        assert_ne!(damaged, text);
        fs::write(path.join("items.json"), damaged).unwrap();
        assert!(StateFile::open(path.clone()).is_err());
    }
}

#[test]
fn nothing_is_requested_that_is_not_on_disk() {
    let world = World::new();
    let mut pc = world.synced(2);
    let (dir, aside) = (state_dir(&pc.home, &pc.backend), pc.home.join("aside"));
    fs::rename(&dir, &aside).unwrap();
    pc.rename(1, "bob");
    pc.delete(2);
    pc.run(MINUTE * 5);
    assert!(world.log().is_empty());
    fs::rename(&aside, &dir).unwrap();
    pc.run(MINUTE * 20);
    assert_eq!(world.log().len(), 2);
}

// The user never waits, and the store works as before

pub(super) fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Tells when it is asked, and never answers.
struct Hanging(Sender<()>, Receiver<()>);

impl Hanging {
    fn hang<T>(&self) -> Result<T, SyncError> {
        let _ = self.0.send(());
        let _ = self.1.recv();
        Err(SyncError::Unavailable)
    }
}

impl Remote for Hanging {
    fn list(&mut self) -> Result<BTreeMap<String, bool>, SyncError> {
        self.hang()
    }

    fn put(&mut self, _id: &str, _record: SyncRecordV1) -> Result<(), SyncError> {
        self.hang()
    }

    fn delete(&mut self, _id: &str, _rp_id: &str) -> Result<(), SyncError> {
        self.hang()
    }
}

#[test]
fn nobody_waits_for_a_server_that_hangs() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let backend = BackendConfig::Local {
        path: store.to_str().unwrap().to_string(),
    };
    let inner = Box::new(LocalStorageAdapter::new(store).unwrap());
    let (asked, is_asked) = channel();
    let (answer, answers) = channel();
    let remote = Box::new(Hanging(asked, answers));
    let config = settings(&[LISTED]);
    let (store, sync_dir) = share_with(inner, &config, &backend, Some(dir.path()), remote);
    assert!(sync_dir.is_some());
    let write = |id| {
        let passkey = passkey(id, LISTED);
        lock_shared_storage(&store)
            .write(credential_ref(&passkey))
            .unwrap();
    };
    write(1);
    is_asked.recv_timeout(Duration::from_secs(20)).unwrap();

    let start = Instant::now();
    write(2);
    let mut open = lock_shared_storage(&store);
    open.read(&[1; 4]).unwrap();
    open.read_first(CredentialFilter::None).unwrap();
    open.delete(&[1; 4]).unwrap();
    drop(open);
    // It is the time of the store itself.
    assert!(start.elapsed() < Duration::from_secs(5));
    // The thread does not keep the store open.
    assert_eq!(Arc::strong_count(&store), 1);
    drop(answer);
}

/// Both ways to start the daemon open the store with this function.
#[test]
fn the_store_of_both_start_paths_tells_the_sync() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("state");
    let backend = BackendConfig::Local {
        path: dir.path().join("store").to_str().unwrap().to_string(),
    };
    let mut config = AppConfig::default();
    let open = |config: &AppConfig| crate::open_human_store(&backend, config, true, Some(&home));

    let store = open(&config).unwrap();
    let passkey = passkey(1, LISTED);
    let mut storage = lock_shared_storage(&store.storage);
    storage.write(credential_ref(&passkey)).unwrap();
    drop(storage);
    assert!(store.sync_dir.is_none() && !home.exists(), "off by default");
    drop(store);

    config.sync = Some(settings(&[LISTED]));
    let store = open(&config).unwrap();
    let items = store.sync_dir.unwrap().join("items.json");
    let mut storage = lock_shared_storage(&store.storage);
    storage.write(credential_ref(&passkey)).unwrap();
    drop(storage);
    wait_for("mark", || {
        fs::read_to_string(&items).is_ok_and(|text| text.contains("changed"))
    });
    lock_shared_storage(&store.storage).delete(&[1; 4]).unwrap();
    wait_for("mark of the deletion", || {
        fs::read_to_string(&items).is_ok_and(|text| text.contains("deleted"))
    });
}

#[test]
fn a_store_works_without_a_sync_that_cannot_start() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let backend = BackendConfig::Local {
        path: store.to_str().unwrap().to_string(),
    };
    let state = state_dir(dir.path(), &backend);
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("items.json"), "{").unwrap();
    for home in [Some(dir.path()), None] {
        let inner = Box::new(LocalStorageAdapter::new(store.clone()).unwrap());
        let (store, sync_dir) = share(inner, &settings(&[LISTED]), &backend, home);
        assert!(sync_dir.is_none());
        let passkey = passkey(1, LISTED);
        lock_shared_storage(&store)
            .write(credential_ref(&passkey))
            .unwrap();
    }
}

// `pass`

/// A `gpg` that "encrypts" by copying. `locked` beside it stands for an agent that would ask.
const FAKE_GPG: &str = r#"#!/bin/sh
here=$(dirname "$0")
echo "$*" >> "$here/asked"
output=
decrypt=
for argument; do
    case "$previous" in --output|-o) output=$argument;; esac
    case "$argument" in
        --list-packets) cat > /dev/null
            echo ':pubkey enc packet: version 3, algo 1, keyid AAAAAAAAAAAAAAAA'; exit;;
        --list-secret-keys)
            serial=+
            [ ! -e "$here/card" ] || serial=D27600
            echo "ssb:u:2048:1:AAAAAAAAAAAAAAAA:1:2:::::e:::$serial::"; exit;;
        --decrypt) decrypt=1;;
    esac
    previous=$argument
done
if [ -n "$decrypt" ]; then
    [ ! -e "$here/locked" ] || exit 2
    cat
    echo '[GNUPG:] DECRYPTION_OKAY' >&2
elif [ -n "$output" ]; then cat > "$output"
else cat
fi
"#;

#[test]
fn a_locked_password_store_is_synced_from_memory_or_after_the_next_sign_in() {
    use crate::storage::pass::sync::test_support::{in_isolated_git_process, store_with_remote};
    use crate::storage::{PassStorageAdapter, pass::GpgBackend};

    if !in_isolated_git_process(
        "sync::tests::a_locked_password_store_is_synced_from_memory_or_after_the_next_sign_in",
    ) {
        return;
    }
    let world = World::new();
    let root = world.root.path();
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("gpg"), FAKE_GPG).unwrap();
    fs::set_permissions(bin.join("gpg"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    // SAFETY: this process runs only this test.
    unsafe { std::env::set_var("PATH", format!("{}:{path}", bin.display())) };
    let asked = || fs::read_to_string(bin.join("asked")).unwrap_or_default();

    let (store_path, _) = store_with_remote(root);
    let backend = BackendConfig::Pass {
        store_path: store_path.to_str().unwrap().to_string(),
        path: "fido2".to_string(),
        gpg_backend: "gnupg-bin".to_string(),
    };
    let store = store_path.clone();
    let open = Box::new(move || {
        let adapter = PassStorageAdapter::new_with_availability(
            store.clone(),
            "fido2".into(),
            GpgBackend::GnupgBin,
            true,
            true,
            false,
            "standard".parse().unwrap(),
        );
        Box::new(adapter.unwrap()) as Box<dyn CredentialStorage>
    });
    let link = Link {
        server: world.server.clone(),
        pc: 0,
    };
    let mut pc = Pc::with_store(root, backend, open, link);
    fs::write(bin.join("locked"), "").unwrap();
    let fetched = store_path.join(".git/FETCH_HEAD");

    // A registration only encrypts. It is sent from memory, and nothing stays in the store's cache.
    pc.write(&passkey(1, LISTED));
    pc.write(&passkey(2, LATER));
    assert!(
        lock_shared_storage(&pc.store)
            .take_written(&[2; 4])
            .is_none(),
        "not listed"
    );
    pc.take_events();
    assert!(
        lock_shared_storage(&pc.store)
            .take_written(&[1; 4])
            .is_none()
    );
    assert_eq!(pc.engine.written.len(), 1);
    let _ = fs::remove_file(&fetched);
    pc.run(MINUTE);
    assert!(pc.engine.written.is_empty());
    assert_eq!(world.copies(), [key(1)].into());
    assert!(!asked().contains("--decrypt"), "{}", asked());

    // With the server down it is not kept in memory, and later it cannot be read.
    world.server().down = true;
    pc.write(&passkey(3, LISTED));
    pc.run(MINUTE);
    assert!(pc.engine.written.is_empty());
    world.server().down = false;
    pc.run(DAY);
    assert_eq!(world.copies().len(), 1);
    assert_eq!(pc.status(3), Some(Status::Waiting));
    for line in asked().lines().filter(|line| line.contains("--decrypt")) {
        assert!(line.contains("--batch --pinentry-mode error"), "{line}");
    }

    // The user unlocks the key with a sign-in without an allow list.
    fs::remove_file(bin.join("locked")).unwrap();
    let filter = CredentialFilter::ByRp(LISTED.to_string());
    lock_shared_storage(&pc.store).read_first(filter).unwrap();
    let _ = fs::remove_file(&fetched);
    pc.run(MINUTE);
    assert_eq!(world.copies(), [1, 3].map(key).into());

    // The files were read many times, without a pull.
    pc.run(DAY);
    assert!(!fetched.exists());

    // Nothing works without the card, so a sign-in is no reason to try again.
    fs::write(bin.join("card"), "").unwrap();
    world.server().down = true;
    pc.rename(3, "bob");
    pc.run(MINUTE);
    world.server().down = false;
    pc.run(MINUTE * 20);
    let before = asked()
        .lines()
        .filter(|line| line.contains("--list-packets"))
        .count();
    assert!(before > 0);
    for _ in 0..5 {
        lock_shared_storage(&pc.store).read(&[1; 4]).unwrap();
        pc.run(MINUTE);
    }
    let after = asked()
        .lines()
        .filter(|line| line.contains("--list-packets"))
        .count();
    assert_eq!(after, before);
    fs::remove_file(bin.join("card")).unwrap();
    pc.run(DAY);
    assert_eq!(world.name(3).unwrap(), "bob");

    // Closed: neither compared nor deleted, and no notice.
    let coffin = store_path.join(".coffin");
    pc.delete(1);
    pc.take_events();
    let _ = fs::remove_file(&fetched);
    world.log();
    fs::rename(store_path.join(".gpg-id"), root.join("gpg-id")).unwrap();
    fs::rename(store_path.join("fido2"), root.join("fido2")).unwrap();
    pc.run(DAY);
    assert!(!coffin.exists() && !fetched.exists());
    assert!(world.log().is_empty());
    assert!(pc.engine.notices.is_empty(), "{:?}", pc.engine.notices);
    fs::rename(root.join("gpg-id"), store_path.join(".gpg-id")).unwrap();
    fs::rename(root.join("fido2"), store_path.join("fido2")).unwrap();
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
}

// Everything together

/// What a user may do on two machines, with Git, crashes, outages and mistakes in between.
#[test]
fn no_copy_is_deleted_without_the_user_or_comes_back() {
    for seed in 0..20 {
        random_life(seed);
    }
}

fn random_life(seed: u64) {
    let mut random = StdRng::seed_from_u64(seed);
    let world = World::new();
    let mut pcs = [world.pc(0), world.pc(1)];
    // By machine: what may be deleted, and what must not be sent.
    let mut may_delete = [BTreeSet::new(), BTreeSet::new()];
    let mut stays_deleted: [BTreeSet<String>; 2] = Default::default();
    // What was written since the sync looked. After a crash it does not know, and a deletion before that
    // is the last that it heard of the user.
    let mut written: [BTreeSet<String>; 2] = Default::default();
    let mut story = Vec::new();

    for step in 0..40 {
        let me = random.gen_range(0..2);
        let id: u8 = random.gen_range(1..8);
        let site = if id < 6 { LISTED } else { LATER };
        let here = pcs[me].file(id, site).exists();
        let action = random.gen_range(0..17);
        story.push((me, id, action));
        let pc = &mut pcs[me];
        let mut stopped = false;
        match action {
            0..=3 if !here => {
                pc.write(&passkey(id, site));
                written[me].insert(key(id));
                stays_deleted[me].remove(&key(id));
            }
            0 | 1 if here => {
                pc.rename(id, &format!("name{step}"));
                written[me].insert(key(id));
                stays_deleted[me].remove(&key(id));
            }
            2 if here => pc.sign_in(id),
            3 | 4 if here => {
                pc.delete(id);
                written[me].remove(&key(id));
                may_delete[me].insert(key(id));
                // If the file comes back after that, it is sent.
                stays_deleted[me].remove(&key(id));
            }
            5 if here => {
                fs::remove_file(pc.file(id, site)).unwrap();
                stopped = true;
            }
            6 | 7 => {
                let from = pcs[1 - me].dir();
                copy_store(&from, &pcs[me].dir());
                stopped = true;
            }
            8 => stopped = true,
            9 => {
                pc.run_until_crash(random.gen_range(0..6), MINUTE);
                check(&world, &pcs, &may_delete, &mut stays_deleted, seed, &story);
                stopped = true;
            }
            10 => world.server().down = true,
            11 => world.server().mute = true,
            12 => {
                let mut server = world.server();
                (server.down, server.mute) = (false, false);
            }
            13 => {
                let held = pc.held();
                may_delete[me].extend(held.iter().cloned());
                pc.confirm(&held);
            }
            14 => {
                let lost = pc.engine.state.lost.clone();
                pc.confirm(&lost);
            }
            15 => {
                let sites: &[&str] = if random.r#gen() {
                    &[LISTED]
                } else {
                    &[LISTED, LATER]
                };
                pc.config = settings(sites);
                stopped = true;
            }
            // An older version at the server writes it and drops the mark.
            16 => {
                let mut server = world.server();
                if server.copies.contains_key(&key(id)) {
                    server.unmarked.insert(key(id));
                }
            }
            _ => {}
        }
        let is_marked = |pc: &Pc, id: &String| {
            pc.engine.state.items.get(id).and_then(|i| i.mark) == Some(Mark::Deleted)
        };
        if stopped {
            // The events that were not taken are lost.
            pcs[me].restart();
            written[me].clear();
            may_delete[me].retain(|id| is_marked(&pcs[me], id));
        }
        // A machine is often off.
        for pc in 0..2 {
            if random.gen_range(0..3) > 0 {
                let time = [Duration::from_secs(3), MINUTE, DAY][random.gen_range(0..3)];
                pcs[pc].run(time);
                may_delete[pc].retain(|id| !written[pc].contains(id));
                written[pc].clear();
                check(&world, &pcs, &may_delete, &mut stays_deleted, seed, &story);
                may_delete[pc].retain(|id| is_marked(&pcs[pc], id));
            }
        }
    }

    // In the end every passkey is where its record says.
    {
        let mut server = world.server();
        (server.down, server.mute) = (false, false);
    }
    for _ in 0..2 {
        for pc in 0..2 {
            pcs[pc].run(DAY);
            check(&world, &pcs, &may_delete, &mut stays_deleted, seed, &story);
        }
    }
    for pc in pcs.iter().filter(|pc| pc.engine.state.lost.is_empty()) {
        for (id, item) in &pc.engine.state.items {
            let copied = world.copies().contains(id);
            match item.status {
                Status::Sent | Status::Held => assert!(copied, "{id} {item:?} {seed} {story:?}"),
                Status::Gone => {
                    let id = decode_id(id).unwrap()[0];
                    let known =
                        pc.file(id, &item.rp).exists() && pc.config.sites.contains(&item.rp);
                    assert!(!copied || !known, "{id} {item:?} {seed} {story:?}");
                }
                Status::Withdrawn => {}
                _ => panic!("{id} {item:?} {seed} {story:?}"),
            }
        }
    }
}

fn check(
    world: &World,
    pcs: &[Pc; 2],
    may_delete: &[BTreeSet<String>; 2],
    stays_deleted: &mut [BTreeSet<String>; 2],
    seed: u64,
    story: &[(usize, u8, i32)],
) {
    for (pc, method, id) in world.log() {
        if method == "PUT" {
            assert!(
                !stays_deleted[pc].contains(&id),
                "{pc} {id} came back: {seed} {story:?}"
            );
            for ids in stays_deleted.iter_mut() {
                ids.remove(&id);
            }
            continue;
        }
        let later = [6, 7].map(key).contains(&id);
        let withdrawn = later && !pcs[pc].config.sites.contains(&LATER.to_string());
        let number = decode_id(&id).unwrap()[0];
        let is_here = pcs[pc]
            .file(number, if later { LATER } else { LISTED })
            .exists();
        let confirmed = may_delete[pc].contains(&id) && !is_here;
        assert!(
            confirmed || withdrawn,
            "{pc} deleted {id}: {seed} {story:?}"
        );
        // The other machine has seen its copy at the server, so it knows that somebody deleted it.
        let other = &pcs[1 - pc].engine.state.items;
        let seen =
            |item: &Item| item.mark.is_none() && matches!(item.status, Status::Sent | Status::Gone);
        if other.get(&id).is_some_and(seen) {
            stays_deleted[1 - pc].insert(id);
        }
    }
}
