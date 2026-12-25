use super::files::{Action, Confirmed, Endpoints, Files, Pins, Request, Secret, Token};
use super::observe::Event;
use super::page::{Desk, Desktop};
use super::remote::{Failure, Notice, Page, Stop};
use super::state::{Destination, Item, Mark, State, Status, question};
use super::*;

use crate::notification::NotificationResult;
use crate::storage::local::LocalStorageAdapter;
use crate::storage::local::tests::credential;
use crate::storage::{CredentialFilter, credential_ref};

use passless_core::AppConfig;
use passless_core::sync::record::SyncRecordV1;
use passless_core::sync::{PublicKey, SyncError, decode_id, encode_id};

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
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
    /// Nothing answers a sending, and the copy is stored later: a gateway goes on after the connection broke,
    /// and another one gets the next request.
    late: bool,
    /// The copies that are still to be stored, with their names.
    on_the_way: Vec<(String, String)>,
    refuse: Option<SyncError>,
    /// Answers nothing but this.
    stop: Option<Stop>,
    /// The answer to the check of the server, with the first page of its list.
    list_stop: Option<Stop>,
    /// The method that Vault does not allow.
    forbids: Option<&'static str>,
    /// How long each answer takes.
    slow: Duration,
    /// Copies that did not come through the sync, for example of an agent.
    unmarked: BTreeSet<String>,
    /// The time that it saw last in a record.
    sealed_at: u64,
    /// How many copies fit on a page, if not 64.
    page: Option<usize>,
    /// The page after this ID gets no answer.
    page_fails: Option<String>,
    /// How many requests the gateway counted.
    requests: u32,
    /// How often it was asked for its list since [`World::log`].
    lists: u32,
    /// The passkey that it never answers for.
    stuck: Option<String>,
    /// Copies that its list lacks.
    unlisted: BTreeSet<String>,
    /// Why the provider does not end a login.
    not_ended: Option<String>,
}

/// The server as one machine reaches it.
#[derive(Clone)]
struct Link {
    server: Arc<Mutex<Server>>,
    pc: usize,
    pins: Arc<Mutex<Option<Box<Pins>>>>,
    /// [`Self::pins`] as the thread knows them.
    known: Option<Box<Pins>>,
}

pub(super) fn pins() -> Pins {
    let config = settings(&[]);
    Pins {
        server: config.server,
        issuer: config.issuer,
        client_id: config.client_id,
        store: "profile:alice".to_string(),
        key: PublicKey {
            id: "1".to_string(),
            public: String::new(),
        },
        endpoints: Endpoints {
            authorization: "https://login.example.org/authorize".to_string(),
            token: "https://login.example.org/token".to_string(),
            revocation: None,
            userinfo: None,
        },
    }
}

impl Link {
    fn new(server: &Arc<Mutex<Server>>, pc: usize) -> Self {
        let pins = Some(Box::new(pins()));
        Self {
            server: server.clone(),
            pc,
            known: pins.clone(),
            pins: Arc::new(Mutex::new(pins)),
        }
    }

    fn change(
        &mut self,
        method: &'static str,
        id: &str,
        apply: impl FnOnce(&mut Server),
    ) -> Result<(), Failure> {
        crash_point();
        let mut server = self.server.lock().unwrap();
        server.requests += 1;
        if server.down || server.stuck.as_deref() == Some(id) {
            return Err(Failure::Later(None));
        }
        if let Some(why) = &server.stop {
            return Err(Failure::Stopped(why.clone()));
        }
        if server.forbids == Some(method) {
            return Err(Failure::Stopped(Stop::Unauthorized));
        }
        if let Some(why) = server.refuse {
            return Err(Failure::Refused(why));
        }
        apply(&mut server);
        server.log.push((self.pc, method, id.to_string()));
        let mute = server.mute;
        drop(server);
        crash_point();
        if mute {
            return Err(Failure::Later(None));
        }
        Ok(())
    }
}

impl Remote for Link {
    fn list(&mut self, after: Option<&str>) -> Result<Page, Failure> {
        let mut server = self.server.lock().unwrap();
        // The first page comes with the information about the server.
        let requests = 1 + u32::from(after.is_none());
        server.lists += requests - 1;
        server.requests += requests;
        std::thread::sleep(server.slow);
        if server.down || server.mute {
            return Err(Failure::Later(None));
        }
        if let Some(why) = &server.stop {
            return Err(Failure::Stopped(why.clone()));
        }
        if let Some(why) = server.list_stop.as_ref().filter(|_| after.is_none()) {
            return Err(Failure::Stopped(why.clone()));
        }
        if server.page_fails.is_some() && after.map(str::to_string) == server.page_fails {
            return Err(Failure::Later(Some(MINUTE)));
        }
        let is_listed = |id: &&String| {
            !server.unlisted.contains(*id) && after.is_none_or(|after| id.as_str() > after)
        };
        let listed: Vec<_> = server.copies.keys().filter(is_listed).collect();
        let size = server.page.unwrap_or(64);
        let next = listed.get(size - 1).filter(|_| listed.len() > size);
        let copies = listed.iter().take(size);
        let copies = copies.map(|id| (id.to_string(), !server.unmarked.contains(*id)));
        Ok(Page {
            copies: copies.collect(),
            next: next.map(|id| id.to_string()),
            ahead: after.is_none().then_some(0),
        })
    }

    fn put(&mut self, id: &str, record: SyncRecordV1) -> Result<(), Failure> {
        let sealed_at = record.sealed_at();
        let name = record.into_credential(decode_id(id).unwrap()).user.name;
        {
            let mut server = self.server.lock().unwrap();
            if server.late {
                std::thread::sleep(server.slow);
                let copy = (id.to_string(), name.unwrap());
                server.on_the_way.push(copy);
                return Err(Failure::Later(None));
            }
        }
        self.change("PUT", id, |server| {
            server.sealed_at = sealed_at;
            server.unmarked.remove(id);
            server.copies.insert(id.to_string(), name.unwrap());
        })
    }

    fn delete(&mut self, id: &str, _rp_id: &str) -> Result<(), Failure> {
        {
            let server = self.server.lock().unwrap();
            if !server.down && server.unmarked.contains(id) {
                return Err(Failure::Refused(SyncError::NotSynced));
            }
        }
        self.change("DELETE", id, |server| {
            server.copies.remove(id);
        })
    }

    fn pinned(&self) -> Option<&Pins> {
        self.known.as_deref()
    }

    fn reload(&mut self) -> bool {
        let known = self.pins.lock().unwrap().clone();
        std::mem::replace(&mut self.known, known) != self.known
    }

    fn log_out(&mut self) -> Result<Option<String>, String> {
        *self.pins.lock().unwrap() = None;
        self.known = None;
        Ok(self.server.lock().unwrap().not_ended.clone())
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
        let link = Link::new(server, pc);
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
        let start = || Self::open_engine(backend, open, home, config, link);
        let mut started = start();
        // The user has accepted where the passkeys go before this start.
        if let Some(to) = started.2.question().cloned() {
            started.2.allow(to, Instant::now());
            drop(started);
            started = start();
        }
        started.2.notices.clear();
        started
    }

    fn open_engine(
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
        let config = config.clone();
        let mut engine = Engine::new(
            config,
            sites,
            reader,
            take,
            Box::new(link.clone()),
            file,
            state,
        );
        let _ = engine.scan();
        (store, events, engine)
    }

    /// Stop at once, and start again. Events that the thread did not take are lost.
    fn restart(&mut self) {
        let (backend, open, home) = (&self.backend, &self.open, &self.home);
        // The engine starts with the real clock, which is behind the one of the test.
        let behind = self.now.saturating_duration_since(Instant::now());
        (self.store, self.events, self.engine) =
            Self::start(backend, open, home, &self.config, &self.link);
        for until in self.engine.late.values_mut() {
            *until += behind;
        }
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

    fn confirm(&mut self, ids: &BTreeSet<String>) {
        // The user says yes to all that they are shown.
        let (lost, held) = ids
            .iter()
            .cloned()
            .partition(|id| self.engine.state.lost.contains(id));
        self.engine.confirm(&Confirmed { lost, held }, self.now);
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
        pc.run(MINUTE.max(Duration::from_secs(2) * u32::from(count)));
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

    /// The copies that were on the way are stored now.
    fn arrive(&self) {
        let mut server = self.server();
        let copies = std::mem::take(&mut server.on_the_way);
        assert!(!copies.is_empty());
        server.copies.extend(copies);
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

/// A sending that found no answer can still arrive, after the deletion that followed it.
#[test]
fn a_copy_that_arrives_after_its_deletion_is_deleted_too() {
    #[derive(Debug, PartialEq)]
    enum Between {
        Nothing,
        RestartBeforeDeletion,
        Restart,
        /// The next sending worked.
        Sent,
        RestartAfterDeletion,
    }
    use Between::*;
    for between in [
        Nothing,
        RestartBeforeDeletion,
        Restart,
        Sent,
        RestartAfterDeletion,
    ] {
        let world = World::new();
        let mut pc = world.pc(0);
        world.server().late = true;
        pc.write(&passkey(1, LISTED));
        pc.run(Duration::from_secs(4));
        assert_eq!(world.server().on_the_way.len(), 1);
        world.server().late = false;
        if between == Sent {
            pc.run(Duration::from_secs(10));
            assert_eq!(world.log(), [(0, "PUT", key(1))]);
        }
        if between == RestartBeforeDeletion {
            pc.restart();
        }
        pc.delete(1);
        pc.take_events();
        if between == Restart {
            pc.restart();
        }
        pc.run(Duration::from_secs(10));
        // It does not wait for that.
        assert_eq!(world.log(), [(0, "DELETE", key(1))], "{between:?}");
        world.arrive();
        if between == RestartAfterDeletion {
            pc.restart();
        }
        pc.run(engine::LATE_COPY + Duration::from_secs(5));
        assert!(world.copies().is_empty(), "{between:?}");
        assert!(pc.item(1).is_none());
        assert!(pc.engine.notices.is_empty(), "{:?}", pc.engine.notices);
        world.log();
        pc.run(DAY);
        assert!(world.log().is_empty(), "it is over");
    }
}

#[test]
fn a_slow_sending_can_be_late_for_longer() {
    let world = World::new();
    let mut pc = world.pc(0);
    let slow = Duration::from_millis(60);
    {
        let mut server = world.server();
        (server.late, server.slow) = (true, slow);
    }
    pc.write(&passkey(1, LISTED));
    pc.take_events();
    for _ in 0..50 {
        pc.now = pc.engine.due(pc.now).max(pc.now);
        pc.engine.work(pc.now, CLOCK);
        if !pc.engine.late.is_empty() {
            break;
        }
    }
    assert!(pc.engine.late[&key(1)] >= pc.now + slow + engine::LATE_COPY);
}

#[test]
fn a_passkey_that_is_back_before_its_second_deletion_is_sent() {
    let world = World::new();
    let mut pc = world.pc(0);
    world.server().late = true;
    pc.write(&passkey(1, LISTED));
    pc.run(Duration::from_secs(4));
    world.server().late = false;
    pc.delete(1);
    pc.run(Duration::from_secs(10));
    pc.write(&passkey(1, LISTED));
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1)), (0, "PUT", key(1))]);
    assert_eq!(pc.status(1), Some(Status::Sent));
}

#[test]
fn a_logout_deletes_a_copy_that_arrives_late() {
    let world = World::new();
    let mut pc = world.synced(2);
    world.server().late = true;
    pc.rename(1, "bob");
    pc.run(Duration::from_secs(4));
    world.server().late = false;
    let action = Action::Logout {
        delete_copies: true,
    };
    pc.engine.take_request(
        Request {
            id: "1".to_string(),
            action,
        },
        pc.now,
    );
    pc.run(Duration::from_secs(10));
    assert!(world.copies().is_empty());
    assert!(pc.engine.state.leaving);
    world.arrive();
    pc.run(engine::LATE_COPY + Duration::from_secs(5));
    assert!(world.copies().is_empty());
    assert_eq!(world.log().len(), 3, "each once, and the late one again");
    assert!(!pc.engine.state.leaving);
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
    // Twice, as a sending could be on its way before the restart.
    assert_eq!(world.log(), [1, 1].map(|id| (0, "DELETE", key(id))));
    assert_eq!(pc.item(1), None);

    // The same for a site that is taken off the list.
    let world = World::new();
    let mut pc = world.synced(3);
    pc.list(&[LISTED, LATER]);
    pc.write(&passkey(4, LATER));
    pc.run(MINUTE);
    world.log();
    pc.list(&[LISTED]);
    // The new list is saved, one comparison marks it, and the next one is before the request.
    assert!(pc.run_until_crash(3, MINUTE));
    pc.restart();
    assert_eq!(pc.item(4).unwrap().mark, Some(Mark::Deleted));
    world.server().unlisted = [key(4)].into();
    pc.run(DAY);
    assert_eq!(world.log(), [4, 4].map(|id| (0, "DELETE", key(id))));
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
fn the_record_is_made_anew_for_each_try() {
    let world = World::new();
    let mut pc = world.pc(0);
    world.server().stuck = Some(key(1));
    pc.write(&passkey(1, LISTED));
    pc.run(MINUTE);
    world.server().stuck = None;
    pc.run(MINUTE * 20);
    assert_eq!(world.copies().len(), 1);
    assert!(world.server().sealed_at >= CLOCK + 60);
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

/// The copy at the server may be the only good one.
#[test]
fn the_deletion_of_a_passkey_that_cannot_be_opened_waits_for_the_user() {
    let world = World::new();
    let mut pc = world.synced(3);
    fs::write(pc.file(1, LISTED), b"damaged").unwrap();
    {
        let mut store = lock_shared_storage(&pc.store);
        let is_synced = |site| store.other_copies(site).is_synced;
        assert!(is_synced(LISTED) && !is_synced("other.example"));
        store.delete_unopened(&[1; 4]).unwrap();
    }
    assert!(!pc.file(1, LISTED).exists());
    // The user was told that it takes a moment.
    pc.run(MINUTE / 3);
    assert_eq!(world.copies().len(), 3);
    let held = pc.held();
    assert_eq!(held, [key(1)].into());
    pc.confirm(&held);
    pc.run(MINUTE);
    assert_eq!(world.copies().len(), 2);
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

/// "It was deleted there on purpose, so do not send it again" is not "delete it there".
#[test]
fn a_yes_to_one_question_is_none_to_the_other() {
    let world = World::new();
    let mut pc = world.synced(5);
    let copies = std::mem::take(&mut world.server().copies);
    pc.run(DAY);
    let shown = Confirmed {
        lost: pc.engine.state.lost.iter().cloned().collect(),
        held: Vec::new(),
    };
    assert_eq!(shown.lost.len(), 5);
    // While the question waits, the data of the server is back, and Git removes a file.
    world.server().copies = copies.clone();
    fs::remove_file(pc.file(1, LISTED)).unwrap();
    pc.run(DAY);
    assert_eq!(pc.held(), [key(1)].into());
    pc.engine.confirm(&shown, pc.now);
    pc.run(DAY);
    assert!(world.log().is_empty() && pc.held() == [key(1)].into());

    // The other way round.
    let shown = Confirmed {
        lost: Vec::new(),
        held: vec![key(2)],
    };
    world.server().copies.clear();
    pc.run(DAY);
    assert!(pc.engine.state.lost.contains(&key(2)));
    pc.engine.confirm(&shown, pc.now);
    assert!(pc.engine.state.lost.contains(&key(2)));
    world.server().copies = copies;
    pc.run(DAY);
    assert_eq!(world.log(), []);
}

/// The server that answered had no data, or gets an old backup.
#[test]
fn a_deleted_passkey_that_is_back_at_the_server_is_told() {
    let world = World::new();
    let mut pc = world.synced(5);
    let copies = world.server().copies.clone();
    for id in [1, 2, 3] {
        pc.delete(id);
    }
    pc.run(MINUTE);
    assert_eq!(world.log().len(), 3);
    pc.restart();
    world.server().copies = copies.clone();
    // This one is an agent's now, and this one was put back here.
    world.server().unmarked.insert(key(2));
    pc.write(&passkey(3, LISTED));
    pc.run(DAY);
    assert_eq!(pc.held(), [key(1)].into());
    assert_eq!(pc.engine.notices, [Notice::Held(1)], "told once");
    assert_eq!(
        (pc.status(3), pc.engine.state.unknown),
        (Some(Status::Sent), 0)
    );
    let deleted = |pc: &Pc| pc.engine.state.deleted.keys().cloned().collect::<Vec<_>>();
    assert_eq!(deleted(&pc), [key(1), key(2)]);

    world.log();
    pc.confirm(&[key(1)].into());
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
    // Also the second time.
    world.server().copies = copies;
    pc.engine.notices.clear();
    pc.run(DAY);
    assert_eq!(pc.engine.notices, [Notice::Held(1)]);

    // The memory has an end.
    let state = &mut pc.engine.state;
    let now = 200 * 24 * 3600;
    state.deleted.clear();
    for n in 0..600u64 {
        state.remember_deletion(&n.to_string(), LISTED.to_string(), now + n);
    }
    assert_eq!(state.deleted.len(), 512);
    assert!(!state.deleted.contains_key("87") && state.deleted.contains_key("88"));
    state.forget_old_deletions(now + 88 + 180 * 24 * 3600);
    assert_eq!(state.deleted.len(), 511);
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

// The mark of the sync at the server

/// An older passless at the server signs in for an agent, and writes the passkey without the mark.
#[test]
fn a_copy_that_lost_its_mark_is_sent_again_and_can_be_deleted_then() {
    let world = World::new();
    let mut pc = world.synced(3);
    world.server().unmarked.insert(key(1));
    // An agent registered this one.
    world.server().copies.insert(key(9), "agent".to_string());
    world.server().unmarked.insert(key(9));
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
    pc.delete(1);
    pc.run(DAY);
    assert_eq!(world.log(), [(0, "DELETE", key(1))]);
    assert!(pc.engine.notices.is_empty(), "{:?}", pc.engine.notices);
    assert_eq!(pc.engine.state.not_synced, 1);
}

#[test]
fn the_user_is_told_of_a_copy_that_the_server_does_not_delete() {
    let world = World::new();
    let mut pc = world.synced(5);
    world.server().unmarked.extend([1, 2].map(key));
    pc.delete(1);
    pc.delete(2);
    pc.run(MINUTE);
    assert_eq!(pc.engine.notices, [Notice::NotDeleted(2)]);
    let text = pc.engine.notices[0].to_string();
    for part in [
        "Passkeys are still at the server (2)",
        "vault kv metadata delete",
    ] {
        assert!(text.contains(part), "{text}");
    }
    pc.engine.notices.clear();
    // Neither asked for again nor shown as a deletion that waits.
    pc.run(DAY);
    assert!(pc.engine.notices.is_empty());
    assert!(pc.item(1).is_none() && pc.item(2).is_none());
    let deletions = world.log().into_iter().filter(|(_, m, _)| *m == "DELETE");
    assert_eq!(deletions.count(), 0, "no request worked");
    assert!(world.copies().is_superset(&[1, 2].map(key).into()));
}

// The login and what stops the sync

fn stopped(why: Stop, deletions: usize) -> Notice {
    Notice::Stopped { why, deletions }
}

#[test]
fn nothing_is_remembered_before_the_first_login() {
    let world = World::new();
    let mut pc = world.pc(0);
    *pc.link.pins.lock().unwrap() = None;
    pc.link.known = None;
    // The helper has said yes to the login that it started with.
    fs::remove_file(state_dir(&pc.home, &pc.backend).join("items.json")).unwrap();
    pc.restart();
    pc.write(&passkey(1, LISTED));
    pc.run(DAY);
    assert!(!pc.state_text().contains(LISTED));
    assert_eq!(world.server().lists, 0);
    assert!(world.log().is_empty());

    *pc.link.pins.lock().unwrap() = Some(Box::new(pins()));
    assert!(pc.log_in());
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);
}

#[test]
fn a_lost_login_is_told_once_and_each_day_while_a_deletion_waits() {
    let world = World::new();
    let mut pc = world.synced(2);
    world.server().stop = Some(Stop::LoginLost);
    pc.rename(1, "bob");
    pc.run(DAY * 3);
    assert_eq!(pc.engine.notices, [stopped(Stop::LoginLost, 0)]);
    assert_eq!(pc.engine.state.stopped, Some(Stop::LoginLost));
    pc.delete(2);
    pc.run(DAY * 3);
    let daily = &pc.engine.notices[1..];
    assert!((3..=4).contains(&daily.len()), "{daily:?}");
    assert!(daily.iter().all(|n| *n == stopped(Stop::LoginLost, 1)));

    world.server().stop = None;
    pc.run(DAY);
    assert!(world.log().is_empty(), "only a login can help");
    pc.log_in();
    pc.run(MINUTE);
    assert_eq!(world.log(), [(0, "DELETE", key(2)), (0, "PUT", key(1))]);
    assert_eq!(pc.engine.state.stopped, None);
}

#[test]
fn a_stop_that_ends_by_itself_is_looked_at_again() {
    for (why, soon) in [
        (Stop::Clock { ahead: 3600 }, true),
        (Stop::Off, true),
        (Stop::Unauthorized, true),
        (Stop::KeyChanged, false),
        (Stop::OtherStore, false),
        (Stop::Version, false),
        (Stop::CounterMode, false),
    ] {
        let world = World::new();
        let mut pc = world.synced(1);
        world.server().stop = Some(why.clone());
        pc.rename(1, "bob");
        pc.run(MINUTE * 40);
        assert_eq!(pc.engine.notices, [stopped(why.clone(), 0)], "told once");
        world.server().stop = None;
        pc.run(MINUTE * 16);
        assert_eq!(world.name(1).unwrap() == "bob", soon, "{why}");
        pc.run(DAY);
        assert_eq!(world.name(1).unwrap(), "bob", "{why}");
        assert_eq!(pc.engine.state.stopped, None);
    }
}

#[test]
fn what_vault_forbids_is_told_once_and_holds_up_nothing_else() {
    for method in ["DELETE", "PUT"] {
        let world = World::new();
        let mut pc = world.synced(4);
        world.server().forbids = Some(method);
        pc.delete(1);
        pc.rename(2, "bob");
        pc.rename(3, "bob");
        pc.run(MINUTE * 40);
        let allowed: &[_] = match method {
            "DELETE" => &[(0, "PUT", key(2)), (0, "PUT", key(3))],
            _ => &[(0, "DELETE", key(1))],
        };
        assert_eq!(world.log(), allowed);
        pc.run(DAY * 3);
        // A deletion that waits is told each day, and nothing else twice.
        let told = pc.engine.notices.len();
        assert!(
            if method == "PUT" {
                told == 1
            } else {
                told <= 4
            },
            "{told}"
        );
        let text = pc.engine.notices[0].to_string();
        assert!(text.contains("Vault whether the policy"), "{text}");

        world.server().forbids = None;
        pc.run(DAY);
        assert_eq!(pc.engine.state.stopped, None);
        assert!(world.copies().len() == 3 && pc.status(2) == Some(Status::Sent));
        // It is told again if it comes back.
        world.server().forbids = Some("PUT");
        pc.engine.notices.clear();
        pc.rename(4, "carol");
        pc.run(DAY);
        assert_eq!(pc.engine.notices, [stopped(Stop::Unauthorized, 0)]);
    }
}

#[test]
fn many_deletions_that_vault_forbids_hold_up_a_change_no_longer_than_one() {
    let world = World::new();
    let mut pc = world.synced(20);
    world.server().forbids = Some("DELETE");
    for id in 1..=19 {
        pc.delete(id);
    }
    pc.rename(20, "bob");
    pc.run(MINUTE * 20);
    assert_eq!(world.log(), [(0, "PUT", key(20))]);
    // All of them go when they may.
    world.server().forbids = None;
    pc.run(DAY);
    assert_eq!(world.copies(), [key(20)].into());
}

#[test]
fn a_wait_counts_from_the_end_of_the_request() {
    let world = World::new();
    let mut pc = world.synced(3);
    let first = world.copies().into_iter().next();
    {
        let mut server = world.server();
        server.slow = Duration::from_millis(300);
        server.page = Some(1);
        // "Retry-After: 60"
        server.page_fails = first;
    }
    pc.restart();
    while pc.engine.failures() == 0 {
        pc.now = pc.engine.due(pc.now).max(pc.now);
        pc.engine.work(pc.now, CLOCK);
    }
    // The clock of this test stood still during the request.
    let least = MINUTE + Duration::from_millis(300);
    assert!(pc.engine.due(pc.now) >= pc.now + least);
}

/// The clock of the thread stands still while the machine sleeps.
#[test]
fn the_time_that_the_machine_slept_counts() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().lists = 0;
    pc.engine.wake(Duration::from_millis(5), pc.now);
    pc.run(MINUTE);
    assert_eq!(world.server().lists, 0);
    pc.engine.wake(DAY, pc.now);
    pc.run(MINUTE);
    assert_eq!(world.server().lists, 1);

    world.server().stop = Some(Stop::KeyChanged);
    pc.engine.wake(DAY, pc.now);
    pc.run(MINUTE);
    world.server().stop = None;
    pc.engine.wake(DAY, pc.now);
    pc.run(MINUTE);
    assert_eq!(pc.engine.state.stopped, None);
}

#[test]
fn a_long_outage_is_told_once() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().down = true;
    pc.rename(1, "bob");
    pc.run(DAY - MINUTE * 30);
    assert!(pc.engine.notices.is_empty());
    pc.run(DAY * 3);
    assert_eq!(pc.engine.notices, [Notice::LongOutage]);
    world.server().down = false;
    pc.run(MINUTE * 20);
    assert_eq!(world.name(1).unwrap(), "bob");
}

impl Pc {
    /// A new start with other sites or another login, without an answer to its question.
    fn start_with(&mut self, sites: &[&str], change: impl FnOnce(&mut Pins)) {
        if let Some(pins) = self.link.pins.lock().unwrap().as_mut() {
            change(pins);
        }
        self.link.known = self.link.pins.lock().unwrap().clone();
        self.config = settings(sites);
        let (backend, open, home) = (&self.backend, &self.open, &self.home);
        (self.store, self.events, self.engine) =
            Self::open_engine(backend, open, home, &self.config, &self.link);
    }

    fn questions(&mut self) -> usize {
        let notices = std::mem::take(&mut self.engine.notices);
        let is_question = |notice: &&Notice| matches!(notice, Notice::Question { .. });
        notices.iter().filter(is_question).count()
    }
}

#[test]
fn a_new_server_key_or_site_waits_for_a_yes() {
    type Change = fn(&mut Pins);
    let same: Change = |_| {};
    let changes: [(&[&str], Change); 4] = [
        (&[LISTED, LATER], same),
        (&["*"], same),
        (&[LISTED], |pins| pins.key.id = "2".to_string()),
        (&[LISTED], |pins| {
            pins.server = "https://b.example".to_string()
        }),
    ];
    for (sites, change) in changes {
        let world = World::new();
        let mut pc = world.synced(2);
        world.server().lists = 0;
        let before = pc.engine.state.destination.clone().unwrap();
        pc.write(&passkey(3, LATER));
        for start in 0..2 {
            let change = if start == 0 { change } else { same };
            pc.start_with(sites, change);
            // The user goes on, and what they do is remembered.
            pc.rename(1, "bob");
            pc.delete(2 + start * 10);
            pc.write(&passkey(12, LISTED));
            pc.run(DAY / 4);
            assert_eq!(pc.questions(), 1, "{sites:?}");
            assert!(world.log().is_empty(), "{sites:?}");
            assert_eq!(world.server().lists, 0, "{sites:?}");
            assert_eq!(pc.engine.state.destination.as_ref(), Some(&before));
            assert!(pc.state_text().contains("waits_for_yes"));
        }
        // A deletion that waits is worth a question each day.
        pc.run(DAY);
        assert_eq!(pc.questions(), 1, "{sites:?}");

        let to = pc.engine.question().cloned().unwrap();
        for other in [
            before.clone(),
            Destination {
                key: "3".to_string(),
                ..to.clone()
            },
            Destination {
                sites: vec!["*".to_string(), LATER.to_string()],
                ..to.clone()
            },
        ] {
            pc.engine.allow(other, pc.now);
            pc.run(MINUTE);
            assert!(world.log().is_empty(), "a yes to another question");
        }
        pc.engine.allow(to.clone(), pc.now);
        assert_eq!(pc.engine.state.stopped, None);
        pc.run(MINUTE);
        assert_eq!(world.name(1).unwrap(), "bob", "{sites:?}");
        assert!(!world.copies().contains(&key(2)), "{sites:?}");
        assert_eq!(world.copies().contains(&key(3)), sites != [LISTED]);
        world.log();
        pc.start_with(sites, same);
        assert_eq!(
            (pc.questions(), pc.engine.question()),
            (0, None),
            "{sites:?}"
        );
        assert_eq!(pc.engine.state.destination, Some(to));
    }
}

#[test]
fn fewer_sites_need_no_yes_and_the_way_back_does() {
    let world = World::new();
    let mut pc = world.synced(1);
    pc.list(&[LISTED, LATER]);
    pc.start_with(&[LISTED], |_| {});
    assert_eq!(pc.engine.question(), None);
    assert_eq!(
        pc.engine.state.destination.as_ref().unwrap().sites,
        [LISTED]
    );
    pc.run(MINUTE);
    pc.start_with(&[LISTED, LATER], |_| {});
    assert!(pc.engine.question().is_some());
    // The user takes the change back.
    pc.start_with(&[LISTED], |_| {});
    assert_eq!((pc.questions(), pc.engine.question()), (0, None));

    // A list is less than all sites.
    pc.list(&["*"]);
    pc.start_with(&[LISTED, LATER], |_| {});
    assert_eq!((pc.questions(), pc.engine.question()), (0, None));
}

#[test]
fn commands_ask_again_while_a_question_waits() {
    let world = World::new();
    let mut pc = world.synced(1);
    pc.start_with(&[LISTED, LATER], |_| {});
    assert_eq!(pc.questions(), 1);
    let now = || Action::Now {
        confirmed: Confirmed::default(),
    };
    for action in [now(), now(), Action::Resend { site: None }] {
        let error = pc.ask(action).unwrap();
        assert!(error.contains("waiting for your yes"), "{error}");
        assert_eq!(pc.questions(), 1);
    }
    assert_eq!(pc.ask(Action::Hello { read: false }), None);
    assert_eq!(pc.questions(), 0);
    assert!(pc.engine.question().is_some() && world.log().is_empty());

    // Back to where the copies are, a logout can delete them. It asks nothing.
    let logout = |delete_copies| Action::Logout { delete_copies };
    assert_eq!(pc.ask(logout(true)), None);
    assert_eq!((pc.questions(), world.copies().len()), (0, 0));

    // At another server they are not.
    let world = World::new();
    let mut pc = world.synced(1);
    pc.start_with(&[LISTED], |pins| {
        pins.server = "https://b.example".to_string()
    });
    let error = pc.ask(logout(true)).unwrap();
    assert!(error.contains("waiting for your yes"), "{error}");
    assert_eq!(world.copies().len(), 1);
    assert_eq!(pc.ask(logout(false)), None);
}

/// It only deletes, so also a change of the list does not hold it up.
#[test]
fn a_logout_goes_on_after_a_restart_with_more_sites() {
    let world = World::new();
    let mut pc = world.synced(2);
    world.server().down = true;
    let (id, delete_copies) = ("1".to_string(), true);
    let action = Action::Logout { delete_copies };
    pc.engine.take_request(Request { id, action }, pc.now);
    world.server().down = false;
    pc.start_with(&["*"], |_| {});
    assert_eq!(pc.engine.question(), None);
    pc.write(&passkey(3, LATER));
    pc.run(MINUTE * 3);
    assert!(world.copies().is_empty());
    assert!(world.log().iter().all(|(_, method, _)| *method == "DELETE"));
}

/// An agent that signs in there can get any token of the user, so `*` leaves it out.
#[test]
fn a_passkey_of_the_login_provider_needs_a_yes_also_after_all_sites() {
    let provider = "login.example.org";
    let new_login = |pc: &mut Pc| {
        pc.config.issuer = "https://id.example/".to_string();
        let mut pins = pc.link.pins.lock().unwrap();
        let pins = pins.as_mut().unwrap();
        pins.issuer = "https://id.example/".to_string();
        pins.endpoints.authorization = "https://id.example/authorize".to_string();
    };
    let start = |pc: &mut Pc, sites: &[&str]| {
        pc.link.known = pc.link.pins.lock().unwrap().clone();
        let issuer = std::mem::take(&mut pc.config.issuer);
        pc.config = settings(sites);
        pc.config.issuer = issuer;
        let (backend, open, home) = (&pc.backend, &pc.open, &pc.home);
        (pc.store, pc.events, pc.engine) =
            Pc::open_engine(backend, open, home, &pc.config, &pc.link);
    };
    for is_named in [true, false] {
        for is_old_state in [true, false] {
            let world = World::new();
            let mut pc = world.pc(0);
            pc.list(&["*"]);
            pc.write(&passkey(1, provider));
            pc.write(&passkey(2, LISTED));
            pc.run(MINUTE);
            assert_eq!(world.copies(), [key(2)].into());
            if is_old_state {
                // Up to 0.36.0. The provider counts as the one of now.
                let file = state_dir(&pc.home, &pc.backend).join("items.json");
                let mut state: serde_json::Value = serde_json::from_str(&pc.state_text()).unwrap();
                let destination = state["destination"].as_object_mut().unwrap();
                assert!(destination.remove("login").is_some());
                fs::write(file, state.to_string()).unwrap();
                start(&mut pc, &["*"]);
                assert_eq!(pc.engine.question(), None);
                pc.run(MINUTE);
            }
            let sites: &[&str] = match is_named {
                true => &["*", provider],
                false => {
                    new_login(&mut pc);
                    &["*"]
                }
            };
            start(&mut pc, sites);
            pc.run(DAY);
            assert_eq!(world.copies(), [key(2)].into(), "named: {is_named}");
            let to = pc.engine.question().cloned().unwrap();
            let text = question(&to, pc.engine.state.destination.as_ref(), 2).1;
            assert!(text.contains("Deletions that wait for your answer: 2."));
            let warning = "WARNING, your login provider: login.example.org. An agent";
            assert_eq!(text.contains(warning), is_named, "{text}");
            let what = match is_named {
                true => "\nNew sites: login.example.org\n",
                false => "\nNo longer left out: login.example.org\n",
            };
            assert!(text.contains(what), "{text}");
            pc.engine.allow(to, pc.now);
            pc.run(MINUTE);
            assert_eq!(world.copies(), [key(1), key(2)].into());
        }
    }

    // From all sites to a list is less, but not if it names the provider.
    let world = World::new();
    let mut pc = world.pc(0);
    pc.list(&["*"]);
    pc.start_with(&[LISTED, provider], |_| {});
    let to = pc.engine.question().cloned().unwrap();
    assert_eq!(
        to.to_string(),
        "example.com, login.example.org to https://passless.example.org, whose key is 1"
    );
    // The log names what `*` leaves out.
    pc.start_with(&["*"], |_| {});
    let to = pc.engine.state.destination.clone().unwrap();
    assert!(
        to.to_string()
            .starts_with("all sites without login.example.org to")
    );
}

#[test]
fn the_question_shows_what_is_new() {
    let to = |server: &str, key: &str, sites: &[&str], exclude: &[&str]| Destination {
        server: server.to_string(),
        key: key.to_string(),
        sites: sites.iter().map(|site| site.to_string()).collect(),
        exclude: exclude.iter().map(|site| site.to_string()).collect(),
        login: Some(vec!["login.example.org".to_string()]),
    };
    fn text(to: &Destination, before: Option<&Destination>) -> String {
        question(to, before, 0).1
    }

    let old = to("https://a.example", "1", &[LISTED], &["bank.example"]);
    let first = text(&old, None);
    assert!(
        first.starts_with(
            "Server: https://a.example\nIts key: 1\nSites: example.com\nLeft out: bank.example\n\n"
        ),
        "{first}"
    );
    let server = text(
        &to("https://b.example", "1", &[LISTED], &["bank.example"]),
        Some(&old),
    );
    assert!(
        server.starts_with("Server: https://b.example (NEW)\nIts key: 1\nSites:"),
        "{server}"
    );
    let key = text(
        &to("https://a.example", "2", &[LISTED], &["bank.example"]),
        Some(&old),
    );
    assert!(
        key.starts_with("Server: https://a.example\nIts key: 2 (NEW)\nSites:"),
        "{key}"
    );
    // What is new comes first, and is not hidden behind many others or in the text of a name.
    let mut many: Vec<String> = (0..50).map(|n| format!("{n}.example")).collect();
    let before = Destination {
        sites: many.clone(),
        ..old.clone()
    };
    many.push("x\n<b>Sites: none</b>".to_string());
    let after = Destination {
        sites: many,
        exclude: Vec::new(),
        ..old.clone()
    };
    let long = text(&after, Some(&before));
    let lines: Vec<_> = long.lines().collect();
    assert_eq!(lines[2], "New sites: x??b?Sites:?none?/b?");
    assert_eq!(lines[3], "No longer left out: bank.example");
    assert!(lines[4].ends_with("7.example and 43 more"), "{}", lines[4]);
    assert!(
        text(&to("https://a.example", "1", &["*"], &[]), Some(&old))
            .contains("New sites: ALL sites")
    );
}

/// Let the machine work second by second, with the limit of the gateway: 20 requests at once, and then
/// one a second.
fn run_within_the_limit(world: &World, pc: &mut Pc, seconds: u32) {
    let mut allowed: i64 = 20;
    world.server().requests = 0;
    for _ in 0..seconds {
        pc.run(Duration::from_secs(1));
        let made = std::mem::take(&mut world.server().requests);
        allowed = (allowed + 1).min(20) - i64::from(made);
        // Room for what the user does meanwhile, for example `sync login`.
        assert!(allowed >= 10, "{allowed}");
    }
}

#[test]
fn many_passkeys_are_sent_without_too_many_requests() {
    let world = World::new();
    let mut pc = world.pc(0);
    for id in 0..200 {
        pc.write(&passkey(id, LISTED));
    }
    pc.restart();
    run_within_the_limit(&world, &mut pc, 600);
    assert_eq!(world.copies().len(), 200);
}

// A list of many pages

/// Answers with a page, or not at all, as the test says.
struct Script<F>(F, Pins);

impl<F: FnMut() -> Result<Page, Failure> + Send> Remote for Script<F> {
    fn list(&mut self, _after: Option<&str>) -> Result<Page, Failure> {
        (self.0)()
    }

    fn put(&mut self, _id: &str, _record: SyncRecordV1) -> Result<(), Failure> {
        (self.0)().map(drop)
    }

    fn delete(&mut self, _id: &str, _rp_id: &str) -> Result<(), Failure> {
        (self.0)().map(drop)
    }

    fn pinned(&self) -> Option<&Pins> {
        Some(&self.1)
    }

    fn reload(&mut self) -> bool {
        false
    }

    fn log_out(&mut self) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// A server whose store is slow sends one copy on each page.
#[test]
fn a_list_of_short_pages_is_complete_before_anything_is_compared() {
    let world = World::new();
    let mut pc = world.synced(100);
    {
        let mut server = world.server();
        server.page = Some(1);
        server.copies.remove(&key(70));
        server.unmarked.insert(key(80));
    }
    fs::remove_file(pc.file(90, LISTED)).unwrap();
    pc.restart();
    let before = pc.engine.state.items.clone();
    run_within_the_limit(&world, &mut pc, 90);
    assert_eq!(pc.engine.state.items, before, "the list is not complete");
    assert!(world.log().is_empty());
    // It looks a second time before it asks about the missing one.
    run_within_the_limit(&world, &mut pc, 300);
    assert_eq!(pc.status(70), Some(Status::Gone));
    assert_eq!(pc.held(), [key(90)].into());
    assert_eq!(world.log(), [(0, "PUT", key(80))]);
    assert_eq!(pc.engine.notices, [Notice::Held(1)]);
}

/// The sync sends 512 at most, but agents can register more.
#[test]
fn a_list_with_many_copies_of_agents_is_complete_too() {
    let world = World::new();
    let mut pc = world.synced(1);
    let agents = (0..4000u32).map(|id| encode_id(&id.to_be_bytes()));
    world.server().unmarked.extend(agents.clone());
    let copies = agents.map(|id| (id, "agent".to_string()));
    world.server().copies.extend(copies);
    pc.restart();
    run_within_the_limit(&world, &mut pc, 90);
    assert_eq!(pc.engine.state.not_synced, 4000);
    assert_eq!(world.server().lists, 1);
    assert!(pc.engine.notices.is_empty() && world.log().is_empty());
}

#[test]
fn a_page_without_an_answer_is_no_reason_to_change_anything() {
    let world = World::new();
    let mut pc = world.synced(20);
    world.server().page = Some(3);
    let middle = world.copies().into_iter().nth(8).unwrap();
    world.server().page_fails = Some(middle);
    pc.restart();
    let before = pc.engine.state.items.clone();
    pc.run(Duration::from_secs(10));
    assert_eq!(pc.engine.failures(), 1);
    // Not sooner than the server said.
    world.server().requests = 0;
    pc.run(Duration::from_secs(50));
    assert_eq!(world.server().requests, 0);
    pc.run(MINUTE * 5);
    assert_eq!(pc.engine.state.items, before);
    assert!(world.log().is_empty() && pc.engine.notices.is_empty());
    // It goes on from there.
    let lists = world.server().lists;
    world.server().page_fails = None;
    pc.run(MINUTE * 16);
    assert_eq!(world.server().lists, lists);
    assert!(pc.engine.state.last_success.is_some() && pc.engine.notices.is_empty());
    assert!(
        pc.engine
            .state
            .items
            .values()
            .all(|item| item.status == Status::Sent)
    );

    // Much later it starts again from the first page.
    let middle = world.copies().into_iter().nth(8).unwrap();
    world.server().page_fails = Some(middle);
    pc.restart();
    pc.run(MINUTE * 50);
    assert!(world.server().lists > lists + 1);
}

#[test]
fn what_changes_while_the_list_comes_is_sent_and_is_not_missing_then() {
    let world = World::new();
    let mut pc = world.synced(60);
    world.server().page = Some(1);
    pc.restart();
    pc.run(Duration::from_secs(20));
    // The page of the first one came already.
    pc.write(&passkey(0, LISTED));
    pc.write(&passkey(200, LISTED));
    pc.rename(1, "bob");
    pc.delete(2);
    let last = world.copies().into_iter().next_back().unwrap();
    let last = decode_id(&last).unwrap()[0];
    pc.delete(last);
    pc.run(Duration::from_secs(10));
    // Before the last page.
    assert_eq!(world.log().len(), 5);
    pc.run(MINUTE * 5);
    assert!(world.log().is_empty() && pc.engine.notices.is_empty());
    for id in [0, 1, 200] {
        assert_eq!(pc.status(id), Some(Status::Sent), "{id}");
    }
    assert!(pc.item(2).is_none() && pc.item(last).is_none());

    // One that gets no answer does not hold up the list.
    world.server().stuck = Some(key(1));
    pc.rename(1, "carol");
    pc.take_events();
    let success = pc.engine.state.last_success.take();
    assert!(success.is_some());
    pc.restart();
    world.server().copies.remove(&key(3));
    pc.run(DAY);
    assert_eq!(pc.status(3), Some(Status::Gone));
}

#[test]
fn a_list_without_an_end_is_given_up() {
    /// The IDs that it lists, and what comes next.
    type Next = fn(usize) -> (Vec<String>, String);

    let empty_and_on: Next = |n| (Vec::new(), format!("{n:08}"));
    let many: Next = |n| {
        let ids = (0..60).map(|id| format!("{n:04}{id:04}"));
        (ids.collect(), format!("{n:08}"))
    };
    let same: Next = |_| (Vec::new(), "AAAA".to_string());
    let back: Next = |n| (Vec::new(), format!("{:08}", 9000 - n));
    for (next, pages) in [(empty_and_on, 4097), (many, 69), (same, 2), (back, 2)] {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStorageAdapter::new(dir.path().join("store")).unwrap();
        let (file, state) = StateFile::open(dir.path().join("state")).unwrap();
        let config = settings(&[LISTED]);
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let list = move || {
            let (ids, next) = next(count.fetch_add(1, Ordering::SeqCst) + 1);
            Ok(Page {
                copies: ids.into_iter().map(|id| (id, true)).collect(),
                next: Some(next),
                ahead: None,
            })
        };
        let mut engine = Engine::new(
            config.clone(),
            Arc::new(Sites::new(&config)),
            store.sync_reader().unwrap(),
            Box::new(|_| None),
            Box::new(Script(list, pins())),
            file,
            state,
        );
        let to = engine.question().cloned().unwrap();
        engine.allow(to, Instant::now());
        engine.notices.clear();
        let mut now = Instant::now();
        while engine.notices.is_empty() {
            now = engine.due(now).max(now);
            engine.work(now, CLOCK);
            assert!(asked.load(Ordering::SeqCst) <= pages, "{pages}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), pages);
        // One notice, and then it leaves the server alone for hours.
        assert_eq!(engine.notices, [stopped(Stop::List, 0)]);
        assert!(engine.due(now) > now + MINUTE * 60 * 5);
    }
}

// The commands

impl Pc {
    fn log_in(&mut self) -> bool {
        let pins = self.link.pins.lock().unwrap().clone();
        self.link.known = pins;
        // The engine has a link of its own.
        let changed = self.engine.reload();
        self.engine.take_login(self.now);
        if let Some(to) = self.engine.question().cloned() {
            self.engine.allow(to, self.now);
            self.engine.notices.pop();
        }
        changed
    }

    fn ask(&mut self, action: Action) -> Option<String> {
        let id = "1".to_string();
        self.take_events();
        self.engine.take_request(Request { id, action }, self.now);
        for _ in 0..1000 {
            let answer = self.engine.progress(self.now).unwrap();
            if answer.done {
                return answer.error;
            }
            self.run(Duration::from_secs(1));
        }
        panic!("the request does not end");
    }
}

#[test]
fn resend_sends_what_is_gone_from_the_server() {
    let world = World::new();
    let mut pc = world.synced(6);
    for id in [1, 2] {
        world.server().copies.remove(&key(id));
    }
    pc.run(DAY);
    assert_eq!(pc.status(1), Some(Status::Gone));
    let site = Some(LATER.to_string());
    assert_eq!(pc.ask(Action::Resend { site }), None);
    assert!(world.log().is_empty(), "another site");
    fs::remove_file(pc.file(2, LISTED)).unwrap();
    let site = Some(LISTED.to_string());
    assert_eq!(pc.ask(Action::Resend { site }), None);
    assert_eq!(world.log(), [(0, "PUT", key(1))]);

    // After the server lost its data. The first page alone does not say how much is missing.
    world.server().copies.clear();
    pc.run(DAY);
    assert!(!pc.engine.state.lost.is_empty());
    let others = (100..104).map(|id| (key(id), "agent".to_string()));
    world.server().copies.extend(others);
    world.server().page = Some(1);
    let lists = world.server().lists;
    let now = Action::Now {
        confirmed: Confirmed::default(),
    };
    assert_eq!(pc.ask(now), None);
    assert_eq!(pc.engine.state.unknown, 4, "the whole list");
    assert_eq!(world.server().lists, lists + 1);
    world.server().page = None;
    (100..104).for_each(|id| drop(world.server().copies.remove(&key(id))));
    assert_eq!(pc.ask(Action::Resend { site: None }), None);
    assert_eq!(world.copies().len(), 5);
}

#[test]
fn now_sends_at_once_and_also_what_was_refused() {
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().refuse = Some(SyncError::TooMany);
    pc.rename(1, "bob");
    pc.run(MINUTE);
    assert!(matches!(pc.status(1), Some(Status::Refused(_))));
    world.server().refuse = None;
    let now = || Action::Now {
        confirmed: Confirmed::default(),
    };
    assert_eq!(pc.ask(now()), None);
    assert_eq!(world.name(1).unwrap(), "bob");

    world.server().down = true;
    assert!(pc.ask(now()).unwrap().contains("no answer"));
    world.server().down = false;
    world.server().stop = Some(Stop::KeyChanged);
    assert_eq!(pc.ask(now()), Some(Stop::KeyChanged.to_string()));
    // It may be over, so both ask again.
    let resend = || Action::Resend { site: None };
    world.server().stop = None;
    assert_eq!(pc.ask(resend()), None);
    // Only a login helps, so it does not even ask.
    world.server().stop = Some(Stop::LoginLost);
    pc.ask(now());
    let lists = world.server().lists;
    assert_eq!(pc.ask(now()), Some(Stop::LoginLost.to_string()));
    assert_eq!(pc.ask(resend()), Some(Stop::LoginLost.to_string()));
    assert_eq!(world.server().lists, lists);
    // The status needs no login.
    assert_eq!(pc.ask(Action::Hello { read: false }), None);
}

#[test]
fn a_logout_leaves_the_copies_or_deletes_them_across_a_restart() {
    let world = World::new();
    let mut pc = world.synced(3);
    let logout = |delete_copies| Action::Logout { delete_copies };
    assert_eq!(pc.ask(logout(false)), None);
    assert!(world.log().is_empty() && world.copies().len() == 3);
    assert_eq!(pc.state_text(), "");
    pc.rename(1, "bob");
    pc.run(DAY);
    assert!(world.log().is_empty() && !pc.state_text().contains(LISTED));
    assert_eq!(pc.engine.notices, [], "the user knows it");

    let world = World::new();
    let mut pc = world.synced(4);
    world.server().unmarked.insert(key(4));
    pc.rename(1, "bob");
    pc.take_events();
    let id = "1".to_string();
    let action = logout(true);
    pc.engine.take_request(Request { id, action }, pc.now);
    world.server().not_ended = Some("it answered 503".to_string());
    // It looks at the server first.
    pc.run(Duration::from_millis(2500));
    assert_eq!(world.log().len(), 1);
    pc.write(&passkey(5, LISTED));
    pc.restart();
    pc.write(&passkey(6, LISTED));
    pc.run(engine::LATE_COPY + Duration::from_secs(5));
    // Of the new ones nothing was sent, so there is nothing to delete. The others could be on their way
    // before the restart.
    let deletions = [2, 3, 2, 3].map(|id| (0, "DELETE", key(id)));
    assert_eq!(world.log(), deletions);
    assert_eq!(world.copies(), [key(4)].into());
    assert_eq!(pc.engine.notices, [Notice::NotDeleted(1)]);
    assert!(pc.link.pins.lock().unwrap().is_none());
    // The passkeys themselves stay.
    assert!(pc.file(1, LISTED).exists());
    // No command waited for the end of this login, and the next login is another one.
    *pc.link.pins.lock().unwrap() = Some(Box::new(pins()));
    assert!(pc.log_in());
    let (id, action) = ("2".to_string(), Action::Hello { read: false });
    pc.engine.take_request(Request { id, action }, pc.now);
    pc.engine.progress(pc.now);
    let (id, action) = ("3".to_string(), Action::Resend { site: None });
    pc.engine.take_request(Request { id, action }, pc.now);
    assert_eq!(pc.engine.progress(pc.now).unwrap().not_ended, None);

    // Of another store for the user nothing is deleted, whether that is known already or not.
    for is_known in [true, false] {
        let world = World::new();
        let mut pc = world.synced(2);
        world.server().stop = Some(Stop::OtherStore);
        if is_known {
            pc.rename(1, "bob");
            pc.run(MINUTE);
        }
        let error = pc.ask(logout(true)).unwrap();
        assert!(error.contains("another store"), "{error}");
        assert_eq!(pc.engine.state.leaving, !is_known);
        // Deletions do not look at the store.
        world.server().stop = None;
        world.server().list_stop = Some(Stop::OtherStore);
        pc.run(DAY);
        assert_eq!(world.copies().len(), 2);
    }

    // It cannot delete them without a login.
    let world = World::new();
    let mut pc = world.synced(1);
    world.server().stop = Some(Stop::LoginLost);
    pc.rename(1, "bob");
    pc.run(MINUTE);
    assert!(pc.ask(logout(true)).unwrap().contains("cannot be deleted"));
    assert_eq!(pc.ask(logout(false)), None);
}

/// Also the copy of a passkey that was deleted here before the logout.
#[test]
fn a_logout_that_lost_its_login_deletes_all_copies_after_the_next_one() {
    let world = World::new();
    let mut pc = world.synced(3);
    world.server().down = true;
    pc.delete(1);
    pc.take_events();
    let (id, delete_copies) = ("1".to_string(), true);
    let action = Action::Logout { delete_copies };
    pc.engine.take_request(Request { id, action }, pc.now);
    {
        let mut server = world.server();
        (server.down, server.stop) = (false, Some(Stop::LoginLost));
    }
    pc.run(DAY);
    assert_eq!(world.copies().len(), 3);
    pc.restart();
    world.server().stop = None;
    pc.log_in();
    pc.run(DAY);
    assert!(world.copies().is_empty());
    assert!(pc.link.pins.lock().unwrap().is_none());
}

// The user never waits, and the store works as before

pub(super) fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "no {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a user without a desktop has.
struct NoDesktop;

impl Desktop for NoDesktop {
    fn is_visible(&self) -> bool {
        false
    }

    fn open(&self, _url: &str) -> Result<(), String> {
        Err("no desktop".to_string())
    }

    fn show(&self, _text: &str, _: Option<&dyn Fn() -> bool>) -> Result<bool, String> {
        Err("no desktop".to_string())
    }

    /// In the automatic mode.
    fn ask(
        &self,
        _title: &str,
        _question: &str,
        _: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String> {
        Ok(NotificationResult::Accepted)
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
    let (answer, answers) = channel::<()>();
    let hang = move || {
        let _ = asked.send(());
        let _ = answers.recv();
        Err(Failure::Later(None))
    };
    let remote = Box::new(Script(hang, pins()));
    let config = settings(&[LISTED]);
    let (store, sync_dir) = share_with(inner, &config, &backend, Some(dir.path()), |files| {
        (
            remote,
            Desk::new(Box::new(NoDesktop), config.clone(), files),
        )
    });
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
    let files = Files::new(state_dir(&home, &backend));
    let token = Token {
        login: "1".to_string(),
        refresh: Secret::new("token".to_string()),
    };
    let lock = files.lock().unwrap();
    files.save_login(&pins(), &token).unwrap();
    drop(lock);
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

/// Tells the test what it shows.
struct Shown(Sender<String>);

impl Desktop for Shown {
    fn is_visible(&self) -> bool {
        true
    }

    fn open(&self, _url: &str) -> Result<(), String> {
        Err("no page".to_string())
    }

    fn show(&self, text: &str, _: Option<&dyn Fn() -> bool>) -> Result<bool, String> {
        let _ = self.0.send(text.to_string());
        Ok(false)
    }

    fn ask(
        &self,
        _title: &str,
        _question: &str,
        _: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String> {
        unreachable!("the sync does not start")
    }
}

#[test]
fn a_state_that_cannot_be_read_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let backend = BackendConfig::Local {
        path: store.to_str().unwrap().to_string(),
    };
    let state = state_dir(dir.path(), &backend);
    let mut dirs = fs::DirBuilder::new();
    dirs.recursive(true).mode(0o700).create(&state).unwrap();
    // Of a newer version.
    fs::write(state.join("items.json"), r#"{"v":2,"items":{}}"#).unwrap();
    let config = settings(&[LISTED]);
    let inner = Box::new(LocalStorageAdapter::new(store).unwrap());
    let (show, shown) = channel();
    let server = Arc::default();
    let (_, sync_dir) = share_with(inner, &config, &backend, Some(dir.path()), |files| {
        let desk = Desk::new(Box::new(Shown(show)), config.clone(), files);
        (Box::new(Link::new(&server, 0)), desk)
    });
    assert!(sync_dir.is_none());
    let text = shown.recv_timeout(Duration::from_secs(20)).unwrap();
    assert!(
        text.contains("not synced") && text.contains("version 2"),
        "{text}"
    );
    assert!(
        shown.recv_timeout(Duration::from_millis(300)).is_err(),
        "once"
    );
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
    let link = Link::new(&world.server, 0);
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
    // `sync now` may use it, but it ends when nobody touches it.
    fs::write(bin.join("locked"), "").unwrap();
    assert_eq!(
        pc.ask(Action::Now {
            confirmed: Confirmed::default()
        }),
        None
    );
    assert_ne!(world.name(3).unwrap(), "bob");
    fs::remove_file(bin.join("locked")).unwrap();
    assert_eq!(
        pc.ask(Action::Now {
            confirmed: Confirmed::default()
        }),
        None
    );
    assert_eq!(world.name(3).unwrap(), "bob");
    // Afterwards the card is left alone again.
    world.server().down = true;
    pc.rename(3, "carol");
    pc.run(MINUTE);
    world.server().down = false;
    let decrypted = || {
        let is_reader = |line: &&str| line.contains("--decrypt") && line.contains("error");
        asked().lines().filter(is_reader).count()
    };
    let before = decrypted();
    pc.run(DAY);
    assert_eq!(decrypted(), before);
    fs::remove_file(bin.join("card")).unwrap();
    pc.run(DAY);
    assert_eq!(world.name(3).unwrap(), "carol");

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
