//! `passless sync`: the login, and requests to the running daemon through files in its state directory.

use crate::instance_lock::{RunningSync, running_syncs};
use crate::storage::unix_seconds;
use crate::sync::client::{Http, plain};
use crate::sync::files::{Action, Answer, Confirmed, Files, Hello, Pins, Request};
use crate::sync::login::{Attempt, Code, LOGIN_TIMEOUT, discover, random, revoke};
use crate::sync::page::{Desktop, UserDesktop, info_for};
use crate::sync::remote::{CLOCK_WARNING, Notice, Stop, clock_difference};
use crate::sync::state::{Item, Mark, State, StateFile, Status};
use crate::sync::{Sites, all_dirs};

use passless_core::config::{OutputFormat, SecurityConfig, SyncCommand, SyncConfig};
use passless_core::sync::seal::check_key;
use passless_core::{Error, Result};

use std::collections::BTreeMap;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The thread can be waiting for the server.
const FIRST_ANSWER: Duration = Duration::from_secs(20);
const ANSWER_POLL: Duration = Duration::from_millis(200);
/// A passkey that needs a touch can take a minute, and an outage ends a request.
const NEXT_ANSWER: Duration = Duration::from_secs(150);

pub fn dispatch(command: &SyncCommand) -> Result<()> {
    // The login brings tokens into this process.
    let hardening = SecurityConfig {
        disable_core_dumps: true,
        check_mlock: false,
        ..SecurityConfig::default()
    };
    if let Err(e) = hardening.apply_hardening() {
        eprintln!("Warning: a crash could write the login to a core dump: {e}");
    }
    let result = match command {
        SyncCommand::Login { no_browser } => login(*no_browser),
        SyncCommand::Status { output } => status(*output),
        SyncCommand::Now { confirm } => now(*confirm),
        SyncCommand::Resend { site, .. } => resend(site.as_deref()),
        SyncCommand::Logout { delete_copies } => logout(*delete_copies),
    };
    result.map_err(Error::Other)
}

/// The passless that syncs, and its files.
struct Daemon {
    files: Files,
    hello: Hello,
}

impl Daemon {
    /// With `read`, it tells more about the passkeys.
    fn find(read: bool) -> std::result::Result<Self, String> {
        let mut running = running_syncs();
        let count = running.len();
        if count > 1 {
            println!("Several passless daemons sync their passkeys:");
            for (n, daemon) in running.iter().enumerate() {
                println!("  {}: {} {}", n + 1, daemon.backend, daemon.store);
            }
        }
        let chosen = match count {
            0 => return Err("no running passless daemon with [sync]".to_string()),
            1 => 0,
            _ => {
                let answer = prompt("Which one? ")?;
                let number = answer.trim().parse::<usize>().ok();
                number
                    .filter(|number| (1..=count).contains(number))
                    .ok_or("none of them")?
                    - 1
            }
        };
        let RunningSync {
            backend,
            store,
            dir,
        } = running.swap_remove(chosen);
        let files = Files::new(dir);
        let mut hello = None;
        ask(&files, Action::Hello { read }, |answer| {
            hello = answer.hello.clone();
        })?;
        println!("Passkey store: {backend} {store}");
        Ok(Self {
            files,
            hello: hello.ok_or("the running passless is another version")?,
        })
    }

    /// Send a request, and show how far it is.
    fn follow(&self, action: Action) -> std::result::Result<(), String> {
        let on_card = matches!(action, Action::Now { .. }) && self.hello.locked.is_some();
        let mut shown = (0, 0);
        let (mut kept, mut listed, mut not_ended) = (0, 0, None);
        ask(&self.files, action, |answer| {
            kept = answer.kept;
            not_ended = answer.not_ended.clone();
            if answer.left == 0 && answer.listed > listed {
                listed = answer.listed;
                println!("Passkeys in the server's list so far: {listed}");
            }
            let progress = (answer.finished, answer.left);
            if progress == shown || answer.left == 0 {
                return;
            }
            shown = progress;
            let (next, all) = (answer.finished + 1, answer.finished + answer.left);
            println!("{next} of {all}");
            if on_card {
                println!("  (if your GPG key is on a smartcard, touch it when it blinks)");
            }
        })?;
        if kept > 0 {
            println!("Warning: {}", Notice::NotDeleted(kept));
        }
        if let Some(why) = not_ended {
            println!(
                "Warning: the login provider did not end the login: {why}. It is deleted here. You can end \
                 it at the\nprovider."
            );
        }
        let state = StateFile::read(self.files.dir())?;
        for line in summary(&state) {
            println!("{line}");
        }
        Ok(())
    }
}

/// Wait until the thread has done it. `show` gets each answer.
fn ask(
    files: &Files,
    action: Action,
    mut show: impl FnMut(&Answer),
) -> std::result::Result<(), String> {
    let id = random();
    files.remove_answer();
    files.ask(&Request {
        id: id.clone(),
        action,
    })?;
    let mut last: Option<Answer> = None;
    let mut heard = Instant::now();
    loop {
        if let Some(answer) = files.answer().filter(|answer| answer.id == id)
            && last.as_ref() != Some(&answer)
        {
            show(&answer);
            heard = Instant::now();
            if answer.done {
                files.remove_answer();
                return answer.error.map_or(Ok(()), Err);
            }
            last = Some(answer);
        }
        let limit = match last {
            None => FIRST_ANSWER,
            Some(_) => NEXT_ANSWER,
        };
        if heard.elapsed() > limit {
            let _ = files.take_request();
            return Err("the running passless does not answer; see its log".to_string());
        }
        std::thread::sleep(ANSWER_POLL);
    }
}

/// A line that the user types.
fn prompt(question: &str) -> std::result::Result<String, String> {
    print!("{question}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line)
}

fn agrees(question: &str) -> std::result::Result<bool, String> {
    let answer = prompt(&format!("{question} [y/N] "))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn login(no_browser: bool) -> std::result::Result<(), String> {
    let daemon = Daemon::find(true)?;
    let Daemon { files, hello } = &daemon;
    let config = &hello.config;
    let before = files.pins()?;
    let same = |pins: &Pins| pins.server == config.server;
    if before.as_ref().is_some_and(|pins| !same(pins)) {
        return Err(Stop::OtherServer.to_string());
    }
    let state = StateFile::read(files.dir())?;
    // Only a login can end that logout, and only its state knows all the copies.
    let no_login = matches!(hello.stopped, Some(Stop::LoginLost | Stop::NotLoggedIn));
    let ends_logout = state.leaving && no_login && before.is_some();
    if ends_logout {
        println!(
            "The login ended before `passless sync logout --delete-copies` had deleted all copies. After \
             this\nlogin passless deletes the rest, and logs out again."
        );
    } else if state.leaving {
        return Err(
            "`passless sync logout --delete-copies` still deletes copies, and it ends any login after \
             that. Wait for it (see `passless sync status`), or run `passless sync logout` to keep the \
             rest. Then log in."
                .to_string(),
        );
    }

    let http = Http::new();
    let endpoints = discover(&http, &config.issuer)?;
    let attempt = Attempt::new(
        &endpoints,
        &config.issuer,
        &config.client_id,
        &config.scopes,
    )?;
    let code = get_code(&attempt, no_browser)?;
    let tokens = attempt
        .redeem(&http, &endpoints, &code)
        .map_err(|e| e.to_string())?;
    let access = tokens.access.clone();
    let to_revoke = tokens.refresh.clone().unwrap_or_else(|| access.clone());
    let account = tokens.account(&http, &endpoints);
    let new_login = tokens.new_login().and_then(|token| {
        let (info, ahead) = info_for(&http, &config.server, &access)?;
        check_key(&info.key).map_err(|_| "the server's key is damaged".to_string())?;
        let store = plain(&info.store);
        if store != info.store {
            return Err("the server's name for your store is damaged".to_string());
        }
        if before.as_ref().is_some_and(|pins| pins.store != store) {
            return Err(Stop::OtherStore.to_string());
        }
        let pins = Pins {
            server: config.server.clone(),
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            store,
            key: info.key,
            endpoints: endpoints.clone(),
        };
        if ends_logout {
            if before.as_ref().is_some_and(|before| before.key != pins.key) {
                return Err(
                    "the server has another key than before, so nothing is deleted. `passless sync \
                     logout` ends the logout and keeps the copies"
                        .to_string(),
                );
            }
            let copies = state.items.len();
            let question = format!("Delete the copies that are left ({copies}), and log out?");
            return match agrees(&question)? {
                true => Ok((pins, token)),
                false => Err("nothing was deleted".to_string()),
            };
        }
        // Later logins must be for the same store.
        if before.is_none() {
            match &account {
                Some(account) => println!("You are logged in as: {account}"),
                None => println!(
                    "The login provider does not say who is logged in. The server calls the account:\n  {}",
                    pins.store
                ),
            }
            if !agrees("Is this your account?")? {
                return Err(
                    "nothing was sent. If your browser was logged in with another account, log out at \
                     the login provider first"
                        .to_string(),
                );
            }
        }
        show_agreement(hello, &pins, before.as_ref(), ahead);
        match agrees("Send these passkeys?")? {
            true => Ok((pins, token)),
            false => Err("nothing was sent".to_string()),
        }
    });
    let saved = new_login.and_then(|(pins, token)| {
        let _lock = files.lock()?;
        if files.pins()? != before || StateFile::read(files.dir())?.leaving != state.leaving {
            return Err(
                "another `passless sync logout` or `login` was faster, so nothing was changed"
                    .to_string(),
            );
        }
        files.save_login(&pins, &token)
    });
    saved.inspect_err(|_| {
        // Best effort: it is not kept.
        let _ = revoke(&http, &endpoints, &config.client_id, &to_revoke);
    })?;
    if ends_logout {
        println!(
            "Logged in until the copies are deleted: `passless sync status` shows how far it is."
        );
        return Ok(());
    }
    println!(
        "Logged in. If the server, its key or a site is new, passless now asks you on the desktop, and sends \
         nothing\nbefore you accept. Then it sends in the background: `passless sync status` shows how far \
         it is."
    );
    if hello.locked.is_some() {
        println!(
            "passless never asks for your GPG key by itself, and does not use one on a smartcard. To \
             send the passkeys that need it, run `passless sync now`."
        );
    }
    Ok(())
}

fn get_code(attempt: &Attempt, no_browser: bool) -> std::result::Result<Code, String> {
    if no_browser {
        println!("Open this page in any browser:\n\n{}\n", attempt.url);
        println!("At the end the browser goes to an address that begins with http://127.0.0.1,");
        println!("which it may not be able to show. Copy that address.\n");
        return attempt.code_from(&prompt("Address: ")?);
    }
    // It works also if there is no browser, so the address is shown in any case.
    let first = match UserDesktop.open(&attempt.url) {
        Ok(()) => "The login page opens in your browser. If it does not, open it on this computer:",
        Err(_) => "Open this page in a browser on this computer:",
    };
    println!(
        "{first}\n\n{}\n\nWithout a browser, use `passless sync login --no-browser`.",
        attempt.url
    );
    attempt
        .wait(Instant::now() + LOGIN_TIMEOUT, || false)?
        .ok_or_else(|| "the login page was not used in time".to_string())
}

/// What the user agrees to.
fn show_agreement(hello: &Hello, pins: &Pins, before: Option<&Pins>, ahead: Option<i64>) {
    let config = &hello.config;
    println!("\nServer:       {}", pins.server);
    println!("Your store:   {}", pins.store);
    println!("Server's key: {}", pins.key.id);
    match before {
        Some(before) if before.key != pins.key => println!(
            "  It is ANOTHER KEY than before ({}). Go on only if the operator says why.",
            before.key.id
        ),
        Some(_) => {}
        None => println!(
            "  To be sure that nobody is in between, compare it with the one that the operator gets \
             from\n  `passless agent-admin --output plain sync key`."
        ),
    }
    show_sites(&config.sites, &config.exclude, pins);
    println!("Passkeys:     {} of these sites", hello.passkeys);
    if hello.single_device > 0 {
        println!(
            "  {} say \"single device\" to their sites. They go on saying so, although there is a copy.",
            hello.single_device
        );
    }
    if hello.unread > 0 {
        println!(
            "  {} cannot be read now, as their key is locked.",
            hello.unread
        );
    }
    if let Some(ahead) = ahead.filter(|ahead| ahead.unsigned_abs() > CLOCK_WARNING) {
        println!(
            "Warning: the clock of this computer is {} the server's. Both need the right time.",
            clock_difference(ahead)
        );
    }
    println!(
        "\nAgents can sign in with these passkeys where their rules allow it. A user without any rule \
         may let\nthem sign in at EVERY site: ask the operator. Whoever takes over the server has these \
         passkeys.\n"
    );
}

fn show_sites(names: &[String], exclude: &[String], pins: &Pins) {
    let sites = Sites::from_lists(names, exclude, &pins.issuer);
    sites.pin_login(&pins.endpoints.authorization);
    println!("Sites:        {}", names.join(", "));
    if !exclude.is_empty() {
        println!("  without {}", exclude.join(", "));
    }
    for host in sites.left_out() {
        println!("  `*` leaves out {host} (your login provider)");
    }
    if names.iter().any(|name| name == SyncConfig::ALL_SITES) {
        println!(
            "  passless does not know other addresses of your login provider, nor a site that you log in to \
             it with\n  (such as GitHub or Google). Add these to `exclude`: with their passkeys an agent \
             could act as you."
        );
    }
    for site in names.iter().filter(|site| sites.is_login(site)) {
        println!(
            "  Warning: {site} is your login provider. An agent that signs in there can act as you."
        );
    }
}

fn now(confirm: bool) -> std::result::Result<(), String> {
    let daemon = Daemon::find(false)?;
    let mut confirmed = Confirmed::default();
    if confirm {
        let state = StateFile::read(daemon.files.dir())?;
        confirmed = confirm_deletions(&state)?;
    }
    if let Some(file) = &daemon.hello.locked {
        // It asks for the passphrase or PIN here, and gpg-agent then has the key for the daemon.
        println!("Unlocking your GPG key...");
        let status = Command::new("gpg")
            .args(["--quiet", "--decrypt"])
            .arg(file)
            .stdout(Stdio::null())
            .status();
        if !status.is_ok_and(|status| status.success()) {
            println!("GnuPG could not open {}.", file.display());
        }
    }
    daemon.follow(Action::Now { confirmed })
}

fn resend(site: Option<&str>) -> std::result::Result<(), String> {
    let daemon = Daemon::find(false)?;
    let state = StateFile::read(daemon.files.dir())?;
    let is_gone = |(id, item): (&String, &Item)| {
        (item.status == Status::Gone || state.lost.contains(id))
            && site.is_none_or(|site| site == item.rp)
    };
    if !state.items.iter().any(is_gone) {
        let of = site.map(|site| format!(" for {site}")).unwrap_or_default();
        return Err(format!("no passkey{of} is gone from the server"));
    }
    let site = site.map(str::to_string);
    daemon.follow(Action::Resend { site })?;
    let state = StateFile::read(daemon.files.dir())?;
    if state.items.values().any(|i| i.status == Status::Waiting) {
        println!("If the waiting ones need your GPG key, `passless sync now` sends them.");
    }
    Ok(())
}

/// Show what waits for the user, and return it if they agree.
fn confirm_deletions(state: &State) -> std::result::Result<Confirmed, String> {
    let by_site = |ids: &dyn Fn(&String, &Item) -> bool| {
        let mut sites = BTreeMap::<&str, usize>::new();
        for (_, item) in state.items.iter().filter(|(id, item)| ids(id, item)) {
            *sites.entry(&item.rp).or_default() += 1;
        }
        for (site, count) in &sites {
            println!("  {site}: {count}");
        }
    };
    let is_lost = |id: &String, _: &Item| state.lost.contains(id);
    let is_held = |id: &String, item: &Item| item.status == Status::Held && !is_lost(id, item);
    let held = state.items.iter().filter(|(id, item)| is_held(id, item));
    let held: Vec<_> = held.map(|(id, _)| id.clone()).collect();
    let mut confirmed = Confirmed::default();
    if state.lost.is_empty() && held.is_empty() {
        println!("There is nothing to confirm.");
    }
    if !state.lost.is_empty() {
        println!("These passkeys are here, and missing at the server:");
        by_site(&is_lost);
        if agrees("Were they deleted there on purpose? They are then not sent again.")? {
            confirmed.lost.extend(state.lost.iter().cloned());
        }
    }
    if !held.is_empty() {
        println!(
            "These copies at the server are of passkeys that are missing or were deleted here, or of sites \
             that\nare off the list:"
        );
        by_site(&is_held);
        if agrees("Delete them at the server? The server cannot bring them back.")? {
            confirmed.held = held;
        }
    }
    Ok(confirmed)
}

fn logout(delete_copies: bool) -> std::result::Result<(), String> {
    let daemon = Daemon::find(false)?;
    let mut delete_copies = delete_copies;
    if delete_copies
        && matches!(
            daemon.hello.stopped,
            Some(Stop::LoginLost | Stop::NotLoggedIn)
        )
    {
        println!(
            "The login has ended, so the copies cannot be deleted. Log in first to delete them."
        );
        if !agrees("Log out, and leave the copies at the server?")? {
            return Err("nothing was changed".to_string());
        }
        delete_copies = false;
    }
    let state = StateFile::read(daemon.files.dir())?;
    let deletions = state
        .items
        .values()
        .filter(|item| item.mark == Some(Mark::Deleted));
    let deletions = deletions.count();
    daemon.follow(Action::Logout { delete_copies })?;
    println!("Logged out. Take [sync] out of the configuration to end the sync for good.");
    if !delete_copies {
        println!("The copies stay at the server, and agents can go on using them.");
        if deletions > 0 {
            println!("Warning: so do the copies whose deletion was still waiting ({deletions}).");
        }
    }
    Ok(())
}

/// The counts, for the user.
fn summary(state: &State) -> Vec<String> {
    let mut lines = Vec::new();
    let mut counts = BTreeMap::<String, usize>::new();
    for item in state.items.values() {
        *counts.entry(describe(item)).or_default() += 1;
    }
    lines.extend(
        counts
            .into_iter()
            .map(|(what, count)| format!("  {count} {what}")),
    );
    if state.unknown > 0 {
        lines.push(format!(
            "  {} at the server that are not known here",
            state.unknown
        ));
    }
    if state.not_synced > 0 {
        lines.push(format!(
            "  {} at the server that are not from the sync",
            state.not_synced
        ));
    }
    if !state.lost.is_empty() {
        lines.push(format!(
            "Stopped: more than half are missing at the server ({}). `passless sync resend --all` sends \
             them again; `passless sync now --confirm` accepts it.",
            state.lost.len()
        ));
    }
    if state.items.values().any(|item| item.status == Status::Held) {
        lines.push(
            "`passless sync now --confirm` shows the deletions that wait for you.".to_string(),
        );
    }
    lines
}

fn describe(item: &Item) -> String {
    use passless_core::sync::SyncError;
    match item.status {
        _ if item.mark == Some(Mark::Deleted) => "deletion waiting".to_string(),
        Status::Refused(why) => {
            let hint = match why {
                SyncError::DifferentKey => {
                    ": the server has another passkey under this ID, and does not replace it"
                }
                SyncError::DeletedInVault => {
                    ": its content was deleted in Vault; the operator must delete its metadata there, or \
                     undelete it"
                }
                SyncError::TooMany => ": the server has 512 passkeys of yours, which is the limit",
                SyncError::CannotOpen => ": the server cannot open what it has under this ID",
                _ => "",
            };
            format!("refused ({why}{hint})")
        }
        status => status_name(status).to_string(),
    }
}

fn status_name(status: Status) -> &'static str {
    match status {
        Status::Waiting => "waiting",
        Status::Sent => "sent",
        Status::Refused(_) => "refused",
        Status::Gone => "gone",
        Status::Withdrawn => "withdrawn",
        Status::Held => "held",
    }
}

fn status(output: OutputFormat) -> std::result::Result<(), String> {
    let running = running_syncs();
    let dirs: Vec<PathBuf> = match running.is_empty() {
        true => dirs::state_dir()
            .map(|home| all_dirs(&home))
            .unwrap_or_default(),
        false => running.iter().map(|sync| sync.dir.clone()).collect(),
    };
    let mut reports = Vec::new();
    for dir in dirs {
        let store = running.iter().find(|sync| sync.dir == dir);
        let state = StateFile::read(&dir)?;
        let files = Files::new(dir);
        let (pins, token) = (files.pins()?, files.token());
        match output {
            OutputFormat::Json => reports.push(report(store, &files, &state, pins.as_ref())),
            OutputFormat::Plain => show(
                store,
                &files,
                &state,
                pins.as_ref(),
                token.is_ok_and(|t| t.is_some()),
            ),
        }
    }
    match output {
        OutputFormat::Json => println!("{:#}", Value::from(reports)),
        OutputFormat::Plain if running.is_empty() => {
            println!("There is no running passless daemon with [sync].")
        }
        OutputFormat::Plain => {}
    }
    Ok(())
}

fn show(
    store: Option<&RunningSync>,
    files: &Files,
    state: &State,
    pins: Option<&Pins>,
    has_token: bool,
) {
    match store {
        Some(sync) => println!("Passkey store: {} {}", sync.backend, sync.store),
        None => println!("Not running:   {}", files.dir().display()),
    }
    match (&state.stopped, pins) {
        (_, None) => println!("Login:         {}", Stop::NotLoggedIn),
        (Some(why), _) => {
            println!("Stopped:       {why}");
            if let Stop::WaitsForYes { to } = why {
                println!("  Not sent yet: passkeys of {to}");
            }
        }
        (None, Some(_)) if !has_token => println!("Login:         {}", Stop::NotLoggedIn),
        (None, Some(_)) => println!("Login:         yes"),
    }
    if let Some(pins) = pins {
        println!(
            "Server:        {} ({}, key {})",
            pins.server, pins.store, pins.key.id
        );
    }
    let last = state
        .last_success
        .map(|at| unix_seconds().saturating_sub(at));
    match last {
        Some(seconds @ ..120) => println!("Last answer:   {seconds} seconds ago"),
        Some(seconds @ ..7200) => println!("Last answer:   {} minutes ago", seconds / 60),
        Some(seconds) => println!("Last answer:   {} hours ago", seconds / 3600),
        None => {}
    }
    if let Some(ahead) = state.ahead {
        println!("Clock:         {} the server's", clock_difference(ahead));
    }
    if let (Some(to), Some(pins)) = (&state.destination, pins) {
        show_sites(&to.sites, &to.exclude, pins);
    }
    println!("Passkeys:");
    for line in summary(state) {
        println!("{line}");
    }
}

fn report(store: Option<&RunningSync>, files: &Files, state: &State, pins: Option<&Pins>) -> Value {
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut refused = BTreeMap::<String, usize>::new();
    for item in state.items.values() {
        *counts.entry(status_name(item.status)).or_default() += 1;
        if let Status::Refused(why) = item.status {
            *refused.entry(why.to_string()).or_default() += 1;
        }
    }
    let deletion = |item: &&Item| item.mark == Some(Mark::Deleted);
    json!({
        "directory": files.dir(),
        "running": store.map(|sync| json!({ "backend": sync.backend, "store": sync.store })),
        "logged_in": pins.is_some()
            && !matches!(state.stopped, Some(Stop::LoginLost | Stop::NotLoggedIn)),
        "server": pins.map(|pins| json!({
            "url": pins.server, "store": pins.store, "key": pins.key.id,
        })),
        "stopped": state.stopped,
        "last_success": state.last_success,
        "clock_ahead": state.ahead,
        "sites": state.destination.as_ref().map(|to| &to.sites),
        "exclude": state.destination.as_ref().map(|to| &to.exclude),
        "passkeys": counts,
        "refused": refused,
        "deletions_waiting": state.items.values().filter(deletion).count(),
        "missing_at_server": state.lost.len(),
        "unknown_here": state.unknown,
        "not_from_sync": state.not_synced,
    })
}
