# Agent lock order

Every mutex, `RwLock` and condvar in `cmd/passless/src/agent/` (plus the human operation lock in
`main.rs` that same-user profiles share) is listed here with its place in one acquisition order. A
thread may acquire a lock only when every lock it already holds ranks lower. Two locks of the same
rank never nest. This is plan finding V-M1 of `docs/plans/agent-delegation-implementation.md`.

The order is checked in debug builds by `lock_order.rs`: tracked acquisitions declare their
`LockLevel`, and an acquisition that breaks the order panics before the thread blocks. The checks
compile away in release builds. Tests drive the ceremony, reload and launch paths through these
checks (for example `sign_path_follows_the_lock_order`, and the `lock_order` unit tests).

## Rules

1. **Ascending order.** Acquire in the order of the table below. `T` marks locks whose
   acquisitions are tracked by `lock_order.rs`.
2. **Policy locks are leaves.** No policy guard is held across any other acquisition, including
   another policy lock. `PolicyRuntime` helpers that touch several of its maps take them one after
   another and release each before the next (`principal_exit`, `reload`).
   The only policy lock held across others is `reload_lock`, which ranks below them.
3. **No lock across a wait on a human, an escalation or a join.** A joined duplicate waits on its
   in-flight slot's condvar holding no other lock, and suspends its request permit for the wait
   (atomic counters, at most four duplicates per slot; `InFlight::join`). An escalation waiter (`Waiter::wait`) holds no
   lock either: it parks on the escalation mutex's condvar, which is a leaf, and wakes at least
   every 250 ms to re-check its cancellation, deadline and session with the mutex released.
4. **The backend operation lock is held only for the bounded key-use section.** In same-user mode
   it is the human authenticator's operation lock (`main.rs`), so agent ceremonies do take it:
   invariant 17 requires counters and credential updates to share the backend lock. They take it
   only after the replay key and budget are claimed, for credential selection, the audit
   reservation, the pre-key-use re-check and key use (`SignHandler::sign_fresh`,
   `RegisterHandler::register_fresh`). They never take it while waiting for a duplicate, an
   escalation, a human or the browser manager, and never while holding a policy, session or
   registry guard. The browser lease is activated after the operation lock is released
   (`BrowserLeaseActivation`), and only until it has succeeded once. The human path recovers a
   poisoned operation lock (`main.rs::lock_operation`), because it guards no data, and a
   poisoned credential storage or PIN storage lock (`storage::lock_shared_storage`,
   `pin_storage::lock_pin_storage`; the soundness argument is on those functions), and the TPM
   context and pass Git-sync state locks inside the backends (see the table). Release builds
   abort on panic, so the code that runs under these locks on the agent side is kept panic-free
   (no `expect`, `unwrap` or fallible indexing; ADR 0014 section 14, invariant 23).
5. **The audit gate is a terminal leaf.** `AuditGate::record` may be called with any of the locks
   above held. It never acquires a lock outside the audit gate. Inside it, `append_lock` serializes
   whole records, including segment rotation and the deletion of old segments. `delete_lock` keeps the
   files in place while they are verified or exported: `record` takes it under `append_lock`, and
   only tries to, except on a full disk; a reader takes it without `append_lock`. With `audit_stdout` it also takes the queue lock of
   `AuditStdout`, a leaf held only to add a record: the output is written by a thread that holds no
   lock. The accounts of `AuditQuota` (`quota.rs`) are a leaf too, and never held while a record is written. A ceremony's records go through one
   `CeremonyAudit` (`operation_audit.rs`, ADR 0014 section 12): a refusal (`policy.deny`) and the
   reservation (`policy.allow`) are written where the ceremony stands, as before; the terminal
   record (`operation.terminal`) is written once by the ceremony's exit point
   (`SignHandler::sign_parked`, `RegisterHandler::register_parked`) after every lock the ceremony
   took has been released, or by the audit's drop guard if the ceremony unwinds. `CeremonyAudit`
   adds no lock of its own: its state is a `RefCell` touched only by the ceremony's own thread, and
   the epochs it records are atomics. A refusal passes through the session's refusal ledger
   (rank 85, a leaf, `refusal_ledger.rs`) to be coalesced; the ledger only counts under its mutex
   and every record it leads to (the refusal in full, or a summary) is written after the mutex is
   released.
6. **Key-use gates.** From the pre-key-use re-check to the end of key use (the signature, or the
   credential write), a ceremony holds the read side of its session's gate and of the revocation
   epoch gate. `AgentSession::revoke` and `PolicyRuntime::bump_revocation_epoch` take the write
   side. A revocation therefore either happens before the re-check, which then fails, or waits
   for the key use that already passed it. Once a revocation has returned, no operation it
   revoked can use a key. The gates are never held across a join, an escalation wait, a human or
   the browser manager.

## Order

| Rank | Lock | Declared at | Notes |
|---|---|---|---|
| 5 T | The profile's session slot, `ProfileRuntime::sessions` | `runtime.rs` (`ProfileRuntime`) | Held for short sections only, so that a session can be listed and ended at any time. The launch of a session holds it from its look at `enabled` to the new entry. `handle_principal` finds and verifies the session under it, copies what the request needs and releases it before it handles the request (only `Authority` is answered under it, from memory). A browser launch takes it again for its first and last step (see "Browser launch"), and `BrowserControl` before it hands out the answer. A parked `RequestAccess`, and the check after a pre-request was admitted (the session may have ended since the slot was released), take it alone, with nothing held, to check that its session is still alive. It is the outermost runtime lock. |
| 6 T | `completed_sessions` (how ended principal sessions ended) | `runtime.rs` (`AgentRuntime.completed_sessions`) | A leaf. Every end path (exit, reap, terminate, revoke, profile disabled, shutdown) records a session's end under its profile's session slot (5), in the same critical section that removes the session from the slot (`end_session_in_slot`), so `WaitPrincipal` and `SessionEnd`, which look in the slot and then here, always find a session in one place or the other. `WaitPrincipal`, `SessionEnd` and the runtime loop's pruning take it alone. |
| 10 T | `ProfileRuntime::lifecycle_lock` | `runtime.rs` (`ProfileRuntime`) | Held for short sections only, never across the start of a browser. It makes the profile's unfinished launches (`ProfileRuntime::launches`) and its browser bookkeeping (35) change together. |
| 20 T | Backend operation lock | `backend.rs` (`CredentialBackendHandle.operation_lock`); the human one in `main.rs` (`ServiceHandler.operation_lock`) | See rule 4. Admin credential handlers take it before storage. |
| 25 | Human `ServiceHandler.service` | `main.rs` | Human CTAP path only: operation lock, then service, then storage. |
| 30 T | `BrowserProcessManager` | `runtime.rs` (`AgentRuntime.browser_manager`) | Status, control, bookkeeping of leases and the runtime loop, for short sections: nothing waits for a browser under it. A launch copies what it needs out of the manager (`BrowserLauncher`), starts the browser and hands in the finished lease (`adopt`). The thread that looks at the size of the profiles (`profile_size_loop`) copies their directories out, and reads the disk with nothing held. Closing takes the lease out of the manager first (`take_revoked`, `take_dead`) and stops the browser after the lock is released (`finish_closing`). During a ceremony it is taken only by `BrowserLeaseActivation::activate`, after the operation lock is released, and only until the lease is active. `browser-control` (`cdp_round_trip_shared`) takes it only to check and write the request, to process what the browser wrote and to finish. These steps never wait for the browser: what it does not read stays in a queue of the lease, and the pipe to it does not block. It waits without it, polling its own duplicate of the CDP pipe's descriptor, and checks at least every 100 ms that the lease is still open: a `Runtime.evaluate` that awaits a WebAuthn ceremony would otherwise hold it while the ceremony waits for it in `activate` (a deadlock until the call's timeout). The lease's `cdp_busy` flag serialises the calls of one lease instead (a second one gets `Busy`). No rank changes. |
| 35 | Profile bookkeeping: `active_browser`, `shared_browsers` | `runtime.rs` (`ProfileRuntime`) | Short sections. They never nest with each other. `Launches::unfinished` is of the same rank; its condvar is waited on with nothing held. |
| 40 T | Backend credential storage, and `pin_storage` | `backend.rs`, `runtime.rs` (`ProfileRuntime.credential_storage`) | The browser launch reads storage with nothing else held. Ceremonies release storage before key use (see "Fixed in P5"). |
| 45 T | `AgentRuntime::agent_config` (`RwLock`) | `runtime.rs` | Read for the live profile configuration on launch. A reload holds the write guard across `PolicyRuntime::reload` and releases it before closing browsers. |
| — | `AgentRuntime::config_watch` | `runtime.rs` | A leaf: the text of the configuration file that was applied or seen last. A reload takes it under `agent_config` (45), so that the thread that looks at the file (`config_loop`) never applies an older text after a newer one. That thread takes it alone, and reads the file with nothing held. |
| 46 T | `ProfileSet::profiles` (`RwLock`) | `runtime/profile_set.rs` | A leaf. Held to copy references (`Arc<ProfileRuntime>`) out, or to add and remove profiles, and never while a profile is used. See "The set of profiles". |
| 50 T | `SignContextRegistry` maps: `entries`, `registration_entries`, `revoked_registrations`, `revoked_signs` | `sign.rs` | They never nest. Each guard is released before the next map is locked and before a session is revoked. |
| 55 T | `RequestLimiter::profiles` | `capacity.rs` | Per-profile request counters; a short section with nothing nested. |
| 60 T | `AgentSession::state` (replay table and budget) | `session.rs` | Taken by `claim`, `record_completion` and `operations_used`. Never held across the in-flight slot. |
| 64 T | `GrantedRulesStore::writers[profile]` | `granted_rules.rs` | One per profile. Held across the store file write, its reload and the view swap (71); released before the grant or revocation epoch is bumped. |
| 65 T | `InFlight::outcome` and its condvar | `session.rs` | Joined duplicates park here, holding nothing else. The original publishes here first and only then records completion in the session table. |
| 66 T | `AgentSession::key_use` gate (`RwLock`) | `session.rs` | Rule 6. Read by a ceremony from the re-check to the end of key use; write by `AgentSession::revoke` (called after registry guards are released or, in `revoke_all`, under them). |
| 68 T | `PolicyRuntime::reload_lock` | `policy_engine.rs` | Serializes reloads. It is held across the epoch gate and the policy locks of rank 70. |
| 69 T | `PolicyRuntime::key_use_gate` (`RwLock`) | `policy_engine.rs` | Rule 6. Read by a ceremony after its session gate; write by `bump_revocation_epoch` (under `reload_lock` on a reload). |
| 70 T | `PolicyRuntime`: `current` (`RwLock`), `grants` | `policy_engine.rs` | Leaves (rule 2). `grants` may call the audit gate. |
| 71 T | `GrantedRulesStore::views` (`RwLock`) | `granted_rules.rs` | A leaf. Read by resolution (after the policy guard of rank 70 is released) and by the admin `grants` handlers; written by a store write under its writer (64). |
| 72 T | `ReadinessRegistry::entries` and its condvar | `transport/readiness.rs` | A leaf. The hello path records into it and the launch path reads or waits on it (`status` possibly under `browser_manager`, 30; `wait_attached` with nothing held). Waiters park on its condvar holding nothing else. The hello path never takes the lifecycle lock or the browser manager. `browser-control` reads a lease's state here (`interception_state`) under the browser manager, which the order allows (30 then 72); the pipe-mode `EnsureBrowser` path takes exactly the locks of the port-mode one, so the pipe-mode principal browser needs no change of the order. |
| 74 T | Sign transport: `Shared::connections` and each `Connection::in_flight` | `transport/mod.rs` | Leaves; they never nest with each other. Short map sections only: a connection to supersede is cloned out before it is closed. |
| 76 T | A transport connection's write mutex (`Connection::writing`) | `transport/mod.rs` | A leaf. Held across one frame write, bounded by the 5 s write timeout. `closed` is set under it, so no frame follows a close. |
| 80 T | `EscalationService::inner` and its condvar `changed` | `escalation.rs` | A leaf. It must never be taken with the operation lock, a policy guard or a session guard held. Waiters park on its condvar holding nothing else and call their `cancelled`/`still_valid` checks with it released. No audit record, store write, prompt show or withdrawal and no D-Bus call happens under it: state changes are made under it and their effects run after it is released. The registration prompt's passkey count (review L4) is one such effect: the `StoreCounter` takes the storage lock (40) just before the prompt is shown, so `run` must be reached with no lock held. A wildcard registration's cap reservation (review L2) is a pair of atomics, not a lock. |
| 82 T | `NotificationPrompter::drivers` (per-profile driver channels) | `prompt.rs` | A leaf: only a channel send (and, on first use, a thread spawn) happens under it. Called by the escalation service after its mutex is released. A failed driver spawn is reported to the sink only after this lock is dropped, because the sink re-enters the prompter (a withdrawal, the next queued prompt). |
| — | `PreRequestRefusals::ledgers`, `PreRequestRefusals::parked` | `runtime/pre_request.rs` | Bookkeeping of pre-requests per principal session (refusal ledgers, parked calls). A map or set section only; never held across another lock. A removed ledger is dropped after the guard is released. |
| 85 T | `RefusalLedger::inner` (per session) | `refusal_ledger.rs` | A leaf (final review M2). `CeremonyAudit::deny` counts a refusal under it and releases it before any record is written; the pending summaries it returns (and `AgentSession::revoke`'s flush, and the ledger's drop) are written after it is released. Ranked above the key-use gates (66, 69) and the policy locks because a refusal can be raised with a key-use gate held; below the audit gate. Only the closure that builds a summary template runs under it, and it takes no lock (atomics). The runtime loop also sweeps the ledgers of tombstoned (revoked) sessions about once a second (`SignContextRegistry::flush_due_revoked_refusals`): it copies the ledger handles out under the tombstone maps (50) and then flushes each, so the audit gate is never reached under a registry lock (review L5). |
| 88 T | `SyncService::requests` (the requests of sync in progress, one for each profile, and the refusals recorded last) | `sync.rs` | Taken with nothing else held. Held across the record that ends a request, so that only the request or `SyncService::close` (the stop of the daemon) writes it. |
| 90 | `AuditGate`: `append_lock`, then `delete_lock`, then `closed`, `sequence`, `last_hash`, `writer`, `current_segment(_name)`, `segment_index`, `anchor`, `anchor_inode`, `segment_file_ino` | `audit.rs` | Terminal leaf (rule 5). |
| — | `Metrics` | `passless-core/src/metrics.rs` | A leaf: held to add a number or to copy them all, with any lock above held. `AdminRequest::Metrics` takes only this one, so it waits for no browser, storage or ceremony. |
| — | TPM `Context` mutex | `storage/tpm/portable/provider.rs`, `parent.rs`, `storage/tpm/mod.rs` | A leaf inside the TPM key provider and the TPM storage adapter. It is released before the call returns. A poisoned lock is recovered (`portable::context::lock_context`): the context is reusable after a failed call, the session settings are cleared and any transient objects the unwound call left loaded are flushed. |
| — | `Closer::waiting`, `Closer::refused_logged` | `peer_fd.rs` | Leaves. They are not held while a descriptor is closed or a thread is started. |
| — | `Launched` (the browsers that run) | `launched.rs` | A leaf. A launch records its browser in it as soon as it is started, with nothing held. A daemon that stops ends the browsers through it alone, before anything that can take longer than the daemon may take to stop; it sends the signals and waits for the browsers with the mutex released. |
| — | `CREATING` in `ensure_runtime_root` | `browser.rs` | A leaf, held while one launch looks for the directory of all browsers and creates it, so that another one does not find it before it is handed to the browser's user. |
| — | `PassGitSync` state | `storage/pass/sync.rs` | A leaf inside the pass backend. Recovered when poisoned. A one-call (implicit) Git-sync operation ends from a drop guard (`ImplicitOperation`), so a panic cannot leave its depth counter raised. |
| — | `loops`, `sign_server_handle`, `WorkerTracker.handles`, `pending_waits` | `runtime.rs` | Join-handle and bookkeeping locks. They never nest with the locks above. A `join()` under them only joins threads that do not take them. The pending waits are taken out of `pending_waits` before they are polled, which takes the session slots (5). |
| — | Prompt child: `Inbox::state` | `escalation_prompt.rs` | A separate process (the re-executed prompt child, or the validation probe). A leaf: it guards the stdin line queue and is never held across an await or another lock. |
| — | Relay (`sign-proxy`): `Relay::output`, `Relay::in_flight` | `bin/sign-proxy.rs` | A separate process. The two never nest: an id is retired or drained under `in_flight`, which is released before a frame is written under `output`. |

## Ceremony paths

**Sign** (`SignHandler::sign_with`, the check order of ADR 0014 section 9):

- Steps 1 to 6 (session, origin, grant, resolve, options, replay key and budget) take only leaf
  locks, one at a time: policy (70), granted-rules view (71), session (60) and audit (90).
- A duplicate then joins the in-flight slot (65), holding nothing else. Its request permit is
  suspended while it waits (an original parked on an escalation can take minutes), resumed after.
- **Parked wait** (`request`, ADR 0014 section 8.1). The escalation pre-checks read the
  granted-rules view (71) and take the escalation mutex (80), one at a time, before the replay
  key. The replay key is taken without budget (`claim_key`: session, 60). A fresh key then calls
  `join_or_create` (view 71, escalation 80, audit 90 for `escalation.requested`, one at a time)
  and parks in `Waiter::wait` on the escalation condvar holding **no other lock** (rule 3): no
  operation lock, storage, policy, session, gate or transport lock is held across the wait. The
  ceremony's capacity permit is suspended for the wait and resumed afterwards; it is a set of
  atomic counters, not a lock. Every 250 ms the waiter releases the escalation mutex and checks
  its cancellation, deadline and session validity (an atomic and the epoch). After approval it
  re-resolves (policy 70, view 71), claims the budget (session 60) and continues as a fresh key
  below. `the_human_operation_lock_is_free_while_a_waiter_is_parked` (`sign.rs`) takes the human
  operation lock and storage under the debug lock-order checks while a waiter is parked.
- A fresh key takes the operation lock (20), then storage (40). Under both it reads the RP's own
  credentials (`ByRp`; no other RP's credential is read), reads the granted-rules view (71) for the credentials registration grants pinned, and takes policy (70)
  and audit (90) for the reservation. For the pre-key-use re-check it takes the session gate
  (66) and the epoch gate (69), then policy (70) to re-resolve.
- The counter is written (`CredentialStorage::next_counter`; with Vault it may be tried again, for at
  most 10 seconds in all, since a revocation waits for the gates), storage is released, the
  pre-key-use re-check runs again, and the key provider signs. Then the gates and the operation lock are released.
- With no lock held, `BrowserLeaseActivation` takes `browser_manager` (30) until the lease is
  active. The assertion is released only if that succeeds.
- On completion it publishes to the in-flight slot (65) and records the outcome in the session
  (60), one after the other.

**Register** follows the same path without the lease activation; its gates are held until the
credential is written. A registration escalation parks like an authentication one (it is never
joined). After an approved registration has written its credential and released the operation
lock, storage and the gates, `record_registration_grant` persists the grant with nothing else
held: writer (64), then view (71), then audit (90).

**Sync** (`AdminRequest::Sync`, `sync.rs`) opens the sent passkey with no lock held. For a `local` store it
then takes the operation lock (20) and storage (40), as a sign-in does. For Vault it takes neither: it has a
Vault session of its own, and check-and-set in Vault decides between it and a sign-in. A flag without a lock
(`storage::vault::Outdated`) tells the profile's store to read Vault again. Each request is registered under
(88) before it starts, unless its profile has one already, and ends under (88) with all else released, where a
put or delete is recorded. The stop of the daemon waits a second for
the workers and then records those still registered.

**Sign transport** (`transport/mod.rs`). The connection's reader thread authenticates `hello`
through the registry maps (50) and the session and policy reads of the bearer, one at a time;
records the hello in the readiness registry (72); then, if it superseded another connection, takes
the connection table (74) to find it and that connection's write mutex (76) to close it. Each
`request` re-validates the bearer through the registry (50), is admitted by the request limiter
(55), and is tracked in the in-flight table (74); its ceremony then runs on its own thread with no
transport lock held, following the sign or register path above. The result is written under the
write mutex (76) alone. A close sets `closed` under the write mutex, releases it, and only then
takes the in-flight table (74) to cancel every request. The keepalive writer takes only the write
mutex.

**Browser launch** (`handle_ensure_browser`, `runtime/launches.rs`). A launch can take a minute, so
it holds no lock while it waits. A `LaunchTurn` takes their place: a session has one launch at a time
(a profile with a shared browser has one in all), and the next one waits for it with nothing held, at
most 40 s, then it is answered `busy`.

1. The turn is taken under the session slot (5) and `lifecycle_lock` (10), if the session
   is live and the profile enabled.
2. An existing lease is looked up in the bookkeeping (35) and the manager (30), one at a time. The
   wait for a reconnecting worker (`await_reattach`) parks on the readiness condvar (72) with nothing
   held.
3. The bearer is registered (50) under 5 and 10, after the same check as in step 1 and unless the
   launch was cancelled (`while_wanted`).
4. `<browser> --version`, the containment probe, the spawn, the CDP discovery, the wait for the
   extension worker's attached `hello` (`await_interception`) and the read of the storage (40) run
   with nothing held. The two long waits look whether the launch was cancelled, and the last one takes
   the manager for a moment at least every 250 ms to see whether the browser still runs.
5. The commit runs under 5 and 10 in `while_wanted`: the grant (70), the sign context (50), a look
   at the lease (30) and the bookkeeping (35), one at a time. Nothing in it waits.
6. The start URL is opened with nothing held, and the launch is checked once more.
7. For an MCP server in pipe mode the CDP relay is started under 5 and 10 in `while_wanted`, with the
   manager (30), also for the browser of step 2. The relay belongs to the lease, so whoever ends the
   session ends it with the browser. The start waits for nothing.

Whoever ends the session takes it out of the slot (5) first. Then, under `lifecycle_lock` (10), it
cancels the launches of the session and takes its browsers out of the bookkeeping
(`cut_off_sessions`; for whole profiles `close_browsers_of_profiles`), and closes what it found
with nothing held. When several sessions end together, all of them are cut off (their launches
cancelled, their leases taken out of the manager, their bearers revoked, their browsers and processes
signalled) before the first of them is waited for. So a launch is either cancelled, and its thread
closes what it still creates, or its browser was in the bookkeeping already. A launch is never waited
for.

The admin `browser launch` (`handle_launch_browser`) waits for every launch of the profile, has no
session to check, and otherwise follows the same steps, with `enabled` checked in step 1 and the
commit of step 5 under `lifecycle_lock` alone. If the lease was closed meanwhile, the commit fails and revokes its grant. Its lease is only in the
manager, where `close_browsers_of_profiles` finds it by its profile. A lease whose launch is not
finished is not given to it, and the runtime loop leaves the end of its browser to the launch. The
runtime loop reads the readiness registry (72) under `browser_manager` to find degraded leases (`poll_interception`),
then records their audit events (90).

**Granted rules** (`GrantedRulesStore::add`, `revoke`, `clear`). The profile's writer (64) is
held across the file write; under it the view is read and then swapped (71), one at a time. The
writer is released before `bump_grant_epoch` (an atomic) or `bump_revocation_epoch` (the epoch
gate, 69). After a revoke or clear the admin handler revokes stale sessions and closes browsers
exactly as a reload does (`revoke_stale_bearers_and_close_browsers`, below). A clear also calls
`EscalationService::cancel_profile`, and a revoke `EscalationService::cancel_rp` for its RP
(escalation mutex 80, then the prompt driver table 82), after the store call has returned, with
no lock held. The writer also guards the revocation generations: a revoke bumps its RP's and a
clear the profile's, under the writer, and `add_unless_revoked` compares an escalation's
`RevokeToken` with them under the same writer before it writes (review M-c, M-d). The lock order
is unchanged.

**Escalation** (`EscalationService`; the ceremony side is the parked wait above). `join_or_create`
reads the granted-rules view (71) through the grant writer, takes the store's writer (64) alone to
capture the RP's `RevokeToken`, and takes the escalation mutex (80) twice, never together: once to
check the cooldown, once to admit the request. The
`escalation.requested` record (90) is written with nothing held. A waiter parks on the escalation
condvar holding nothing else. A prompt report runs on the profile's prompt driver thread, which
holds no lock: the approval takes the escalation mutex to move the entry to `Deciding`, releases
it, records `escalation.approved` and `granted_rule.add` (90, the latter before the store write),
takes the escalation mutex once more only to check that the entry is still `Deciding` (a reload or
a grant clear may have cancelled it; the mutex is released before the write), persists the grant
(`GrantedRulesStore::add`: writer 64, then view 71; the grant epoch is an atomic), and takes the
escalation mutex again to publish the outcome. If the entry was cancelled in between, the grant
is revoked again after the mutex is released (`GrantedRulesStore::revoke_request`: writer 64, then
view 71; the revocation epoch is bumped after the writer is released) and `granted_rule.revoke` is
recorded (90). A panic anywhere in the approval finishes the entry as denied from a drop guard
(escalation mutex, then the audit gate, one at a time). The cooldown and withdrawal maps are
pruned on every insert and capped at 4096 entries each, under the same mutex. The withdrawal map
evicts its oldest entry past the cap; the cooldown map never evicts a live cooldown: admission
refuses a new escalation while live cooldowns plus live escalations fill it (review L1). The count is
also per profile (256 live cooldowns plus live escalations each; review M-e), so a profile at its
quota is refused alone and the global 4096 is only a backstop. Prompt shows and withdrawals take only the driver table (82), after the escalation mutex
is released. A reload that changed the policy calls `cancel_profile` after the configuration
lock (45) and `reload_lock` (68) are released: it takes the escalation mutex (80) and then
withdraws the prompts (82).

**Pre-requests** (`PrincipalRequest::RequestAccess`, ADR 0014 amendment section 2.3;
`runtime/pre_request.rs`). The handler releases the session slot (5) first. It reads
`agent_config` (45), resolves (policy 70, view 71) and, for `register`, the profile's
`shared_browsers` bookkeeping (35), one at a time. `EscalationService::pre_request` then follows
`join_or_create` exactly (view 71 through the grant writer, writer 64 for the revoke token, the
escalation mutex 80 twice, the audit gate 90 with nothing held) and attaches a detached waiter: no
thread parks on the escalation. A requester that waits (`wait_pre_request`) parks on the escalation
condvar holding nothing else, wakes at least every 250 ms, and checks its session with the
escalation mutex released by taking the session slot (5) alone. Deadlines and token
lifetimes are enforced by `sweep_pre_requests` (the runtime loop, about every 50 ms, and every
pre-request call): escalation mutex, then prompt withdrawals and audit records after it is released.
After the request is admitted, `pre_request_while` checks the session with no lock held and, if it
ended meanwhile, runs `principal_session_ended` (escalation mutex, then the audit gate). A token
is looked for by `has_pre_approval` (escalation mutex alone) before the replay key and consumed by
`take_pre_approval` once the key is fresh, with no lock held: the escalation mutex, released, then
the audit gate. `pre_approval.issued` is written by an effect after the mutex is released, and
the token becomes usable only after it. The bearer's owner is read
through `AgentSession::owning_principal_session` (policy grants, 70, alone); the pre-key-use
re-check reads it again under the session and epoch gates (66, 69), which rank below it. A principal
session's end (`cut_off_sessions`, before its lifecycle lock) takes the escalation mutex, and the
audit gate later, in `close_cut_off`; a lease revocation takes both, one after the other. A session's
end comes first, so what it drops is recorded with its reason and not with that of its lease. The
lease observer runs from `finish_closing`, right before the end of the lease is recorded, with nothing
held: policy grants (70), then the escalation mutex (80), then the audit gate (90).
The order is unchanged.

**Reload** (`handle_reload_policy`) takes these locks in this order:

1. `agent_config` write (45), and under it `config_watch` for a moment;
2. `reload_lock` (68);
3. each policy lock in turn (70), then the epoch gate (69) to bump the revocation epochs of the changed
   profiles, all together;
4. then everything is released, and `revoke_stale_sessions` takes the registry maps (50), one at a
   time: it removes the stale sign and registration bearers, records them in the `revoked_*`
   tombstone maps (so a late use is audited as `policy.deny(bearer_revoked)`, bounded per bearer)
   and returns the leases they were bound to;
5. `take_browsers_of_profiles` cancels the launches under way of the changed profiles and takes their browsers out of the
   bookkeeping, as at the end of a session; these and the returned leases are taken out of
   `browser_manager` (30) together, then revoked, audited, stopped and cleaned up with nothing held.
   A lease an admin launched lives only in the manager.

The admin `browser launch` (`handle_launch_browser`) asks the registry (50) whether a live bearer is
bound to the lease it found. A live lease with none (a revocation is closing it) is closed there and
a fresh browser launched.

## The set of profiles

`ProfileSet` (46) gives out references. Whoever has one can take the locks of the profile, wait for a
browser, or wait for Vault, and holds up nobody who wants another profile.

```mermaid
sequenceDiagram
    participant R as A request
    participant S as ProfileSet (46)
    participant D as Whoever removes profiles
    R->>S: get("one")
    S-->>R: a reference to the profile
    Note over R: works with the profile,<br/>with the set unlocked
    D->>S: remove_unused()
    Note over S: "one" has a reference: it stays
    R->>S: the reference is dropped
    D->>S: remove_unused()
    Note over S: no reference, no session, no browser:<br/>"one" is taken out
    S-->>D: the profile
    R->>S: get("one")
    S-->>R: nothing: not found
```

- A profile is taken out only under the write lock, and only if the set has the only reference to it
  (`Arc::get_mut`). A new reference needs the read lock. So no request ever works with a profile that has
  left the set, and a session or browser cannot start in one.
- With the only reference, `remove_unused` looks into the profile without its locks (`Mutex::get_mut`). So it
  takes none under 46.
- That holds for whoever keeps the reference as long as it uses a part of the profile. Two kinds of
  objects outlive it. A session is in the slot (5) of its profile, and a browser in its bookkeeping (35):
  a profile with one of them stays. A sign context (50) has the storage and the operation lock of the profile,
  not the profile: it ends with its browser, and what still runs then fails at the re-check before the key is used
  (rule 6).
- A browser that an administrator launched is only in `browser_manager` (30). Whoever removes profiles that can
  have one holds the manager meanwhile, and leaves those that have a lease in it.

## Fixed in P5

- **Storage and browser manager deadlock.** A sign held storage and then took `browser_manager`
  inside `AssertionActivatingKeyProvider`. A browser launch held `browser_manager` and then read
  storage. Signing now releases storage after the counter write and before key use.
- **Audit rotation deadlock.** `AuditGate::record` took `sequence`, `last_hash` and `writer`, while
  segment rotation took the reverse order, so two concurrent records could deadlock. Records are
  now serialized by `append_lock`. This also stops another record from interleaving between
  computing a sequence number and writing it.
- **Human lock held across the browser manager** (P5 review H1). Lease activation moved out of the
  key provider, after the operation lock is released.
- **Revocation between re-check and key use** (P5 review M1). The key-use gates (rule 6).
- **Nested policy locks.** `pending` and `pending_requests` were held while `intents` and `grants`
  were locked. These policy locks are now flat (`intents` and `pending` were removed with the
  principal intent protocol in P7, and `pending_requests` with the principal delegation
  protocol).

## Shared browser ownership (P10b, L5)

`SharedBrowserLease::owner_session` is the principal session that launched a `browser_scope =
"profile"` browser: the worker's bearer, the session grant and the bearer session behind it are
the owner's. `cleanup_browser_for_session` decides in `detach_session_from_shared`, under the
bookkeeping lock (35) alone, that the owner's exit (or the last session's) closes the browser, then
removes the other sessions' `active_browser` entries for that lease (35 again, not nested), and only
then, with nothing held, closes it, exactly as in the last-session case. All of the bookkeeping
happens under the lifecycle lock (10), and the order of the table above is unchanged.

## Known bounded waits (not deadlocks)

- Ending a session, disabling a profile or a reload waits for the browsers it closes to end: SIGTERM,
  500 ms, then SIGKILL, all browsers at once and with no lock held (`stop_browsers`). Their profiles
  are deleted right after, so they have nothing to save.
- The spawn of a process is handed to the long-lived launcher thread and waited for over a channel
  (`spawn_on_launcher_thread`, defect B1). That thread takes no lock, so the hand-off adds no lock
  edge. The launch of a principal session waits for it under its profile's slot (5): one `fork` and
  `exec`. Before the `exec` other processes of the new one's user can hold it up. If one stops it, it is
  killed after a few looks, 100 ms apart, and in any other case after 30 s (`EXEC_LIMIT`).
- The profile of a browser that ended is deleted by the thread that ended it, which can be the runtime
  loop. The time this takes grows with the number of files, which `agents.browser_profile_mib` limits,
  and it ends after 30 s, or 5 s after a directory was moved up in a tree that is too deep
  (`Dir::remove_tree`). The rest is deleted at the next start, or when the volume is full.
- A revocation waits for a key use that already passed its re-check (rule 6): one signature or
  one credential write.
- A pipe-mode `browser-control` request is checked and written under `browser_manager` (30)
  (`cdp_begin`), and so are the extension filter's own `Target.getTargetInfo` lookups and detaches
  (`cdp_filter.rs`; `cdp_begin`, `cdp_step`). The waits for the lookups' answers and for the
  request's hold no lock. The filter is plain state on the lease and takes no lock.
- A relayed browser (`cdp_relay.rs`) is served by a thread of its own, which owns the CDP pipes and
  the filter and takes no lock of this table but the audit gate's, for a refused request (rule 5).
  The manager talks to it through atomics, an eventfd and a mutex for its deadline, under which nothing
  else happens, and never waits for it. `cut_off` ends it before a record is written, and with nothing
  held it waits up to 200 ms for that (`wait_for_relays`). Before it starts, `serve_cdp_relay` writes
  `browser_lease.relay` with the session's slot (5) and `lifecycle_lock` (10) held, but not `browser_manager`:
  a slow disk must not keep the browsers of others from being ended. The end of this session waits for the write. `BrowserCookies` (`handle_browser_cookies`)
  takes `agent_config`, `active_browser` and `browser_manager` one after the other, then
  `browser_manager` once more to see whether the interception is attached, and waits for the browser's
  answer (at most `COOKIES_TIMEOUT`, 5 s) holding nothing. Then it looks whether the session is still
  live (5) and takes the audit gate (90), one at a time, also for a refusal, and answers with cookies
  only after `browser_cookies.read` is written.
- The human CTAP path holds the operation lock across a whole CTAP command, including its
  user-presence prompt. Agent ceremonies of same-user profiles queue behind it (rule 4 keeps the
  reverse from happening).
- A same-user sign holds the human operation lock (and storage) while it reads the target RP's
  credentials (`SignHandler::sign_fresh`: one `ByRp` read, as the RP ID is normalized the way the
  storage indexes key it; review M-f). Credentials of other RPs are never read or decrypted. With the `pass` backend that still
  decrypts each of the RP's own credentials (a GPG operation each), so an RP with many credentials
  makes the section longer and a human CTAP command queues behind it (final review M4). Pinning
  `credential_refs` does not skip the `ByRp` read of the RP. `RegisterHandler::register_fresh`
  does not walk the store: it reads only the credential IDs named by `excludeCredentials`, each by
  ID and then within the request's RP. A latency residual, documented in ADR 0014 section 15 and
  `docs/agents/same-user.md`.
