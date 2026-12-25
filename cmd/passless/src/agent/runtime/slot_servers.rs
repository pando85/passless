//! The MCP servers that run in browser slots: their start, which session has which, and their end.

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use passless_core::agent::protocol::{AdminResponse, ErrorCode, ProtocolError, RecommendedAction};
use passless_core::agent::{ExternalPrincipal, PrincipalSessionId, ProfileId};

use super::browser_ensure::no_slot;
use super::{AgentRuntime, Slots, validate_principal_executable};
use crate::agent::audit_events::RevokeReason;
use crate::agent::ipc::{AdminRequestContext, StdioFds};
use crate::agent::lock_order::{LockLevel, Tracked, lock};
use crate::agent::slot_server::{Over, SlotServer};

/// The servers, each with the session that it has now, or had last.
pub(super) type Servers = Vec<(PrincipalSessionId, Arc<SlotServer>)>;

impl Slots {
    fn servers(&self) -> Tracked<std::sync::MutexGuard<'_, Servers>> {
        lock(&self.servers, LockLevel::SlotServers)
    }
}

impl AgentRuntime {
    /// The MCP server of a session, if it runs in a slot. The browser of the session belongs there too.
    pub(super) fn server_of(&self, session_id: &PrincipalSessionId) -> Option<Arc<SlotServer>> {
        let servers = self.slots.as_ref()?.servers();
        let (_, server) = servers.iter().find(|(id, _)| id == session_id)?;
        Some(server.clone())
    }

    pub(super) fn handle_start_server(
        &self,
        session_id: &PrincipalSessionId,
        command: &[String],
        env: &[(String, String)],
        ctx: &AdminRequestContext,
    ) -> Result<AdminResponse, ProtocolError> {
        let slots = self.slots()?;
        let owner = self.owner_of(session_id)?;
        let (Some(stdio), Some(link)) = (&ctx.stdio_fds, &ctx.link) else {
            return Err(bad_request("start_server: no descriptors came with it"));
        };
        let program = validate_principal_executable(&command[0], self.daemon_uid)?;
        let program = program
            .to_str()
            .ok_or_else(|| bad_request("start_server: the program's path is not UTF-8"))?;
        let mut args = command.to_vec();
        args[0] = program.to_string();

        // Whoever starts one may just have ended another, whose slot is free then.
        self.end_servers();
        if self.server_of(session_id).is_some() {
            return Err(conflict("the session has an MCP server already"));
        }
        let start = || {
            let (slot, events) = slots
                .pool
                .wait_for_slot(&|| self.shutdown.load(Ordering::Acquire))
                .map_err(|why| (false, busy(no_slot(why, None).to_string())))?;
            let pipes = pipes(stdio).map_err(|e| (false, e))?;
            match slot.start_server(args.clone(), env.to_vec(), pipes) {
                Ok(listener) => Ok((slot, events, listener)),
                // The program can be at fault, or the slot.
                Err(why) => Err((slot.is_gone(), internal(&why))),
            }
        };
        let started = start().or_else(|(lost, e)| match lost {
            true => {
                log::warn!("an MCP server did not start: {e}; trying another browser slot");
                start().map_err(|(_, e)| e)
            }
            false => Err(e),
        });
        let (slot, events, listener) = started?;
        let link = link
            .try_clone()
            .map_err(|e| internal(&format!("cannot copy the link: {e}")))?;
        let (number, uid) = (self.next_server.fetch_add(1, Ordering::Relaxed), slot.uid());
        let place = (Arc::new(slot), events);
        let profile_id = owner.0.clone();
        let server = SlotServer::serve(number, owner, place, listener, UnixStream::from(link))
            .map_err(|e| internal(&format!("cannot serve the MCP server: {e}")))?;
        {
            let mut servers = slots.servers();
            // Another request may have started one meanwhile.
            if servers.iter().any(|(id, _)| id == session_id) {
                drop(servers);
                server.end();
                return Err(conflict("the session has an MCP server already"));
            }
            servers.push((session_id.clone(), server));
        }
        log::info!(
            "session {session_id} for profile {profile_id}: its MCP server runs in the browser slot of \
             user {uid}"
        );
        Ok(AdminResponse::ServerStarted { server: number })
    }

    pub(super) fn handle_bind_server(
        &self,
        number: u64,
        session_id: &PrincipalSessionId,
    ) -> Result<AdminResponse, ProtocolError> {
        let slots = self.slots()?;
        let (profile_id, external_principal) = self.owner_of(session_id)?;
        let mut servers = slots.servers();
        if servers.iter().any(|(id, _)| id == session_id) {
            return Err(conflict("the session has an MCP server already"));
        }
        let bound = servers
            .iter_mut()
            .find(|(_, server)| server.number == number && server.over().is_none());
        let Some((session, server)) = bound else {
            return Err(ProtocolError::new(
                ErrorCode::NotFound,
                "the MCP server is over",
                RecommendedAction::Abort,
            ));
        };
        // The pages and files of one user are none of another's.
        if server.profile_id != profile_id || server.external_principal != external_principal {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "the MCP server belongs to another profile or user",
                RecommendedAction::Abort,
            ));
        }
        *session = session_id.clone();
        Ok(AdminResponse::ServerBound)
    }

    /// End the servers that are over, and the browsers in their slots.
    pub(super) fn end_servers(&self) {
        let Some(slots) = &self.slots else {
            return;
        };
        let over: Servers = slots
            .servers()
            .extract_if(.., |(_, server)| server.over().is_some())
            .collect();
        for (session_id, server) in over {
            // A browser whose slot was lost has crashed, and is found as such.
            if server.over() != Some(Over::SlotLost)
                && let Some(profile) = self.profiles.get(&server.profile_id)
            {
                let lease_id = {
                    let _lifecycle = lock(&profile.lifecycle_lock, LockLevel::ProfileLifecycle);
                    self.forget_browser_of_session(profile, &session_id)
                };
                self.close_leases(lease_id.as_slice(), RevokeReason::PrincipalExit);
            }
            server.end();
        }
    }

    /// End all servers, when the daemon stops.
    pub(super) fn stop_servers(&self) {
        let Some(slots) = &self.slots else {
            return;
        };
        let servers = std::mem::take(&mut *slots.servers());
        servers.iter().for_each(|(_, server)| server.end());
    }

    fn slots(&self) -> Result<&Slots, ProtocolError> {
        self.slots
            .as_ref()
            .ok_or_else(|| bad_request("this daemon has no browser slots"))
    }

    /// The profile and the user of a session that lives.
    fn owner_of(
        &self,
        session_id: &PrincipalSessionId,
    ) -> Result<(ProfileId, Option<ExternalPrincipal>), ProtocolError> {
        self.managed_sessions
            .iter()
            .find_map(|(profile_id, sessions)| {
                let sessions = lock(sessions, LockLevel::ManagedSession);
                let session = sessions.iter().find(|s| s.session_id == *session_id)?;
                Some((profile_id.clone(), session.external_principal.clone()))
            })
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::NotFound,
                    format!("session '{session_id}' not found"),
                    RecommendedAction::Retry,
                )
            })
    }
}

/// Copies of the server's standard streams. A slot gets nothing but pipes: it could change a terminal or a
/// file for whoever else has it.
fn pipes(stdio: &StdioFds) -> Result<[OwnedFd; 3], ProtocolError> {
    let copy = |fd: &OwnedFd| {
        // SAFETY: a zeroed stat is valid, and the pointer is to it.
        let mode = unsafe {
            let mut stat: libc::stat = std::mem::zeroed();
            match libc::fstat(fd.as_raw_fd(), &mut stat) {
                0 => stat.st_mode,
                _ => 0,
            }
        };
        if mode & libc::S_IFMT != libc::S_IFIFO {
            return Err(bad_request("start_server: a standard stream is not a pipe"));
        }
        fd.try_clone()
            .map_err(|e| internal(&format!("cannot copy a pipe: {e}")))
    };
    Ok([
        copy(&stdio.stdin)?,
        copy(&stdio.stdout)?,
        copy(&stdio.stderr)?,
    ])
}

fn bad_request(why: &str) -> ProtocolError {
    ProtocolError::new(ErrorCode::BadRequest, why, RecommendedAction::FixRequest)
}

fn conflict(why: &str) -> ProtocolError {
    ProtocolError::new(ErrorCode::Conflict, why, RecommendedAction::Abort)
}

fn busy(why: String) -> ProtocolError {
    ProtocolError::new(ErrorCode::Busy, why, RecommendedAction::RetryWithBackoff)
}

fn internal(why: &str) -> ProtocolError {
    ProtocolError::new(ErrorCode::Internal, why, RecommendedAction::Retry)
}
