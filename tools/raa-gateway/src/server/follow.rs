//! The changes of the config file that are applied while the gateway runs (`reload_on_change`): who the users of
//! the identity providers are, and the rules.
//!
//! A file is applied as a whole or not at all. The sessions of those who would not get them any more end; all
//! others go on.

use super::Gateway;

use crate::config::{FollowedFile, NotApplied};
use crate::daemon::daemon_profiles;
use crate::oidc::{Oidc, Unlisted};
use crate::token::{Principal, TokenFile};

use passless_core::config_watch::{self, ConfigWatch, Look};

use std::sync::Arc;

/// Before a file that waits for the daemon is looked at again: so many looks.
const DAEMON_LOOKS: u32 = 6;
/// For what only the start of the gateway knows better.
const NO_ANSWER: &str = "the passless daemon does not say which profiles it has";

/// Tell of static tokens that share the profile of a rule, or that the sync shuts out.
pub fn warn_of_shared_profiles(oidc: &Oidc, tokens: &TokenFile) {
    let with = |profile: String| {
        let tokens = tokens.tokens.iter();
        tokens.filter(move |token| token.profile == profile)
    };
    for (rule, profile) in oidc.rule_profiles() {
        for token in with(profile.clone()) {
            log::warn!(
                "token '{}' uses the profile '{profile}' of {rule}: they share its passkeys",
                token.id
            );
        }
    }
    for (user, profile) in oidc.sync_profiles() {
        for token in with(profile.clone()) {
            log::warn!(
                "token '{}' is refused: its profile '{profile}' is for the passkeys that {user} syncs",
                token.id
            );
        }
    }
}

/// Apply the changes of the file for as long as the gateway runs.
pub(super) async fn follow(gateway: Arc<Gateway>, mut file: FollowedFile) {
    let mut watch = ConfigWatch::default();
    // One that waits for the daemon, and the looks until its next try.
    let mut waits: Option<(String, u32)> = None;
    let mut refused = None;
    let metrics = gateway.audit.metrics();
    metrics.config(true, Some(0));
    loop {
        tokio::time::sleep(file.interval).await;
        let path = file.path.clone();
        let content = tokio::task::spawn_blocking(move || config_watch::read(&path)).await;
        let content = content.unwrap_or_else(|e| Err(e.into()));
        let content = match watch.look(content) {
            Look::Changed(content) => content,
            Look::Unreadable(e) => {
                metrics.config(false, None);
                log::error!("cannot read {}: {e}", file.path.display());
                (waits, refused) = (None, None);
                continue;
            }
            Look::Nothing => match waits.take() {
                Some((content, 0)) => content,
                Some((content, looks)) => {
                    waits = Some((content, looks - 1));
                    continue;
                }
                None => continue,
            },
        };
        waits = None;
        match gateway.apply(&mut file, &content).await {
            Ok(()) => {
                metrics.config(true, Some(0));
                refused = None;
            }
            Err(Refused {
                why,
                waits_for_daemon,
            }) => {
                let losing = why.next.as_deref();
                let losing = losing.map(|next| gateway.config.oidc.losing_access(next));
                metrics.config(false, losing.as_ref().map(Vec::len));
                let losing = losing.unwrap_or_default();
                if waits_for_daemon {
                    waits = Some((content, DAEMON_LOOKS));
                }
                if refused.as_ref() != Some(&why) {
                    log::error!("{}", refusal(&file, &why, &losing));
                    refused = Some(why);
                }
            }
        }
    }
}

struct Refused {
    why: NotApplied,
    /// It may be applied later, although it stays as it is.
    waits_for_daemon: bool,
}

fn refusal(file: &FollowedFile, why: &NotApplied, losing: &[String]) -> String {
    let path = file.path.display();
    let mut text = format!("nothing of the changed {path} is applied: {}", why.reason);
    if !losing.is_empty() {
        text += &format!(
            "; these would lose their access or get another one, and STILL HAVE it: {}",
            losing.join(", ")
        );
    }
    text
}

impl Gateway {
    async fn apply(
        self: &Arc<Self>,
        file: &mut FollowedFile,
        content: &str,
    ) -> Result<(), Refused> {
        let changed = file.next(content).map_err(|why| Refused {
            why,
            waits_for_daemon: false,
        })?;
        let Some((settings, next)) = changed else {
            return Ok(());
        };
        if let Err(reason) = self.has_profiles_of(&next).await {
            return Err(Refused {
                why: NotApplied {
                    reason,
                    next: Some(settings.oidc),
                },
                waits_for_daemon: true,
            });
        }
        let unlisted = self.config.oidc.follow(&next);
        for user in &unlisted {
            self.tell_of(user);
        }
        let ended = self.end_changed();
        log::info!(
            "the changed users and rules of {} are in force; {ended} session(s) end",
            file.path.display()
        );
        if let Ok(tokens) = self.load_tokens().await {
            warn_of_shared_profiles(&self.config.oidc, &tokens);
        }
        file.settings = settings;
        Ok(())
    }

    /// Whether the daemon has the profiles that are new in `next`. If not, sessions would fail here that another
    /// gateway can open. Not asked if there are none: a user who is blocked must not wait for it.
    async fn has_profiles_of(&self, next: &Oidc) -> Result<(), String> {
        let now = self.config.oidc.profiles();
        let mut new = next.profiles();
        new.retain(|(_, profile)| !now.iter().any(|(_, known)| known == profile));
        if new.is_empty() {
            return Ok(());
        }
        let passless = self.config.wrapper.program.clone();
        let known = tokio::task::spawn_blocking(move || daemon_profiles(&passless)).await;
        let known = known.ok().flatten().ok_or(NO_ANSWER)?;
        match new.iter().find(|(_, profile)| !known.contains(profile)) {
            Some((owner, profile)) => Err(format!(
                "{owner} uses the profile '{profile}', which the passless daemon does not have"
            )),
            None => Ok(()),
        }
    }

    /// Say whether somebody who is not listed any more still has access: a rule may match them.
    fn tell_of(&self, unlisted: &Unlisted) {
        let sessions: Vec<_> = self.lock_sessions().values().cloned().collect();
        let mut theirs = sessions
            .iter()
            .filter(|session| session.principal.token_id == unlisted.principal);
        let now = theirs.next();
        let now = now.map(|session| self.config.oidc.again(&session.principal));
        match still_allowed(unlisted, now.as_ref().map(Option::as_ref)) {
            Ok(text) => log::warn!("{text}"),
            Err(text) => log::info!("{text}"),
        }
    }
}

/// Whether somebody who is not listed any more is still allowed (`Ok`), as text for the log. `now`: what the claims of
/// their session give them now, if they have one.
fn still_allowed(unlisted: &Unlisted, now: Option<Option<&Principal>>) -> Result<String, String> {
    let user = &unlisted.user;
    let but = match now {
        _ if !unlisted.has_rules => {
            return Err(format!(
                "{user} is no longer listed, and has no access any more"
            ));
        }
        Some(None) => {
            return Err(format!(
                "{user} is no longer listed, and no rule allows them"
            ));
        }
        Some(Some(now)) => format!("{} (profile '{}')", now.chosen_by(), now.profile),
        None => " if a rule matches their token".into(),
    };
    Ok(format!(
        "{user} is no longer listed, but still allowed{but}; to block them: blocked = true"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::token::{Credential, TokenClaims};

    #[test]
    fn whoever_is_only_deleted_may_still_be_allowed() {
        let unlisted = |has_rules| Unlisted {
            user: "user 'bob-id' of 'idp'".into(),
            principal: "oidc:idp:bob-id".into(),
            has_rules,
        };
        let by_rule = Principal {
            token_id: "oidc:idp:bob-id".into(),
            profile: "team".into(),
            server: None,
            credential: Credential::Oidc {
                unlock_store: false,
            },
            rule: Some(1),
            max_sessions: None,
            claims: TokenClaims::default(),
        };
        assert_eq!(
            still_allowed(&unlisted(true), Some(Some(&by_rule))).unwrap(),
            "user 'bob-id' of 'idp' is no longer listed, but still allowed by rule 1 (profile 'team'); to block them: \
             blocked = true"
        );
        // Without a session nobody knows their claims.
        let unknown = still_allowed(&unlisted(true), None).unwrap();
        assert!(unknown.contains("still allowed if a rule matches their token; to block them"));
        assert!(still_allowed(&unlisted(true), Some(None)).is_err());
        assert!(still_allowed(&unlisted(false), None).is_err());
    }
}
