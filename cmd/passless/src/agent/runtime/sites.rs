//! What an agent may ask about sign-ins: where its profile may sign in (`PrincipalRequest::Sites`), and what
//! became of one (`AwaitSignIn` and `SignInResult`, see [`crate::agent::sign_ins`]).
//!
//! The list comes from the rules in force and the rules that a person granted, resolved as a sign-in
//! resolves them. It does not say where there is a passkey: with `*` that would show an agent at which
//! sites a person has accounts. It is not audited, like `Authority`.

use std::collections::BTreeSet;

use passless_core::agent::config::{LOCALHOST_RP_ID, validate_rp_id};
use passless_core::agent::protocol::{
    ErrorCode, GrantAction, PrincipalResponse, ProtocolError, RecommendedAction, SignInState,
    SignInStatus, Site, SiteAccess, SiteList,
};
use passless_core::agent::{BrowserScope, PrincipalSessionId, ProfileId, RuleAction};

use super::pre_request::Requester;
use super::{AgentRuntime, ProfileRuntime};
use crate::agent::audit_events::PolicyDenyReason;
use crate::agent::granted_rules::GrantedAction;

/// The most that the names of the sites take in an answer: with the rest of it they have to fit into
/// `MAX_MESSAGE_SIZE`, and a model reads them all.
const MAX_LIST_BYTES: usize = 8 * 1024;
/// What an entry takes besides the name of its site.
const ENTRY_BYTES: usize = 40;

/// `sign_in` of each site, cut to [`MAX_LIST_BYTES`]. Where the profile may sign in comes first: of a
/// list that is cut, that is the useful part.
fn site_list(access: Vec<(String, SiteAccess)>, other_sites: SiteAccess) -> SiteList {
    let mut list = SiteList {
        sites: Vec::new(),
        not_allowed: Vec::new(),
        other_sites,
        more_exist: false,
    };
    let (refused, open): (Vec<_>, Vec<_>) = access
        .into_iter()
        .partition(|(_, access)| *access == SiteAccess::NotAllowed);
    let mut left = MAX_LIST_BYTES;
    for (site, sign_in) in open.into_iter().chain(refused) {
        let Some(rest) = left.checked_sub(site.len() + ENTRY_BYTES) else {
            list.more_exist = true;
            break;
        };
        left = rest;
        match sign_in {
            SiteAccess::NotAllowed => list.not_allowed.push(site),
            sign_in => list.sites.push(Site { site, sign_in }),
        }
    }
    list
}

impl AgentRuntime {
    pub(super) fn sites_of(&self, profile_id: &ProfileId, profile: &ProfileRuntime) -> SiteList {
        let access = |action| match action {
            RuleAction::Allow => SiteAccess::Allowed,
            RuleAction::Request if !self.escalation.is_headless() => SiteAccess::AsksAPerson,
            RuleAction::Request | RuleAction::Deny => SiteAccess::NotAllowed,
        };
        let sign_in = |site: &str| {
            let policy = &self.policy_runtime;
            policy.resolve(profile_id, &GrantAction::Authenticate, site)
        };
        let config = self.live_profile_config(profile);
        let mut sites = BTreeSet::new();
        for rule in config.rules.iter().filter(|rule| !rule.is_wildcard()) {
            sites.extend(validate_rp_id(&rule.rp_id));
        }
        if let Some(granted) = self.granted_rules.profile(profile_id) {
            let sign_ins = granted.rules().iter().filter(|rule| {
                // A grant whose rule is gone does nothing.
                rule.action == GrantedAction::Authenticate && sign_in(&rule.rp_id).granted
            });
            sites.extend(sign_ins.map(|rule| rule.rp_id.clone()));
        }
        let others = config.rules.iter().find(|rule| rule.is_wildcard());
        let others = access(others.map_or(RuleAction::Deny, |rule| rule.authenticate));
        if others != SiteAccess::NotAllowed {
            // `*` does not include it.
            sites.insert(LOCALHOST_RP_ID.to_string());
        }
        let sites = sites.into_iter().map(|site| {
            let access = access(sign_in(&site).action);
            (site, access)
        });
        site_list(sites.collect(), others)
    }

    /// A site that the rules refuse is refused here, before a page is opened: with the reason and the audit
    /// record that a sign-in would get, which count towards the same limit of records.
    pub(super) fn await_sign_in(
        &self,
        profile_id: &ProfileId,
        profile: &ProfileRuntime,
        requester: &Requester,
        rp_id: &str,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let rp_id = valid_rp_id(rp_id)?;
        if profile.profile_config.browser_scope != BrowserScope::Session {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "sign_in: the sessions of this profile share a browser (browser_scope = \"profile\"), so a \
                 sign-in there belongs to none of them",
                RecommendedAction::Abort,
            ));
        }
        let action = GrantAction::Authenticate;
        let matched = self.policy_runtime.resolve(profile_id, &action, &rp_id);
        let refused = match matched.action {
            RuleAction::Deny => Some(PolicyDenyReason::ActionNotAllowed),
            RuleAction::Request if self.escalation.is_headless() => {
                Some(PolicyDenyReason::Headless)
            }
            RuleAction::Allow | RuleAction::Request => None,
        };
        if let Some(reason) = refused {
            let rule = Some(&matched.rule);
            self.audit_pre_request_refusal(
                profile_id, profile, requester, &action, &rp_id, rule, reason,
            );
            return Ok(status(rp_id, SignInState::PolicyDenied, Some(reason)));
        }
        let session = &requester.session_id;
        self.sign_ins.await_from_now(session, &rp_id);
        // The session may have ended since its slot was released.
        if !self.principal_session_alive(profile_id, session) {
            self.sign_ins.session_ended(session);
        }
        Ok(status(rp_id, SignInState::NoRequest, None))
    }

    pub(super) fn sign_in_result(
        &self,
        session: &PrincipalSessionId,
        rp_id: &str,
    ) -> Result<PrincipalResponse, ProtocolError> {
        let rp_id = valid_rp_id(rp_id)?;
        let (state, reason) = match self.sign_ins.take(session, &rp_id) {
            None => (SignInState::NotAwaited, None),
            Some(None) => match self.sign_ins.other_site(session, &rp_id) {
                None => (SignInState::NoRequest, None),
                Some(asked_site) => {
                    return Ok(PrincipalResponse::SignIn(SignInStatus {
                        rp_id,
                        state: SignInState::OtherSite,
                        reason: None,
                        asked_site,
                    }));
                }
            },
            Some(Some(progress)) => progress.state(),
        };
        Ok(status(rp_id, state, reason))
    }
}

fn valid_rp_id(rp_id: &str) -> Result<String, ProtocolError> {
    validate_rp_id(rp_id).map_err(|e| {
        ProtocolError::new(
            ErrorCode::BadRequest,
            format!("sign_in: invalid site: {e}"),
            RecommendedAction::FixRequest,
        )
    })
}

fn status(
    rp_id: String,
    state: SignInState,
    reason: Option<PolicyDenyReason>,
) -> PrincipalResponse {
    // Its name in the audit log.
    let reason = reason.and_then(|reason| serde_json::to_value(reason).ok());
    PrincipalResponse::SignIn(SignInStatus {
        rp_id,
        state,
        reason: reason.and_then(|reason| reason.as_str().map(ToOwned::to_owned)),
        asked_site: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use passless_core::agent::PrincipalResponse;
    use passless_core::agent::protocol::MAX_MESSAGE_SIZE;

    #[test]
    fn a_long_list_is_cut_and_says_so() {
        let site = |i: usize| format!("{i:03}.{}.test", "a".repeat(200));
        let sites = |count| (0..count).map(|i| (site(i), SiteAccess::NotAllowed));
        let few = site_list(sites(3).collect(), SiteAccess::Allowed);
        assert_eq!((few.not_allowed.len(), few.more_exist), (3, false));

        let mut many: Vec<_> = sites(500).collect();
        many.push(("last.test".to_string(), SiteAccess::AsksAPerson));
        let many = site_list(many, SiteAccess::Allowed);
        assert!(many.more_exist);
        assert_eq!(many.sites.len(), 1, "where one may sign in comes first");
        assert!(many.not_allowed.len() > 20);
        let answer = serde_json::to_vec(&PrincipalResponse::Sites(many)).unwrap();
        assert!(answer.len() < MAX_MESSAGE_SIZE * 3 / 4);
    }

    #[test]
    fn many_short_names_fit_into_an_answer_too() {
        let sites = (0..5000).map(|i| (format!("{i}.a"), SiteAccess::AsksAPerson));
        let list = site_list(sites.collect(), SiteAccess::NotAllowed);
        assert!(list.more_exist);
        let answer = serde_json::to_vec(&PrincipalResponse::Sites(list)).unwrap();
        assert!(answer.len() < MAX_MESSAGE_SIZE * 3 / 4);
    }
}
