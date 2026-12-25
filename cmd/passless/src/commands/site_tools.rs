//! The tools of `--with-site-tools`, which the stdio relay ([`super::mcp_relay`]) answers:
//! [`LIST_SITES`] tells an agent at which sites its profile may sign in.
//!
//! The daemon decides, for the principal session that asks. What the tools say besides the names of sites are
//! the fixed texts below, so nothing that a page wrote gets into an answer.

use std::sync::Arc;

use passless_core::agent::protocol::{
    ErrorCode, ProtocolError, RecommendedAction, SiteAccess, SiteList,
};
use passless_core::agent::{PrincipalRequest, PrincipalResponse};

use serde_json::{Value, json};

pub const LIST_SITES: &str = "passless_list_sites";

/// Asks the daemon over a principal session.
pub trait AsksDaemon: Send + Sync + 'static {
    fn ask(&self, request: PrincipalRequest) -> Result<PrincipalResponse, ProtocolError>;
}

/// The requests of these tools: a holder passes on no other.
pub fn is_allowed(request: &PrincipalRequest) -> bool {
    matches!(request, PrincipalRequest::Sites)
}

pub struct SiteTools {
    daemon: Arc<dyn AsksDaemon>,
}

impl SiteTools {
    pub fn new(daemon: impl AsksDaemon) -> Self {
        Self {
            daemon: Arc::new(daemon),
        }
    }

    pub fn has(name: &str) -> bool {
        name == LIST_SITES
    }

    pub fn definitions() -> Vec<Value> {
        vec![json!({
            "name": LIST_SITES,
            "description": "List the sites where you may sign in with a passkey. Call it before you sign in \
                somewhere, or when a sign-in was refused. It says what the rules allow, not where an account exists.",
            "inputSchema": { "type": "object", "additionalProperties": false },
            "annotations": { "readOnlyHint": true },
        })]
    }

    /// The text of the result of the tool `name`, or of its error.
    pub fn call(&self, name: &str, arguments: &Value) -> Result<String, String> {
        if !arguments.is_null() && !arguments.as_object().is_some_and(|given| given.is_empty()) {
            return Err(error_text(&ProtocolError::new(
                ErrorCode::BadRequest,
                format!("{name} takes no arguments"),
                RecommendedAction::FixRequest,
            )));
        }
        match self.daemon.ask(PrincipalRequest::Sites) {
            Ok(PrincipalResponse::Sites(list)) => Ok(sites_answer(&list).to_string()),
            Ok(_) => Err(error_text(&unexpected("Sites"))),
            Err(error) => Err(error_text(&error)),
        }
    }
}

pub fn unexpected(request: &str) -> ProtocolError {
    ProtocolError::new(
        ErrorCode::Internal,
        format!("the daemon returned an unexpected {request} response"),
        RecommendedAction::Retry,
    )
}

fn error_text(error: &ProtocolError) -> String {
    serde_json::to_string(error).unwrap_or_else(|_| "{}".to_string())
}

fn sites_answer(list: &SiteList) -> Value {
    let others = match list.other_sites {
        SiteAccess::Allowed => {
            "You may sign in at every site except those in not_allowed. This does not say where you have a \
             passkey: a site without one fails."
        }
        SiteAccess::AsksAPerson => {
            "You may also sign in at every other site except those in not_allowed, if a person approves it. This \
             does not say where you have a passkey: a site without one fails."
        }
        SiteAccess::NotAllowed => {
            "You may sign in only at the sites listed in sites. This does not say where you have a passkey: a site \
             without one fails."
        }
    };
    let mut note = others.to_string();
    if list.more_exist {
        note += " More sites exist than are listed here: a site that is not listed may have a rule too.";
    }
    json!({
        "sites": list.sites,
        "not_allowed": list.not_allowed,
        "other_sites": list.other_sites,
        "more_exist": list.more_exist,
        "note": note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use passless_core::agent::protocol::Site;

    struct Fake(Result<PrincipalResponse, ProtocolError>);

    impl AsksDaemon for Fake {
        fn ask(&self, request: PrincipalRequest) -> Result<PrincipalResponse, ProtocolError> {
            assert!(is_allowed(&request));
            self.0.clone()
        }
    }

    fn list(other_sites: SiteAccess, more_exist: bool) -> Value {
        let list = SiteList {
            sites: vec![Site {
                site: "a.test".to_string(),
                sign_in: SiteAccess::AsksAPerson,
            }],
            not_allowed: vec!["b.test".to_string()],
            other_sites,
            more_exist,
        };
        let tools = SiteTools::new(Fake(Ok(PrincipalResponse::Sites(list))));
        serde_json::from_str(&tools.call(LIST_SITES, &json!({})).unwrap()).unwrap()
    }

    #[test]
    fn the_answer_says_plainly_what_holds_for_the_other_sites() {
        let answer = list(SiteAccess::Allowed, false);
        assert_eq!(
            answer["sites"],
            json!([{ "site": "a.test", "sign_in": "asks_a_person" }])
        );
        assert_eq!(answer["not_allowed"], json!(["b.test"]));
        assert_eq!(answer["other_sites"], "allowed");
        let note = |answer: &Value| answer["note"].as_str().unwrap().to_string();
        assert!(note(&answer).starts_with("You may sign in at every site except"));
        assert!(!note(&answer).contains("More sites exist"));

        let answer = list(SiteAccess::NotAllowed, true);
        assert!(note(&answer).starts_with("You may sign in only at the sites listed"));
        assert!(note(&answer).contains("More sites exist"));
        assert_eq!(answer["more_exist"], true);
        let answer = list(SiteAccess::AsksAPerson, false);
        assert!(note(&answer).contains("if a person approves it"));
    }

    #[test]
    fn a_refusal_and_wrong_arguments_are_errors() {
        let refused = ProtocolError::new(
            ErrorCode::Unauthorized,
            "no session",
            RecommendedAction::Abort,
        );
        let tools = SiteTools::new(Fake(Err(refused)));
        assert!(
            tools
                .call(LIST_SITES, &Value::Null)
                .unwrap_err()
                .contains("no session")
        );
        let error = tools
            .call(LIST_SITES, &json!({ "profile": "other" }))
            .unwrap_err();
        assert!(error.contains("takes no arguments"), "{error}");
        let tools = SiteTools::new(Fake(Ok(PrincipalResponse::Pong)));
        assert!(
            tools
                .call(LIST_SITES, &json!({}))
                .unwrap_err()
                .contains("unexpected")
        );
    }
}
