//! Desktop notification handling for user presence and verification
//!
//! This module provides desktop notification support with compatibility for
//! different notification servers (notify-osd, mako, Dunst, etc.).

mod server;

use server::{Server, Shown};

use std::time::{Duration, Instant};

use log::{debug, info, warn};
use notify_rust::{Notification, Timeout, Urgency};
use rand::RngCore;
use rand::rngs::OsRng;

const INTERACTION_MODE_ENV: &str = "PASSLESS_INTERACTION_MODE";

/// Result of user interaction via notification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationResult {
    /// User approved the operation
    Accepted,
    /// User explicitly refused the operation (clicked Deny)
    Denied,
    /// The notification was closed without an answer: the user dismissed it, or it timed out.
    /// The operation is still refused, but nobody refused it, so it must not be counted as a
    /// failed verification attempt.
    Dismissed,
}

/// Result of a yes/no question via notification
///
/// Closing the notification answers no: these questions have no retry budget to protect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YesNoResult {
    Accepted,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PromptKind {
    UserPresence,
    UserVerification,
    /// A dedicated consent prompt. Its function says what happens without a user.
    CredentialProtection,
    YesNo,
    /// Tells something, and its button approves nothing.
    Notice,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InteractionMode {
    Desktop,
    Automatic,
}

fn interaction_mode_from_value(value: Option<&str>) -> Result<InteractionMode, String> {
    let Some(value) = value else {
        return Ok(InteractionMode::Desktop);
    };

    match value.trim().to_ascii_lowercase().as_str() {
        "desktop" => Ok(InteractionMode::Desktop),
        "automatic" => Ok(InteractionMode::Automatic),
        other => Err(format!(
            "invalid {} value '{}'; expected 'desktop' or 'automatic'",
            INTERACTION_MODE_ENV, other
        )),
    }
}

fn configured_interaction_mode() -> Result<InteractionMode, String> {
    match std::env::var(INTERACTION_MODE_ENV) {
        Ok(value) => interaction_mode_from_value(Some(&value)),
        Err(std::env::VarError::NotPresent) => interaction_mode_from_value(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{} must contain valid UTF-8", INTERACTION_MODE_ENV))
        }
    }
}

/// Whether `PASSLESS_INTERACTION_MODE=automatic` makes the human path approve its prompts
/// without user interaction. The agent subsystem refuses to start in that mode unless it is
/// acknowledged (ADR 0014 section 7, R19). An invalid value is not automatic: the human path then
/// fails every prompt instead of approving it.
#[cfg(feature = "agent")]
pub fn human_path_is_automatic() -> bool {
    matches!(
        configured_interaction_mode(),
        Ok(InteractionMode::Automatic)
    )
}

/// Whether `PASSLESS_INTERACTION_MODE=automatic` makes the human path approve its prompts
/// without user interaction. `Err` for an unparsable value: callers must then refuse.
pub fn interaction_mode_is_automatic() -> Result<bool, String> {
    Ok(configured_interaction_mode()? == InteractionMode::Automatic)
}

/// Every notification starts here. Its body can hold names that a site, a server or a file chose.
fn new_notification(summary: &str, body: &str, capabilities: Option<&[String]>) -> Notification {
    let mut notification = Notification::new();
    notification
        .summary(summary)
        .body(&body_text(body, capabilities));
    notification
}

/// `body` for a notification server with `capabilities`: one that shows markup must not take a part of
/// the text for it, such as a link. The others would show the escapes.
fn body_text(body: &str, capabilities: Option<&[String]>) -> String {
    if capabilities.is_some_and(|all| !all.iter().any(|one| one == "body-markup")) {
        return body.to_string();
    }
    body.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// How the user can answer on a notification server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answers {
    /// By a button for each answer.
    Buttons,
    /// By the one action, which means yes. Closing the notification is the other answer.
    OneAction,
    /// As before, but the server calls an action by a click only if its name is `default`.
    Click,
}

/// mako and quickshell show no buttons of their own, and a click calls the action `default`.
///
/// Dunst supports actions, but shows no buttons: one action is called by a click, several are in a menu. For
/// CTAP user presence a click is enough. User verification keeps both actions, so that it is not weaker there.
fn answers_of_server(name: &str, version: &str, prompt_kind: PromptKind) -> Answers {
    match (name.to_lowercase().as_str(), version) {
        ("mako", "0.0.0") | ("quickshell", "") => Answers::Click,
        ("dunst", _) if matches!(prompt_kind, PromptKind::UserPresence | PromptKind::Notice) => {
            Answers::OneAction
        }
        _ => Answers::Buttons,
    }
}

/// The names of the actions of one notification. No other notification has them, also not an old one that
/// is still shown, except for [`Answers::Click`].
#[derive(Debug)]
struct Actions {
    yes: String,
    no: Option<String>,
}

impl Actions {
    fn new(answers: Answers) -> Result<Self, String> {
        let mut bytes = [0; 16];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|e| format!("No random name for an action: {e}"))?;
        let random = hex::encode(bytes);
        let yes = match answers {
            Answers::Click => "default".to_string(),
            Answers::Buttons | Answers::OneAction => format!("approve:{random}"),
        };
        let no = (answers == Answers::Buttons).then(|| format!("deny:{random}"));
        Ok(Self { yes, no })
    }

    /// `None` is a notification that was closed, or whose server is gone.
    fn answer(&self, chosen: Option<&str>) -> NotificationResult {
        match chosen {
            Some(action) if action == self.yes => NotificationResult::Accepted,
            Some(action) if Some(action) == self.no.as_deref() => NotificationResult::Denied,
            _ => NotificationResult::Dismissed,
        }
    }
}

/// A notification that waits for an answer.
struct Question {
    shown: Shown,
    actions: Actions,
}

impl Question {
    /// Show `notification` on `server` with the labels for yes and, where it has buttons, for no. The text
    /// says how to answer if that is not plain from the buttons, so the question itself names none.
    fn show(
        server: Server,
        notification: &mut Notification,
        urgency: Option<Urgency>,
        answers: Answers,
        (yes, no): (&str, Option<&str>),
    ) -> Result<Self, String> {
        let actions = Actions::new(answers)?;
        notification.action(&actions.yes, yes);
        if answers == Answers::Click && no.is_some() {
            // First, as the server can cut a long text.
            let hint = format!("A click means {yes}. To refuse, close this message.\n\n");
            notification.body.insert_str(0, &hint);
        }
        if let (Some(action), Some(label)) = (&actions.no, no) {
            notification.action(action, label);
            // It adds OK and Cancel to every dialog.
            if server.name.eq_ignore_ascii_case("notify-osd") {
                let hint = format!("\n\nChoose {yes} or {label}. OK does not accept.");
                notification.body.push_str(&hint);
            }
        }
        let shown = server.show(notification, urgency)?;
        Ok(Self { shown, actions })
    }

    /// It is closed when `is_wanted` does not hold any more, which is asked every `look_again`.
    fn wait(
        self,
        look_again: Duration,
        is_wanted: &dyn Fn() -> bool,
    ) -> Result<NotificationResult, String> {
        let Self { shown, actions } = self;
        let names = [Some(actions.yes.clone()), actions.no.clone()];
        let names = names.into_iter().flatten().collect();
        let chosen = shown.wait_while(names, look_again, is_wanted)?;
        Ok(actions.answer(chosen.as_deref()))
    }
}

/// The server that shows notifications now, and how it can answer one of `prompt_kind`.
fn find_server(prompt_kind: PromptKind) -> Result<(Server, Answers), String> {
    let server = Server::find()?;
    let answers = answers_of_server(&server.name, &server.version, prompt_kind);
    debug!(
        "Notification server: {} (version: {}), answers: {answers:?}",
        server.name, server.version
    );
    Ok((server, answers))
}

fn show_confirmation_notification(
    operation: &str,
    relying_party: Option<&str>,
    user: Option<&str>,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
    prompt_kind: PromptKind,
) -> Result<NotificationResult, String> {
    debug_assert!(!matches!(
        prompt_kind,
        PromptKind::YesNo | PromptKind::CredentialProtection | PromptKind::Notice
    ));

    if configured_interaction_mode()? == InteractionMode::Automatic {
        warn!(
            "{}=automatic: auto-approving {:?} without user interaction (rp={})",
            INTERACTION_MODE_ENV,
            prompt_kind,
            relying_party.unwrap_or("<unknown>")
        );
        return Ok(NotificationResult::Accepted);
    }

    let mut message = format!("Operation: {}", operation);
    if let Some(rp) = relying_party {
        message.push_str(&format!("\nRelying Party: {}", rp));
    }
    if let Some(user) = user {
        message.push_str(&format!("\nUser: {}", user));
    }

    let summary = match prompt_kind {
        PromptKind::UserPresence => "👆 User Presence Required",
        PromptKind::UserVerification => "🔒 User Verification Required",
        PromptKind::CredentialProtection | PromptKind::YesNo | PromptKind::Notice => {
            unreachable!("handled by their own functions")
        }
    };

    show_prompt(summary, message, timeout_seconds, is_wanted, prompt_kind)
}

/// Show `message` under `summary` with Accept and Deny and wait for the answer. Closing the notification or
/// letting it time out is `Dismissed`: the operation is refused, but nobody refused it. So is a prompt that
/// is not wanted any more, which is closed, and one whose server is gone.
fn show_prompt(
    summary: &str,
    mut message: String,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
    prompt_kind: PromptKind,
) -> Result<NotificationResult, String> {
    if !is_wanted() {
        return Ok(NotificationResult::Dismissed);
    }
    let (server, answers) = find_server(prompt_kind)?;

    if answers == Answers::OneAction {
        message.push_str(
            "\n\nDunst: confirm by invoking this notification's action \
             (middle-click by default). Closing the notification refuses the request.",
        );
    }

    info!("Showing {} notification", summary);

    let mut notification = new_notification(summary, &message, server.capabilities.as_deref());
    notification
        .icon("security-high")
        .timeout(Timeout::Milliseconds(timeout_seconds * 1000));
    let labels = ("Accept", Some("Deny"));
    let urgency = Some(Urgency::Critical);
    let question = Question::show(server, &mut notification, urgency, answers, labels)?;

    let answer = question.wait(CANCEL_LOOK_AGAIN, is_wanted)?;
    if !is_wanted() {
        info!("Notification withdrawn: the request was cancelled");
        return Ok(NotificationResult::Dismissed);
    }
    match answer {
        NotificationResult::Accepted => info!("Notification accepted"),
        NotificationResult::Denied => info!("Notification denied"),
        NotificationResult::Dismissed => info!("Notification closed or timed out"),
    }
    Ok(answer)
}

/// Ask the human to confirm lowering the protection of stored credentials.
///
/// `body` must be derived by the daemon from its own storage, never from the client request.
/// This is a dedicated consent question: it is never auto-approved, not even with
/// `PASSLESS_INTERACTION_MODE=automatic` (it is denied there), and closing the notification or
/// letting it time out denies.
pub fn show_credential_protection_notification(
    summary: &str,
    body: &str,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Result<NotificationResult, String> {
    if configured_interaction_mode()? == InteractionMode::Automatic {
        warn!(
            "{}=automatic: denying {:?} instead of auto-approving it",
            INTERACTION_MODE_ENV,
            PromptKind::CredentialProtection
        );
        return Ok(NotificationResult::Denied);
    }
    show_prompt(
        summary,
        body.to_string(),
        timeout_seconds,
        is_wanted,
        PromptKind::CredentialProtection,
    )
}

/// Show a CTAP user-presence notification and wait for response.
///
/// User presence is a consent gesture (for example, touching a hardware key),
/// so notification activation may be used as the explicit gesture on daemons
/// such as Dunst that do not expose action buttons directly.
pub fn show_user_presence_notification(
    operation: &str,
    relying_party: Option<&str>,
    user: Option<&str>,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Result<NotificationResult, String> {
    show_confirmation_notification(
        operation,
        relying_party,
        user,
        timeout_seconds,
        is_wanted,
        PromptKind::UserPresence,
    )
}

/// Show a user-verification notification and wait for response.
///
/// Unlike user presence, Dunst activation is not treated as verification: the
/// user must invoke the explicit Accept action through Dunst's action UI.
pub fn show_verification_notification(
    operation: &str,
    relying_party: Option<&str>,
    user: Option<&str>,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Result<NotificationResult, String> {
    show_confirmation_notification(
        operation,
        relying_party,
        user,
        timeout_seconds,
        is_wanted,
        PromptKind::UserVerification,
    )
}

/// Show a yes/no question notification and wait for response
///
/// # Arguments
///
/// * `title` - Title of the notification
/// * `question` - The question to ask
///
/// # Returns
///
/// Result indicating whether the user answered yes (Accepted) or no or closed it (Denied)
pub fn show_yes_no_notification(title: &str, question: &str) -> Result<YesNoResult, String> {
    info!("Showing yes/no notification: {}", title);

    let (server, answers) = find_server(PromptKind::YesNo)?;
    let mut notification = new_notification(title, question, server.capabilities.as_deref());
    notification.icon("dialog-question").timeout(Timeout::Never);
    let labels = ("Yes", Some("No"));
    let urgency = Some(Urgency::Critical);
    let question = Question::show(server, &mut notification, urgency, answers, labels)?;

    if question.wait(YES_NO_LOOK_AGAIN, &|| true)? == NotificationResult::Accepted {
        info!("User answered yes");
        Ok(YesNoResult::Accepted)
    } else {
        info!("User answered no or closed notification");
        Ok(YesNoResult::Denied)
    }
}

/// It never ends by itself, so this is only how often its thread wakes up.
const YES_NO_LOOK_AGAIN: Duration = Duration::from_secs(60);

/// The label of an action, and whether it still makes sense.
#[cfg(feature = "sync")]
pub type SyncAction<'a> = (&'a str, &'a dyn Fn() -> bool);

/// Tell the user about the sync of passkeys. With an action, wait until the notification is closed, and
/// return whether the user chose the action. It is closed when the action makes no sense any more.
#[cfg(feature = "sync")]
pub fn show_sync_notification(text: &str, action: Option<SyncAction<'_>>) -> Result<bool, String> {
    const LOOK_AGAIN: Duration = Duration::from_secs(5);
    let (server, answers) = find_server(PromptKind::Notice)?;
    let mut notification = new_notification("Passkey sync", text, server.capabilities.as_deref());
    notification
        .icon("dialog-information")
        .timeout(Timeout::Never);
    let Some((label, makes_sense)) = action else {
        return server.show(&notification, None).map(|_| false);
    };
    let question = Question::show(server, &mut notification, None, answers, (label, None))?;
    let answer = question.wait(LOOK_AGAIN, makes_sense)?;
    Ok(answer == NotificationResult::Accepted)
}

/// Ask whether passkeys may be sent somewhere, with Accept and Deny. It has no time limit, as nothing waits
/// for it but the sync. It is closed when `is_wanted` does not hold any more.
#[cfg(feature = "sync")]
pub fn show_sync_question(
    title: &str,
    question: &str,
    is_wanted: &dyn Fn() -> bool,
) -> Result<NotificationResult, String> {
    const LOOK_AGAIN: Duration = Duration::from_secs(2);
    if configured_interaction_mode()? == InteractionMode::Automatic {
        warn!("{INTERACTION_MODE_ENV}=automatic: sending passkeys without asking");
        return Ok(NotificationResult::Accepted);
    }
    let (server, answers) = find_server(PromptKind::CredentialProtection)?;
    let mut notification = new_notification(title, question, server.capabilities.as_deref());
    notification.icon("security-high").timeout(Timeout::Never);
    let labels = ("Accept", Some("Deny"));
    let urgency = Some(Urgency::Critical);
    let question = Question::show(server, &mut notification, urgency, answers, labels)?;
    question.wait(LOOK_AGAIN, is_wanted)
}

/// Tell why a request fails, and wait until the user closes that, for `timeout_seconds` at most and while
/// `is_wanted`. Then it is closed. 0 is no limit, as for the prompts.
pub fn show_refusal_notification(
    title: &str,
    reason: &str,
    timeout_seconds: u32,
    is_wanted: &dyn Fn() -> bool,
) -> Result<(), String> {
    let (server, answers) = find_server(PromptKind::Notice)?;
    let mut notification = new_notification(title, reason, server.capabilities.as_deref());
    notification
        .icon("dialog-error")
        .timeout(Timeout::Milliseconds(timeout_seconds.saturating_mul(1000)));
    let urgency = Some(Urgency::Critical);
    let question = Question::show(server, &mut notification, urgency, answers, ("Close", None))?;
    let start = Instant::now();
    let limit = Duration::from_secs(timeout_seconds.into());
    let goes_on = || (limit.is_zero() || start.elapsed() < limit) && is_wanted();
    question.wait(CANCEL_LOOK_AGAIN, &goes_on).map(drop)
}

/// How often a notification looks whether its request was cancelled.
const CANCEL_LOOK_AGAIN: Duration = Duration::from_millis(100);

/// Show an informational notification (no user response needed)
///
/// # Arguments
///
/// * `title` - Title of the notification
/// * `message` - The message to display
///
/// # Returns
///
/// Ok if notification was shown successfully
pub fn show_info_notification(title: &str, message: &str) -> Result<(), String> {
    info!("Showing info notification: {}", title);

    let capabilities = notify_rust::get_capabilities().ok();
    new_notification(title, message, capabilities.as_deref())
        .icon("dialog-information")
        .timeout(Timeout::Milliseconds(5000))
        .show()
        .map_err(|e| format!("Failed to show notification: {}", e))?;

    Ok(())
}

/// Show an error notification
///
/// # Arguments
///
/// * `title` - Title of the notification
/// * `error_message` - The error message to display
///
/// # Returns
///
/// Ok if notification was shown successfully
pub fn show_error_notification(title: &str, error_message: &str) -> Result<(), String> {
    warn!("Showing error notification: {}", title);

    let capabilities = notify_rust::get_capabilities().ok();
    new_notification(title, error_message, capabilities.as_deref())
        .icon("dialog-error")
        .timeout(Timeout::Milliseconds(8000))
        .show()
        .map_err(|e| format!("Failed to show notification: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_notification_result_equality() {
        assert_eq!(NotificationResult::Accepted, NotificationResult::Accepted);
        assert_eq!(NotificationResult::Denied, NotificationResult::Denied);
        assert_ne!(NotificationResult::Accepted, NotificationResult::Denied);
        assert_ne!(NotificationResult::Denied, NotificationResult::Dismissed);
    }

    #[test]
    fn a_body_is_shown_as_it_is_written() {
        let body = "Relying Party: <a href='https://evil.example'>x</a>\nUser: a&b &lt;";
        let escaped = "Relying Party: &lt;a href='https://evil.example'&gt;x&lt;/a&gt;\n\
                       User: a&amp;b &amp;lt;";
        let markup = ["body", "body-markup"].map(str::to_string);
        assert_eq!(body_text(body, Some(&markup)), escaped);
        assert_eq!(body_text(body, None), escaped);
        assert_eq!(body_text(body, Some(&markup[..1])), body);
    }

    #[test]
    fn only_the_actions_of_a_notification_answer_it() {
        let all = [Answers::Buttons, Answers::OneAction, Answers::Click];
        for answers in all {
            let actions = Actions::new(answers).unwrap();
            let other = Actions::new(Answers::Buttons).unwrap();
            let answer = |action: &str| actions.answer(Some(action));
            assert_eq!(answer(&actions.yes), NotificationResult::Accepted);
            assert_eq!(actions.no.is_some(), answers == Answers::Buttons);
            if let Some(no) = &actions.no {
                assert_eq!(answer(no), NotificationResult::Denied);
            }
            // A plain name, one of another notification, or none.
            for foreign in ["approve", "deny", "", "yes", &other.yes, &other.no.unwrap()] {
                assert_eq!(answer(foreign), NotificationResult::Dismissed, "{foreign}");
            }
            assert_eq!(actions.answer(None), NotificationResult::Dismissed);
            let is_default = answer("default") == NotificationResult::Accepted;
            assert_eq!(is_default, answers == Answers::Click);
        }
    }

    #[test]
    fn test_interaction_mode_defaults_to_desktop() {
        assert_eq!(
            interaction_mode_from_value(None).unwrap(),
            InteractionMode::Desktop
        );
        assert_eq!(
            interaction_mode_from_value(Some("desktop")).unwrap(),
            InteractionMode::Desktop
        );
    }

    #[test]
    fn test_interaction_mode_supports_explicit_automatic_mode() {
        assert_eq!(
            interaction_mode_from_value(Some("automatic")).unwrap(),
            InteractionMode::Automatic
        );
        assert_eq!(
            interaction_mode_from_value(Some(" Automatic ")).unwrap(),
            InteractionMode::Automatic
        );
    }

    #[test]
    fn test_interaction_mode_rejects_unknown_values() {
        let error = interaction_mode_from_value(Some("headless")).unwrap_err();
        assert!(error.contains(INTERACTION_MODE_ENV));
        assert!(error.contains("desktop"));
        assert!(error.contains("automatic"));
    }

    #[test]
    fn a_click_is_enough_only_where_there_are_no_buttons() {
        use PromptKind::*;
        for kind in [
            UserPresence,
            UserVerification,
            CredentialProtection,
            YesNo,
            Notice,
        ] {
            let answers = |name: &str, version: &str| answers_of_server(name, version, kind);
            assert_eq!(answers("mako", "0.0.0"), Answers::Click);
            assert_eq!(answers("quickshell", ""), Answers::Click);
            assert_eq!(answers("notify-osd", "1.0"), Answers::Buttons);
            assert_eq!(answers("gnome-shell", "47"), Answers::Buttons);
            assert_eq!(answers("", ""), Answers::Buttons);
            let dunst = match kind {
                UserPresence | Notice => Answers::OneAction,
                _ => Answers::Buttons,
            };
            assert_eq!(answers("Dunst", "1.13.0"), dunst, "{kind:?}");
        }
    }
}
