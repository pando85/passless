use std::env;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use passless_core::{
    AdminAuditAction, AdminAuditExportFormat, AdminBrowserAction, AdminCredentialAction,
    AdminGrantAction, AdminGrantsAction, AdminPolicyAction, AdminPrincipalsAction,
    AdminProfileAction, AdminSessionsAction, AdminSyncAction, AdminSyncTarget, AgentAdminAction,
    AgentSkillScope, AgentSkillTarget, CredentialRef, Error, GrantId, OutputFormat, ProfileId,
    Result,
};

use passless_core::agent::PrincipalSessionId;
use passless_core::agent::protocol::{
    AdminRequest, AdminResponse, AuditExportFormat, ErrorCode, GrantedRuleList, MAX_USER_TOKEN_LEN,
    SyncAction, SyncAnswer, UserToken,
};
use passless_core::sync::{MAX_BODY_LEN, SyncError, VERSION};

use serde::Serialize;

use crate::agent::audit_lines::CollectedLines;
use crate::agent::client::{AdminClient, ClientError, resolve_runtime_base};

const ENVELOPE_VERSION: &str = "1";
/// The longest input of a sync request: the token, the body, the ID and the JSON around them.
const MAX_SYNC_INPUT: usize = MAX_USER_TOKEN_LEN + MAX_BODY_LEN + 256;

pub(super) const SKILL_NAME: &str = "passless-agent";
pub(super) const SKILL_CONTENT: &str = include_str!("../../assets/skills/passless-agent/SKILL.md");

// Pi skill paths per official docs:
// https://raw.githubusercontent.com/badlogic/pi-mono/main/packages/coding-agent/docs/skills.md
// Global: ~/.pi/agent/skills/  Project: .pi/skills/
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AgentKind {
    Opencode,
    Claude,
    Pi,
}

impl AgentKind {
    const ALL: [Self; 3] = [Self::Opencode, Self::Claude, Self::Pi];

    fn name(self) -> &'static str {
        match self {
            Self::Opencode => "OpenCode",
            Self::Claude => "Claude Code",
            Self::Pi => "Pi",
        }
    }

    fn command(self) -> &'static str {
        match self {
            Self::Opencode => "opencode",
            Self::Claude => "claude",
            Self::Pi => "pi",
        }
    }

    fn user_config_path(self, home: &Path) -> PathBuf {
        match self {
            Self::Opencode => home.join(".config/opencode"),
            Self::Claude => home.join(".claude"),
            Self::Pi => home.join(".pi/agent"),
        }
    }

    fn skill_path(self, scope: AgentSkillScope, home: &Path, project: &Path) -> PathBuf {
        let root = match (self, scope) {
            (Self::Opencode, AgentSkillScope::User) => home.join(".config/opencode/skills"),
            (Self::Claude, AgentSkillScope::User) => home.join(".claude/skills"),
            (Self::Opencode, AgentSkillScope::Project) => project.join(".opencode/skills"),
            (Self::Claude, AgentSkillScope::Project) => project.join(".claude/skills"),
            (Self::Pi, AgentSkillScope::User) => home.join(".pi/agent/skills"),
            (Self::Pi, AgentSkillScope::Project) => project.join(".pi/skills"),
        };
        root.join(SKILL_NAME).join("SKILL.md")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InstallStatus {
    Installed,
    Current,
}

pub fn install(target: AgentSkillTarget, scope: AgentSkillScope, force: bool) -> Result<()> {
    let current_dir = env::current_dir()?;
    let project = project_root(&current_dir);
    let home = dirs::home_dir().ok_or_else(|| {
        Error::Other("Could not determine the home directory for skill installation".to_string())
    })?;
    let path = env::var_os("PATH");
    let agents = selected_agents(target, &home, &project, path.as_deref())?;

    for agent in agents {
        let path = agent.skill_path(scope, &home, &project);
        let trusted_root = match scope {
            AgentSkillScope::User => &home,
            AgentSkillScope::Project => &project,
        };
        match install_skill(&path, trusted_root, force)? {
            InstallStatus::Installed => {
                println!(
                    "Installed Passless skill for {} at {}",
                    agent.name(),
                    path.display()
                );
            }
            InstallStatus::Current => {
                println!(
                    "Passless skill for {} is already current at {}",
                    agent.name(),
                    path.display()
                );
            }
        }
    }

    Ok(())
}

#[derive(Serialize)]
struct AdminEnvelope<T: Serialize> {
    version: &'static str,
    status: &'static str,
    data: T,
}

fn admin_output_json<T: Serialize>(data: &T) -> Result<()> {
    let envelope = AdminEnvelope {
        version: ENVELOPE_VERSION,
        status: "ok",
        data,
    };
    println!(
        "{}",
        serde_json::to_string(&envelope).map_err(|e| Error::Other(e.to_string()))?
    );
    Ok(())
}

fn connect_admin_client() -> Result<AdminClient> {
    let base = resolve_runtime_base().map_err(|e| Error::Other(e.to_string()))?;
    AdminClient::connect(&base).map_err(|e| Error::Other(e.to_string()))
}

fn parse_profile_id(s: &str) -> Result<ProfileId> {
    ProfileId::new(s).map_err(|e| Error::Other(e.to_string()))
}

fn parse_credential_ref(s: &str) -> Result<CredentialRef> {
    CredentialRef::from_hex(s).map_err(|e| Error::Other(e.to_string()))
}

fn parse_grant_id(s: &str) -> Result<GrantId> {
    s.parse::<GrantId>()
        .map_err(|e| Error::Other(e.to_string()))
}

fn parse_session_id(s: &str) -> Result<PrincipalSessionId> {
    s.parse::<PrincipalSessionId>()
        .map_err(|e| Error::Other(e.to_string()))
}

pub fn dispatch_admin(output: OutputFormat, action: &AgentAdminAction) -> Result<()> {
    match action {
        AgentAdminAction::Install {
            target,
            scope,
            force,
        } => install(*target, *scope, *force),
        AgentAdminAction::Profile { action } => dispatch_profile(output, action),
        AgentAdminAction::Policy { action } => dispatch_policy(output, action),
        AgentAdminAction::Credential { action } => dispatch_admin_credential(output, action),
        AgentAdminAction::Grants { action } => dispatch_admin_grants(output, action),
        AgentAdminAction::Sessions { action } => dispatch_admin_sessions(output, action),
        AgentAdminAction::Principals { action } => dispatch_admin_principals(output, action),
        AgentAdminAction::Browser { action } => dispatch_browser(output, action),
        AgentAdminAction::Audit { action } => dispatch_audit(output, action),
        AgentAdminAction::Quota => dispatch_quota(output),
        AgentAdminAction::Sync { action } => dispatch_sync(output, action),
        AgentAdminAction::Shutdown { confirm } => dispatch_shutdown(output, *confirm),
    }
}

fn dispatch_quota(output: OutputFormat) -> Result<()> {
    let mut client = connect_admin_client()?;
    let answer = client.request(AdminRequest::Quota);
    let answer = answer.map_err(|e| Error::Other(e.to_string()))?;
    let AdminResponse::Quota(report) = answer else {
        return Err(Error::Other("unexpected response".to_string()));
    };
    if matches!(output, OutputFormat::Json) {
        return admin_output_json(&report);
    }
    let mib = |bytes: u64| bytes as f64 / f64::from(1 << 20);
    match report.audit_bytes_per_day {
        0 => println!("audit_mib_per_day: 0 (no quota)"),
        bytes => println!("audit_mib_per_day: {}", bytes >> 20),
    }
    for used in &report.users {
        let profile = used.profile_id.as_ref().map_or("-", |id| id.as_str());
        print!(
            "{} profile={profile} audit_mib={:.2} refusals_mib={:.2}",
            used.user,
            mib(used.audit_bytes),
            mib(used.refusal_bytes)
        );
        match used.free_in {
            Some(seconds) => println!(" full, free in {} min", seconds / 60 + 1),
            None => println!(),
        }
    }
    println!("total: {}", report.total);
    Ok(())
}

fn dispatch_profile(output: OutputFormat, action: &AdminProfileAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminProfileAction::Check { profile } => {
            let req = AdminRequest::ProfileCheck {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::ProfileCheck(report) => match output {
                    OutputFormat::Json => admin_output_json(&report),
                    OutputFormat::Plain => {
                        println!("profile_id: {}", report.profile_id);
                        println!("enabled: {}", report.enabled);
                        println!("mode: {}", report.mode);
                        if let Some(ref lease) = report.browser_lease_state {
                            println!("browser_lease_state: {}", lease);
                        }
                        println!("policy_generation: {}", report.policy_generation);
                        println!("audit_gate_healthy: {}", report.audit_gate_healthy);
                        for check in &report.checks {
                            let mark = check.mark();
                            println!("  [{}] {}: {}", mark, check.name, check.message);
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminProfileAction::Show { profile } => {
            let req = AdminRequest::ShowProfile {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::ProfileInfo(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("profile_id: {}", info.profile_id);
                        println!("enabled: {}", info.enabled);
                        println!("mode: {}", info.mode);
                        println!("policy_generation: {}", info.policy_generation);
                        println!("active_grants: {}", info.active_grants);
                        println!("active_sessions: {}", info.active_sessions);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminProfileAction::List => {
            let resp = client
                .request(AdminRequest::ListProfiles)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::ProfileList(list) => match output {
                    OutputFormat::Json => admin_output_json(&list),
                    OutputFormat::Plain => {
                        println!("total: {}", list.total);
                        for p in &list.profiles {
                            println!(
                                "  {} (enabled={}, mode={})",
                                p.profile_id, p.enabled, p.mode
                            );
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminProfileAction::Unlock { profile } => {
            let mut token = zeroize::Zeroizing::new(String::new());
            std::io::stdin()
                .take(passless_core::agent::protocol::MAX_USER_TOKEN_LEN as u64 + 2)
                .read_to_string(&mut token)
                .map_err(|e| Error::Other(format!("cannot read the token: {e}")))?;
            // The daemon closes a connection that stays silent, as this one did meanwhile.
            client = connect_admin_client()?;
            let request = AdminRequest::UnlockProfile {
                profile_id: parse_profile_id(profile)?,
                user_token: passless_core::agent::protocol::UserToken::new(token.trim().into()),
            };
            match client
                .request(request)
                .map_err(|e| Error::Other(e.to_string()))?
            {
                passless_core::agent::AdminResponse::ProfileUnlocked { credentials } => {
                    println!("profile {profile} is unlocked: {credentials} passkey(s)");
                    Ok(())
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminProfileAction::Lock { profile } => {
            let request = AdminRequest::LockProfile {
                profile_id: parse_profile_id(profile)?,
            };
            client
                .request(request)
                .map_err(|e| Error::Other(e.to_string()))?;
            println!("profile {profile} is locked");
            Ok(())
        }
        AdminProfileAction::Enable { profile } => {
            let req = AdminRequest::EnableProfile {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::ProfileEnabled => {
                    #[derive(Serialize)]
                    struct EnabledOut {
                        profile_id: String,
                        enabled: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&EnabledOut {
                            profile_id: profile.clone(),
                            enabled: true,
                        }),
                        OutputFormat::Plain => {
                            println!("profile: {}", profile);
                            println!("enabled: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminProfileAction::Disable { profile } => {
            let req = AdminRequest::DisableProfile {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::ProfileDisabled => {
                    #[derive(Serialize)]
                    struct DisabledOut {
                        profile_id: String,
                        enabled: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&DisabledOut {
                            profile_id: profile.clone(),
                            enabled: false,
                        }),
                        OutputFormat::Plain => {
                            println!("profile: {}", profile);
                            println!("enabled: false");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

fn dispatch_policy(output: OutputFormat, action: &AdminPolicyAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminPolicyAction::Check { profile } => {
            let req = AdminRequest::ShowPolicy {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::PolicyInfo(info) => {
                    #[derive(Serialize)]
                    struct PolicyCheckOut {
                        profile_id: String,
                        valid: bool,
                        policy_generation: u64,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&PolicyCheckOut {
                            profile_id: info.profile_id,
                            valid: true,
                            policy_generation: info.policy_generation,
                        }),
                        OutputFormat::Plain => {
                            println!("profile: {}", info.profile_id);
                            println!("valid: true");
                            println!("generation: {}", info.policy_generation);
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminPolicyAction::Reload { profile } => {
            let req = AdminRequest::ReloadPolicy {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::PolicyRecompiled => {
                    #[derive(Serialize)]
                    struct RecompiledOut {
                        profile_id: String,
                        recompiled: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&RecompiledOut {
                            profile_id: profile.clone(),
                            recompiled: true,
                        }),
                        OutputFormat::Plain => {
                            println!("profile: {}", profile);
                            println!("recompiled: true");
                            Ok(())
                        }
                    }
                }
                passless_core::agent::AdminResponse::PolicyReloaded => {
                    #[derive(Serialize)]
                    struct ReloadedOut {
                        profile_id: String,
                        reloaded: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&ReloadedOut {
                            profile_id: profile.clone(),
                            reloaded: true,
                        }),
                        OutputFormat::Plain => {
                            println!("profile: {}", profile);
                            println!("reloaded: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminPolicyAction::Show { profile } => {
            let req = AdminRequest::ShowPolicy {
                profile_id: parse_profile_id(profile)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::PolicyInfo(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("profile_id: {}", info.profile_id);
                        println!("policy_generation: {}", info.policy_generation);
                        println!("digest: {}", info.digest);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

fn dispatch_admin_credential(output: OutputFormat, action: &AdminCredentialAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminCredentialAction::List { rp_id } => {
            let req = AdminRequest::ListCredentials {
                rp_id: rp_id.clone(),
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::CredentialList(list) => match output {
                    OutputFormat::Json => admin_output_json(&list),
                    OutputFormat::Plain => {
                        println!("total: {}", list.total);
                        for c in &list.credentials {
                            println!("  {} rp={} user={}", c.credential_ref, c.rp_id, c.user_name);
                        }
                        for problem in &list.problems {
                            println!("not listed: {problem}");
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminCredentialAction::Show { credential_ref } => {
            let req = AdminRequest::ShowCredential {
                credential_ref: parse_credential_ref(credential_ref)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::CredentialInfo(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("credential_ref: {}", info.credential_ref);
                        println!("rp_id: {}", info.rp_id);
                        println!("user_name: {}", info.user_name);
                        println!("display_name: {}", info.display_name);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminCredentialAction::Revoke {
            credential_ref,
            confirm,
        } => {
            if !confirm {
                return Err(Error::Other(
                    "destructive action requires --confirm flag".to_string(),
                ));
            }
            let req = AdminRequest::RevokeCredential {
                credential_ref: parse_credential_ref(credential_ref)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::CredentialRevoked => {
                    #[derive(Serialize)]
                    struct RevokedOut {
                        credential_ref: String,
                        revoked: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&RevokedOut {
                            credential_ref: credential_ref.clone(),
                            revoked: true,
                        }),
                        OutputFormat::Plain => {
                            println!("credential_ref: {}", credential_ref);
                            println!("revoked: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminCredentialAction::Delete {
            credential_ref,
            confirm,
        } => {
            if !confirm {
                return Err(Error::Other(
                    "destructive action requires --confirm flag".to_string(),
                ));
            }
            let req = AdminRequest::DeleteCredential {
                credential_ref: parse_credential_ref(credential_ref)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::Deleted => {
                    #[derive(Serialize)]
                    struct DeletedOut {
                        credential_ref: String,
                        deleted: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&DeletedOut {
                            credential_ref: credential_ref.clone(),
                            deleted: true,
                        }),
                        OutputFormat::Plain => {
                            println!("credential_ref: {}", credential_ref);
                            println!("deleted: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

/// `agent-admin grants`: the persistent granted rules (ADR 0014 section 8.4).
fn dispatch_admin_grants(output: OutputFormat, action: &AdminGrantsAction) -> Result<()> {
    let request = match action {
        AdminGrantsAction::List { profile } => AdminRequest::ListGrantedRules {
            profile_id: profile.as_deref().map(parse_profile_id).transpose()?,
        },
        AdminGrantsAction::Revoke {
            profile,
            rp_id,
            action,
            confirm,
        } => {
            require_confirm(*confirm)?;
            AdminRequest::RevokeGrantedRule {
                profile_id: parse_profile_id(profile)?,
                rp_id: rp_id.clone(),
                action: match action {
                    AdminGrantAction::Authenticate => {
                        passless_core::agent::GrantAction::Authenticate
                    }
                },
            }
        }
        AdminGrantsAction::Clear { profile, confirm } => {
            require_confirm(*confirm)?;
            AdminRequest::ClearGrantedRules {
                profile_id: parse_profile_id(profile)?,
            }
        }
    };
    let mut client = connect_admin_client()?;
    let resp = client
        .request(request)
        .map_err(|e| Error::Other(e.to_string()))?;
    match resp {
        passless_core::agent::AdminResponse::GrantedRuleList(list) => match output {
            OutputFormat::Json => {
                admin_output_json(&granted_rules_json(display_granted_rules(list))?)
            }
            OutputFormat::Plain => {
                print!("{}", format_granted_rules(&display_granted_rules(list)));
                Ok(())
            }
        },
        passless_core::agent::AdminResponse::GrantedRulesRevoked { revoked } => {
            #[derive(Serialize)]
            struct RevokedOut {
                revoked: u32,
            }
            match output {
                OutputFormat::Json => admin_output_json(&RevokedOut { revoked }),
                OutputFormat::Plain => {
                    println!("revoked: {}", revoked);
                    Ok(())
                }
            }
        }
        _ => Err(Error::Other("unexpected response".to_string())),
    }
}

/// The text of an empty `origin` (an `authenticate` pre-request has no page) in the plain table.
const NO_ORIGIN: &str = "-";

/// The form both `grants list` outputs show (ADR 0014 amendment section 7): every grant carries
/// its `source` (`ceremony` when the daemon did not say, as an older one does not).
fn display_granted_rules(mut list: GrantedRuleList) -> GrantedRuleList {
    for rule in list.profiles.iter_mut().flat_map(|p| p.rules.iter_mut()) {
        if rule.source.is_none() {
            rule.source = Some("ceremony".to_string());
        }
    }
    list
}

/// The `grants list --json` document: the list with `origin` as `null` where the grant has none
/// (the wire form is an empty string). The plain table prints `-` instead, which is a display
/// placeholder and not a value for a script to read.
fn granted_rules_json(list: GrantedRuleList) -> Result<serde_json::Value> {
    let mut json = serde_json::to_value(&list).map_err(|e| Error::Other(e.to_string()))?;
    let profiles = json
        .get_mut("profiles")
        .and_then(serde_json::Value::as_array_mut);
    for rule in profiles
        .into_iter()
        .flatten()
        .filter_map(|profile| profile.get_mut("rules")?.as_array_mut())
        .flatten()
    {
        if rule.get("origin").and_then(serde_json::Value::as_str) == Some("") {
            rule["origin"] = serde_json::Value::Null;
        }
    }
    Ok(json)
}

/// The plain `agent-admin grants list` text: per profile a summary line, then a table with a header
/// whose `RULE` column says which configured rule permitted each grant (`exact`, or `*` for a grant
/// under the wildcard rule, ADR 0014 amendment section 2.2), `KIND` whether it came from an
/// approved sign-in (`escalation`) or a registration (`registration`, with its credential) and
/// `SOURCE` who raised the escalation (`ceremony`, or `pre_request` for one the agent asked for
/// in advance, which has no origin).
fn format_granted_rules(list: &GrantedRuleList) -> String {
    const HEADER: [&str; 9] = [
        "RP_ID",
        "ACTION",
        "KIND",
        "RULE",
        "SOURCE",
        "GRANTED_AT",
        "REQUEST",
        "ORIGIN",
        "CREDENTIAL",
    ];
    let mut out = String::new();
    for profile in &list.profiles {
        match &profile.disabled_reason {
            Some(reason) => {
                out.push_str(&format!("{}: DISABLED ({})\n", profile.profile_id, reason))
            }
            None => out.push_str(&format!(
                "{}: {} rule(s), digest {}\n",
                profile.profile_id,
                profile.rules.len(),
                profile.digest
            )),
        }
        if profile.rules.is_empty() {
            continue;
        }
        let rows: Vec<[String; 9]> = profile
            .rules
            .iter()
            .map(|rule| {
                [
                    rule.rp_id.clone(),
                    rule.action.clone(),
                    rule.kind.clone(),
                    rule.rule.clone(),
                    rule.source.clone().unwrap_or_else(|| "ceremony".into()),
                    rule.granted_at.clone(),
                    rule.request_id.clone(),
                    if rule.origin.is_empty() {
                        NO_ORIGIN.to_string()
                    } else {
                        rule.origin.clone()
                    },
                    rule.credential_ref.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        // Every column but the last is padded to its widest cell.
        let widths: Vec<usize> = (0..HEADER.len() - 1)
            .map(|column| {
                rows.iter()
                    .map(|row| row[column].chars().count())
                    .chain(std::iter::once(HEADER[column].len()))
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let line = |cells: Vec<&str>| {
            let mut text = String::from("  ");
            for (column, cell) in cells.iter().enumerate() {
                match widths.get(column) {
                    Some(width) => text.push_str(&format!("{cell:<width$}  ")),
                    None => text.push_str(cell),
                }
            }
            text.push('\n');
            text
        };
        out.push_str(&line(HEADER.to_vec()));
        for row in &rows {
            out.push_str(&line(row.iter().map(String::as_str).collect()));
        }
    }
    out
}

fn require_confirm(confirm: bool) -> Result<()> {
    if confirm {
        Ok(())
    } else {
        Err(Error::Other(
            "destructive action requires --confirm flag".to_string(),
        ))
    }
}

/// `agent-admin sessions` (formerly `delegation`): browser bearer session grants.
fn dispatch_admin_sessions(output: OutputFormat, action: &AdminSessionsAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminSessionsAction::Show { grant_id } => {
            let req = AdminRequest::ShowDelegation {
                grant_id: parse_grant_id(grant_id)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                // The daemon answers with the `Grant*` variants; the `Delegation*` ones are the old names.
                passless_core::agent::AdminResponse::GrantInfo(info)
                | passless_core::agent::AdminResponse::DelegationInfo(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("grant_id: {}", info.grant_id);
                        println!("profile_id: {}", info.profile_id);
                        println!("rp_id: {}", info.rp_id);
                        println!("credential_ref: {}", info.credential_ref);
                        println!("state: {}", info.state);
                        println!("created_at: {}", info.created_at);
                        println!("expires_at: {}", info.expires_at);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminSessionsAction::List { profile } => {
            let profile_id = profile.as_deref().map(parse_profile_id).transpose()?;
            let req = AdminRequest::ListDelegations { profile_id };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::GrantList(list)
                | passless_core::agent::AdminResponse::DelegationList(list) => match output {
                    OutputFormat::Json => admin_output_json(&list),
                    OutputFormat::Plain => {
                        println!("total: {}", list.total);
                        for g in &list.grants {
                            println!(
                                "  {} profile={} rp={} state={}",
                                g.grant_id, g.profile_id, g.rp_id, g.state
                            );
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminSessionsAction::Revoke { grant_id, confirm } => {
            if !confirm {
                return Err(Error::Other(
                    "destructive action requires --confirm flag".to_string(),
                ));
            }
            let req = AdminRequest::RevokeDelegation {
                grant_id: parse_grant_id(grant_id)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::GrantRevoked
                | passless_core::agent::AdminResponse::DelegationRevoked => {
                    #[derive(Serialize)]
                    struct RevokedOut {
                        grant_id: String,
                        revoked: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&RevokedOut {
                            grant_id: grant_id.clone(),
                            revoked: true,
                        }),
                        OutputFormat::Plain => {
                            println!("grant_id: {}", grant_id);
                            println!("revoked: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

/// Every page of the principal sessions. The daemon answers one request on a connection.
fn list_sessions(
    client: AdminClient,
    profile_id: Option<ProfileId>,
) -> Result<passless_core::agent::SessionList> {
    let mut client = Some(client);
    all_sessions(|after| {
        let mut client = match client.take() {
            Some(client) => client,
            None => connect_admin_client()?,
        };
        let req = AdminRequest::ListSessions {
            profile_id: profile_id.clone(),
            after,
        };
        match client
            .request(req)
            .map_err(|e| Error::Other(e.to_string()))?
        {
            passless_core::agent::AdminResponse::SessionList(page) => Ok(page),
            _ => Err(Error::Other("unexpected response".to_string())),
        }
    })
}

fn all_sessions(
    mut page_after: impl FnMut(
        Option<passless_core::agent::PrincipalSessionId>,
    ) -> Result<passless_core::agent::SessionList>,
) -> Result<passless_core::agent::SessionList> {
    let first = page_after(None)?;
    let mut complete = first.sessions.len() >= first.total as usize;
    let mut sessions = first.sessions;
    while !complete {
        let after = sessions.last().map(|session| session.session_id.clone());
        let page = page_after(after)?;
        complete = page.sessions.is_empty();
        sessions.extend(page.sessions);
    }
    sessions.sort_by(|a, b| {
        (&a.profile_id, a.created_at, a.pid).cmp(&(&b.profile_id, b.created_at, b.pid))
    });
    let total = u32::try_from(sessions.len()).unwrap_or(u32::MAX);
    Ok(passless_core::agent::SessionList { sessions, total })
}

/// `agent-admin principals` (formerly `session`): principal sessions.
fn dispatch_admin_principals(output: OutputFormat, action: &AdminPrincipalsAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminPrincipalsAction::Show { session_id } => {
            let req = AdminRequest::ShowSession {
                session_id: parse_session_id(session_id)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::SessionInfo(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("session_id: {}", info.session_id);
                        println!("profile_id: {}", info.profile_id);
                        println!("pid: {}", info.pid);
                        println!("created_at: {}", info.created_at);
                        println!("expires_at: {}", info.expires_at);
                        if let Some(external) = &info.external_principal {
                            println!("external_principal: {}", external);
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminPrincipalsAction::List { profile } => {
            let profile_id = profile.as_deref().map(parse_profile_id).transpose()?;
            let list = list_sessions(client, profile_id)?;
            match output {
                OutputFormat::Json => admin_output_json(&list),
                OutputFormat::Plain => {
                    println!("total: {}", list.total);
                    for s in &list.sessions {
                        match &s.external_principal {
                            Some(external) => println!(
                                "  {} profile={} pid={} external_principal={}",
                                s.session_id, s.profile_id, s.pid, external
                            ),
                            None => println!(
                                "  {} profile={} pid={}",
                                s.session_id, s.profile_id, s.pid
                            ),
                        }
                    }
                    Ok(())
                }
            }
        }
        AdminPrincipalsAction::Revoke {
            session_id,
            all: _,
            confirm,
        } => {
            if !confirm {
                return Err(Error::Other(
                    "destructive action requires --confirm flag".to_string(),
                ));
            }
            let Some(session_id) = session_id else {
                let resp = client
                    .request(AdminRequest::RevokeAllSessions)
                    .map_err(|e| Error::Other(e.to_string()))?;
                let passless_core::agent::AdminResponse::AllSessionsRevoked { sessions } = resp
                else {
                    return Err(Error::Other("unexpected response".to_string()));
                };
                #[derive(Serialize)]
                struct AllRevokedOut {
                    sessions: u32,
                    revoked: bool,
                }
                return match output {
                    OutputFormat::Json => admin_output_json(&AllRevokedOut {
                        sessions,
                        revoked: true,
                    }),
                    OutputFormat::Plain => {
                        println!("sessions: {}", sessions);
                        println!("revoked: true");
                        Ok(())
                    }
                };
            };
            let req = AdminRequest::RevokeSession {
                session_id: parse_session_id(session_id)?,
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::SessionRevoked => {
                    #[derive(Serialize)]
                    struct RevokedOut {
                        session_id: String,
                        revoked: bool,
                    }
                    match output {
                        OutputFormat::Json => admin_output_json(&RevokedOut {
                            session_id: session_id.clone(),
                            revoked: true,
                        }),
                        OutputFormat::Plain => {
                            println!("session_id: {}", session_id);
                            println!("revoked: true");
                            Ok(())
                        }
                    }
                }
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

fn dispatch_browser(output: OutputFormat, action: &AdminBrowserAction) -> Result<()> {
    let mut client = connect_admin_client()?;
    match action {
        AdminBrowserAction::Launch { profile, url } => {
            let profile_id = parse_profile_id(profile)?;
            let req = AdminRequest::LaunchBrowser {
                profile_id,
                start_url: url.clone(),
            };
            let resp = client
                .request(req)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::BrowserLaunched(info) => match output {
                    OutputFormat::Json => admin_output_json(&info),
                    OutputFormat::Plain => {
                        println!("lease_id: {}", info.lease_id);
                        println!("profile_id: {}", info.profile_id);
                        println!("pid: {}", info.pid);
                        if let Some(ref url) = info.start_url {
                            println!("start_url: {}", url);
                        }
                        if let Some(ref endpoint) = info.cdp_endpoint {
                            println!("cdp_endpoint: {}", endpoint);
                        }
                        if let Some(ref interception) = info.interception {
                            println!("interception: {}", interception);
                        }
                        if let Some(incognito_allowed) = info.incognito_allowed {
                            println!("incognito_allowed: {}", incognito_allowed);
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

/// `audit verify-lines`: what a log collector has of the daemon's `audit_stdout` lines.
fn verify_audit_lines(output: OutputFormat, files: &[PathBuf]) -> Result<()> {
    let mut lines = CollectedLines::default();
    if files.is_empty() {
        lines
            .read(std::io::stdin().lock())
            .map_err(|e| Error::Other(format!("standard input: {e}")))?;
    }
    for path in files {
        File::open(path)
            .and_then(|file| lines.read(BufReader::new(file)))
            .map_err(|e| Error::Other(format!("{}: {e}", path.display())))?;
    }
    let report = lines.report();
    if report.chains.is_empty() && report.damaged_lines == 0 {
        return Err(Error::Other(
            "no audit line of the daemon in the input: it writes them with audit_stdout = true, and \
             they start with {\"audit\":\"daemon\""
                .to_string(),
        ));
    }
    match output {
        OutputFormat::Json => admin_output_json(&report)?,
        OutputFormat::Plain => print!("{report}"),
    }
    match (report.integrity_ok, report.complete) {
        (true, true) => Ok(()),
        (true, false) => Err(Error::Other("audit records are missing".to_string())),
        (false, _) => Err(Error::Other(
            "audit lines are altered or damaged".to_string(),
        )),
    }
}

fn dispatch_audit(output: OutputFormat, action: &AdminAuditAction) -> Result<()> {
    if let AdminAuditAction::VerifyLines { files } = action {
        return verify_audit_lines(output, files);
    }
    let mut client = connect_admin_client()?;
    match action {
        AdminAuditAction::Status => {
            let resp = client
                .request(AdminRequest::AuditStatus)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::AuditStatus(status) => match output {
                    OutputFormat::Json => admin_output_json(&status),
                    OutputFormat::Plain => {
                        println!("enabled: {}", status.enabled);
                        println!("entry_count: {}", status.entry_count);
                        println!(
                            "latest_entry_at: {}",
                            status
                                .latest_entry_at
                                .map_or("none".to_string(), |v| v.to_string())
                        );
                        if let Some(dropped) = status.stdout_dropped {
                            println!("stdout_dropped: {dropped}");
                        }
                        if status.deleted > 0 {
                            println!("deleted: {}", status.deleted);
                        }
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminAuditAction::VerifyLines { .. } => unreachable!("handled above"),
        AdminAuditAction::Verify => {
            let resp = client
                .request(AdminRequest::AuditVerify)
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::AuditVerified(verified) => match output {
                    OutputFormat::Json => admin_output_json(&verified),
                    OutputFormat::Plain => {
                        println!("verified: {}", verified.verified);
                        println!("entries_checked: {}", verified.entries_checked);
                        println!("integrity_ok: {}", verified.integrity_ok);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
        AdminAuditAction::Export { format } => {
            let fmt = match format {
                AdminAuditExportFormat::Json => AuditExportFormat::Json,
                AdminAuditExportFormat::Csv => AuditExportFormat::Csv,
            };
            let resp = client
                .request(AdminRequest::AuditExport { format: fmt })
                .map_err(|e| Error::Other(e.to_string()))?;
            match resp {
                passless_core::agent::AdminResponse::AuditExported(exported) => match output {
                    OutputFormat::Json => admin_output_json(&exported),
                    OutputFormat::Plain => {
                        println!("entry_count: {}", exported.entry_count);
                        println!("format: {}", exported.format);
                        println!("path: {}", exported.path);
                        Ok(())
                    }
                },
                _ => Err(Error::Other("unexpected response".to_string())),
            }
        }
    }
}

/// One request of a gateway: the token and the request on stdin, one line of JSON on stdout. Whatever
/// goes wrong, that is `{"error": ..}`, and the command fails.
fn dispatch_sync(output: OutputFormat, action: &AdminSyncAction) -> Result<()> {
    let answer = match action {
        AdminSyncAction::Key => ask_daemon(AdminRequest::SyncKey),
        action => sync_answer(action),
    };
    let json = match answer {
        Ok(AdminResponse::SyncKey(key)) if matches!(output, OutputFormat::Plain) => {
            println!("{}", key.id);
            return Ok(());
        }
        Ok(AdminResponse::SyncKey(key)) => return admin_output_json(&key),
        Ok(AdminResponse::Sync(SyncAnswer::Info(info))) => serde_json::to_value(info),
        Ok(AdminResponse::Sync(SyncAnswer::List(list))) => serde_json::to_value(list),
        Ok(AdminResponse::Sync(SyncAnswer::Put(result))) => {
            Ok(serde_json::json!({ "result": result }))
        }
        Ok(AdminResponse::Sync(SyncAnswer::Deleted)) => {
            Ok(serde_json::json!({ "result": "deleted" }))
        }
        Ok(AdminResponse::Sync(SyncAnswer::Refused(error))) => {
            return sync_failed(error, "the daemon refused the request");
        }
        Ok(_) => return sync_failed(SyncError::Unavailable, "unexpected response"),
        Err((error, reason)) => return sync_failed(error, &reason),
    };
    println!("{}", json.map_err(|e| Error::Other(e.to_string()))?);
    Ok(())
}

fn sync_failed(error: SyncError, reason: &str) -> Result<()> {
    let mut json = serde_json::json!({ "error": error });
    if error == SyncError::Clock {
        // The clock of this machine, which is the daemon's.
        let now = std::time::UNIX_EPOCH.elapsed();
        json["time"] = now.map_or(0, |now| now.as_secs()).into();
    }
    println!("{json}");
    Err(Error::Other(format!("{error}: {reason}")))
}

/// Why a request of a gateway failed: for the gateway, and for its log.
type SyncFailure = (SyncError, String);

fn ask_daemon(request: AdminRequest) -> std::result::Result<AdminResponse, SyncFailure> {
    let answer = resolve_runtime_base()
        .and_then(|base| AdminClient::connect(&base))
        .and_then(|mut client| client.request(request));
    answer.map_err(|e| (sync_error(&e), e.to_string()))
}

fn sync_error(error: &ClientError) -> SyncError {
    match error {
        ClientError::Protocol(error) => match error.code {
            ErrorCode::Busy => SyncError::Busy,
            ErrorCode::NotFound => SyncError::NoOwnStore,
            ErrorCode::BadRequest | ErrorCode::MalformedMessage => SyncError::Malformed,
            ErrorCode::MessageTooLarge => SyncError::TooLarge,
            _ => SyncError::Unavailable,
        },
        _ => SyncError::Unavailable,
    }
}

fn sync_answer(action: &AdminSyncAction) -> std::result::Result<AdminResponse, SyncFailure> {
    let mut input = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(MAX_SYNC_INPUT as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| (SyncError::Unavailable, format!("cannot read stdin: {e}")))?;
    let (target, token, action) = match sync_request(action, &input) {
        Ok(request) => request,
        Err(error) => return Err((error, "the request is not valid".to_string())),
    };
    let profile_id =
        ProfileId::new(&target.profile).map_err(|e| (SyncError::NoOwnStore, e.to_string()))?;
    ask_daemon(AdminRequest::Sync {
        profile_id,
        user_token: UserToken::new(token),
        external_principal: target.external_principal.clone(),
        action,
    })
}

/// The token of the first line of `input` and the request in the rest.
fn sync_request<'a>(
    action: &'a AdminSyncAction,
    input: &[u8],
) -> std::result::Result<(&'a AdminSyncTarget, String, SyncAction), SyncError> {
    if input.len() > MAX_SYNC_INPUT {
        return Err(SyncError::TooLarge);
    }
    let line = input.iter().position(|b| *b == b'\n');
    let (token, body) = input.split_at(line.unwrap_or(input.len()));
    let token = std::str::from_utf8(token).map_err(|_| SyncError::Malformed)?;
    let token = token.trim().to_string();
    if token.len() > MAX_USER_TOKEN_LEN {
        return Err(SyncError::TooLarge);
    }
    let (target, name) = match action {
        AdminSyncAction::Key => return Err(SyncError::Malformed),
        AdminSyncAction::Info(target) => return Ok((target, token, SyncAction::Info)),
        AdminSyncAction::List(target) => (target, "list"),
        AdminSyncAction::Put(target) => (target, "put"),
        AdminSyncAction::Delete(target) => (target, "delete"),
    };
    let request: serde_json::Value = match body.trim_ascii() {
        b"" => serde_json::json!({}),
        body => serde_json::from_slice(body).map_err(|_| SyncError::Malformed)?,
    };
    // Another version may have other fields.
    let version = request["body"]["v"].as_u64();
    if version.is_some_and(|version| version != u64::from(VERSION)) {
        return Err(SyncError::Version);
    }
    let action = serde_json::json!({ name: request });
    let action = serde_json::from_value(action).map_err(|_| SyncError::Malformed)?;
    Ok((target, token, action))
}

fn dispatch_shutdown(output: OutputFormat, confirm: bool) -> Result<()> {
    if !confirm {
        return Err(Error::Other("shutdown requires --confirm flag".to_string()));
    }
    let mut client = connect_admin_client()?;
    let resp = client
        .request(AdminRequest::Shutdown)
        .map_err(|e| Error::Other(e.to_string()))?;
    match resp {
        passless_core::agent::AdminResponse::ShutdownAccepted => {
            #[derive(Serialize)]
            struct ShutdownOut {
                shutdown_initiated: bool,
            }
            match output {
                OutputFormat::Json => admin_output_json(&ShutdownOut {
                    shutdown_initiated: true,
                }),
                OutputFormat::Plain => {
                    println!("shutdown_initiated: true");
                    Ok(())
                }
            }
        }
        _ => Err(Error::Other("unexpected response".to_string())),
    }
}

fn selected_agents(
    target: AgentSkillTarget,
    home: &Path,
    project: &Path,
    path: Option<&OsStr>,
) -> Result<Vec<AgentKind>> {
    let explicit = match target {
        AgentSkillTarget::Auto => None,
        AgentSkillTarget::Opencode => Some(AgentKind::Opencode),
        AgentSkillTarget::Claude => Some(AgentKind::Claude),
        AgentSkillTarget::Pi => Some(AgentKind::Pi),
    };
    if let Some(agent) = explicit {
        return Ok(vec![agent]);
    }

    let agents: Vec<_> = AgentKind::ALL
        .into_iter()
        .filter(|agent| agent_is_detected(*agent, home, project, path))
        .collect();
    if agents.is_empty() {
        return Err(Error::Other(
            "No supported coding agent was detected. Specify one of: opencode, claude, pi"
                .to_string(),
        ));
    }
    Ok(agents)
}

fn agent_is_detected(agent: AgentKind, home: &Path, project: &Path, path: Option<&OsStr>) -> bool {
    agent.user_config_path(home).is_dir()
        || match agent {
            AgentKind::Opencode => project.join(".opencode").is_dir(),
            AgentKind::Claude => project.join(".claude").is_dir(),
            AgentKind::Pi => project.join(".pi").is_dir(),
        }
        || command_exists(agent.command(), path)
}

/// Whether `command` is an executable file in one of the `path` directories.
///
/// `path` is the value of `PATH`, passed in so callers (and tests) never need
/// to read or rewrite the process environment.
fn command_exists(command: &str, path: Option<&OsStr>) -> bool {
    path.is_some_and(|path| {
        env::split_paths(path).any(|directory| {
            let candidate = directory.join(command);
            fs::metadata(candidate).is_ok_and(|metadata| {
                metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
            })
        })
    })
}

fn project_root(current_dir: &Path) -> PathBuf {
    current_dir
        .ancestors()
        .find(|path| path.join(".git").exists())
        .unwrap_or(current_dir)
        .to_path_buf()
}

pub(super) fn install_skill(
    path: &Path,
    trusted_root: &Path,
    force: bool,
) -> Result<InstallStatus> {
    let skill_dir = path.parent().ok_or_else(|| {
        Error::Other(format!(
            "Invalid skill installation path: {}",
            path.display()
        ))
    })?;
    reject_symlink_components(trusted_root, skill_dir)?;

    if let Ok(metadata) = fs::symlink_metadata(skill_dir) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::Other(format!(
                "Refusing to install through non-directory skill path: {}",
                skill_dir.display()
            )));
        }
    } else {
        fs::create_dir_all(skill_dir).map_err(|error| {
            Error::Other(format!(
                "Failed to create skill directory {}: {}",
                skill_dir.display(),
                error
            ))
        })?;
        fs::set_permissions(skill_dir, fs::Permissions::from_mode(0o755))?;
    }
    reject_symlink_components(trusted_root, skill_dir)?;

    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(Error::Other(format!(
                "Refusing to replace non-regular skill file: {}",
                path.display()
            )));
        }
        if fs::read(path)? == SKILL_CONTENT.as_bytes() {
            return Ok(InstallStatus::Current);
        }
        if !force {
            return Err(Error::Other(format!(
                "A different skill already exists at {}. Re-run with --force to replace it",
                path.display()
            )));
        }
    }

    let (temp_path, mut temp) = create_temp_file(skill_dir)?;

    let write_result = (|| -> std::io::Result<()> {
        temp.write_all(SKILL_CONTENT.as_bytes())?;
        temp.sync_all()?;
        drop(temp);

        if force {
            fs::rename(&temp_path, path)?;
        } else {
            fs::hard_link(&temp_path, path)?;
            fs::remove_file(&temp_path)?;
        }
        File::open(skill_dir)?.sync_all()
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        if error.kind() == std::io::ErrorKind::AlreadyExists && !force {
            if fs::read(path).is_ok_and(|content| content == SKILL_CONTENT.as_bytes()) {
                return Ok(InstallStatus::Current);
            }
            return Err(Error::Other(format!(
                "A different skill was concurrently installed at {}",
                path.display()
            )));
        }
        return Err(Error::Other(format!(
            "Failed to install skill at {}: {}",
            path.display(),
            error
        )));
    }

    Ok(InstallStatus::Installed)
}

fn reject_symlink_components(trusted_root: &Path, path: &Path) -> Result<()> {
    let relative = path.strip_prefix(trusted_root).map_err(|_| {
        Error::Other(format!(
            "Skill path {} is outside trusted root {}",
            path.display(),
            trusted_root.display()
        ))
    })?;
    let mut current = trusted_root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Error::Other(format!(
                    "Refusing to install through symlinked path component: {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn create_temp_file(skill_dir: &Path) -> Result<(PathBuf, File)> {
    for _ in 0..16 {
        let temp_path = skill_dir.join(format!(
            ".SKILL.md.{}.{:016x}.tmp",
            std::process::id(),
            rand::random::<u64>()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temp_path)
        {
            Ok(file) => return Ok((temp_path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(Error::Other(format!(
                    "Failed to create temporary skill file {}: {}",
                    temp_path.display(),
                    error
                )));
            }
        }
    }
    Err(Error::Other(format!(
        "Failed to allocate a temporary skill file in {}",
        skill_dir.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::symlink;

    use passless_core::agent::protocol::{GrantedRuleInfo, ProfileGrantedRules};

    fn info(rp_id: &str, kind: &str, rule: &str, credential: Option<&str>) -> GrantedRuleInfo {
        GrantedRuleInfo {
            rp_id: rp_id.into(),
            action: "authenticate".into(),
            kind: kind.into(),
            granted_at: "2026-11-12T10:00:00Z".into(),
            request_id: "esc-1".into(),
            origin: format!("https://{rp_id}"),
            rule: rule.into(),
            credential_ref: credential.map(str::to_string),
            source: None,
        }
    }

    /// Sessions that end between two pages make `total` smaller, not the list shorter.
    #[test]
    fn sessions_that_end_do_not_cut_the_list_short() {
        use passless_core::agent::{PrincipalSessionId, SessionInfo, SessionList};

        const PAGE: usize = 10;
        let mut live: Vec<PrincipalSessionId> =
            (0..45).map(|_| PrincipalSessionId::new()).collect();
        live.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        let list = all_sessions(|after| {
            if after.is_some() {
                // The first ones, which were listed already.
                live.drain(..5);
            }
            let after = after.as_ref().map_or("", |id| id.as_str());
            let sessions = live.iter().filter(|id| id.as_str() > after).take(PAGE);
            Ok(SessionList {
                sessions: sessions
                    .map(|id| SessionInfo {
                        session_id: id.clone(),
                        profile_id: "p".into(),
                        pid: 1,
                        created_at: 0,
                        expires_at: 0,
                        external_principal: None,
                    })
                    .collect(),
                total: live.len() as u32,
            })
        })
        .unwrap();
        assert_eq!(list.sessions.len(), 45);
    }

    #[test]
    fn grants_list_has_a_header_and_shows_rule_and_kind() {
        let list = GrantedRuleList {
            profiles: vec![ProfileGrantedRules {
                profile_id: "coding".into(),
                enabled: true,
                disabled_reason: None,
                digest: "d1".into(),
                rules: vec![
                    info("github.com", "escalation", "exact", None),
                    info("new.example.org", "registration", "*", Some("ab12")),
                ],
            }],
        };
        let text = format_granted_rules(&list);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "coding: 2 rule(s), digest d1");
        let header: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(
            header,
            [
                "RP_ID",
                "ACTION",
                "KIND",
                "RULE",
                "SOURCE",
                "GRANTED_AT",
                "REQUEST",
                "ORIGIN",
                "CREDENTIAL"
            ]
        );
        let exact: Vec<&str> = lines[2].split_whitespace().collect();
        assert_eq!(
            exact[..5],
            [
                "github.com",
                "authenticate",
                "escalation",
                "exact",
                "ceremony"
            ]
        );
        assert_eq!(exact[8], "-");
        let wildcard: Vec<&str> = lines[3].split_whitespace().collect();
        assert_eq!(
            wildcard[..5],
            [
                "new.example.org",
                "authenticate",
                "registration",
                "*",
                "ceremony"
            ]
        );
        assert_eq!(wildcard[8], "ab12");
        // The columns line up: every row starts its RULE cell where the header does.
        let column = lines[1].find("RULE").unwrap();
        assert_eq!(&lines[2][column..column + 5], "exact");
        assert_eq!(&lines[3][column..column + 1], "*");
    }

    /// A pre-request grant has no origin (it prints `-`) and says where it came from, in the
    /// plain table and in the JSON; a grant from an older daemon, with no `source`, is a
    /// ceremony's.
    #[test]
    fn grants_list_shows_the_source_and_a_dash_for_an_empty_origin_in_the_table_only() {
        let mut pre = info("docs.example.net", "escalation", "*", None);
        pre.origin = String::new();
        pre.source = Some("pre_request".into());
        let mut old = info("github.com", "escalation", "exact", None);
        old.source = None;
        let list = display_granted_rules(GrantedRuleList {
            profiles: vec![ProfileGrantedRules {
                profile_id: "coding".into(),
                enabled: true,
                disabled_reason: None,
                digest: "d1".into(),
                rules: vec![pre, old],
            }],
        });
        // The JSON has `null`, never the table's `-`.
        let json = granted_rules_json(list.clone()).unwrap();
        let rules = &json["profiles"][0]["rules"];
        assert_eq!(rules[0]["source"], "pre_request");
        assert!(rules[0]["origin"].is_null(), "{json}");
        assert!(!json.to_string().contains("\"-\""), "{json}");
        assert_eq!(rules[1]["source"], "ceremony");
        assert_eq!(rules[1]["origin"], "https://github.com");

        let text = format_granted_rules(&list);
        let lines: Vec<&str> = text.lines().collect();
        let row: Vec<&str> = lines[2].split_whitespace().collect();
        assert_eq!(row[0], "docs.example.net");
        assert_eq!(row[4], "pre_request");
        assert_eq!(row[7], "-", "the ORIGIN cell: {}", lines[2]);
        let column = lines[1].find("SOURCE").unwrap();
        assert_eq!(&lines[2][column..column + 11], "pre_request");
        assert_eq!(&lines[3][column..column + 8], "ceremony");
        // The formatter alone shows the dash too, for a list that was not normalised.
        let mut raw = info("docs.example.net", "escalation", "*", None);
        raw.origin = String::new();
        raw.source = None;
        let text = format_granted_rules(&GrantedRuleList {
            profiles: vec![ProfileGrantedRules {
                profile_id: "p".into(),
                enabled: true,
                disabled_reason: None,
                digest: "d".into(),
                rules: vec![raw],
            }],
        });
        let row: Vec<&str> = text.lines().nth(2).unwrap().split_whitespace().collect();
        assert_eq!((row[4], row[7]), ("ceremony", "-"));
    }

    #[test]
    fn grants_list_prints_no_header_for_an_empty_or_disabled_profile() {
        let list = GrantedRuleList {
            profiles: vec![
                ProfileGrantedRules {
                    profile_id: "empty".into(),
                    enabled: true,
                    disabled_reason: None,
                    digest: "d0".into(),
                    rules: vec![],
                },
                ProfileGrantedRules {
                    profile_id: "broken".into(),
                    enabled: false,
                    disabled_reason: Some("mode 0644".into()),
                    digest: "d0".into(),
                    rules: vec![],
                },
            ],
        };
        let text = format_granted_rules(&list);
        assert_eq!(
            text,
            "empty: 0 rule(s), digest d0\nbroken: DISABLED (mode 0644)\n"
        );
    }

    use tempfile::tempdir;

    #[test]
    fn skill_paths_match_agent_conventions() {
        let home = Path::new("/home/test");
        let project = Path::new("/work/project");

        assert_eq!(
            AgentKind::Opencode.skill_path(AgentSkillScope::User, home, project),
            Path::new("/home/test/.config/opencode/skills/passless-agent/SKILL.md")
        );
        assert_eq!(
            AgentKind::Claude.skill_path(AgentSkillScope::User, home, project),
            Path::new("/home/test/.claude/skills/passless-agent/SKILL.md")
        );
        assert_eq!(
            AgentKind::Opencode.skill_path(AgentSkillScope::Project, home, project),
            Path::new("/work/project/.opencode/skills/passless-agent/SKILL.md")
        );
        assert_eq!(
            AgentKind::Claude.skill_path(AgentSkillScope::Project, home, project),
            Path::new("/work/project/.claude/skills/passless-agent/SKILL.md")
        );
    }

    #[test]
    fn pi_skill_paths_match_official_conventions() {
        let home = Path::new("/home/test");
        let project = Path::new("/work/project");

        assert_eq!(
            AgentKind::Pi.skill_path(AgentSkillScope::User, home, project),
            Path::new("/home/test/.pi/agent/skills/passless-agent/SKILL.md")
        );
        assert_eq!(
            AgentKind::Pi.skill_path(AgentSkillScope::Project, home, project),
            Path::new("/work/project/.pi/skills/passless-agent/SKILL.md")
        );
    }

    #[test]
    fn user_config_paths_match_known_conventions() {
        let home = Path::new("/home/test");

        assert_eq!(
            AgentKind::Opencode.user_config_path(home),
            Path::new("/home/test/.config/opencode")
        );
        assert_eq!(
            AgentKind::Claude.user_config_path(home),
            Path::new("/home/test/.claude")
        );
        assert_eq!(
            AgentKind::Pi.user_config_path(home),
            Path::new("/home/test/.pi/agent")
        );
    }

    #[test]
    fn all_target_scope_combinations_produce_unique_paths() {
        let home = Path::new("/home/test");
        let project = Path::new("/work/project");
        let mut paths = Vec::new();
        for agent in AgentKind::ALL {
            for scope in [AgentSkillScope::User, AgentSkillScope::Project] {
                let p = agent.skill_path(scope, home, project);
                assert!(!paths.contains(&p), "duplicate path: {}", p.display());
                paths.push(p);
            }
        }
        assert_eq!(paths.len(), 6);
    }

    /// A `PATH` value that contains no agent executables.
    fn empty_path() -> &'static OsStr {
        OsStr::new("/nonexistent-passless-test-path")
    }

    #[test]
    fn explicit_selection_does_not_require_detection() {
        let dir = tempdir().unwrap();
        let selected =
            selected_agents(AgentSkillTarget::Claude, dir.path(), dir.path(), None).unwrap();
        assert_eq!(selected, vec![AgentKind::Claude]);
    }

    #[test]
    fn explicit_opencode_does_not_require_detection() {
        let dir = tempdir().unwrap();
        let selected =
            selected_agents(AgentSkillTarget::Opencode, dir.path(), dir.path(), None).unwrap();
        assert_eq!(selected, vec![AgentKind::Opencode]);
    }

    #[test]
    fn explicit_pi_does_not_require_detection() {
        let dir = tempdir().unwrap();
        let selected = selected_agents(AgentSkillTarget::Pi, dir.path(), dir.path(), None).unwrap();
        assert_eq!(selected, vec![AgentKind::Pi]);
    }

    #[test]
    fn auto_selects_configured_agents() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".config/opencode")).unwrap();
        fs::create_dir_all(home.path().join(".claude")).unwrap();

        let selected = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(empty_path()),
        )
        .unwrap();
        assert!(selected.contains(&AgentKind::Opencode));
        assert!(selected.contains(&AgentKind::Claude));
    }

    #[test]
    fn auto_detects_via_project_directory() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        fs::create_dir_all(project.path().join(".opencode")).unwrap();

        let selected = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(empty_path()),
        )
        .unwrap();
        assert!(selected.contains(&AgentKind::Opencode));
    }

    #[test]
    fn auto_detects_pi_via_user_config() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        fs::create_dir_all(home.path().join(".pi/agent")).unwrap();

        let selected = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(empty_path()),
        )
        .unwrap();
        assert!(selected.contains(&AgentKind::Pi));
    }

    #[test]
    fn auto_detects_pi_via_project_directory() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        fs::create_dir_all(project.path().join(".pi")).unwrap();

        let selected = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(empty_path()),
        )
        .unwrap();
        assert!(selected.contains(&AgentKind::Pi));
    }

    #[test]
    fn auto_detects_via_path_command() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();
        let bin_dir = tempdir().unwrap();

        let fake_opencode = bin_dir.path().join("opencode");
        fs::write(&fake_opencode, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&fake_opencode, fs::Permissions::from_mode(0o755)).unwrap();

        let selected = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(bin_dir.path().as_os_str()),
        )
        .unwrap();
        assert!(selected.contains(&AgentKind::Opencode));
    }

    #[test]
    fn auto_fails_when_no_agent_detected() {
        let home = tempdir().unwrap();
        let project = tempdir().unwrap();

        let empty_bin_dir = tempdir().unwrap();
        let result = selected_agents(
            AgentSkillTarget::Auto,
            home.path(),
            project.path(),
            Some(empty_bin_dir.path().as_os_str()),
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No supported coding agent")
        );
    }

    #[test]
    fn install_is_idempotent_and_requires_force_for_changes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");

        assert_eq!(
            install_skill(&path, dir.path(), false).unwrap(),
            InstallStatus::Installed
        );
        assert_eq!(
            install_skill(&path, dir.path(), false).unwrap(),
            InstallStatus::Current
        );

        fs::write(&path, "custom skill").unwrap();
        assert!(install_skill(&path, dir.path(), false).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "custom skill");

        assert_eq!(
            install_skill(&path, dir.path(), true).unwrap(),
            InstallStatus::Installed
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), SKILL_CONTENT);
    }

    #[test]
    fn installed_skill_bytes_match_bundled_asset() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");
        install_skill(&path, dir.path(), false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), SKILL_CONTENT.as_bytes());
    }

    #[test]
    fn install_creates_parent_directories_with_correct_mode() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a/b/c/passless-agent/SKILL.md");
        install_skill(&path, dir.path(), false).unwrap();

        let skill_dir = path.parent().unwrap();
        let mode = fs::metadata(skill_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn install_temp_file_is_cleaned_up() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");
        install_skill(&path, dir.path(), false).unwrap();

        let skill_dir = path.parent().unwrap();
        let leftover: Vec<_> = fs::read_dir(skill_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".SKILL.md."))
            .collect();
        assert!(leftover.is_empty(), "temporary file was not cleaned up");
    }

    #[test]
    fn install_rejects_symlink_target() {
        let dir = tempdir().unwrap();
        let skill_dir = dir.path().join("skills/passless-agent");
        fs::create_dir_all(&skill_dir).unwrap();
        let outside = dir.path().join("outside");
        fs::write(&outside, "do not replace").unwrap();
        let path = skill_dir.join("SKILL.md");
        symlink(&outside, &path).unwrap();

        assert!(install_skill(&path, dir.path(), true).is_err());
        assert_eq!(fs::read_to_string(outside).unwrap(), "do not replace");
    }

    #[test]
    fn install_rejects_symlinked_directory_component() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        symlink(outside.path(), dir.path().join("skills")).unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");

        assert!(install_skill(&path, dir.path(), false).is_err());
        assert!(!outside.path().join("passless-agent/SKILL.md").exists());
    }

    #[test]
    fn install_rejects_non_directory_skill_parent() {
        let dir = tempdir().unwrap();
        let blocker = dir.path().join("skills");
        fs::write(&blocker, "not a directory").unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");

        assert!(install_skill(&path, dir.path(), false).is_err());
    }

    #[test]
    fn install_rejects_symlinked_skill_parent() {
        let dir = tempdir().unwrap();
        let real_dir = tempdir().unwrap();
        symlink(real_dir.path(), dir.path().join("skills")).unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");

        assert!(install_skill(&path, dir.path(), false).is_err());
    }

    #[test]
    fn concurrent_install_race_detected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");
        let skill_dir = path.parent().unwrap();
        fs::create_dir_all(skill_dir).unwrap();

        fs::write(&path, "different content").unwrap();

        let result = install_skill(&path, dir.path(), false);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("different skill") || err_msg.contains("concurrently"),
            "unexpected error: {}",
            err_msg
        );
    }

    #[test]
    fn force_overwrites_different_content() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("skills/passless-agent/SKILL.md");
        let skill_dir = path.parent().unwrap();
        fs::create_dir_all(skill_dir).unwrap();

        fs::write(&path, "stale content").unwrap();
        assert_eq!(
            install_skill(&path, dir.path(), true).unwrap(),
            InstallStatus::Installed
        );
        assert_eq!(fs::read(&path).unwrap(), SKILL_CONTENT.as_bytes());
    }

    #[test]
    fn project_root_uses_git_worktree() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        let nested = dir.path().join("a/b");
        fs::create_dir_all(&nested).unwrap();

        assert_eq!(project_root(&nested), dir.path());
    }

    #[test]
    fn project_root_falls_back_to_current_dir() {
        let dir = tempdir().unwrap();
        let nested = dir.path().join("no/git/here");
        fs::create_dir_all(&nested).unwrap();

        assert_eq!(project_root(&nested), nested);
    }

    #[test]
    fn project_root_handles_git_worktree_file() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join(".git"), "gitdir: /somewhere").unwrap();
        let nested = dir.path().join("sub");
        fs::create_dir(&nested).unwrap();

        assert_eq!(project_root(&nested), dir.path());
    }

    #[test]
    fn reject_symlink_components_walks_each_segment() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("real")).unwrap();
        symlink(dir.path().join("real"), dir.path().join("link")).unwrap();

        assert!(reject_symlink_components(dir.path(), &dir.path().join("link/sub")).is_err());
    }

    #[test]
    fn reject_symlink_components_accepts_clean_path() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("a/b/c")).unwrap();

        assert!(reject_symlink_components(dir.path(), &dir.path().join("a/b/c")).is_ok());
    }

    #[test]
    fn reject_symlink_components_rejects_escape() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();

        let result = reject_symlink_components(dir.path(), outside.path());
        assert!(result.is_err());
    }

    #[test]
    fn command_exists_finds_executable() {
        let bin_dir = tempdir().unwrap();
        let fake = bin_dir.path().join("test-cmd-exists");
        fs::write(&fake, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(command_exists(
            "test-cmd-exists",
            Some(bin_dir.path().as_os_str())
        ));
    }

    #[test]
    fn command_exists_rejects_non_executable() {
        let bin_dir = tempdir().unwrap();
        let fake = bin_dir.path().join("test-cmd-noexec");
        fs::write(&fake, "not executable").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o644)).unwrap();

        assert!(!command_exists(
            "test-cmd-noexec",
            Some(bin_dir.path().as_os_str())
        ));
        assert!(!command_exists("test-cmd-noexec", None));
    }

    #[test]
    fn create_temp_file_produces_unique_names() {
        let dir = tempdir().unwrap();
        let (_, f1) = create_temp_file(dir.path()).unwrap();
        let (_, f2) = create_temp_file(dir.path()).unwrap();
        drop(f1);
        drop(f2);

        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn profile_check_request_uses_profile_check_variant() {
        use passless_core::agent::ProfileId;
        use passless_core::agent::protocol::AdminRequest;

        let profile_id = ProfileId::new("test-profile").unwrap();
        let req = AdminRequest::ProfileCheck {
            profile_id: profile_id.clone(),
        };

        match req {
            AdminRequest::ProfileCheck { profile_id: pid } => {
                assert_eq!(pid, profile_id);
            }
            _ => panic!("expected ProfileCheck variant"),
        }
    }

    #[test]
    fn profile_diagnostic_report_serializes_to_json() {
        use passless_core::agent::ProfileDiagnosticReport;
        use passless_core::agent::protocol::DoctorCheck;

        let report = ProfileDiagnosticReport {
            profile_id: "test".into(),
            enabled: true,
            mode: "Isolated".into(),
            browser_lease_state: None,
            policy_generation: 42,
            audit_gate_healthy: true,
            pin_storage_available: true,
            pin_set: true,
            checks: vec![DoctorCheck {
                name: "enabled".into(),
                passed: true,
                message: "profile is enabled".into(),
            }],
        };

        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains(r#""profile_id":"test""#));
        assert!(json.contains(r#""enabled":true"#));
        assert!(json.contains(r#""policy_generation":42"#));
        assert!(json.contains(r#""audit_gate_healthy":true"#));
    }
}
