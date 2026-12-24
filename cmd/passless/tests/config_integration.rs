use std::fs;
use std::path::PathBuf;

use clap::Parser;
use tempfile::tempdir;

use passless_core::config::SignatureCounter;
use passless_core::{AppConfig, Args, BackendConfig};

fn write_config(dir: &std::path::Path, content: &str) -> PathBuf {
    let path = dir.join("config.toml");
    fs::write(&path, content).unwrap();
    path
}

fn load_from_file(config_path: &std::path::Path) -> passless_core::Result<AppConfig> {
    let mut args = Args::try_parse_from([
        "passless",
        "--config-path",
        &config_path.display().to_string(),
    ])
    .unwrap();
    AppConfig::load(&mut args)
}

#[test]
fn valid_minimal_toml_loads_with_defaults() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), r#"backend_type = "local""#);
    let config = load_from_file(&path).unwrap();
    assert_eq!(config.backend_type, "local");
    assert!(config.pass.git_sync);
    assert!(config.pass.git_auto_push);
    assert_eq!(config.pass.availability, "standard");
    assert!(config.security.always_uv);
    assert_eq!(config.pin.min_length, 4);
}

#[test]
fn the_signature_counter_follows_the_clock_unless_configured() {
    let dir = tempdir().unwrap();
    for (security, expected) in [
        ("", SignatureCounter::Clock),
        ("signature_counter = \"clock\"", SignatureCounter::Clock),
        (
            "signature_counter = \"increment\"",
            SignatureCounter::Increment,
        ),
        (
            "signature_counter = \"constant\"",
            SignatureCounter::Constant,
        ),
        (
            "constant_signature_counter = false",
            SignatureCounter::Clock,
        ),
        // Configurations from before `signature_counter`, and one that has both.
        (
            "constant_signature_counter = true",
            SignatureCounter::Constant,
        ),
        (
            "constant_signature_counter = true\nsignature_counter = \"clock\"",
            SignatureCounter::Constant,
        ),
    ] {
        let path = write_config(dir.path(), &format!("[security]\n{security}\n"));
        let config = load_from_file(&path).unwrap();
        assert_eq!(
            config.security.signature_counter_mode(),
            expected,
            "{security}"
        );
    }
    let path = write_config(dir.path(), "[security]\nsignature_counter = \"random\"\n");
    assert!(load_from_file(&path).is_err());
}

#[test]
fn the_signature_counter_option_wins_over_the_file_except_the_constant_one() {
    let dir = tempdir().unwrap();
    for (security, option, expected, warnings) in [
        (
            "signature_counter = \"constant\"",
            "--signature-counter=increment",
            SignatureCounter::Increment,
            0,
        ),
        (
            "constant_signature_counter = true",
            "--signature-counter=clock",
            SignatureCounter::Constant,
            1,
        ),
        (
            "constant_signature_counter = true",
            "--signature-counter=constant",
            SignatureCounter::Constant,
            0,
        ),
        (
            "constant_signature_counter = true",
            "--constant-signature-counter=false",
            SignatureCounter::Clock,
            0,
        ),
    ] {
        let path = write_config(dir.path(), &format!("[security]\n{security}\n"));
        let path = path.display().to_string();
        let mut args = Args::try_parse_from(["passless", "--config-path", &path, option]).unwrap();
        let config = AppConfig::load(&mut args).unwrap();
        assert_eq!(config.security.signature_counter_mode(), expected);
        assert_eq!(config.security.warnings().len(), warnings, "{option}");
    }
    for wrong in ["--signature-counter=random", "--signature-counter"] {
        assert!(Args::try_parse_from(["passless", wrong]).is_err());
    }
}

#[test]
fn managed_pass_availability_is_opt_in() {
    let dir = tempdir().unwrap();
    for policy in ["tomb", "coffin", "mounted"] {
        let path = write_config(
            dir.path(),
            &format!("[pass]\navailability = \"{policy}\"\n"),
        );
        let config = load_from_file(&path).unwrap();
        assert_eq!(config.pass.availability, policy);
        config.validate().unwrap();
    }
}

#[test]
fn invalid_managed_pass_availability_is_rejected() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), "[pass]\navailability = \"unknown\"\n");
    let config = load_from_file(&path).unwrap();
    assert!(config.validate().is_err());
}

#[test]
fn pass_git_auto_push_false_preserves_git_sync() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), "[pass]\ngit_auto_push = false\n");
    let config = load_from_file(&path).unwrap();
    assert!(config.pass.git_sync);
    assert!(!config.pass.git_auto_push);
}

#[cfg(feature = "agent")]
#[test]
fn isolated_agent_has_independent_pass_git_configuration() {
    use passless_core::agent::AgentStorageConfig;

    let dir = tempdir().unwrap();
    let path = write_config(
        dir.path(),
        r#"
[pass]
git_sync = false
git_auto_push = false

[agents]
enabled = false

[agents.profiles.bot]
mode = "isolated"
principal_user = "agent"

[agents.profiles.bot.storage.pass]
store_path = "/tmp/agent-password-store"
path = "fido2"
pin_path = "pin"
git_sync = true
git_auto_push = true
"#,
    );
    let config = load_from_file(&path).unwrap();
    assert!(!config.pass.git_sync);
    assert!(!config.pass.git_auto_push);
    let profile = config.agents.profiles.get("bot").unwrap();
    match profile.storage.as_ref().unwrap() {
        AgentStorageConfig::Pass {
            git_sync,
            git_auto_push,
            ..
        } => {
            assert!(*git_sync);
            assert!(*git_auto_push);
        }
        other => panic!("expected isolated pass backend, got {other:?}"),
    }
}

#[test]
fn cli_can_override_git_auto_push_in_config_file() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), "[pass]\ngit_auto_push = false\n");
    let mut args = Args::try_parse_from([
        "passless",
        "--config-path",
        &path.display().to_string(),
        "--pass-git-auto-push=true",
    ])
    .unwrap();
    let config = AppConfig::load(&mut args).unwrap();
    assert!(config.pass.git_auto_push);
}

#[test]
fn cli_can_disable_git_auto_push() {
    let mut args = Args::try_parse_from([
        "passless",
        "--config-path",
        "/nonexistent/path/config.toml",
        "--pass-git-auto-push=false",
    ])
    .unwrap();
    let config = AppConfig::load(&mut args).unwrap();
    assert!(!config.pass.git_auto_push);
}

#[test]
fn unknown_top_level_field_is_silently_ignored() {
    let dir = tempdir().unwrap();
    let path = write_config(
        dir.path(),
        r#"
backend_type = "local"
totally_unknown_field = "nope"
"#,
    );
    let config = load_from_file(&path).unwrap();
    assert_eq!(config.backend_type, "local");
}

#[test]
fn unknown_security_field_is_silently_ignored() {
    let dir = tempdir().unwrap();
    let path = write_config(
        dir.path(),
        r#"
backend_type = "local"
[security]
bogus_key = true
"#,
    );
    let config = load_from_file(&path).unwrap();
    assert!(config.security.always_uv);
}

#[test]
fn unknown_pin_field_is_silently_ignored() {
    let dir = tempdir().unwrap();
    let path = write_config(
        dir.path(),
        r#"
backend_type = "local"
[pin]
nope = 99
"#,
    );
    let config = load_from_file(&path).unwrap();
    assert_eq!(config.pin.min_length, 4);
}

#[test]
fn malformed_toml_returns_config_error() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), "this is not [valid toml {{");
    let result = load_from_file(&path);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("failed to parse config file"));
}

#[test]
fn invalid_backend_type_rejected_at_backend_resolution() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), r#"backend_type = "faketype""#);
    let config = load_from_file(&path).unwrap();
    let result = config.backend();
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("faketype"));
}

#[test]
fn pin_validation_boundaries() {
    let dir = tempdir().unwrap();
    let path = write_config(
        dir.path(),
        r#"
backend_type = "local"
[pin]
min_length = 2
"#,
    );
    let config = load_from_file(&path).unwrap();
    assert!(config.validate().is_err());

    let path2 = write_config(
        dir.path(),
        r#"
backend_type = "local"
[pin]
max_retries = 0
"#,
    );
    let config2 = load_from_file(&path2).unwrap();
    assert!(config2.validate().is_err());
}

#[test]
fn backend_state_path_canonicalization_is_deterministic() {
    let dir = tempdir().unwrap();
    let sub = dir.path().join("subdir");
    fs::create_dir_all(&sub).unwrap();

    let b1 = BackendConfig::Local {
        path: sub.display().to_string(),
    };
    let b2 = BackendConfig::Local {
        path: sub.join(".").display().to_string(),
    };
    assert_eq!(b1.state_path(), b2.state_path());
}

#[test]
fn different_backends_produce_different_state_paths() {
    let dir = tempdir().unwrap();
    let p = dir.path().display().to_string();
    let local = BackendConfig::Local { path: p.clone() };
    let pass = BackendConfig::Pass {
        store_path: p.clone(),
        path: "fido2".into(),
        gpg_backend: "gnupg-bin".into(),
    };
    assert_ne!(local.state_path(), pass.state_path());
}

#[test]
fn pass_state_path_differs_by_subpath() {
    let a = BackendConfig::Pass {
        store_path: "/tmp/store".into(),
        path: "fido2".into(),
        gpg_backend: "gnupg-bin".into(),
    };
    let b = BackendConfig::Pass {
        store_path: "/tmp/store".into(),
        path: "other".into(),
        gpg_backend: "gnupg-bin".into(),
    };
    assert_ne!(a.state_path(), b.state_path());
}

#[test]
fn state_display_matches_human_expectations() {
    let local = BackendConfig::Local {
        path: "/tmp/x".into(),
    };
    assert_eq!(local.state_display(), "/tmp/x");

    let pass = BackendConfig::Pass {
        store_path: "/store".into(),
        path: "fido2".into(),
        gpg_backend: "gnupg-bin".into(),
    };
    assert_eq!(pass.state_display(), "/store/fido2");
}

#[test]
fn cli_overrides_config_file() {
    let dir = tempdir().unwrap();
    let path = write_config(dir.path(), r#"backend_type = "pass""#);
    let mut args = Args::try_parse_from([
        "passless",
        "--config-path",
        &path.display().to_string(),
        "--backend-type",
        "local",
    ])
    .unwrap();
    let config = AppConfig::load(&mut args).unwrap();
    assert_eq!(config.backend_type, "local");
}

#[test]
fn missing_config_file_falls_back_to_defaults() {
    let mut args =
        Args::try_parse_from(["passless", "--config-path", "/nonexistent/path/config.toml"])
            .unwrap();
    let config = AppConfig::load(&mut args).unwrap();
    assert_eq!(config.backend_type, "pass");
}

#[test]
fn config_print_produces_valid_toml() {
    let mut args = Args::parse_from(["passless"]);
    let config = AppConfig::from(&mut args.config);
    let toml_str = config.to_toml_with_comments();
    assert!(toml_str.contains("backend_type"));
    assert!(toml_str.contains("[security]"));
    let parsed: toml::Value = toml::from_str(&toml_str).unwrap();
    assert_eq!(parsed["pass"]["git_auto_push"].as_bool(), Some(true));
    assert!(toml_str.contains("git_auto_push = true"));
    assert!(toml_str.contains("[pin]"));
}

#[test]
fn error_format_cli_produces_actionable_messages() {
    let err = passless_core::Error::AlreadyRunning {
        path: PathBuf::from("/tmp/test"),
    };
    let formatted = err.format_cli();
    assert!(formatted.contains("/tmp/test"));
    assert!(formatted.contains("systemctl"));
}

#[test]
fn symlinked_paths_resolve_to_same_state_identity() {
    let dir = tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir_all(&real).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let b_real = BackendConfig::Local {
        path: real.display().to_string(),
    };
    let b_link = BackendConfig::Local {
        path: link.display().to_string(),
    };
    assert_eq!(b_real.state_path(), b_link.state_path());
}
