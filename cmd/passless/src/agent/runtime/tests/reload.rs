//! The thread that follows the configuration file, and the reload command.

use super::session_end::{in_own_process, own_process, start_runtime};
use super::*;

/// The watch found a text, but a command applied a newer one before the watch could.
#[test]
fn a_text_that_a_command_overtook_is_not_applied() {
    const NAME: &str =
        "agent::runtime::tests::reload::a_text_that_a_command_overtook_is_not_applied";
    let Some((_, dir)) = own_process() else {
        in_own_process(NAME, "overtaken").unwrap();
        return;
    };
    let (runtime, _) = start_runtime(&dir);
    let path = dir.join("config.toml");
    let first = std::fs::read_to_string(&path).unwrap();
    let with = |operations: u16| {
        let table = "[agents.profiles.one]
";
        first.replace(
            table,
            &format!(
                "{table}max_operations = {operations}
"
            ),
        )
    };
    let id = ProfileId::new("one").unwrap();
    let in_force = || runtime.policy_runtime.max_operations(&id);

    let older = with(3);
    let look = || runtime.config_watch().look(Ok(older.clone()));
    assert!(matches!(look(), config_watch::Look::Nothing));
    assert!(matches!(look(), config_watch::Look::Changed(_)));
    std::fs::write(&path, with(5)).unwrap();
    runtime.handle_reload_policy(&id).unwrap();
    assert_eq!(in_force(), Some(5));
    assert!(runtime.apply_policy(Some(&older)).unwrap().is_none());
    assert_eq!(in_force(), Some(5));

    // One that nothing overtook is.
    look();
    look();
    assert!(runtime.apply_policy(Some(&older)).unwrap().is_some());
    assert_eq!(in_force(), Some(3));
    runtime.shutdown();
}
