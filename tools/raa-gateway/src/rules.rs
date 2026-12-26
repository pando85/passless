//! Claim rules: which profile an identity provider's user gets who is not listed by subject.
//!
//! The rules of an `[[oidc]]` table are tried in order, and the first that matches decides. A rule
//! matches when each of its claims has one of the wanted values. Nothing is allowed by omission: a claim
//! that is missing, or that is neither a text nor a list of texts, does not match. Values are compared
//! exactly, without patterns.
//!
//! No log line and no error names the value of a token's claim.

use crate::allowlist::McpServer;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The verified claims of a token.
pub type Claims = serde_json::Map<String, Value>;

/// Claims of an account that its user can change at many providers.
const OWN_CLAIMS: [&str; 10] = [
    "email",
    "preferred_username",
    "name",
    "given_name",
    "family_name",
    "nickname",
    "upn",
    "unique_name",
    // At GitLab.
    "user_login",
    "user_email",
];

/// One `[[oidc.rules]]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSettings {
    /// The claims a token needs, all of them. A name that begins with `/` is a JSON Pointer into nested
    /// claims, any other the claim of exactly that name.
    pub claims: BTreeMap<String, Wanted>,
    /// One profile, and so one set of passkeys, for all who match.
    pub profile: String,
    /// Says that this is intended.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<McpServer>,
    /// Live sessions of each user, if fewer than `max_sessions_per_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
}

/// The values of a claim that a rule accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, expecting = "expected a text or a list of texts")]
pub enum Wanted {
    One(String),
    AnyOf(Vec<String>),
}

impl Wanted {
    pub fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::AnyOf(values) => values,
        }
    }

    fn accepts(&self, text: &str) -> bool {
        self.values().iter().any(|value| value == text)
    }
}

/// Refuse rules that could not do what they seem to.
pub fn validate(rules: &[RuleSettings], unlock_store: bool) -> Result<(), String> {
    for (index, rule) in rules.iter().enumerate() {
        let number = index + 1;
        rule.validate(unlock_store)
            .map_err(|e| format!("rule {number}: {e}"))?;
        if let Some(earlier) = rules[..index].iter().position(|r| r.covers(rule)) {
            return Err(format!(
                "rule {number} can never decide: rule {} matches the same tokens",
                earlier + 1
            ));
        }
    }
    Ok(())
}

/// The first rule that `claims` match, and its number, from 1.
pub fn first_match<'a>(
    rules: &'a [RuleSettings],
    claims: &Claims,
) -> Option<(usize, &'a RuleSettings)> {
    (1..).zip(rules).find(|(_, rule)| rule.matches(claims))
}

/// Rules that somebody else than the operator may be able to match.
pub fn warnings(rules: &[RuleSettings]) -> Vec<String> {
    let mut warnings = Vec::new();
    for (number, rule) in (1..).zip(rules) {
        for name in rule
            .claims
            .keys()
            .filter(|name| is_one_of(name, &OWN_CLAIMS))
        {
            warnings.push(format!(
                "rule {number} goes by '{name}', which users can change themselves at many providers: \
                 use a group, a role or a scope"
            ));
        }
        if rule.names_one_of(&["/kubernetes.io/serviceaccount/name"])
            && !rule.names_one_of(&["/kubernetes.io/namespace", "sub"])
        {
            warnings.push(format!(
                "rule {number} goes by the name of a service account in any namespace: name its \
                 '/kubernetes.io/namespace' too"
            ));
        }
    }
    warnings
}

impl RuleSettings {
    /// Whether it asks for one of these claims, which are written as in a rule.
    fn names_one_of(&self, names: &[&str]) -> bool {
        self.claims.keys().any(|name| is_one_of(name, names))
    }

    fn validate(&self, unlock_store: bool) -> Result<(), String> {
        if self.claims.is_empty() {
            return Err("claims must name at least one".into());
        }
        for (name, wanted) in &self.claims {
            check_name(name)?;
            if wanted.values().is_empty() {
                return Err(format!("claim '{name}' has no value"));
            }
            for value in wanted.values() {
                if value.is_empty() {
                    return Err(format!("claim '{name}' has an empty value"));
                }
                if value.contains('*') {
                    return Err(format!(
                        "claim '{name}': '{value}' looks like a pattern; values are compared exactly"
                    ));
                }
                if is_scopes(name) && value.contains(char::is_whitespace) {
                    return Err(format!("claim '{name}': one scope each, not '{value}'"));
                }
            }
        }
        if self.profile.is_empty() {
            return Err("it has no profile".into());
        }
        if !self.shared {
            return Err(format!(
                "everyone who matches gets the profile '{}' and its passkeys; set shared = true if \
                 that is intended",
                self.profile
            ));
        }
        if unlock_store {
            return Err(format!(
                "the profile '{}' cannot be shared with unlock_store: such a store belongs to one user",
                self.profile
            ));
        }
        Ok(())
    }

    fn matches(&self, claims: &Claims) -> bool {
        // `all` is true of nothing.
        !self.claims.is_empty()
            && self
                .claims
                .iter()
                .all(|(name, wanted)| holds(name, wanted, claims))
    }

    /// Whether every token that `later` matches is matched by this rule too.
    fn covers(&self, later: &Self) -> bool {
        self.claims.iter().all(|(name, wanted)| {
            let path = path(name);
            later.claims.iter().any(|(other, values)| {
                self::path(other) == path && values.values().iter().all(|v| wanted.accepts(v))
            })
        })
    }
}

fn holds(name: &str, wanted: &Wanted, claims: &Claims) -> bool {
    match find(claims, name) {
        Some(Value::String(text)) if is_scopes(name) => text
            .split_ascii_whitespace()
            .any(|scope| wanted.accepts(scope)),
        Some(Value::String(text)) => wanted.accepts(text),
        Some(Value::Array(items)) => {
            items.iter().all(Value::is_string)
                && items
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|item| wanted.accepts(item))
        }
        _ => false,
    }
}

/// Whether `name` is one of `names`, however they are written: `a` and `/a` are the same claim.
pub fn is_one_of(name: &str, names: &[&str]) -> bool {
    let path = path(name);
    names.iter().any(|other| self::path(other) == path)
}

/// The claims that hold scopes, separated by spaces when they are one text.
fn is_scopes(name: &str) -> bool {
    matches!(name, "scope" | "scp" | "/scope" | "/scp")
}

/// Goes through objects only: the order of a list means nothing.
fn find<'a>(claims: &'a Claims, name: &str) -> Option<&'a Value> {
    let mut keys = path(name).into_iter();
    let first = claims.get(&keys.next()?)?;
    keys.try_fold(first, |value, key| value.as_object()?.get(&key))
}

/// The keys that lead to a claim: `a` and `/a` name the same one.
fn path(name: &str) -> Vec<String> {
    match name.strip_prefix('/') {
        Some(pointer) => pointer.split('/').map(unescape).collect(),
        None => vec![name.to_string()],
    }
}

/// A key of a JSON Pointer (RFC 6901).
fn unescape(key: &str) -> String {
    key.replace("~1", "/").replace("~0", "~")
}

fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("a claim without a name".into());
    }
    let Some(pointer) = name.strip_prefix('/') else {
        return Ok(());
    };
    for key in pointer.split('/') {
        let escapes = key.matches("~0").count() + key.matches("~1").count();
        if key.is_empty() || key.matches('~').count() != escapes {
            return Err(format!(
                "claim '{name}' is not a JSON Pointer such as \"/realm_access/roles\" (in a key, '~' \
                 is written ~0 and '/' ~1)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::BTreeSet;

    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use serde_json::json;

    /// Rules whose claims are these TOML tables, with the profiles `p1`, `p2`...
    fn rules(claims: &[&str]) -> Vec<RuleSettings> {
        let rule = |(index, claims): (usize, &&str)| {
            let text = format!(
                "claims = {claims}\nprofile = \"p{}\"\nshared = true",
                index + 1
            );
            toml::from_str(&text).unwrap_or_else(|e| panic!("{claims}: {e}"))
        };
        claims.iter().enumerate().map(rule).collect()
    }

    fn decided<'a>(rules: &'a [RuleSettings], claims: &Value) -> Option<&'a str> {
        first_match(rules, claims.as_object().unwrap()).map(|(_, rule)| rule.profile.as_str())
    }

    #[test]
    fn matches_every_claim_and_one_value_of_each() {
        let many: Vec<_> = (0..20_000).map(|i| format!("g{i}")).collect();
        let cases = [
            // One text or one of a list, on either side.
            (r#"{ group = "staff" }"#, json!({ "group": "staff" }), true),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": ["a", "staff"] }),
                true,
            ),
            (
                r#"{ group = ["ops", "staff"] }"#,
                json!({ "group": "staff" }),
                true,
            ),
            (
                r#"{ group = ["ops", "staff"] }"#,
                json!({ "group": "dev" }),
                false,
            ),
            (r#"{ group = "g19999" }"#, json!({ "group": many }), true),
            (r#"{ group = "g20000" }"#, json!({ "group": many }), false),
            // Exactly, not in part, by case or as a pattern in the token.
            (r#"{ group = "staff" }"#, json!({ "group": "Staff" }), false),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": "staff2" }),
                false,
            ),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": " staff" }),
                false,
            ),
            (r#"{ group = "staff" }"#, json!({ "group": "*" }), false),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": "a staff" }),
                false,
            ),
            // Every claim.
            (
                r#"{ repository_id = "1", ref = "main" }"#,
                json!({ "repository_id": "1", "ref": "main" }),
                true,
            ),
            (
                r#"{ repository_id = "1", ref = "main" }"#,
                json!({ "repository_id": "1", "ref": "dev" }),
                false,
            ),
            (
                r#"{ repository_id = "1", ref = "main" }"#,
                json!({ "repository_id": "1" }),
                false,
            ),
            // Missing, as when a user is in too many groups, or of another type.
            (
                r#"{ groups = "staff" }"#,
                json!({ "_claim_names": { "groups": "src1" }, "_claim_sources": { "src1": {} } }),
                false,
            ),
            (r#"{ group = "1" }"#, json!({ "group": 1 }), false),
            (r#"{ group = "true" }"#, json!({ "group": true }), false),
            (r#"{ group = "null" }"#, json!({ "group": null }), false),
            (r#"{ group = "staff" }"#, json!({ "group": [] }), false),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": { "staff": "staff" } }),
                false,
            ),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": ["staff", 1] }),
                false,
            ),
            (
                r#"{ group = "staff" }"#,
                json!({ "group": [["staff"]] }),
                false,
            ),
            // Nested, with a dot or a slash in a name, and not by position.
            (
                r#"{ "/realm_access/roles" = "staff" }"#,
                json!({ "realm_access": { "roles": ["staff"] } }),
                true,
            ),
            (
                r#"{ "/realm_access/roles" = "staff" }"#,
                json!({ "/realm_access/roles": "staff" }),
                false,
            ),
            (
                r#"{ "realm_access.roles" = "staff" }"#,
                json!({ "realm_access": { "roles": ["staff"] } }),
                false,
            ),
            (
                r#"{ "/kubernetes.io/namespace" = "ci" }"#,
                json!({ "kubernetes.io": { "namespace": "ci" } }),
                true,
            ),
            (
                r#"{ "https://x.example/groups" = "staff" }"#,
                json!({ "https://x.example/groups": ["staff"] }),
                true,
            ),
            (
                r#"{ "/x.example~1a~01/b" = "staff" }"#,
                json!({ "x.example/a~1": { "b": "staff" } }),
                true,
            ),
            (
                r#"{ "/groups/0" = "staff" }"#,
                json!({ "groups": ["staff"] }),
                false,
            ),
            (
                r#"{ "/groups/0" = "staff" }"#,
                json!({ "groups": { "0": "staff" } }),
                true,
            ),
            // Scopes, as one text or as a list; each claim for itself.
            (r#"{ scope = "b" }"#, json!({ "scope": "a b c" }), true),
            (r#"{ "/scope" = "b" }"#, json!({ "scope": "a b c" }), true),
            (r#"{ scp = "b" }"#, json!({ "scp": ["a", "b"] }), true),
            (r#"{ scp = "b" }"#, json!({ "scp": "a b" }), true),
            (r#"{ scope = "b" }"#, json!({ "scope": "a bc" }), false),
            (r#"{ scope = "b" }"#, json!({ "scp": "b" }), false),
        ];
        for (rule, claims, expected) in &cases {
            let rules = rules(&[rule]);
            validate(&rules, false).unwrap();
            assert_eq!(
                decided(&rules, claims).is_some(),
                *expected,
                "{rule} {:.200}",
                claims.to_string()
            );
        }
    }

    #[test]
    fn the_first_rule_that_matches_decides() {
        let rules = rules(&[
            r#"{ role = "admin", team = "a" }"#,
            r#"{ role = ["admin", "ops"] }"#,
            r#"{ team = "a" }"#,
        ]);
        validate(&rules, false).unwrap();
        let decided = |claims| decided(&rules, &claims);
        assert_eq!(decided(json!({ "role": "admin", "team": "a" })), Some("p1"));
        assert_eq!(decided(json!({ "role": "ops", "team": "a" })), Some("p2"));
        assert_eq!(decided(json!({ "team": "a" })), Some("p3"));
        assert_eq!(decided(json!({ "team": "b" })), None);
        assert_eq!(first_match(&[], &Claims::new()), None);
    }

    #[test]
    fn a_rule_without_claims_matches_nobody() {
        let empty = rules(&["{}"]);
        assert_eq!(decided(&empty, &json!({ "role": "admin" })), None);
        assert!(validate(&empty, false).is_err());
    }

    #[test]
    fn refuses_rules_that_cannot_do_what_they_seem_to() {
        let refused = |claims: &[&str], expected: &str| {
            let error = validate(&rules(claims), false).unwrap_err();
            assert!(error.contains(expected), "{claims:?}: {error}");
        };
        refused(&["{}"], "rule 1: claims");
        refused(&["{ a = [] }"], "no value");
        refused(&[r#"{ a = "" }"#], "empty value");
        refused(&[r#"{ a = ["x", ""] }"#], "empty value");
        refused(&[r#"{ a = "raa-*" }"#], "pattern");
        refused(&[r#"{ scope = "a b" }"#], "one scope each");
        refused(&[r#"{ "/scp" = ["a", "b c"] }"#], "one scope each");
        for name in ["/", "/a/", "/a//b", "/a~", "/a~2b"] {
            refused(&[&format!("{{ \"{name}\" = \"x\" }}")], "JSON Pointer");
        }
        refused(&[r#"{ "" = "x" }"#], "without a name");
        // Behind a rule that takes all its tokens.
        refused(
            &[r#"{ a = ["x", "y"] }"#, r#"{ b = "z", a = "y" }"#],
            "rule 2 can never decide: rule 1",
        );
        for (first, second) in [("scope", "/scope"), ("/a", "a"), ("a/b", "/a~1b")] {
            let claims = [first, second].map(|name| format!("{{ \"{name}\" = \"x\" }}"));
            refused(&[&claims[0], &claims[1]], "rule 2 can never decide");
        }
        let nested = rules(&[r#"{ "a/b" = "x" }"#, r#"{ "/a/b" = "x" }"#]);
        validate(&nested, false).unwrap();
        let fine = rules(&[r#"{ a = "x" }"#, r#"{ a = ["x", "y"] }"#, r#"{ b = "x" }"#]);
        validate(&fine, false).unwrap();

        // One profile for several people: said so, and never one of Vault's.
        assert!(validate(&fine, true).unwrap_err().contains("unlock_store"));
        let mut unsaid = fine.clone();
        unsaid[1].shared = false;
        let error = validate(&unsaid, false).unwrap_err();
        assert!(error.contains("rule 2") && error.contains("shared = true"));
        let mut nowhere = fine;
        nowhere[0].profile.clear();
        assert!(
            validate(&nowhere, false)
                .unwrap_err()
                .contains("no profile")
        );
    }

    #[test]
    fn warns_of_what_others_can_make_match() {
        for (claims, expected) in [
            (r#"{ email = "alice@example.com" }"#, Some("'email'")),
            // Also beside a claim that is fine: whoever has that one could change this one.
            (
                r#"{ groups = "staff", "/preferred_username" = "alice" }"#,
                Some("'/preferred_username'"),
            ),
            (
                r#"{ "/kubernetes.io/serviceaccount/name" = "claude" }"#,
                Some("any namespace"),
            ),
            (
                r#"{ "/kubernetes.io/serviceaccount/name" = "claude", "/kubernetes.io/namespace" = "agents" }"#,
                None,
            ),
            (
                r#"{ "/kubernetes.io/serviceaccount/name" = "claude", sub = "system:serviceaccount:agents:claude" }"#,
                None,
            ),
            (r#"{ groups = "staff" }"#, None),
            // Not an account's own.
            (r#"{ "/client/name" = "agent" }"#, None),
        ] {
            let warnings = warnings(&rules(&[r#"{ role = "ops" }"#, claims]));
            match expected {
                None => assert!(warnings.is_empty(), "{claims}: {warnings:?}"),
                Some(text) => {
                    assert_eq!(warnings.len(), 1, "{claims}: {warnings:?}");
                    assert!(warnings[0].starts_with("rule 2 "), "{warnings:?}");
                    assert!(warnings[0].contains(text), "{warnings:?}");
                }
            }
        }
    }

    #[test]
    fn refuses_other_keys_and_values() {
        let good = "claims = { a = \"x\" }\nprofile = \"p\"\n";
        assert!(toml::from_str::<RuleSettings>(good).is_ok());
        for (from, to, expected) in [
            ("\"x\"", "1", "expected a text or a list of texts"),
            ("\"x\"", "[\"x\", 1]", "expected a text or a list of texts"),
            (
                "\"x\"",
                "{ b = \"x\" }",
                "expected a text or a list of texts",
            ),
            ("claims", "claim", "claim"),
            ("profile = \"p\"", "", "missing field `profile`"),
            ("profile", "template", "unknown field `template`"),
        ] {
            let error = toml::from_str::<RuleSettings>(&good.replacen(from, to, 1)).unwrap_err();
            assert!(error.to_string().contains(expected), "{to}: {error}");
        }
    }

    /// Every name by which a rule could read a text of `claims`, with the text.
    fn readable(claims: &Claims) -> BTreeSet<(String, String)> {
        fn collect(name: &str, value: &Value, scopes: bool, all: &mut BTreeSet<(String, String)>) {
            let mut add = |text: &str| all.insert((name.to_string(), text.to_string()));
            match value {
                Value::String(text) if scopes => text.split(' ').for_each(|text| {
                    add(text);
                }),
                Value::String(text) => {
                    add(text);
                }
                Value::Array(items) => {
                    let texts: Option<Vec<_>> = items.iter().map(Value::as_str).collect();
                    texts.into_iter().flatten().for_each(|text| {
                        add(text);
                    });
                }
                Value::Object(inner) if name.starts_with('/') => {
                    for (key, value) in inner {
                        let key = key.replace('~', "~0").replace('/', "~1");
                        collect(&format!("{name}/{key}"), value, false, all);
                    }
                }
                _ => {}
            }
        }
        let mut all = BTreeSet::new();
        for (key, value) in claims {
            let scopes = key == "scope" || key == "scp";
            if !key.starts_with('/') {
                collect(key, value, scopes, &mut all);
            }
            let key = key.replace('~', "~0").replace('/', "~1");
            collect(&format!("/{key}"), value, scopes, &mut all);
        }
        all
    }

    /// Random rules against random tokens, over few names and values so that they often meet.
    #[test]
    fn agrees_with_a_plain_list_of_what_a_token_says() {
        const KEYS: &[&str] = &["a", "scope", "scp", "/a", "a/b", "~1", "0"];
        const NAMES: &[&str] = &[
            "a",
            "scope",
            "scp",
            "a/b",
            "0",
            "/a",
            "/scope",
            "/~1a",
            "/a~1b",
            "/~01",
            "/a/a",
            "/a/0",
            "/a/a/scope",
            "/scope/a",
        ];
        const TEXTS: &[&str] = &["x", "y", "X", "xy"];

        fn text(rng: &mut StdRng) -> &'static str {
            TEXTS[rng.gen_range(0..TEXTS.len())]
        }
        fn object(rng: &mut StdRng, depth: u32) -> Claims {
            (0..rng.gen_range(0..9))
                .map(|_| {
                    let key = KEYS[rng.gen_range(0..KEYS.len())].to_string();
                    (key, value(rng, depth))
                })
                .collect()
        }
        fn value(rng: &mut StdRng, depth: u32) -> Value {
            match rng.gen_range(0..10) {
                0..=2 => json!(text(rng)),
                3 => json!(format!("{} {}", text(rng), text(rng))),
                4..=5 => (0..rng.gen_range(0..4)).map(|_| text(rng)).collect(),
                6 => json!([text(rng), 1]),
                7 => [json!(null), json!(1), json!(true), json!("")][rng.gen_range(0..4)].clone(),
                _ if depth > 0 => Value::Object(object(rng, depth - 1)),
                _ => json!({}),
            }
        }

        let mut rng = StdRng::seed_from_u64(1);
        let (mut matched, mut unmatched, mut dead) = (0, 0, 0);
        for _ in 0..50_000 {
            let mut rules = Vec::new();
            for index in 0..rng.gen_range(1..4) {
                let claims = (0..rng.gen_range(1..3))
                    .map(|_| {
                        let name = NAMES[rng.gen_range(0..NAMES.len())].to_string();
                        let values = (0..rng.gen_range(1..3)).map(|_| text(&mut rng).to_string());
                        (name, Wanted::AnyOf(values.collect()))
                    })
                    .collect();
                rules.push(RuleSettings {
                    claims,
                    profile: format!("p{index}"),
                    shared: true,
                    server: None,
                    max_sessions: None,
                });
            }
            let claims = object(&mut rng, 2);
            let says = readable(&claims);
            let expected = (1..).zip(&rules).find(|(_, rule)| {
                rule.claims.iter().all(|(name, wanted)| {
                    let mut values = wanted.values().iter();
                    values.any(|value| says.contains(&(name.clone(), value.clone())))
                })
            });
            let decided = first_match(&rules, &claims);
            assert_eq!(decided, expected, "{rules:?} {claims:?}");
            match decided {
                Some(_) => matched += 1,
                None => unmatched += 1,
            }
            // What is refused at start as dead never decides.
            for (index, rule) in rules.iter().enumerate() {
                if rules[..index].iter().any(|earlier| earlier.covers(rule)) {
                    dead += 1;
                    assert_ne!(decided.map(|(number, _)| number), Some(index + 1));
                }
            }
        }
        // The test is worth something only if all of it happens.
        assert!(
            matched > 1_000 && unmatched > 1_000 && dead > 500,
            "{matched} {unmatched} {dead}"
        );
    }
}
