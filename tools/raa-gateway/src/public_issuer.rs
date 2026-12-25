//! Issuers that give tokens to everyone who has an account there. Their tokens say little by themselves: a claim
//! rule must say whose they are, or it lets in strangers.

use crate::rules::{self, RuleSettings};

struct PublicIssuer {
    /// The `iss` of its tokens.
    url: &'static str,
    /// Whom a rule without an owner would let in.
    strangers: &'static str,
    /// The claims that say whose a token is, written as in a rule. One of them is enough.
    owner: &'static [&'static str],
    /// What a `sub` begins with, up to its first colon, when it says so too. Empty: every `sub` does.
    subject: &'static [&'static str],
    /// A rule's claims that are safe.
    example: &'static str,
}

const HCP_TERRAFORM: PublicIssuer = PublicIssuer {
    url: "https://app.terraform.io",
    strangers: "the runs of every organization on HCP Terraform",
    owner: &[
        "terraform_organization_id",
        "terraform_project_id",
        "terraform_workspace_id",
        "terraform_organization_name",
        "terraform_full_workspace",
        "sub",
    ],
    subject: &[],
    example: r#"{ terraform_workspace_id = "ws-mbsd5E3Ktt5Rg2Xm", terraform_run_phase = "apply" }"#,
};

const PUBLIC_ISSUERS: [PublicIssuer; 7] = [
    PublicIssuer {
        url: "https://token.actions.githubusercontent.com",
        strangers: "the workflows of everyone on GitHub",
        // Not `job_workflow_ref`: anyone may call a public reusable workflow.
        owner: &[
            "repository_id",
            "repository_owner_id",
            "repository",
            "repository_owner",
            "sub",
        ],
        // The format of a `sub` can be configured.
        subject: &[
            "repo",
            "repository",
            "repository_id",
            "repository_owner",
            "repository_owner_id",
        ],
        example: r#"{ repository_id = "123456789", ref = "refs/heads/main" }"#,
    },
    PublicIssuer {
        url: "https://gitlab.com",
        strangers: "the pipelines of everyone on gitlab.com",
        // Not `user_id`: a user's pipelines also run in the projects of others. A project can choose what is in
        // its `sub`, but it always begins with the project.
        owner: &[
            "job_project_id",
            "job_namespace_id",
            "project_id",
            "namespace_id",
            "job_project_path",
            "job_namespace_path",
            "project_path",
            "namespace_path",
            "sub",
        ],
        subject: &[],
        example: r#"{ job_project_id = "12345678", ref_type = "branch", ref = "main", pipeline_source = "push" }"#,
    },
    PublicIssuer {
        url: "https://accounts.google.com",
        strangers: "every Google account and every service account of Google Cloud",
        // Not `email`: it can change, and go to another account.
        owner: &["sub", "hd", "/google/compute_engine/project_id"],
        subject: &[],
        example: r#"{ sub = "107517467455664443765" }"#,
    },
    PublicIssuer {
        // The tokens of an organization have an issuer of its own, with its tenant ID.
        url: "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0",
        strangers: "every personal Microsoft account",
        owner: &["sub", "oid"],
        subject: &[],
        example: r#"{ oid = "00000000-0000-0000-66f3-3332eca7ea81" }"#,
    },
    HCP_TERRAFORM,
    PublicIssuer {
        url: "https://app.eu.terraform.io",
        ..HCP_TERRAFORM
    },
    PublicIssuer {
        url: "https://agent.buildkite.com",
        strangers: "the pipelines of every organization on Buildkite",
        // Not `pipeline_slug`: other organizations may have the same.
        owner: &["pipeline_id", "organization_id", "organization_slug", "sub"],
        subject: &[],
        example: r#"{ pipeline_id = "0184990a-477b-4fa8-9968-496074483cee", build_branch = "main" }"#,
    },
];

impl PublicIssuer {
    /// Whether this `sub` says whose the token is.
    fn is_owned(&self, subject: &str) -> bool {
        self.subject.is_empty()
            || subject
                .split_once(':')
                .is_some_and(|(key, _)| self.subject.contains(&key))
    }

    /// Whether every token that `rule` matches is of an owner whom it names.
    fn is_named_by(&self, rule: &RuleSettings) -> bool {
        rule.claims.iter().any(|(name, wanted)| {
            rules::is_one_of(name, self.owner)
                && (!rules::is_one_of(name, &["sub"])
                    || wanted.values().iter().all(|value| self.is_owned(value)))
        })
    }

    /// The beginnings of a `sub` that names the owner.
    fn beginnings(&self) -> String {
        format!("{}:", self.subject.join(":, "))
    }
}

/// Refuse rules and users that do not say whose the token is.
pub fn check<'a>(
    issuer: &str,
    rules: &[RuleSettings],
    mut users: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
    let issuer = issuer.trim_end_matches('/');
    let Some(public) = PUBLIC_ISSUERS.iter().find(|public| public.url == issuer) else {
        return Ok(());
    };
    if let Some(index) = rules.iter().position(|rule| !public.is_named_by(rule)) {
        let subject = if public.subject.is_empty() {
            String::new()
        } else {
            format!(" (only if it begins with {})", public.beginnings())
        };
        return Err(format!(
            "rule {} does not say for certain whose the token is, and {} can get one: it needs one of the \
             claims {}{subject}, such as claims = {}",
            index + 1,
            public.strangers,
            public.owner.join(", "),
            public.example
        ));
    }
    if let Some(subject) = users.find(|subject| !public.is_owned(subject)) {
        return Err(format!(
            "subject '{subject}' does not say whose the token is, and {} can get one: it must begin with {}. \
             Or use a rule, such as claims = {}",
            public.strangers,
            public.beginnings(),
            public.example
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks rules with these claims, behind one that is fine.
    fn refused(public: &PublicIssuer, issuer: &str, claims: &str) -> Option<String> {
        let rules = [public.example, claims].map(|claims| {
            let rule = format!("claims = {claims}\nprofile = \"ci\"\nshared = true");
            toml::from_str(&rule).unwrap_or_else(|e| panic!("{claims}: {e}"))
        });
        check(issuer, &rules, std::iter::empty()).err()
    }

    fn of(url: &str) -> &'static PublicIssuer {
        PUBLIC_ISSUERS
            .iter()
            .find(|public| public.url == url)
            .unwrap()
    }

    #[test]
    fn a_rule_for_a_public_issuer_names_the_owner() {
        for public in &PUBLIC_ISSUERS {
            for claim in public.owner {
                let value = match public.subject.first() {
                    Some(key) if *claim == "sub" => format!("{key}:75"),
                    _ => "75".into(),
                };
                let claims = format!(r#"{{ "{claim}" = "{value}", ref = "main" }}"#);
                assert_eq!(refused(public, public.url, &claims), None);
                // The other way to write a claim that is not nested, and one that is nested elsewhere.
                if !claim.starts_with('/') {
                    let pointer = format!(r#"{{ "/{claim}" = "{value}" }}"#);
                    assert_eq!(refused(public, public.url, &pointer), None);
                    let nested = format!(r#"{{ "/other/{claim}" = "{value}" }}"#);
                    assert!(refused(public, public.url, &nested).is_some());
                }
            }
            let open = r#"{ ref = "main" }"#;
            let slash = format!("{}/", public.url);
            for issuer in [public.url, &slash] {
                let error = refused(public, issuer, open).unwrap();
                assert!(error.contains("rule 2 does not say"), "{error}");
                assert!(error.contains(public.example), "{error}");
            }
            assert_eq!(refused(public, "https://ci.example", open), None);
        }
    }

    /// Claims that look as if they named an owner.
    #[test]
    fn what_strangers_can_have_too_is_not_enough() {
        for (url, claims) in [
            (
                "https://token.actions.githubusercontent.com",
                r#"{ job_workflow_ref = "octo-org/octo/.github/workflows/x.yml@refs/heads/main" }"#,
            ),
            (
                "https://token.actions.githubusercontent.com",
                r#"{ event_name = "push", environment = "production" }"#,
            ),
            (
                "https://gitlab.com",
                r#"{ ref = "main", ref_protected = "true" }"#,
            ),
            ("https://gitlab.com", r#"{ user_id = "1" }"#),
            (
                "https://accounts.google.com",
                r#"{ email = "agent@my-project.iam.gserviceaccount.com" }"#,
            ),
            (
                "https://accounts.google.com",
                r#"{ "/google/compute_engine/instance_name" = "agent" }"#,
            ),
            (
                "https://app.terraform.io",
                r#"{ terraform_workspace_name = "production" }"#,
            ),
            (
                "https://agent.buildkite.com",
                r#"{ pipeline_slug = "deploy" }"#,
            ),
        ] {
            assert!(refused(of(url), url, claims).is_some(), "{claims}");
        }
    }

    /// The format of a `sub` can be configured at GitHub.
    #[test]
    fn a_subject_at_github_begins_with_its_owner() {
        let public = &PUBLIC_ISSUERS[0];
        let (own, foreign) = (
            [
                "repo:octo-org/octo:ref:refs/heads/main",
                "repo:octo-org@123/octo@456:environment:production",
                "repository:octo-org/octo:event_name:push",
                "repository_id:75",
                "repository_owner:octo-org",
                "repository_owner_id:65:environment:production",
            ],
            [
                "job_workflow_ref:octo-org/octo/.github/workflows/x.yml@refs/heads/main",
                "environment:production",
                "environment:production:repository_owner:octo-org",
                "repository_visibility:public",
                "repo_property_team:raa",
                "repo",
                "ref:refs/heads/repo:octo-org/octo",
                " repo:octo-org/octo",
                "Repo:octo-org/octo",
            ],
        );
        let user = |subject: &str| check(public.url, &[], [own[0], subject].into_iter()).err();
        for subject in own {
            let claims = format!(r#"{{ sub = ["{subject}", "{}"] }}"#, own[0]);
            assert_eq!(refused(public, public.url, &claims), None);
            assert_eq!(user(subject), None);
        }
        for subject in foreign {
            // One of several wanted values is enough to get in.
            for claims in [
                format!(r#"{{ sub = "{subject}", environment = "production" }}"#),
                format!(r#"{{ "/sub" = ["{}", "{subject}"] }}"#, own[0]),
            ] {
                let error = refused(public, public.url, &claims).expect(&claims);
                assert!(error.contains("rule 2 does not say"), "{error}");
                assert!(
                    error.contains("begins with repo:, repository:, "),
                    "{error}"
                );
            }
            let claims = format!(r#"{{ sub = "{subject}", repository_owner = "octo-org" }}"#);
            assert_eq!(refused(public, public.url, &claims), None);

            let error = user(subject).expect(subject);
            assert!(
                error.starts_with(&format!("subject '{subject}'")),
                "{error}"
            );
            assert!(error.contains("begin with repo:, repository:, "), "{error}");
            assert_eq!(
                check("https://ci.example", &[], [subject].into_iter()),
                Ok(())
            );
            assert_eq!(
                check("https://gitlab.com", &[], [subject].into_iter()),
                Ok(())
            );
        }
    }

    /// The Helm chart refuses the same rules before it installs anything.
    #[test]
    fn the_chart_has_the_same_list() {
        let chart = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../charts/passless-raa/templates/_helpers.tpl"
        );
        let chart = std::fs::read_to_string(chart).unwrap();
        let list = |name: &str| {
            let start = format!("{{{{- define \"passless-raa.{name}\" -}}}}\n");
            let (_, list) = chart.split_once(&start).unwrap();
            list.split_once("{{- end -}}").unwrap().0
        };
        let line = |public: &PublicIssuer, names: &[&str]| {
            format!("{}: [{}]\n", public.url, names.join(", "))
        };
        let owners = PUBLIC_ISSUERS.iter().map(|p| line(p, p.owner));
        assert_eq!(list("publicIssuers"), owners.collect::<String>());
        let chosen = PUBLIC_ISSUERS.iter().filter(|p| !p.subject.is_empty());
        let subjects = chosen.map(|p| line(p, p.subject));
        assert_eq!(list("publicSubjects"), subjects.collect::<String>());
    }

    /// An organization's own issuer at Microsoft gives tokens to nobody else.
    #[test]
    fn an_organization_at_microsoft_is_not_public() {
        let public = &PUBLIC_ISSUERS[3];
        let own = "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0";
        assert_eq!(refused(public, own, r#"{ roles = "raa" }"#), None);
        assert!(refused(public, public.url, r#"{ roles = "raa" }"#).is_some());
    }
}
