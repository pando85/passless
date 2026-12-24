//! OAuth protected resource metadata (RFC 9728): tells a client that has no token which identity provider
//! gives one, so that it can sign its user in by itself.
//!
//! It is off unless a provider's table has `resource`: behind an MCP gateway the URL would be the wrong one, and
//! some clients stop sending a configured token once a server advertises OAuth.
//!
//! Only what is configured is published. It never says whether a token, a user or a session exists.

use axum::Router;
use axum::http::{HeaderValue, StatusCode, Uri, header};
use axum::response::IntoResponse;
use axum::routing::get;
use serde_json::json;
use url::Url;

/// Where the metadata is: this, and then the path of the resource (RFC 9728, section 3.1).
const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// This server as an OAuth protected resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The path of the metadata.
    path: String,
    /// The metadata, as JSON.
    metadata: String,
    /// What a challenge says besides the error.
    parameters: String,
}

impl Resource {
    /// `url` is where clients reach this server, exactly as they have it: they refuse metadata for any other.
    pub fn new(url: &str, issuer: &str, scopes: &[String]) -> Result<Self, String> {
        let parsed = Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
        // The origin alone may be written without a path.
        if parsed.as_str() != url && parsed.as_str().strip_suffix('/') != Some(url) {
            return Err(format!("{url} must be written as {parsed}"));
        }
        let plain = parsed.username().is_empty() && parsed.password().is_none();
        if !plain || parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(format!(
                "{url} must have no user, query or fragment: it is the URL of this server's MCP endpoint"
            ));
        }
        // A scope is part of a quoted text in the challenge (RFC 6749, section 3.3).
        if let Some(scope) = scopes.iter().find(|scope| {
            let allowed = |b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e);
            !scope.bytes().all(allowed)
        }) {
            return Err(format!("the scope {scope:?} cannot be advertised"));
        }
        // Only the slash right after the host is left out.
        let below = Some(parsed.path()).filter(|path| *path != "/");
        let path = format!("{WELL_KNOWN}{}", below.unwrap_or_default());
        let origin = parsed.origin().ascii_serialization();
        let mut metadata = json!({
            "resource": url,
            "authorization_servers": [issuer],
            "bearer_methods_supported": ["header"],
            "resource_name": "Passless",
        });
        let mut parameters = format!("resource_metadata=\"{origin}{path}\"");
        if !scopes.is_empty() {
            metadata["scopes_supported"] = json!(scopes);
            // All of them, or a client would come back once for each.
            parameters += &format!(", scope=\"{}\"", scopes.join(" "));
        }
        Ok(Self {
            path,
            metadata: metadata.to_string(),
            parameters,
        })
    }
}

/// The value of `WWW-Authenticate`: `error` if there was a token, and where to get one if that is advertised.
pub fn challenge(resource: Option<&Resource>, error: Option<&str>) -> HeaderValue {
    let error = error.map(|error| format!("error=\"{error}\""));
    let parameters = resource.map(|resource| resource.parameters.clone());
    let all: Vec<_> = error.into_iter().chain(parameters).collect();
    let value = format!("Bearer {}", all.join(", "));
    HeaderValue::from_str(value.trim_end()).expect("checked when it was configured")
}

/// The metadata's own route; none without `resource`. Anyone may read it.
pub fn routes(resource: Option<&Resource>) -> Router {
    let Some(resource) = resource.cloned() else {
        return Router::new();
    };
    let serve = get(move |uri: Uri| async move {
        if uri.path() != resource.path {
            // Metadata of another resource, which this server is not.
            return StatusCode::NOT_FOUND.into_response();
        }
        let json = [(header::CONTENT_TYPE, "application/json")];
        (json, resource.metadata).into_response()
    });
    // Not a route of the path itself, in which some characters would mean something to the router.
    Router::new()
        .route(WELL_KNOWN, serve.clone())
        .route(&format!("{WELL_KNOWN}/{{*path}}"), serve)
}

#[cfg(test)]
mod tests {
    use super::*;

    use serde_json::Value;

    const ISSUER: &str = "https://idp.example/oauth2";

    fn resource(url: &str, scopes: &[&str]) -> Result<Resource, String> {
        let scopes: Vec<_> = scopes.iter().map(|scope| scope.to_string()).collect();
        Resource::new(url, ISSUER, &scopes)
    }

    #[test]
    fn the_metadata_is_below_the_well_known_path() {
        for (url, path) in [
            ("https://raa.example/mcp", "/mcp"),
            ("https://raa.example:8443/a/mcp", "/a/mcp"),
            ("https://raa.example/mcp/", "/mcp/"),
            // RFC 9728, 3.1: without the slash after the host.
            ("https://raa.example", ""),
            ("https://raa.example/", ""),
        ] {
            let resource = resource(url, &["a", "b"]).unwrap();
            assert_eq!(resource.path, format!("{WELL_KNOWN}{path}"));
            let metadata: Value = serde_json::from_str(&resource.metadata).unwrap();
            // The same text: a client compares it with the URL it has.
            assert_eq!(metadata["resource"], url);
            assert_eq!(metadata["authorization_servers"], json!([ISSUER]));
            assert_eq!(metadata["scopes_supported"], json!(["a", "b"]));
        }
        let without = resource("https://raa.example/mcp", &[]).unwrap();
        let metadata: Value = serde_json::from_str(&without.metadata).unwrap();
        assert!(metadata.get("scopes_supported").is_none());
    }

    #[test]
    fn a_challenge_without_a_resource_is_as_it_always_was() {
        assert_eq!(challenge(None, None), "Bearer");
        assert_eq!(
            challenge(None, Some("invalid_token")),
            "Bearer error=\"invalid_token\""
        );
    }

    #[test]
    fn a_challenge_names_the_metadata_and_every_scope() {
        let with = resource("https://raa.example:8443/mcp", &["a", "b"]).unwrap();
        let metadata = "resource_metadata=\"https://raa.example:8443/.well-known/oauth-protected-resource/mcp\"";
        assert_eq!(
            challenge(Some(&with), None),
            format!("Bearer {metadata}, scope=\"a b\"")
        );
        assert_eq!(
            challenge(Some(&with), Some("insufficient_scope")),
            format!("Bearer error=\"insufficient_scope\", {metadata}, scope=\"a b\"")
        );
        let without = resource("https://raa.example:8443/mcp", &[]).unwrap();
        assert_eq!(
            challenge(Some(&without), None),
            format!("Bearer {metadata}")
        );
    }

    #[test]
    fn refuses_what_clients_would_refuse_or_misread() {
        for (url, expected) in [
            ("raa.example/mcp", "relative URL"),
            (
                "https://RAA.example/mcp",
                "written as https://raa.example/mcp",
            ),
            ("https://raa.example:443/mcp", "written as"),
            ("https://raa.example/a/../mcp", "written as"),
            ("https://raa.example/\"mcp", "written as"),
            ("https://raa.example/mcp?x=1", "no user, query or fragment"),
            ("https://raa.example/mcp#x", "no user, query or fragment"),
            ("https://me@raa.example/mcp", "no user, query or fragment"),
        ] {
            let error = resource(url, &[]).unwrap_err();
            assert!(error.contains(expected), "{url}: {error}");
        }
        for scope in ["a\"b", "a\\b", "é"] {
            let error = resource("https://raa.example/mcp", &[scope]).unwrap_err();
            assert!(error.contains("cannot be advertised"), "{error}");
        }
    }
}
