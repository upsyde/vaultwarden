//! Upsyde: sign-in from the Upsyde super-app frame (UPSYDE.md, "Embedded in the super-app").
//!
//! The super-app shows the web vault in a frame on app.upsyde.org. The Zitadel login page refuses to be framed, so the
//! normal SSO redirect cannot run there. The super-app instead hands the frame a Zitadel token of the person, narrowed to
//! this service's Zitadel project (its embedded-app contract, `docs/EMBEDDED-APPS.md` in upsyde/super-app):
//!
//! 1. the web vault page in the frame (`web-vault/upsyde-embed.js`) posts that token to `POST /identity/upsyde/embed`;
//! 2. it is checked by introspection with an API app of the same project (active, issuer, audience, age, role) and the
//!    person is put in a short, signed, HttpOnly cookie;
//! 3. the web vault starts its usual SSO (`#/sso?identifier=…`); `/identity/connect/authorize` finds the cookie and,
//!    in place of the redirect to Zitadel, stores the person as an already authenticated SSO user and sends the browser
//!    straight back to `sso-connector.html` with a code. The rest is upstream's flow: code exchange with PKCE, the same
//!    SSO user (issuer + subject), master password to unlock.
//!
//! Nothing here sees or decrypts the vault: the master password still unlocks it in the browser.

use chrono::Utc;
use serde_json::Value;

use crate::{
    CONFIG, api::ApiResult, auth, db::models::OIDCAuthenticatedUser, http_client::make_http_request,
    sso::OIDCIdentifier,
};

/// Cookie holding the checked person between `POST /identity/upsyde/embed` and `/identity/connect/authorize`
pub const EMBED_COOKIE: &str = "VW_UPSYDE_EMBED";
/// The cookie and its signed claims live this long: the web vault starts SSO right after it is set
pub const COOKIE_TTL_SECS: i64 = 300;
/// The super-app's narrowed token lives 12 h and cannot be revoked; only its age stops it after sign-out
/// (super-app `docs/EMBEDDED-APPS.md`, "What the service does")
const MAX_TOKEN_AGE_SECS: i64 = 15 * 60;
/// Header the frame script sends: a cross-site form cannot set it, and a cross-origin fetch with it needs a preflight
/// that this server does not grant. Stops another site from signing a browser into someone else's vault.
pub const EMBED_HEADER: &str = "X-Upsyde-Embed";

static JWT_EMBED_ISSUER: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("{}|upsyde-embed", CONFIG.domain_origin()));

pub fn enabled() -> bool {
    CONFIG.sso_enabled() && !CONFIG.upsyde_embed_project_id().is_empty()
}

/// The person, as the super-app's token names them
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedClaims {
    pub nbf: i64,
    pub exp: i64,
    pub iss: String,
    /// `<issuer>/<subject>`: the same identifier upstream's SSO keeps for this person (`OIDCIdentifier`)
    pub sub: String,
    /// Not every narrowed token carries the email: then the vault's own record of this person gives it
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub user_name: Option<String>,
}

impl EmbedClaims {
    pub fn authenticated_user(&self, email: String) -> OIDCAuthenticatedUser {
        OIDCAuthenticatedUser {
            // The session is Vaultwarden's own (`SSO_AUTH_ONLY_NOT_SESSION`, required with this feature): no IdP tokens
            refresh_token: None,
            access_token: String::new(),
            expires_in: None,
            identifier: OIDCIdentifier::from(self.sub.clone()),
            email,
            email_verified: self.email_verified,
            user_name: self.user_name.clone(),
        }
    }
}

/// Why a token is refused. Logged, never shown with the token
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Inactive,
    Issuer,
    Audience,
    Age,
    Role,
    Subject,
}

fn issuer_of(authority: &str) -> &str {
    authority.trim_end_matches('/')
}

fn audience_has(aud: Option<&Value>, project: &str) -> bool {
    match aud {
        Some(Value::String(s)) => s == project,
        Some(Value::Array(a)) => a.iter().any(|v| v.as_str() == Some(project)),
        _ => false,
    }
}

/// Zitadel puts a project's roles under `urn:zitadel:iam:org:project:<id>:roles` (and, for the token's own project,
/// `urn:zitadel:iam:org:project:roles`): an object keyed by role
fn has_role(v: &Value, project: &str, role: &str) -> bool {
    [format!("urn:zitadel:iam:org:project:{project}:roles"), "urn:zitadel:iam:org:project:roles".to_owned()]
        .iter()
        .any(|claim| v.get(claim).and_then(Value::as_object).is_some_and(|roles| roles.contains_key(role)))
}

/// Checks an introspection answer. Pure, so the rules are tested without Zitadel
pub fn check_introspection(
    v: &Value,
    authority: &str,
    project: &str,
    role: &str,
    now: i64,
) -> Result<EmbedClaims, Refusal> {
    if v.get("active").and_then(Value::as_bool) != Some(true) {
        return Err(Refusal::Inactive);
    }
    let issuer = issuer_of(authority);
    if v.get("iss").and_then(Value::as_str).map(issuer_of) != Some(issuer) {
        return Err(Refusal::Issuer);
    }
    if !audience_has(v.get("aud"), project) {
        return Err(Refusal::Audience);
    }
    match v.get("iat").and_then(Value::as_i64) {
        Some(iat) if iat <= now + 60 && now - iat <= MAX_TOKEN_AGE_SECS => {}
        _ => return Err(Refusal::Age),
    }
    if !has_role(v, project, role) {
        return Err(Refusal::Role);
    }
    let Some(subject) = v.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Err(Refusal::Subject);
    };
    let email = v.get("email").and_then(Value::as_str).filter(|s| s.contains('@')).map(str::to_lowercase);
    let user_name = ["preferred_username", "username", "name"]
        .iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .map(str::to_owned);
    Ok(EmbedClaims {
        nbf: now,
        exp: now + COOKIE_TTL_SECS,
        iss: JWT_EMBED_ISSUER.to_string(),
        sub: format!("{issuer}/{subject}"),
        email,
        email_verified: v.get("email_verified").and_then(Value::as_bool),
        user_name,
    })
}

/// Asks Zitadel about the token with the project's API app, then applies `check_introspection`
pub async fn verify(token: &str) -> ApiResult<EmbedClaims> {
    let authority = CONFIG.sso_authority();
    let url = format!("{}/oauth/v2/introspect", issuer_of(&authority));
    let res = make_http_request(reqwest::Method::POST, &url)?
        .basic_auth(CONFIG.upsyde_embed_client_id(), Some(CONFIG.upsyde_embed_client_secret()))
        .form(&[("token", token)])
        .send()
        .await;
    let body: Value = match res {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(e) => err!(format!("Upsyde embed: introspection answer is not JSON: {e}")),
        },
        Ok(r) => err!(format!("Upsyde embed: introspection refused ({})", r.status())),
        Err(e) => err!(format!("Upsyde embed: introspection failed: {e}")),
    };
    match check_introspection(
        &body,
        &authority,
        &CONFIG.upsyde_embed_project_id(),
        &CONFIG.upsyde_embed_role(),
        Utc::now().timestamp(),
    ) {
        Ok(claims) => Ok(claims),
        // No role in the vault's project: no access, and trying again will not help
        Err(Refusal::Role) => err_code!(
            format!("Upsyde embed: token refused ({:?})", Refusal::Role),
            rocket::http::Status::Forbidden.code
        ),
        Err(why) => err!(format!("Upsyde embed: token refused ({why:?})")),
    }
}

pub fn encode(claims: &EmbedClaims) -> String {
    auth::encode_jwt(claims)
}

pub fn decode(cookie: &str) -> ApiResult<EmbedClaims> {
    auth::decode_jwt(cookie, JWT_EMBED_ISSUER.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTH: &str = "https://auth.example.org";
    const PROJECT: &str = "100000000000000001";
    const NOW: i64 = 1_800_000_000;

    fn answer() -> Value {
        json!({
            "active": true,
            "iss": "https://auth.example.org",
            "aud": ["100000000000000002", PROJECT],
            "iat": NOW - 120,
            "sub": "100000000000000003",
            "email": "Person@Example.org",
            "email_verified": true,
            "preferred_username": "person@example.org",
            format!("urn:zitadel:iam:org:project:{PROJECT}:roles"): { "user": { "100000000000000004": "example.org" } }
        })
    }

    fn with(mut v: Value, key: &str, value: Value) -> Value {
        v[key] = value;
        v
    }

    #[test]
    fn accepts_a_fresh_token_with_the_role() {
        let c = check_introspection(&answer(), "https://auth.example.org/", PROJECT, "user", NOW).unwrap();
        assert_eq!(c.sub, "https://auth.example.org/100000000000000003");
        assert_eq!(c.email.as_deref(), Some("person@example.org"));
        assert_eq!(c.exp, NOW + COOKIE_TTL_SECS);
        assert_eq!(c.user_name.as_deref(), Some("person@example.org"));
    }

    #[test]
    fn refuses_what_the_contract_refuses() {
        let check = |v: Value| check_introspection(&v, AUTH, PROJECT, "user", NOW).err();
        assert_eq!(check(with(answer(), "active", json!(false))), Some(Refusal::Inactive));
        assert_eq!(check(json!({})), Some(Refusal::Inactive));
        assert_eq!(check(with(answer(), "iss", json!("https://evil.example.org"))), Some(Refusal::Issuer));
        assert_eq!(check(with(answer(), "aud", json!(["100000000000000002"]))), Some(Refusal::Audience));
        assert_eq!(check(with(answer(), "aud", json!(PROJECT))), None);
        assert_eq!(check(with(answer(), "iat", json!(NOW - MAX_TOKEN_AGE_SECS - 1))), Some(Refusal::Age));
        assert_eq!(check(with(answer(), "iat", json!(NOW + 3600))), Some(Refusal::Age));
        let no_role = with(answer(), &format!("urn:zitadel:iam:org:project:{PROJECT}:roles"), json!({ "admin": {} }));
        assert_eq!(check(no_role), Some(Refusal::Role));
        let other_project = with(answer(), &format!("urn:zitadel:iam:org:project:{PROJECT}:roles"), Value::Null);
        assert_eq!(
            check(with(other_project, "urn:zitadel:iam:org:project:1:roles", json!({ "user": {} }))),
            Some(Refusal::Role)
        );
        assert_eq!(check(with(answer(), "sub", json!(""))), Some(Refusal::Subject));
        // No email in the token is not a refusal: the vault's record of the person gives it
        assert_eq!(check(with(answer(), "email", Value::Null)), None);
    }

    #[test]
    fn the_role_may_come_under_the_tokens_own_project() {
        let mut v = with(answer(), &format!("urn:zitadel:iam:org:project:{PROJECT}:roles"), Value::Null);
        v["urn:zitadel:iam:org:project:roles"] = json!({ "user": {} });
        assert!(check_introspection(&v, AUTH, PROJECT, "user", NOW).is_ok());
    }
}
