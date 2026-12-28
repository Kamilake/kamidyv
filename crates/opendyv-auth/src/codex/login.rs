use std::path::Path;
use std::time::Duration;

use axum::{Router, extract::Query, http::StatusCode, routing::get};
use oauth2::{AuthUrl, ClientId, CsrfToken, PkceCodeChallenge, RedirectUrl, Scope, basic::BasicClient};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use super::{
    APP_SERVER_REFRESH_TIMEOUT, AuthError, DEFAULT_EXPIRY_LEEWAY, acquire_refresh_lock, current_unix_timestamp,
    extract_chatgpt_account_id_from_jwt, sanitize_account_id,
};

const CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub(super) const TOKEN_URL: &str = "https://auth.openai.com/oauth/token";

#[derive(Deserialize)]
struct Callback {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

pub(super) async fn run(home: &Path) -> Result<(), AuthError> {
    let addresses = [1455, 1457].map(|port| std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    let listener = TcpListener::bind(addresses.as_slice()).await?;
    browser_login(home, listener, TOKEN_URL, |url| {
        eprintln!("Sign in with ChatGPT in your browser. If it doesn't open, visit:\n{url}");
        let _ = webbrowser::open(url.as_str());
    })
    .await
}

async fn browser_login(
    home: &Path,
    listener: TcpListener,
    token_url: &str,
    open: impl FnOnce(Url),
) -> Result<(), AuthError> {
    let redirect = format!("http://{}/auth/callback", listener.local_addr()?);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let client = BasicClient::new(ClientId::new(CLIENT_ID.into()))
        .set_auth_uri(AuthUrl::new("https://auth.openai.com/oauth/authorize".into()).unwrap())
        .set_redirect_uri(RedirectUrl::new(redirect.clone()).unwrap());
    let (url, state) = client
        .authorize_url(CsrfToken::new_random)
        .add_scopes(
            ["openid", "profile", "email", "offline_access", "api.connectors.read", "api.connectors.invoke"]
                .map(|scope| Scope::new(scope.into())),
        )
        .set_pkce_challenge(challenge)
        .add_extra_param("id_token_add_organizations", "true")
        .add_extra_param("codex_cli_simplified_flow", "true")
        .add_extra_param("originator", "opendyv")
        .url();
    let (sender, mut receiver) = mpsc::channel(1);
    let callback = get(move |Query(params): Query<Callback>| {
        let valid = params.state == *state.secret();
        let sender = sender.clone();
        async move {
            if !valid {
                return (StatusCode::BAD_REQUEST, "Invalid login state.");
            }
            let code = params.code.filter(|code| !code.is_empty() && params.error.is_none());
            let _ = sender.try_send(code);
            (StatusCode::OK, "Return to the terminal to check your ChatGPT sign-in. You can close this tab.")
        }
    });
    let router = Router::new().route("/auth/callback", callback);
    open(url);
    let code = tokio::select! {
        result = axum::serve(listener, router) => {
            result?;
            return Err(AuthError::NotSignedIn("Login listener stopped.".into()));
        }
        code = receiver.recv() => code.flatten().ok_or_else(|| AuthError::NotSignedIn("ChatGPT login cancelled or denied.".into()))?,
        _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => return Err(AuthError::NotSignedIn("ChatGPT login timed out.".into())),
    };
    let request = token_client()?.post(token_url).form(&[
        ("grant_type", "authorization_code"),
        ("client_id", CLIENT_ID),
        ("code", &code),
        ("redirect_uri", &redirect),
        ("code_verifier", verifier.secret()),
    ]);
    let tokens = exchange(request).await?;
    let path = home.join("auth.json");
    let _guard = acquire_refresh_lock(
        Some(&path),
        None,
        &current_unix_timestamp,
        DEFAULT_EXPIRY_LEEWAY,
        APP_SERVER_REFRESH_TIMEOUT,
    )
    .await?;
    save_login(home, tokens)
}

fn token_client() -> Result<reqwest::Client, AuthError> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?)
}

async fn exchange<T: serde::de::DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, AuthError> {
    let response =
        request.send().await.map_err(|_| AuthError::NotSignedIn("Could not reach ChatGPT login service.".into()))?;
    if !response.status().is_success() {
        return Err(AuthError::NotSignedIn(format!(
            "ChatGPT token exchange failed (HTTP {}).",
            response.status().as_u16()
        )));
    }
    response.json().await.map_err(|_| AuthError::NotSignedIn("Invalid ChatGPT token response.".into()))
}

#[derive(Deserialize)]
struct LoginTokens {
    id_token: String,
    access_token: String,
    refresh_token: String,
}

fn save_login(home: &Path, tokens: LoginTokens) -> Result<(), AuthError> {
    let LoginTokens { id_token, access_token, refresh_token } = tokens;
    if super::decode_jwt_payload(&id_token).is_err()
        || access_token.trim().is_empty()
        || refresh_token.trim().is_empty()
        || matches!(
            super::inspect_token_freshness(&access_token),
            super::TokenFreshness::Expired { .. } | super::TokenFreshness::Malformed
        )
    {
        return Err(AuthError::NotSignedIn("Incomplete ChatGPT login response.".into()));
    }
    let account_id = extract_chatgpt_account_id_from_jwt(&id_token)
        .or_else(|| extract_chatgpt_account_id_from_jwt(&access_token))
        .and_then(|id| sanitize_account_id(&id, &access_token, Some(&id_token), Some(&refresh_token)))
        .ok_or_else(|| AuthError::NotSignedIn("Missing ChatGPT account ID.".into()))?;
    let mut document = json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": null,
        "tokens": { "id_token": id_token, "access_token": access_token, "refresh_token": refresh_token, "account_id": account_id },
    });
    let mut directory = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory.recursive(true).create(home)?;
    let path = home.join("auth.json");
    let _lock = lock_store(&path)?;
    if path.try_exists()? {
        let existing = std::fs::read(&path)?;
        if let Ok(previous) = serde_json::from_slice::<serde_json::Value>(&existing)
            && previous.get("other_sessions").is_some_and(|sessions| !sessions.as_array().is_some_and(Vec::is_empty))
        {
            return Err(AuthError::NotSignedIn(
                "Multiple Codex sessions found. Use a separate CODEX_HOME or sign in with Codex.".into(),
            ));
        }
    }
    persist(&path, &mut document)
}

fn lock_store(path: &Path) -> Result<std::fs::File, AuthError> {
    let lock = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path.with_file_name("auth.lock"))?;
    lock.try_lock().map_err(std::io::Error::from)?;
    if path.is_symlink() {
        return Err(AuthError::NotSignedIn("Refusing to replace a symlinked auth.json.".into()));
    }
    Ok(lock)
}

fn persist(path: &Path, document: &mut Value) -> Result<(), AuthError> {
    document["last_refresh"] = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true).into();
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    serde_json::to_writer_pretty(&mut file, &document)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|err| err.error)?;
    Ok(())
}

#[derive(Deserialize)]
struct Rotation {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
}

pub(super) async fn refresh(
    path: &Path,
    ctx: &super::RefreshContext,
    endpoint: &str,
) -> Result<(super::Credentials, super::TokenIdentity), AuthError> {
    let original = std::fs::read(path)?;
    let mut document: Value =
        serde_json::from_slice(&original).map_err(|_| AuthError::NotSignedIn("Invalid auth.json.".into()))?;
    let tokens = &document["tokens"];
    if tokens["access_token"].as_str() != Some(&ctx.original_token)
        || document["auth_mode"].as_str().is_some_and(|mode| mode != "chatgpt")
    {
        return Err(super::account_switched_error());
    }
    let refresh_token = tokens["refresh_token"]
        .as_str()
        .filter(|token| !token.trim().is_empty())
        .ok_or_else(|| AuthError::NotSignedIn("No ChatGPT refresh token in auth.json.".into()))?;
    let request = token_client()?.post(endpoint).json(&json!({
        "client_id": CLIENT_ID, "grant_type": "refresh_token", "refresh_token": refresh_token, "scope": "openid profile email",
    }));
    let rotation: Rotation = exchange(request).await?;
    let identity = super::TokenIdentity {
        account_id: extract_chatgpt_account_id_from_jwt(&rotation.access_token),
        user_id: super::extract_user_id_from_jwt(&rotation.access_token),
    };
    if !super::matches_original_identity(&ctx.identity, &identity) {
        return Err(super::account_switched_error());
    }
    if rotation.access_token == ctx.original_token || !super::inspect_token_freshness(&rotation.access_token).is_valid()
    {
        return Err(AuthError::NotSignedIn("ChatGPT did not return a fresh access token.".into()));
    }
    if let Some(id_token) = rotation.id_token {
        if super::extract_user_id_from_jwt(&id_token) != identity.user_id
            || extract_chatgpt_account_id_from_jwt(&id_token) != identity.account_id
        {
            return Err(super::account_switched_error());
        }
        document["tokens"]["id_token"] = id_token.into();
    }
    if let Some(token) = rotation.refresh_token {
        if token.trim().is_empty() {
            return Err(AuthError::NotSignedIn("Empty ChatGPT refresh token.".into()));
        }
        document["tokens"]["refresh_token"] = token.into();
    }
    document["tokens"]["access_token"] = rotation.access_token.into();
    let _lock = lock_store(path)?;
    if std::fs::read(path)? != original {
        return Err(AuthError::NotSignedIn("Credentials changed during refresh.".into()));
    }
    persist(path, &mut document)?;
    super::read_auth_file_with_identity(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codex::tests::make_jwt_for_identity;
    use axum::{Form, Json, routing::post};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::collections::HashMap;

    fn id_token() -> String {
        let claims = URL_SAFE_NO_PAD.encode(br#"{"https://api.openai.com/auth":{"chatgpt_account_id":"account-123"}}"#);
        format!("e30.{claims}.c2ln")
    }

    #[tokio::test]
    async fn browser_login_checks_state_and_exchanges_pkce_without_codex() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path();
        std::fs::write(home.join("auth.json"), "{}").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = format!("http://{}/auth/callback", listener.local_addr().unwrap());
        let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}/oauth/token", mock.local_addr().unwrap());
        let (send_url, receive_url) = tokio::sync::oneshot::channel();
        let login = browser_login(home, listener, &endpoint, |url| send_url.send(url).unwrap());
        let browser = async {
            let url = receive_url.await.unwrap();
            assert_eq!(url.host_str(), Some("auth.openai.com"));
            let params: HashMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(params["redirect_uri"], redirect);
            assert_eq!(params["client_id"], CLIENT_ID);
            assert_eq!(params["code_challenge_method"], "S256");
            assert!(params["scope"].split_whitespace().any(|scope| scope == "offline_access"));
            let challenge = params["code_challenge"].clone();
            let callback = redirect.clone();
            let exchange = post(move |Form(form): Form<HashMap<String, String>>| async move {
                assert_eq!(form["client_id"], CLIENT_ID);
                assert_eq!(form["grant_type"], "authorization_code");
                assert_eq!(form["redirect_uri"], callback);
                assert_eq!(form["code"], "synthetic+code");
                let verifier = oauth2::PkceCodeVerifier::new(form["code_verifier"].clone());
                assert_eq!(PkceCodeChallenge::from_code_verifier_sha256(&verifier).as_str(), challenge);
                Json(json!({"access_token":"access", "refresh_token":"refresh", "id_token":id_token()}))
            });
            tokio::spawn(
                async move { axum::serve(mock, Router::new().route("/oauth/token", exchange)).await.unwrap() },
            );
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let wrong = client.get(&redirect).query(&[("state", "wrong"), ("code", "ignored")]).send().await.unwrap();
            assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
            let valid = client
                .get(&redirect)
                .query(&[("state", params["state"].as_str()), ("code", "synthetic+code")])
                .send()
                .await
                .unwrap();
            assert_eq!(valid.status(), StatusCode::OK);
        };
        let (result, ()) =
            tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(login, browser) }).await.unwrap();
        result.unwrap();
        assert_eq!(crate::codex::resolve_from_auth_file(&home.join("auth.json")).unwrap().access_token, "access");
    }

    #[test]
    fn incomplete_login_preserves_previous_file() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("auth.json");
        std::fs::write(&path, "previous").unwrap();
        let tokens = LoginTokens { id_token: id_token(), access_token: "access".into(), refresh_token: String::new() };
        assert!(save_login(home.path(), tokens).is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "previous");
    }

    #[tokio::test]
    async fn native_refresh_rotates_only_for_the_original_user_and_workspace() {
        let now = current_unix_timestamp();
        let old = make_jwt_for_identity(now - 1, Some("workspace"), "user");
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("auth.json");
        let original = json!({
            "auth_mode": "chatgpt", "OPENAI_API_KEY": null,
            "tokens": {"id_token": old, "access_token": old, "refresh_token": "previous", "account_id": "workspace"},
            "extra": true,
        });
        std::fs::write(&path, original.to_string()).unwrap();
        let (_, identity) = crate::codex::read_auth_file_with_identity(&path).unwrap();
        let ctx = crate::codex::RefreshContext { original_token: old, identity };
        for (workspace, user) in [("different", "user"), ("workspace", "different"), ("workspace", "user")] {
            let mock = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/oauth/token", mock.local_addr().unwrap());
            let new_token = make_jwt_for_identity(now + 3600, Some(workspace), user);
            let response = json!({"access_token": new_token, "refresh_token": "rotated"});
            let handler = post(move |Json(request): Json<Value>| async move {
                assert_eq!(request["client_id"], CLIENT_ID);
                assert_eq!(request["grant_type"], "refresh_token");
                assert_eq!(request["refresh_token"], "previous");
                Json(response)
            });
            let server =
                tokio::spawn(
                    async move { axum::serve(mock, Router::new().route("/oauth/token", handler)).await.unwrap() },
                );
            let result = refresh(&path, &ctx, &endpoint).await;
            server.abort();
            let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            if workspace != "workspace" || user != "user" {
                assert!(matches!(result, Err(AuthError::TokenExpired(_))));
                assert_eq!(saved, original);
            } else {
                assert_eq!(result.unwrap().0.access_token, new_token);
                assert_eq!(saved["tokens"]["refresh_token"], "rotated");
                assert_eq!(saved["tokens"]["id_token"], original["tokens"]["id_token"]);
                assert_eq!(saved["extra"], true);
            }
        }
    }

    #[test]
    fn saves_codex_chatgpt_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join(".codex");
        let id_token = id_token();
        let tokens =
            LoginTokens { id_token: id_token.clone(), access_token: "access".into(), refresh_token: "refresh".into() };
        save_login(&home, tokens).unwrap();
        let path = home.join("auth.json");
        let auth: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(auth["auth_mode"], "chatgpt");
        assert!(auth.get("OPENAI_API_KEY").unwrap().is_null());
        assert_eq!(auth["tokens"]["id_token"], id_token);
        assert_eq!(auth["tokens"]["refresh_token"], "refresh");
        assert_eq!(auth["tokens"]["account_id"], "account-123");
        chrono::DateTime::parse_from_rfc3339(auth["last_refresh"].as_str().unwrap()).unwrap();
        let credentials = crate::codex::resolve_from_auth_file(&path).unwrap();
        assert_eq!(credentials.access_token, "access");
        assert_eq!(credentials.account_id.as_deref(), Some("account-123"));
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&path.metadata().unwrap().permissions()) & 0o777, 0o600);
    }
}
