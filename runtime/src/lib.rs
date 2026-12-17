//! Shared transport, wire types and bounded error vocabulary for the three services.
use axum::{
    Router,
    extract::DefaultBodyLimit,
    response::{IntoResponse, Response},
    routing::get,
};
use elsewire_protocol as api;
use prost::Message;
use std::{env, io, net::SocketAddr, time::Duration};

pub mod bot;

#[cfg(feature = "database")]
mod private;
#[cfg(feature = "database")]
pub use private::{database, database_with_migrations, serve_private};

/// Internal request from core to identity. Send, SecretSend, Upload and SetMember require a recipient.
#[derive(Clone, PartialEq, Message)]
pub struct Authorize {
    #[prost(bytes, tag = "1")]
    pub token: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub recipient: Option<api::AccountId>,
}

/// Identity resolves both accounts in one service call.
#[derive(Clone, PartialEq, Message)]
pub struct Parties {
    #[prost(message, optional, tag = "1")]
    pub actor: Option<api::Profile>,
    #[prost(message, optional, tag = "2")]
    pub recipient: Option<api::Profile>,
    #[prost(bool, tag = "4")]
    pub recipient_is_bot: bool,
    #[prost(message, optional, tag = "3")]
    pub error: Option<api::Failure>,
}

/// Only core can supply this envelope. The inner request has no bearer token.
#[derive(Clone, PartialEq, Message)]
pub struct Forward {
    #[prost(message, optional, tag = "1")]
    pub parties: Option<Parties>,
    #[prost(message, optional, tag = "2")]
    pub request: Option<api::Request>,
}

pub type Reply = Result<api::response::Result, Fault>;

/// Maximum ciphertext size in the envelope table and on the wire.
pub const SECRET_CIPHERTEXT_LIMIT: usize = 8192;

/// Check opaque fields before forwarding and again before storage.
pub fn validate_secret_send(send: &api::SecretSend) -> Result<(), Fault> {
    if send.recipient_mailbox.len() != 32
        || send.request_id.len() != 16
        || !(1..=SECRET_CIPHERTEXT_LIMIT).contains(&send.ciphertext.len())
    {
        return Err(Fault::Invalid);
    }
    Ok(())
}

/// Never put dependency diagnostics or request values in an error response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Invalid,
    Version,
    Unauthenticated,
    Credentials,
    Code,
    UsernameTaken,
    AccountExists,
    NotFound,
    Forbidden,
    Conflict,
    FileTooLarge,
    QuotaExceeded,
    Limited(u32),
    Unavailable,
}

impl From<Fault> for api::Failure {
    fn from(value: Fault) -> Self {
        use Fault::*;
        let (code, retry_after_seconds) = match value {
            Invalid => ("invalid_request", 0),
            Version => ("unsupported_version", 0),
            Unauthenticated => ("unauthenticated", 0),
            Credentials => ("invalid_credentials", 0),
            Code => ("invalid_code", 0),
            UsernameTaken => ("username_taken", 0),
            AccountExists => ("account_exists", 0),
            NotFound => ("not_found", 0),
            Forbidden => ("forbidden", 0),
            FileTooLarge => ("file_too_large", 0),
            QuotaExceeded => ("quota_exceeded", 0),
            Conflict => ("conflict", 0),
            Limited(delay) => ("rate_limited", delay),
            Unavailable => ("unavailable", 2),
        };
        Self {
            code: code.into(),
            retry_after_seconds,
        }
    }
}

/// Encode a client response without logging fields.
pub fn reply(value: Reply) -> Response {
    protobuf(api::Response {
        result: Some(value.unwrap_or_else(|e| api::response::Result::Error(e.into()))),
    })
}

/// Use one content type on both success and failure.
pub fn protobuf(value: impl Message) -> Response {
    (
        [("content-type", "application/x-protobuf")],
        value.encode_to_vec(),
    )
        .into_response()
}

/// Refuse absent, empty or non-UTF8 settings without exposing their values.
pub fn setting(key: &'static str) -> io::Result<String> {
    env::var(key)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| io::Error::other(format!("Missing {key}")))
}

fn bind(key: &'static str, fallback: &str) -> io::Result<SocketAddr> {
    env::var(key)
        .unwrap_or_else(|_| fallback.into())
        .parse()
        .map_err(|_| io::Error::other(format!("Invalid {key}")))
}

fn limited(router: Router) -> Router {
    router
        .layer(DefaultBodyLimit::max(320 * 1024))
        .layer(axum::middleware::from_fn(deadline))
}

async fn deadline(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    tokio::time::timeout(Duration::from_secs(20), next.run(req))
        .await
        .unwrap_or_else(|_| reply(Err(Fault::Unavailable)))
}

async fn serve_admin(health: Router, metrics: fn() -> String) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind("EW_ADMIN_BIND", "127.0.0.1:9090")?).await?;
    axum::serve(
        listener,
        health.route("/metrics", get(move || async move { metrics() })),
    )
    .await
}

/// Public API runs behind the operator's TLS terminator.
pub async fn serve_core(router: Router, metrics: fn() -> String) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(bind("EW_BIND", "127.0.0.1:8080")?).await?;
    let admin = Router::new().route("/healthz", get(|| async { "ok" }));
    tokio::select! {
        result = serve_admin(admin, metrics) => result,
        result = axum::serve(listener, limited(router).into_make_service_with_connect_info::<SocketAddr>()) => result,
    }
}
