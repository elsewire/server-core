use super::{Fault, Result, input::Field};
use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use elsewire_protocol as api;
use serde_json::{Value, json};
use server_runtime::bot::{IdentityReply, MAX_ID, MessagingReply};

#[derive(Debug, PartialEq)]
pub(super) enum Error {
    UnknownMethod,
    WrongVerb,
    ContentType,
    TooLarge,
    Fault(Fault),
}

impl From<Fault> for Error {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

impl From<api::Failure> for Error {
    fn from(error: api::Failure) -> Self {
        // Never reflect unknown dependency diagnostics to a caller.
        Self::Fault(match error.code.as_str() {
            "invalid_request" => Fault::Invalid,
            "unauthenticated" | "invalid_credentials" => Fault::Unauthenticated,
            "forbidden" => Fault::Forbidden,
            "not_found" => Fault::NotFound,
            "quota_exceeded" => Fault::QuotaExceeded,
            "username_taken" => Fault::UsernameTaken,
            "conflict" => Fault::Conflict,
            "rate_limited" => Fault::Limited(error.retry_after_seconds.max(1)),
            _ => Fault::Unavailable,
        })
    }
}

pub(super) fn respond(outcome: Result<Value>) -> Response {
    use Error::{ContentType, Fault as Service, TooLarge, UnknownMethod, WrongVerb};
    use StatusCode as S;
    #[derive(serde::Serialize)]
    struct Success {
        ok: bool,
        result: Value,
    }
    // Serialize the envelope directly. Embedding the result in json! would
    // copy every nested update before writing it to the response.
    let error = match outcome.and_then(|result| {
        serde_json::to_vec(&Success { ok: true, result }).map_err(|_| Fault::Unavailable.into())
    }) {
        Ok(body) => return json_response(S::OK, body),
        Err(error) => error,
    };
    let (status, description) = match error {
        UnknownMethod => (S::NOT_FOUND, "Unknown bot method"),
        WrongVerb => (S::METHOD_NOT_ALLOWED, "POST required"),
        ContentType => (S::UNSUPPORTED_MEDIA_TYPE, "Expected UTF-8 application/json"),
        TooLarge => (S::PAYLOAD_TOO_LARGE, "Request body too large"),
        Service(Fault::Invalid) => (S::BAD_REQUEST, "Invalid request"),
        Service(Fault::Unauthenticated) => (S::UNAUTHORIZED, "Missing or invalid credential"),
        Service(Fault::Forbidden) => (S::FORBIDDEN, "Forbidden"),
        Service(Fault::QuotaExceeded) => (S::FORBIDDEN, "Bot quota exceeded"),
        Service(Fault::NotFound) => (S::NOT_FOUND, "Bot not found"),
        Service(Fault::UsernameTaken) => (S::CONFLICT, "Username taken"),
        Service(Fault::Conflict) => (S::CONFLICT, "Conflicting request"),
        Service(Fault::Limited(_)) => (S::TOO_MANY_REQUESTS, "Too many requests"),
        Service(_) => (S::SERVICE_UNAVAILABLE, "Service unavailable"),
    };
    let retry = match error {
        Service(Fault::Limited(seconds)) => Some(seconds.max(1)),
        Service(Fault::Unavailable) => Some(2),
        _ => None,
    };
    let mut body = json!({"ok": false, "error_code": status.as_u16(), "description": description});
    if let Some(seconds) = retry {
        body["parameters"] = json!({"retry_after": seconds});
    }
    let mut response = json_response(status, body.to_string());
    if let Some(seconds) = retry {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, seconds.into());
    }
    if status == S::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
    }
    if status == S::METHOD_NOT_ALLOWED {
        response
            .headers_mut()
            .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
    }
    response
}

fn json_response(status: StatusCode, body: impl IntoResponse) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

pub(super) fn account(profile: Option<&api::Profile>) -> Result<&api::AccountId> {
    profile
        .filter(|p| !p.username.is_empty())
        .and_then(|p| p.account.as_ref())
        .filter(|id| (1..=MAX_ID).contains(&id.id) && !id.instance.is_empty())
        .ok_or(Fault::Unavailable.into())
}

pub(super) fn profile(identity: &IdentityReply, field: Field) -> Result<Value> {
    let bot = identity.bot.as_ref().ok_or(Fault::Unavailable)?;
    let id = account(Some(bot))?.id;
    if identity.name.is_empty() {
        return Err(Fault::Unavailable.into());
    }
    Ok(match field {
        Field::Me => {
            json!({"id": id, "is_bot": true, "first_name": identity.name, "username": bot.username})
        }
        Field::Name => json!({"name": identity.name}),
        Field::Description => json!({"description": identity.description}),
        Field::ShortDescription => json!({"short_description": identity.short_description}),
        Field::Commands => Value::Array(
            identity
                .commands
                .iter()
                .map(|c| json!({"command": c.command, "description": c.description}))
                .collect(),
        ),
    })
}

pub(super) fn issued(identity: IdentityReply) -> Result<Value> {
    if identity.token.len() != 32 {
        return Err(Fault::Unavailable.into());
    }
    let bot = profile(&identity, Field::Me)?;
    let token = format!("ewbot_{}", URL_SAFE_NO_PAD.encode(identity.token));
    Ok(json!({"bot": bot, "token": token}))
}

pub(super) fn sent(reply: MessagingReply, bot: &api::AccountId, send: &api::Send) -> Result<Value> {
    let sent = reply.sent.ok_or(Fault::Unavailable)?;
    if !reply.updates.is_empty()
        || sent.sender.as_ref() != Some(bot)
        || sent.recipient != send.recipient
        || sent.text != send.text
        || sent.request_id != send.request_id
    {
        return Err(Fault::Unavailable.into());
    }
    message(sent, bot, true)
}

pub(super) fn updates(reply: MessagingReply, bot: &api::AccountId, limit: u32) -> Result<Value> {
    if reply.sent.is_some() || reply.updates.len() > limit as usize {
        return Err(Fault::Unavailable.into());
    }
    let mut result = Vec::with_capacity(reply.updates.len());
    let mut last = 0;
    for event in reply.updates {
        if event.cursor <= last || event.cursor >= MAX_ID {
            return Err(Fault::Unavailable.into());
        }
        let incoming = event.message.ok_or(Fault::Unavailable)?;
        if incoming.message_id != event.cursor || incoming.recipient.as_ref() != Some(bot) {
            return Err(Fault::Unavailable.into());
        }
        let mut update = json!({"update_id": event.cursor});
        update["message"] = message(incoming, bot, false)?;
        result.push(update);
        last = event.cursor;
    }
    Ok(Value::Array(result))
}

// Only project immutable snapshots. A rename between retries cannot change a
// previously accepted Message. Never include request IDs or private profile data.
fn message(msg: api::Message, bot: &api::AccountId, outgoing: bool) -> Result<Value> {
    let sender = msg.sender.ok_or(Fault::Unavailable)?;
    let recipient = msg.recipient.ok_or(Fault::Unavailable)?;
    let (chat, username) = if outgoing {
        (&recipient, &msg.recipient_username)
    } else {
        (&sender, &msg.sender_username)
    };
    if !(1..=MAX_ID).contains(&chat.id)
        || chat.instance != bot.instance
        || chat.id == bot.id
        || !(1..=MAX_ID).contains(&msg.message_id)
        || msg.accepted_at_ms <= 0
        || msg.attachment.is_some()
        || msg.text.is_empty()
        || msg.text.len() > 4096
        || username.is_empty()
        || msg.sender_username.is_empty()
    {
        return Err(Fault::Unavailable.into());
    }
    let mut value = json!({
        "message_id": msg.message_id,
        "from": {"id": sender.id, "is_bot": outgoing, "first_name": msg.sender_username, "username": msg.sender_username},
        "date": msg.accepted_at_ms / 1000,
        "chat": {"id": chat.id, "type": "private", "first_name": username, "username": username},
    });
    value["text"] = Value::String(msg.text);
    Ok(value)
}
