//! Public JSON endpoint. Only Core constructs private bot service requests.
use super::{Core, FAILURES, TOTAL};
use axum::{
    body::{HttpBody, to_bytes},
    extract::{ConnectInfo, Request, State},
    http::Method as Verb,
    response::Response,
};
use elsewire_protocol as api;
use input::{Method, Operation};
use output::Error;
use serde_json::Value;
use server_runtime::{
    Fault,
    bot::{
        IdentityReply, IdentityRequest, MessagingReply, MessagingRequest, PATH, Poll,
        identity_request::Action, messaging_request::Action as MessageAction,
    },
};
use std::{
    error::Error as _,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};
use tokio::time::{sleep_until, timeout};

mod input;
mod limits;
mod output;
#[cfg(test)]
mod tests;

pub(super) use limits::Admission;

type Result<T> = std::result::Result<T, Error>;
const BODY_LIMIT: usize = 128 * 1024;

pub(super) async fn endpoint(
    State(core): State<Arc<Core>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    TOTAL.fetch_add(1, Relaxed);
    // Finish before the runtime's protobuf deadline so bot errors remain JSON.
    let outcome = timeout(Duration::from_secs(17), handle(&core, peer, request))
        .await
        .unwrap_or(Err(Fault::Unavailable.into()));
    if let Err(Error::Fault(fault)) = &outcome {
        FAILURES.observe(&Err(*fault));
    }
    output::respond(outcome)
}

async fn handle(core: &Core, peer: SocketAddr, request: Request) -> Result<Value> {
    let _slot = core.capacity.try_acquire().map_err(|_| Fault::Limited(1))?;
    let method = Method::parse(request.uri().path())?;
    if request.method() != Verb::POST {
        return Err(Error::WrongVerb);
    }
    if request.uri().query().is_some() {
        return Err(Fault::Invalid.into());
    }
    let ip = core.client_ip(peer, &request)?;
    let _permit = match core.bots.request(ip, method.budget(), Instant::now()) {
        Ok(permit) => permit,
        Err(fault) => {
            drop(_slot);
            drain_rejected(request).await;
            return Err(fault.into());
        }
    };
    let token = method.token(request.headers())?;
    let bytes = timeout(
        Duration::from_secs(4),
        to_bytes(request.into_body(), BODY_LIMIT),
    )
    .await
    .map_err(|_| Fault::Unavailable)?
    .map_err(|e| {
        if e.source()
            .is_some_and(|s| s.is::<http_body_util::LengthLimitError>())
        {
            Error::TooLarge
        } else {
            Fault::Invalid.into()
        }
    })?;
    execute(core, &core.bots, token, method.decode(&bytes)?).await
}

// An immediate close with unread data can reset the proxy connection before
// it sees the 429. Drain only small, known-length bodies outside service slots.
async fn drain_rejected(request: Request) {
    const LIMIT: usize = 4096;
    static DRAINS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
    if request
        .body()
        .size_hint()
        .exact()
        .is_some_and(|len| len > 0 && len <= LIMIT as u64)
        && let Ok(_permit) = DRAINS.try_acquire()
    {
        let _ = timeout(
            Duration::from_millis(50),
            to_bytes(request.into_body(), LIMIT),
        )
        .await;
    }
}

trait Services {
    async fn identity(&self, token: &[u8; 32], action: Action) -> Result<IdentityReply>;
    async fn messaging(&self, request: MessagingRequest) -> Result<MessagingReply>;
}

impl Services for Core {
    async fn identity(&self, token: &[u8; 32], action: Action) -> Result<IdentityReply> {
        let request = IdentityRequest {
            token: token.to_vec(),
            action: Some(action),
        };
        let response: IdentityReply = self.call(&self.identity, PATH, request).await?;
        if let Some(error) = response.error {
            return Err(error.into());
        }
        Ok(response)
    }

    async fn messaging(&self, request: MessagingRequest) -> Result<MessagingReply> {
        let response: MessagingReply = self.call(&self.messaging, PATH, request).await?;
        if let Some(error) = response.error {
            return Err(error.into());
        }
        Ok(response)
    }
}

async fn execute(
    services: &impl Services,
    admission: &Admission,
    token: [u8; 32],
    operation: Operation,
) -> Result<Value> {
    match operation {
        Operation::Issue(action) => output::issued(services.identity(&token, action).await?),
        Operation::Confirm(action) => {
            services.identity(&token, action).await?;
            Ok(Value::Bool(true))
        }
        Operation::Read(field) => {
            let action = match field {
                input::Field::Commands => Action::GetCommands(true),
                _ => Action::Verify(0),
            };
            let identity = services.identity(&token, action).await?;
            let bot = output::account(identity.bot.as_ref())?;
            admission.verified(bot.id, None, Instant::now())?;
            output::profile(&identity, field)
        }
        Operation::Poll(request, wait) => poll(services, admission, &token, request, wait).await,
        Operation::Send {
            peer,
            text,
            request_id,
        } => {
            let identity = match services.identity(&token, Action::Verify(peer)).await {
                Ok(identity) => identity,
                Err(Error::Fault(Fault::NotFound | Fault::Forbidden)) => {
                    // Unknown and uncontacted peers must exhaust the same budgets.
                    // Otherwise 403 versus 429 reveals whether an account exists.
                    let actor = services.identity(&token, Action::Verify(0)).await?;
                    let bot = output::account(actor.bot.as_ref())?;
                    admission.verified(bot.id, Some(peer), Instant::now())?;
                    return Err(Fault::Forbidden.into());
                }
                Err(error) => return Err(error),
            };
            let bot = output::account(identity.bot.as_ref())?.clone();
            admission.verified(bot.id, Some(peer), Instant::now())?;
            let recipient = output::account(identity.peer.as_ref())?;
            if peer != recipient.id || peer == bot.id || bot.instance != recipient.instance {
                return Err(Fault::Forbidden.into());
            }
            let send = api::Send {
                recipient: Some(recipient.clone()),
                text,
                request_id,
            };
            let reply = services
                .messaging(MessagingRequest {
                    bot: identity.bot,
                    peer: identity.peer,
                    action: Some(MessageAction::Send(send.clone())),
                })
                .await?;
            output::sent(reply, &bot, &send)
        }
    }
}

async fn poll(
    services: &impl Services,
    admission: &Admission,
    token: &[u8; 32],
    mut request: Poll,
    wait: Duration,
) -> Result<Value> {
    let mut identity = services.identity(token, Action::Verify(0)).await?;
    let bot = output::account(identity.bot.as_ref())?.clone();
    admission.verified(bot.id, None, Instant::now())?;
    let _poll = (!wait.is_zero())
        .then(|| admission.long_poll(bot.id))
        .transpose()?;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        let reply = services
            .messaging(MessagingRequest {
                bot: identity.bot,
                peer: None,
                action: Some(MessageAction::Poll(request.clone())),
            })
            .await?;
        let now = tokio::time::Instant::now();
        if !reply.updates.is_empty() || reply.sent.is_some() || now >= deadline {
            return output::updates(reply, &bot, request.limit);
        }
        // Confirm only what was already present on the first read. Reusing an
        // oversized offset here would silently acknowledge new arrivals.
        request.offset = 0;
        sleep_until(deadline.min(now + Duration::from_millis(500))).await;
        identity = services.identity(token, Action::Verify(0)).await?;
        if output::account(identity.bot.as_ref())? != &bot {
            return Err(Fault::Unauthenticated.into());
        }
    }
}
