//! Public protobuf endpoint. Core authenticates every messaging call through identity.
use axum::{
    RequestExt, Router,
    body::{Bytes, HttpBody, to_bytes},
    extract::{ConnectInfo, Request, State},
    response::{IntoResponse, Response},
    routing::{any, post},
};
use elsewire_protocol::{self as api, request::Op, response::Result as Outcome};
use prost::Message as _;
use reqwest::{Certificate, Client, Identity, Url, redirect::Policy};
use server_runtime::{Authorize, Fault, Forward, Parties, Reply, reply, serve_core, setting};
use std::{
    env, fs, io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::Semaphore,
    time::{timeout, timeout_at},
};

mod bot;
mod limits;
#[cfg(test)]
mod resilience;
mod voice;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(9);

struct Core {
    client: Client,
    identity: Url,
    messaging: Url,
    limits: Mutex<limits::Limits>,
    bots: bot::Admission,
    voice: Mutex<voice::Relay>,
    capacity: Semaphore,
    messaging_capacity: Semaphore,
    trust_proxy: bool,
}

fn upstream(key: &'static str) -> io::Result<Url> {
    let bad = || io::Error::other(format!("{key} must be an HTTPS origin"));
    let url = Url::parse(&setting(key)?).map_err(|_| bad())?;
    if url.scheme() != "https"
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(bad());
    }
    Ok(url)
}

fn mailbox(token: &[u8]) -> Result<[u8; 32], Fault> {
    use sha2::{Digest, Sha256};

    if token.len() != 32 {
        return Err(Fault::Unauthenticated);
    }
    Ok(Sha256::new()
        .chain_update(b"elsewire/secret-mailbox/v1\0")
        .chain_update(token)
        .finalize()
        .into())
}

// Only forward this assertion after Identity authenticates the same token.
// A public mailbox is an address. Supplying it never grants access.
fn bind_secret(
    input: &mut api::SecretRequest,
    token: &[u8],
) -> Result<Option<api::AccountId>, Fault> {
    use api::secret_request::Action;
    input.actor_mailbox = mailbox(token)?.into();
    match input.action.as_ref().ok_or(Fault::Invalid)? {
        Action::Send(send) => {
            server_runtime::validate_secret_send(send)?;
            Ok(Some(send.recipient.clone().ok_or(Fault::Invalid)?))
        }
        Action::Poll(poll) if i64::try_from(poll.after).is_ok() => Ok(None),
        Action::Poll(_) => Err(Fault::Invalid),
    }
}

// Secret Chat routing only needs account IDs. Keep this an allowlist if
// Identity adds profile fields in the future.
fn secret_parties(parties: &mut Parties) {
    for profile in [&mut parties.actor, &mut parties.recipient]
        .into_iter()
        .flatten()
    {
        *profile = api::Profile {
            account: profile.account.take(),
            ..Default::default()
        };
    }
}

impl Core {
    fn new() -> io::Result<Self> {
        let mut pem = fs::read(setting("EW_CERT_FILE")?)?;
        pem.push(b'\n');
        pem.extend(fs::read(setting("EW_KEY_FILE")?)?);
        let invalid = |_| io::Error::other("Invalid core TLS credentials");
        let roots =
            Certificate::from_pem_bundle(&fs::read(setting("EW_CA_FILE")?)?).map_err(invalid)?;
        if roots.is_empty() {
            return Err(io::Error::other("Missing service CA"));
        }
        let mut client = Client::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(UPSTREAM_TIMEOUT)
            .identity(Identity::from_pem(&pem).map_err(invalid)?);
        for root in roots {
            client = client.add_root_certificate(root);
        }
        Ok(Self {
            client: client.build().map_err(invalid)?,
            identity: upstream("EW_IDENTITY_URL")?,
            messaging: upstream("EW_MESSAGING_URL")?,
            limits: Mutex::default(),
            bots: bot::Admission::default(),
            voice: Mutex::default(),
            capacity: Semaphore::new(128),
            // Leave room for Identity and voice if Messaging stops responding.
            messaging_capacity: Semaphore::new(96),
            trust_proxy: env::var("EW_TRUST_PROXY")
                .unwrap_or_else(|_| "false".into())
                .parse()
                .map_err(|_| io::Error::other("Invalid EW_TRUST_PROXY"))?,
        })
    }

    async fn call_messaging<T: prost::Message + Default>(
        &self,
        path: &str,
        body: impl prost::Message,
    ) -> Result<T, Fault> {
        let _slot = self
            .messaging_capacity
            .try_acquire()
            .map_err(|_| Fault::Limited(1))?;
        self.call(&self.messaging, path, body).await
    }

    async fn call<T: prost::Message + Default>(
        &self,
        base: &Url,
        path: &str,
        body: impl prost::Message,
    ) -> Result<T, Fault> {
        let mut url = base.clone();
        url.set_path(path);
        let mut response = self
            .client
            .post(url)
            .header("content-type", "application/x-protobuf")
            .body(body.encode_to_vec())
            .send()
            .await
            .map_err(|_| Fault::Unavailable)?;
        if !response.status().is_success() {
            return Err(Fault::Unavailable);
        }
        const MAX_RESPONSE: usize = 1024 * 1024;
        let size = response.content_length().unwrap_or_default();
        if size > MAX_RESPONSE as u64 {
            return Err(Fault::Unavailable);
        }
        let mut buffer = Vec::with_capacity(size as usize);
        while let Some(chunk) = response.chunk().await.map_err(|_| Fault::Unavailable)? {
            if buffer.len() + chunk.len() > MAX_RESPONSE {
                return Err(Fault::Unavailable);
            }
            buffer.extend_from_slice(&chunk);
        }
        T::decode(buffer.as_slice()).map_err(|_| Fault::Unavailable)
    }

    fn client_ip(&self, peer: SocketAddr, request: &Request) -> Result<IpAddr, Fault> {
        if !self.trust_proxy {
            return Ok(peer.ip());
        }
        // Only enable when the sole upstream proxy overwrites this field.
        let mut values = request.headers().get_all("x-real-ip").iter();
        let ip = values
            .next()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .ok_or(Fault::Invalid)?;
        if values.next().is_some() {
            return Err(Fault::Invalid);
        }
        Ok(ip)
    }

    async fn process(&self, ip: IpAddr, mut request: api::Request) -> Reply {
        if request.version != 1 {
            return Err(Fault::Version);
        }
        let op = request.op.as_mut().ok_or(Fault::Invalid)?;
        self.limits
            .lock()
            .map_err(|_| Fault::Unavailable)?
            .check(ip, op, Instant::now())?;
        let response: api::Response = match op {
            Op::Voice(input) => {
                let source = voice::validate(input, &request.token)?;
                let auth = Authorize {
                    token: std::mem::take(&mut request.token),
                    recipient: None,
                };
                let parties: Parties = self.call(&self.identity, "/authorize", auth).await?;
                if let Some(error) = parties.error {
                    return Ok(Outcome::Error(error));
                }
                if parties.actor.is_none() {
                    return Err(Fault::Unavailable);
                }
                let result = self
                    .voice
                    .lock()
                    .map_err(|_| Fault::Unavailable)?
                    .exchange(source, std::mem::take(input), Instant::now())?;
                return Ok(Outcome::Voice(result));
            }
            Op::Secret(_)
            | Op::Community(_)
            | Op::Send(_)
            | Op::Upload(_)
            | Op::Download(_)
            | Op::CatchUp(_)
            | Op::Delivered(_) => {
                let recipient = match op {
                    Op::Secret(input) => bind_secret(input, &request.token)?,
                    Op::Send(send) => Some(send.recipient.clone().ok_or(Fault::Invalid)?),
                    Op::Upload(upload) => Some(upload.recipient.clone().ok_or(Fault::Invalid)?),
                    Op::Community(room) => match room.action.as_ref().ok_or(Fault::Invalid)? {
                        api::community_request::Action::SetMember(change) => {
                            Some(change.target.clone().ok_or(Fault::Invalid)?)
                        }
                        _ => None,
                    },
                    _ => None,
                };
                let auth = Authorize {
                    token: std::mem::take(&mut request.token),
                    recipient,
                };
                let mut parties: Parties = self.call(&self.identity, "/authorize", auth).await?;
                if let Some(error) = parties.error {
                    return Ok(Outcome::Error(error));
                }
                if parties.actor.is_none() {
                    return Err(Fault::Unavailable);
                }
                if parties.recipient_is_bot && !matches!(op, Op::Send(_)) {
                    return Err(Fault::Forbidden);
                }
                if matches!(op, Op::Secret(_)) {
                    secret_parties(&mut parties);
                }
                let forward = Forward {
                    parties: Some(parties),
                    request: Some(request),
                };
                self.call_messaging("/v1", forward).await?
            }
            _ => self.call(&self.identity, "/v1", request).await?,
        };
        response.result.ok_or(Fault::Unavailable)
    }
}

static TOTAL: AtomicU64 = AtomicU64::new(0);
static FAILURES: Failures = Failures {
    limited: AtomicU64::new(0),
    unavailable: AtomicU64::new(0),
};

struct Failures {
    limited: AtomicU64,
    unavailable: AtomicU64,
}

impl Failures {
    fn observe(&self, result: &Reply) {
        // Upstream services return application failures in a successful HTTP response.
        let counter = match result {
            Err(Fault::Limited(_)) => &self.limited,
            Err(Fault::Unavailable) => &self.unavailable,
            Ok(Outcome::Error(error)) => match error.code.as_str() {
                "rate_limited" => &self.limited,
                "unavailable" => &self.unavailable,
                _ => return,
            },
            _ => return,
        };
        counter.fetch_add(1, Relaxed);
    }
}

fn metrics() -> String {
    format!(
        "elsewire_requests_total {}\nelsewire_requests_rejected_total {}\nelsewire_requests_unavailable_total {}\n",
        TOTAL.load(Relaxed),
        FAILURES.limited.load(Relaxed),
        FAILURES.unavailable.load(Relaxed)
    )
}

// An immediate close with unread data can reset the proxy connection before
// it sees the retry delay. Drain only small, known-length bodies outside service slots.
async fn drain_rejected(request: Request) {
    const LIMIT: usize = 4096;
    static DRAINS: Semaphore = Semaphore::const_new(64);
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

async fn endpoint(
    State(core): State<Arc<Core>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
) -> Response {
    TOTAL.fetch_add(1, Relaxed);
    // Acquire before buffering the body so slow uploads share the same bound.
    let Ok(_slot) = core.capacity.try_acquire() else {
        FAILURES.limited.fetch_add(1, Relaxed);
        drain_rejected(request).await;
        return reply(Err(Fault::Limited(1)));
    };
    let ip = match core.client_ip(peer, &request) {
        Ok(ip) => ip,
        Err(fault) => return reply(Err(fault)),
    };
    // Finish before the runtime's 20 s fallback so timeouts are counted.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(19);
    let result = match timeout(Duration::from_secs(10), request.extract::<Bytes, _>()).await {
        Err(_) => Err(Fault::Unavailable),
        Ok(Err(rejection)) => return rejection.into_response(),
        Ok(Ok(body)) => match api::Request::decode(body) {
            Ok(request) => timeout_at(deadline, core.process(ip, request))
                .await
                .unwrap_or(Err(Fault::Unavailable)),
            Err(_) => Err(Fault::Invalid),
        },
    };
    FAILURES.observe(&result);
    reply(result)
}

fn routes(core: Arc<Core>) -> Router {
    Router::new()
        .route("/v1", post(endpoint))
        .route("/bot", any(bot::endpoint))
        .route("/bot/", any(bot::endpoint))
        .route("/bot/{*path}", any(bot::endpoint))
        .with_state(core)
}

#[tokio::main]
async fn main() -> io::Result<()> {
    serve_core(routes(Arc::new(Core::new()?)), metrics).await
}

#[test]
fn count_local_and_forwarded_failures_once() {
    let failures = Failures {
        limited: AtomicU64::new(0),
        unavailable: AtomicU64::new(0),
    };
    for fault in [Fault::Limited(60), Fault::Unavailable, Fault::Credentials] {
        failures.observe(&Err(fault));
        failures.observe(&Ok(Outcome::Error(fault.into())));
    }
    failures.observe(&Ok(Outcome::Ok(api::Empty {})));
    assert_eq!(failures.limited.load(Relaxed), 2);
    assert_eq!(failures.unavailable.load(Relaxed), 2);
}

#[tokio::test]
async fn overload_precedes_body_extraction_and_releases_capacity() {
    use axum::{body::Body, http::StatusCode};
    let core = Arc::new(resilience::test_core());
    let too_large = || {
        endpoint(
            State(core.clone()),
            ConnectInfo("127.0.0.1:8080".parse().unwrap()),
            Request::new(Body::from(vec![0; 2 * 1024 * 1024 + 1])),
        )
    };
    let slot = core.capacity.try_acquire().unwrap();
    let rejected = too_large().await;
    let payload = axum::body::to_bytes(rejected.into_body(), 128)
        .await
        .unwrap();
    assert_eq!(
        api::Response::decode(payload).unwrap().result,
        Some(Outcome::Error(Fault::Limited(1).into()))
    );
    drop(slot);
    assert_eq!(too_large().await.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(core.capacity.available_permits(), 1);
}

#[test]
fn secret_routing_discards_profile_metadata() {
    let profile = |id| api::Profile {
        account: Some(api::AccountId {
            instance: "test.invalid".into(),
            id,
        }),
        username: format!("user_{id}"),
        display_name: "Example".into(),
        bio: "Private".into(),
    };
    let mut parties = Parties {
        actor: Some(profile(1)),
        recipient: Some(profile(2)),
        recipient_is_bot: false,
        error: None,
    };
    secret_parties(&mut parties);
    for (id, routed) in [(1, parties.actor), (2, parties.recipient)] {
        assert_eq!(
            routed,
            Some(api::Profile {
                account: profile(id).account,
                ..Default::default()
            })
        );
    }
}

#[test]
fn secret_address_uses_only_the_current_token() {
    use api::secret_request::Action;
    let mut input = api::SecretRequest {
        actor_mailbox: vec![42; 32],
        action: Some(Action::Poll(Default::default())),
    };
    assert_eq!(
        bind_secret(&mut input, &[0; 31]),
        Err(Fault::Unauthenticated)
    );
    assert_eq!(bind_secret(&mut input, &[0; 32]), Ok(None));
    let expected = [
        0xf9, 0x79, 0xfd, 0xbb, 0xcd, 0x30, 0xb4, 0xa3, 0x62, 0xae, 0xae, 0x7d, 0xf8, 0xe0, 0xd9,
        0x37, 0xb9, 0xc4, 0x6f, 0x97, 0x1f, 0xee, 0x86, 0xcc, 0x71, 0x48, 0xc6, 0x22, 0x51, 0x95,
        0xaa, 0x36,
    ];
    assert_eq!(input.actor_mailbox, expected);
    for (after, result) in [
        (i64::MAX as u64, Ok(None)),
        (i64::MAX as u64 + 1, Err(Fault::Invalid)),
    ] {
        input.action = Some(Action::Poll(api::SecretPoll { after }));
        assert_eq!(bind_secret(&mut input, &[0; 32]), result);
    }
    let recipient = Some(api::AccountId {
        instance: "test.invalid".into(),
        id: 2,
    });
    let mut send = api::SecretSend {
        recipient: recipient.clone(),
        recipient_mailbox: vec![7; 32],
        request_id: vec![8; 16],
        ciphertext: vec![9; 8192],
    };
    input.action = Some(Action::Send(send.clone()));
    assert_eq!(bind_secret(&mut input, &[1; 32]), Ok(recipient));
    assert_ne!(input.actor_mailbox, expected);
    send.ciphertext.push(0);
    input.action = Some(Action::Send(send.clone()));
    assert_eq!(bind_secret(&mut input, &[0; 32]), Err(Fault::Invalid));
    send.ciphertext.pop();
    send.recipient = None;
    input.action = Some(Action::Send(send));
    assert_eq!(bind_secret(&mut input, &[0; 32]), Err(Fault::Invalid));
}
