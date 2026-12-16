//! Public protobuf endpoint. Core authenticates every messaging call through identity.
use axum::{
    Router,
    body::Bytes,
    extract::{ConnectInfo, State},
    http::HeaderMap,
    response::Response,
    routing::post,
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
use tokio::sync::Semaphore;

mod limits;

struct Core {
    client: Client,
    identity: Url,
    messaging: Url,
    limits: Mutex<limits::Limits>,
    capacity: Semaphore,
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
            .timeout(Duration::from_secs(9))
            .identity(Identity::from_pem(&pem).map_err(invalid)?);
        for root in roots {
            client = client.add_root_certificate(root);
        }
        Ok(Self {
            client: client.build().map_err(invalid)?,
            identity: upstream("EW_IDENTITY_URL")?,
            messaging: upstream("EW_MESSAGING_URL")?,
            limits: Mutex::default(),
            capacity: Semaphore::new(128),
            trust_proxy: env::var("EW_TRUST_PROXY")
                .unwrap_or_else(|_| "false".into())
                .parse()
                .map_err(|_| io::Error::other("Invalid EW_TRUST_PROXY"))?,
        })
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
        let mut buffer = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Fault::Unavailable)? {
            if buffer.len() + chunk.len() > 1024 * 1024 {
                return Err(Fault::Unavailable);
            }
            buffer.extend_from_slice(&chunk);
        }
        T::decode(buffer.as_slice()).map_err(|_| Fault::Unavailable)
    }

    async fn process(&self, ip: IpAddr, mut request: api::Request) -> Reply {
        if request.version != 1 {
            return Err(Fault::Version);
        }
        let op = request.op.as_ref().ok_or(Fault::Invalid)?;
        self.limits
            .lock()
            .map_err(|_| Fault::Unavailable)?
            .check(ip, op, Instant::now())?;
        let _slot = self.capacity.try_acquire().map_err(|_| Fault::Limited(1))?;
        let response: api::Response = match op {
            Op::Send(_) | Op::CatchUp(_) | Op::Delivered(_) => {
                let recipient = if let Op::Send(send) = op {
                    Some(send.recipient.clone().ok_or(Fault::Invalid)?)
                } else {
                    None
                };
                let auth = Authorize {
                    token: std::mem::take(&mut request.token),
                    recipient,
                };
                let parties: Parties = self.call(&self.identity, "/authorize", auth).await?;
                if let Some(error) = parties.error {
                    return Ok(Outcome::Error(error));
                }
                if parties.actor.is_none() {
                    return Err(Fault::Unavailable);
                }
                let forward = Forward {
                    parties: Some(parties),
                    request: Some(request),
                };
                self.call(&self.messaging, "/v1", forward).await?
            }
            _ => self.call(&self.identity, "/v1", request).await?,
        };
        response.result.ok_or(Fault::Unavailable)
    }
}

static TOTAL: AtomicU64 = AtomicU64::new(0);
static LIMITED: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
fn metrics() -> String {
    format!(
        "elsewire_requests_total {}\nelsewire_requests_rejected_total {}\nelsewire_requests_unavailable_total {}\n",
        TOTAL.load(Relaxed),
        LIMITED.load(Relaxed),
        ERRORS.load(Relaxed)
    )
}

async fn endpoint(
    State(core): State<Arc<Core>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    TOTAL.fetch_add(1, Relaxed);
    let ip = if core.trust_proxy {
        // Only enable when the sole upstream proxy overwrites this field.
        match headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
        {
            Some(ip) => ip,
            None => return reply(Err(Fault::Invalid)),
        }
    } else {
        peer.ip()
    };
    let result = match api::Request::decode(body) {
        Ok(request) => core.process(ip, request).await,
        Err(_) => Err(Fault::Invalid),
    };
    match result {
        Err(Fault::Limited(_)) => {
            LIMITED.fetch_add(1, Relaxed);
        }
        Err(Fault::Unavailable) => {
            ERRORS.fetch_add(1, Relaxed);
        }
        _ => (),
    }
    reply(result)
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let app = Router::new()
        .route("/v1", post(endpoint))
        .with_state(Arc::new(Core::new()?));
    serve_core(app, metrics).await
}
