use super::*;
use axum::{body::Body, http::StatusCode};
use http_body::{Frame, SizeHint};
use std::{
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{sync::Notify, time::Instant as Clock};

pub(crate) fn test_core() -> Core {
    Core {
        client: Client::builder()
            .no_proxy()
            .timeout(UPSTREAM_TIMEOUT)
            .build()
            .unwrap(),
        identity: Url::parse("https://identity.invalid").unwrap(),
        messaging: Url::parse("https://messaging.invalid").unwrap(),
        limits: Mutex::default(),
        bots: bot::Admission::default(),
        voice: Mutex::default(),
        capacity: Semaphore::new(1),
        messaging_capacity: Semaphore::new(1),
        trust_proxy: false,
    }
}

struct Stalled(Option<u64>);

impl HttpBody for Stalled {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Pending
    }

    fn size_hint(&self) -> SizeHint {
        self.0.map(SizeHint::with_exact).unwrap_or_default()
    }
}

async fn protobuf(core: Arc<Core>, body: Body) -> Outcome {
    let response = endpoint(
        State(core),
        ConnectInfo("127.0.0.1:8080".parse().unwrap()),
        Request::new(body),
    )
    .await;
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    api::Response::decode(bytes).unwrap().result.unwrap()
}

#[tokio::test(start_paused = true)]
async fn incomplete_upload_cannot_hold_a_slot_until_the_runtime_deadline() {
    let core = Arc::new(test_core());
    let start = Clock::now();
    let result = protobuf(core.clone(), Body::new(Stalled(None))).await;
    assert_eq!(result, Outcome::Error(Fault::Unavailable.into()));
    assert_eq!(start.elapsed(), Duration::from_secs(10));
    assert_eq!(core.capacity.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn early_bot_errors_drain_small_requests_outside_handler_slots() {
    let core = Arc::new(test_core());
    for (path, status) in [
        ("/bot/getMe", StatusCode::UNAUTHORIZED),
        ("/bot/unknown", StatusCode::NOT_FOUND),
    ] {
        let start = Clock::now();
        let request = Request::post(path)
            .body(Body::new(Stalled(Some(4096))))
            .unwrap();
        let response = bot::endpoint(
            State(core.clone()),
            ConnectInfo("127.0.0.1:8080".parse().unwrap()),
            request,
        );
        let (reply, ()) = tokio::join!(response, async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(core.capacity.available_permits(), 1);
        });
        assert_eq!(reply.status(), status);
        assert_eq!(start.elapsed(), Duration::from_millis(50));
    }
}

#[tokio::test(start_paused = true)]
async fn overload_drain_is_bounded_for_both_routes() {
    let core = Arc::new(test_core());
    let _slot = core.capacity.try_acquire().unwrap();
    for size in [None, Some(4097), Some(4096)] {
        let start = Clock::now();
        let reply = protobuf(core.clone(), Body::new(Stalled(size))).await;
        assert_eq!(reply, Outcome::Error(Fault::Limited(1).into()));
        let drain = if size == Some(4096) { 50 } else { 0 };
        assert_eq!(start.elapsed(), Duration::from_millis(drain));
    }
    let start = Clock::now();
    let reply = bot::endpoint(
        State(core.clone()),
        ConnectInfo("127.0.0.1:8080".parse().unwrap()),
        Request::new(Body::new(Stalled(Some(2)))),
    )
    .await;
    assert_eq!(reply.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reply.headers()["retry-after"], "1");
    assert_eq!(start.elapsed(), Duration::from_millis(50));
}

fn operation(op: Op) -> Body {
    Body::from(
        api::Request {
            version: 1,
            token: vec![1; 32],
            op: Some(op),
        }
        .encode_to_vec(),
    )
}

#[tokio::test]
async fn stalled_messaging_leaves_voice_available_and_recovers_on_timeout() {
    let waiting = Arc::new(Notify::new());
    let stalled = waiting.clone();
    let app = Router::new()
        .route(
            "/authorize",
            post(|| async {
                server_runtime::protobuf(Parties {
                    actor: Some(api::Profile::default()),
                    ..Default::default()
                })
            }),
        )
        .route(
            "/v1",
            post(move || async move {
                stalled.notify_one();
                std::future::pending::<()>().await
            }),
        );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}", socket.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move { axum::serve(socket, app).await.unwrap() });
    let core = Arc::new(Core {
        identity: base.clone(),
        messaging: base,
        capacity: Semaphore::new(2),
        ..test_core()
    });
    let read = || protobuf(core.clone(), operation(Op::CatchUp(Default::default())));
    let first = tokio::spawn(read());
    timeout(Duration::from_secs(3), waiting.notified())
        .await
        .unwrap();
    assert_eq!(read().await, Outcome::Error(Fault::Limited(1).into()));
    let voice = operation(Op::Voice(Default::default()));
    assert!(matches!(
        protobuf(core.clone(), voice).await,
        Outcome::Voice(_)
    ));

    // Advance only after real loopback I/O to avoid racing Tokio's idle clock.
    tokio::time::pause();
    tokio::time::advance(UPSTREAM_TIMEOUT).await;
    assert_eq!(
        first.await.unwrap(),
        Outcome::Error(Fault::Unavailable.into())
    );
    assert_eq!(core.capacity.available_permits(), 2);
    assert_eq!(core.messaging_capacity.available_permits(), 1);
    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}
