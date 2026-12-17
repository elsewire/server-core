use super::*;
use axum::{
    body::Body,
    http::{HeaderMap, StatusCode as S, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use input::Budget;
use serde_json::json;
use server_runtime::bot::{Command, MAX_ID};
use std::cell::{Cell, RefCell};
use tower::ServiceExt as _;

fn headers(owner: bool) -> HeaderMap {
    let prefix = if owner { "" } else { "ewbot_" };
    let value = format!("Bearer {prefix}{}", URL_SAFE_NO_PAD.encode([7; 32]));
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, value.parse().unwrap());
    headers.insert(
        header::CONTENT_TYPE,
        "application/json; charset=UTF-8".parse().unwrap(),
    );
    headers
}

#[test]
fn credential_domains_and_repeated_headers() {
    for (name, owner) in [
        ("createBot", true),
        ("rotateBotToken", true),
        ("revokeBotToken", true),
        ("sendMessage", false),
        ("getUpdates", false),
        ("getMe", false),
        ("setMyName", false),
    ] {
        let method = Method::parse(&format!("/bot/{name}")).unwrap();
        assert_eq!(method.token(&headers(owner)), Ok([7; 32]));
        assert_eq!(
            method.token(&headers(!owner)),
            Err(Fault::Unauthenticated.into())
        );
        for key in [header::AUTHORIZATION, header::CONTENT_TYPE] {
            let mut repeated = headers(owner);
            repeated.append(key, "second".parse().unwrap());
            assert_eq!(method.token(&repeated), Err(Fault::Invalid.into()));
        }
    }
    for value in [
        "Basic data",
        "Bearer ewbot_",
        "Bearer ewbot_invalid=",
        "Bearer  value",
    ] {
        let mut bad = headers(false);
        bad.insert(header::AUTHORIZATION, value.parse().unwrap());
        assert_eq!(
            Method::GetMe.token(&bad),
            Err(Fault::Unauthenticated.into())
        );
    }
    for value in [
        "text/plain",
        "application/json; charset=latin1",
        "application/json; x=y",
    ] {
        let mut bad = headers(false);
        bad.insert(header::CONTENT_TYPE, value.parse().unwrap());
        assert_eq!(Method::GetMe.token(&bad), Err(Error::ContentType));
    }
}

#[test]
fn strict_schemas_reject_unknown_duplicate_or_ambiguous_values() {
    use Method::*;
    for (method, body) in [
        (GetMe, "[]"),
        (GetMe, "{} {}"),
        (GetMe, r#"{"token":"x"}"#),
        (GetMyCommands, r#"{"scope":{"type":"default"}}"#),
        (DeleteMyCommands, r#"{"language_code":"en"}"#),
        (SetMyName, r#"{"name":"a","\u006eame":"b"}"#),
        (SetMyDescription, r#"{"description":null}"#),
        (SetMyCommands, r#"{"commands":[["help","Help"]]}"#),
        (
            SetMyCommands,
            r#"{"commands":[{"command":"a","command":"b","description":"c"}]}"#,
        ),
        (RotateBotToken, r#"{"bot_id":0}"#),
        (
            CreateBot,
            r#"{"username":"echo","name":"Echo","owner_id":1}"#,
        ),
        (GetUpdates, r#"{"offset":-1}"#),
        (GetUpdates, r#"{"offset":9007199254740992}"#),
        (GetUpdates, r#"{"limit":null}"#),
        (GetUpdates, r#"{"limit":0}"#),
        (GetUpdates, r#"{"limit":101}"#),
        (GetUpdates, r#"{"timeout":6}"#),
        (GetUpdates, r#"{"allowed_updates":["message","poll"]}"#),
        (GetUpdates, r#"{"allowed_updates":["message","message"]}"#),
        (SendMessage, r#"{"chat_id":1,"text":"x","request_id":null}"#),
        (SendMessage, r#"{"chat_id":1,"text":"x","request_id":""}"#),
        (
            SendMessage,
            r#"{"chat_id":1,"text":"x","request_id":"+1000000000000000000000000000000"}"#,
        ),
        (
            SendMessage,
            r#"{"chat_id":1,"text":"x","request_id":"é000000000000000000000000000000"}"#,
        ),
        (
            SendMessage,
            r#"{"chat_id":1,"text":"x","parse_mode":"HTML"}"#,
        ),
        (SendMessage, r#"{"chat_id":1,"text":"x","bot_id":2}"#),
        (SendMessage, r#"{"chat_id":1,"text":"\u0000"}"#),
        (SendMessage, r#"{"chat_id":1,"text":"  "}"#),
        (SendMessage, r#"{"chat_id":9007199254740992,"text":"x"}"#),
        (SendMessage, r#"{"chat_id":"1","text":"x"}"#),
    ] {
        assert!(
            matches!(
                method.decode(body.as_bytes()),
                Err(Error::Fault(Fault::Invalid))
            ),
            "{body}"
        );
    }
}

#[test]
fn send_and_poll_boundaries() {
    let message = |len| json!({"chat_id": MAX_ID, "text": "é".repeat(len)}).to_string();
    assert!(
        Method::SendMessage
            .decode(message(2049).as_bytes())
            .is_err()
    );
    let key = || {
        let Operation::Send { request_id, .. } = Method::SendMessage
            .decode(message(2048).as_bytes())
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(request_id.len(), 16);
        request_id
    };
    assert_ne!(key(), key());
    for (body, expected, seconds) in [
        (
            "{}",
            Poll {
                offset: 0,
                limit: 100,
            },
            0,
        ),
        (
            r#"{"allowed_updates":[]}"#,
            Poll {
                offset: 0,
                limit: 100,
            },
            0,
        ),
        (
            r#"{"offset":9007199254740991,"limit":1,"timeout":5,"allowed_updates":["message"]}"#,
            Poll {
                offset: MAX_ID,
                limit: 1,
            },
            5,
        ),
    ] {
        let Operation::Poll(input, wait) = Method::GetUpdates.decode(body.as_bytes()).unwrap()
        else {
            panic!()
        };
        assert_eq!(input, expected);
        assert_eq!(wait, Duration::from_secs(seconds));
    }
}

#[tokio::test]
async fn router_returns_private_json_and_rejects_before_forwarding() {
    let core = Arc::new(crate::resilience::test_core());
    let app = crate::routes(core.clone());
    let send = |verb, path: &'static str, size| {
        let mut request = Request::builder()
            .method(verb)
            .uri(path)
            .extension(ConnectInfo("127.0.0.1:8080".parse::<SocketAddr>().unwrap()))
            .body(Body::from(vec![b' '; size]))
            .unwrap();
        *request.headers_mut() = headers(false);
        app.clone().oneshot(request)
    };
    for (verb, path, size, status) in [
        (Verb::GET, "/bot/getMe", 0, S::METHOD_NOT_ALLOWED),
        (Verb::POST, "/bot", 0, S::NOT_FOUND),
        (Verb::POST, "/bot/", 0, S::NOT_FOUND),
        (Verb::POST, "/bot/getMe/", 0, S::NOT_FOUND),
        (Verb::POST, "/bot/%67etMe", 0, S::NOT_FOUND),
        (Verb::POST, "/bot/setWebhook", 0, S::NOT_FOUND),
        (Verb::POST, "/bot/getMe?token=x", 0, S::BAD_REQUEST),
        (Verb::POST, "/bot/revokeBotToken", 0, S::UNAUTHORIZED),
        (
            Verb::POST,
            "/bot/getMe",
            BODY_LIMIT + 1,
            S::PAYLOAD_TOO_LARGE,
        ),
        (Verb::POST, "/bot/getMe", BODY_LIMIT, S::BAD_REQUEST),
    ] {
        let response = send(verb, path, size).await.unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let body = to_bytes(response.into_body(), 512).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["ok"], false);
        assert_eq!(body["error_code"], status.as_u16());
        assert_eq!(core.capacity.available_permits(), 1);
    }
    let _slot = core.capacity.try_acquire().unwrap();
    let overload = send(Verb::POST, "/bot/getMe", BODY_LIMIT + 1)
        .await
        .unwrap();
    assert_eq!(overload.status(), S::TOO_MANY_REQUESTS);
    assert_eq!(overload.headers()[header::RETRY_AFTER], "1");
    let body = to_bytes(overload.into_body(), 512).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["parameters"]["retry_after"], 1);
}

#[tokio::test]
async fn bot_reads_share_the_messaging_limit_with_protobuf() {
    let core = crate::resilience::test_core();
    let _busy = core.messaging_capacity.try_acquire().unwrap();
    let result = core
        .messaging(MessagingRequest {
            bot: Some(profile(1)),
            action: Some(MessageAction::Poll(Poll {
                offset: 0,
                limit: 1,
            })),
            ..Default::default()
        })
        .await;
    assert_eq!(result, Err(Fault::Limited(1).into()));
}

#[test]
fn per_ip_per_bot_and_per_peer_limits_are_distinct_and_reset() {
    let admission = Admission::default();
    let ip = "127.0.0.1".parse().unwrap();
    let now = Instant::now();
    for _ in 0..60 {
        drop(admission.request(ip, Budget::Admin, now).unwrap());
        admission.verified(1, Some(2), now).unwrap();
    }
    assert!(matches!(
        admission.request(ip, Budget::Admin, now),
        Err(Fault::Limited(60))
    ));
    assert_eq!(admission.verified(1, Some(2), now), Err(Fault::Limited(60)));
    drop(admission.request(ip, Budget::Read, now).unwrap());
    for _ in 0..59 {
        admission.verified(1, Some(3), now).unwrap();
    }
    assert_eq!(admission.verified(1, Some(4), now), Err(Fault::Limited(60)));
    admission.verified(1, None, now).unwrap();
    admission.verified(9, Some(2), now).unwrap();
    let next = now + Duration::from_secs(60);
    admission.verified(1, Some(2), next).unwrap();
    drop(admission.request(ip, Budget::Admin, next).unwrap());
}

#[test]
fn concurrent_capacity_is_reserved_and_released() {
    let admission = Admission::default();
    let now = Instant::now();
    let enter = |n| admission.request([127, 0, 0, n].into(), Budget::Read, now);
    let mut active = Vec::new();
    for n in 1..=4 {
        for _ in 0..8 {
            active.push(enter(n).unwrap());
        }
        assert!(matches!(enter(n), Err(Fault::Limited(1))));
    }
    assert!(matches!(enter(5), Err(Fault::Limited(1))));
    drop(active);
    drop(enter(5).unwrap());
    let polls: Vec<_> = (1..=16)
        .map(|id| admission.long_poll(id).unwrap())
        .collect();
    assert!(matches!(admission.long_poll(17), Err(Fault::Limited(1))));
    drop(polls);
    let _poll = admission.long_poll(17).unwrap();
    assert!(matches!(admission.long_poll(17), Err(Fault::Limited(1))));
}

fn profile(id: u64) -> api::Profile {
    api::Profile {
        account: Some(api::AccountId {
            instance: "test.invalid".into(),
            id,
        }),
        username: format!("user_{id}"),
        ..Default::default()
    }
}

fn incoming(id: u64) -> api::Event {
    api::Event {
        cursor: id,
        message: Some(api::Message {
            message_id: id,
            sender: profile(2).account,
            recipient: profile(1).account,
            sender_username: "user_2".into(),
            recipient_username: "user_1".into(),
            text: "hello".into(),
            accepted_at_ms: 1234567,
            request_id: vec![0; 16],
            ..Default::default()
        }),
    }
}

#[derive(Default)]
struct Fixture {
    actions: RefCell<Vec<Action>>,
    offsets: RefCell<Vec<u64>>,
    revoke_after: Option<usize>,
    ready_on: Option<usize>,
    name: Cell<&'static str>,
}

impl Fixture {
    async fn call(&self, method: &str, body: Value) -> Result<Value> {
        let operation =
            Method::parse(&format!("/bot/{method}"))?.decode(body.to_string().as_bytes())?;
        execute(self, &Admission::default(), [7; 32], operation).await
    }
}

impl Services for Fixture {
    async fn identity(&self, token: &[u8; 32], action: Action) -> Result<IdentityReply> {
        assert_eq!(token, &[7; 32]);
        let mut actions = self.actions.borrow_mut();
        actions.push(action.clone());
        if self.revoke_after.is_some_and(|n| actions.len() > n) {
            return Err(Fault::Unauthenticated.into());
        }
        let mut reply = IdentityReply {
            bot: Some(profile(1)),
            name: format!("Echo{}", self.name.get()),
            description: "About".into(),
            short_description: "Summary".into(),
            ..Default::default()
        };
        match action {
            Action::Create(_) | Action::Rotate(_) => reply.token = vec![3; 32],
            Action::GetCommands(true) => reply.commands.push(Command {
                command: "start".into(),
                description: "Begin".into(),
            }),
            Action::Verify(0) => {}
            Action::Verify(99) => return Err(Fault::Forbidden.into()),
            Action::Verify(id) => reply.peer = Some(profile(id)),
            _ => return Ok(IdentityReply::default()),
        }
        Ok(reply)
    }

    async fn messaging(&self, request: MessagingRequest) -> Result<MessagingReply> {
        assert_eq!(request.bot, Some(profile(1)));
        let mut reply = MessagingReply::default();
        match request.action.unwrap() {
            MessageAction::Poll(poll) => {
                assert!(request.peer.is_none());
                let mut offsets = self.offsets.borrow_mut();
                offsets.push(poll.offset);
                if self.ready_on == Some(offsets.len()) {
                    reply.updates = vec![incoming(4)];
                }
            }
            MessageAction::Send(send) => {
                if request.peer == Some(profile(98)) {
                    return Err(Fault::Forbidden.into());
                }
                assert_eq!(request.peer, Some(profile(2)));
                assert_eq!(send.recipient, profile(2).account);
                assert_eq!(send.request_id, [0xab; 16]);
                reply.sent = Some(api::Message {
                    message_id: 8,
                    sender: profile(1).account,
                    recipient: send.recipient,
                    sender_username: "user_1".into(),
                    recipient_username: "user_2".into(),
                    text: send.text,
                    accepted_at_ms: 1234567,
                    request_id: send.request_id,
                    ..Default::default()
                });
            }
        }
        Ok(reply)
    }
}

#[tokio::test(start_paused = true)]
async fn long_poll_confirms_once_then_reauthorizes_each_attempt() {
    let lab = Fixture {
        ready_on: Some(3),
        ..Default::default()
    };
    let result = lab
        .call("getUpdates", json!({"offset": MAX_ID, "timeout": 5}))
        .await
        .unwrap();
    assert_eq!(*lab.offsets.borrow(), [MAX_ID, 0, 0]);
    assert_eq!(*lab.actions.borrow(), vec![Action::Verify(0); 3]);
    assert_eq!(result[0]["update_id"], 4);
    let msg = &result[0]["message"];
    assert_eq!(msg["date"], 1234);
    assert_eq!(msg["from"]["id"], 2);
    assert_eq!(msg["from"]["is_bot"], false);
    assert_eq!(msg["chat"]["id"], 2);
    assert_eq!(msg["text"], "hello");
    assert!(msg.get("request_id").is_none());
}

#[tokio::test(start_paused = true)]
async fn revoked_poll_stops_before_read_and_idle_poll_honors_deadline() {
    let lab = Fixture {
        revoke_after: Some(1),
        ready_on: Some(2),
        ..Default::default()
    };
    let args = json!({"timeout": 5});
    assert_eq!(
        lab.call("getUpdates", args.clone()).await,
        Err(Fault::Unauthenticated.into())
    );
    assert_eq!(*lab.offsets.borrow(), [0]);

    let idle = Fixture::default();
    let start = tokio::time::Instant::now();
    assert_eq!(idle.call("getUpdates", args).await.unwrap(), json!([]));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    assert_eq!(idle.offsets.borrow().len(), 11);
    assert_eq!(idle.actions.borrow().len(), 11);
}

#[tokio::test]
async fn reply_uses_resolved_peer_and_immutable_message_attribution() {
    let lab = Fixture::default();
    let args = json!({"chat_id": 2, "text": "reply", "request_id": "Ab".repeat(16)});
    let result = lab.call("sendMessage", args.clone()).await.unwrap();
    assert_eq!(result["message_id"], 8);
    assert_eq!(result["from"]["is_bot"], true);
    assert_eq!(result["from"]["id"], 1);
    assert_eq!(result["chat"]["id"], 2);
    assert_eq!(result["text"], "reply");
    lab.name.set(" Renamed");
    assert_eq!(lab.call("sendMessage", args).await.unwrap(), result);
    assert_eq!(
        *lab.actions.borrow(),
        [Action::Verify(2), Action::Verify(2)]
    );
    assert_eq!(
        lab.call("sendMessage", json!({"chat_id": 1, "text": "self"}))
            .await,
        Err(Fault::Forbidden.into())
    );
}

#[tokio::test]
async fn owner_and_metadata_routes_map_to_explicit_actions() {
    let lab = Fixture::default();
    let issued = lab
        .call("createBot", json!({"username":"user_1","name":"Echo"}))
        .await
        .unwrap();
    assert_eq!(issued["bot"], lab.call("getMe", json!({})).await.unwrap());
    assert_eq!(
        issued["token"],
        format!("ewbot_{}", URL_SAFE_NO_PAD.encode([3; 32]))
    );
    assert_eq!(
        issued,
        lab.call("rotateBotToken", json!({"bot_id":1}))
            .await
            .unwrap()
    );
    assert_eq!(
        lab.call("revokeBotToken", json!({"bot_id":1}))
            .await
            .unwrap(),
        true
    );
    assert!(matches!(lab.actions.borrow()[0], Action::Create(_)));
    assert_eq!(
        lab.actions.borrow()[2..],
        [Action::Rotate(1), Action::Revoke(1)]
    );
    for (suffix, values, action) in [
        (
            "Name",
            json!({"name":"Echo"}),
            Action::SetName("Echo".into()),
        ),
        (
            "Description",
            json!({"description":"About"}),
            Action::SetDescription("About".into()),
        ),
        (
            "ShortDescription",
            json!({"short_description":"Summary"}),
            Action::SetShortDescription("Summary".into()),
        ),
    ] {
        assert_eq!(
            lab.call(&format!("setMy{suffix}"), values.clone())
                .await
                .unwrap(),
            true
        );
        assert_eq!(lab.actions.borrow().last(), Some(&action));
        assert_eq!(
            lab.call(&format!("getMy{suffix}"), json!({}))
                .await
                .unwrap(),
            values
        );
    }
    let commands = json!([{"command":"start","description":"Begin"}]);
    assert_eq!(
        lab.call("setMyCommands", json!({"commands":commands}))
            .await
            .unwrap(),
        true
    );
    assert!(
        matches!(lab.actions.borrow().last(), Some(Action::SetCommands(list)) if list.commands.len() == 1)
    );
    assert_eq!(
        lab.call("getMyCommands", json!({})).await.unwrap(),
        commands
    );
    assert_eq!(lab.call("deleteMyCommands", json!({})).await.unwrap(), true);
    assert_eq!(
        lab.actions.borrow().last(),
        Some(&Action::SetCommands(Default::default()))
    );
}

#[tokio::test]
async fn full_update_page_keeps_order_text_and_public_fields() {
    let bot = profile(1).account.unwrap();
    let text = "α\n\"".repeat(1024);
    let updates = (1..=100)
        .map(|id| {
            let mut event = incoming(id);
            event.message.as_mut().unwrap().text = text.clone();
            event
        })
        .collect();
    let reply = MessagingReply {
        updates,
        ..Default::default()
    };
    let response = output::respond(output::updates(reply, &bot, 100));
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private, no-store"
    );
    assert_eq!(response.status(), S::OK);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let page: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(page["ok"], true);
    let results = page["result"].as_array().unwrap();
    assert_eq!(results.len(), 100);
    for (index, update) in results.iter().enumerate() {
        assert_eq!(update["update_id"], index + 1);
        let message = &update["message"];
        assert_eq!(message["message_id"], index + 1);
        assert_eq!(message["text"], text);
        assert_eq!(message["chat"]["username"], "user_2");
        assert_eq!(message["from"]["id"], 2);
        assert!(message.get("request_id").is_none());
    }
}

#[test]
fn private_response_validation_fails_closed() {
    let bot = profile(1).account.unwrap();
    let project = |updates| {
        output::updates(
            MessagingReply {
                updates,
                ..Default::default()
            },
            &bot,
            2,
        )
    };
    let mut other = incoming(2);
    other.message.as_mut().unwrap().recipient = profile(3).account;
    let mut media = incoming(2);
    media.message.as_mut().unwrap().attachment = Some(Default::default());
    let mut foreign = incoming(2);
    foreign
        .message
        .as_mut()
        .unwrap()
        .sender
        .as_mut()
        .unwrap()
        .instance = "other.invalid".into();
    let mut mismatch = incoming(2);
    mismatch.cursor = 3;
    for events in [
        vec![mismatch],
        vec![other],
        vec![media],
        vec![foreign],
        vec![incoming(1), incoming(2), incoming(3)],
        vec![incoming(1), incoming(1)],
        vec![incoming(2), incoming(1)],
        vec![incoming(MAX_ID)],
    ] {
        assert_eq!(project(events), Err(Fault::Unavailable.into()));
    }
    assert_eq!(
        Error::from(api::Failure {
            code: "unexpected private diagnostic".into(),
            retry_after_seconds: 99
        }),
        Error::Fault(Fault::Unavailable)
    );
}

#[tokio::test]
async fn unknown_and_uncontacted_peers_have_identical_denial_budgets() {
    for peer in [98, 99] {
        let lab = Fixture::default();
        let admission = Admission::default();
        for attempt in 1..=61 {
            let operation = Operation::Send {
                peer,
                text: "hello".into(),
                request_id: vec![1; 16],
            };
            let result = execute(&lab, &admission, [7; 32], operation).await;
            if attempt <= 60 {
                assert_eq!(result, Err(Fault::Forbidden.into()));
            } else {
                assert!(matches!(result, Err(Error::Fault(Fault::Limited(_)))));
            }
        }
    }
}
