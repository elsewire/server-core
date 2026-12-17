# Elsewire Core

Core is the gateway for one Elsewire 0.9.0 instance. It handles Protobuf at `POST /v1` and JSON at `POST /bot/{method}`, routes requests to [Identity](https://github.com/elsewire/server-identity) and [Messaging](https://github.com/elsewire/server-messaging), and relays encrypted voice packets.

Configure Identity with the exact origin clients use at the gateway. Core forwards authentication challenges, proofs and security polls to Identity. The gateway handles bearer tokens, cloud plaintext and Secret Chat routing metadata. Keep request and response bodies out of proxy logs.

## Routing and authorization

Every `/v1` messaging request requires a fresh session check at Identity. Core removes the bearer token before it sends the verified participant IDs, usernames and operation to Messaging. Clients cannot supply this internal envelope.

For [Secret Chats](https://github.com/elsewire/protocol#secret-chats), Core overwrites any caller-supplied actor mailbox with the address derived from the session token. Identity authorizes that same token and resolves the recipient account on sends. Messaging checks the authenticated account and mailbox together on polls. A second login on the same account has a different mailbox. Revocation blocks subsequent authorizations. Requests already authorized can finish.

Core strips usernames, display names and bios from both participant profiles before forwarding Secret Chat requests to Messaging. It rejects poll cursors above the database maximum of 9,223,372,036,854,775,807 before contacting Identity.

Core and Messaging both validate envelope lengths. Only clients verify peer cards and authenticate ciphertext. A successful send can target an inactive mailbox.

Each [upload](https://github.com/elsewire/protocol#attachments) chunk resolves both participants. For downloads, Core forwards the authenticated actor, message ID and offset. Messaging checks access for each chunk.

For groups and channels, Identity verifies the caller and resolves the local target of each `SetMember` request, including requests to leave. Messaging checks the caller's [room permissions](https://github.com/elsewire/server-messaging#groups-and-channels) against current membership.

## Bot API

[Provision and test a bot](https://github.com/elsewire/standalone/blob/v0.9.0/BOTS.md) through the same gateway. [Upgrade all three services together](https://github.com/elsewire/standalone/tree/v0.8.0#upgrade-to-080) before enabling bots. Core uses private `POST /internal/bot` over mutual TLS. Identity checks owner sessions or bot tokens. Messaging receives verified profiles and a poll or reply request without credentials. For ordinary sends to bots, Core uses Identity's bot flag to allow only direct cloud text.

Preserve literal paths, reject duplicate headers before folding, and keep credentials out of URLs and logs. Core accepts up to 128 KiB per JSON body, allows four seconds to read it and caps the request at 17 seconds. Long polls wait up to five seconds and recheck credentials before each new read.

Each process admits up to 32 simultaneous bot requests within its 128 shared slots, eight per IP. Up to 16 long polls can run at once, one per bot. The following one-minute budgets are separate from `/v1`.

| Scope | Reads including polls | Send attempts | Owner and metadata writes |
| --- | ---: | ---: | ---: |
| Per IP | 1,800 | 240 | 60 |
| Per verified bot | 600 | 120, up to 60 per peer | IP limit only |

## Voice relay

Send both ends of a call to **one Core process**. Its [in-memory relay](src/voice.rs) has no shared state or persistent backlog. A restart drops queued packets. No public UDP listener is needed. Clients can try direct local UDP only after both agree, and still check in with Core during direct calls.

Every [voice exchange](https://github.com/elsewire/protocol/tree/v0.7.0#voice-calls) requires Identity authorization before Core drains the sender’s queue. Core derives the source mailbox from the same token. It sees packet sizes, timing and mailbox addresses. Clients authenticate the contents and enforce contact consent. Core does not check whether the destination is online or paired.

Each process accepts up to 512 inboxes of 16 packets each, with 1–1,400 bytes per packet. Delivery expires after two seconds for media and 35 seconds for control. Control has priority under pressure, based on the sender’s untrusted hint. Traffic to unused addresses can occupy slots. A full relay can return a one-second retry delay. Budget for about 25 exchanges per second per relayed endpoint, including a session check on each.

## Build and test

Check out [protocol v0.7.0](https://github.com/elsewire/protocol/tree/v0.7.0) alongside `server-core`. Use Rust 1.100.1 with Clippy, a C compiler and `protoc` 3.21.12.

```sh
cargo build --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --manifest-path runtime/Cargo.toml --features database -- -D warnings
```

[Gateway regressions](src/resilience.rs) cover stalled body reads, permit recovery and a blocked Messaging service. In a separate loopback test, 128 catch-up requests competed for capacity while a mock Messaging service waited. Core 0.9.0 admitted 96, returned a retry delay to 32 and served all 100 subsequent voice polls. Core 0.8.0 served none of those polls. Identity stayed responsive throughout.

## Configure Core

[Standalone](https://github.com/elsewire/standalone/tree/v0.9.0) provides development certificates, both services and a loopback gateway. To run Core separately, set these variables and run `cargo run --locked`.

| Variable | Purpose |
| --- | --- |
| `EW_IDENTITY_URL`, `EW_MESSAGING_URL` | HTTPS origins with hostnames matching the two server certificates |
| `EW_CA_FILE` | PEM trust roots for those servers |
| `EW_CERT_FILE`, `EW_KEY_FILE` | Client certificate chain and matching private key in PEM format |
| `EW_BIND` | HTTP listener, default `127.0.0.1:8080` |
| `EW_ADMIN_BIND` | Private HTTP admin listener, default `127.0.0.1:9090` |
| `EW_TRUST_PROXY` | Default `false`. Set `true` only behind an exclusive proxy that overwrites `X-Real-IP` |

Terminate public TLS at the proxy. Restrict its cleartext hop to Core. Expose only `/v1` and the intended `/bot/*` routes. Keep admin endpoints off the public network. `GET /healthz` checks the Core listener. Check both dependencies separately when requests return `unavailable`. Check certificate names, chains and time validity before retrying. Core refuses upstream redirects and uses the configured service CA only.

## Operations

[Upgrading from 0.8.0](https://github.com/elsewire/standalone/tree/v0.9.0#upgrade-to-090) requires a server switch and a separate gateway recreation for the new Caddy timeouts. The shared runtime sets `READ COMMITTED` on each Identity and Messaging connection before migrations. It leaves PostgreSQL host, database and role defaults unchanged.

For `/v1`, allow 320 KiB request bodies at the proxy for a 256 KiB chunk and its metadata. Core checks the 320 KiB limit before decoding and allows ten seconds to read the body, including uploads. Processing must finish within 19 seconds of starting the body read. A timeout returns `unavailable`. A write may already have reached a service, so reuse the original request ID when retrying operations that support one.

Up to 128 operations can run concurrently, including requests still reading their bodies. Both APIs share a limit of 96 in-flight calls to Messaging. If Messaging stalls, those calls alone cannot exhaust the gateway. Other work, including Identity calls and uploads, can still fill all 128 slots. Each upstream call has a nine-second deadline.

When capacity runs out, Core returns a one-second retry delay. A proxy can lose this response if the connection closes with unread data. For overload and early Bot API errors such as 401 or 404, Core spends up to 50 ms draining rejected bodies with a known length of 1–4,096 bytes. Larger and unknown-length bodies skip this step. This work runs outside the request slots and is limited to 64 drains per process.

Each Core process enforces the following per-IP limits for `/v1` in one-minute windows. Operations in the same row share a budget.

| Operation | Requests per minute |
| --- | ---: |
| Email code | 8 |
| Login, signup, auth finish and TOTP verification | 30 |
| Auth begin | 45 |
| Auth capabilities and security polls | 240 |
| Username lookup | 120 |
| Direct send, Secret Chat send, upload at offset zero, room creation, membership changes, posting and deletion | 120 |
| Subsequent upload chunks and downloads | 12,000 |
| Voice sends and polls | 12,000 |
| All other operations, including Secret Chat polls, room list and open | 1,800 |

A full table of 8,192 addresses blocks new addresses until the next window. Clients should respect the returned retry delay. Replicas have independent budgets.

The private `GET /metrics` endpoint counts requests entering the handler. `elsewire_requests_rejected_total` counts rate limits, including Core capacity limits and Identity attempt budgets. `elsewire_requests_unavailable_total` counts handler timeouts, upstream transport failures and explicit `unavailable` replies. Authentication denials such as `invalid_credentials` increment neither failure counter.

During a signup spike compare these counters with Identity challenge and signup outcomes. Check SMTP delivery and database health. Apply temporary edge throttles across replicas if needed. Avoid logging payloads, headers or mailbox data.

The [runtime crate](runtime/) supplies internal protobuf types, private mTLS serving and startup migrations to both service binaries. Issue client certificates for Core from a dedicated CA. Anyone with such a certificate can supply participant assertions. Rebuild all affected binaries when changing the internal schema.

Identity and Messaging each use up to 12 database connections. SQLx checks connections when they return to the pool. After at least 15 seconds idle, the pool checks them again before reuse. A connection interrupted between checks can return `unavailable`. Retry sends with the original request ID.

## Contributing

Open a focused pull request with the checks you ran. Include a regression test for any routing or rate limit change.

For vulnerabilities, use **Security → Report a vulnerability** on GitHub if available. Otherwise, request a private contact from the maintainers without disclosing details publicly.

## License

Elsewire is a project by **Zero HQ**. Code uses [AGPL-3.0-only](LICENSE). Documentation uses [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Elsewire branding is reserved.
