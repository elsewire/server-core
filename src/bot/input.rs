//! Strict JSON boundary. Decode directly into the method's schema so duplicate
//! fields cannot be collapsed before validation.
use super::{Error, Fault, Result};
use axum::http::{HeaderMap, header};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, de};
use server_runtime::bot::{Command, Commands, Create, MAX_ID, Poll, identity_request::Action};
use std::time::Duration;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Method {
    CreateBot,
    RotateBotToken,
    RevokeBotToken,
    GetMe,
    GetUpdates,
    SendMessage,
    SetMyName,
    GetMyName,
    SetMyDescription,
    GetMyDescription,
    SetMyShortDescription,
    GetMyShortDescription,
    SetMyCommands,
    GetMyCommands,
    DeleteMyCommands,
}

pub(super) enum Operation {
    Issue(Action),
    Confirm(Action),
    Read(Field),
    Poll(Poll, Duration),
    Send {
        peer: u64,
        text: String,
        request_id: Vec<u8>,
    },
}

pub(super) enum Field {
    Me,
    Name,
    Description,
    ShortDescription,
    Commands,
}

pub(super) enum Budget {
    Admin,
    Send,
    Read,
}

impl Method {
    pub(super) fn parse(path: &str) -> Result<Self> {
        let path = path.strip_prefix("/bot/").ok_or(Error::UnknownMethod)?;
        Self::deserialize(de::value::StrDeserializer::<de::value::Error>::new(path))
            .map_err(|_| Error::UnknownMethod)
    }

    pub(super) fn budget(self) -> Budget {
        use Method::*;
        match self {
            CreateBot
            | RotateBotToken
            | RevokeBotToken
            | SetMyName
            | SetMyDescription
            | SetMyShortDescription
            | SetMyCommands
            | DeleteMyCommands => Budget::Admin,
            SendMessage => Budget::Send,
            GetMe
            | GetUpdates
            | GetMyName
            | GetMyDescription
            | GetMyShortDescription
            | GetMyCommands => Budget::Read,
        }
    }

    pub(super) fn token(self, headers: &HeaderMap) -> Result<[u8; 32]> {
        // Proxies must also reject duplicate credentials before folding headers.
        if headers
            .keys()
            .any(|key| headers.get_all(key).iter().nth(1).is_some())
        {
            return Err(Fault::Invalid.into());
        }
        let (_, value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .ok_or(Fault::Unauthenticated)?;
        let payload = match self {
            Self::CreateBot | Self::RotateBotToken | Self::RevokeBotToken => value,
            _ => value.strip_prefix("ewbot_").ok_or(Fault::Unauthenticated)?,
        };
        let mut token = [0; 32];
        if payload.len() != 43 || URL_SAFE_NO_PAD.decode_slice(payload, &mut token) != Ok(32) {
            return Err(Fault::Unauthenticated.into());
        }
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::ContentType)?;
        let mut parts = content_type.split(';').map(str::trim);
        let json = parts
            .next()
            .is_some_and(|part| part.eq_ignore_ascii_case("application/json"));
        let charset = parts.next().is_none_or(|part| {
            part.split_once('=').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("charset")
                    && ["utf-8", "\"utf-8\""]
                        .iter()
                        .any(|s| value.trim().eq_ignore_ascii_case(s))
            })
        });
        if !json
            || !charset
            || parts.next().is_some()
            || headers.contains_key(header::CONTENT_ENCODING)
        {
            return Err(Error::ContentType);
        }
        Ok(token)
    }

    pub(super) fn decode(self, body: &[u8]) -> Result<Operation> {
        use Method::*;
        use Operation::{Confirm, Issue, Read};
        let empty = || decode::<Empty>(body);
        Ok(match self {
            CreateBot => {
                let NewBot { username, name } = decode(body)?;
                Issue(Action::Create(Create { username, name }))
            }
            RotateBotToken => Issue(Action::Rotate(id(decode::<Target>(body)?.bot_id)?)),
            RevokeBotToken => Confirm(Action::Revoke(id(decode::<Target>(body)?.bot_id)?)),
            SetMyName => Confirm(Action::SetName(decode::<Name>(body)?.name)),
            SetMyDescription => Confirm(Action::SetDescription(
                decode::<Description>(body)?.description,
            )),
            SetMyShortDescription => Confirm(Action::SetShortDescription(
                decode::<ShortDescription>(body)?.short_description,
            )),
            SetMyCommands => {
                let SetCommands { commands } = decode(body)?;
                if commands.len() > 100 {
                    return Err(Fault::Invalid.into());
                }
                let commands = commands
                    .into_iter()
                    .map(|Object(c)| Command {
                        command: c.command,
                        description: c.description,
                    })
                    .collect();
                Confirm(Action::SetCommands(Commands { commands }))
            }
            DeleteMyCommands => {
                empty()?;
                Confirm(Action::SetCommands(Commands::default()))
            }
            GetMe | GetMyName | GetMyDescription | GetMyShortDescription | GetMyCommands => {
                empty()?;
                Read(match self {
                    GetMe => Field::Me,
                    GetMyName => Field::Name,
                    GetMyDescription => Field::Description,
                    GetMyShortDescription => Field::ShortDescription,
                    GetMyCommands => Field::Commands,
                    _ => unreachable!(),
                })
            }
            GetUpdates => {
                let Updates {
                    offset,
                    limit,
                    timeout,
                    allowed_updates,
                } = decode(body)?;
                if offset > MAX_ID
                    || !(1..=100).contains(&limit)
                    || timeout > 5
                    || !(allowed_updates.is_empty() || allowed_updates == ["message"])
                {
                    return Err(Fault::Invalid.into());
                }
                Operation::Poll(Poll { offset, limit }, Duration::from_secs(timeout))
            }
            SendMessage => {
                let Send {
                    chat_id,
                    text,
                    request_id,
                } = decode(body)?;
                if text.trim().is_empty() || text.len() > 4096 || text.contains('\0') {
                    return Err(Fault::Invalid.into());
                }
                let mut bytes = [0; 16];
                if let Some(key) = request_id {
                    if key.len() != 32 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(Fault::Invalid.into());
                    }
                    for (i, byte) in bytes.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&key[i * 2..i * 2 + 2], 16)
                            .map_err(|_| Fault::Invalid)?;
                    }
                } else {
                    getrandom::fill(&mut bytes).map_err(|_| Fault::Unavailable)?;
                }
                Operation::Send {
                    peer: id(chat_id)?,
                    text,
                    request_id: bytes.into(),
                }
            }
        })
    }
}

fn id(value: u64) -> Result<u64> {
    (1..=MAX_ID)
        .contains(&value)
        .then_some(value)
        .ok_or(Fault::Invalid.into())
}

fn decode<T: de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice::<Object<T>>(body)
        .map(|Object(value)| value)
        .map_err(|_| Fault::Invalid.into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewBot {
    username: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    bot_id: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShortDescription {
    short_description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetCommands {
    commands: Vec<Object<CommandInput>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandInput {
    command: String,
    description: String,
}

// Serde accepts positional arrays for structs. Require objects, even inside command lists.
struct Object<T>(T);
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Visitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Visitor(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Updates {
    #[serde(default)]
    offset: u64,
    #[serde(default = "page_size")]
    limit: u32,
    #[serde(default)]
    timeout: u64,
    #[serde(default)]
    allowed_updates: Vec<String>,
}

fn page_size() -> u32 {
    100
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Send {
    chat_id: u64,
    text: String,
    #[serde(default, deserialize_with = "request_key")]
    request_id: Option<String>,
}

// An omitted key requests generation. Explicit null must not disable deduplication.
fn request_key<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
