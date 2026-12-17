//! Private bot RPCs. The action discriminates owner sessions from bot credentials.
//! Only Identity receives credential bytes. Messaging trusts Core's verified profiles.
use elsewire_protocol as api;
use prost::Message;

pub const MAX_ID: u64 = (1 << 53) - 1;
pub const PATH: &str = "/internal/bot";

#[derive(Clone, PartialEq, Message)]
pub struct IdentityRequest {
    #[prost(bytes, tag = "1")]
    pub token: Vec<u8>,
    #[prost(
        oneof = "identity_request::Action",
        tags = "2, 3, 4, 5, 6, 7, 8, 9, 10"
    )]
    pub action: Option<identity_request::Action>,
}

pub mod identity_request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Action {
        #[prost(message, tag = "2")]
        Create(super::Create),
        #[prost(uint64, tag = "3")]
        Rotate(u64),
        #[prost(uint64, tag = "4")]
        Revoke(u64),
        /// Zero for self, otherwise resolve an ordinary account for a direct reply.
        #[prost(uint64, tag = "5")]
        Verify(u64),
        #[prost(string, tag = "6")]
        SetName(String),
        #[prost(string, tag = "7")]
        SetDescription(String),
        #[prost(string, tag = "8")]
        SetShortDescription(String),
        #[prost(message, tag = "9")]
        SetCommands(super::Commands),
        /// Only this action may load the command list. Require true.
        #[prost(bool, tag = "10")]
        GetCommands(bool),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Create {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Commands {
    #[prost(message, repeated, tag = "1")]
    pub commands: Vec<Command>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Command {
    #[prost(string, tag = "1")]
    pub command: String,
    #[prost(string, tag = "2")]
    pub description: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct IdentityReply {
    #[prost(message, optional, tag = "1")]
    pub bot: Option<api::Profile>,
    /// Returned only for successful creation and rotation.
    #[prost(bytes, tag = "2")]
    pub token: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub peer: Option<api::Profile>,
    #[prost(string, tag = "4")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub description: String,
    #[prost(string, tag = "6")]
    pub short_description: String,
    #[prost(message, repeated, tag = "7")]
    pub commands: Vec<Command>,
    #[prost(message, optional, tag = "8")]
    pub error: Option<api::Failure>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessagingRequest {
    #[prost(message, optional, tag = "1")]
    pub bot: Option<api::Profile>,
    #[prost(message, optional, tag = "2")]
    pub peer: Option<api::Profile>,
    #[prost(oneof = "messaging_request::Action", tags = "3, 4")]
    pub action: Option<messaging_request::Action>,
}

pub mod messaging_request {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Action {
        #[prost(message, tag = "3")]
        Poll(super::Poll),
        #[prost(message, tag = "4")]
        Send(elsewire_protocol::Send),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Poll {
    /// Confirm only existing updates strictly below this ID. Zero leaves the cursor alone.
    #[prost(uint64, tag = "1")]
    pub offset: u64,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessagingReply {
    #[prost(message, repeated, tag = "1")]
    pub updates: Vec<api::Event>,
    #[prost(message, optional, tag = "2")]
    pub sent: Option<api::Message>,
    #[prost(message, optional, tag = "3")]
    pub error: Option<api::Failure>,
}
