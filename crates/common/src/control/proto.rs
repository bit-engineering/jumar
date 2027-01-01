//! Protobuf messages of the wire v4 control channel (PROTOCOL.md §3.5/§3.6;
//! the StreamOpenV4 data frame is specified in §6).
//!
//! Hand-written prost structs — `crates/common/proto/jumar.control.v4.proto`
//! is the reference; there is no protoc at build time. Field numbers are
//! never reused. prost discards unknown fields on decode, which is what
//! makes Tier-1 additive evolution work — and what the identity-rule check
//! in [`super::frame::reencode_len_differs`] relies on.

use prost::Message as _;

use crate::RouteKey;

/// Message type IDs (PROTOCOL.md §3.5). Gaps are deliberate, for future
/// insertions. Unknown IDs are skipped via the frame's length prefix.
pub mod msg_type {
    pub const HELLO: u8 = 0x01;
    pub const HELLO_ACK: u8 = 0x02;
    pub const PING: u8 = 0x10;
    pub const PONG: u8 = 0x11;
    pub const ROUTE_SNAPSHOT: u8 = 0x20;
    pub const SNAPSHOT_ACK: u8 = 0x21;
    pub const RESULT: u8 = 0x7F;
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Hello {
    #[prost(uint64, tag = "1")]
    pub capabilities: u64,
    #[prost(string, tag = "2")]
    pub client_id: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HelloAck {
    #[prost(uint64, tag = "1")]
    pub capabilities: u64,
    #[prost(uint32, tag = "2")]
    pub wait_hint_secs: u32,
}

/// Payload of both Ping and Pong.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Liveness {
    #[prost(uint64, tag = "1")]
    pub nonce: u64,
}

/// Wrapper: a future payload (alpn = 2) attaches HERE, outside Identity.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Route {
    #[prost(message, optional, tag = "1")]
    pub identity: Option<Identity>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Identity {
    /// SNI name; empty = port-only route.
    #[prost(string, tag = "1")]
    pub listen_match: String,
    /// Mandatory.
    #[prost(uint32, tag = "2")]
    pub listen_port: u32,
}

/// Full desired state, idempotent (PROTOCOL.md §4.2: desired-state snapshots).
#[derive(Clone, PartialEq, prost::Message)]
pub struct RouteSnapshot {
    #[prost(message, repeated, tag = "1")]
    pub routes: Vec<Route>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Rejected {
    #[prost(message, optional, tag = "1")]
    pub identity: Option<Route>,
    #[prost(enumeration = "ErrorCode", tag = "2")]
    pub code: i32,
    /// Precise reason, e.g. "not_authorized", "no_listener" — keeps the
    /// granularity the v3 header strings had.
    #[prost(string, tag = "3")]
    pub detail: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SnapshotAck {
    #[prost(message, repeated, tag = "1")]
    pub accepted: Vec<Route>,
    #[prost(message, repeated, tag = "2")]
    pub rejected: Vec<Rejected>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, prost::Enumeration)]
#[repr(i32)]
pub enum ErrorCode {
    Ok = 0,
    GrantMissing = 1,
    IdentityUnsupported = 2,
    OwnerConflict = 3,
    Superseded = 4,
    SeqExhausted = 5,
    /// Added with the A1 handshake split (PROTOCOL.md §3.1): the label moved
    /// into Hello, so its validation moved post-upgrade.
    LabelInvalid = 6,
    /// Legacy wire value retained for compatibility: registration is
    /// infallible by design (the per-principal control-connection cap
    /// always binds before any per-owner cap could), so no production
    /// path emits this.
    OwnerCapExceeded = 7,
    /// Per-snapshot route cap (renamed from the handshake-era knob).
    RouteLimit = 8,
    /// the route's port is a control_only listener — such routes
    /// can never serve visitors (dispatch closes them as
    /// misconfiguration), so they are rejected at snapshot validation
    /// instead of being acked as accepted.
    PortNotRoutable = 9,
}

impl ErrorCode {
    /// Map a raw wire value; unknown values (a newer peer) → None. Callers
    /// log the raw value and treat the message as a generic error.
    pub fn from_raw(v: i32) -> Option<ErrorCode> {
        Some(match v {
            0 => ErrorCode::Ok,
            1 => ErrorCode::GrantMissing,
            2 => ErrorCode::IdentityUnsupported,
            3 => ErrorCode::OwnerConflict,
            4 => ErrorCode::Superseded,
            5 => ErrorCode::SeqExhausted,
            6 => ErrorCode::LabelInvalid,
            7 => ErrorCode::OwnerCapExceeded,
            8 => ErrorCode::RouteLimit,
            9 => ErrorCode::PortNotRoutable,
            _ => return None,
        })
    }
}

/// Named `ResultMsg` in Rust to avoid colliding with `std::result::Result`;
/// `message Result` on the wire.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ResultMsg {
    /// Seq of the answered message; 0 = unsolicited (SEQ_EXHAUSTED farewell).
    #[prost(uint32, tag = "1")]
    pub in_reply_to: u32,
    #[prost(enumeration = "ErrorCode", tag = "2")]
    pub code: i32,
    #[prost(string, tag = "3")]
    pub detail: String,
}

/// Data-plane frame: the first frame on every visitor stream, framed as
/// u32 LE length + payload. Successor of the v3 JSON StreamOpenV3.
/// Carries only edge-side facts — backend addresses never leave the client.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamOpenV4 {
    /// Edge port; route key part + PROXY destination port.
    #[prost(uint32, tag = "1")]
    pub port: u32,
    /// SNI name; absent for port-only (passthrough) routes.
    #[prost(string, optional, tag = "2")]
    pub hostname: Option<String>,
    /// Visitor address as observed by the edge (server-authoritative).
    #[prost(string, tag = "3")]
    pub peer: String,
    /// Whether the edge terminated the visitor's TLS.
    #[prost(bool, tag = "4")]
    pub tls_terminated: bool,
}

impl Identity {
    pub fn from_key(key: &RouteKey) -> Identity {
        Identity {
            listen_match: key.hostname.clone().unwrap_or_default(),
            listen_port: key.port as u32,
        }
    }

    /// Convert to a route key. `Err(detail)` when the identity cannot name
    /// a route — the caller rejects that route with IDENTITY_UNSUPPORTED.
    pub fn to_key(&self) -> Result<RouteKey, &'static str> {
        if self.listen_port == 0 || self.listen_port > u16::MAX as u32 {
            return Err("invalid_port");
        }
        let hostname = if self.listen_match.is_empty() {
            None
        } else {
            Some(self.listen_match.clone())
        };
        // Normalized defensively — the client already sends canonical keys.
        Ok(RouteKey {
            port: self.listen_port as u16,
            hostname,
        }
        .normalized())
    }
}

impl Route {
    pub fn from_key(key: &RouteKey) -> Route {
        Route {
            identity: Some(Identity::from_key(key)),
        }
    }
}

/// A decoded control-channel message.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Hello(Hello),
    HelloAck(HelloAck),
    Ping(Liveness),
    Pong(Liveness),
    RouteSnapshot(RouteSnapshot),
    SnapshotAck(SnapshotAck),
    Result(ResultMsg),
}

impl Message {
    pub fn type_id(&self) -> u8 {
        match self {
            Message::Hello(_) => msg_type::HELLO,
            Message::HelloAck(_) => msg_type::HELLO_ACK,
            Message::Ping(_) => msg_type::PING,
            Message::Pong(_) => msg_type::PONG,
            Message::RouteSnapshot(_) => msg_type::ROUTE_SNAPSHOT,
            Message::SnapshotAck(_) => msg_type::SNAPSHOT_ACK,
            Message::Result(_) => msg_type::RESULT,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Message::Hello(m) => m.encode_to_vec(),
            Message::HelloAck(m) => m.encode_to_vec(),
            Message::Ping(m) => m.encode_to_vec(),
            Message::Pong(m) => m.encode_to_vec(),
            Message::RouteSnapshot(m) => m.encode_to_vec(),
            Message::SnapshotAck(m) => m.encode_to_vec(),
            Message::Result(m) => m.encode_to_vec(),
        }
    }
}

/// Decode a payload by message type id. `Ok(None)` = unknown type id — the
/// caller skips the frame (the length prefix makes skipping safe) and counts
/// it. `Err` = malformed payload of a known type → protocol-error close.
pub fn decode_message(type_id: u8, payload: &[u8]) -> Result<Option<Message>, prost::DecodeError> {
    Ok(Some(match type_id {
        msg_type::HELLO => Message::Hello(Hello::decode(payload)?),
        msg_type::HELLO_ACK => Message::HelloAck(HelloAck::decode(payload)?),
        msg_type::PING => Message::Ping(Liveness::decode(payload)?),
        msg_type::PONG => Message::Pong(Liveness::decode(payload)?),
        msg_type::ROUTE_SNAPSHOT => Message::RouteSnapshot(RouteSnapshot::decode(payload)?),
        msg_type::SNAPSHOT_ACK => Message::SnapshotAck(SnapshotAck::decode(payload)?),
        msg_type::RESULT => Message::Result(ResultMsg::decode(payload)?),
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_raw_roundtrip_and_unknown() {
        // through PortNotRoutable = 9 — the newest variant must not
        // be left out of the roundtrip again.
        for v in 0..=9 {
            let c = ErrorCode::from_raw(v).unwrap();
            assert_eq!(c as i32, v);
        }
        assert_eq!(ErrorCode::from_raw(99), None);
        assert_eq!(ErrorCode::from_raw(-1), None);
    }

    #[test]
    fn identity_key_roundtrip() {
        let key = RouteKey {
            port: 443,
            hostname: Some("ToolB.Example.COM".into()),
        };
        let id = Identity::from_key(&key);
        // to_key normalizes defensively.
        assert_eq!(
            id.to_key().unwrap(),
            RouteKey {
                port: 443,
                hostname: Some("toolb.example.com".into())
            }
        );
        let port_only = Identity {
            listen_match: String::new(),
            listen_port: 25,
        };
        assert_eq!(
            port_only.to_key().unwrap(),
            RouteKey {
                port: 25,
                hostname: None
            }
        );
        assert_eq!(
            Identity {
                listen_match: "a.example.com".into(),
                listen_port: 0
            }
            .to_key(),
            Err("invalid_port")
        );
        assert_eq!(
            Identity {
                listen_match: "a.example.com".into(),
                listen_port: 70000
            }
            .to_key(),
            Err("invalid_port")
        );
    }

    #[test]
    fn message_type_ids_match_spec() {
        assert_eq!(Message::Hello(Hello::default()).type_id(), 0x01);
        assert_eq!(Message::HelloAck(HelloAck::default()).type_id(), 0x02);
        assert_eq!(Message::Ping(Liveness::default()).type_id(), 0x10);
        assert_eq!(Message::Pong(Liveness::default()).type_id(), 0x11);
        assert_eq!(
            Message::RouteSnapshot(RouteSnapshot::default()).type_id(),
            0x20
        );
        assert_eq!(Message::SnapshotAck(SnapshotAck::default()).type_id(), 0x21);
        assert_eq!(Message::Result(ResultMsg::default()).type_id(), 0x7F);
    }

    #[test]
    fn decode_unknown_type_is_none_not_error() {
        assert_eq!(decode_message(0x99, b"\x01\x02").unwrap(), None);
    }

    #[test]
    fn decode_malformed_known_type_errors() {
        // 0xFF start byte: invalid field key for a Hello payload.
        assert!(decode_message(msg_type::HELLO, &[0xFF]).is_err());
    }

    #[test]
    fn unknown_fields_are_ignored_on_decode() {
        // Hello with an extra unknown field 99 (varint 1): decodes fine.
        let mut buf = Hello {
            capabilities: 0,
            client_id: "stack-a".into(),
        }
        .encode_to_vec();
        buf.push(0x98); // field 99, wire type 0 (varint): key = (99<<3)|0 = 792 = 0x318 → varint 0x98 0x06
        buf.push(0x06);
        buf.push(0x01);
        let decoded = Hello::decode(buf.as_slice()).unwrap();
        assert_eq!(decoded.client_id, "stack-a");
    }
}
