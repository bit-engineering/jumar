//! Shared helpers for the machine unit tests (#244): the role-independent
//! ones (manual clock, config, message builders, raw-payload walker
//! helpers) live here. The role-dependent ones — `frame`/`sends`/`closes`
//! over the role's Event/Action enums and `server_ready` — live in each
//! role's `tests` module, because ClientEvent/ServerEvent and
//! ClientAction/ServerAction are distinct types since the role split.

use std::time::Instant;

use crate::control::proto::{Hello, HelloAck, Message};
use crate::RouteKey;

use super::Config;

pub(crate) fn t0() -> Instant {
    Instant::now()
}

pub(crate) fn cfg() -> Config {
    Config::default()
}

pub(crate) fn hello(client_id: &str) -> Message {
    Message::Hello(Hello {
        capabilities: 0,
        client_id: client_id.into(),
    })
}

pub(crate) fn hello_ack(wait_hint_secs: u32) -> Message {
    Message::HelloAck(HelloAck {
        capabilities: 0,
        wait_hint_secs,
    })
}

pub(crate) fn key(host: &str, port: u16) -> RouteKey {
    RouteKey {
        port,
        hostname: if host.is_empty() {
            None
        } else {
            Some(host.into())
        },
    }
}

pub(crate) fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
    out
}

pub(crate) fn ld_field(field: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = varint(((field as u64) << 3) | 2);
    out.extend_from_slice(&varint(bytes.len() as u64));
    out.extend_from_slice(bytes);
    out
}

pub(crate) fn snapshot_payload(routes: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for r in routes {
        out.extend_from_slice(&ld_field(1, &r));
    }
    out
}
