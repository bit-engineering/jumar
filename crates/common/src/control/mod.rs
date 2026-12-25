//! Wire protocol v4 control channel (#91/#100).
//!
//! - [`proto`]: protobuf messages (hand-written prost structs; the
//!   `.proto` reference lives in `crates/common/proto/`).
//! - [`frame`]: wire framing — the 10-byte control header and the minimal
//!   data-frame prefix, plus the raw-bytes protobuf walker used for
//!   unknown-identity-content detection.
//! - [`machine`]: the sans-I/O per-connection state machine
//!   (`handle(Event) -> Vec<Action>`).
//! - [`arbitration`]: the server-side duplicate-owner coordinator
//!   (probe-first takeover, serialized per owner key).

pub mod arbitration;
pub mod frame;
pub mod machine;
pub mod proto;
