//! The per-connection v4 control driver: domain state
//! ([`domain`]), the drive loop and teardown ([`run`]) and the bounded
//! stream-open queue ([`outbound`]).

mod domain;
mod outbound;
mod run;

pub(crate) use run::drive_control_v4;

#[cfg(test)]
mod tests;
