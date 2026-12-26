//! The form of a sealed payload (see `crate::sealed`, where payloads are
//! sealed and opened): what the log stores in place of a payload once it
//! seals. Parsed by the offline verifier too, which never opens one.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::bundle::to_hex;
use crate::{Event, AGENT_KEY_EVENT};

/// Keys are per UTC day of an event's `ingest_time`.
pub const DAY: u64 = 86_400;
const DOMAIN_KEY_ID: &[u8] = b"MNZ-1996/sealed-key/v1\0";
/// The tenant and host of the log's own events (`store::LEDGER_ID`).
const LEDGER: &str = "@ledger";

/// A sealed payload, as the log stores it (JSON).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// the format: 1
    pub sealed: u64,
    /// the key's id (hex): its tenant, host and day
    pub key: String,
    /// the agent key's epoch, if the event was signed (the admission rules
    /// need it after the key is erased)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// hex
    pub nonce: String,
    /// base64: the ciphertext and tag of the payload and signature
    pub text: String,
}

/// The envelope in a stored payload.
pub fn envelope(payload: &str) -> Result<Envelope, String> {
    let e: Envelope =
        serde_json::from_str(payload).map_err(|e| format!("not a sealed payload: {e}"))?;
    if e.sealed != 1 {
        return Err(format!("sealed payload format {} is not known", e.sealed));
    }
    if !is_key_id(&e.key) {
        return Err("sealed payload: a key id is 32 hex digits".into());
    }
    Ok(e)
}

pub(crate) fn is_key_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The id of the key for `tenant`, `host` and `day` (days since 1970).
pub fn key_id(tenant: &str, host: &str, day: u64) -> String {
    let mut h = Sha3_256::new();
    h.update(DOMAIN_KEY_ID);
    for part in [tenant, host] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.update(day.to_be_bytes());
    to_hex(&h.finalize()[..16])
}

/// Is `e` of a kind a log seals? All but the log's own events and agents'
/// key announcements, which the log must read.
pub fn sealable(e: &Event) -> bool {
    e.tenant_id != LEDGER && e.event_type != AGENT_KEY_EVENT
}

/// The envelope of `e`, an event as a log that seals stores it, if it is
/// one of its own: an event of a kind that is sealed, naming the key of
/// its own tenant, host and day.
pub fn of_event(e: &Event) -> Result<Envelope, String> {
    if !sealable(e) {
        return Err(format!(
            "a {} event of {} is never sealed",
            e.event_type, e.tenant_id
        ));
    }
    let env = envelope(&e.payload)?;
    if env.key != key_id(&e.tenant_id, &e.host_id, e.ingest_time / DAY) {
        return Err(
            "sealed with a key that is not its own (its tenant's and host's, for its day)".into(),
        );
    }
    Ok(env)
}

#[cfg(all(test, feature = "tools"))]
mod tests {
    #[test]
    fn the_log_is_named_as_the_store_names_it() {
        assert_eq!(super::LEDGER, crate::store::LEDGER_ID);
    }
}
