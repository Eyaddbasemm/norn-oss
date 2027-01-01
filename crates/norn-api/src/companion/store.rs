use std::collections::BTreeMap;

use norn_cell::HostStore;
use norn_cell::engine::SqlEngine;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::companion::push::{
    ActorPushStatus, PushRecordRestore, PushRelayPolicy, PushSubscriptionRecord,
    PushSubscriptionStore,
};
use crate::companion::webauthn::{
    ChallengeRestore, ChallengeStore, PasskeyPublicKey, PasskeyStatus, RegisteredPasskey,
    StepUpChallenge, origin_matches_rp_id, rp_id_is_valid,
};

pub const STORE_SCHEMA_VERSION: &str = "norn.companion.store/1";
const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;
const STORE_DOMAIN: &[u8] = b"norn.companion.store/1\0";

#[derive(Debug, Clone)]
pub struct CompanionPolicy {
    pub rp_id: String,
    pub expected_origin: String,
    pub push_relay_policy: PushRelayPolicy,
}

#[derive(Debug, Clone)]
pub struct CompanionStore {
    configured: bool,
    policy: Option<CompanionPolicy>,
    passkeys: BTreeMap<String, RegisteredPasskey>,
    challenges: ChallengeStore,
    push: PushSubscriptionStore,
    last_step_up_ms: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRefusal {
    Unconfigured,
    Io,
    Corrupt,
    TooLarge,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreEnvelope {
    schema_version: String,
    payload: StorePayload,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StorePayload {
    policy: Option<StoredPolicy>,
    passkeys: Vec<StoredPasskey>,
    pending_challenges: Vec<StoredChallenge>,
    consumed_challenges: Vec<StoredConsumed>,
    push_actors: Vec<StoredActor>,
    device_generations: Vec<StoredGeneration>,
    subscriptions: Vec<StoredSubscription>,
    last_step_up_ms: Vec<StoredStepUp>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPolicy {
    rp_id: String,
    expected_origin: String,
    push_relay: String,
    push_allowlist: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPasskey {
    credential_id: String,
    actor_id: String,
    rp_id: String,
    algorithm: i32,
    public_key_hex: String,
    sign_count: u32,
    revoked: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredChallenge {
    challenge_id: String,
    challenge: String,
    actor_id: String,
    proposal_digest: String,
    action_id: String,
    rp_id: String,
    expected_origin: String,
    issued_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredConsumed {
    challenge_id: String,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredActor {
    actor_id: String,
    epoch: u64,
    suspended: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGeneration {
    actor_id: String,
    device_id: String,
    generation: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSubscription {
    actor_id: String,
    device_id: String,
    endpoint: String,
    p256dh_hex: String,
    auth_hex: String,
    revocation_epoch: u64,
    device_generation: u64,
    registered_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredStepUp {
    actor_id: String,
    verified_at_ms: u64,
}

impl CompanionPolicy {
    pub fn new(
        rp_id: impl Into<String>,
        expected_origin: impl Into<String>,
        push_relay_policy: PushRelayPolicy,
    ) -> Result<Self, StoreRefusal> {
        let rp_id = rp_id.into();
        let expected_origin = expected_origin.into();
        if !rp_id_is_valid(&rp_id) || !origin_matches_rp_id(&expected_origin, &rp_id) {
            return Err(StoreRefusal::Unconfigured);
        }
        Ok(Self {
            rp_id,
            expected_origin,
            push_relay_policy,
        })
    }
}

impl CompanionStore {
    #[must_use]
    pub fn in_memory() -> Self {
        Self::empty(true)
    }

    #[must_use]
    pub fn unconfigured() -> Self {
        Self::empty(false)
    }

    fn empty(configured: bool) -> Self {
        Self {
            configured,
            policy: None,
            passkeys: BTreeMap::new(),
            challenges: ChallengeStore::new(),
            push: PushSubscriptionStore::new(PushRelayPolicy::Disabled),
            last_step_up_ms: BTreeMap::new(),
        }
    }

    pub fn load_from_store<E: SqlEngine>(store: &HostStore<E>) -> Result<Self, StoreRefusal> {
        let Some(envelope) = store
            .read_companion_envelope()
            .map_err(|_err| StoreRefusal::Io)?
        else {
            return Ok(Self::unconfigured());
        };
        if envelope.len() > MAX_STORE_BYTES {
            return Err(StoreRefusal::TooLarge);
        }
        Self::decode_envelope(envelope.as_bytes())
    }

    fn decode_envelope(bytes: &[u8]) -> Result<Self, StoreRefusal> {
        let envelope: StoreEnvelope =
            serde_json::from_slice(bytes).map_err(|_err| StoreRefusal::Corrupt)?;
        if envelope.schema_version != STORE_SCHEMA_VERSION {
            return Err(StoreRefusal::Corrupt);
        }
        let payload_bytes = norn_ir::canonical::canonical_json_exact_of(&envelope.payload)
            .map_err(|_err| StoreRefusal::Corrupt)?;
        let digest = checksum(&payload_bytes);
        if !crate::companion::constant_time_eq(digest.as_bytes(), envelope.sha256.as_bytes()) {
            return Err(StoreRefusal::Corrupt);
        }
        Self::from_payload(envelope.payload)
    }

    fn from_payload(payload: StorePayload) -> Result<Self, StoreRefusal> {
        let policy = match payload.policy {
            Some(stored) => Some(decode_policy(stored)?),
            None => None,
        };
        let passkeys = restore_passkeys(payload.passkeys, policy.as_ref())?;
        let pending = payload
            .pending_challenges
            .into_iter()
            .map(|stored| {
                StepUpChallenge::restore(ChallengeRestore {
                    challenge_id: stored.challenge_id,
                    challenge: stored.challenge,
                    actor_id: stored.actor_id,
                    proposal_digest: stored.proposal_digest,
                    action_id: stored.action_id,
                    rp_id: stored.rp_id,
                    expected_origin: stored.expected_origin,
                    issued_at_ms: stored.issued_at_ms,
                    expires_at_ms: stored.expires_at_ms,
                })
            })
            .collect();
        let consumed = payload
            .consumed_challenges
            .into_iter()
            .map(|stored| (stored.challenge_id, stored.expires_at_ms))
            .collect();
        let actors = payload
            .push_actors
            .into_iter()
            .map(|stored| {
                let status = if stored.suspended {
                    ActorPushStatus::Suspended {
                        epoch: stored.epoch,
                    }
                } else {
                    ActorPushStatus::Active {
                        epoch: stored.epoch,
                    }
                };
                (stored.actor_id, status)
            })
            .collect();
        let generations = payload
            .device_generations
            .into_iter()
            .map(|stored| (stored.actor_id, stored.device_id, stored.generation))
            .collect();
        let subscriptions = restore_subscriptions(payload.subscriptions)?;
        let mut last_step_up_ms = BTreeMap::new();
        for stored in payload.last_step_up_ms {
            if !crate::companion::is_valid_actor_id(&stored.actor_id)
                || last_step_up_ms
                    .insert(stored.actor_id, stored.verified_at_ms)
                    .is_some()
            {
                return Err(StoreRefusal::Corrupt);
            }
        }
        let push_policy = policy.as_ref().map_or(PushRelayPolicy::Disabled, |item| {
            item.push_relay_policy.clone()
        });
        Ok(Self {
            configured: policy.is_some(),
            policy,
            passkeys,
            challenges: ChallengeStore::restore(pending, consumed)
                .map_err(|_err| StoreRefusal::Corrupt)?,
            push: PushSubscriptionStore::restore(push_policy, actors, generations, subscriptions)
                .map_err(|_err| StoreRefusal::Corrupt)?,
            last_step_up_ms,
        })
    }

    #[must_use]
    pub fn configured(&self) -> bool {
        self.configured && self.policy.is_some()
    }

    #[must_use]
    pub fn policy(&self) -> Option<&CompanionPolicy> {
        self.policy.as_ref()
    }

    pub fn apply_policy(&mut self, policy: CompanionPolicy) -> Result<(), StoreRefusal> {
        self.push.set_policy(policy.push_relay_policy.clone());
        self.policy = Some(policy);
        self.configured = true;
        Ok(())
    }

    pub fn persist<E: SqlEngine>(&self, store: &HostStore<E>) -> Result<(), StoreRefusal> {
        if !self.configured() {
            return Err(StoreRefusal::Unconfigured);
        }
        let bytes = self.encode_envelope()?;
        store
            .write_companion_envelope(&bytes)
            .map_err(|_err| StoreRefusal::Io)
    }

    fn encode_envelope(&self) -> Result<String, StoreRefusal> {
        let payload = self.payload();
        let payload_bytes = norn_ir::canonical::canonical_json_exact_of(&payload)
            .map_err(|_err| StoreRefusal::Io)?;
        let envelope = StoreEnvelope {
            schema_version: STORE_SCHEMA_VERSION.to_owned(),
            payload,
            sha256: checksum(&payload_bytes),
        };
        let bytes = norn_ir::canonical::canonical_json_exact_of(&envelope)
            .map_err(|_err| StoreRefusal::Io)?;
        if bytes.len() > MAX_STORE_BYTES {
            return Err(StoreRefusal::TooLarge);
        }
        String::from_utf8(bytes).map_err(|_err| StoreRefusal::Io)
    }

    fn payload(&self) -> StorePayload {
        StorePayload {
            policy: self.policy.as_ref().map(encode_policy),
            passkeys: self
                .passkeys
                .values()
                .map(|passkey| StoredPasskey {
                    credential_id: passkey.credential_id().to_owned(),
                    actor_id: passkey.actor_id().to_owned(),
                    rp_id: passkey.rp_id().to_owned(),
                    algorithm: passkey.public_key().cose_algorithm(),
                    public_key_hex: crate::uploads::hex(&passkey.public_key().stored_bytes()),
                    sign_count: passkey.sign_count(),
                    revoked: passkey.status() == PasskeyStatus::Revoked,
                })
                .collect(),
            pending_challenges: self
                .challenges
                .pending_snapshot()
                .into_iter()
                .map(|challenge| StoredChallenge {
                    challenge_id: challenge.challenge_id().to_owned(),
                    challenge: challenge.challenge().to_owned(),
                    actor_id: challenge.actor_id().to_owned(),
                    proposal_digest: challenge.proposal_digest().to_owned(),
                    action_id: challenge.action_id().to_owned(),
                    rp_id: challenge.rp_id().to_owned(),
                    expected_origin: challenge.expected_origin().to_owned(),
                    issued_at_ms: challenge.issued_at_ms(),
                    expires_at_ms: challenge.expires_at_ms(),
                })
                .collect(),
            consumed_challenges: self
                .challenges
                .consumed_snapshot()
                .into_iter()
                .map(|(challenge_id, expires_at_ms)| StoredConsumed {
                    challenge_id,
                    expires_at_ms,
                })
                .collect(),
            push_actors: {
                let (actors, _, _) = self.push.snapshot();
                actors
                    .into_iter()
                    .map(|(actor_id, status)| StoredActor {
                        actor_id,
                        epoch: status.epoch(),
                        suspended: matches!(status, ActorPushStatus::Suspended { .. }),
                    })
                    .collect()
            },
            device_generations: {
                let (_, generations, _) = self.push.snapshot();
                generations
                    .into_iter()
                    .map(|(actor_id, device_id, generation)| StoredGeneration {
                        actor_id,
                        device_id,
                        generation,
                    })
                    .collect()
            },
            subscriptions: {
                let (_, _, subscriptions) = self.push.snapshot();
                subscriptions
                    .into_iter()
                    .map(|record| StoredSubscription {
                        actor_id: record.actor_id().to_owned(),
                        device_id: record.device_id().to_owned(),
                        endpoint: record.endpoint().to_owned(),
                        p256dh_hex: crate::uploads::hex(record.p256dh_sec1()),
                        auth_hex: crate::uploads::hex(record.auth_secret()),
                        revocation_epoch: record.revocation_epoch(),
                        device_generation: record.device_generation(),
                        registered_at_ms: record.registered_at_ms(),
                    })
                    .collect()
            },
            last_step_up_ms: self
                .last_step_up_ms
                .iter()
                .map(|(actor_id, verified_at_ms)| StoredStepUp {
                    actor_id: actor_id.clone(),
                    verified_at_ms: *verified_at_ms,
                })
                .collect(),
        }
    }

    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.encode_envelope().unwrap_or_default()
    }

    #[must_use]
    pub fn passkey(&self, credential_id: &str) -> Option<&RegisteredPasskey> {
        self.passkeys.get(credential_id)
    }

    pub fn passkey_mut(&mut self, credential_id: &str) -> Option<&mut RegisteredPasskey> {
        self.passkeys.get_mut(credential_id)
    }

    #[must_use]
    pub fn has_passkey(&self, credential_id: &str) -> bool {
        self.passkeys.contains_key(credential_id)
    }

    #[must_use]
    pub fn active_passkey_count(&self, actor_id: &str) -> usize {
        self.passkeys
            .values()
            .filter(|passkey| {
                passkey.actor_id() == actor_id && passkey.status() == PasskeyStatus::Active
            })
            .count()
    }

    #[must_use]
    pub fn passkey_count(&self, actor_id: &str) -> usize {
        self.passkeys
            .values()
            .filter(|passkey| passkey.actor_id() == actor_id)
            .count()
    }

    pub fn insert_passkey(&mut self, passkey: RegisteredPasskey) -> Result<(), StoreRefusal> {
        if self.passkeys.contains_key(passkey.credential_id()) {
            return Err(StoreRefusal::Corrupt);
        }
        let _replaced = self
            .passkeys
            .insert(passkey.credential_id().to_owned(), passkey);
        Ok(())
    }

    pub fn challenges_mut(&mut self) -> &mut ChallengeStore {
        &mut self.challenges
    }

    #[must_use]
    pub fn challenges(&self) -> &ChallengeStore {
        &self.challenges
    }

    pub fn record_step_up(&mut self, actor_id: &str, now_ms: u64) {
        let _replaced = self.last_step_up_ms.insert(actor_id.to_owned(), now_ms);
    }

    #[must_use]
    pub fn recent_step_up(&self, actor_id: &str, now_ms: u64, ttl_ms: u64) -> bool {
        self.last_step_up_ms.get(actor_id).is_some_and(|verified| {
            now_ms >= *verified && now_ms.saturating_sub(*verified) <= ttl_ms
        })
    }

    pub fn verify_assertion(
        &mut self,
        authenticated_actor_id: &str,
        expected_proposal_digest: &str,
        expected_action_id: &str,
        credential_id: &str,
        assertion: &crate::companion::webauthn::WebAuthnAssertion,
        now_ms: u64,
    ) -> Result<
        crate::companion::webauthn::VerifiedStepUpApproval,
        crate::companion::webauthn::StepUpRefusal,
    > {
        let Some(credential) = self.passkeys.get_mut(credential_id) else {
            return Err(crate::companion::webauthn::StepUpRefusal::CredentialMismatch);
        };
        self.challenges.verify_assertion(
            authenticated_actor_id,
            expected_proposal_digest,
            expected_action_id,
            credential,
            assertion,
            now_ms,
        )
    }

    pub fn push_mut(&mut self) -> &mut PushSubscriptionStore {
        &mut self.push
    }

    #[must_use]
    pub const fn push(&self) -> &PushSubscriptionStore {
        &self.push
    }
}

fn restore_passkeys(
    stored: Vec<StoredPasskey>,
    policy: Option<&CompanionPolicy>,
) -> Result<BTreeMap<String, RegisteredPasskey>, StoreRefusal> {
    let mut passkeys = BTreeMap::new();
    for item in stored {
        let key_bytes = decode_hex(&item.public_key_hex).ok_or(StoreRefusal::Corrupt)?;
        let public_key = PasskeyPublicKey::from_stored(item.algorithm, &key_bytes)
            .map_err(|_err| StoreRefusal::Corrupt)?;
        if let Some(policy) = policy
            && item.rp_id != policy.rp_id
        {
            return Err(StoreRefusal::Corrupt);
        }
        let status = if item.revoked {
            PasskeyStatus::Revoked
        } else {
            PasskeyStatus::Active
        };
        let passkey = RegisteredPasskey::restore(
            item.credential_id.clone(),
            item.actor_id,
            item.rp_id,
            public_key,
            item.sign_count,
            status,
        )
        .map_err(|_err| StoreRefusal::Corrupt)?;
        if passkeys.insert(item.credential_id, passkey).is_some() {
            return Err(StoreRefusal::Corrupt);
        }
    }
    Ok(passkeys)
}

fn restore_subscriptions(
    stored: Vec<StoredSubscription>,
) -> Result<Vec<PushSubscriptionRecord>, StoreRefusal> {
    let mut subscriptions = Vec::new();
    for item in stored {
        let p256dh = decode_hex_array::<65>(&item.p256dh_hex).ok_or(StoreRefusal::Corrupt)?;
        let auth = decode_hex_array::<16>(&item.auth_hex).ok_or(StoreRefusal::Corrupt)?;
        subscriptions.push(
            PushSubscriptionRecord::restore(PushRecordRestore {
                actor_id: item.actor_id,
                device_id: item.device_id,
                endpoint: item.endpoint,
                p256dh_sec1: p256dh,
                auth_secret: auth,
                revocation_epoch: item.revocation_epoch,
                device_generation: item.device_generation,
                registered_at_ms: item.registered_at_ms,
            })
            .map_err(|_err| StoreRefusal::Corrupt)?,
        );
    }
    Ok(subscriptions)
}

fn decode_policy(stored: StoredPolicy) -> Result<CompanionPolicy, StoreRefusal> {
    let push_relay_policy = match stored.push_relay.as_str() {
        "disabled" if stored.push_allowlist.is_empty() => PushRelayPolicy::Disabled,
        "allow_public_https" if stored.push_allowlist.is_empty() => {
            PushRelayPolicy::AllowPublicHttps
        }
        "allowlisted" if !stored.push_allowlist.is_empty() => {
            PushRelayPolicy::AllowlistedHosts(stored.push_allowlist.into_iter().collect())
        }
        _ => return Err(StoreRefusal::Corrupt),
    };
    CompanionPolicy::new(stored.rp_id, stored.expected_origin, push_relay_policy)
        .map_err(|_err| StoreRefusal::Corrupt)
}

fn encode_policy(policy: &CompanionPolicy) -> StoredPolicy {
    match &policy.push_relay_policy {
        PushRelayPolicy::Disabled => StoredPolicy {
            rp_id: policy.rp_id.clone(),
            expected_origin: policy.expected_origin.clone(),
            push_relay: "disabled".to_owned(),
            push_allowlist: Vec::new(),
        },
        PushRelayPolicy::AllowPublicHttps => StoredPolicy {
            rp_id: policy.rp_id.clone(),
            expected_origin: policy.expected_origin.clone(),
            push_relay: "allow_public_https".to_owned(),
            push_allowlist: Vec::new(),
        },
        PushRelayPolicy::AllowlistedHosts(hosts) => StoredPolicy {
            rp_id: policy.rp_id.clone(),
            expected_origin: policy.expected_origin.clone(),
            push_relay: "allowlisted".to_owned(),
            push_allowlist: hosts.iter().cloned().collect(),
        },
    }
}

fn checksum(payload_bytes: &[u8]) -> String {
    let digest = Sha256::new()
        .chain_update(STORE_DOMAIN)
        .chain_update(payload_bytes)
        .finalize();
    crate::uploads::hex(digest.as_slice())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(value.len().checked_div(2).unwrap_or(0));
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let hi = hex_nibble(*bytes.get(index)?)?;
        let lo = hex_nibble(*bytes.get(index.saturating_add(1))?)?;
        out.push((hi << 4) | lo);
        index = index.saturating_add(2);
    }
    Some(out)
}

fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    decode_hex(value)?.try_into().ok()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
