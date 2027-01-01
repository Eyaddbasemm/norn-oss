use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::StatusCode;
use norn_kernel::authz::ActorKind;
use serde::{Deserialize, Serialize};

use crate::companion::push::{
    MAX_PASSKEYS_PER_ACTOR, PushRefusal, PushSubscriptionRegistration, is_valid_device_id,
};
use crate::companion::store::{CompanionStore, StoreRefusal};
use crate::companion::webauthn::{
    DEFAULT_CHALLENGE_TTL_MS, PasskeyPublicKey, PasskeyStatus, RegisteredPasskey,
    StepUpChallengeRequest, StepUpRefusal, WEBAUTHN_CREATE_ACTION, WebAuthnAssertion,
    is_valid_credential_id,
};
use crate::policy::LocalActor;
use crate::refusal::Refusal;
use crate::runtime::{HttpResponse, percent_decode_path};

pub const PASSKEYS_PATH: &str = "/v1/companion/passkeys";
pub const CHALLENGES_PATH: &str = "/v1/companion/step-up/challenges";
pub const VERIFY_PATH: &str = "/v1/companion/step-up/verify";
pub const PUSH_PATH: &str = "/v1/companion/push/subscriptions";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyRegisterRequest {
    credential_id: String,
    challenge_id: String,
    algorithm: String,
    public_key_b64: String,
    sign_count: u32,
    rp_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeMintRequest {
    proposal_digest: String,
    action_id: String,
    rp_id: Option<String>,
    expected_origin: Option<String>,
    ttl_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepUpVerifyRequest {
    challenge_id: String,
    credential_id: String,
    client_data_json_b64: String,
    authenticator_data_b64: String,
    signature_b64: String,
    proposal_digest: String,
    action_id: String,
}

#[derive(Serialize)]
struct PasskeyRegisterResponse {
    credential_id: String,
    actor_id: String,
    rp_id: String,
    sign_count: u32,
    status: &'static str,
}

#[derive(Serialize)]
struct ChallengeMintResponse {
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

#[derive(Serialize)]
struct PushRegisterResponse {
    actor_id: String,
    device_id: String,
    revocation_epoch: u64,
    device_generation: u64,
}

pub fn dispatch(
    store: &mut CompanionStore,
    method: &str,
    path: &str,
    query_actor_id: Option<&str>,
    actor: Option<&LocalActor>,
    body: &str,
    now_ms: u64,
) -> HttpResponse {
    let Some(actor) = actor else {
        return HttpResponse::refusal(&unauthenticated());
    };
    if !actor.is_valid() {
        return HttpResponse::refusal(&unauthenticated());
    }
    if actor.actor_kind != ActorKind::User || actor.is_legacy_static_key() {
        return HttpResponse::refusal(&human_required());
    }
    if !store.configured() {
        return HttpResponse::refusal(&unconfigured());
    }
    match classify(path) {
        Some(CompanionRoute::Passkeys) if method == "POST" => {
            encode(register_passkey(store, actor, body, now_ms))
        }
        Some(CompanionRoute::PasskeyId(raw)) if method == "DELETE" => {
            encode(revoke_passkey_path(store, actor, &raw, query_actor_id))
        }
        Some(CompanionRoute::Challenges) if method == "POST" => {
            encode(mint_challenge(store, actor, body, now_ms))
        }
        Some(CompanionRoute::Verify) if method == "POST" => {
            encode(verify_step_up(store, actor, body, now_ms))
        }
        Some(CompanionRoute::Push) if method == "POST" => {
            encode(register_push(store, actor, body, now_ms))
        }
        Some(CompanionRoute::PushId(raw)) if method == "DELETE" => {
            encode(revoke_push_path(store, actor, &raw, query_actor_id))
        }
        Some(
            CompanionRoute::Passkeys
            | CompanionRoute::Challenges
            | CompanionRoute::Verify
            | CompanionRoute::Push,
        ) => HttpResponse::method_not_allowed("POST"),
        Some(CompanionRoute::PasskeyId(_) | CompanionRoute::PushId(_)) => {
            HttpResponse::method_not_allowed("DELETE")
        }
        None => HttpResponse::refusal(&Refusal::new(
            StatusCode::NOT_FOUND,
            "route.not_found",
            "unknown route",
            format!("no route matches {method} {path}"),
        )),
    }
}

enum CompanionRoute {
    Passkeys,
    PasskeyId(String),
    Challenges,
    Verify,
    Push,
    PushId(String),
}

fn classify(path: &str) -> Option<CompanionRoute> {
    if path == PASSKEYS_PATH {
        return Some(CompanionRoute::Passkeys);
    }
    if let Some(rest) = path.strip_prefix("/v1/companion/passkeys/") {
        return Some(CompanionRoute::PasskeyId(rest.to_owned()));
    }
    if path == CHALLENGES_PATH {
        return Some(CompanionRoute::Challenges);
    }
    if path == VERIFY_PATH {
        return Some(CompanionRoute::Verify);
    }
    if path == PUSH_PATH {
        return Some(CompanionRoute::Push);
    }
    if let Some(rest) = path.strip_prefix("/v1/companion/push/subscriptions/") {
        return Some(CompanionRoute::PushId(rest.to_owned()));
    }
    None
}

fn register_passkey(
    store: &mut CompanionStore,
    actor: &LocalActor,
    body: &str,
    now_ms: u64,
) -> Result<HttpResponse, Refusal> {
    let request: PasskeyRegisterRequest = parse_body(body)?;
    let policy = store.policy().ok_or_else(unconfigured)?.clone();
    reject_mismatch(request.rp_id.as_deref(), &policy.rp_id)?;
    if !is_valid_credential_id(&request.credential_id) {
        return Err(Refusal::from(StepUpRefusal::InvalidCredentialId));
    }
    if store.has_passkey(&request.credential_id) {
        return Err(conflict(
            "companion.passkey.already_registered",
            "passkey credential is already registered",
        ));
    }
    if store.passkey_count(&actor.user_id) >= MAX_PASSKEYS_PER_ACTOR {
        return Err(limit_reached("companion.passkey.store_full"));
    }
    if store.active_passkey_count(&actor.user_id) >= 1
        && !is_owner(actor)
        && !store.recent_step_up(&actor.user_id, now_ms, DEFAULT_CHALLENGE_TTL_MS)
    {
        return Err(forbidden(
            "companion.passkey.step_up_required",
            "adding another passkey requires owner action or a recent step-up",
        ));
    }
    store
        .challenges_mut()
        .consume_pending(
            &request.challenge_id,
            &actor.user_id,
            WEBAUTHN_CREATE_ACTION,
            &policy.rp_id,
            &policy.expected_origin,
            now_ms,
        )
        .map_err(Refusal::from)?;
    let public_key = decode_public_key(&request.algorithm, &request.public_key_b64)?;
    let rp_id = policy.rp_id;
    let passkey = RegisteredPasskey::register(
        request.credential_id,
        actor.user_id.clone(),
        rp_id,
        public_key,
        request.sign_count,
    )
    .map_err(Refusal::from)?;
    let response = PasskeyRegisterResponse {
        credential_id: passkey.credential_id().to_owned(),
        actor_id: passkey.actor_id().to_owned(),
        rp_id: passkey.rp_id().to_owned(),
        sign_count: passkey.sign_count(),
        status: "active",
    };
    store.insert_passkey(passkey).map_err(store_refusal)?;
    json_ok(&response)
}

fn revoke_passkey_path(
    store: &mut CompanionStore,
    actor: &LocalActor,
    raw_id: &str,
    query_actor_id: Option<&str>,
) -> Result<HttpResponse, Refusal> {
    let credential_id = percent_decode_path(raw_id).map_err(Refusal::invalid)?;
    revoke_passkey(store, actor, &credential_id, query_actor_id)
}

fn revoke_passkey(
    store: &mut CompanionStore,
    actor: &LocalActor,
    credential_id: &str,
    query_actor_id: Option<&str>,
) -> Result<HttpResponse, Refusal> {
    if !is_valid_credential_id(credential_id) {
        return Err(Refusal::invalid("malformed passkey credential id"));
    }
    let owner = is_owner(actor);
    let Some(passkey) = store.passkey(credential_id) else {
        return Err(forbidden(
            "companion.passkey.not_owned",
            "passkey is not registered to this actor",
        ));
    };
    if passkey.actor_id() != actor.user_id && !owner {
        return Err(forbidden(
            "companion.passkey.not_owned",
            "passkey is not registered to this actor",
        ));
    }
    if let Some(wanted) = query_actor_id
        && wanted != passkey.actor_id()
    {
        return Err(forbidden(
            "companion.passkey.not_owned",
            "passkey is not registered to this actor",
        ));
    }
    if let Some(passkey) = store.passkey_mut(credential_id) {
        passkey.revoke();
    }
    json_ok(&serde_json::json!({ "revoked": true, "credential_id": credential_id }))
}

fn mint_challenge(
    store: &mut CompanionStore,
    actor: &LocalActor,
    body: &str,
    now_ms: u64,
) -> Result<HttpResponse, Refusal> {
    let request: ChallengeMintRequest = parse_body(body)?;
    let policy = store.policy().ok_or_else(unconfigured)?.clone();
    reject_mismatch(request.rp_id.as_deref(), &policy.rp_id)?;
    reject_mismatch(request.expected_origin.as_deref(), &policy.expected_origin)?;
    let minted = store
        .challenges_mut()
        .mint_challenge(
            &StepUpChallengeRequest {
                actor_id: actor.user_id.clone(),
                proposal_digest: request.proposal_digest,
                action_id: request.action_id,
                rp_id: policy.rp_id,
                expected_origin: policy.expected_origin,
                ttl_ms: request.ttl_ms.unwrap_or(DEFAULT_CHALLENGE_TTL_MS),
            },
            now_ms,
        )
        .map_err(Refusal::from)?;
    json_ok(&ChallengeMintResponse {
        challenge_id: minted.challenge_id().to_owned(),
        challenge: minted.challenge().to_owned(),
        actor_id: minted.actor_id().to_owned(),
        proposal_digest: minted.proposal_digest().to_owned(),
        action_id: minted.action_id().to_owned(),
        rp_id: minted.rp_id().to_owned(),
        expected_origin: minted.expected_origin().to_owned(),
        issued_at_ms: minted.issued_at_ms(),
        expires_at_ms: minted.expires_at_ms(),
    })
}

fn verify_step_up(
    store: &mut CompanionStore,
    actor: &LocalActor,
    body: &str,
    now_ms: u64,
) -> Result<HttpResponse, Refusal> {
    let request: StepUpVerifyRequest = parse_body(body)?;
    let assertion = WebAuthnAssertion {
        challenge_id: request.challenge_id,
        credential_id: request.credential_id.clone(),
        client_data_json_b64: request.client_data_json_b64,
        authenticator_data_b64: request.authenticator_data_b64,
        signature_b64: request.signature_b64,
    };
    let Some(passkey) = store.passkey(&request.credential_id) else {
        return Err(Refusal::from(StepUpRefusal::CredentialMismatch));
    };
    if passkey.actor_id() != actor.user_id {
        return Err(Refusal::from(StepUpRefusal::CredentialMismatch));
    }
    if passkey.status() == PasskeyStatus::Revoked {
        return Err(Refusal::from(StepUpRefusal::CredentialRevoked));
    }
    let verified = store.verify_assertion(
        &actor.user_id,
        &request.proposal_digest,
        &request.action_id,
        &request.credential_id,
        &assertion,
        now_ms,
    );
    let approval = verified.map_err(Refusal::from)?;
    store.record_step_up(&actor.user_id, now_ms);
    json_ok(&approval.to_audit_evidence())
}

fn register_push(
    store: &mut CompanionStore,
    actor: &LocalActor,
    body: &str,
    now_ms: u64,
) -> Result<HttpResponse, Refusal> {
    let request: PushSubscriptionRegistration = parse_body(body)?;
    let record = store
        .push_mut()
        .register(&actor.user_id, &request, now_ms)
        .map_err(Refusal::from)?;
    json_ok(&PushRegisterResponse {
        actor_id: record.actor_id().to_owned(),
        device_id: record.device_id().to_owned(),
        revocation_epoch: record.revocation_epoch(),
        device_generation: record.device_generation(),
    })
}

fn revoke_push_path(
    store: &mut CompanionStore,
    actor: &LocalActor,
    raw_id: &str,
    query_actor_id: Option<&str>,
) -> Result<HttpResponse, Refusal> {
    let device_id = percent_decode_path(raw_id).map_err(Refusal::invalid)?;
    revoke_push(store, actor, &device_id, query_actor_id)
}

fn revoke_push(
    store: &mut CompanionStore,
    actor: &LocalActor,
    device_id: &str,
    query_actor_id: Option<&str>,
) -> Result<HttpResponse, Refusal> {
    if !is_valid_device_id(device_id) {
        return Err(Refusal::invalid("malformed push device id"));
    }
    let target_actor = match query_actor_id {
        Some(wanted) if wanted != actor.user_id && !is_owner(actor) => {
            return Err(forbidden(
                "companion.push.not_owned",
                "push subscription is not registered to this actor",
            ));
        }
        Some(wanted) => wanted,
        None => actor.user_id.as_str(),
    };
    if !store.push_mut().revoke_device(target_actor, device_id) {
        return Err(Refusal::from(PushRefusal::DeviceRevoked));
    }
    json_ok(&serde_json::json!({ "revoked": true, "device_id": device_id }))
}

fn reject_mismatch(supplied: Option<&str>, pinned: &str) -> Result<(), Refusal> {
    if supplied.is_some_and(|value| value != pinned) {
        return Err(Refusal::from(StepUpRefusal::RpIdMismatch));
    }
    Ok(())
}

fn decode_public_key(algorithm: &str, encoded: &str) -> Result<PasskeyPublicKey, Refusal> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_err| Refusal::from(StepUpRefusal::InvalidPublicKey))?;
    match algorithm {
        "es256" | "ES256" => PasskeyPublicKey::from_es256_sec1(&bytes).map_err(Refusal::from),
        "ed25519" | "Ed25519" => {
            let raw: [u8; 32] = bytes
                .try_into()
                .map_err(|_err| Refusal::from(StepUpRefusal::InvalidPublicKey))?;
            PasskeyPublicKey::from_ed25519_bytes(&raw).map_err(Refusal::from)
        }
        _ => Err(Refusal::from(StepUpRefusal::InvalidPublicKey)),
    }
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &str) -> Result<T, Refusal> {
    serde_json::from_str(body).map_err(|_err| Refusal::invalid("malformed companion request body"))
}

fn json_ok(value: &impl Serialize) -> Result<HttpResponse, Refusal> {
    let bytes = norn_ir::canonical::canonical_json_exact_of(value).map_err(Refusal::host)?;
    let body = String::from_utf8(bytes).map_err(Refusal::host)?;
    Ok(HttpResponse::json(200, body))
}

fn encode(result: Result<HttpResponse, Refusal>) -> HttpResponse {
    match result {
        Ok(response) => response,
        Err(refusal) => HttpResponse::refusal(&refusal),
    }
}

fn is_owner(actor: &LocalActor) -> bool {
    actor.actor_kind == ActorKind::User
        && !actor.is_legacy_static_key()
        && actor.has_any(&["owner"])
}

fn unauthenticated() -> Refusal {
    Refusal::new(
        StatusCode::UNAUTHORIZED,
        "auth.unauthenticated",
        "authentication required",
        "supply a valid host bearer token or authenticated actor",
    )
}

fn unconfigured() -> Refusal {
    Refusal::new(
        StatusCode::FORBIDDEN,
        "companion.unconfigured",
        "mobile companion store is not configured",
        "pin companion relying-party origin on the cell before using companion routes",
    )
}

fn human_required() -> Refusal {
    Refusal::new(
        StatusCode::FORBIDDEN,
        "companion.human_required",
        "companion routes require a human user actor",
        "authenticate as a user actor rather than a service, agent, or legacy static key",
    )
}

fn forbidden(code: &str, message: &str) -> Refusal {
    Refusal::new(
        StatusCode::FORBIDDEN,
        code,
        message,
        "the authenticated actor does not own this companion resource",
    )
}

fn conflict(code: &str, message: &str) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        code,
        message,
        "use a fresh credential identifier",
    )
}

fn limit_reached(code: &str) -> Refusal {
    Refusal::new(
        StatusCode::TOO_MANY_REQUESTS,
        code,
        "companion resource capacity reached",
        "revoke an existing companion resource before adding another",
    )
}

fn store_refusal(refusal: StoreRefusal) -> Refusal {
    match refusal {
        StoreRefusal::Unconfigured => unconfigured(),
        StoreRefusal::Io | StoreRefusal::Corrupt | StoreRefusal::TooLarge => Refusal::new(
            StatusCode::FORBIDDEN,
            "companion.store_unavailable",
            "companion store refused the write",
            "the durable companion state could not be verified or persisted",
        ),
    }
}
