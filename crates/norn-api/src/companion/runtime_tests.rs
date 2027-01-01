use super::routes;
use super::store::{CompanionPolicy, CompanionStore};
use crate::companion::webauthn::{FLAG_UP, FLAG_UV, WEBAUTHN_CREATE_ACTION, WEBAUTHN_GET_TYPE};
use crate::policy::LocalActor;
use crate::runtime::{CellRuntime, DEFAULT_LOCAL_CLOCK_MS, HttpRequest, LocalCellPacks};
use crate::scope::CellScope;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

const AUTH_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
const ACTOR_A: &str = "user:approver_a";
const ACTOR_B: &str = "user:approver_b";
const RP_ID: &str = "cell.example.test";
const ORIGIN: &str = "https://cell.example.test";
const NOW_MS: u64 = DEFAULT_LOCAL_CLOCK_MS;
const ACTION_ID: &str = "approval.confirm";
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn actor(id: &str) -> LocalActor {
    LocalActor::new(id, vec!["member".to_owned()])
}

fn owner() -> LocalActor {
    LocalActor::owner("user:owner")
}

fn policy() -> CompanionPolicy {
    CompanionPolicy::new(
        RP_ID,
        ORIGIN,
        super::push::PushRelayPolicy::AllowlistedHosts(
            ["push.example.test".to_owned()].into_iter().collect(),
        ),
    )
    .unwrap_or_else(|err| unreachable!("{err:?}"))
}

fn signing_key() -> P256SigningKey {
    P256SigningKey::from_bytes(&[0x42_u8; 32].into()).unwrap_or_else(|err| unreachable!("{err}"))
}

fn public_key_b64() -> String {
    URL_SAFE_NO_PAD.encode(
        signing_key()
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes(),
    )
}

fn configured_store() -> CompanionStore {
    let mut store = CompanionStore::in_memory();
    store
        .apply_policy(policy())
        .unwrap_or_else(|err| unreachable!("{err:?}"));
    store
}

fn configured_runtime() -> CellRuntime<norn_cell::engine::NativeEngine> {
    let runtime = CellRuntime::open_in_memory(
        CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        },
        NOW_MS,
        &LocalCellPacks::default(),
    )
    .unwrap_or_else(|err| unreachable!("{err:?}"));
    runtime
        .configure_companion(policy())
        .unwrap_or_else(|err| unreachable!("{err:?}"));
    runtime
}

fn request(method: &str, path: &str, query: &str, body: String) -> HttpRequest {
    HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers: BTreeMap::new(),
        body,
    }
}

fn mint_body(action_id: &str) -> String {
    json!({
        "proposal_digest": DIGEST,
        "action_id": action_id
    })
    .to_string()
}

fn register_passkey(
    store: &mut CompanionStore,
    actor: &LocalActor,
    credential_id: &str,
) -> Result<(), String> {
    let minted = routes::dispatch(
        store,
        "POST",
        routes::CHALLENGES_PATH,
        None,
        Some(actor),
        &mint_body(WEBAUTHN_CREATE_ACTION),
        NOW_MS,
    );
    if minted.status != 200 {
        return Err(minted.body);
    }
    let challenge: serde_json::Value =
        serde_json::from_str(&minted.body).map_err(|err| err.to_string())?;
    let challenge_id = challenge
        .get("challenge_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge_id".to_owned())?;
    let registered = routes::dispatch(
        store,
        "POST",
        routes::PASSKEYS_PATH,
        None,
        Some(actor),
        &json!({
            "credential_id": credential_id,
            "challenge_id": challenge_id,
            "algorithm": "es256",
            "public_key_b64": public_key_b64(),
            "sign_count": 0
        })
        .to_string(),
        NOW_MS,
    );
    if registered.status != 200 {
        return Err(registered.body);
    }
    Ok(())
}

fn signed_assertion(
    challenge_id: &str,
    challenge: &str,
    credential_id: &str,
    sign_count: u32,
) -> String {
    let client_data = json!({
        "type": WEBAUTHN_GET_TYPE,
        "challenge": challenge,
        "origin": ORIGIN,
        "crossOrigin": false
    })
    .to_string();
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(Sha256::digest(RP_ID.as_bytes()).as_slice());
    auth_data.push(FLAG_UP | FLAG_UV);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut payload = auth_data.clone();
    payload.extend_from_slice(Sha256::digest(client_data.as_bytes()).as_slice());
    let signature: P256Signature = signing_key().sign(&payload);
    json!({
        "challenge_id": challenge_id,
        "credential_id": credential_id,
        "client_data_json_b64": URL_SAFE_NO_PAD.encode(client_data.as_bytes()),
        "authenticator_data_b64": URL_SAFE_NO_PAD.encode(auth_data),
        "signature_b64": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        "proposal_digest": DIGEST,
        "action_id": ACTION_ID
    })
    .to_string()
}

fn refusal_code(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("code")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

#[test]
fn companion_store_and_routes_survive_restart_and_refuse_cross_actor_use() {
    norn_testkit::finite::check_oracle(
        [
            "restart",
            "cross-actor",
            "unconfigured",
            "unknown-fields",
            "scope",
            "tamper",
        ],
        |case| -> Result<(), String> {
            match case {
                "restart" => restart_preserves_revocation_and_consumed_challenge(),
                "cross-actor" => cross_actor_cannot_touch_foreign_passkey(),
                "unconfigured" => unconfigured_store_fails_closed(),
                "unknown-fields" => unknown_fields_are_refused(),
                "scope" => companion_scope_is_required(),
                "tamper" => tampered_state_fails_closed(),
                _ => Err(format!("unknown case {case}")),
            }
        },
    )
    .unwrap_or_else(|err| unreachable!("{err}"));
}

fn restart_preserves_revocation_and_consumed_challenge() -> Result<(), String> {
    let directory = tempfile::tempdir().map_err(|err| err.to_string())?;
    let db = directory.path().join("cell.sqlite");
    let actor_a = actor(ACTOR_A);
    let (challenge_id, consumed_body) = persist_verified_session(&db, &actor_a)?;
    let runtime = CellRuntime::open_file(
        &db,
        CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        },
        NOW_MS,
        &LocalCellPacks::default(),
    )
    .map_err(|err| format!("{err:?}"))?;
    let replay = runtime.dispatch(
        &request(
            "POST",
            routes::VERIFY_PATH,
            "orgId=org_demo&environmentId=dev",
            consumed_body,
        ),
        Some(&actor_a),
    );
    if replay.status != 409
        || refusal_code(&replay.body) != "companion.step_up.challenge_unknown_or_consumed"
    {
        return Err(format!("replay {} {}", replay.status, replay.body));
    }
    rollback_after_restart(&runtime, &actor_a)?;
    let revoked = runtime.dispatch(
        &request(
            "DELETE",
            "/v1/companion/push/subscriptions/device-restart",
            "orgId=org_demo&environmentId=dev",
            String::new(),
        ),
        Some(&actor_a),
    );
    if revoked.status == 200 {
        return Err("push revocation lost across restart".to_owned());
    }
    let _ = challenge_id;
    Ok(())
}

fn persist_verified_session(
    db: &std::path::Path,
    actor_a: &LocalActor,
) -> Result<(String, String), String> {
    let runtime = CellRuntime::open_file(
        db,
        CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        },
        NOW_MS,
        &LocalCellPacks::default(),
    )
    .map_err(|err| format!("{err:?}"))?;
    runtime
        .configure_companion(policy())
        .map_err(|err| format!("{err:?}"))?;
    register_over_http(&runtime, actor_a, "cred-restart")?;
    let minted = runtime.dispatch(
        &request(
            "POST",
            routes::CHALLENGES_PATH,
            "orgId=org_demo&environmentId=dev",
            mint_body(ACTION_ID),
        ),
        Some(actor_a),
    );
    if minted.status != 200 {
        return Err(minted.body);
    }
    let challenge: serde_json::Value =
        serde_json::from_str(&minted.body).map_err(|err| err.to_string())?;
    let challenge_id = challenge
        .get("challenge_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge_id".to_owned())?
        .to_owned();
    let nonce = challenge
        .get("challenge")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge".to_owned())?;
    let body = signed_assertion(&challenge_id, nonce, "cred-restart", 1);
    let verified = runtime.dispatch(
        &request(
            "POST",
            routes::VERIFY_PATH,
            "orgId=org_demo&environmentId=dev",
            body.clone(),
        ),
        Some(actor_a),
    );
    if verified.status != 200 {
        return Err(format!("verify {}", verified.body));
    }
    register_and_revoke_push(&runtime, actor_a)?;
    Ok((challenge_id, body))
}

fn register_over_http(
    runtime: &CellRuntime<norn_cell::engine::NativeEngine>,
    actor_a: &LocalActor,
    credential_id: &str,
) -> Result<(), String> {
    let minted = runtime.dispatch(
        &request(
            "POST",
            routes::CHALLENGES_PATH,
            "orgId=org_demo&environmentId=dev",
            mint_body(WEBAUTHN_CREATE_ACTION),
        ),
        Some(actor_a),
    );
    if minted.status != 200 {
        return Err(minted.body);
    }
    let challenge: serde_json::Value =
        serde_json::from_str(&minted.body).map_err(|err| err.to_string())?;
    let challenge_id = challenge
        .get("challenge_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge_id".to_owned())?;
    let registered = runtime.dispatch(
        &request(
            "POST",
            routes::PASSKEYS_PATH,
            "orgId=org_demo&environmentId=dev",
            json!({
                "credential_id": credential_id,
                "challenge_id": challenge_id,
                "algorithm": "es256",
                "public_key_b64": public_key_b64(),
                "sign_count": 0
            })
            .to_string(),
        ),
        Some(actor_a),
    );
    if registered.status != 200 {
        return Err(registered.body);
    }
    Ok(())
}

fn register_and_revoke_push(
    runtime: &CellRuntime<norn_cell::engine::NativeEngine>,
    actor_a: &LocalActor,
) -> Result<(), String> {
    let registered = runtime.dispatch(
        &request(
            "POST",
            routes::PUSH_PATH,
            "orgId=org_demo&environmentId=dev",
            json!({
                "device_id": "device-restart",
                "endpoint": "https://push.example.test/v1/sub/opaque",
                "keys": { "p256dh": public_key_b64(), "auth": AUTH_B64 }
            })
            .to_string(),
        ),
        Some(actor_a),
    );
    if registered.status != 200 {
        return Err(registered.body);
    }
    let revoked = runtime.dispatch(
        &request(
            "DELETE",
            "/v1/companion/push/subscriptions/device-restart",
            "orgId=org_demo&environmentId=dev",
            String::new(),
        ),
        Some(actor_a),
    );
    if revoked.status != 200 {
        return Err(revoked.body);
    }
    Ok(())
}

fn rollback_after_restart(
    runtime: &CellRuntime<norn_cell::engine::NativeEngine>,
    actor_a: &LocalActor,
) -> Result<(), String> {
    let minted = runtime.dispatch(
        &request(
            "POST",
            routes::CHALLENGES_PATH,
            "orgId=org_demo&environmentId=dev",
            mint_body(ACTION_ID),
        ),
        Some(actor_a),
    );
    if minted.status != 200 {
        return Err(minted.body);
    }
    let challenge: serde_json::Value =
        serde_json::from_str(&minted.body).map_err(|err| err.to_string())?;
    let challenge_id = challenge
        .get("challenge_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge_id".to_owned())?;
    let nonce = challenge
        .get("challenge")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "challenge".to_owned())?;
    let rolled = runtime.dispatch(
        &request(
            "POST",
            routes::VERIFY_PATH,
            "orgId=org_demo&environmentId=dev",
            signed_assertion(challenge_id, nonce, "cred-restart", 1),
        ),
        Some(actor_a),
    );
    if rolled.status != 409 || refusal_code(&rolled.body) != "companion.step_up.sign_count_rollback"
    {
        return Err(format!("rollback {} {}", rolled.status, rolled.body));
    }
    Ok(())
}

fn tampered_state_fails_closed() -> Result<(), String> {
    let directory = tempfile::tempdir().map_err(|err| err.to_string())?;
    let db = directory.path().join("cell.sqlite");
    {
        let runtime = CellRuntime::open_file(
            &db,
            CellScope {
                org_id: "org_demo".into(),
                environment_id: "dev".into(),
            },
            NOW_MS,
            &LocalCellPacks::default(),
        )
        .map_err(|err| format!("{err:?}"))?;
        runtime
            .configure_companion(policy())
            .map_err(|err| format!("{err:?}"))?;
    }
    let engine = norn_cell::engine::NativeEngine::open(&db, norn_cell::StoreOptions::default())
        .map_err(|err| format!("{err:?}"))?;
    norn_cell::engine::SqlEngine::execute(
        &engine,
        "UPDATE norn_companion_state SET envelope = ?1 WHERE slot = 1",
        &[norn_cell::engine::SqlValue::Text(
            "{\"tampered\":true}".to_owned(),
        )],
    )
    .map_err(|err| format!("{err:?}"))?;
    drop(engine);
    match CellRuntime::open_file(
        &db,
        CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        },
        NOW_MS,
        &LocalCellPacks::default(),
    ) {
        Err(_) => Ok(()),
        Ok(_) => Err("tampered companion state reopened".to_owned()),
    }
}

fn companion_scope_is_required() -> Result<(), String> {
    let runtime = configured_runtime();
    let missing = runtime.dispatch(
        &request("POST", routes::PASSKEYS_PATH, "", "{}".to_owned()),
        Some(&actor(ACTOR_A)),
    );
    if missing.status != 400 || refusal_code(&missing.body) != "scope.missing" {
        return Err(format!("missing scope {} {}", missing.status, missing.body));
    }
    let denied = runtime.dispatch(
        &request(
            "POST",
            routes::PASSKEYS_PATH,
            "orgId=org_other&environmentId=dev",
            "{}".to_owned(),
        ),
        Some(&actor(ACTOR_A)),
    );
    if denied.status != 403 || refusal_code(&denied.body) != "scope.denied" {
        return Err(format!("denied scope {} {}", denied.status, denied.body));
    }
    Ok(())
}

fn cross_actor_cannot_touch_foreign_passkey() -> Result<(), String> {
    let mut store = configured_store();
    let actor_a = actor(ACTOR_A);
    let actor_b = actor(ACTOR_B);
    register_passkey(&mut store, &actor_a, "cred-owned")?;
    let stolen = routes::dispatch(
        &mut store,
        "DELETE",
        "/v1/companion/passkeys/cred-owned",
        None,
        Some(&actor_b),
        "",
        NOW_MS,
    );
    if stolen.status != 403 {
        return Err(format!("cross-actor revoke {}", stolen.status));
    }
    let owner_revoke = routes::dispatch(
        &mut store,
        "DELETE",
        "/v1/companion/passkeys/cred-owned",
        None,
        Some(&owner()),
        "",
        NOW_MS,
    );
    if owner_revoke.status != 200 {
        return Err(owner_revoke.body);
    }
    Ok(())
}

fn unconfigured_store_fails_closed() -> Result<(), String> {
    let mut store = CompanionStore::unconfigured();
    let refused = routes::dispatch(
        &mut store,
        "POST",
        routes::PASSKEYS_PATH,
        None,
        Some(&actor(ACTOR_A)),
        "{}",
        NOW_MS,
    );
    if refused.status != 403 {
        return Err(format!("unconfigured {}", refused.status));
    }
    let anonymous = routes::dispatch(
        &mut store,
        "POST",
        routes::PASSKEYS_PATH,
        None,
        None,
        "{}",
        NOW_MS,
    );
    if anonymous.status != 401 {
        return Err(format!("anonymous {}", anonymous.status));
    }
    Ok(())
}

fn unknown_fields_are_refused() -> Result<(), String> {
    let mut store = configured_store();
    let refused = routes::dispatch(
        &mut store,
        "POST",
        routes::PASSKEYS_PATH,
        None,
        Some(&actor(ACTOR_A)),
        &json!({
            "credential_id": "cred-extra",
            "challenge_id": "missing",
            "algorithm": "es256",
            "public_key_b64": public_key_b64(),
            "sign_count": 0,
            "actor_id": ACTOR_B
        })
        .to_string(),
        NOW_MS,
    );
    if refused.status != 400 {
        return Err(format!("unknown fields {}", refused.status));
    }
    Ok(())
}

#[test]
fn companion_http_dispatch_and_dns_pin_refuse_closed() {
    norn_testkit::finite::check_oracle(
        [
            "http-register",
            "http-push-disabled",
            "pin-localhost",
            "pin-port",
            "pin-ipv6",
            "revoke-missing",
            "method",
        ],
        |case| -> Result<(), String> {
            match case {
                "http-register" => http_register_passkey(),
                "http-push-disabled" => http_push_disabled(),
                "pin-localhost" => pin_localhost(),
                "pin-port" => pin_port(),
                "pin-ipv6" => pin_ipv6_loopback(),
                "revoke-missing" => revoke_missing_device_does_not_grow(),
                "method" => wrong_method_is_405(),
                _ => Err(format!("unknown case {case}")),
            }
        },
    )
    .unwrap_or_else(|err| unreachable!("{err}"));
}

fn http_register_passkey() -> Result<(), String> {
    let runtime = configured_runtime();
    register_over_http(&runtime, &actor(ACTOR_A), "cred-http")
}

fn http_push_disabled() -> Result<(), String> {
    let runtime = CellRuntime::open_in_memory(
        CellScope {
            org_id: "org_demo".into(),
            environment_id: "dev".into(),
        },
        NOW_MS,
        &LocalCellPacks::default(),
    )
    .map_err(|err| format!("{err:?}"))?;
    runtime
        .configure_companion(
            CompanionPolicy::new(RP_ID, ORIGIN, super::push::PushRelayPolicy::Disabled)
                .map_err(|err| format!("{err:?}"))?,
        )
        .map_err(|err| format!("{err:?}"))?;
    let answer = runtime.dispatch(
        &request(
            "POST",
            routes::PUSH_PATH,
            "orgId=org_demo&environmentId=dev",
            json!({
                "device_id": "device-http",
                "endpoint": "https://push.example.test/v1/sub/opaque",
                "keys": { "p256dh": public_key_b64(), "auth": AUTH_B64 }
            })
            .to_string(),
        ),
        Some(&actor(ACTOR_A)),
    );
    if answer.status != 403 {
        return Err(format!("push disabled {}", answer.status));
    }
    Ok(())
}

fn pin_localhost() -> Result<(), String> {
    match crate::net::PinnedHttpsResolver::resolve_public_https("localhost", 443) {
        Err(crate::net::PinRefusal::AddressBlocked | crate::net::PinRefusal::ResolveFailed) => {
            Ok(())
        }
        other => Err(format!("localhost pin {other:?}")),
    }
}

fn pin_port() -> Result<(), String> {
    match crate::net::PinnedHttpsResolver::resolve_public_https("example.test", 80) {
        Err(crate::net::PinRefusal::PortForbidden) => Ok(()),
        other => Err(format!("port pin {other:?}")),
    }
}

fn pin_ipv6_loopback() -> Result<(), String> {
    match crate::net::PinnedHttpsResolver::resolve_public_https("[::1]", 443) {
        Err(crate::net::PinRefusal::AddressBlocked) => Ok(()),
        other => Err(format!("ipv6 pin {other:?}")),
    }
}

fn revoke_missing_device_does_not_grow() -> Result<(), String> {
    let mut store = configured_store();
    for index in 0..32 {
        let refused = routes::dispatch(
            &mut store,
            "DELETE",
            &format!("/v1/companion/push/subscriptions/missing-{index}"),
            None,
            Some(&actor(ACTOR_A)),
            "",
            NOW_MS,
        );
        if refused.status == 200 {
            return Err("missing device revoke succeeded".to_owned());
        }
    }
    let minted = routes::dispatch(
        &mut store,
        "POST",
        routes::CHALLENGES_PATH,
        None,
        Some(&actor(ACTOR_B)),
        &mint_body(ACTION_ID),
        NOW_MS,
    );
    if minted.status != 200 {
        return Err(minted.body);
    }
    Ok(())
}

fn wrong_method_is_405() -> Result<(), String> {
    let mut store = configured_store();
    let refused = routes::dispatch(
        &mut store,
        "GET",
        routes::PASSKEYS_PATH,
        None,
        Some(&actor(ACTOR_A)),
        "",
        NOW_MS,
    );
    if refused.status != 405 {
        return Err(format!("method {}", refused.status));
    }
    Ok(())
}

#[cfg(feature = "http-server")]
#[test]
fn companion_relay_refuses_disabled_policy_and_noncanonical_frames() {
    norn_testkit::finite::check_oracle(["disabled", "expired", "dns-pin"], relay_case)
        .unwrap_or_else(|err| unreachable!("{err}"));
}

#[cfg(feature = "http-server")]
fn relay_case(case: &str) -> Result<(), String> {
    match case {
        "disabled" => relay_disabled(),
        "expired" => relay_expired(),
        "dns-pin" => relay_dns_pin(),
        _ => Err(format!("unknown case {case}")),
    }
}

#[cfg(feature = "http-server")]
fn relay_ready_store() -> Result<
    (
        super::push::PushSubscriptionStore,
        super::push::WakeupDispatch,
    ),
    String,
> {
    let mut store =
        super::push::PushSubscriptionStore::new(super::push::PushRelayPolicy::AllowPublicHttps);
    let _record = store
        .register(
            ACTOR_A,
            &super::push::PushSubscriptionRegistration {
                device_id: "device-relay".to_owned(),
                endpoint: "https://norn-companion-pin.invalid/wake".to_owned(),
                keys: super::push::PushSubscriptionKeys {
                    p256dh: public_key_b64(),
                    auth: AUTH_B64.to_owned(),
                },
            },
            NOW_MS,
        )
        .map_err(|err| format!("{err:?}"))?;
    let wakeup = super::push::ZeroPayloadWakeup::new(
        "cell_1",
        "wake_1",
        super::push::WakeEventKind::ApprovalRequested,
        NOW_MS,
        NOW_MS.saturating_add(1_000),
    )
    .map_err(|err| format!("{err:?}"))?;
    let dispatch = store
        .prepare_wakeup_dispatch(ACTOR_A, &wakeup, NOW_MS)
        .map_err(|err| format!("{err:?}"))?
        .into_iter()
        .next()
        .ok_or_else(|| "dispatch".to_owned())?;
    Ok((store, dispatch))
}

#[cfg(feature = "http-server")]
fn relay_disabled() -> Result<(), String> {
    let (_enabled, dispatch) = relay_ready_store()?;
    let disabled = super::push::PushSubscriptionStore::new(super::push::PushRelayPolicy::Disabled);
    match super::relay::deliver_wakeup(&disabled, &dispatch, NOW_MS) {
        Err(super::relay::RelayRefusal::Push(super::push::PushRefusal::PushDisabled)) => Ok(()),
        other => Err(format!("disabled {other:?}")),
    }
}

#[cfg(feature = "http-server")]
fn relay_expired() -> Result<(), String> {
    let (store, dispatch) = relay_ready_store()?;
    match super::relay::deliver_wakeup(&store, &dispatch, NOW_MS.saturating_add(1_000)) {
        Err(super::relay::RelayRefusal::Expired) => Ok(()),
        other => Err(format!("expired {other:?}")),
    }
}

#[cfg(feature = "http-server")]
fn relay_dns_pin() -> Result<(), String> {
    let (store, dispatch) = relay_ready_store()?;
    match super::relay::deliver_wakeup(&store, &dispatch, NOW_MS) {
        Err(super::relay::RelayRefusal::DnsPinFailed) => Ok(()),
        other => Err(format!("dns pin {other:?}")),
    }
}
