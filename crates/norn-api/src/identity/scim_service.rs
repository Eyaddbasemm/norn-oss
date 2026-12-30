use std::sync::{Arc, RwLock};

use http::StatusCode;
use serde::Serialize;

use super::directory::IdentityDirectory;
use super::scim::{ScimErrorResponse, ScimGroup, ScimPatchOp, ScimUser};
use super::scim_auth::{BreakGlassRecoveryWitness, ScimBearerGate};
use crate::authz::{
    AccessRequest, Authorizer, AutomationGrantRequest, ReadRequest, RefusalDetailRequest,
    VerifiedAutomationGrant, read_denied,
};
use crate::policy::{PolicyEngine, current_actor};
use crate::refusal::{Refusal, codes};
use crate::route_table;
use crate::runtime::{HttpRequest, HttpResponse};

const SCIM_CONTENT_TYPE: &str = "application/scim+json";

fn scim_json<T: Serialize>(status: u16, payload: &T) -> HttpResponse {
    match serde_json::to_value(payload) {
        Ok(value) => HttpResponse {
            status,
            headers: vec![
                ("content-type".to_owned(), SCIM_CONTENT_TYPE.to_owned()),
                ("cache-control".to_owned(), "no-store".to_owned()),
            ],
            body: value.to_string(),
        },
        Err(err) => scim_error(&Refusal::host(err)),
    }
}

fn scim_error(refusal: &Refusal) -> HttpResponse {
    let payload = ScimErrorResponse::from_refusal(refusal);
    let body = serde_json::to_value(&payload).map_or_else(
        |_err| {
            r#"{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"500","detail":"internal error"}"#.to_owned()
        },
        |value| value.to_string(),
    );
    HttpResponse {
        status: refusal.status,
        headers: vec![
            ("content-type".to_owned(), SCIM_CONTENT_TYPE.to_owned()),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ],
        body,
    }
}

fn parse_break_glass(
    directory: &IdentityDirectory,
    req: &HttpRequest,
    now_secs: u64,
) -> Result<Option<BreakGlassRecoveryWitness>, Refusal> {
    let operator = req.header("x-norn-break-glass-operator");
    let reason = req.header("x-norn-break-glass-reason");
    let secret = req.header("x-norn-break-glass-secret");
    match (operator, reason, secret) {
        (None, None, None) => Ok(None),
        (Some(operator), Some(reason), Some(secret)) => {
            let policy = directory.break_glass_policy().ok_or_else(|| {
                Refusal::new(
                    StatusCode::FORBIDDEN,
                    codes::AUTHZ_DENIED,
                    "break-glass recovery is not configured",
                    "configure a break-glass recovery policy before using recovery headers",
                )
            })?;
            policy.verify(operator, reason, secret, now_secs).map(Some)
        }
        _ => Err(Refusal::invalid(
            "x-norn-break-glass-operator, x-norn-break-glass-reason, and x-norn-break-glass-secret must appear together",
        )),
    }
}

fn decode_body<T: serde::de::DeserializeOwned>(body: &str) -> Result<T, Refusal> {
    if norn_ir::canonical::parse_json_verbatim(body.as_bytes()).is_err() {
        return Err(Refusal::invalid("SCIM request body must be strict JSON"));
    }
    serde_json::from_str(body)
        .map_err(|err| Refusal::invalid(format!("invalid SCIM payload: {err}")))
}

fn dispatch_user_item(
    directory: &mut IdentityDirectory,
    witness: &super::scim_auth::ScimSyncWitness,
    id: &str,
    req: &HttpRequest,
    now_secs: u64,
    now_ms: u64,
    break_glass: Option<&BreakGlassRecoveryWitness>,
) -> HttpResponse {
    match req.method.as_str() {
        "GET" => match directory.get_user(witness, id) {
            Ok(user) => scim_json(200, &user),
            Err(refusal) => scim_error(&refusal),
        },
        "PUT" => match decode_body::<ScimUser>(&req.body).and_then(|user| {
            directory.replace_user(witness, id, &user, now_secs, now_ms, break_glass)
        }) {
            Ok(updated) => scim_json(200, &updated),
            Err(refusal) => scim_error(&refusal),
        },
        "PATCH" => match decode_body::<ScimPatchOp>(&req.body).and_then(|patch| {
            directory.patch_user(witness, id, &patch, now_secs, now_ms, break_glass)
        }) {
            Ok(updated) => scim_json(200, &updated),
            Err(refusal) => scim_error(&refusal),
        },
        "DELETE" => match directory.delete_user(witness, id, now_secs, now_ms, break_glass) {
            Ok(()) => HttpResponse {
                status: 204,
                headers: vec![("cache-control".to_owned(), "no-store".to_owned())],
                body: String::new(),
            },
            Err(refusal) => scim_error(&refusal),
        },
        _ => HttpResponse::method_not_allowed("GET, PUT, PATCH, DELETE"),
    }
}

fn dispatch_group_item(
    directory: &mut IdentityDirectory,
    witness: &super::scim_auth::ScimSyncWitness,
    id: &str,
    req: &HttpRequest,
    now_secs: u64,
    now_ms: u64,
    break_glass: Option<&BreakGlassRecoveryWitness>,
) -> HttpResponse {
    match req.method.as_str() {
        "GET" => match directory.get_group(witness, id) {
            Ok(group) => scim_json(200, &group),
            Err(refusal) => scim_error(&refusal),
        },
        "PUT" => match decode_body::<ScimGroup>(&req.body).and_then(|group| {
            directory.replace_group(witness, id, &group, now_secs, now_ms, break_glass)
        }) {
            Ok(updated) => scim_json(200, &updated),
            Err(refusal) => scim_error(&refusal),
        },
        "PATCH" => match decode_body::<ScimPatchOp>(&req.body).and_then(|patch| {
            directory.patch_group(witness, id, &patch, now_secs, now_ms, break_glass)
        }) {
            Ok(updated) => scim_json(200, &updated),
            Err(refusal) => scim_error(&refusal),
        },
        "DELETE" => match directory.delete_group(witness, id, now_secs, now_ms, break_glass) {
            Ok(()) => HttpResponse {
                status: 204,
                headers: vec![("cache-control".to_owned(), "no-store".to_owned())],
                body: String::new(),
            },
            Err(refusal) => scim_error(&refusal),
        },
        _ => HttpResponse::method_not_allowed("GET, PUT, PATCH, DELETE"),
    }
}

#[must_use]
pub fn dispatch_scim(
    directory: &mut IdentityDirectory,
    gate: &ScimBearerGate,
    provider_id: &str,
    req: &HttpRequest,
    now_secs: u64,
    now_ms: u64,
) -> HttpResponse {
    if req
        .headers
        .get("authorization")
        .is_some_and(|v| v.len() > 1)
    {
        return scim_error(&Refusal::invalid("duplicate `authorization` header"));
    }
    let witness = match gate.authorize(req.header("authorization"), provider_id, now_secs) {
        Ok(witness) => witness,
        Err(refusal) => return scim_error(&refusal),
    };
    let max_body = route_table::http_body_bytes(&req.method, &req.path);
    if req.body.len() > max_body {
        return scim_error(&Refusal::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.body_too_large",
            "SCIM request body exceeds limit",
            format!("maximum allowed body is {max_body} bytes"),
        ));
    }
    let break_glass = match parse_break_glass(directory, req, now_secs) {
        Ok(witness) => witness,
        Err(refusal) => return scim_error(&refusal),
    };
    let method = req.method.as_str();
    let path = req.path.as_str();
    if path == "/scim/v2/Users" {
        return match method {
            "GET" => match directory.list_users(&witness) {
                Ok(list) => scim_json(200, &list),
                Err(refusal) => scim_error(&refusal),
            },
            "POST" => match decode_body::<ScimUser>(&req.body)
                .and_then(|user| directory.create_user(&witness, &user, now_secs, now_ms))
            {
                Ok(created) => scim_json(201, &created),
                Err(refusal) => scim_error(&refusal),
            },
            _ => HttpResponse::method_not_allowed("GET, POST"),
        };
    }
    if path == "/scim/v2/Groups" {
        return match method {
            "GET" => match directory.list_groups(&witness) {
                Ok(list) => scim_json(200, &list),
                Err(refusal) => scim_error(&refusal),
            },
            "POST" => match decode_body::<ScimGroup>(&req.body)
                .and_then(|group| directory.create_group(&witness, &group, now_secs, now_ms))
            {
                Ok(created) => scim_json(201, &created),
                Err(refusal) => scim_error(&refusal),
            },
            _ => HttpResponse::method_not_allowed("GET, POST"),
        };
    }
    if let Some(id) = path.strip_prefix("/scim/v2/Users/")
        && !id.is_empty()
        && !id.contains('/')
    {
        return dispatch_user_item(
            directory,
            &witness,
            id,
            req,
            now_secs,
            now_ms,
            break_glass.as_ref(),
        );
    }
    if let Some(id) = path.strip_prefix("/scim/v2/Groups/")
        && !id.is_empty()
        && !id.contains('/')
    {
        return dispatch_group_item(
            directory,
            &witness,
            id,
            req,
            now_secs,
            now_ms,
            break_glass.as_ref(),
        );
    }
    scim_error(&Refusal::new(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "unknown SCIM route",
        format!("no SCIM route matches {method} {path}"),
    ))
}

#[derive(Clone)]
pub struct RevocableDirectoryAuthorizer {
    inner: PolicyEngine,
    directory: Arc<RwLock<IdentityDirectory>>,
    strict_directory_users: bool,
}

impl RevocableDirectoryAuthorizer {
    #[must_use]
    pub const fn new(
        inner: PolicyEngine,
        directory: Arc<RwLock<IdentityDirectory>>,
        strict_directory_users: bool,
    ) -> Self {
        Self {
            inner,
            directory,
            strict_directory_users,
        }
    }

    fn caller_active(&self, subject: &str) -> bool {
        let Some(actor) = current_actor(subject) else {
            return false;
        };
        let Ok(directory) = self.directory.read() else {
            return false;
        };
        directory.authorize_live_actor(&actor.user_id, &actor.roles, self.strict_directory_users)
    }
}

impl Authorizer for RevocableDirectoryAuthorizer {
    fn verifies_mandate(&self, actor: &str, evidence: &norn_ir::RuntimeObject) -> bool {
        self.caller_active(actor) && self.inner.verifies_mandate(actor, evidence)
    }

    fn with_timer_principal(
        &self,
        deliver: &mut dyn FnMut() -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        self.inner.with_timer_principal(deliver)
    }

    fn read(&self, request: &ReadRequest<'_>) -> Result<(), Refusal> {
        let subject = &request.access.principal().subject_id;
        if !self.caller_active(subject) {
            return Err(read_denied());
        }
        self.inner.read(request)
    }

    fn read_unconditional(&self, request: &ReadRequest<'_>) -> bool {
        let subject = &request.access.principal().subject_id;
        self.caller_active(subject) && self.inner.read_unconditional(request)
    }

    fn read_is_row_independent(&self, object_type: &str) -> bool {
        self.inner.read_is_row_independent(object_type)
    }

    fn supports_action_reference_lineage(&self, action: &norn_ir::ActionRoot) -> bool {
        self.inner.supports_action_reference_lineage(action)
    }

    fn action(
        &self,
        request: &norn_kernel::ActionAuthzRequest<'_>,
    ) -> Result<(), norn_kernel::ActionDenial> {
        if !self.caller_active(request.actor) {
            return Err(norn_kernel::ActionDenial::Forbidden {
                reason: codes::AUTHZ_DENIED.into(),
            });
        }
        self.inner.action(request)
    }

    fn refuses_caller(&self, request: &norn_kernel::ActionAuthzRequest<'_>) -> bool {
        !self.caller_active(request.actor) || self.inner.refuses_caller(request)
    }

    fn hides_target(&self, request: &norn_kernel::ActionAuthzRequest<'_>) -> bool {
        !self.caller_active(request.actor) || self.inner.hides_target(request)
    }

    fn action_read(
        &self,
        request: &norn_kernel::ActionReadAuthzRequest<'_>,
    ) -> Result<(), norn_kernel::ActionDenial> {
        if !self.caller_active(request.actor) {
            return Err(norn_kernel::ActionDenial::Invisible);
        }
        self.inner.action_read(request)
    }

    fn action_read_type(
        &self,
        request: &norn_kernel::ActionReadTypeAuthzRequest<'_>,
    ) -> Result<(), norn_kernel::ActionDenial> {
        if !self.caller_active(request.actor) {
            return Err(norn_kernel::ActionDenial::Invisible);
        }
        self.inner.action_read_type(request)
    }

    fn verified_principal(&self, actor: &str) -> Option<norn_cell::flow_run::RunStarter> {
        self.caller_active(actor)
            .then(|| self.inner.verified_principal(actor))
            .flatten()
    }

    fn authority_identity(&self) -> Option<(u64, String)> {
        self.inner.authority_identity()
    }

    fn requires_authority_identity(&self) -> bool {
        self.inner.requires_authority_identity()
    }

    fn authority_failure(&self) -> Option<String> {
        self.inner.authority_failure()
    }

    fn reveal(&self, actor: &str, marking_id: &str) -> bool {
        self.caller_active(actor) && self.inner.reveal(actor, marking_id)
    }

    fn declassify(&self, actor: &str, marking_id: &str) -> bool {
        self.caller_active(actor) && self.inner.declassify(actor, marking_id)
    }

    fn audits(&self, actor: &str) -> bool {
        self.caller_active(actor) && self.inner.audits(actor)
    }

    fn disclose_refusal_detail(&self, request: &RefusalDetailRequest<'_>) -> bool {
        self.caller_active(request.actor) && self.inner.disclose_refusal_detail(request)
    }

    fn authorize_automation_grant(
        &self,
        request: &AutomationGrantRequest<'_>,
    ) -> Result<VerifiedAutomationGrant, Refusal> {
        if !self.caller_active(request.actor) {
            return Err(read_denied());
        }
        self.inner.authorize_automation_grant(request)
    }

    fn authorize(&self, request: &AccessRequest<'_>) -> Result<(), Refusal> {
        let Some(actor) = request.actor else {
            return Err(read_denied());
        };
        if !self.caller_active(actor) {
            return Err(read_denied());
        }
        self.inner.authorize(request)
    }
}
