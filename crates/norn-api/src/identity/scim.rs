use std::fmt;

use http::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::refusal::Refusal;

pub const SCIM_USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const SCIM_GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const SCIM_PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const SCIM_LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCIM_ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

pub const MAX_SCIM_MEMBERS: usize = 4096;
pub const MAX_SCIM_PATCH_OPS: usize = 64;
const MAX_SCIM_ID_LEN: usize = 256;
const MAX_SCIM_TEXT_LEN: usize = 256;

const fn default_active() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimEmail {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimName {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimMeta {
    pub resource_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimUser {
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub external_id: String,
    pub user_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<ScimName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    #[serde(default = "default_active")]
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ScimMeta>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub member_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimGroup {
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub external_id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<ScimGroupMember>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ScimMeta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ScimPatchOpKind {
    Add,
    Replace,
    Remove,
}

impl<'de> Deserialize<'de> for ScimPatchOpKind {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OpVisitor;

        impl serde::de::Visitor<'_> for OpVisitor {
            type Value = ScimPatchOpKind;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("SCIM patch operation: add, replace, or remove")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                if value.eq_ignore_ascii_case("add") {
                    Ok(ScimPatchOpKind::Add)
                } else if value.eq_ignore_ascii_case("replace") {
                    Ok(ScimPatchOpKind::Replace)
                } else if value.eq_ignore_ascii_case("remove") {
                    Ok(ScimPatchOpKind::Remove)
                } else {
                    Err(E::custom("unsupported SCIM patch operation"))
                }
            }
        }

        deserializer.deserialize_str(OpVisitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimPatchOperation {
    pub op: ScimPatchOpKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimPatchOp {
    pub schemas: Vec<String>,
    #[serde(rename = "Operations")]
    pub operations: Vec<ScimPatchOperation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimListResponse<T> {
    pub schemas: Vec<String>,
    pub total_results: usize,
    pub start_index: usize,
    pub items_per_page: usize,
    #[serde(rename = "Resources")]
    pub resources: Vec<T>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimErrorResponse {
    pub schemas: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_type: Option<String>,
    pub detail: String,
}

impl ScimErrorResponse {
    #[must_use]
    pub fn from_refusal(refusal: &Refusal) -> Self {
        let scim_type = match refusal.status {
            400 => Some("invalidSyntax".to_owned()),
            409 => Some("mutability".to_owned()),
            _ => None,
        };
        Self {
            schemas: vec![SCIM_ERROR_SCHEMA.to_owned()],
            status: refusal.status.to_string(),
            scim_type,
            detail: refusal.message.clone(),
        }
    }
}

#[must_use]
pub fn valid_scim_external_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SCIM_ID_LEN
        && value.trim() == value
        && !value.contains(':')
        && !value.contains('/')
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        && norn_ir::mapping::source_acl::valid_external_id(value)
}

#[must_use]
pub fn valid_scim_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SCIM_TEXT_LEN
        && value.trim() == value
        && !value.bytes().any(|byte| byte.is_ascii_control())
}

impl ScimUser {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !self.schemas.iter().any(|schema| schema == SCIM_USER_SCHEMA) {
            return Err(Refusal::invalid(
                "SCIM User must include urn:ietf:params:scim:schemas:core:2.0:User",
            ));
        }
        if !valid_scim_external_id(&self.external_id) {
            return Err(Refusal::invalid("SCIM User requires a valid externalId"));
        }
        if !valid_scim_text(&self.user_name) {
            return Err(Refusal::invalid("SCIM User requires a valid userName"));
        }
        if let Some(display) = self.display_name.as_deref()
            && !valid_scim_text(display)
        {
            return Err(Refusal::invalid("SCIM User displayName is invalid"));
        }
        for email in &self.emails {
            if !valid_scim_text(&email.value) {
                return Err(Refusal::invalid("SCIM User email value is invalid"));
            }
        }
        Ok(())
    }
}

impl ScimGroup {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !self
            .schemas
            .iter()
            .any(|schema| schema == SCIM_GROUP_SCHEMA)
        {
            return Err(Refusal::invalid(
                "SCIM Group must include urn:ietf:params:scim:schemas:core:2.0:Group",
            ));
        }
        if !valid_scim_external_id(&self.external_id) {
            return Err(Refusal::invalid("SCIM Group requires a valid externalId"));
        }
        if !valid_scim_text(&self.display_name) {
            return Err(Refusal::invalid("SCIM Group requires a valid displayName"));
        }
        if self.members.len() > MAX_SCIM_MEMBERS {
            return Err(Refusal::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "scim.members_limit_exceeded",
                "SCIM Group member count exceeds limit",
                format!("maximum allowed members is {MAX_SCIM_MEMBERS}"),
            ));
        }
        for member in &self.members {
            if !valid_scim_text(&member.value) {
                return Err(Refusal::invalid("SCIM Group member value is invalid"));
            }
        }
        Ok(())
    }
}

impl ScimPatchOp {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !self
            .schemas
            .iter()
            .any(|schema| schema == SCIM_PATCH_SCHEMA)
        {
            return Err(Refusal::invalid(
                "SCIM PatchOp must include urn:ietf:params:scim:api:messages:2.0:PatchOp",
            ));
        }
        if self.operations.is_empty() || self.operations.len() > MAX_SCIM_PATCH_OPS {
            return Err(Refusal::invalid(
                "SCIM PatchOp must contain between 1 and 64 operations",
            ));
        }
        Ok(())
    }
}

pub(crate) fn parse_member_filter_value(path: &str) -> Option<&str> {
    let inner = path
        .strip_prefix("members[")
        .and_then(|rest| rest.strip_suffix(']'))?
        .trim();
    let rest = inner.strip_prefix("value")?.trim_start();
    let rest = rest.strip_prefix("eq")?.trim_start();
    let member = rest.strip_prefix('"')?.strip_suffix('"')?;
    (!member.is_empty() && !member.contains('"')).then_some(member)
}
