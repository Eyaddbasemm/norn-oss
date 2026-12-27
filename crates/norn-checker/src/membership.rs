use std::collections::BTreeSet;

use norn_ir::{
    ArtifactEnvelope, ArtifactKind, MembershipRoot, PropertyId, PropertyType, V2_EXTENSION_SLOT,
};

use crate::Diagnostic;
use crate::entity_instance::{EffectiveKind, EffectiveObjectType};
use crate::entity_scopes::ScopedViews;

#[derive(Clone, Copy)]
enum Holds {
    Caller,
    Choice,
    Day,
}

impl Holds {
    const fn accepts(self, kind: &EffectiveKind) -> bool {
        matches!(
            (self, kind),
            (
                Self::Caller | Self::Choice,
                EffectiveKind::Base(PropertyType::Text { .. })
            ) | (Self::Choice, EffectiveKind::Base(PropertyType::Enum { .. }))
                | (Self::Day, EffectiveKind::Base(PropertyType::Date {}))
        )
    }

    const fn wanted(self) -> &'static str {
        match self {
            Self::Caller => "a stored text property without a marking",
            Self::Choice => "a stored text or enum property without a marking",
            Self::Day => "a stored date property without a marking",
        }
    }
}

fn distinct(values: &[String]) -> bool {
    let mut seen = BTreeSet::new();
    values
        .iter()
        .all(|value| !value.is_empty() && value.trim() == value && seen.insert(value))
}

fn declaration_faults(root: &MembershipRoot) -> Vec<(&'static str, &'static str)> {
    let mut faults = Vec::new();
    for (values, pointer) in [
        (&root.active, "/payload/active"),
        (&root.keepers.any_of, "/payload/keepers/anyOf"),
    ] {
        if values.is_empty() {
            faults.push((pointer, "the list is empty, so nobody could have access"));
        } else if !distinct(values) {
            faults.push((pointer, "a value is blank, padded or repeated"));
        }
    }
    if !distinct(&root.without_record) {
        faults.push((
            "/payload/withoutRecord",
            "a caller is blank, padded or repeated",
        ));
    }
    if norn_core::temporal::validate_timezone(&root.timezone).is_err() {
        faults.push((
            "/payload/timezone",
            "the time zone is not in the pinned IANA database",
        ));
    }
    faults
}

fn property_faults(
    artifact: &ArtifactEnvelope,
    root: &MembershipRoot,
    held: &EffectiveObjectType,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut check = |id: &PropertyId, holds: Holds, values: &[String], pointer: &str| {
        let Some(property) = held.property(id.as_str()) else {
            out.push(Diagnostic::artifact_error(
                "membership.admission.unknown_property",
                format!(
                    "the membership declaration names a property its object type does not have: {} has no {:?}",
                    root.object_type.as_str(),
                    id.as_str()
                ),
                artifact,
                pointer,
            ));
            return;
        };
        if property.is_computed() || !property.markings.is_empty() || !holds.accepts(&property.kind)
        {
            out.push(Diagnostic::artifact_error(
                "membership.admission.property_kind",
                format!(
                    "a membership property has a kind the declaration cannot use: {:?} must be {}",
                    id.as_str(),
                    holds.wanted()
                ),
                artifact,
                pointer,
            ));
            return;
        }
        if let EffectiveKind::Base(PropertyType::Enum { values: declared }) = &property.kind {
            for value in values {
                if !declared.iter().any(|known| known.value == *value) {
                    out.push(Diagnostic::artifact_error(
                        "membership.admission.unknown_value",
                        format!(
                            "the membership declaration names a value its enum property does not declare: {:?} has no {value:?}",
                            id.as_str()
                        ),
                        artifact,
                        pointer,
                    ));
                }
            }
        }
    };
    check(&root.subject, Holds::Caller, &[], "/payload/subject");
    check(&root.status, Holds::Choice, &root.active, "/payload/status");
    check(
        &root.keepers.property,
        Holds::Choice,
        &root.keepers.any_of,
        "/payload/keepers/property",
    );
    if let Some(from) = &root.from {
        check(from, Holds::Day, &[], "/payload/from");
    }
    if let Some(until) = &root.until {
        check(until, Holds::Day, &[], "/payload/until");
    }
    out
}

fn review_evidence(artifact: &ArtifactEnvelope) -> Option<String> {
    let payload = artifact.payload.to_json_value();
    [
        "extensions",
        V2_EXTENSION_SLOT,
        "action",
        "review",
        "subjectType",
    ]
    .into_iter()
    .try_fold(&payload, |held, name| held.as_object()?.get(name))?
    .as_str()
    .map(str::to_owned)
}

fn declared(set: &[ArtifactEnvelope]) -> impl Iterator<Item = (&ArtifactEnvelope, MembershipRoot)> {
    set.iter()
        .filter(|artifact| artifact.kind() == ArtifactKind::Membership)
        .filter_map(|artifact| {
            let root = artifact.payload.to_json_value().decode();
            Some((artifact, root.ok()?))
        })
}

fn reviewed(set: &[ArtifactEnvelope]) -> Vec<(&ArtifactEnvelope, String)> {
    set.iter()
        .filter_map(|artifact| Some((artifact, review_evidence(artifact)?)))
        .collect()
}

fn evidence_faults(
    artifacts: &[ArtifactEnvelope],
    base: &[ArtifactEnvelope],
    views: &ScopedViews<'_>,
) -> Vec<Diagnostic> {
    let overlap = |at: &ArtifactEnvelope, root: &MembershipRoot, subject: &str| {
        let catalog = views.known(at).catalog();
        let of = |name: &str| catalog.target_types(name).unwrap_or_default();
        !of(root.object_type.as_str()).is_disjoint(&of(subject))
    };
    let fault = |at: &ArtifactEnvelope, subject: &str, pointer: &str| {
        Diagnostic::artifact_error(
            "membership.validation.invalid_declaration",
            format!(
                "a membership declaration cannot be applied: an action reviews {subject:?} as evidence, so its records cannot say who has access"
            ),
            at,
            pointer,
        )
    };
    let (own, installed) = (reviewed(artifacts), reviewed(base));
    let mut out = Vec::new();
    for (at, root) in declared(artifacts) {
        let subjects: BTreeSet<&str> = own
            .iter()
            .chain(&installed)
            .map(|(_action, subject)| subject.as_str())
            .filter(|subject| overlap(at, &root, subject))
            .collect();
        out.extend(
            subjects
                .into_iter()
                .map(|subject| fault(at, subject, "/payload/objectType")),
        );
    }
    let place = format!("{}/action/review/subjectType", crate::v2_ext::SLOT);
    for (_declaration, root) in declared(base) {
        for (action, subject) in &own {
            if overlap(action, &root, subject) {
                out.push(fault(action, subject, &place));
            }
        }
    }
    out
}

pub(crate) fn check_set(
    artifacts: &[ArtifactEnvelope],
    base: &[ArtifactEnvelope],
    views: &ScopedViews<'_>,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let mut declared = base
        .iter()
        .chain(artifacts)
        .filter(|artifact| artifact.kind() == ArtifactKind::Membership);
    let first = declared.next();
    for extra in declared {
        out.push(Diagnostic::artifact_error(
            "membership.admission.several_declarations",
            format!(
                "a workspace has one membership declaration, and this set has more: {:?} is already one",
                first.map_or("", |artifact| artifact.artifact_id.as_str())
            ),
            extra,
            "/kind",
        ));
    }
    for artifact in artifacts {
        if artifact.kind() != ArtifactKind::Membership {
            continue;
        }
        let Ok(root) = artifact.payload.to_json_value().decode::<MembershipRoot>() else {
            continue;
        };
        for (pointer, detail) in declaration_faults(&root) {
            out.push(Diagnostic::artifact_error(
                "membership.validation.invalid_declaration",
                format!("a membership declaration cannot be applied: {detail}"),
                artifact,
                pointer,
            ));
        }
        match views
            .known(artifact)
            .catalog()
            .object_type_named(root.object_type.as_str())
        {
            Some(Ok(held)) => out.extend(property_faults(artifact, &root, held)),
            Some(Err(_)) => {}
            None => out.push(Diagnostic::artifact_error(
                "membership.admission.unknown_type",
                format!(
                    "the membership declaration names an object type that neither the set nor the installed base declares: {:?}",
                    root.object_type.as_str()
                ),
                artifact,
                "/payload/objectType",
            )),
        }
    }
    out.extend(evidence_faults(artifacts, base, views));
    out
}
