use norn_ir::entity_v2::object::ObjectTypeDef;

use super::law_flow::{self, canonical_declassify_rule};
use super::{
    ActionFlows, ArtifactEnvelope, Audit, BTreeMap, BTreeSet, CoreProgram, EXT, LabelExpr,
    LabelSet, MarkingId, ObjectTypeName, Op, ProgramFacts, PropertyId, ReadPath, Sink, Value,
    World, WriteTarget, admit_rule_cached, aliases, approved, at, each_op, extensions, member,
    programs, snapshot_env, strings,
};
use crate::ifc::flow_core::covers;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MarkedPlace {
    pub object_type: String,
    pub property: Option<String>,
}

impl MarkedPlace {
    #[must_use]
    pub fn whole(object_type: &str) -> Self {
        Self {
            object_type: object_type.to_owned(),
            property: None,
        }
    }

    #[must_use]
    pub fn field(object_type: &str, property: &str) -> Self {
        Self {
            object_type: object_type.to_owned(),
            property: Some(property.to_owned()),
        }
    }
}

impl std::fmt::Display for MarkedPlace {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.object_type)?;
        self.property
            .as_ref()
            .map_or(Ok(()), |property| write!(out, ".{property}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CopiedMarking {
    pub to: MarkedPlace,
    pub from: MarkedPlace,
    pub marking: MarkingId,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Source {
    place: MarkedPlace,
    released: Option<MarkingId>,
}

type Sources = BTreeSet<Source>;
type FlowsFrom<'a> = Vec<(Option<&'a MarkingId>, &'a BTreeSet<MarkedPlace>)>;

#[derive(Debug, Clone, Default)]
pub struct ValueFlows {
    into: BTreeMap<Source, BTreeSet<MarkedPlace>>,
    unread: BTreeSet<String>,
}

struct Written {
    target: (String, String),
    sources: Option<Sources>,
}

fn row_paths(label: &LabelExpr, out: &mut BTreeSet<ReadPath>) {
    match label {
        LabelExpr::Static { .. } | LabelExpr::LinkMarkings { .. } => {}
        LabelExpr::RowMarkings { path } => {
            out.insert(path.clone());
        }
        LabelExpr::Join { parts } => parts.iter().for_each(|part| row_paths(part, out)),
        LabelExpr::Endorsed { label } => row_paths(label, out),
    }
}

impl World {
    fn places(
        &self,
        aliases: &BTreeMap<String, String>,
        path: &ReadPath,
    ) -> Option<Vec<MarkedPlace>> {
        let mut object_type = aliases.get(&path.alias)?.clone();
        let mut places = vec![MarkedPlace::whole(&object_type)];
        for hop in &path.hops {
            let links = at(self.objects.get(&object_type)?, "/links");
            object_type = at(member(links, hop.as_str()), "/target")
                .as_str()?
                .to_owned();
            places.push(MarkedPlace::whole(&object_type));
        }
        places.push(MarkedPlace::field(&object_type, path.property.as_str()));
        Some(places)
    }

    fn sources(
        &self,
        aliases: &BTreeMap<String, String>,
        read: impl IntoIterator<Item = (ReadPath, Option<MarkingId>)>,
    ) -> Option<Sources> {
        let mut sources = Sources::new();
        for (path, released) in read {
            let places = self.places(aliases, &path)?.into_iter();
            sources.extend(places.map(|place| Source {
                place,
                released: released.clone(),
            }));
        }
        Some(sources)
    }

    fn read_by(
        &self,
        facts: &ProgramFacts,
        aliases: &BTreeMap<String, String>,
        audit: &Audit<'_>,
    ) -> Option<Sources> {
        let core = facts.admitted().program();
        let approved = approved(core, audit.grants);
        let target = WriteTarget {
            object_type: ObjectTypeName(String::new()),
            property: PropertyId(String::new()),
            value: core.body.result,
            sink: LabelSet::default(),
        };
        let flows = ActionFlows {
            preconditions: &[],
            identity: &[],
            writes: std::slice::from_ref(&target),
            governing: &[],
            declassify: audit.guard(&approved),
            schema: &self.schema(core, aliases),
        };
        let summary = facts.summarize(&self.catalog, &flows).summary;
        let written = summary.writes.iter().map(|site| (&site.label, None));
        let released = summary.declassify.iter().map(|site| {
            let named = canonical_declassify_rule(&site.rule);
            (&site.from, named.map(|(marking, _)| marking))
        });
        let mut read = Vec::new();
        for (label, released) in written.chain(released) {
            let mut paths = BTreeSet::new();
            row_paths(label, &mut paths);
            let released = released.map(|marking| MarkingId(marking.to_owned()));
            read.extend(paths.into_iter().map(|path| (path, released.clone())));
        }
        self.sources(aliases, read)
    }

    fn value_flows(&self, action_id: &str, payload: &Value, action: &Value) -> Vec<Written> {
        let scope = strings(at(payload, "/scopeRequired"));
        let audit = self.audit((action_id, payload, action), &scope);
        let aliases = aliases(action);
        let core_env = snapshot_env(aliases.keys().cloned());
        let programs = programs(action);
        let admitted: Vec<_> = programs
            .iter()
            .map(|program| admit_rule_cached(program.rule, &core_env))
            .collect();
        let mut found: BTreeMap<(String, String), Written> = BTreeMap::new();
        for (program, cached) in programs.iter().zip(&admitted) {
            let Sink::Write {
                binding,
                object_type,
                property,
            } = &program.sink
            else {
                continue;
            };
            let facts = cached.as_ref().ok();
            let sources = facts.and_then(|(_, facts)| {
                let mut sources = self.read_by(facts, &aliases, &audit)?;
                sources.extend(reviewed(action, facts));
                Some(sources)
            });
            let key = (binding.clone(), property.clone());
            match found.get_mut(&key) {
                None => {
                    let target = (object_type.clone(), property.clone());
                    found.insert(key, Written { target, sources });
                }
                Some(written) => {
                    written.sources = written.sources.take().zip(sources).map(|(held, more)| {
                        let both = held.into_iter().chain(more);
                        both.collect()
                    });
                }
            }
        }
        let writes = self.writes(&programs, &admitted, &aliases, &audit);
        let deciding = self.deciding_sources(action, &writes, &found);
        for written in found.values_mut() {
            written.sources =
                written
                    .sources
                    .take()
                    .zip(deciding.as_ref())
                    .map(|(mut sources, deciding)| {
                        sources.extend(deciding.iter().cloned());
                        sources
                    });
        }
        found.into_values().collect()
    }

    fn deciding_sources(
        &self,
        action: &Value,
        writes: &law_flow::Writes,
        found: &BTreeMap<(String, String), Written>,
    ) -> Option<Sources> {
        let mut deciding = Sources::new();
        for (binding, object_type, law) in self.deciding_laws(action, writes) {
            let mut paths = BTreeSet::new();
            each_op(&law.payload.program, &mut |op| {
                if let Op::Read { path } | Op::Exists { path } = op {
                    paths.insert(path.clone());
                }
            });
            for path in paths {
                if law.reads_written(&path, binding, writes).is_some() {
                    let key = (binding.to_owned(), path.property.as_str().to_owned());
                    deciding.extend(found.get(&key)?.sources.clone()?);
                    deciding.insert(Source {
                        place: MarkedPlace::whole(object_type),
                        released: None,
                    });
                } else {
                    deciding.extend(self.sources(&law.slice_aliases, [(path, None)])?);
                }
            }
        }
        Some(deciding)
    }

    fn narrower(&self) -> BTreeMap<&str, BTreeSet<&str>> {
        let mut narrower: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for name in self.objects.keys() {
            let kinds = self.contracts.kinds(name).into_iter();
            for kind in kinds.chain([name.as_str()]) {
                narrower.entry(kind).or_default().insert(name);
            }
        }
        narrower
    }
}

fn reviewed(action: &Value, facts: &ProgramFacts) -> Sources {
    let review = at(action, "/review");
    let mapped = at(review, "/inputs").as_object();
    let params = facts.admitted().program().params.iter();
    let named = params
        .filter(|param| mapped.is_some_and(|inputs| inputs.contains_key(&param.name)))
        .count();
    let subject = at(review, "/subjectType").as_str();
    let evidence = subject.zip(at(review, "/graphProperty").as_str());
    let Some((object_type, property)) = evidence.filter(|_| named > 0) else {
        return Sources::new();
    };
    [
        MarkedPlace::whole(object_type),
        MarkedPlace::field(object_type, property),
    ]
    .into_iter()
    .map(|place| Source {
        place,
        released: None,
    })
    .collect()
}

type Derived = Vec<(ObjectTypeName, PropertyId, PropertyId)>;

fn derived_fields(artifacts: &[ArtifactEnvelope], unread: &mut BTreeSet<String>) -> Derived {
    let mut found = Derived::new();
    for artifact in artifacts {
        let payload = super::payload_json(artifact);
        let Some(stated) = payload.get("objectType") else {
            continue;
        };
        let Ok(object) = serde_json::from_value::<ObjectTypeDef>(stated.clone()) else {
            let name = at(stated, "/name").as_str();
            unread.insert(name.unwrap_or(&artifact.artifact_id).to_owned());
            continue;
        };
        for property in &object.properties {
            let program = property.computed.iter();
            let read = program.flat_map(CoreProgram::read_paths);
            found.extend(read.map(|path| {
                let from = path.property;
                (object.name.clone(), from, property.id.clone())
            }));
        }
        for key in &object.identity {
            let series = key.naming_series.iter();
            for from in series.flat_map(|series| &series.scope_fields) {
                let generated = key.properties.iter();
                found.extend(generated.map(|to| (object.name.clone(), from.clone(), to.clone())));
            }
        }
    }
    found
}

fn earlier_form(artifact: &ArtifactEnvelope) -> Option<String> {
    let payload = super::payload_json(artifact);
    let current = at(&payload, EXT).get("action").is_some();
    if artifact.kind() != norn_ir::ArtifactKind::Action || current {
        return None;
    }
    let writes = [
        "effectProgram",
        "synchronousRule",
        "quantityEffect",
        "writes",
        "createLinks",
    ]
    .into_iter()
    .filter_map(|part| payload.get(part))
    .any(|part| !part.is_null() && part.as_array().is_none_or(|parts| !parts.is_empty()));
    let action_id = at(&payload, "/actionId").as_str();
    writes.then(|| action_id.unwrap_or(&artifact.artifact_id).to_owned())
}

impl ValueFlows {
    pub fn add(&mut self, artifacts: &[ArtifactEnvelope]) {
        let world = World::new(&artifacts.iter().collect::<Vec<_>>());
        let narrower = world.narrower();
        let each = |place: &MarkedPlace| -> Vec<MarkedPlace> {
            let names = narrower.get(place.object_type.as_str());
            let names = names.into_iter().flatten().copied();
            names
                .map(|name| MarkedPlace {
                    object_type: name.to_owned(),
                    property: place.property.clone(),
                })
                .chain([place.clone()])
                .collect()
        };
        let mut flow = |source: &Source, to: &MarkedPlace| {
            for place in each(&source.place) {
                let released = source.released.clone();
                self.into
                    .entry(Source { place, released })
                    .or_default()
                    .extend(each(to));
            }
        };
        let mut unread: BTreeSet<String> = artifacts.iter().filter_map(earlier_form).collect();
        for (object_type, from, to) in derived_fields(artifacts, &mut unread) {
            let source = Source {
                place: MarkedPlace::field(object_type.as_str(), from.as_str()),
                released: None,
            };
            flow(
                &source,
                &MarkedPlace::field(object_type.as_str(), to.as_str()),
            );
        }
        for (_, payload) in extensions(artifacts) {
            let Some(action) = at(&payload, EXT).get("action") else {
                continue;
            };
            let action_id = at(action, "/contract/actionId")
                .as_str()
                .unwrap_or_default();
            for written in world.value_flows(action_id, &payload, action) {
                let Some(sources) = written.sources else {
                    unread.insert(action_id.to_owned());
                    continue;
                };
                let (object_type, property) = &written.target;
                let to = MarkedPlace::field(object_type, property);
                for source in &sources {
                    flow(source, &to);
                }
            }
        }
        self.unread.extend(unread);
    }

    #[must_use]
    pub const fn unread(&self) -> &BTreeSet<String> {
        &self.unread
    }

    #[must_use]
    pub fn reached(
        &self,
        added: &BTreeMap<MarkedPlace, BTreeSet<MarkingId>>,
        now: &BTreeMap<MarkedPlace, BTreeSet<MarkingId>>,
    ) -> BTreeSet<CopiedMarking> {
        let mut into: BTreeMap<&MarkedPlace, FlowsFrom<'_>> = BTreeMap::new();
        for (source, to) in &self.into {
            let flows = into.entry(&source.place).or_default();
            flows.push((source.released.as_ref(), to));
        }
        let mut open = Vec::new();
        for (place, markings) in added {
            open.extend(markings.iter().map(|marking| (place, place, marking)));
        }
        let mut seen = BTreeSet::new();
        let mut found = BTreeSet::new();
        while let Some((place, from, marking)) = open.pop() {
            if !seen.insert((place, from, marking)) {
                continue;
            }
            let covering = |held: &MarkingId| covers(held.as_str(), marking.as_str());
            for (released, targets) in into.get(place).into_iter().flatten() {
                if released.is_some_and(covering) {
                    continue;
                }
                for to in *targets {
                    let held = now.get(to);
                    if held.is_some_and(|held| !held.iter().any(covering)) {
                        found.insert(CopiedMarking {
                            to: to.clone(),
                            from: from.clone(),
                            marking: marking.clone(),
                        });
                    }
                    open.push((to, from, marking));
                }
            }
        }
        found
    }
}
