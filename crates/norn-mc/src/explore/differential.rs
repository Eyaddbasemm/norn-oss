use std::collections::{BTreeMap, BTreeSet};

use norn_ir::v2::claims::ClaimRef;
use norn_ir::v2::core::{CoreProgram, ReadPath};
use norn_ir::v2::ty::{CoreType, IntRange};
use norn_ir::{ConsumptionMode, ObjectTypeName, PropertyId, TransitionId};

use super::{Compiled, Graph, McOutcome, StateIndex, StepError, check, replay_compiled};
use crate::{
    ActionModel, ClaimStatus, FairnessMode, FieldDomain, FieldSpec, FieldValue, LawSpec,
    LifecycleModel, McConfig, McError, McModel, McProgram, ObjectTypeModel, PreparedModel,
    Property, StepLabel, TransitionModel, Update, Write,
};

fn row() -> ClaimRef {
    ClaimRef {
        object_type: ObjectTypeName("test.Row".into()),
        object_id: "one".into(),
    }
}

fn path(name: &str) -> ReadPath {
    ReadPath {
        alias: "r".into(),
        hops: Vec::new(),
        property: PropertyId(name.into()),
    }
}

fn model(fields: &[(&str, FieldDomain, FieldValue)]) -> McModel {
    let ty = ObjectTypeModel {
        consumption: ConsumptionMode::Affine,
        lifecycle: None,
        fields: fields
            .iter()
            .map(|(name, domain, initial)| {
                (
                    path(name).property,
                    FieldSpec {
                        domain: domain.clone(),
                        initial: initial.clone(),
                    },
                )
            })
            .collect(),
    };
    McModel {
        types: BTreeMap::from([(row().object_type, ty)]),
        initial: BTreeMap::from([(row(), BTreeMap::new())]),
        ..McModel::default()
    }
}

fn action(name: &str, writes: Vec<(&str, Update)>) -> ActionModel {
    ActionModel {
        name: name.into(),
        bindings: BTreeMap::from([("r".into(), row())]),
        writes: writes
            .into_iter()
            .map(|(field, update)| Write {
                target: path(field),
                update,
            })
            .collect(),
        ..ActionModel::default()
    }
}

fn config() -> McConfig {
    McConfig {
        max_depth: 16,
        max_states: 512,
        enable_por: false,
        fairness: FairnessMode::None,
    }
}

fn read(field: &str, ty: CoreType) -> Result<McProgram, McError> {
    McProgram::admit(CoreProgram::direct_read("r", field, ty), &["r"])
}

fn differential(model: &McModel) -> Result<usize, McError> {
    let compiled = Compiled::new(model)?;
    assert_eq!(compiled.laws_by_step.len(), compiled.steps.len());
    let mut scratch = compiled.plan.scratch();
    let mut next = vec![0; compiled.layout.words_per_state()];
    let mut seen = BTreeSet::new();
    let mut stack = vec![compiled.initial.clone()];
    while let Some(state) = stack.pop() {
        if !seen.insert(state.clone()) {
            continue;
        }
        let words = compiled.layout.encode(&state)?;
        assert_eq!(compiled.layout.decode(&words)?, state);
        assert_eq!(
            compiled.plan.settled(&words),
            crate::state::settled(model, &state)
        );
        assert_eq!(
            compiled
                .plan
                .violation(0..compiled.laws.len(), &words, &mut scratch),
            crate::state::law_violation(&compiled.laws, &state)
        );
        for (step, affected) in compiled.laws_by_step.iter().enumerate() {
            let enabled = compiled.enabled(&state, step);
            assert_eq!(compiled.plan.enabled(step, &words, &mut scratch), enabled);
            if enabled != Ok(true) {
                continue;
            }
            next.fill(u64::MAX);
            let actual = match compiled.plan.fire(step, &words, &mut next, &mut scratch) {
                Ok(()) => Ok(compiled.layout.decode(&next)?),
                Err(StepError::Refused(fault)) => Err(fault),
                Err(StepError::Encoding(error)) => return Err(error),
            };
            let expected = compiled.fire(&state, step);
            assert_eq!(actual, expected);
            if let Ok(after) = expected {
                assert_eq!(next, compiled.layout.encode(&after)?);
                assert_eq!(
                    compiled
                        .plan
                        .violation(affected.iter().copied(), &next, &mut scratch),
                    crate::state::law_violation_subset(
                        &compiled.laws,
                        affected.iter().copied(),
                        &after
                    )
                );
                stack.push(after);
            }
        }
    }
    Ok(seen.len())
}

#[test]
fn swap_reads_the_whole_prestate_at_every_word_alignment() -> Result<(), McError> {
    let int = FieldDomain::Int {
        lo: i64::MIN,
        hi: i64::MAX,
    };
    let copy = |name| {
        read(
            name,
            CoreType::Int(IntRange {
                lo: i64::MIN,
                hi: i64::MAX,
            }),
        )
        .map(|program| Update::Core(Box::new(program)))
    };
    let swap = action("swap", vec![("x", copy("y")?), ("y", copy("x")?)]);
    for padding in 0..64 {
        let mut m = model(&[
            ("x", int.clone(), FieldValue::Int(i64::MIN)),
            ("y", int.clone(), FieldValue::Int(i64::MAX)),
            ("z", FieldDomain::Bool, FieldValue::Bool(true)),
        ]);
        for ty in m.types.values_mut() {
            for bit in 0..padding {
                ty.fields.insert(
                    PropertyId(format!("a{bit}")),
                    FieldSpec {
                        domain: FieldDomain::Bool,
                        initial: FieldValue::Bool(true),
                    },
                );
            }
        }
        m.actions.push(swap.clone());
        assert_eq!(differential(&m)?, 2);
        let full = check(&m, &config())?;
        assert_eq!(
            (full.stats.states_explored, full.stats.edges_explored),
            (2, 2)
        );
    }
    Ok(())
}

#[test]
fn unknown_enum_cannot_alias_zero_or_hide_a_later_overflow() -> Result<(), McError> {
    let bad = FieldValue::Enum("unknown".into());
    let mut m = model(&[
        (
            "code",
            FieldDomain::Enum(BTreeSet::from(["first".into()])),
            FieldValue::Enum("first".into()),
        ),
        (
            "n",
            FieldDomain::Int {
                lo: i64::MIN,
                hi: i64::MAX,
            },
            FieldValue::Int(i64::MAX),
        ),
    ]);
    m.actions
        .push(action("bad", vec![("code", Update::Set(bad.clone()))]));
    let compiled = Compiled::new(&m)?;
    let mut invalid = compiled.initial.clone();
    for instance in invalid.objects.values_mut().flat_map(BTreeMap::values_mut) {
        instance.fields.insert(path("code").property, bad.clone());
    }
    compiled.layout.encode(&compiled.initial)?;
    assert!(compiled.layout.encode(&invalid).is_err());
    for property in ["code", "n"] {
        if property == "n" {
            for step in &mut m.actions {
                step.writes.push(Write {
                    target: path("n"),
                    update: Update::Add(1),
                });
            }
        }
        assert_eq!(differential(&m)?, 1);
        let report = check(&m, &config())?;
        let McOutcome::Violation(mut trace) = report.outcome else {
            return Err(McError::Invalid("expected domain refusal".into()));
        };
        assert_eq!(report.stats.states_explored, 1);
        assert_eq!(
            trace.violated_property,
            Property::Domain {
                object: row(),
                property: path(property).property
            }
        );
        let compiled = Compiled::new(&m)?;
        replay_compiled(&compiled, &trace, true)?;
        trace.violated_property = Property::DeadlockFreedom;
        assert!(replay_compiled(&compiled, &trace, true).is_err());
    }
    Ok(())
}

#[test]
fn production_defaults_and_constraint_precedence() -> Result<(), McError> {
    let mut m = model(&[
        ("a", FieldDomain::Bool, FieldValue::Bool(true)),
        ("b", FieldDomain::Bool, FieldValue::Bool(false)),
    ]);
    m.initial.clear();
    let mut create = action(
        "create",
        vec![
            ("a", Update::Set(FieldValue::Bool(false))),
            ("b", Update::Core(Box::new(read("a", CoreType::Bool)?))),
        ],
    );
    create.store_gated = true;
    create.claims.produce.insert("r".into());
    for name in ["constraint", "safety"] {
        m.laws.push(LawSpec::WhilePresent {
            name: name.into(),
            aliases: create.bindings.clone(),
            program: Box::new(read("a", CoreType::Bool)?),
        });
    }
    m.actions.push(create);
    assert_eq!(differential(&m)?, 2);
    let run = |both| {
        PreparedModel::new(&m)?
            .constrain_successors_to_laws(|name| both || name == "constraint")
            .check_initial(&m.initial, &config(), true)
    };
    let filtered = run(true)?;
    assert_eq!(
        (
            filtered.stats.states_explored,
            filtered.stats.edges_explored
        ),
        (1, 0)
    );
    let McOutcome::Violation(trace) = run(false)?.outcome else {
        return Err(McError::Invalid("expected safety".into()));
    };
    assert_eq!(
        trace.violated_property,
        Property::Law {
            name: "safety".into()
        }
    );
    assert_eq!(
        trace
            .steps
            .last()
            .and_then(|step| step.after.as_ref())
            .and_then(|after| after.field(&row(), &path("b").property)),
        Some(&FieldValue::Bool(true))
    );
    replay_compiled(&Compiled::new(&m)?, &trace, true)
}

#[test]
fn budget_stops_mid_batch_after_counting_duplicate_edges() -> Result<(), McError> {
    let mut m = model(&[
        ("open", FieldDomain::Bool, FieldValue::Bool(false)),
        ("n", FieldDomain::Int { lo: 0, hi: 4 }, FieldValue::Int(0)),
    ]);
    m.actions.push(action(
        "open",
        vec![("open", Update::Set(FieldValue::Bool(true)))],
    ));
    for (index, value) in [1, 2, 2, 3, 4].into_iter().enumerate() {
        let mut branch = action(
            &format!("branch{index}"),
            vec![("n", Update::Set(FieldValue::Int(value)))],
        );
        branch.guard = Some(read("open", CoreType::Bool)?);
        m.actions.push(branch);
    }
    let n = differential(&m)?;
    assert_eq!(n, 6);
    for enable_por in [false, true] {
        for (max_states, edges) in [
            (n.saturating_sub(2), 5),
            (n.saturating_sub(1), 6),
            (n, 31),
            (n.saturating_add(1), 31),
        ] {
            let report = check(
                &m,
                &McConfig {
                    enable_por,
                    max_states,
                    ..config()
                },
            )?;
            let expected = if max_states < n {
                McOutcome::BudgetExceeded {
                    states_explored: max_states,
                    max_states,
                }
            } else {
                McOutcome::VerifiedBounded {
                    states_explored: n,
                    max_depth: 2,
                }
            };
            assert_eq!(report.outcome, expected);
            assert_eq!(report.stats.states_explored, max_states.min(n));
            assert_eq!(report.stats.edges_explored, edges);
            assert_eq!(report.stats.max_depth_reached, 2);
            assert!(!report.stats.depth_truncated);
        }
    }
    Ok(())
}

#[test]
fn duplicate_edges_budget_horizon_and_first_path() -> Result<(), McError> {
    let mut m = model(&[("a", FieldDomain::Bool, FieldValue::Bool(false))]);
    for name in ["first", "second"] {
        m.actions.push(action(
            name,
            vec![("a", Update::Set(FieldValue::Bool(true)))],
        ));
    }
    let n = differential(&m)?;
    assert_eq!(n, 2);
    for enable_por in [false, true] {
        let limits = McConfig {
            enable_por,
            ..config()
        };
        for max_states in [0, n.saturating_sub(1), n, n.saturating_add(1)] {
            let report = check(
                &m,
                &McConfig {
                    max_states,
                    ..limits
                },
            )?;
            let expected = if max_states < n {
                McOutcome::BudgetExceeded {
                    states_explored: max_states,
                    max_states,
                }
            } else {
                McOutcome::VerifiedBounded {
                    states_explored: n,
                    max_depth: 1,
                }
            };
            assert_eq!(report.outcome, expected);
            assert_eq!(report.stats.states_explored, max_states.min(n));
            assert_eq!(
                report.stats.edges_explored,
                if max_states < n { 0 } else { 4 }
            );
        }
        for max_depth in 0..=1 {
            let report = check(
                &m,
                &McConfig {
                    max_depth,
                    ..limits
                },
            )?;
            assert_eq!(
                report.outcome,
                McOutcome::BoundedExhausted {
                    states_explored: max_depth.saturating_add(1),
                    max_depth
                }
            );
        }
    }
    let mut fail = action("fail", vec![("a", Update::Set(FieldValue::Int(1)))]);
    fail.guard = Some(read("a", CoreType::Bool)?);
    m.actions.push(fail);
    let compiled = Compiled::new(&m)?;
    let mut expected = compiled.initial.clone();
    for instance in expected.objects.values_mut().flat_map(BTreeMap::values_mut) {
        instance
            .fields
            .insert(path("a").property, FieldValue::Bool(true));
    }
    for enable_por in [false, true] {
        let report = check(
            &m,
            &McConfig {
                enable_por,
                ..config()
            },
        )?;
        let McOutcome::Violation(mut trace) = report.outcome else {
            return Err(McError::Invalid("expected refusal".into()));
        };
        assert_eq!(
            trace.steps,
            vec![
                compiled.trace_step(0, Some(expected.clone())),
                compiled.trace_step(2, None)
            ]
        );
        replay_compiled(&compiled, &trace, true)?;
        if let Some(first) = trace.steps.first_mut() {
            first.after = Some(compiled.initial.clone());
        }
        assert!(replay_compiled(&compiled, &trace, true).is_err());
    }
    Ok(())
}

#[test]
fn colliding_states_compare_all_words_across_growth() {
    let mut index = StateIndex::new();
    let mut graph = Graph::new(3, false);
    for suffix in 0..96 {
        let state = [u64::MAX, 1, suffix];
        assert_eq!(index.get(&graph.arena, 3, &state, 63), None);
        let node = graph.push(&state, None, 0, false);
        index.insert(63, node);
    }
    for node in 0..graph.len() {
        assert_eq!(
            index.get(&graph.arena, 3, graph.words(node), 63),
            Some(node)
        );
    }
    assert!(graph.enabled.is_empty() && graph.edges.is_empty());
}

#[test]
fn timers_reset_on_moves_and_require_declared_destinations() -> Result<(), McError> {
    let mut m = model(&[(
        "phase",
        FieldDomain::Enum(BTreeSet::from(["start".into()])),
        FieldValue::Enum("start".into()),
    )]);
    for ty in m.types.values_mut() {
        ty.consumption = ConsumptionMode::Linear;
        ty.lifecycle = Some(LifecycleModel {
            property: path("phase").property,
            initial: BTreeSet::from(["start".into()]),
            terminal: BTreeSet::from(["done".into()]),
            resting: BTreeSet::new(),
            transitions: [("start", "middle", 2), ("middle", "done", 1)]
                .into_iter()
                .map(|(from, to, limit)| TransitionModel {
                    id: TransitionId(to.into()),
                    from: BTreeSet::from([from.into()]),
                    to: to.into(),
                    timer_ticks: Some(limit),
                })
                .collect(),
        });
    }
    assert!(matches!(Compiled::new(&m), Err(McError::Invalid(detail))
        if detail == "transition middle targets undeclared test.Row.phase value middle"));
    for field in m.types.values_mut().flat_map(|ty| ty.fields.values_mut()) {
        field.domain = FieldDomain::Enum(BTreeSet::from([
            "start".into(),
            "middle".into(),
            "done".into(),
        ]));
    }
    assert_eq!(differential(&m)?, 6);
    for fairness in [
        FairnessMode::None,
        FairnessMode::WeakFairness,
        FairnessMode::StrongFairness,
    ] {
        let report = check(
            &m,
            &McConfig {
                fairness,
                enable_por: true,
                ..config()
            },
        )?;
        let McOutcome::Violation(trace) = report.outcome else {
            return Err(McError::Invalid("expected undischarged claim".into()));
        };
        assert_eq!(
            trace.violated_property,
            Property::Discharge { claim: row() }
        );
        assert_eq!(trace.steps.len(), 5);
        assert!(matches!(
            trace.steps.last().map(|step| &step.label),
            Some(StepLabel::Timer { .. })
        ));
        assert_eq!(
            trace
                .steps
                .last()
                .and_then(|step| step.after.as_ref())
                .and_then(|state| state.instance(&row()))
                .map(|instance| (instance.claim, instance.clock)),
            Some((ClaimStatus::Live, 0))
        );
        replay_compiled(&Compiled::new(&m)?, &trace, true)?;
    }
    Ok(())
}

fn linear_with_finish() -> McModel {
    let mut m = model(&[]);
    for ty in m.types.values_mut() {
        ty.consumption = ConsumptionMode::Linear;
    }
    let mut finish = action("finish", Vec::new());
    finish.store_gated = true;
    finish.claims.consume.insert("r".into());
    m.actions.push(finish);
    m
}

#[test]
fn visible_prefix_is_discarded_only_for_a_fresh_invisible_component() -> Result<(), McError> {
    let mut m = linear_with_finish();
    let switch = ClaimRef {
        object_type: ObjectTypeName("test.Switch".into()),
        object_id: "s".into(),
    };
    m.types.insert(
        switch.object_type.clone(),
        ObjectTypeModel {
            consumption: ConsumptionMode::Unrestricted,
            lifecycle: None,
            fields: BTreeMap::from([(
                path("on").property,
                FieldSpec {
                    domain: FieldDomain::Bool,
                    initial: FieldValue::Bool(false),
                },
            )]),
        },
    );
    m.initial.insert(switch.clone(), BTreeMap::new());
    let mut arm = action("arm", vec![("on", Update::Set(FieldValue::Bool(true)))]);
    arm.bindings.insert("r".into(), switch);
    arm.refusals.push(read("on", CoreType::Bool)?);
    m.actions.push(arm);
    assert_eq!(differential(&m)?, 4);
    for (enable_por, states, edges) in [(false, 4, 4), (true, 3, 2)] {
        let limits = McConfig {
            enable_por,
            max_states: states,
            max_depth: 2,
            ..config()
        };
        let report = check(&m, &limits)?;
        assert_eq!(
            report.outcome,
            McOutcome::VerifiedBounded {
                states_explored: states,
                max_depth: 2
            }
        );
        assert_eq!(report.stats.edges_explored, edges);
        let short = check(
            &m,
            &McConfig {
                max_depth: 1,
                ..limits
            },
        )?;
        assert!(short.stats.depth_truncated);
        assert_eq!(short.stats.states_explored, states.saturating_sub(1));
    }
    Ok(())
}

#[test]
fn fairness_requires_the_continuously_enabled_discharge() -> Result<(), McError> {
    let mut m = linear_with_finish();
    m.actions.push(ActionModel {
        name: "idle".into(),
        ..ActionModel::default()
    });
    assert_eq!(differential(&m)?, 2);
    let compiled = Compiled::new(&m)?;
    for fairness in [
        FairnessMode::None,
        FairnessMode::WeakFairness,
        FairnessMode::StrongFairness,
    ] {
        let report = check(
            &m,
            &McConfig {
                fairness,
                enable_por: true,
                ..config()
            },
        )?;
        assert_eq!(
            (report.stats.states_explored, report.stats.edges_explored),
            (2, 3)
        );
        if fairness == FairnessMode::None {
            let McOutcome::Violation(mut trace) = report.outcome else {
                return Err(McError::Invalid("expected starvation".into()));
            };
            assert_eq!(trace.lasso_start, Some(0));
            assert_eq!(
                trace.steps,
                vec![compiled.trace_step(1, Some(compiled.initial.clone()))]
            );
            replay_compiled(&compiled, &trace, true)?;
            trace.lasso_start = Some(2);
            assert!(replay_compiled(&compiled, &trace, true).is_err());
        } else {
            assert_eq!(
                report.outcome,
                McOutcome::VerifiedBounded {
                    states_explored: 2,
                    max_depth: 1
                }
            );
        }
    }
    Ok(())
}

#[test]
fn every_claim_status_including_absence_agrees_on_faults_and_end_states() -> Result<(), McError> {
    let mut m = model(&[("flag", FieldDomain::Bool, FieldValue::Bool(false))]);
    m.initial.clear();
    let mut create = action("create", Vec::new());
    create.claims.produce.insert("r".into());
    let mut pin = action("pin", Vec::new());
    pin.claims.pin.insert("r".into());
    let mut release = action("release", Vec::new());
    release.claims.release.insert("r".into());
    let mut consume = action("consume", Vec::new());
    consume.claims.consume.insert("r".into());
    let set = action("set", vec![("flag", Update::Set(FieldValue::Bool(true)))]);
    for mut step in [create, pin, release, consume, set] {
        m.actions.push(step.clone());
        step.store_gated = true;
        step.name.push_str("_gated");
        m.actions.push(step);
    }
    assert_eq!(differential(&m)?, 7);
    Ok(())
}
