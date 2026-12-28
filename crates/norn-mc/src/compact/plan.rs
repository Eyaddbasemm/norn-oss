use std::collections::{BTreeMap, BTreeSet};

use norn_core::{AdmittedCore, EvalExit, EvalScratch, ValidatedInputs, Value, eval_with_scratch};
use norn_ir::PropertyId;
use norn_ir::v2::claims::ClaimRef;
use norn_ir::v2::core::ReadPath;

use super::{ABSENT, CONSUMED, CompactLayout, LIVE, PINNED};
use crate::compact_core::{Domain, Slot, Span, decode_value, read_bits, write_bits};
use crate::explore::Step;
use crate::model::{FieldValue, LawSpec, McError, McModel, McProgram, TransitionModel};
use crate::trace::Property;

mod action;
use action::Action;

#[derive(Debug)]
pub(crate) enum StepError {
    Refused(Property),
    Encoding(McError),
}

impl From<Property> for StepError {
    fn from(fault: Property) -> Self {
        Self::Refused(fault)
    }
}

fn invalid_write() -> StepError {
    StepError::Encoding(McError::Invalid(
        "packed write outside the state layout".into(),
    ))
}

fn put(words: &mut Vec<u64>, span: Span, code: u64) -> Result<(), StepError> {
    if span.width > 64
        || code.checked_shr(span.width).is_some_and(|high| high != 0)
        || span
            .offset
            .checked_add(usize::try_from(span.width).map_err(|_width| invalid_write())?)
            .is_none_or(|end| end.div_ceil(64) > words.len())
    {
        return Err(invalid_write());
    }
    *words = write_bits(std::mem::take(words), span, code);
    Ok(())
}

impl Slot {
    fn put(&self, words: &mut Vec<u64>, code: u64) -> Result<(), StepError> {
        decode_value(&self.domain, code).ok_or_else(invalid_write)?;
        put(words, self.span, code)
    }
}

#[derive(Debug, Clone, Copy)]
struct Tag(Option<Span>);

impl Tag {
    fn new(layout: &CompactLayout, object: &ClaimRef) -> Self {
        Self(layout.frame(object).map(|frame| frame.claim))
    }

    fn read(self, words: &[u64]) -> u64 {
        self.0.map_or(ABSENT, |span| read_bits(words, span))
    }

    fn set(self, words: &mut Vec<u64>, value: u64) -> Result<(), StepError> {
        let span = self.0.ok_or_else(invalid_write)?;
        put(words, span, value)
    }

    fn live(self, words: &[u64]) -> bool {
        matches!(self.read(words), LIVE | PINNED)
    }
}

#[derive(Debug)]
struct Input {
    tag: Tag,
    field: Slot,
}

impl Input {
    fn bind(layout: &CompactLayout, claim: &ClaimRef, property: &PropertyId) -> Option<Self> {
        Some(Self {
            tag: Tag::new(layout, claim),
            field: layout.field(claim, property)?.clone(),
        })
    }

    fn read(&self, words: &[u64]) -> Option<FieldValue> {
        if self.tag.read(words) == ABSENT {
            return None;
        }
        self.field.read(words)
    }
}

#[derive(Debug)]
struct Program<'m> {
    core: &'m AdmittedCore,
    reads: Vec<(&'m ReadPath, Result<Option<Input>, &'m str>)>,
}

impl<'m> Program<'m> {
    fn new(
        layout: &CompactLayout,
        program: &'m McProgram,
        aliases: &BTreeMap<String, ClaimRef>,
    ) -> Self {
        let reads = program
            .reads
            .iter()
            .map(|path| {
                let input = aliases
                    .get(&path.alias)
                    .map(|claim| Input::bind(layout, claim, &path.property))
                    .ok_or(path.alias.as_str());
                (path, input)
            })
            .collect();
        Self {
            core: &program.core,
            reads,
        }
    }

    fn eval(&self, words: &[u64], scratch: &mut EvalScratch) -> Result<FieldValue, Property> {
        let fault = |detail| Property::Eval { detail };
        let mut reads = BTreeMap::new();
        for (path, input) in &self.reads {
            let source = input
                .as_ref()
                .map_err(|alias| fault(format!("unbound alias {alias}")))?;
            if let Some(value) = source.as_ref().and_then(|input| input.read(words)) {
                let value = match value {
                    FieldValue::Bool(flag) => Value::Bool(flag),
                    FieldValue::Int(number) => Value::Int(number),
                    FieldValue::Enum(text) => Value::Text(text),
                };
                reads.insert((*path).clone(), value);
            }
        }
        let inputs = ValidatedInputs::new(self.core, Vec::new(), reads)
            .map_err(|error| fault(error.to_string()))?;
        let report = eval_with_scratch(self.core, &inputs, scratch)
            .map_err(|error| fault(error.to_string()))?;
        match report.exit {
            EvalExit::Value(Value::Bool(flag)) => Ok(FieldValue::Bool(flag)),
            EvalExit::Value(Value::Int(number)) => Ok(FieldValue::Int(number)),
            EvalExit::Value(Value::Text(text)) => Ok(FieldValue::Enum(text)),
            EvalExit::Value(
                Value::Dec(_)
                | Value::Date(_)
                | Value::Instant(_)
                | Value::Duration(_)
                | Value::None
                | Value::Some(_)
                | Value::List(_)
                | Value::Record(_)
                | Value::Json(_),
            ) => Err(fault("result outside the field domains".into())),
            EvalExit::Trap(site) => Err(fault(format!("{:?} trap", site.kind))),
            EvalExit::OutOfFuel => Err(fault("out of fuel".into())),
        }
    }
}

#[derive(Debug)]
enum Law<'m> {
    Predicate {
        name: &'m str,
        required: Vec<Tag>,
        program: Program<'m>,
    },
    Sum {
        name: &'m str,
        terms: Vec<Input>,
        total: i128,
    },
}

impl<'m> Law<'m> {
    fn new(layout: &CompactLayout, law: &'m LawSpec) -> Self {
        match law {
            LawSpec::Invariant {
                name,
                aliases,
                program,
            }
            | LawSpec::WhilePresent {
                name,
                aliases,
                program,
            } => Self::Predicate {
                name,
                required: if matches!(law, LawSpec::WhilePresent { .. }) {
                    aliases
                        .values()
                        .map(|object| Tag::new(layout, object))
                        .collect()
                } else {
                    Vec::new()
                },
                program: Program::new(layout, program, aliases),
            },
            LawSpec::Conservation { name, terms, total } => Self::Sum {
                name,
                terms: terms
                    .iter()
                    .filter_map(|(claim, property)| Input::bind(layout, claim, property))
                    .collect(),
                total: i128::from(*total),
            },
        }
    }

    fn violation(&self, words: &[u64], scratch: &mut EvalScratch) -> Option<Property> {
        let name = match self {
            Self::Predicate {
                name,
                required,
                program,
            } => {
                if required.iter().any(|tag| tag.read(words) == ABSENT) {
                    return None;
                }
                match program.eval(words, scratch) {
                    Ok(FieldValue::Bool(true)) => return None,
                    Err(fault) => return Some(fault),
                    Ok(FieldValue::Bool(false) | FieldValue::Int(_) | FieldValue::Enum(_)) => name,
                }
            }
            Self::Sum { name, terms, total } => {
                let sum = terms
                    .iter()
                    .try_fold(0_i128, |sum, term| match term.read(words) {
                        None => Some(sum),
                        Some(FieldValue::Int(n)) => sum.checked_add(i128::from(n)),
                        Some(FieldValue::Bool(_) | FieldValue::Enum(_)) => None,
                    });
                if sum == Some(*total) {
                    return None;
                }
                name
            }
        };
        Some(Property::Law {
            name: (*name).to_owned(),
        })
    }
}

#[derive(Debug)]
struct Phase {
    tag: Tag,
    field: Slot,
    clock: Span,
    max_clock: u32,
}

impl Phase {
    fn new(layout: &CompactLayout, object: &ClaimRef, property: &PropertyId) -> Option<Self> {
        let frame = layout.frame(object)?;
        let field = layout.field(object, property)?;
        if !matches!(field.domain, Domain::Enum { .. }) {
            return None;
        }
        Some(Self {
            tag: Tag(Some(frame.claim)),
            field: field.clone(),
            clock: frame.clock,
            max_clock: frame.max_clock,
        })
    }

    fn codes(&self, states: &BTreeSet<String>) -> Vec<u64> {
        states
            .iter()
            .filter_map(|s| self.field.enum_code(s))
            .collect()
    }

    fn clock(&self, words: &[u64]) -> u64 {
        read_bits(words, self.clock)
    }

    fn set_clock(&self, words: &mut Vec<u64>, value: u64) -> Result<(), StepError> {
        if value > u64::from(self.max_clock) {
            return Err(invalid_write());
        }
        put(words, self.clock, value)
    }
}

#[derive(Debug)]
struct Movement {
    phase: Phase,
    from: Vec<u64>,
    to: u64,
}

impl Movement {
    fn new(phase: Phase, transition: &TransitionModel) -> Result<Self, McError> {
        Ok(Self {
            from: phase.codes(&transition.from),
            to: phase
                .field
                .enum_code(&transition.to)
                .ok_or_else(|| McError::Invalid(format!("unknown state {}", transition.to)))?,
            phase,
        })
    }

    fn enabled(&self, words: &[u64]) -> bool {
        self.phase.tag.read(words) != ABSENT && self.from.contains(&self.phase.field.raw(words))
    }

    fn apply(&self, words: &mut Vec<u64>) -> Result<(), StepError> {
        self.phase.field.put(words, self.to)?;
        self.phase.set_clock(words, 0)
    }
}

#[derive(Debug)]
enum Operation<'m> {
    Action(Box<Action<'m>>),
    Tick {
        phase: Phase,
        limits: Vec<(u64, u64)>,
    },
    Timer {
        movement: Movement,
        ticks: u64,
    },
    Disabled,
}

impl<'m> Operation<'m> {
    fn compile(
        layout: &CompactLayout,
        model: &'m McModel,
        step: &Step<'m>,
    ) -> Result<Self, McError> {
        let phase = |object: &ClaimRef| {
            let lifecycle = model.lifecycle_of(object)?;
            Some((Phase::new(layout, object, &lifecycle.property)?, lifecycle))
        };
        Ok(match step {
            Step::Action(action) => {
                Self::Action(Box::new(Action::new(layout, model, action.action)?))
            }
            Step::Tick(tick) => {
                let Some((phase, lifecycle)) = phase(&tick.object) else {
                    return Ok(Self::Disabled);
                };
                let mut limits = Vec::new();
                for transition in &lifecycle.transitions {
                    if let Some(ticks) = transition.timer_ticks {
                        limits.extend(
                            phase
                                .codes(&transition.from)
                                .into_iter()
                                .map(|code| (code, u64::from(ticks))),
                        );
                    }
                }
                Self::Tick { phase, limits }
            }
            Step::Timer(timer) => {
                let Some((phase, _)) = phase(&timer.object) else {
                    return Ok(Self::Disabled);
                };
                Self::Timer {
                    movement: Movement::new(phase, timer.transition)?,
                    ticks: u64::from(
                        timer
                            .transition
                            .timer_ticks
                            .ok_or_else(|| McError::Invalid(timer.transition.id.0.clone()))?,
                    ),
                }
            }
        })
    }
}

#[derive(Debug)]
struct Rest {
    tag: Tag,
    allowed: Option<(Slot, Vec<u64>)>,
}

#[derive(Debug)]
pub(crate) struct Plan<'m> {
    steps: Vec<Operation<'m>>,
    laws: Vec<Law<'m>>,
    rest: Vec<Rest>,
}

pub(crate) struct Scratch {
    eval: EvalScratch,
    values: Vec<Option<u64>>,
}

impl<'m> Plan<'m> {
    pub(crate) fn new(
        layout: &CompactLayout,
        model: &'m McModel,
        steps: &[Step<'m>],
    ) -> Result<Self, McError> {
        let steps = steps
            .iter()
            .map(|step| Operation::compile(layout, model, step))
            .collect::<Result<_, _>>()?;
        let laws = model.laws.iter().map(|law| Law::new(layout, law)).collect();
        let rest = layout
            .objects
            .iter()
            .filter_map(|object| {
                let lifecycle = model.lifecycle_of(&object.claim)?;
                let field = layout
                    .field(&object.claim, &lifecycle.property)
                    .map(|field| {
                        let codes = lifecycle
                            .terminal
                            .iter()
                            .chain(&lifecycle.resting)
                            .filter_map(|s| field.enum_code(s))
                            .collect();
                        (field.clone(), codes)
                    });
                Some(Rest {
                    tag: Tag::new(layout, &object.claim),
                    allowed: field,
                })
            })
            .collect();
        Ok(Self { steps, laws, rest })
    }

    pub(crate) fn scratch(&self) -> Scratch {
        let count = self
            .steps
            .iter()
            .filter_map(|step| match step {
                Operation::Action(action) => Some(action.write_count()),
                Operation::Tick { .. } | Operation::Timer { .. } | Operation::Disabled => None,
            })
            .max()
            .unwrap_or_default();
        Scratch {
            eval: EvalScratch::new(),
            values: Vec::with_capacity(count),
        }
    }

    pub(crate) fn settled(&self, words: &[u64]) -> bool {
        self.rest.iter().all(|rest| {
            !rest.tag.live(words)
                || rest
                    .allowed
                    .as_ref()
                    .is_some_and(|(field, codes)| codes.contains(&field.raw(words)))
        })
    }

    pub(crate) fn violation(
        &self,
        indices: impl IntoIterator<Item = usize>,
        words: &[u64],
        scratch: &mut Scratch,
    ) -> Option<Property> {
        indices
            .into_iter()
            .find_map(|index| self.laws.get(index)?.violation(words, &mut scratch.eval))
    }

    pub(crate) fn enabled(
        &self,
        step: usize,
        words: &[u64],
        scratch: &mut Scratch,
    ) -> Result<bool, Property> {
        Ok(match self.steps.get(step) {
            Some(Operation::Action(action)) => return action.enabled(words, &mut scratch.eval),
            Some(Operation::Tick { phase, limits }) => {
                let code = phase.field.raw(words);
                let clock = phase.clock(words);
                phase.tag.live(words)
                    && limits
                        .iter()
                        .any(|&(from, limit)| code == from && clock < limit)
            }
            Some(Operation::Timer { movement, ticks }) => {
                movement.phase.tag.live(words)
                    && movement.phase.clock(words) >= *ticks
                    && movement.enabled(words)
            }
            Some(Operation::Disabled) | None => false,
        })
    }

    pub(crate) fn fire(
        &self,
        step: usize,
        before: &[u64],
        next: &mut Vec<u64>,
        scratch: &mut Scratch,
    ) -> Result<(), StepError> {
        if next.len() != before.len() {
            return Err(invalid_write());
        }
        next.copy_from_slice(before);
        match self.steps.get(step) {
            Some(Operation::Action(action)) => action.fire(before, next, scratch)?,
            Some(Operation::Tick { phase, .. }) => {
                phase.set_clock(next, phase.clock(before).saturating_add(1))?;
            }
            Some(Operation::Timer { movement, .. }) => movement.apply(next)?,
            Some(Operation::Disabled) | None => {}
        }
        Ok(())
    }
}
