use norn_core::EvalScratch;
use norn_ir::PropertyId;
use norn_ir::v2::claims::ClaimRef;

use super::{
    ABSENT, CONSUMED, CompactLayout, LIVE, Movement, PINNED, Phase, Program, Scratch, Slot,
    StepError, Tag,
};
use crate::model::{ActionModel, FieldValue, McError, McModel, McProgram, Update, binding};
use crate::trace::{ClaimFault, Property};

#[derive(Debug, Clone, Copy)]
struct Target<'m> {
    object: &'m ClaimRef,
    tag: Tag,
}

impl<'m> Target<'m> {
    fn new(layout: &CompactLayout, object: &'m ClaimRef) -> Self {
        Self {
            object,
            tag: Tag::new(layout, object),
        }
    }

    fn fault(self, fault: ClaimFault) -> Property {
        Property::Claim {
            fault,
            claim: self.object.clone(),
        }
    }

    fn writable(self, before: &[u64], next: &[u64]) -> Result<(), Property> {
        if self.tag.read(next) == ABSENT {
            return Err(self.fault(ClaimFault::Missing));
        }
        if self.tag.read(before) == CONSUMED {
            return Err(self.fault(ClaimFault::UseAfterConsume));
        }
        Ok(())
    }
}

#[derive(Debug)]
enum Gate {
    Produce,
    Existing,
    Lifecycle(ClaimFault),
}

#[derive(Debug)]
struct Production<'m> {
    target: Target<'m>,
    fields: Vec<(Slot, u64)>,
}

impl<'m> Production<'m> {
    fn new(layout: &CompactLayout, model: &McModel, target: Target<'m>) -> Result<Self, McError> {
        let mut fields = Vec::new();
        for (property, spec) in &model.type_of(target.object)?.fields {
            let invalid = || McError::Invalid(format!("initial {}", property.0));
            let field = layout.field(target.object, property).ok_or_else(invalid)?;
            let raw = field.encode(&spec.initial).ok_or_else(invalid)?;
            if raw != 0 {
                fields.push((field.clone(), raw));
            }
        }
        Ok(Self { target, fields })
    }
}

#[derive(Debug)]
enum Operand<'m> {
    Constant(Option<u64>),
    Add(i64),
    Core(Program<'m>),
}

#[derive(Debug)]
struct Write<'m> {
    target: Target<'m>,
    property: &'m PropertyId,
    field: Option<Slot>,
    operand: Operand<'m>,
}

impl Write<'_> {
    fn domain(&self) -> Property {
        Property::Domain {
            object: self.target.object.clone(),
            property: self.property.clone(),
        }
    }

    fn compute(
        &self,
        name: &str,
        words: &[u64],
        scratch: &mut EvalScratch,
    ) -> Result<Option<u64>, Property> {
        let Some(field) = &self.field else {
            return Err(self.target.fault(ClaimFault::Missing));
        };
        let value = match &self.operand {
            Operand::Constant(raw) => return Ok(*raw),
            Operand::Add(delta) => {
                let Some(FieldValue::Int(number)) = field.read(words) else {
                    return Err(Property::Eval {
                        detail: format!("{name} adds to a missing integer"),
                    });
                };
                FieldValue::Int(number.checked_add(*delta).ok_or_else(|| self.domain())?)
            }
            Operand::Core(program) => program.eval(words, scratch)?,
        };
        Ok(field.encode(&value))
    }
}

#[derive(Debug)]
pub(super) struct Action<'m> {
    name: &'m str,
    gates: Vec<(Target<'m>, Gate)>,
    transition: Option<(Target<'m>, Option<Movement>)>,
    guard: Option<Program<'m>>,
    refusals: Vec<Program<'m>>,
    produce: Vec<Production<'m>>,
    ends: Vec<(Target<'m>, u64)>,
    writes: Vec<Write<'m>>,
}

impl<'m> Action<'m> {
    pub(super) fn new(
        layout: &CompactLayout,
        model: &'m McModel,
        action: &'m ActionModel,
    ) -> Result<Self, McError> {
        let resolve = |slot: &str| binding(action, slot).map(|object| Target::new(layout, object));
        let program = |p: &'m McProgram| Program::new(layout, p, &action.bindings);
        let mut gates = Vec::new();
        if action.store_gated {
            for (slot, object) in &action.bindings {
                let gate = if action.claims.produce.contains(slot) {
                    Gate::Produce
                } else if model.lifecycle_of(object).is_none() {
                    Gate::Existing
                } else if action.claims.consume.contains(slot) {
                    Gate::Lifecycle(ClaimFault::DoubleConsume)
                } else {
                    Gate::Lifecycle(ClaimFault::UseAfterConsume)
                };
                gates.push((Target::new(layout, object), gate));
            }
        }
        let transition = if let Some((slot, id)) = &action.transition {
            let target = resolve(slot)?;
            let movement = model
                .lifecycle_of(target.object)
                .and_then(|lifecycle| {
                    let phase = Phase::new(layout, target.object, &lifecycle.property)?;
                    Some(Movement::new(phase, lifecycle.transition(id)?))
                })
                .transpose()?;
            Some((target, movement))
        } else {
            None
        };
        let mut produce = Vec::new();
        for slot in &action.claims.produce {
            produce.push(Production::new(layout, model, resolve(slot)?)?);
        }
        let mut ends = Vec::new();
        for (slots, status) in [
            (&action.claims.consume, CONSUMED),
            (&action.claims.pin, PINNED),
            (&action.claims.release, LIVE),
        ] {
            for slot in slots {
                ends.push((resolve(slot)?, status));
            }
        }
        let mut writes = Vec::with_capacity(action.writes.len());
        for write in &action.writes {
            let target = resolve(&write.target.alias)?;
            let property = &write.target.property;
            let field = layout.field(target.object, property).cloned();
            let operand = match &write.update {
                Update::Set(value) => {
                    Operand::Constant(field.as_ref().and_then(|field| field.encode(value)))
                }
                Update::Add(delta) => Operand::Add(*delta),
                Update::Core(core) => Operand::Core(program(core)),
            };
            writes.push(Write {
                target,
                property,
                field,
                operand,
            });
        }
        Ok(Self {
            name: &action.name,
            gates,
            transition,
            guard: action.guard.as_ref().map(program),
            refusals: action.refusals.iter().map(program).collect(),
            produce,
            ends,
            writes,
        })
    }

    pub(super) fn write_count(&self) -> usize {
        self.writes.len()
    }

    pub(super) fn enabled(
        &self,
        words: &[u64],
        scratch: &mut EvalScratch,
    ) -> Result<bool, Property> {
        let mut spent = None;
        for &(target, ref gate) in &self.gates {
            match (gate, target.tag.read(words)) {
                (Gate::Produce, ABSENT) | (Gate::Existing | Gate::Lifecycle(_), LIVE | PINNED) => {}
                (Gate::Lifecycle(fault), CONSUMED) => {
                    spent.get_or_insert((target, *fault));
                }
                (Gate::Produce | Gate::Existing | Gate::Lifecycle(_), _) => return Ok(false),
            }
        }
        if let Some((_, movement)) = &self.transition
            && !movement.as_ref().is_some_and(|tr| tr.enabled(words))
        {
            return Ok(false);
        }
        let mut boolean = |program: &Program<'_>| match program.eval(words, scratch)? {
            FieldValue::Bool(flag) => Ok(flag),
            FieldValue::Int(_) | FieldValue::Enum(_) => Err(Property::Eval {
                detail: format!("guard of {} is not boolean", self.name),
            }),
        };
        if let Some(guard) = &self.guard
            && !boolean(guard)?
        {
            return Ok(false);
        }
        for refusal in &self.refusals {
            if boolean(refusal)? {
                return Ok(false);
            }
        }
        if let Some((target, fault)) = spent {
            return Err(target.fault(fault));
        }
        Ok(true)
    }

    fn check_claims(&self, words: &[u64]) -> Result<(), Property> {
        for production in &self.produce {
            let target = production.target;
            match target.tag.read(words) {
                ABSENT => {}
                CONSUMED => return Err(target.fault(ClaimFault::Resurrection)),
                _ => return Err(target.fault(ClaimFault::AlreadyProduced)),
            }
        }
        for &(target, to) in &self.ends {
            let fault = match (target.tag.read(words), to) {
                (LIVE, CONSUMED | PINNED) | (PINNED, PINNED | LIVE) => continue,
                (ABSENT, _) => ClaimFault::Missing,
                (CONSUMED, CONSUMED) => ClaimFault::DoubleConsume,
                (CONSUMED, _) => ClaimFault::UseAfterConsume,
                (PINNED, _) => ClaimFault::ConsumePinned,
                _ => ClaimFault::ReleaseUnpinned,
            };
            return Err(target.fault(fault));
        }
        Ok(())
    }

    pub(super) fn fire(
        &self,
        before: &[u64],
        next: &mut Vec<u64>,
        scratch: &mut Scratch,
    ) -> Result<(), StepError> {
        self.check_claims(before)?;
        for production in &self.produce {
            production.target.tag.set(next, LIVE)?;
            for (field, raw) in &production.fields {
                field.put(next, *raw)?;
            }
        }
        scratch.values.clear();
        for write in &self.writes {
            write.target.writable(before, next)?;
            scratch
                .values
                .push(write.compute(self.name, next, &mut scratch.eval)?);
        }
        if let Some((target, Some(movement))) = &self.transition {
            target.writable(before, next)?;
            movement.apply(next)?;
        }
        for (write, &raw) in self.writes.iter().zip(&scratch.values) {
            let (Some(field), Some(value)) = (&write.field, raw) else {
                return Err(write.domain().into());
            };
            field.put(next, value)?;
        }
        for &(target, status) in &self.ends {
            target.tag.set(next, status)?;
        }
        Ok(())
    }
}
