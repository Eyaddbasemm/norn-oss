use norn_ir::v2::core::{TrapKind, TrapSite};

use crate::abs::Fault;
use crate::check::{AdmittedCore, BoundElision, BoundElisionKind};
use crate::compiled::CompiledProgram;
use crate::eval::{
    ContractError, ElideMode, EvalExit, EvalReport, EvalScratch, ExecutedMask, ValidatedInputs, run,
};
use crate::num::{self, Arith, Num};
use crate::tzdb::LazyDefaultTzdb;
use crate::value::{Dec, Value};
use crate::vm::{
    CMP_EQ, CMP_GE, CMP_GT, CMP_LE, CMP_LT, CMP_NE, DecSpec, DivSpec, FLAG_PROVEN_ELIDABLE,
    FlatProgram, OP_ABS_DEC, OP_ABS_I64, OP_ADD_DEC, OP_ADD_I64, OP_AND_BOOL, OP_BLOCK_FUEL,
    OP_CMP_BOOL, OP_CMP_DEC, OP_CMP_I64, OP_CONFORM_DEC, OP_CONFORM_I64, OP_CONFORM_I64_TO_DEC,
    OP_CONST_BOOL, OP_CONST_DEC, OP_CONST_I64, OP_DIV_DEC, OP_EXISTS, OP_HALT, OP_I64_TO_DEC,
    OP_JUMP, OP_JUMP_IF_FALSE, OP_MAX_DEC, OP_MAX_I64, OP_MIN_DEC, OP_MIN_I64, OP_MOV_BOOL,
    OP_MOV_DEC, OP_MOV_I64, OP_MUL_DEC, OP_MUL_I64, OP_NEG_DEC, OP_NEG_I64, OP_NOT_BOOL,
    OP_OR_BOOL, OP_PARAM, OP_READ, OP_SUB_DEC, OP_SUB_I64, RegBank, conform_dec_value,
    eval_cmp_ord,
};

const CHUNK: usize = 64;

const COLUMNAR_MIN_ROWS: usize = 4;

pub fn eval_batch(
    core: &AdmittedCore,
    inputs: &[ValidatedInputs],
) -> Result<Vec<EvalReport>, ContractError> {
    eval_batch_inner(core, inputs, ElideMode::None)
}

pub fn eval_batch_bound(
    core: &AdmittedCore,
    inputs: &[ValidatedInputs],
    elision: &BoundElision,
) -> Result<Vec<EvalReport>, ContractError> {
    if elision.core_digest() != core.digest() {
        return Err(ContractError::ElisionCertificate);
    }
    let mode = match elision.kind() {
        BoundElisionKind::None => ElideMode::None,
        BoundElisionKind::AllProven => ElideMode::AllProven,
        BoundElisionKind::Subset(set) => ElideMode::Subset(set),
    };
    eval_batch_inner(core, inputs, mode)
}

fn eval_batch_inner(
    core: &AdmittedCore,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    if inputs.is_empty() {
        return Ok(Vec::new());
    }
    let digest = core.digest();
    for row in inputs {
        if row.core_digest != *digest {
            return Err(ContractError::ProgramMismatch);
        }
    }
    let compiled = core.compiled();
    if inputs.len() >= COLUMNAR_MIN_ROWS
        && core.report().cost_bound < u64::MAX
        && core.budget() >= core.report().cost_bound
        && let Some(flat) = &compiled.flat_vm
        && flat.columnar_eligible
    {
        return run_columnar_batch(compiled, flat, inputs, elide_mode);
    }
    let mut scratch = EvalScratch::new();
    let mut out = Vec::with_capacity(inputs.len());
    for row in inputs {
        out.push(run(
            core,
            row,
            elide_mode,
            core.budget(),
            &LazyDefaultTzdb,
            Some(&mut scratch),
        )?);
    }
    Ok(out)
}

#[inline]
fn lane_mask(lane: usize) -> u64 {
    u32::try_from(lane)
        .ok()
        .filter(|&b| b < 64)
        .and_then(|b| 1_u64.checked_shl(b))
        .unwrap_or(0)
}

#[inline]
fn full_lane_mask(count: usize) -> u64 {
    if count >= 64 {
        u64::MAX
    } else if count == 0 {
        0
    } else {
        lane_mask(count).wrapping_sub(1)
    }
}

struct ColumnarState<'a, const N: usize> {
    r_bool: [u64; 64],
    r_i64: &'a mut [[i64; N]],
    r_dec: &'a mut [[Dec; N]],
    if_stack: Vec<(u64, u64, usize)>,
}

#[inline]
fn range_span_i64(lo: i64, hi: i64) -> Option<u64> {
    (lo <= hi).then(|| hi.wrapping_sub(lo).cast_unsigned())
}

#[derive(Clone, Copy)]
struct LaneMask {
    active: u64,
    full: u64,
    len: usize,
}

#[derive(Clone, Copy, Default)]
struct DecTraps {
    overflow: u64,
    out_of_range: u64,
    div_by_zero: u64,
    rounding: u64,
    other_trap: Option<(u64, TrapKind)>,
    shape_err: bool,
}

impl DecTraps {
    #[inline]
    fn record(&mut self, bit: u64, kind: TrapKind) {
        match kind {
            TrapKind::Overflow => self.overflow |= bit,
            TrapKind::OutOfRange => self.out_of_range |= bit,
            TrapKind::DivByZero => self.div_by_zero |= bit,
            TrapKind::RoundingRequired => self.rounding |= bit,
            TrapKind::UnwrapNone
            | TrapKind::DateOverflow
            | TrapKind::InvalidInterval
            | TrapKind::InvalidLocalTimestamp
            | TrapKind::InvalidTimezone
            | TrapKind::NonexistentLocalTime
            | TrapKind::AmbiguousLocalTime
            | TrapKind::ListTooLong
            | TrapKind::TextTooLong
            | TrapKind::SettingMissing => {
                if let Some((mask, _)) = &mut self.other_trap {
                    *mask |= bit;
                } else {
                    self.other_trap = Some((bit, kind));
                }
            }
        }
    }

    #[inline]
    const fn has_any(&self) -> bool {
        (self.overflow | self.out_of_range | self.div_by_zero | self.rounding) != 0
            || self.other_trap.is_some()
            || self.shape_err
    }
}

enum UnaryReg<'a, T, const N: usize> {
    InPlace(&'a mut [T; N]),
    Distinct(&'a [T; N], &'a mut [T; N]),
}

#[inline]
fn borrow_unary<T, const N: usize>(
    bank: &mut [[T; N]],
    src: usize,
    dst: usize,
) -> Option<UnaryReg<'_, T, N>> {
    if src == dst {
        return bank.get_mut(dst).map(UnaryReg::InPlace);
    }
    if src < dst {
        let (left, right) = bank.split_at_mut_checked(dst)?;
        Some(UnaryReg::Distinct(left.get(src)?, right.first_mut()?))
    } else {
        let (left, right) = bank.split_at_mut_checked(src)?;
        Some(UnaryReg::Distinct(right.first()?, left.get_mut(dst)?))
    }
}

enum BinaryReg<'a, T, const N: usize> {
    Distinct(&'a [T; N], &'a [T; N], &'a mut [T; N]),
    DstIsA(&'a mut [T; N], &'a [T; N]),
    DstIsB(&'a [T; N], &'a mut [T; N]),
    AllSame(&'a mut [T; N]),
}

#[inline]
fn borrow_binary<T, const N: usize>(
    bank: &mut [[T; N]],
    a: usize,
    b: usize,
    dst: usize,
) -> Option<BinaryReg<'_, T, N>> {
    if dst == a && dst == b {
        return bank.get_mut(dst).map(BinaryReg::AllSame);
    }
    if dst == a {
        return match borrow_unary(bank, b, dst)? {
            UnaryReg::Distinct(rb, d) => Some(BinaryReg::DstIsA(d, rb)),
            UnaryReg::InPlace(d) => Some(BinaryReg::AllSame(d)),
        };
    }
    if dst == b {
        return match borrow_unary(bank, a, dst)? {
            UnaryReg::Distinct(ra, d) => Some(BinaryReg::DstIsB(ra, d)),
            UnaryReg::InPlace(d) => Some(BinaryReg::AllSame(d)),
        };
    }
    let (before, at_and_after) = bank.split_at_mut_checked(dst)?;
    let (d, after) = at_and_after.split_first_mut()?;
    let ra = if a < dst {
        before.get(a)?
    } else {
        after.get(a.checked_sub(dst)?.checked_sub(1)?)?
    };
    let rb = if b < dst {
        before.get(b)?
    } else {
        after.get(b.checked_sub(dst)?.checked_sub(1)?)?
    };
    Some(BinaryReg::Distinct(ra, rb, d))
}

#[inline]
fn mov_reg<T: Copy, const N: usize>(
    bank: &mut [[T; N]],
    (src, dst): (usize, usize),
    lanes: LaneMask,
    missing: &'static str,
) -> Result<(), ContractError> {
    match borrow_unary(bank, src, dst).ok_or(ContractError::Internal(missing))? {
        UnaryReg::InPlace(_) => {}
        UnaryReg::Distinct(s, d) => {
            if lanes.active == lanes.full {
                if let (Some(ss), Some(ds)) = (s.get(..lanes.len), d.get_mut(..lanes.len)) {
                    ds.copy_from_slice(ss);
                }
            } else {
                let mut m = lanes.active;
                while m != 0 {
                    let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                    if let (Some(&sv), Some(dv)) = (s.get(lane), d.get_mut(lane)) {
                        *dv = sv;
                    }
                    m &= m.wrapping_sub(1);
                }
            }
        }
    }
    Ok(())
}

#[inline]
fn exec_conform_i64<const N: usize>(
    reg: UnaryReg<'_, i64, N>,
    (lo, hi): (i64, i64),
    lanes: LaneMask,
) -> u64 {
    let mut oor = 0_u64;
    if lanes.active == lanes.full {
        let Some(span) = range_span_i64(lo, hi) else {
            return lanes.full;
        };
        match reg {
            UnaryReg::Distinct(src, dst) => {
                let mut any_trap = 0_u8;
                if lanes.len == N {
                    for (&v, d) in src.iter().zip(dst.iter_mut()) {
                        *d = v;
                        any_trap |= u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
                    }
                } else {
                    for (&v, d) in src.iter().zip(dst.iter_mut()).take(lanes.len) {
                        *d = v;
                        any_trap |= u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
                    }
                }
                if any_trap != 0 {
                    let mut bit = 1_u64;
                    for &v in src.iter().take(lanes.len) {
                        oor |= bit
                            & 0_u64
                                .wrapping_sub(u64::from(v.wrapping_sub(lo).cast_unsigned() > span));
                        bit = bit.wrapping_shl(1);
                    }
                }
            }
            UnaryReg::InPlace(dst) => {
                let mut any_trap = 0_u8;
                for &v in dst.iter().take(lanes.len) {
                    any_trap |= u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
                }
                if any_trap != 0 {
                    let mut bit = 1_u64;
                    for &v in dst.iter().take(lanes.len) {
                        oor |= bit
                            & 0_u64
                                .wrapping_sub(u64::from(v.wrapping_sub(lo).cast_unsigned() > span));
                        bit = bit.wrapping_shl(1);
                    }
                }
            }
        }
        return oor;
    }
    let mut m = lanes.active;
    match reg {
        UnaryReg::Distinct(src, dst) => {
            while m != 0 {
                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                let v = src.get(lane).copied().unwrap_or(0);
                if (lo..=hi).contains(&v) {
                    if let Some(d) = dst.get_mut(lane) {
                        *d = v;
                    }
                } else {
                    oor |= lane_mask(lane);
                }
                m &= m.wrapping_sub(1);
            }
        }
        UnaryReg::InPlace(dst) => {
            while m != 0 {
                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                let v = dst.get(lane).copied().unwrap_or(0);
                if !(lo..=hi).contains(&v) {
                    oor |= lane_mask(lane);
                }
                m &= m.wrapping_sub(1);
            }
        }
    }
    oor
}

#[inline]
fn unary_i64_full<const N: usize>(
    src: &[i64; N],
    dst: &mut [i64; N],
    (lo, hi): (i64, i64),
    elided: bool,
    len: usize,
    f: impl Fn(i64) -> (i64, bool),
) -> (u64, u64) {
    let mut any_trap = 0_u8;
    if elided {
        if len == N {
            for (&a, d) in src.iter().zip(dst.iter_mut()) {
                let (v, ov) = f(a);
                *d = v;
                any_trap |= u8::from(ov);
            }
        } else {
            for (&a, d) in src.iter().zip(dst.iter_mut()).take(len) {
                let (v, ov) = f(a);
                *d = v;
                any_trap |= u8::from(ov);
            }
        }
    } else if let Some(span) = range_span_i64(lo, hi) {
        if len == N {
            for (&a, d) in src.iter().zip(dst.iter_mut()) {
                let (v, ov) = f(a);
                *d = v;
                any_trap |= u8::from(ov) | u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
            }
        } else {
            for (&a, d) in src.iter().zip(dst.iter_mut()).take(len) {
                let (v, ov) = f(a);
                *d = v;
                any_trap |= u8::from(ov) | u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
            }
        }
    } else {
        any_trap = 1;
    }
    if any_trap == 0 {
        return (0, 0);
    }
    let mut ovf = 0_u64;
    let mut oor = 0_u64;
    let mut bit = 1_u64;
    for &a in src.iter().take(len) {
        let (v, ov) = f(a);
        if ov {
            ovf |= bit;
        } else if !elided && !(lo..=hi).contains(&v) {
            oor |= bit;
        }
        bit = bit.wrapping_shl(1);
    }
    (ovf, oor)
}

#[inline]
fn exec_unary_i64<const N: usize>(
    is_neg: bool,
    mut reg: UnaryReg<'_, i64, N>,
    (lo, hi): (i64, i64),
    elided: bool,
    lanes: LaneMask,
) -> (u64, u64) {
    if lanes.active == lanes.full
        && let UnaryReg::Distinct(src, dst) = reg
    {
        return if is_neg {
            unary_i64_full(src, dst, (lo, hi), elided, lanes.len, i64::overflowing_neg)
        } else {
            unary_i64_full(src, dst, (lo, hi), elided, lanes.len, i64::overflowing_abs)
        };
    }
    let mut ovf = 0_u64;
    let mut oor = 0_u64;
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let a = match &reg {
            UnaryReg::Distinct(src, _) => src.get(lane).copied().unwrap_or(0),
            UnaryReg::InPlace(dst) => dst.get(lane).copied().unwrap_or(0),
        };
        let res = if is_neg {
            a.checked_neg()
        } else {
            a.checked_abs()
        };
        match res {
            None => ovf |= lane_mask(lane),
            Some(v) if !elided && !(lo..=hi).contains(&v) => oor |= lane_mask(lane),
            Some(v) => {
                let dst = match &mut reg {
                    UnaryReg::Distinct(_, d) | UnaryReg::InPlace(d) => d,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = v;
                }
            }
        }
        m &= m.wrapping_sub(1);
    }
    (ovf, oor)
}

#[inline]
fn checked_i64_full<const N: usize>(
    (lhs, rhs, dst): (&[i64; N], &[i64; N], &mut [i64; N]),
    (lo, hi): (i64, i64),
    elided: bool,
    len: usize,
    f: impl Fn(i64, i64) -> (i64, bool),
) -> (u64, u64) {
    let mut any_trap = 0_u8;
    if elided {
        if len == N {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()) {
                let (v, ov) = f(a, b);
                *d = v;
                any_trap |= u8::from(ov);
            }
        } else {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(len) {
                let (v, ov) = f(a, b);
                *d = v;
                any_trap |= u8::from(ov);
            }
        }
    } else if let Some(span) = range_span_i64(lo, hi) {
        if len == N {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()) {
                let (v, ov) = f(a, b);
                *d = v;
                any_trap |= u8::from(ov) | u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
            }
        } else {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(len) {
                let (v, ov) = f(a, b);
                *d = v;
                any_trap |= u8::from(ov) | u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
            }
        }
    } else {
        any_trap = 1;
    }
    if any_trap == 0 {
        return (0, 0);
    }
    let mut ovf = 0_u64;
    let mut oor = 0_u64;
    let mut bit = 1_u64;
    for (&a, &b) in lhs.iter().zip(rhs).take(len) {
        let (v, ov) = f(a, b);
        if ov {
            ovf |= bit;
        } else if !elided && !(lo..=hi).contains(&v) {
            oor |= bit;
        }
        bit = bit.wrapping_shl(1);
    }
    (ovf, oor)
}

#[inline]
fn total_i64_full<const N: usize>(
    (lhs, rhs, dst): (&[i64; N], &[i64; N], &mut [i64; N]),
    (lo, hi): (i64, i64),
    elided: bool,
    len: usize,
    f: impl Fn(i64, i64) -> i64,
) -> (u64, u64) {
    if elided {
        if len == N {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()) {
                *d = f(a, b);
            }
        } else {
            for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(len) {
                *d = f(a, b);
            }
        }
        return (0, 0);
    }
    let Some(span) = range_span_i64(lo, hi) else {
        return (0, full_lane_mask(len));
    };
    let mut any_trap = 0_u8;
    if len == N {
        for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()) {
            let v = f(a, b);
            *d = v;
            any_trap |= u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
        }
    } else {
        for ((&a, &b), d) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(len) {
            let v = f(a, b);
            *d = v;
            any_trap |= u8::from(v.wrapping_sub(lo).cast_unsigned() > span);
        }
    }
    if any_trap == 0 {
        return (0, 0);
    }
    let mut oor = 0_u64;
    let mut bit = 1_u64;
    for &v in dst.iter().take(len) {
        oor |= bit & 0_u64.wrapping_sub(u64::from(v.wrapping_sub(lo).cast_unsigned() > span));
        bit = bit.wrapping_shl(1);
    }
    (0, oor)
}

#[inline]
fn exec_binary_i64_distinct_full<const N: usize>(
    op: u8,
    regs: (&[i64; N], &[i64; N], &mut [i64; N]),
    range: (i64, i64),
    elided: bool,
    len: usize,
) -> (u64, u64) {
    match op {
        OP_ADD_I64 => checked_i64_full(regs, range, elided, len, i64::overflowing_add),
        OP_SUB_I64 => checked_i64_full(regs, range, elided, len, i64::overflowing_sub),
        OP_MUL_I64 => checked_i64_full(regs, range, elided, len, i64::overflowing_mul),
        OP_MIN_I64 => total_i64_full(regs, range, elided, len, i64::min),
        _ => total_i64_full(regs, range, elided, len, i64::max),
    }
}

#[inline]
fn exec_binary_i64<const N: usize>(
    op: u8,
    mut reg: BinaryReg<'_, i64, N>,
    (lo, hi): (i64, i64),
    elided: bool,
    lanes: LaneMask,
) -> (u64, u64) {
    if lanes.active == lanes.full
        && let BinaryReg::Distinct(lhs, rhs, dst) = reg
    {
        return exec_binary_i64_distinct_full(op, (lhs, rhs, dst), (lo, hi), elided, lanes.len);
    }
    let mut ovf = 0_u64;
    let mut oor = 0_u64;
    let mut mask = lanes.active;
    while mask != 0 {
        let lane = usize::try_from(mask.trailing_zeros()).unwrap_or(0);
        let (lhs_val, rhs_val) = match &reg {
            BinaryReg::Distinct(lhs, rhs, _) => (
                lhs.get(lane).copied().unwrap_or(0),
                rhs.get(lane).copied().unwrap_or(0),
            ),
            BinaryReg::DstIsA(dst, rhs) => (
                dst.get(lane).copied().unwrap_or(0),
                rhs.get(lane).copied().unwrap_or(0),
            ),
            BinaryReg::DstIsB(lhs, dst) => (
                lhs.get(lane).copied().unwrap_or(0),
                dst.get(lane).copied().unwrap_or(0),
            ),
            BinaryReg::AllSame(dst) => {
                let val = dst.get(lane).copied().unwrap_or(0);
                (val, val)
            }
        };
        let res = match op {
            OP_ADD_I64 => lhs_val.checked_add(rhs_val),
            OP_SUB_I64 => lhs_val.checked_sub(rhs_val),
            OP_MUL_I64 => lhs_val.checked_mul(rhs_val),
            OP_MIN_I64 => Some(lhs_val.min(rhs_val)),
            _ => Some(lhs_val.max(rhs_val)),
        };
        match res {
            None => ovf |= lane_mask(lane),
            Some(val) if !elided && !(lo..=hi).contains(&val) => oor |= lane_mask(lane),
            Some(val) => {
                let dst = match &mut reg {
                    BinaryReg::Distinct(_, _, dst)
                    | BinaryReg::DstIsA(dst, _)
                    | BinaryReg::DstIsB(_, dst)
                    | BinaryReg::AllSame(dst) => dst,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = val;
                }
            }
        }
        mask &= mask.wrapping_sub(1);
    }
    (ovf, oor)
}

#[inline]
fn exec_conform_dec<const N: usize>(
    mut reg: UnaryReg<'_, Dec, N>,
    spec: DecSpec,
    lanes: LaneMask,
) -> DecTraps {
    let mut traps = DecTraps::default();
    if lanes.active == lanes.full {
        let mut bit = 1_u64;
        match reg {
            UnaryReg::Distinct(src, dst) => {
                for (&d, slot) in src.iter().zip(dst.iter_mut()).take(lanes.len) {
                    match conform_dec_value(d.num(), spec) {
                        Ok(out) => *slot = out,
                        Err(Fault::Trap(kind)) => traps.record(bit, kind),
                        Err(Fault::Shape) => {
                            traps.shape_err = true;
                            return traps;
                        }
                    }
                    bit = bit.wrapping_shl(1);
                }
            }
            UnaryReg::InPlace(dst) => {
                for slot in dst.iter_mut().take(lanes.len) {
                    match conform_dec_value(slot.num(), spec) {
                        Ok(out) => *slot = out,
                        Err(Fault::Trap(kind)) => traps.record(bit, kind),
                        Err(Fault::Shape) => {
                            traps.shape_err = true;
                            return traps;
                        }
                    }
                    bit = bit.wrapping_shl(1);
                }
            }
        }
        return traps;
    }
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let d = match &reg {
            UnaryReg::Distinct(src, _) => src.get(lane).copied(),
            UnaryReg::InPlace(dst) => dst.get(lane).copied(),
        };
        let Some(d) = d else {
            traps.shape_err = true;
            return traps;
        };
        match conform_dec_value(d.num(), spec) {
            Ok(out) => {
                let dst = match &mut reg {
                    UnaryReg::Distinct(_, dst) | UnaryReg::InPlace(dst) => dst,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = out;
                }
            }
            Err(Fault::Trap(kind)) => traps.record(lane_mask(lane), kind),
            Err(Fault::Shape) => {
                traps.shape_err = true;
                return traps;
            }
        }
        m &= m.wrapping_sub(1);
    }
    traps
}

#[inline]
fn exec_conform_i64_to_dec<const N: usize>(
    src: &[i64; N],
    dst: &mut [Dec; N],
    spec: DecSpec,
    lanes: LaneMask,
) -> DecTraps {
    let mut traps = DecTraps::default();
    if lanes.active == lanes.full {
        let mut bit = 1_u64;
        for (&v, slot) in src.iter().zip(dst.iter_mut()).take(lanes.len) {
            match conform_dec_value(
                Num {
                    m: i128::from(v),
                    s: 0,
                },
                spec,
            ) {
                Ok(out) => *slot = out,
                Err(Fault::Trap(kind)) => traps.record(bit, kind),
                Err(Fault::Shape) => {
                    traps.shape_err = true;
                    return traps;
                }
            }
            bit = bit.wrapping_shl(1);
        }
        return traps;
    }
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let v = src.get(lane).copied().unwrap_or(0);
        match conform_dec_value(
            Num {
                m: i128::from(v),
                s: 0,
            },
            spec,
        ) {
            Ok(out) => {
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = out;
                }
            }
            Err(Fault::Trap(kind)) => traps.record(lane_mask(lane), kind),
            Err(Fault::Shape) => {
                traps.shape_err = true;
                return traps;
            }
        }
        m &= m.wrapping_sub(1);
    }
    traps
}

#[inline]
fn exec_unary_dec<const N: usize>(
    is_neg: bool,
    mut reg: UnaryReg<'_, Dec, N>,
    spec: DecSpec,
    lanes: LaneMask,
) -> DecTraps {
    let mut traps = DecTraps::default();
    if lanes.active == lanes.full {
        let mut bit = 1_u64;
        match reg {
            UnaryReg::Distinct(src, dst) => {
                for (&d, slot) in src.iter().zip(dst.iter_mut()).take(lanes.len) {
                    let mant = if is_neg {
                        0_i128.saturating_sub(d.mantissa())
                    } else {
                        d.mantissa().saturating_abs()
                    };
                    match conform_dec_value(
                        Num {
                            m: mant,
                            s: d.scale(),
                        },
                        spec,
                    ) {
                        Ok(out) => *slot = out,
                        Err(Fault::Trap(kind)) => traps.record(bit, kind),
                        Err(Fault::Shape) => {
                            traps.shape_err = true;
                            return traps;
                        }
                    }
                    bit = bit.wrapping_shl(1);
                }
            }
            UnaryReg::InPlace(dst) => {
                for slot in dst.iter_mut().take(lanes.len) {
                    let mant = if is_neg {
                        0_i128.saturating_sub(slot.mantissa())
                    } else {
                        slot.mantissa().saturating_abs()
                    };
                    match conform_dec_value(
                        Num {
                            m: mant,
                            s: slot.scale(),
                        },
                        spec,
                    ) {
                        Ok(out) => *slot = out,
                        Err(Fault::Trap(kind)) => traps.record(bit, kind),
                        Err(Fault::Shape) => {
                            traps.shape_err = true;
                            return traps;
                        }
                    }
                    bit = bit.wrapping_shl(1);
                }
            }
        }
        return traps;
    }
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let d = match &reg {
            UnaryReg::Distinct(src, _) => src.get(lane).copied(),
            UnaryReg::InPlace(dst) => dst.get(lane).copied(),
        };
        let Some(d) = d else {
            traps.shape_err = true;
            return traps;
        };
        let mant = if is_neg {
            0_i128.saturating_sub(d.mantissa())
        } else {
            d.mantissa().saturating_abs()
        };
        match conform_dec_value(
            Num {
                m: mant,
                s: d.scale(),
            },
            spec,
        ) {
            Ok(out) => {
                let dst = match &mut reg {
                    UnaryReg::Distinct(_, dst) | UnaryReg::InPlace(dst) => dst,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = out;
                }
            }
            Err(Fault::Trap(kind)) => traps.record(lane_mask(lane), kind),
            Err(Fault::Shape) => {
                traps.shape_err = true;
                return traps;
            }
        }
        m &= m.wrapping_sub(1);
    }
    traps
}

#[inline]
fn exec_binary_dec<const N: usize>(
    op: Arith,
    mut reg: BinaryReg<'_, Dec, N>,
    spec: DecSpec,
    lanes: LaneMask,
) -> DecTraps {
    let mut traps = DecTraps::default();
    if lanes.active == lanes.full
        && let BinaryReg::Distinct(lhs, rhs, dst) = reg
    {
        let mut bit = 1_u64;
        for ((&a, &b), slot) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(lanes.len) {
            if a.scale() == spec.scale && b.scale() == spec.scale {
                let fast = match op {
                    Arith::Add => a.mantissa().checked_add(b.mantissa()),
                    Arith::Sub => a.mantissa().checked_sub(b.mantissa()),
                    Arith::Min => Some(a.mantissa().min(b.mantissa())),
                    Arith::Max => Some(a.mantissa().max(b.mantissa())),
                    Arith::Mul => None,
                };
                if let Some(m) = fast
                    && (spec.lo..=spec.hi).contains(&m)
                    && let Some(out) = Dec::new(m, spec.scale)
                {
                    *slot = out;
                    bit = bit.wrapping_shl(1);
                    continue;
                }
            }
            match num::arith(op, a.num(), b.num())
                .map_err(Fault::from)
                .and_then(|raw| conform_dec_value(raw, spec))
            {
                Ok(out) => *slot = out,
                Err(Fault::Trap(kind)) => traps.record(bit, kind),
                Err(Fault::Shape) => {
                    traps.shape_err = true;
                    return traps;
                }
            }
            bit = bit.wrapping_shl(1);
        }
        return traps;
    }
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let pair = match &reg {
            BinaryReg::Distinct(l, r, _) => l.get(lane).copied().zip(r.get(lane).copied()),
            BinaryReg::DstIsA(d, r) => d.get(lane).copied().zip(r.get(lane).copied()),
            BinaryReg::DstIsB(l, d) => l.get(lane).copied().zip(d.get(lane).copied()),
            BinaryReg::AllSame(d) => d.get(lane).copied().map(|v| (v, v)),
        };
        let Some((a, b)) = pair else {
            traps.shape_err = true;
            return traps;
        };
        match num::arith(op, a.num(), b.num())
            .map_err(Fault::from)
            .and_then(|raw| conform_dec_value(raw, spec))
        {
            Ok(out) => {
                let dst = match &mut reg {
                    BinaryReg::Distinct(_, _, d)
                    | BinaryReg::DstIsA(d, _)
                    | BinaryReg::DstIsB(_, d)
                    | BinaryReg::AllSame(d) => d,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = out;
                }
            }
            Err(Fault::Trap(kind)) => traps.record(lane_mask(lane), kind),
            Err(Fault::Shape) => {
                traps.shape_err = true;
                return traps;
            }
        }
        m &= m.wrapping_sub(1);
    }
    traps
}

#[inline]
fn exec_div_dec<const N: usize>(
    mut reg: BinaryReg<'_, Dec, N>,
    div_spec: DivSpec,
    dec_spec: DecSpec,
    lanes: LaneMask,
) -> DecTraps {
    let mut traps = DecTraps::default();
    if lanes.active == lanes.full
        && let BinaryReg::Distinct(lhs, rhs, dst) = reg
    {
        let mut bit = 1_u64;
        for ((&a, &b), slot) in lhs.iter().zip(rhs).zip(dst.iter_mut()).take(lanes.len) {
            match num::div(a.num(), b.num(), div_spec.scale, div_spec.rounding)
                .map_err(Fault::from)
                .and_then(|q| {
                    conform_dec_value(
                        Num {
                            m: q,
                            s: div_spec.scale,
                        },
                        dec_spec,
                    )
                }) {
                Ok(out) => *slot = out,
                Err(Fault::Trap(kind)) => traps.record(bit, kind),
                Err(Fault::Shape) => {
                    traps.shape_err = true;
                    return traps;
                }
            }
            bit = bit.wrapping_shl(1);
        }
        return traps;
    }
    let mut m = lanes.active;
    while m != 0 {
        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
        let pair = match &reg {
            BinaryReg::Distinct(l, r, _) => l.get(lane).copied().zip(r.get(lane).copied()),
            BinaryReg::DstIsA(d, r) => d.get(lane).copied().zip(r.get(lane).copied()),
            BinaryReg::DstIsB(l, d) => l.get(lane).copied().zip(d.get(lane).copied()),
            BinaryReg::AllSame(d) => d.get(lane).copied().map(|v| (v, v)),
        };
        let Some((a, b)) = pair else {
            traps.shape_err = true;
            return traps;
        };
        match num::div(a.num(), b.num(), div_spec.scale, div_spec.rounding)
            .map_err(Fault::from)
            .and_then(|q| {
                conform_dec_value(
                    Num {
                        m: q,
                        s: div_spec.scale,
                    },
                    dec_spec,
                )
            }) {
            Ok(out) => {
                let dst = match &mut reg {
                    BinaryReg::Distinct(_, _, d)
                    | BinaryReg::DstIsA(d, _)
                    | BinaryReg::DstIsB(_, d)
                    | BinaryReg::AllSame(d) => d,
                };
                if let Some(slot) = dst.get_mut(lane) {
                    *slot = out;
                }
            }
            Err(Fault::Trap(kind)) => traps.record(lane_mask(lane), kind),
            Err(Fault::Shape) => {
                traps.shape_err = true;
                return traps;
            }
        }
        m &= m.wrapping_sub(1);
    }
    traps
}

#[inline]
fn pack_cmp_i64(lhs: &[i64], rhs: &[i64], pred: impl Fn(i64, i64) -> bool) -> u64 {
    let (lhs_chunks, lhs_rem) = lhs.as_chunks::<8>();
    let (rhs_chunks, rhs_rem) = rhs.as_chunks::<8>();
    let mut bits = 0_u64;
    let mut shift = 0_u32;
    for (&[a0, a1, a2, a3, a4, a5, a6, a7], &[b0, b1, b2, b3, b4, b5, b6, b7]) in
        lhs_chunks.iter().zip(rhs_chunks)
    {
        let byte = u64::from(pred(a0, b0))
            | (u64::from(pred(a1, b1)) << 1)
            | (u64::from(pred(a2, b2)) << 2)
            | (u64::from(pred(a3, b3)) << 3)
            | (u64::from(pred(a4, b4)) << 4)
            | (u64::from(pred(a5, b5)) << 5)
            | (u64::from(pred(a6, b6)) << 6)
            | (u64::from(pred(a7, b7)) << 7);
        bits |= byte.wrapping_shl(shift);
        shift = shift.wrapping_add(8);
    }
    for (&av, &bv) in lhs_rem.iter().zip(rhs_rem) {
        bits |= u64::from(pred(av, bv)).wrapping_shl(shift);
        shift = shift.wrapping_add(1);
    }
    bits
}

#[inline]
fn cmp_i64_full<const N: usize>(flags: u8, lhs: &[i64; N], rhs: &[i64; N], len: usize) -> u64 {
    let (ls, rs) = if len == N {
        (lhs.as_slice(), rhs.as_slice())
    } else {
        (lhs.get(..len).unwrap_or(&[]), rhs.get(..len).unwrap_or(&[]))
    };
    match flags {
        CMP_EQ => pack_cmp_i64(ls, rs, |a, b| a == b),
        CMP_NE => pack_cmp_i64(ls, rs, |a, b| a != b),
        CMP_LT => pack_cmp_i64(ls, rs, |a, b| a < b),
        CMP_LE => pack_cmp_i64(ls, rs, |a, b| a <= b),
        CMP_GT => pack_cmp_i64(ls, rs, |a, b| a > b),
        CMP_GE => pack_cmp_i64(ls, rs, |a, b| a >= b),
        _ => 0,
    }
}

#[inline]
fn cmp_dec_lane(flags: u8, lhs: Dec, rhs: Dec) -> Result<bool, ContractError> {
    if lhs.scale() == rhs.scale() {
        let la = lhs.mantissa();
        let rb = rhs.mantissa();
        return Ok(match flags {
            CMP_EQ => la == rb,
            CMP_NE => la != rb,
            CMP_LT => la < rb,
            CMP_LE => la <= rb,
            CMP_GT => la > rb,
            CMP_GE => la >= rb,
            _ => false,
        });
    }
    let ord = num::compare(lhs.num(), rhs.num()).ok_or(ContractError::Internal("dec compare"))?;
    Ok(eval_cmp_ord(flags, ord))
}

#[inline]
fn cmp_dec_full<const N: usize>(
    flags: u8,
    lhs: &[Dec; N],
    rhs: &[Dec; N],
    len: usize,
) -> Result<u64, ContractError> {
    let mut bits = 0_u64;
    let mut bit = 1_u64;
    for (&a, &b) in lhs.iter().zip(rhs).take(len) {
        bits |= bit & 0_u64.wrapping_sub(u64::from(cmp_dec_lane(flags, a, b)?));
        bit = bit.wrapping_shl(1);
    }
    Ok(bits)
}

fn run_columnar_small8_no_dec(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    let mut i64_buf = [[0_i64; 8]; 64];
    let r_i64 = i64_buf
        .get_mut(..flat.num_i64)
        .ok_or(ContractError::Internal("i64 reg"))?;
    let mut state = ColumnarState {
        r_bool: [0_u64; 64],
        r_i64,
        r_dec: &mut [],
        if_stack: Vec::new(),
    };
    let mut out = Vec::with_capacity(inputs.len());
    run_columnar_chunk::<8>(compiled, flat, inputs, elide_mode, &mut state, &mut out)?;
    Ok(out)
}

fn run_columnar_small8_with_dec(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    let zero = Dec::new(0, 0).ok_or(ContractError::Internal("dec zero"))?;
    let mut i64_buf = [[0_i64; 8]; 64];
    let mut dec_buf = [[zero; 8]; 64];
    let r_i64 = i64_buf
        .get_mut(..flat.num_i64)
        .ok_or(ContractError::Internal("i64 reg"))?;
    let r_dec = dec_buf
        .get_mut(..flat.num_dec)
        .ok_or(ContractError::Internal("dec reg"))?;
    let mut state = ColumnarState {
        r_bool: [0_u64; 64],
        r_i64,
        r_dec,
        if_stack: Vec::new(),
    };
    let mut out = Vec::with_capacity(inputs.len());
    run_columnar_chunk::<8>(compiled, flat, inputs, elide_mode, &mut state, &mut out)?;
    Ok(out)
}

fn run_columnar_small16_no_dec(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    let mut i64_buf = [[0_i64; 16]; 64];
    let r_i64 = i64_buf
        .get_mut(..flat.num_i64)
        .ok_or(ContractError::Internal("i64 reg"))?;
    let mut state = ColumnarState {
        r_bool: [0_u64; 64],
        r_i64,
        r_dec: &mut [],
        if_stack: Vec::new(),
    };
    let mut out = Vec::with_capacity(inputs.len());
    run_columnar_chunk::<16>(compiled, flat, inputs, elide_mode, &mut state, &mut out)?;
    Ok(out)
}

fn run_columnar_chunks<const N: usize>(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    let zero = Dec::new(0, 0).ok_or(ContractError::Internal("dec zero"))?;
    let mut r_i64 = vec![[0_i64; N]; flat.num_i64];
    let mut r_dec = vec![[zero; N]; flat.num_dec];
    let mut state = ColumnarState {
        r_bool: [0_u64; 64],
        r_i64: &mut r_i64,
        r_dec: &mut r_dec,
        if_stack: Vec::new(),
    };
    let mut out = Vec::with_capacity(inputs.len());
    for chunk in inputs.chunks(N) {
        run_columnar_chunk::<N>(compiled, flat, chunk, elide_mode, &mut state, &mut out)?;
    }
    Ok(out)
}

fn run_columnar_batch(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    inputs: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
) -> Result<Vec<EvalReport>, ContractError> {
    if flat.num_bool > 64 {
        return Err(ContractError::Internal("bool reg"));
    }
    if inputs.len() <= 8 {
        if flat.num_i64 <= 64 && flat.num_dec == 0 {
            return run_columnar_small8_no_dec(compiled, flat, inputs, elide_mode);
        }
        if flat.num_i64 <= 64 && flat.num_dec <= 64 {
            return run_columnar_small8_with_dec(compiled, flat, inputs, elide_mode);
        }
        run_columnar_chunks::<8>(compiled, flat, inputs, elide_mode)
    } else if inputs.len() <= 16 {
        if flat.num_i64 <= 64 && flat.num_dec == 0 {
            return run_columnar_small16_no_dec(compiled, flat, inputs, elide_mode);
        }
        run_columnar_chunks::<16>(compiled, flat, inputs, elide_mode)
    } else {
        run_columnar_chunks::<CHUNK>(compiled, flat, inputs, elide_mode)
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "columnar 64-lane bytecode dispatch keeps all lane slices hot in registers"
)]
fn run_columnar_chunk<const N: usize>(
    compiled: &CompiledProgram,
    flat: &FlatProgram,
    chunk: &[ValidatedInputs],
    elide_mode: ElideMode<'_>,
    state: &mut ColumnarState<'_, N>,
    out: &mut Vec<EvalReport>,
) -> Result<(), ContractError> {
    let chunk_len = chunk.len();
    let full = full_lane_mask(chunk_len);
    let mut active: u64 = full;
    let mut trapped: u64 = 0;
    let mut trap_sites: [Option<TrapSite>; N] = [None; N];
    let mut fuels = [0_u64; N];
    let mut block_starts = [0_u64; N];
    let mut read_masks = [0_u64; N];
    let mut exists_masks = [0_u64; N];
    state.if_stack.clear();

    let mut pc: usize = 0;

    loop {
        while let Some(&(saved_active, else_mask, merge_pc)) = state.if_stack.last() {
            if merge_pc == pc && else_mask == 0 {
                state.if_stack.pop();
                active = saved_active & !trapped;
            } else {
                break;
            }
        }

        let instr = *flat
            .instrs
            .get(pc)
            .ok_or(ContractError::Internal("vm pc out of bounds"))?;
        let meta = flat.meta.get(pc).ok_or(ContractError::Internal("meta"))?;
        let lanes = LaneMask {
            active,
            full,
            len: chunk_len,
        };

        macro_rules! record_trap_mask {
            ($mask:expr, $kind:expr) => {{
                let mut tm = $mask;
                if tm != 0 {
                    trapped |= tm;
                    active &= !tm;
                    while tm != 0 {
                        let lane = usize::try_from(tm.trailing_zeros()).unwrap_or(0);
                        if let Some(slot) = trap_sites.get_mut(lane) {
                            *slot = Some(TrapSite {
                                at: meta.id,
                                kind: $kind,
                            });
                        }
                        if let (Some(f), Some(&bs)) = (fuels.get_mut(lane), block_starts.get(lane))
                        {
                            *f = bs.saturating_add(meta.block_cum_fuel);
                        }
                        tm &= tm.wrapping_sub(1);
                    }
                }
            }};
        }

        macro_rules! apply_dec_traps {
            ($traps:expr) => {{
                let t = $traps;
                if t.has_any() {
                    if t.shape_err {
                        return Err(ContractError::Internal("value shape"));
                    }
                    record_trap_mask!(t.overflow, TrapKind::Overflow);
                    record_trap_mask!(t.out_of_range, TrapKind::OutOfRange);
                    record_trap_mask!(t.div_by_zero, TrapKind::DivByZero);
                    record_trap_mask!(t.rounding, TrapKind::RoundingRequired);
                    if let Some((mask, kind)) = t.other_trap {
                        record_trap_mask!(mask, kind);
                    }
                }
            }};
        }

        match instr.op {
            OP_BLOCK_FUEL => {
                let bf = flat
                    .block_fuels
                    .get(usize::from(instr.a))
                    .copied()
                    .unwrap_or(0);
                if active == full {
                    for (f, bs) in fuels
                        .iter_mut()
                        .zip(block_starts.iter_mut())
                        .take(chunk_len)
                    {
                        *bs = *f;
                        *f = f.saturating_add(bf);
                    }
                } else {
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        if let (Some(f), Some(bs)) =
                            (fuels.get_mut(lane), block_starts.get_mut(lane))
                        {
                            *bs = *f;
                            *f = f.saturating_add(bf);
                        }
                        m &= m.wrapping_sub(1);
                    }
                }
            }
            OP_HALT => {
                let res_idx = usize::from(instr.dst);
                for lane in 0..chunk_len {
                    let bit = lane_mask(lane);
                    let exit = if (trapped & bit) != 0 {
                        let site = trap_sites
                            .get(lane)
                            .and_then(|s| *s)
                            .ok_or(ContractError::Internal("missing trap"))?;
                        EvalExit::Trap(site)
                    } else {
                        let val = match flat.result_bank {
                            RegBank::Bool => {
                                let bits = state.r_bool.get(res_idx).copied().unwrap_or(0);
                                Value::Bool((bits & bit) != 0)
                            }
                            RegBank::Int => {
                                let v = state
                                    .r_i64
                                    .get(res_idx)
                                    .and_then(|col| col.get(lane))
                                    .copied()
                                    .ok_or(ContractError::Internal("i64 reg"))?;
                                Value::Int(v)
                            }
                            RegBank::Dec => {
                                let v = state
                                    .r_dec
                                    .get(res_idx)
                                    .and_then(|col| col.get(lane))
                                    .copied()
                                    .ok_or(ContractError::Internal("dec reg"))?;
                                Value::Dec(v)
                            }
                            RegBank::Val => return Err(ContractError::Internal("columnar val")),
                        };
                        EvalExit::Value(val)
                    };
                    let r_mask = read_masks.get(lane).copied().unwrap_or(0);
                    let e_mask = exists_masks.get(lane).copied().unwrap_or(0);
                    let fuel_used = fuels.get(lane).copied().unwrap_or(0);
                    out.push(EvalReport {
                        exit,
                        executed_reads: ExecutedMask::from_words(r_mask, e_mask)
                            .into_footprint(compiled),
                        fuel_used,
                    });
                }
                return Ok(());
            }
            OP_JUMP_IF_FALSE => {
                let else_pc = usize::from(instr.b);
                let merge_pc = else_pc
                    .checked_sub(1)
                    .and_then(|j| flat.instrs.get(j))
                    .map(|j| usize::from(j.b))
                    .ok_or(ContractError::Internal("if jump"))?;
                let cond_bits = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let then_mask = active & cond_bits;
                let else_mask = active & !cond_bits;
                if then_mask == 0 && else_mask == 0 {
                    pc = merge_pc;
                    continue;
                }
                if then_mask == 0 {
                    state.if_stack.push((active, 0, merge_pc));
                    active = else_mask;
                    pc = else_pc;
                    continue;
                }
                state.if_stack.push((active, else_mask, merge_pc));
                active = then_mask;
            }
            OP_JUMP => {
                let merge_pc = usize::from(instr.b);
                let (saved_active, else_mask, _) = state
                    .if_stack
                    .pop()
                    .ok_or(ContractError::Internal("if stack"))?;
                if else_mask == 0 {
                    active = saved_active & !trapped;
                    pc = merge_pc;
                    continue;
                }
                state.if_stack.push((saved_active, 0, merge_pc));
                active = else_mask & !trapped;
            }
            OP_CONST_BOOL => {
                let slot = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                if instr.a != 0 {
                    *slot |= active;
                } else {
                    *slot &= !active;
                }
            }
            OP_CONST_I64 => {
                let val = *flat
                    .consts_i64
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("const i64"))?;
                let dst = state
                    .r_i64
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                if active == full {
                    for slot in dst.iter_mut().take(chunk_len) {
                        *slot = val;
                    }
                } else {
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        if let Some(slot) = dst.get_mut(lane) {
                            *slot = val;
                        }
                        m &= m.wrapping_sub(1);
                    }
                }
            }
            OP_CONST_DEC => {
                let val = *flat
                    .consts_dec
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("const dec"))?;
                let dst = state
                    .r_dec
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("dec reg"))?;
                if active == full {
                    for slot in dst.iter_mut().take(chunk_len) {
                        *slot = val;
                    }
                } else {
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        if let Some(slot) = dst.get_mut(lane) {
                            *slot = val;
                        }
                        m &= m.wrapping_sub(1);
                    }
                }
            }
            OP_PARAM => {
                let bank = RegBank::from_tag(instr.flags >> 4);
                let param_idx = usize::from(instr.a);
                let dst_idx = usize::from(instr.dst);
                match bank {
                    RegBank::Bool => {
                        let slot = state
                            .r_bool
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("bool reg"))?;
                        if active == full {
                            let mut bits = 0_u64;
                            let mut bit = 1_u64;
                            for row in chunk {
                                let Some(Value::Bool(b)) = row.params.get(param_idx) else {
                                    return Err(ContractError::Internal("param"));
                                };
                                if *b {
                                    bits |= bit;
                                }
                                bit = bit.wrapping_shl(1);
                            }
                            *slot = (*slot & !active) | bits;
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                let Some(Value::Bool(b)) =
                                    chunk.get(lane).and_then(|r| r.params.get(param_idx))
                                else {
                                    return Err(ContractError::Internal("param"));
                                };
                                let bit = lane_mask(lane);
                                if *b {
                                    *slot |= bit;
                                } else {
                                    *slot &= !bit;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Int => {
                        let dst = state
                            .r_i64
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("i64 reg"))?;
                        if active == full {
                            for (row, slot) in chunk.iter().zip(dst.iter_mut()) {
                                let Some(Value::Int(v)) = row.params.get(param_idx) else {
                                    return Err(ContractError::Internal("param"));
                                };
                                *slot = *v;
                            }
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                let Some(Value::Int(v)) =
                                    chunk.get(lane).and_then(|r| r.params.get(param_idx))
                                else {
                                    return Err(ContractError::Internal("param"));
                                };
                                if let Some(slot) = dst.get_mut(lane) {
                                    *slot = *v;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Dec => {
                        let dst = state
                            .r_dec
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("dec reg"))?;
                        if active == full {
                            for (row, slot) in chunk.iter().zip(dst.iter_mut()) {
                                let Some(Value::Dec(d)) = row.params.get(param_idx) else {
                                    return Err(ContractError::Internal("param"));
                                };
                                *slot = *d;
                            }
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                let Some(Value::Dec(d)) =
                                    chunk.get(lane).and_then(|r| r.params.get(param_idx))
                                else {
                                    return Err(ContractError::Internal("param"));
                                };
                                if let Some(slot) = dst.get_mut(lane) {
                                    *slot = *d;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Val => return Err(ContractError::Internal("columnar val")),
                }
            }
            OP_READ => {
                let bank = RegBank::from_tag(instr.flags >> 4);
                let read_id = usize::from(instr.a);
                let read_bit = u32::from(instr.a);
                let dst_idx = usize::from(instr.dst);
                match bank {
                    RegBank::Bool => {
                        let slot = state
                            .r_bool
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("bool reg"))?;
                        if active == full {
                            let mut bits = 0_u64;
                            let mut bit = 1_u64;
                            for (row, rm) in chunk.iter().zip(read_masks.iter_mut()) {
                                *rm = crate::observation_core::observe(*rm, read_bit);
                                let found = row
                                    .dense_reads
                                    .get(read_id)
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Bool(b) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                if *b {
                                    bits |= bit;
                                }
                                bit = bit.wrapping_shl(1);
                            }
                            *slot = (*slot & !active) | bits;
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                if let Some(rm) = read_masks.get_mut(lane) {
                                    *rm = crate::observation_core::observe(*rm, read_bit);
                                }
                                let found = chunk
                                    .get(lane)
                                    .and_then(|r| r.dense_reads.get(read_id))
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Bool(b) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                let bit = lane_mask(lane);
                                if *b {
                                    *slot |= bit;
                                } else {
                                    *slot &= !bit;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Int => {
                        let dst = state
                            .r_i64
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("i64 reg"))?;
                        if active == full {
                            for ((row, rm), slot) in
                                chunk.iter().zip(read_masks.iter_mut()).zip(dst.iter_mut())
                            {
                                *rm = crate::observation_core::observe(*rm, read_bit);
                                let found = row
                                    .dense_reads
                                    .get(read_id)
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Int(v) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                *slot = *v;
                            }
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                if let Some(rm) = read_masks.get_mut(lane) {
                                    *rm = crate::observation_core::observe(*rm, read_bit);
                                }
                                let found = chunk
                                    .get(lane)
                                    .and_then(|r| r.dense_reads.get(read_id))
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Int(v) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                if let Some(slot) = dst.get_mut(lane) {
                                    *slot = *v;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Dec => {
                        let dst = state
                            .r_dec
                            .get_mut(dst_idx)
                            .ok_or(ContractError::Internal("dec reg"))?;
                        if active == full {
                            for ((row, rm), slot) in
                                chunk.iter().zip(read_masks.iter_mut()).zip(dst.iter_mut())
                            {
                                *rm = crate::observation_core::observe(*rm, read_bit);
                                let found = row
                                    .dense_reads
                                    .get(read_id)
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Dec(d) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                *slot = *d;
                            }
                        } else {
                            let mut m = active;
                            while m != 0 {
                                let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                                if let Some(rm) = read_masks.get_mut(lane) {
                                    *rm = crate::observation_core::observe(*rm, read_bit);
                                }
                                let found = chunk
                                    .get(lane)
                                    .and_then(|r| r.dense_reads.get(read_id))
                                    .and_then(Option::as_ref)
                                    .ok_or(ContractError::Internal("missing read"))?;
                                let Value::Dec(d) = found else {
                                    return Err(ContractError::Internal("value shape"));
                                };
                                if let Some(slot) = dst.get_mut(lane) {
                                    *slot = *d;
                                }
                                m &= m.wrapping_sub(1);
                            }
                        }
                    }
                    RegBank::Val => return Err(ContractError::Internal("value shape")),
                }
            }
            OP_EXISTS => {
                let read_id = usize::from(instr.a);
                let read_bit = u32::from(instr.a);
                let slot = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                if active == full {
                    let mut bits = 0_u64;
                    let mut bit = 1_u64;
                    for (row, em) in chunk.iter().zip(exists_masks.iter_mut()) {
                        *em = crate::observation_core::observe(*em, read_bit);
                        if row.dense_reads.get(read_id).is_some_and(Option::is_some) {
                            bits |= bit;
                        }
                        bit = bit.wrapping_shl(1);
                    }
                    *slot = (*slot & !active) | bits;
                } else {
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        if let Some(em) = exists_masks.get_mut(lane) {
                            *em = crate::observation_core::observe(*em, read_bit);
                        }
                        let present = chunk
                            .get(lane)
                            .and_then(|r| r.dense_reads.get(read_id))
                            .is_some_and(Option::is_some);
                        let bit = lane_mask(lane);
                        if present {
                            *slot |= bit;
                        } else {
                            *slot &= !bit;
                        }
                        m &= m.wrapping_sub(1);
                    }
                }
            }
            OP_MOV_BOOL => {
                let src = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | (src & active);
            }
            OP_MOV_I64 => {
                mov_reg(
                    state.r_i64,
                    (usize::from(instr.a), usize::from(instr.dst)),
                    lanes,
                    "i64 reg",
                )?;
            }
            OP_MOV_DEC => {
                mov_reg(
                    state.r_dec,
                    (usize::from(instr.a), usize::from(instr.dst)),
                    lanes,
                    "dec reg",
                )?;
            }
            OP_I64_TO_DEC => {
                let src = state
                    .r_i64
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                let dst = state
                    .r_dec
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("dec reg"))?;
                if active == full {
                    for (&s, d) in src.iter().zip(dst.iter_mut()).take(chunk_len) {
                        *d = Dec::new(i128::from(s), 0).ok_or(ContractError::Internal("dec"))?;
                    }
                } else {
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        if let (Some(d), Some(&s)) = (dst.get_mut(lane), src.get(lane)) {
                            *d =
                                Dec::new(i128::from(s), 0).ok_or(ContractError::Internal("dec"))?;
                        }
                        m &= m.wrapping_sub(1);
                    }
                }
            }
            OP_NOT_BOOL => {
                let src = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | ((!src) & active);
            }
            OP_AND_BOOL => {
                let a = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let b = state.r_bool.get(usize::from(instr.b)).copied().unwrap_or(0);
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | ((a & b) & active);
            }
            OP_OR_BOOL => {
                let a = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let b = state.r_bool.get(usize::from(instr.b)).copied().unwrap_or(0);
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | ((a | b) & active);
            }
            OP_CMP_BOOL => {
                let a = state.r_bool.get(usize::from(instr.a)).copied().unwrap_or(0);
                let b = state.r_bool.get(usize::from(instr.b)).copied().unwrap_or(0);
                let res = if instr.flags == CMP_EQ {
                    !(a ^ b)
                } else {
                    a ^ b
                };
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | (res & active);
            }
            OP_CONFORM_I64 => {
                let elided =
                    elide_mode.is_elided_id(meta.id, (instr.flags & FLAG_PROVEN_ELIDABLE) != 0);
                let &(lo, hi) = flat
                    .ranges_i64
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("range"))?;
                let src_idx = usize::from(instr.a);
                let dst_idx = usize::from(instr.dst);
                if elided {
                    mov_reg(state.r_i64, (src_idx, dst_idx), lanes, "i64 reg")?;
                } else {
                    let reg = borrow_unary(state.r_i64, src_idx, dst_idx)
                        .ok_or(ContractError::Internal("i64 reg"))?;
                    let oor = exec_conform_i64(reg, (lo, hi), lanes);
                    record_trap_mask!(oor, TrapKind::OutOfRange);
                }
            }
            OP_CONFORM_DEC => {
                let spec = *flat
                    .dec_specs
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("dec spec"))?;
                let reg = borrow_unary(state.r_dec, usize::from(instr.a), usize::from(instr.dst))
                    .ok_or(ContractError::Internal("dec reg"))?;
                apply_dec_traps!(exec_conform_dec(reg, spec, lanes));
            }
            OP_CONFORM_I64_TO_DEC => {
                let src = state
                    .r_i64
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                let spec = *flat
                    .dec_specs
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("dec spec"))?;
                let dst = state
                    .r_dec
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("dec reg"))?;
                apply_dec_traps!(exec_conform_i64_to_dec(src, dst, spec, lanes));
            }
            OP_NEG_I64 | OP_ABS_I64 => {
                let elided =
                    elide_mode.is_elided_id(meta.id, (instr.flags & FLAG_PROVEN_ELIDABLE) != 0);
                let &(lo, hi) = flat
                    .ranges_i64
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("range"))?;
                let reg = borrow_unary(state.r_i64, usize::from(instr.a), usize::from(instr.dst))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                let (ovf, oor) =
                    exec_unary_i64(instr.op == OP_NEG_I64, reg, (lo, hi), elided, lanes);
                record_trap_mask!(ovf, TrapKind::Overflow);
                record_trap_mask!(oor, TrapKind::OutOfRange);
            }
            OP_ADD_I64 | OP_SUB_I64 | OP_MUL_I64 | OP_MIN_I64 | OP_MAX_I64 => {
                let elided =
                    elide_mode.is_elided_id(meta.id, (instr.flags & FLAG_PROVEN_ELIDABLE) != 0);
                let &(lo, hi) = flat
                    .ranges_i64
                    .get(usize::try_from(meta.aux).unwrap_or(usize::MAX))
                    .ok_or(ContractError::Internal("range"))?;
                let reg = borrow_binary(
                    state.r_i64,
                    usize::from(instr.a),
                    usize::from(instr.b),
                    usize::from(instr.dst),
                )
                .ok_or(ContractError::Internal("i64 reg"))?;
                let (ovf, oor) = exec_binary_i64(instr.op, reg, (lo, hi), elided, lanes);
                record_trap_mask!(ovf, TrapKind::Overflow);
                record_trap_mask!(oor, TrapKind::OutOfRange);
            }
            OP_CMP_I64 => {
                let lhs = state
                    .r_i64
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                let rhs = state
                    .r_i64
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("i64 reg"))?;
                let bits = if active == full {
                    cmp_i64_full(instr.flags, lhs, rhs, chunk_len)
                } else {
                    let mut out_bits = 0_u64;
                    let mut m = active;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        let a = lhs.get(lane).copied().unwrap_or(0);
                        let b = rhs.get(lane).copied().unwrap_or(0);
                        if eval_cmp_ord(instr.flags, a.cmp(&b)) {
                            out_bits |= lane_mask(lane);
                        }
                        m &= m.wrapping_sub(1);
                    }
                    out_bits
                };
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | (bits & active);
            }
            OP_NEG_DEC | OP_ABS_DEC => {
                let spec = *flat
                    .dec_specs
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("dec spec"))?;
                let reg = borrow_unary(state.r_dec, usize::from(instr.a), usize::from(instr.dst))
                    .ok_or(ContractError::Internal("dec reg"))?;
                apply_dec_traps!(exec_unary_dec(instr.op == OP_NEG_DEC, reg, spec, lanes));
            }
            OP_ADD_DEC | OP_SUB_DEC | OP_MUL_DEC | OP_MIN_DEC | OP_MAX_DEC => {
                let spec = *flat
                    .dec_specs
                    .get(usize::try_from(meta.aux).unwrap_or(usize::MAX))
                    .ok_or(ContractError::Internal("dec spec"))?;
                let op = match instr.op {
                    OP_ADD_DEC => Arith::Add,
                    OP_SUB_DEC => Arith::Sub,
                    OP_MUL_DEC => Arith::Mul,
                    OP_MIN_DEC => Arith::Min,
                    _ => Arith::Max,
                };
                let reg = borrow_binary(
                    state.r_dec,
                    usize::from(instr.a),
                    usize::from(instr.b),
                    usize::from(instr.dst),
                )
                .ok_or(ContractError::Internal("dec reg"))?;
                apply_dec_traps!(exec_binary_dec(op, reg, spec, lanes));
            }
            OP_CMP_DEC => {
                let lhs = state
                    .r_dec
                    .get(usize::from(instr.a))
                    .ok_or(ContractError::Internal("dec reg"))?;
                let rhs = state
                    .r_dec
                    .get(usize::from(instr.b))
                    .ok_or(ContractError::Internal("dec reg"))?;
                let mut m = active;
                let bits = if active == full {
                    cmp_dec_full(instr.flags, lhs, rhs, chunk_len)?
                } else {
                    let mut out_bits = 0_u64;
                    while m != 0 {
                        let lane = usize::try_from(m.trailing_zeros()).unwrap_or(0);
                        let a = *lhs.get(lane).ok_or(ContractError::Internal("dec reg"))?;
                        let b = *rhs.get(lane).ok_or(ContractError::Internal("dec reg"))?;
                        if cmp_dec_lane(instr.flags, a, b)? {
                            out_bits |= lane_mask(lane);
                        }
                        m &= m.wrapping_sub(1);
                    }
                    out_bits
                };
                let dst = state
                    .r_bool
                    .get_mut(usize::from(instr.dst))
                    .ok_or(ContractError::Internal("bool reg"))?;
                *dst = (*dst & !active) | (bits & active);
            }
            OP_DIV_DEC => {
                let div_spec = *flat
                    .div_specs
                    .get(usize::try_from(meta.aux).unwrap_or(usize::MAX))
                    .ok_or(ContractError::Internal("div spec"))?;
                let dec_spec = *flat
                    .dec_specs
                    .get(usize::from(div_spec.dec_spec_idx))
                    .ok_or(ContractError::Internal("dec spec"))?;
                let reg = borrow_binary(
                    state.r_dec,
                    usize::from(instr.a),
                    usize::from(instr.b),
                    usize::from(instr.dst),
                )
                .ok_or(ContractError::Internal("dec reg"))?;
                apply_dec_traps!(exec_div_dec(reg, div_spec, dec_spec, lanes));
            }
            _ => return Err(ContractError::Internal("non-columnar vm opcode")),
        }

        pc = pc.saturating_add(1);
    }
}
