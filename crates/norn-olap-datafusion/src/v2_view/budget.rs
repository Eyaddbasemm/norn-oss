use std::collections::BTreeSet;

use norn_checker::ifc::v2::lattice::LabelCatalog;
use norn_ir::{
    RuntimeObject, RuntimeValue,
    canonical::nfc,
    v2::{label::LabelSet, ty::CoreType},
};

use crate::snapshot_bus::label_flows_to_in_catalog;

const MAX_JSON_NESTING_DEPTH: usize = 256;
const MAX_DOCUMENT_NUMBER_BYTES: usize = 4_194_304;

fn quoted(normalized: &str) -> Option<usize> {
    normalized.bytes().try_fold(2_usize, |size, byte| {
        size.checked_add(match byte {
            b'"' | b'\\' | 8..=10 | 12 | 13 => 2,
            0..=7 | 11 | 14..=31 => 6,
            _ => 1,
        })
    })
}

fn width(value: &RuntimeValue, depth: usize, numbers: &mut usize) -> Option<usize> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return None;
    }
    let child = depth.checked_add(1)?;
    match value {
        RuntimeValue::Array(items) => {
            let base = 2_usize.checked_add(items.len().saturating_sub(1))?;
            items.iter().try_fold(base, |size, item| {
                size.checked_add(width(item, child, numbers)?)
            })
        }
        RuntimeValue::Object(fields) => {
            let mut keys = BTreeSet::new();
            let base = 2_usize.checked_add(fields.len().saturating_sub(1))?;
            fields.iter().try_fold(base, |size, (key, item)| {
                let normalized = nfc(key);
                let key_size = quoted(&normalized)?;
                if !keys.insert(normalized) {
                    return None;
                }
                size.checked_add(key_size)?
                    .checked_add(1)?
                    .checked_add(width(item, child, numbers)?)
            })
        }
        RuntimeValue::Number(number) => {
            let size = number.format_to_buf(&mut [0; 40]).len();
            *numbers = numbers.checked_sub(size)?;
            Some(size)
        }
        RuntimeValue::Null | RuntimeValue::Bool(_) | RuntimeValue::String(_) => {
            value.canonical_byte_len().ok()
        }
    }
}

pub fn charge_projection(
    remaining: &mut u64,
    columns: &[(String, CoreType, LabelSet)],
    rows: &[(&RuntimeObject, LabelSet)],
    clearance: &LabelSet,
    catalog: Option<&LabelCatalog>,
) -> Option<()> {
    let mut keys = Vec::new();
    for (name, _, label) in columns {
        if label_flows_to_in_catalog(catalog, label, clearance) {
            let normalized = nfc(name);
            let key_size = quoted(&normalized)?.checked_add(1)?;
            keys.push((normalized, name, key_size));
        }
    }
    keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (row, _) in rows {
        let mut size = 2_usize;
        let mut numbers = MAX_DOCUMENT_NUMBER_BYTES;
        let mut previous = None;
        for (normalized, name, key_bytes) in &keys {
            let Some(value) = row.get(*name) else {
                continue;
            };
            if previous == Some(normalized) {
                return None;
            }
            size = size
                .checked_add(usize::from(previous.is_some()))?
                .checked_add(*key_bytes)?
                .checked_add(width(value, 1, &mut numbers)?)?;
            previous = Some(normalized);
        }
        *remaining = remaining.checked_sub(u64::try_from(size).ok()?)?;
    }
    Some(())
}
