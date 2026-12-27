use std::collections::BTreeMap;

use datafusion::arrow::datatypes::{Decimal128Type, validate_decimal_precision_and_scale};
use datafusion::arrow::error::ArrowError;
use norn_core::EvalScratch;
use norn_ir::entity_v2::object::PropertyId;
use norn_ir::v2::label::LabelSet;
use norn_ir::v2::ty::CoreType;
use norn_ir::v2::view::ViewIrV2;
use norn_ir::{RuntimeObject, RuntimeValue};

use super::{
    Cell, DECIMAL_PRECISION, Prepared, Row, ViewError, decimal_of, ifc::Access, mismatch,
    stored_decimal, text_cell, unwrap_option,
};
use crate::snapshot_bus::{BusError, label_flows_to_in_catalog, label_join};

#[derive(Debug, PartialEq, Eq)]
pub struct JsonViewRows {
    pub version: u64,
    pub label: LabelSet,
    pub rows: Vec<serde_json::Map<String, serde_json::Value>>,
}

impl JsonViewRows {
    pub(super) fn new(
        view: &ViewIrV2,
        version: u64,
        label: LabelSet,
        rows: Vec<Vec<Cell>>,
    ) -> Result<Self, ViewError> {
        if view.select.is_empty() {
            let error = ArrowError::InvalidArgumentError(
                "must either specify a row count or at least one column".into(),
            );
            return Err(mismatch(&view.view_id, &error.to_string()));
        }
        for column in &view.select {
            let kind = Kind::of(&column.name, &column.ty)?
                .ok_or_else(|| mismatch(&column.name, "a type views do not return yet"))?;
            kind.validate_scale()
                .map_err(|error| mismatch(&column.name, &error.to_string()))?;
        }
        let rows = rows
            .into_iter()
            .map(|row| {
                view.select
                    .iter()
                    .zip(row)
                    .map(|(column, cell)| Ok((column.name.clone(), cell.into_json(&column.name)?)))
                    .collect::<Result<_, ViewError>>()
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            version,
            label,
            rows,
        })
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Bool,
    Int,
    Decimal(u8),
    Text,
    Date,
    Instant,
    Sentinel,
}

impl Kind {
    fn of(name: &str, ty: &CoreType) -> Result<Option<Self>, ViewError> {
        let (ty, _) = unwrap_option(ty);
        Ok(Some(match ty {
            CoreType::Bool => Self::Bool,
            CoreType::Int(_) => Self::Int,
            CoreType::Decimal(_) | CoreType::Quantity(_) => {
                let scale = decimal_of(ty).map_or(0, |decimal| decimal.scale);
                i8::try_from(scale).map_err(|_big| mismatch(name, "scale"))?;
                Self::Decimal(scale)
            }
            CoreType::Text { .. } | CoreType::Enum { .. } | CoreType::Currency => Self::Text,
            CoreType::Date => Self::Date,
            CoreType::Instant => Self::Instant,
            CoreType::Duration
            | CoreType::Option { .. }
            | CoreType::List { .. }
            | CoreType::Record { .. }
            | CoreType::JsonExt => return Ok(None),
        }))
    }

    fn validate_scale(self) -> Result<(), ArrowError> {
        if let Self::Decimal(scale) = self {
            validate_decimal_precision_and_scale::<Decimal128Type>(
                DECIMAL_PRECISION,
                i8::try_from(scale).unwrap_or(i8::MAX),
            )?;
        }
        Ok(())
    }

    fn validate(
        self,
        name: &str,
        rows: &[(&RuntimeObject, LabelSet)],
    ) -> Result<Option<BusError>, ViewError> {
        let wrong = || mismatch(name, "a stored value of another type");
        let mut overflow = None;
        let precision_limit = 10_u128.checked_pow(u32::from(DECIMAL_PRECISION));
        for value in rows.iter().filter_map(|(row, _)| row.get(name)) {
            if matches!(value, RuntimeValue::Null) {
                continue;
            }
            match self {
                Self::Decimal(scale) => {
                    let v = stored_decimal(value, scale).ok_or_else(wrong)?;
                    if precision_limit.is_none_or(|bound| v.unsigned_abs() >= bound)
                        && overflow.is_none()
                    {
                        overflow = Some(BusError::Arrow(format!(
                            "decimal value {v} exceeds precision {DECIMAL_PRECISION}"
                        )));
                    }
                }
                Self::Bool => {
                    value.as_bool().ok_or_else(wrong)?;
                }
                Self::Int => {
                    value.as_i64().ok_or_else(wrong)?;
                }
                Self::Text | Self::Date | Self::Instant => {
                    value.as_str().ok_or_else(wrong)?;
                }
                Self::Sentinel => {}
            }
        }
        Ok(overflow.or_else(|| {
            self.validate_scale()
                .err()
                .map(|error| BusError::Arrow(error.to_string()))
        }))
    }

    fn load(self, name: &str, source: &RuntimeObject, slot: &mut Cell) -> Result<(), ViewError> {
        let value = source.get(name).unwrap_or(&RuntimeValue::Null);
        if matches!(value, RuntimeValue::Null) && !matches!(self, Self::Sentinel) {
            *slot = Cell::Null;
            return Ok(());
        }
        let wrong = || mismatch(name, "a stored value of another type");
        *slot = match self {
            Self::Sentinel => Cell::Bool(true),
            Self::Bool => Cell::Bool(value.as_bool().ok_or_else(wrong)?),
            Self::Int => Cell::Int(value.as_i64().ok_or_else(wrong)?),
            Self::Decimal(scale) => {
                Cell::Dec(stored_decimal(value, scale).ok_or_else(wrong)?, scale)
            }
            Self::Text => {
                let text = value.as_str().ok_or_else(wrong)?;
                if let Cell::Text(buffer) = slot {
                    text.clone_into(buffer);
                    return Ok(());
                }
                Cell::Text(text.to_owned())
            }
            Self::Date => text_cell(name, value.as_str().ok_or_else(wrong)?, Some("date"))?,
            Self::Instant => text_cell(name, value.as_str().ok_or_else(wrong)?, Some("instant"))?,
        };
        Ok(())
    }
}

pub struct RuntimePage<'a> {
    table: String,
    columns: BTreeMap<PropertyId, (Kind, LabelSet)>,
    rows: Vec<(&'a RuntimeObject, LabelSet)>,
}

impl<'a> RuntimePage<'a> {
    pub fn new(
        table: &str,
        columns: Vec<(String, CoreType, LabelSet)>,
        rows: Vec<(&'a RuntimeObject, LabelSet)>,
    ) -> Result<Self, ViewError> {
        let mut schema = BTreeMap::new();
        let mut publish_error = None;
        for (name, ty, label) in columns {
            let Some(kind) = Kind::of(&name, &ty)? else {
                continue;
            };
            let invalid = kind.validate(&name, &rows)?;
            let property = PropertyId(name);
            if publish_error.is_none() {
                publish_error = if schema.contains_key(&property) {
                    Some(BusError::DuplicateColumn {
                        table: table.into(),
                        column: property.as_str().into(),
                    })
                } else {
                    invalid
                };
            }
            schema.insert(property, (kind, label));
        }
        if let Some(error) = publish_error {
            return Err(error.into());
        }
        if schema.is_empty() {
            schema.insert(
                PropertyId("__norn_row".into()),
                (Kind::Sentinel, LabelSet::default()),
            );
        }
        Ok(Self {
            table: table.into(),
            columns: schema,
            rows,
        })
    }

    fn visible(&self, access: &Access<'_>, clearance: &LabelSet) -> (usize, LabelSet) {
        self.rows
            .iter()
            .filter(|(_, label)| label_flows_to_in_catalog(access.catalog, label, clearance))
            .fold(
                (0_usize, LabelSet::default()),
                |(count, joined), (_, label)| (count.saturating_add(1), label_join(&joined, label)),
            )
    }

    fn authorize(
        &self,
        plan: &Prepared<'_>,
        access: &Access<'_>,
    ) -> Result<(LabelSet, LabelSet), ViewError> {
        if plan.view.from.0 != self.table {
            return Err(BusError::UnknownTable(plan.view.from.0.clone()).into());
        }
        let mut first = None;
        let mut columns = LabelSet::default();
        for property in &plan.properties {
            let (_, label) = self
                .columns
                .get(property)
                .ok_or_else(|| BusError::UnknownColumn {
                    table: self.table.clone(),
                    column: property.as_str().into(),
                })?;
            if label_flows_to_in_catalog(access.catalog, label, access.clearance) {
                columns = label_join(&columns, label);
            } else {
                first.get_or_insert(property);
            }
        }
        let Some(first) = first else {
            return Ok((access.clearance.clone(), columns));
        };
        let combined = access.combined(first)?;
        let mut labels = BTreeMap::new();
        for property in &plan.properties {
            let (_, label) = self
                .columns
                .get(property)
                .ok_or_else(|| ViewError::Withheld(property.clone()))?;
            if !label_flows_to_in_catalog(access.catalog, label, &combined) {
                return Err(ViewError::Withheld(property.clone()));
            }
            labels.insert(property.clone(), label.clone());
        }
        let (count, _) = self.visible(access, access.clearance);
        let (expanded, rows) = self.visible(access, &combined);
        if count != expanded || !label_flows_to_in_catalog(access.catalog, &rows, access.clearance)
        {
            return Err(ViewError::Withheld(first.clone()));
        }
        let label = access.declassified_label(plan, &labels, rows, first)?;
        Ok((combined, label))
    }

    pub(super) fn visit(
        &self,
        plan: &Prepared<'_>,
        access: &Access<'_>,
        mut accept: impl FnMut(&Row),
    ) -> Result<LabelSet, ViewError> {
        let (clearance, mut label) = self.authorize(plan, access)?;
        let mut row = Row::new();
        let mut early = Vec::new();
        let mut late = Vec::new();
        for property in &plan.properties {
            let (kind, _) = self
                .columns
                .get(property)
                .ok_or_else(|| ViewError::Withheld(property.clone()))?;
            row.insert(property.clone(), Cell::Null);
            if matches!(kind, Kind::Date | Kind::Instant)
                || plan.filter.as_ref().is_some_and(|filter| {
                    filter.paths.iter().any(|path| path.property == *property)
                })
            {
                early.push((property, *kind));
            } else {
                late.push((property, *kind));
            }
        }
        let mut scratch = EvalScratch::new();
        let constant = plan.properties.is_empty();
        let keep = !constant || plan.keep(&row, &mut scratch)?;
        for (source, marking) in &self.rows {
            if !label_flows_to_in_catalog(access.catalog, marking, &clearance) {
                continue;
            }
            label = label_join(&label, marking);
            load(&early, source, &mut row)?;
            if !keep || (!constant && !plan.keep(&row, &mut scratch)?) {
                continue;
            }
            load(&late, source, &mut row)?;
            accept(&row);
        }
        Ok(label)
    }
}

fn load(
    columns: &[(&PropertyId, Kind)],
    source: &RuntimeObject,
    row: &mut Row,
) -> Result<(), ViewError> {
    for &(property, kind) in columns {
        let slot = row
            .get_mut(property)
            .ok_or_else(|| ViewError::Withheld(property.clone()))?;
        kind.load(property.as_str(), source, slot)?;
    }
    Ok(())
}
