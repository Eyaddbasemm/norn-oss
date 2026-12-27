use std::collections::BTreeMap;
use std::sync::Arc;

use datafusion::arrow::datatypes::{DataType, Decimal128Type, DecimalType, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::execution::memory_pool::MemoryReservation;
use datafusion::object_store::ObjectStore;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use serde::{Deserialize, Serialize};

use crate::arrow_conv::TypedArray;

use super::RemoteLakeError;
use super::executor::{
    AsOfQuerySpec, FormatAdapter, RemoteLakeExecutor, RemoteQueryBudget, SharedBudget, ranked_sql,
    validate_sql_ident, validate_sql_predicate_clause,
};
use super::manifest::{
    ExpectedManifestPin, RemoteClearance, RemoteLakeManifest, RemoteSegment, RemoteVersionColumns,
};
use super::verified_store::{RemoteIoSnapshot, VerifiedRangeCache};

const PARTITION_TABLE_NAME: &str = "__norn_part";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DecomposableAgg {
    Count,
    SumInt64 { column: String },
    MinInt64 { column: String },
    MaxInt64 { column: String },
    SumDecimal128 { column: String, scale: i8 },
    MinDecimal128 { column: String, scale: i8 },
    MaxDecimal128 { column: String, scale: i8 },
}

impl DecomposableAgg {
    fn target(&self) -> Option<(&str, Option<i8>)> {
        match self {
            Self::Count => None,
            Self::SumInt64 { column } | Self::MinInt64 { column } | Self::MaxInt64 { column } => {
                Some((column, None))
            }
            Self::SumDecimal128 { column, scale }
            | Self::MinDecimal128 { column, scale }
            | Self::MaxDecimal128 { column, scale } => Some((column, Some(*scale))),
        }
    }

    const fn identity_value(&self) -> AggValue {
        match self {
            Self::Count => AggValue::Count { value: 0 },
            Self::SumInt64 { .. } => AggValue::SumInt64 { value: None },
            Self::MinInt64 { .. } => AggValue::MinInt64 { value: None },
            Self::MaxInt64 { .. } => AggValue::MaxInt64 { value: None },
            Self::SumDecimal128 { scale, .. } => AggValue::SumDecimal128 {
                value: None,
                scale: *scale,
            },
            Self::MinDecimal128 { scale, .. } => AggValue::MinDecimal128 {
                value: None,
                scale: *scale,
            },
            Self::MaxDecimal128 { scale, .. } => AggValue::MaxDecimal128 {
                value: None,
                scale: *scale,
            },
        }
    }

    fn row_value(&self, array: TypedArray<'_>, row: usize) -> Result<AggValue, RemoteLakeError> {
        let invalid = || RemoteLakeError::FanOut("aggregate column type mismatch".to_owned());
        let integer = || {
            let TypedArray::Int64(_) = array else {
                return Err(invalid());
            };
            Ok(array.i64_value(row))
        };
        let decimal = |scale| {
            let TypedArray::Decimal128(values) = array else {
                return Err(invalid());
            };
            if values.scale() != scale {
                return Err(invalid());
            }
            Ok((!array.is_null(row)).then(|| values.value(row)))
        };
        Ok(match self {
            Self::Count => AggValue::Count { value: 1 },
            Self::SumInt64 { .. } => AggValue::SumInt64 { value: integer()? },
            Self::MinInt64 { .. } => AggValue::MinInt64 { value: integer()? },
            Self::MaxInt64 { .. } => AggValue::MaxInt64 { value: integer()? },
            Self::SumDecimal128 { scale, .. } => AggValue::SumDecimal128 {
                value: decimal(*scale)?,
                scale: *scale,
            },
            Self::MinDecimal128 { scale, .. } => AggValue::MinDecimal128 {
                value: decimal(*scale)?,
                scale: *scale,
            },
            Self::MaxDecimal128 { scale, .. } => AggValue::MaxDecimal128 {
                value: decimal(*scale)?,
                scale: *scale,
            },
        })
    }

    fn matches_value(&self, value: AggValue) -> bool {
        self.identity_value().combine(value).is_ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FanOutAggQuery {
    pub agg: DecomposableAgg,
    pub group_by: Option<String>,
    pub filter_sql: Option<String>,
}

impl FanOutAggQuery {
    #[must_use]
    pub const fn new(agg: DecomposableAgg) -> Self {
        Self {
            agg,
            group_by: None,
            filter_sql: None,
        }
    }

    #[must_use]
    pub fn with_group_by(mut self, column: impl Into<String>) -> Self {
        self.group_by = Some(column.into());
        self
    }

    #[must_use]
    pub fn with_filter_sql(mut self, predicate: impl Into<String>) -> Self {
        self.filter_sql = Some(predicate.into());
        self
    }

    fn validate_schema(
        &self,
        schema: &Schema,
        version: &RemoteVersionColumns,
    ) -> Result<(), RemoteLakeError> {
        let field = |name: &str| {
            schema
                .field_with_name(name)
                .map_err(|err| RemoteLakeError::FanOut(err.to_string()))
        };
        let id = field(&version.object_id)?;
        let seq = field(&version.commit_seq)?;
        if !matches!(
            id.data_type(),
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
        ) || seq.data_type() != &DataType::UInt64
            || seq.is_nullable()
            || field(&version.tombstone)?.data_type() != &DataType::Boolean
        {
            return Err(RemoteLakeError::FanOut(
                "invalid version columns".to_owned(),
            ));
        }
        if let Some((name, scale)) = self.agg.target() {
            let ty = field(name)?.data_type();
            let valid = match scale {
                None => ty == &DataType::Int64,
                Some(expected) => {
                    matches!(ty, DataType::Decimal128(_, actual) if *actual == expected)
                }
            };
            if !valid {
                return Err(RemoteLakeError::FanOut(format!(
                    "incompatible aggregate column `{name}`: {ty}"
                )));
            }
        }
        Ok(())
    }

    fn build_sql(&self, manifest: &RemoteLakeManifest) -> Result<String, RemoteLakeError> {
        let version = &manifest.version_columns;
        validate_sql_ident("tombstone_column", &version.tombstone)?;
        let value = match self.agg.target() {
            Some((name, _)) => {
                validate_sql_ident("column", name)?;
                format!("\"{name}\"")
            }
            None => "1".to_owned(),
        };
        let group = match &self.group_by {
            Some(name) => {
                validate_sql_ident("group_by", name)?;
                format!(", CAST(\"{name}\" AS VARCHAR) AS __grp")
            }
            None => String::new(),
        };
        let predicate = self
            .filter_sql
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .unwrap_or("true");
        validate_sql_predicate_clause("filter_sql", predicate)?;
        let projection = format!(
            "\"{}\" AS __id, __norn_tie, CASE WHEN COALESCE(\"{}\", false) THEN false ELSE ({predicate}) END AS __live, {value} AS __agg{group}",
            version.object_id, version.tombstone
        );
        let spec = AsOfQuerySpec {
            table_name: PARTITION_TABLE_NAME.to_owned(),
            object_id_column: version.object_id.clone(),
            commit_seq_column: version.commit_seq.clone(),
            tombstone_column: None,
            tie_breaker_column: None,
            select_sql: projection,
            where_sql: None,
            group_by_sql: None,
            order_by_sql: None,
        };
        ranked_sql(&spec, manifest.snapshot.frontier_commit_seq, true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AggValue {
    Count {
        value: u64,
    },
    SumInt64 {
        value: Option<i64>,
    },
    MinInt64 {
        value: Option<i64>,
    },
    MaxInt64 {
        value: Option<i64>,
    },
    SumDecimal128 {
        #[serde(with = "decimal_wire")]
        value: Option<i128>,
        scale: i8,
    },
    MinDecimal128 {
        #[serde(with = "decimal_wire")]
        value: Option<i128>,
        scale: i8,
    },
    MaxDecimal128 {
        #[serde(with = "decimal_wire")]
        value: Option<i128>,
        scale: i8,
    },
}

mod decimal_wire {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: impl std::borrow::Borrow<Option<i128>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .borrow()
            .as_ref()
            .map(ToString::to_string)
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<i128>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| value.parse::<i128>().map_err(serde::de::Error::custom))
            .transpose()
    }
}

impl AggValue {
    fn combine(self, other: Self) -> Result<Self, RemoteLakeError> {
        match (self, other) {
            (Self::Count { value: a }, Self::Count { value: b }) => {
                let sum = a.checked_add(b).ok_or_else(|| {
                    RemoteLakeError::FanOut("`COUNT` overflow while merging partials".to_owned())
                })?;
                Ok(Self::Count { value: sum })
            }
            (Self::SumInt64 { value: a }, Self::SumInt64 { value: b }) => Ok(Self::SumInt64 {
                value: combine_values(a, b, i64::checked_add)?,
            }),
            (Self::MinInt64 { value: a }, Self::MinInt64 { value: b }) => Ok(Self::MinInt64 {
                value: combine_values(a, b, |x, y| Some(x.min(y)))?,
            }),
            (Self::MaxInt64 { value: a }, Self::MaxInt64 { value: b }) => {
                Ok(Self::MaxInt64 { value: a.max(b) })
            }
            (
                Self::SumDecimal128 { value: a, scale },
                Self::SumDecimal128 {
                    value: b,
                    scale: other_scale,
                },
            ) if scale == other_scale => {
                let value = combine_values(a, b, i128::checked_add)?;
                if value.is_some_and(|sum| {
                    !Decimal128Type::is_valid_decimal_precision(sum, Decimal128Type::MAX_PRECISION)
                }) {
                    return Err(RemoteLakeError::FanOut(
                        "Decimal128 precision overflow".to_owned(),
                    ));
                }
                Ok(Self::SumDecimal128 { value, scale })
            }
            (
                Self::MinDecimal128 { value: a, scale },
                Self::MinDecimal128 {
                    value: b,
                    scale: other_scale,
                },
            ) if scale == other_scale => Ok(Self::MinDecimal128 {
                value: combine_values(a, b, |x, y| Some(x.min(y)))?,
                scale,
            }),
            (
                Self::MaxDecimal128 { value: a, scale },
                Self::MaxDecimal128 {
                    value: b,
                    scale: other_scale,
                },
            ) if scale == other_scale => Ok(Self::MaxDecimal128 {
                value: a.max(b),
                scale,
            }),
            (
                Self::Count { .. }
                | Self::SumInt64 { .. }
                | Self::MinInt64 { .. }
                | Self::MaxInt64 { .. }
                | Self::SumDecimal128 { .. }
                | Self::MinDecimal128 { .. }
                | Self::MaxDecimal128 { .. },
                _,
            ) => Err(RemoteLakeError::FanOut(
                "incompatible aggregate kinds or scales".to_owned(),
            )),
        }
    }
}

fn combine_values<T>(
    a: Option<T>,
    b: Option<T>,
    combine: impl FnOnce(T, T) -> Option<T>,
) -> Result<Option<T>, RemoteLakeError> {
    match (a, b) {
        (Some(x), Some(y)) => combine(x, y)
            .map(Some)
            .ok_or_else(|| RemoteLakeError::FanOut("aggregate overflow".to_owned())),
        (x, y) => Ok(x.or(y)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionTask<'a> {
    pub partition_id: u32,
    pub segments: &'a [RemoteSegment],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialAggregate {
    pub partition_id: u32,
    pub agg: DecomposableAgg,
    pub group_by: Option<String>,
    pub groups: BTreeMap<Option<String>, AggValue>,
    pub telemetry: RemoteIoSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedAggregate {
    pub agg: DecomposableAgg,
    pub group_by: Option<String>,
    pub groups: BTreeMap<Option<String>, AggValue>,
    pub merged_partitions: Vec<u32>,
    pub deduplicated_retries: u64,
    pub telemetry: RemoteIoSnapshot,
}

#[must_use]
pub fn partition_segments(
    segments: &[RemoteSegment],
    max_partitions: u32,
) -> Vec<PartitionTask<'_>> {
    if segments.is_empty() {
        return Vec::new();
    }
    let count = usize::try_from(max_partitions.max(1))
        .unwrap_or(1)
        .min(segments.len());
    let base = segments.len().checked_div(count).unwrap_or(1);
    let remainder = segments.len().checked_rem(count).unwrap_or(0);
    let mut tasks = Vec::with_capacity(count);
    let mut offset = 0_usize;
    for idx in 0..count {
        let extra = usize::from(idx < remainder);
        let size = base.saturating_add(extra);
        let end = offset.saturating_add(size).min(segments.len());
        let slice = segments.get(offset..end).unwrap_or_default();
        tasks.push(PartitionTask {
            partition_id: u32::try_from(idx).unwrap_or(u32::MAX),
            segments: slice,
        });
        offset = end;
    }
    tasks
}

pub(super) fn merge_partials(
    partials: &[PartialAggregate],
) -> Result<MergedAggregate, RemoteLakeError> {
    let Some(first) = partials.first() else {
        return Err(RemoteLakeError::FanOut(
            "cannot merge empty partial aggregates".to_owned(),
        ));
    };
    let mut unique: BTreeMap<u32, &PartialAggregate> = BTreeMap::new();
    let mut deduplicated_retries = 0_u64;
    for partial in partials {
        if partial.agg != first.agg || partial.group_by != first.group_by {
            return Err(RemoteLakeError::FanOut(format!(
                "partial partition {} does not match aggregate specification",
                partial.partition_id
            )));
        }
        for (group_key, value) in &partial.groups {
            if first.group_by.is_none() && group_key.is_some() {
                return Err(RemoteLakeError::FanOut(format!(
                    "ungrouped partial partition {} contains unexpected group key",
                    partial.partition_id
                )));
            }
            if !first.agg.matches_value(*value) {
                return Err(RemoteLakeError::FanOut(format!(
                    "partial partition {} contains incompatible aggregate value {value:?}",
                    partial.partition_id
                )));
            }
        }
        if let Some(existing) = unique.get(&partial.partition_id) {
            if existing.groups != partial.groups {
                return Err(RemoteLakeError::FanOut(format!(
                    "retried partition {} produced conflicting partial aggregate",
                    partial.partition_id
                )));
            }
            deduplicated_retries = deduplicated_retries.saturating_add(1);
        } else {
            unique.insert(partial.partition_id, partial);
        }
    }

    let mut merged_groups: BTreeMap<Option<String>, AggValue> = BTreeMap::new();
    let mut merged_partitions = Vec::with_capacity(unique.len());
    let mut telemetry = RemoteIoSnapshot::default();
    for (&partition_id, partial) in &unique {
        merged_partitions.push(partition_id);
        telemetry = telemetry.saturating_add(partial.telemetry);
        for (group_key, &value) in &partial.groups {
            if let Some(acc) = merged_groups.get_mut(group_key) {
                *acc = acc.combine(value)?;
            } else {
                merged_groups.insert(group_key.clone(), value);
            }
        }
    }
    if first.group_by.is_none() && merged_groups.is_empty() {
        merged_groups.insert(None, first.agg.identity_value());
    }
    Ok(MergedAggregate {
        agg: first.agg.clone(),
        group_by: first.group_by.clone(),
        groups: merged_groups,
        merged_partitions,
        deduplicated_retries,
        telemetry,
    })
}

#[derive(Debug)]
pub struct FanOutCoordinator {
    executor: RemoteLakeExecutor,
}

impl FanOutCoordinator {
    pub fn new(
        inner_store: Arc<dyn ObjectStore>,
        cache: Arc<VerifiedRangeCache>,
        budget: RemoteQueryBudget,
    ) -> Result<Self, RemoteLakeError> {
        Ok(Self {
            executor: RemoteLakeExecutor::new(inner_store, cache, budget)?,
        })
    }

    pub fn with_format_adapter(
        inner_store: Arc<dyn ObjectStore>,
        cache: Arc<VerifiedRangeCache>,
        budget: RemoteQueryBudget,
        format_adapter: Arc<dyn FormatAdapter>,
    ) -> Result<Self, RemoteLakeError> {
        Ok(Self {
            executor: RemoteLakeExecutor::with_format_adapter(
                inner_store,
                cache,
                budget,
                format_adapter,
            )?,
        })
    }

    pub async fn execute(
        &self,
        manifest: &RemoteLakeManifest,
        pin: &ExpectedManifestPin,
        clearance: &RemoteClearance,
        query: &FanOutAggQuery,
    ) -> Result<MergedAggregate, RemoteLakeError> {
        let shared = self.executor.open(manifest, pin, clearance)?;
        shared
            .run(Box::pin(async {
                let sql = query.build_sql(manifest)?;
                let tasks =
                    partition_segments(&manifest.segments, self.executor.budget().max_concurrency);
                let concurrency = tasks.len();
                let reservation = shared.reserve_groups();
                let mut workers = stream::iter(tasks)
                    .map(|task| {
                        Box::pin(run_partition(
                            &shared,
                            task,
                            query,
                            &manifest.version_columns,
                            &sql,
                            &reservation,
                        ))
                    })
                    .buffer_unordered(concurrency);
                let mut partials = Vec::with_capacity(concurrency);
                let mut ranges = Vec::with_capacity(concurrency);
                while let Some(output) = workers.try_next().await? {
                    if let Some(bounds) = output.bounds {
                        ranges.push(bounds);
                    }
                    partials.push(output.partial);
                }
                ranges.sort_unstable();
                if ranges
                    .windows(2)
                    .any(|pair| matches!(pair, [left, right] if left.1 >= right.0))
                {
                    return Err(RemoteLakeError::FanOut(
                        "overlapping object ID ranges".to_owned(),
                    ));
                }
                let mut merged = merge_partials(&partials)?;
                merged.telemetry = shared.telemetry();
                Ok(merged)
            }))
            .await
    }
}

struct PartitionOutput {
    partial: PartialAggregate,
    bounds: Option<(String, String)>,
}

async fn run_partition(
    shared: &SharedBudget<'_>,
    task: PartitionTask<'_>,
    query: &FanOutAggQuery,
    version: &RemoteVersionColumns,
    sql: &str,
    reservation: &MemoryReservation,
) -> Result<PartitionOutput, RemoteLakeError> {
    let (ctx, schema) = shared.table(task.segments, PARTITION_TABLE_NAME, 1).await?;
    query.validate_schema(&schema, version)?;
    let frame = ctx.sql(sql).await.map_err(|err| shared.error(&err))?;
    let mut batches = frame
        .execute_stream()
        .await
        .map_err(|err| shared.error(&err))?;
    let mut output = PartitionOutput {
        partial: PartialAggregate {
            partition_id: task.partition_id,
            agg: query.agg.clone(),
            group_by: query.group_by.clone(),
            groups: BTreeMap::new(),
            telemetry: RemoteIoSnapshot::default(),
        },
        bounds: None,
    };
    while let Some(batch) = batches.try_next().await.map_err(|err| shared.error(&err))? {
        output.accumulate(&batch, reservation)?;
    }
    Ok(output)
}

impl PartitionOutput {
    fn include_id(&mut self, id: &str) {
        match &mut self.bounds {
            None => self.bounds = Some((id.to_owned(), id.to_owned())),
            Some((low, high)) => {
                if id < low.as_str() {
                    id.clone_into(low);
                }
                if id > high.as_str() {
                    id.clone_into(high);
                }
            }
        }
    }

    fn accumulate(
        &mut self,
        batch: &RecordBatch,
        reservation: &MemoryReservation,
    ) -> Result<(), RemoteLakeError> {
        let column = |name: &str| {
            batch
                .column_by_name(name)
                .and_then(|array| TypedArray::from_array(array.as_ref()))
                .ok_or_else(|| {
                    RemoteLakeError::FanOut(format!("missing or unsupported `{name}` column"))
                })
        };
        let ids = column("__id")?;
        let ties = column("__norn_tie")?;
        let live = column("__live")?;
        if !matches!((ties, live), (TypedArray::Bool(_), TypedArray::Bool(_))) {
            return Err(RemoteLakeError::FanOut(
                "expected boolean visibility columns".to_owned(),
            ));
        }
        let values = column("__agg")?;
        let keys = self
            .partial
            .group_by
            .as_ref()
            .map(|_| column("__grp"))
            .transpose()?;
        for row in 0..batch.num_rows() {
            let id = ids
                .str_value(row)
                .ok_or_else(|| RemoteLakeError::FanOut("missing object ID".to_owned()))?;
            self.include_id(id);
            if ties.bool_value(row) != Some(false) {
                return Err(RemoteLakeError::FanOut(
                    "ambiguous latest version".to_owned(),
                ));
            }
            if live.bool_value(row) != Some(true) {
                continue;
            }
            let key = keys.and_then(|col| col.str_value(row)).map(str::to_owned);
            let value = self.partial.agg.row_value(values, row)?;
            if let Some(acc) = self.partial.groups.get_mut(&key) {
                *acc = acc.combine(value)?;
            } else {
                let bytes = size_of::<(Option<String>, AggValue)>()
                    .saturating_add(key.as_ref().map_or(0, String::len));
                reservation
                    .try_grow(bytes.saturating_mul(2))
                    .map_err(|err| RemoteLakeError::Query(err.to_string()))?;
                self.partial
                    .groups
                    .insert(key, self.partial.agg.identity_value().combine(value)?);
            }
        }
        Ok(())
    }
}
