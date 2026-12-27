use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use datafusion::arrow::array::{
    Array, ArrayRef, BooleanArray, Decimal128Array, Int32Array, Int64Array, StringArray,
    UInt64Array,
};
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::common::Column as DfColumn;
use datafusion::execution::runtime_env::RuntimeEnv;
use datafusion::logical_expr::{Expr, lit};
use datafusion::prelude::{DataFrame, ParquetReadOptions, SessionConfig, SessionContext};
use futures::StreamExt as _;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, Encoding, ZstdLevel};
use parquet::file::metadata::SortingColumn;
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::schema::types::ColumnPath;

use super::catalog::{self, Catalog, CatalogState, Edge, Segment};
use super::values::{Cell, Dec, STORAGE_DIGITS};
use super::{EXHAUSTED, Engine, Outcome, STALE, UNSUPPORTED, df, engine_error, refusal};
use crate::arrow_conv::TypedArray;
use crate::shared_runtime::{self, MemoryAdmission, MemoryLease};
use norn_cell::analytics::{
    Column, ColumnKind, EngineRefusal, FrontierRequest, FrontierResponse, MirrorRow, SyncRequest,
    TableSchema,
};

const ROW_GROUP_ROWS: usize = 122_880;
const ROW_GROUP_BYTES: usize = 64 << 20;
pub(super) const MAX_BATCH_BYTES: usize = 1 << 30;
const SCAN_DEADLINE: Duration = Duration::from_secs(300);
const COMPACT_AFTER: usize = 8;
const MAX_VERIFIED_ENTRIES: usize = 4_096;

#[derive(Default)]
pub(super) struct Verified {
    keys: BTreeSet<Arc<(PathBuf, String)>>,
    order: VecDeque<Arc<(PathBuf, String)>>,
}

impl Verified {
    fn insert(&mut self, key: (PathBuf, String)) {
        if self.keys.contains(&key) {
            return;
        }
        if self.keys.len() >= MAX_VERIFIED_ENTRIES
            && let Some(oldest) = self.order.pop_front()
        {
            self.keys.remove(&oldest);
        }
        let key = Arc::new(key);
        self.keys.insert(Arc::clone(&key));
        self.order.push_back(key);
    }
}

pub(super) struct Tenant {
    pub dir: PathBuf,
    pub catalog: Catalog,
    pub runtime: Arc<RuntimeEnv>,
    pub verified: Mutex<Verified>,
}

impl Tenant {
    pub(super) fn objects(&self) -> PathBuf {
        self.dir.join("objects")
    }
    pub(super) fn staging(&self) -> PathBuf {
        self.dir.join("staging")
    }
    pub(super) fn verify(&self, path: &Path, sha256: &str) -> Outcome<()> {
        let key = (path.to_path_buf(), sha256.to_owned());
        let verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        if verified.keys.contains(&key) {
            return Ok(());
        }
        drop(verified);
        catalog::verify_object(path, sha256)?;
        let mut verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        verified.insert(key);
        Ok(())
    }
    pub(super) fn forget_verified(&self, path: &Path) {
        let mut verified = self.verified.lock().unwrap_or_else(PoisonError::into_inner);
        verified.keys.retain(|key| key.0 != path);
        verified.order.retain(|key| key.0 != path);
    }
}

pub(super) fn col(name: &str) -> Expr {
    Expr::Column(DfColumn::new_unqualified(name))
}

pub(super) fn context(tenant: &Tenant, threads: usize) -> SessionContext {
    let mut cfg = SessionConfig::new()
        .with_target_partitions(threads.max(1))
        .with_batch_size(1024)
        .with_information_schema(false);
    cfg.options_mut().execution.parquet.schema_force_view_types = false;
    cfg.options_mut().execution.parquet.skip_metadata = true;
    cfg.options_mut().execution.parquet.pushdown_filters = true;
    cfg.options_mut().execution.parquet.reorder_filters = true;
    cfg.options_mut().execution.parquet.enable_page_index = true;
    cfg.options_mut().execution.parquet.bloom_filter_on_read = true;
    shared_runtime::build_context(Arc::clone(&tenant.runtime), cfg)
}

pub(super) async fn read_parquet(ctx: &SessionContext, files: &[PathBuf]) -> Outcome<DataFrame> {
    let names: Vec<String> = files
        .iter()
        .map(|f| f.to_string_lossy().into_owned())
        .collect();
    df(ctx.read_parquet(names, ParquetReadOptions::default()).await)
}

pub(super) fn run<F, T>(work: F) -> Outcome<T>
where
    F: std::future::Future<Output = Outcome<T>> + Send + 'static,
    T: Send + 'static,
{
    let started = std::time::Instant::now();
    let res = shared_runtime::block_on_static(super::cancellation::interruptible(work))
        .map_err(engine_error)?;
    if started.elapsed() >= SCAN_DEADLINE {
        return Err(refusal(EXHAUSTED, "a scan ran past its deadline"));
    }
    res
}

struct LeasedBatches {
    batches: Vec<RecordBatch>,
    _lease: MemoryLease,
}

async fn visit_batches(
    frame: DataFrame,
    mut visit: impl FnMut(RecordBatch) -> Outcome<()>,
) -> Outcome<()> {
    let started = std::time::Instant::now();
    let mut stream = df(frame.execute_stream().await)?;
    while let Some(rec) = stream.next().await {
        if started.elapsed() >= SCAN_DEADLINE {
            return Err(refusal(EXHAUSTED, "a scan ran past its deadline"));
        }
        visit(df(rec)?)?;
    }
    Ok(())
}

async fn scan_parquet(frame: DataFrame, admission: &MemoryAdmission) -> Outcome<LeasedBatches> {
    let lease = admission.lease("materialized parquet");
    let mut batches = Vec::new();
    visit_batches(frame, |rec| {
        df(lease.try_grow(rec.get_array_memory_size()))?;
        batches.push(rec);
        Ok(())
    })
    .await?;
    Ok(LeasedBatches {
        batches,
        _lease: lease,
    })
}

pub(super) async fn scan_parquet_fold(
    frame: DataFrame,
    admission: &MemoryAdmission,
    mut visit: impl FnMut(&RecordBatch) -> Outcome<()>,
) -> Outcome<()> {
    let lease = admission.lease("streaming parquet");
    visit_batches(frame, |rec| {
        df(lease.try_grow(rec.get_array_memory_size()))?;
        visit(&rec)?;
        drop(rec);
        lease.free();
        Ok(())
    })
    .await
}

struct ParquetScan {
    ctx: SessionContext,
    files: Vec<PathBuf>,
}

impl ParquetScan {
    fn new(engine: &Engine, tenant: &Tenant, files: &[PathBuf]) -> Outcome<Self> {
        let files = files
            .iter()
            .map(|f| catalog::confined(f, &tenant.dir))
            .collect::<Outcome<_>>()?;
        let ctx = context(
            tenant,
            usize::try_from(engine.settings.threads).unwrap_or(1),
        );
        Ok(Self { ctx, files })
    }

    async fn frame(self, filter: Option<Expr>, columns: Option<Vec<String>>) -> Outcome<DataFrame> {
        let mut frame = read_parquet(&self.ctx, &self.files).await?;
        if let Some(pred) = filter {
            frame = df(frame.filter(pred))?;
        }
        if let Some(cols) = columns {
            frame = df(frame.select(cols.iter().map(|c| col(c)).collect::<Vec<Expr>>()))?;
        }
        Ok(frame)
    }
}

pub(super) fn scan_files<T: Send + 'static>(
    engine: &Engine,
    tenant: &Tenant,
    files: &[PathBuf],
    filter: Option<Expr>,
    columns: Option<Vec<String>>,
    mut state: T,
    mut visit: impl FnMut(&mut T, &RecordBatch) -> Outcome<()> + Send + 'static,
) -> Outcome<T> {
    if files.is_empty() {
        return Ok(state);
    }
    let scan = ParquetScan::new(engine, tenant, files)?;
    let admission = engine.admission.clone();
    run(async move {
        let frame = scan.frame(filter, columns).await?;
        scan_parquet_fold(frame, &admission, |rec| visit(&mut state, rec)).await?;
        Ok(state)
    })
}

pub(super) fn column_fields(column: &Column) -> Vec<Field> {
    let dt = match column.kind {
        ColumnKind::Integer => DataType::Int64,
        ColumnKind::Decimal { scale } => {
            DataType::Decimal128(38, i8::try_from(scale).unwrap_or(i8::MAX))
        }
        ColumnKind::Boolean => DataType::Boolean,
        ColumnKind::Text | ColumnKind::Timestamp | ColumnKind::Date | ColumnKind::Opaque => {
            DataType::Utf8
        }
    };
    let mut fields = vec![Field::new(&column.id, dt, true)];
    if matches!(column.kind, ColumnKind::Timestamp | ColumnKind::Date) {
        fields.push(Field::new(
            format!("{}:t", column.id),
            DataType::Int64,
            true,
        ));
        fields.push(Field::new(
            format!("{}:n", column.id),
            DataType::Int32,
            true,
        ));
    }
    fields
}

pub(super) fn storage_schema(mut fields: Vec<Field>, table: &TableSchema) -> SchemaRef {
    fields.extend(table.columns.iter().flat_map(column_fields));
    Arc::new(Schema::new(fields))
}

pub(super) fn column_arrays(column: &Column, cells: &[&Cell]) -> Outcome<Vec<ArrayRef>> {
    match column.kind {
        ColumnKind::Integer => {
            let vals = cells
                .iter()
                .map(|c| match c {
                    Cell::Dec(v) => v
                        .rescale(0)
                        .and_then(|d| i64::try_from(d.m).ok())
                        .map(Some)
                        .ok_or_else(|| engine_error("integer out of i64 range")),
                    Cell::Null => Ok(None),
                    Cell::Text(_) | Cell::Bool(_) | Cell::Instant { .. } => {
                        Err(engine_error("wrong column cell kind"))
                    }
                })
                .collect::<Outcome<Vec<_>>>()?;
            Ok(vec![Arc::new(Int64Array::from(vals))])
        }
        ColumnKind::Decimal { scale } => {
            let vals = cells
                .iter()
                .map(|c| match c {
                    Cell::Dec(v) => v
                        .rescale(scale)
                        .map(|d| Some(d.m))
                        .ok_or_else(|| engine_error("decimal off scale")),
                    Cell::Null => Ok(None),
                    Cell::Text(_) | Cell::Bool(_) | Cell::Instant { .. } => {
                        Err(engine_error("wrong column cell kind"))
                    }
                })
                .collect::<Outcome<Vec<_>>>()?;
            let arr = Decimal128Array::from(vals)
                .with_precision_and_scale(38, i8::try_from(scale).unwrap_or(i8::MAX))
                .map_err(|e| engine_error(e.to_string()))?;
            Ok(vec![Arc::new(arr)])
        }
        ColumnKind::Boolean => Ok(vec![Arc::new(BooleanArray::from(
            cells
                .iter()
                .map(|c| match c {
                    Cell::Bool(b) => Some(*b),
                    Cell::Null | Cell::Text(_) | Cell::Dec(_) | Cell::Instant { .. } => None,
                })
                .collect::<Vec<_>>(),
        ))]),
        ColumnKind::Text | ColumnKind::Opaque | ColumnKind::Timestamp | ColumnKind::Date => {
            let mut out: Vec<ArrayRef> = vec![Arc::new(StringArray::from(
                cells.iter().map(|c| c.text()).collect::<Vec<_>>(),
            ))];
            if matches!(column.kind, ColumnKind::Timestamp | ColumnKind::Date) {
                let keys: Vec<Option<(i64, i32)>> = cells.iter().map(|c| c.instant()).collect();
                out.push(Arc::new(Int64Array::from(
                    keys.iter().map(|k| k.map(|(t, _)| t)).collect::<Vec<_>>(),
                )));
                out.push(Arc::new(Int32Array::from(
                    keys.iter().map(|k| k.map(|(_, n)| n)).collect::<Vec<_>>(),
                )));
            }
            Ok(out)
        }
    }
}

pub(super) fn extend_table_arrays<R>(
    arrays: &mut Vec<ArrayRef>,
    table: &TableSchema,
    rows: &[R],
    cells_of: impl Fn(&R) -> &[Cell],
) -> Outcome<()> {
    for (idx, col_meta) in table.columns.iter().enumerate() {
        let cells: Vec<&Cell> = rows
            .iter()
            .map(|r| cells_of(r).get(idx).unwrap_or(&Cell::Null))
            .collect();
        arrays.extend(column_arrays(col_meta, &cells)?);
    }
    Ok(())
}

pub(super) fn batch(schema: &SchemaRef, arrays: Vec<ArrayRef>) -> Outcome<RecordBatch> {
    RecordBatch::try_new(Arc::clone(schema), arrays).map_err(|e| engine_error(e.to_string()))
}

pub(super) struct Sink {
    writer: ArrowWriter<File>,
    rows: u64,
}

impl Sink {
    pub(super) fn create(path: &Path, schema: &SchemaRef) -> Outcome<Self> {
        let level = ZstdLevel::try_new(3).unwrap_or_default();
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(level))
            .set_statistics_enabled(EnabledStatistics::Page)
            .set_max_row_group_row_count(Some(ROW_GROUP_ROWS))
            .set_max_row_group_bytes(Some(ROW_GROUP_BYTES))
            .build();
        let writer =
            ArrowWriter::try_new(catalog::create_new(path)?, Arc::clone(schema), Some(props))
                .map_err(|e| engine_error(e.to_string()))?;
        Ok(Self { writer, rows: 0 })
    }

    pub(super) fn segment(
        path: &Path,
        schema: &SchemaRef,
        table: &TableSchema,
        compacted: bool,
    ) -> Outcome<Self> {
        let level = ZstdLevel::try_new(if compacted { 6 } else { 3 }).unwrap_or_default();
        let mut builder = WriterProperties::builder()
            .set_compression(Compression::ZSTD(level))
            .set_statistics_enabled(EnabledStatistics::Page)
            .set_max_row_group_row_count(Some(ROW_GROUP_ROWS))
            .set_max_row_group_bytes(Some(ROW_GROUP_BYTES))
            .set_sorting_columns(Some(vec![
                SortingColumn {
                    column_idx: 2,
                    descending: false,
                    nulls_first: false,
                },
                SortingColumn {
                    column_idx: 3,
                    descending: false,
                    nulls_first: false,
                },
                SortingColumn {
                    column_idx: 1,
                    descending: false,
                    nulls_first: false,
                },
            ]))
            .set_column_bloom_filter_enabled(ColumnPath::from(":id"), true)
            .set_column_bloom_filter_fpp(ColumnPath::from(":id"), 0.01)
            .set_column_bloom_filter_enabled(ColumnPath::from(":scope"), true)
            .set_column_bloom_filter_fpp(ColumnPath::from(":scope"), 0.01);
        for delta_col in [":seg", ":ord", ":v", ":from"] {
            let col_path = ColumnPath::from(delta_col);
            builder = builder
                .set_column_dictionary_enabled(col_path.clone(), false)
                .set_column_encoding(col_path, Encoding::DELTA_BINARY_PACKED);
        }
        for col_meta in &table.columns {
            if col_meta.kind == ColumnKind::Integer {
                let col_path = ColumnPath::from(col_meta.id.as_str());
                builder = builder
                    .set_column_dictionary_enabled(col_path.clone(), false)
                    .set_column_encoding(col_path, Encoding::DELTA_BINARY_PACKED);
            }
        }
        for dict_col in [":scope", ":type", ":model"] {
            builder = builder.set_column_dictionary_enabled(ColumnPath::from(dict_col), true);
        }
        let writer = ArrowWriter::try_new(
            catalog::create_new(path)?,
            Arc::clone(schema),
            Some(builder.build()),
        )
        .map_err(|e| engine_error(e.to_string()))?;
        Ok(Self { writer, rows: 0 })
    }

    pub(super) fn write(&mut self, record: &RecordBatch) -> Outcome<()> {
        self.rows = self
            .rows
            .saturating_add(u64::try_from(record.num_rows()).unwrap_or(u64::MAX));
        self.writer
            .write(record)
            .map_err(|e| engine_error(e.to_string()))
    }

    pub(super) fn finish(self) -> Outcome<u64> {
        self.writer
            .into_inner()
            .map_err(|e| engine_error(e.to_string()))?
            .sync_all()
            .map_err(|e| engine_error(e.to_string()))?;
        Ok(self.rows)
    }
}

pub(super) fn named<'b>(rec: &'b RecordBatch, name: &str) -> Outcome<&'b ArrayRef> {
    rec.column_by_name(name)
        .ok_or_else(|| engine_error(format!("a stored file has no column {name}")))
}

#[expect(
    clippy::too_many_lines,
    reason = "handles Int64 and legacy Decimal128(38,0) integer read compatibility alongside all ColumnKinds"
)]
pub(super) fn column_cells(rec: &RecordBatch, column: &Column) -> Outcome<Vec<Cell>> {
    let (arr, rows) = (named(rec, &column.id)?, rec.num_rows());
    let bad = || EngineRefusal {
        code: STALE.to_owned(),
        detail: format!("{} is not stored as its kind", column.id),
    };
    let is_text = |dt: &DataType| {
        matches!(
            dt,
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View
        )
    };
    match column.kind {
        ColumnKind::Integer => {
            if let Some(vals) = arr.as_any().downcast_ref::<Int64Array>() {
                Ok((0..rows)
                    .map(|r| {
                        if vals.is_null(r) {
                            Cell::Null
                        } else {
                            Cell::Dec(Dec {
                                m: i128::from(vals.value(r)),
                                s: 0,
                            })
                        }
                    })
                    .collect())
            } else if let Some(vals) = arr.as_any().downcast_ref::<Decimal128Array>() {
                let scale = u32::try_from(vals.scale()).map_err(|_e| bad())?;
                if scale != 0 || vals.precision() > u8::try_from(STORAGE_DIGITS).unwrap_or(u8::MAX)
                {
                    return Err(bad());
                }
                Ok((0..rows)
                    .map(|r| {
                        if vals.is_null(r) {
                            Cell::Null
                        } else {
                            Cell::Dec(Dec {
                                m: vals.value(r),
                                s: 0,
                            })
                        }
                    })
                    .collect())
            } else {
                Err(bad())
            }
        }
        ColumnKind::Decimal { .. } => {
            let vals = arr
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(bad)?;
            let scale = u32::try_from(vals.scale()).map_err(|_e| bad())?;
            if vals.precision() > u8::try_from(STORAGE_DIGITS).unwrap_or(u8::MAX) {
                return Err(bad());
            }
            Ok((0..rows)
                .map(|r| {
                    if vals.is_null(r) {
                        Cell::Null
                    } else {
                        Cell::Dec(Dec {
                            m: vals.value(r),
                            s: scale,
                        })
                    }
                })
                .collect())
        }
        ColumnKind::Boolean if arr.data_type() != &DataType::Boolean => Err(bad()),
        ColumnKind::Text | ColumnKind::Opaque | ColumnKind::Timestamp | ColumnKind::Date
            if !is_text(arr.data_type()) =>
        {
            Err(bad())
        }
        ColumnKind::Boolean => {
            let vals = arr
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(bad)?;
            Ok((0..rows)
                .map(|r| {
                    if vals.is_null(r) {
                        Cell::Null
                    } else {
                        Cell::Bool(vals.value(r))
                    }
                })
                .collect())
        }
        ColumnKind::Text | ColumnKind::Opaque => {
            let typed = TypedArray::from_array(arr.as_ref()).ok_or_else(bad)?;
            Ok((0..rows)
                .map(|r| {
                    typed
                        .str_value(r)
                        .map_or(Cell::Null, |s| Cell::Text(s.to_owned()))
                })
                .collect())
        }
        ColumnKind::Timestamp | ColumnKind::Date => {
            let (ts, ns) = (
                named(rec, &format!("{}:t", column.id))?,
                named(rec, &format!("{}:n", column.id))?,
            );
            let typed_text = TypedArray::from_array(arr.as_ref()).ok_or_else(bad)?;
            let ts_arr = ts.as_any().downcast_ref::<Int64Array>().ok_or_else(bad)?;
            let ns_arr = ns.as_any().downcast_ref::<Int32Array>().ok_or_else(bad)?;
            Ok((0..rows)
                .map(|r| {
                    let Some(text) = typed_text.str_value(r) else {
                        return Cell::Null;
                    };
                    if !ts_arr.is_null(r) && !ns_arr.is_null(r) {
                        Cell::Instant {
                            text: text.to_owned(),
                            t: ts_arr.value(r),
                            n: ns_arr.value(r),
                        }
                    } else {
                        Cell::Text(text.to_owned())
                    }
                })
                .collect())
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Version {
    pub id: String,
    pub kind: String,
    pub v: u64,
    pub from: u64,
    pub to: Option<u64>,
    pub scope: String,
    pub bad: bool,
    pub model: String,
    pub cells: Vec<Cell>,
}

impl Version {
    pub(super) fn retained_bytes<'a>(rows: impl IntoIterator<Item = &'a Self>) -> usize {
        rows.into_iter()
            .map(Self::heap_bytes)
            .fold(0, usize::saturating_add)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let bytes = std::mem::size_of::<Self>()
            .saturating_add(self.id.capacity())
            .saturating_add(self.kind.capacity())
            .saturating_add(self.model.capacity())
            .saturating_add(self.scope.capacity());
        self.cells.iter().fold(bytes, |n, cell| {
            n.saturating_add(super::ingest::cell_heap_bytes(cell))
        })
    }

    pub(super) fn current_at(&self, frontier: u64) -> bool {
        self.from <= frontier && self.to.is_none_or(|to| to > frontier)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Need {
    Current(u64),
    History(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SegKind {
    Staged,
    Tombstone,
    Resolved,
}

struct SegRow {
    ord: u64,
    kind: SegKind,
    version: Version,
}

pub(super) fn parse_schema(text: Option<String>) -> Outcome<TableSchema> {
    serde_json::from_str(&text.ok_or_else(|| refusal(UNSUPPORTED, "no such table"))?)
        .map_err(|e| engine_error(e.to_string()))
}

pub(super) fn schema_of(tenant: &Tenant, key: &str) -> Outcome<TableSchema> {
    parse_schema(tenant.catalog.meta(key))
}

pub(super) fn frontier(tenant: &mut Tenant, req: &FrontierRequest) -> Outcome<FrontierResponse> {
    let links = req.links.join("\n");
    let stale = tenant.catalog.meta("links").unwrap_or_default() != links
        || tenant.catalog.meta("model_pin").as_deref() != Some(req.model_pin.as_str())
        || req.tables.iter().any(|t| {
            tenant.catalog.meta(&format!("pin:{}", t.name)).as_deref() != Some(t.pin.as_str())
        });
    if stale {
        tenant.catalog.write(|tx| {
            catalog::clear_mirror(tx);
            for t in &req.tables {
                let json = serde_json::to_string(t).map_err(|e| engine_error(e.to_string()))?;
                catalog::set(tx, &format!("pin:{}", t.name), &t.pin)?;
                catalog::set(tx, &format!("schema:{}", t.name), &json)?;
            }
            catalog::set(tx, "links", &links)?;
            catalog::set(tx, "model_pin", &req.model_pin)
        })?;
        let objects = tenant.objects();
        tenant.catalog.read(|s| catalog::sweep(s, &objects))?;
        *tenant
            .verified
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Verified::default();
    }
    Ok(FrontierResponse {
        frontier: tenant
            .catalog
            .meta(&format!("frontier:{}", req.world))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
    })
}

pub(super) fn segment_schema(table: &TableSchema) -> SchemaRef {
    let (u, t, b) = (
        |n: &str| Field::new(n, DataType::UInt64, false),
        |n: &str| Field::new(n, DataType::Utf8, false),
        |n: &str| Field::new(n, DataType::Boolean, false),
    );
    storage_schema(
        vec![
            u(":seg"),
            u(":ord"),
            t(":id"),
            u(":v"),
            u(":from"),
            Field::new(":to", DataType::UInt64, true),
            b(":resolved"),
            t(":scope"),
            t(":type"),
            b(":bad"),
            b(":tomb"),
            t(":model"),
        ],
        table,
    )
}

fn write_segment(
    tenant: &Tenant,
    table: &TableSchema,
    seq: u64,
    mut rows: Vec<SegRow>,
    name: &str,
    compacted: bool,
) -> Outcome<PathBuf> {
    rows.sort_by(|a, b| {
        (a.version.id.as_bytes(), a.version.v, a.ord).cmp(&(
            b.version.id.as_bytes(),
            b.version.v,
            b.ord,
        ))
    });
    let schema = segment_schema(table);
    let txts = |f: fn(&SegRow) -> &str| -> ArrayRef {
        Arc::new(StringArray::from_iter_values(rows.iter().map(f)))
    };
    let u64s = |f: fn(&SegRow) -> u64| -> ArrayRef {
        Arc::new(UInt64Array::from_iter_values(rows.iter().map(f)))
    };
    let bools = |f: fn(&SegRow) -> bool| -> ArrayRef {
        Arc::new(BooleanArray::from(rows.iter().map(f).collect::<Vec<_>>()))
    };
    let mut arrays: Vec<ArrayRef> = vec![
        Arc::new(UInt64Array::from(vec![seq; rows.len()])),
        u64s(|r| r.ord),
        txts(|r| r.version.id.as_str()),
        u64s(|r| r.version.v),
        u64s(|r| r.version.from),
        Arc::new(UInt64Array::from(
            rows.iter().map(|r| r.version.to).collect::<Vec<_>>(),
        )),
        bools(|r| r.kind == SegKind::Resolved),
        txts(|r| r.version.scope.as_str()),
        txts(|r| r.version.kind.as_str()),
        bools(|r| r.version.bad),
        bools(|r| r.kind == SegKind::Tombstone),
        txts(|r| r.version.model.as_str()),
    ];
    extend_table_arrays(&mut arrays, table, &rows, |r| &r.version.cells)?;
    let path = tenant.staging().join(name);
    let _stale = std::fs::remove_file(&path);
    let mut sink = Sink::segment(&path, &schema, table, compacted)?;
    sink.write(&batch(&schema, arrays)?)?;
    let _rows = sink.finish()?;
    Ok(path)
}

fn check_batch(state: &CatalogState, req: &SyncRequest) -> Outcome<()> {
    let cur = catalog::frontier(state, &req.world);
    if cur != req.after || req.through < req.after {
        return Err(refusal(
            "analytics.frontier_moved",
            format!("the mirror is at {cur}"),
        ));
    }
    let same = state.meta.get("model_pin").map(String::as_str) == Some(req.model_pin.as_str())
        && req
            .rows
            .iter()
            .all(|r| req.schema_pins.contains_key(&r.table))
        && req.schema_pins.iter().all(|(t, p)| {
            state.meta.get(&format!("pin:{t}")).map(String::as_str) == Some(p.as_str())
        });
    if !same {
        return Err(refusal(STALE, "the batch is of another mirror generation"));
    }
    let known = state.meta.get("links").map_or("", String::as_str);
    for edge in &req.links {
        if !known.split('\n').any(|n| n == edge.table) {
            return Err(refusal(
                UNSUPPORTED,
                format!("no link table {}", edge.table),
            ));
        }
        if edge.commit_seq <= req.after {
            return Err(refusal(
                "analytics.frontier_moved",
                "an edge outside the batch",
            ));
        }
    }
    Ok(())
}

fn to_seg_rows(table: &TableSchema, rows: &[&MirrorRow]) -> Outcome<Vec<SegRow>> {
    rows.iter()
        .enumerate()
        .map(|(ord, r)| {
            let cells = match &r.values {
                None => vec![Cell::Null; table.columns.len()],
                Some(vs) if vs.len() == table.columns.len() => table
                    .columns
                    .iter()
                    .zip(vs)
                    .map(|(c, v)| Cell::of_value(c.kind, v))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(engine_error)?,
                Some(_) => return Err(engine_error("values do not match the table")),
            };
            Ok(SegRow {
                ord: u64::try_from(ord).unwrap_or(u64::MAX),
                kind: if r.values.is_none() {
                    SegKind::Tombstone
                } else {
                    SegKind::Staged
                },
                version: Version {
                    id: r.id.clone(),
                    kind: r.object_type.clone(),
                    v: r.version,
                    from: r.commit_seq,
                    to: None,
                    scope: r.scope.clone(),
                    bad: r.bad,
                    model: r.model.clone(),
                    cells,
                },
            })
        })
        .collect()
}

pub(super) fn sync(
    engine: &Engine,
    tenant: &mut Tenant,
    req: &SyncRequest,
) -> Outcome<FrontierResponse> {
    tenant.catalog.read(|s| check_batch(s, req))?;
    let mut by_table: BTreeMap<&str, Vec<&MirrorRow>> = BTreeMap::new();
    for row in &req.rows {
        if row.commit_seq <= req.after || row.commit_seq > req.through {
            return Err(refusal(
                "analytics.frontier_moved",
                "a row outside the batch",
            ));
        }
        by_table.entry(row.table.as_str()).or_default().push(row);
    }
    let mut installed = Vec::new();
    for (name, rows) in &by_table {
        let table = schema_of(tenant, &format!("schema:{name}"))?;
        let seq = tenant
            .catalog
            .segments(name, &req.world)
            .last()
            .map_or(1, |s| s.seq.saturating_add(1));
        let staged = write_segment(
            tenant,
            &table,
            seq,
            to_seg_rows(&table, rows)?,
            &format!("segment-{seq}.parquet"),
            false,
        )?;
        let (path, sha256, _) = catalog::install(&staged, &tenant.objects())?;
        installed.push(((*name).to_owned(), Segment { seq, path, sha256 }));
    }
    let key = format!("frontier:{}", req.world);
    let published = tenant.catalog.write(|tx| {
        check_batch(tx.state, req)?;
        for (table, seg) in &installed {
            let next = catalog::segments_of(tx.state, table, &req.world)
                .last()
                .map_or(1, |s| s.seq.saturating_add(1));
            if next != seg.seq {
                return Err(refusal("analytics.frontier_moved", "the mirror moved"));
            }
            catalog::add_segment(tx, table, &req.world, seg)?;
        }
        for e in &req.links {
            tx.state
                .edges
                .entry(e.table.clone())
                .or_default()
                .entry(req.world.clone())
                .or_default()
                .entry(e.source.clone())
                .or_default()
                .insert(
                    e.target.clone(),
                    Edge {
                        source: e.source.clone(),
                        target: e.target.clone(),
                        live: e.live,
                        commit: e.commit_seq,
                    },
                );
        }
        catalog::set(tx, &key, &req.through.to_string())
    });
    if let Err(err) = published {
        for (_, seg) in &installed {
            remove_unnamed(tenant, &seg.path);
        }
        return Err(err);
    }
    for name in by_table.keys() {
        compact_if_needed(engine, tenant, name, &req.world);
    }
    Ok(FrontierResponse {
        frontier: req.through,
    })
}

fn select_compaction_slice(segs: &[Segment], budget_bytes: u64) -> Option<usize> {
    if segs.len() <= COMPACT_AFTER {
        return None;
    }
    let sizes: Vec<u64> = segs
        .iter()
        .map(|s| std::fs::metadata(&s.path).map_or(0, |m| m.len()))
        .collect();
    let total: u64 = sizes.iter().copied().fold(0_u64, u64::saturating_add);
    if total <= budget_bytes {
        return Some(0);
    }
    let mut acc = 0_u64;
    let mut start = segs.len();
    for (idx, &sz) in sizes.iter().enumerate().rev() {
        let next = acc.saturating_add(sz);
        if next > budget_bytes && start < segs.len() {
            break;
        }
        acc = next;
        start = idx;
    }
    (segs.len().saturating_sub(start) >= 2).then_some(start)
}

fn compact_rows(
    engine: &Engine,
    tenant: &Tenant,
    table: &TableSchema,
    segs: &[Segment],
    preserve_leading_tombstones: bool,
) -> Outcome<Vec<SegRow>> {
    for s in segs {
        tenant.verify(&s.path, &s.sha256)?;
    }
    let files: Vec<PathBuf> = segs.iter().map(|s| s.path.clone()).collect();
    let mut staged = Vec::new();
    if !files.is_empty() {
        let scan = ParquetScan::new(engine, tenant, &files)?;
        let admission = engine.admission.clone();
        let input = run(async move {
            let frame = scan.frame(None, None).await?;
            scan_parquet(frame, &admission).await
        })?;
        for rec in &input.batches {
            staged.extend(read_rows(rec, table)?);
        }
    }
    staged.sort_by(|(as_, a), (bs, b)| {
        (as_, a.version.id.as_bytes(), a.version.v, a.ord).cmp(&(
            bs,
            b.version.id.as_bytes(),
            b.version.v,
            b.ord,
        ))
    });
    let mut kept: Vec<SegRow> = Vec::new();
    let mut open: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut start = 0_usize;
    while let Some((first_seg, first)) = staged.get(start) {
        let end = staged
            .iter()
            .skip(start)
            .position(|(s, r)| s != first_seg || r.version.id != first.version.id)
            .map_or(staged.len(), |o| start.saturating_add(o));
        let group = staged.get(start..end).unwrap_or_default();
        if let (Some(idx), Some(from)) = (
            open.remove(&first.version.id),
            group.iter().map(|(_, r)| r.version.from).min(),
        ) && let Some(seg_row) = kept.get_mut(idx)
        {
            seg_row.version.to = Some(from);
        }
        let is_first_group_for_id = seen_ids.insert(first.version.id.clone());
        for (off, (_, row)) in group.iter().enumerate() {
            if row.kind == SegKind::Tombstone {
                if preserve_leading_tombstones && is_first_group_for_id && off == 0 {
                    kept.push(SegRow {
                        ord: u64::try_from(kept.len()).unwrap_or(u64::MAX),
                        kind: SegKind::Tombstone,
                        version: row.version.clone(),
                    });
                }
                continue;
            }
            let mut ver = row.version.clone();
            if row.kind == SegKind::Staged {
                ver.to = group
                    .get(off.saturating_add(1))
                    .map(|(_, n)| n.version.from);
            }
            if ver.to.is_none() {
                open.insert(ver.id.clone(), kept.len());
            }
            kept.push(SegRow {
                ord: u64::try_from(kept.len()).unwrap_or(u64::MAX),
                kind: SegKind::Resolved,
                version: ver,
            });
        }
        start = end;
    }
    Ok(kept)
}

fn compact_if_needed(engine: &Engine, tenant: &mut Tenant, name: &str, world: &str) {
    let segs = tenant.catalog.segments(name, world);
    let budget = u64::try_from(engine.memory / 4)
        .unwrap_or(u64::MAX)
        .max(1 << 20);
    let Some(start) = select_compaction_slice(&segs, budget) else {
        return;
    };
    let slice = segs.get(start..).unwrap_or_default();
    let Some(last_seq) = slice.last().map(|s| s.seq) else {
        return;
    };
    let Ok(schema) = schema_of(tenant, &format!("schema:{name}")) else {
        return;
    };
    let Ok(res) = compact_rows(engine, tenant, &schema, slice, start > 0) else {
        return;
    };
    let Ok(staged) = write_segment(
        tenant,
        &schema,
        last_seq,
        res,
        &format!("compact-{last_seq}.parquet"),
        true,
    ) else {
        return;
    };
    let Ok((path, sha256, _)) = catalog::install(&staged, &tenant.objects()) else {
        return;
    };
    let rep = Segment {
        seq: last_seq,
        path,
        sha256,
    };
    let preserved_prefix: Vec<Segment> = segs.get(..start).unwrap_or_default().to_vec();
    let committed = tenant.catalog.write(|tx| {
        if catalog::segments_of(tx.state, name, world) != segs {
            return Err(refusal("analytics.frontier_moved", "changed"));
        }
        if let Some(w) = tx.state.segments.get_mut(name) {
            w.remove(world);
        }
        for kept_seg in &preserved_prefix {
            catalog::add_segment(tx, name, world, kept_seg)?;
        }
        catalog::add_segment(tx, name, world, &rep)
    });
    if committed.is_ok() {
        for s in slice.iter().filter(|s| s.path != rep.path) {
            tenant.forget_verified(&s.path);
            remove_unnamed(tenant, &s.path);
        }
    } else {
        remove_unnamed(tenant, &rep.path);
    }
}

pub(super) fn versions(
    engine: &Engine,
    tenant: &Tenant,
    table: &TableSchema,
    segs: &[Segment],
    need: Need,
) -> Outcome<(Vec<Version>, MemoryLease)> {
    for s in segs {
        tenant.verify(&s.path, &s.sha256)?;
    }
    let files: Vec<PathBuf> = segs.iter().map(|s| s.path.clone()).collect();
    let unres = col(":resolved").eq(lit(false));
    let pred = match need {
        Need::History(f) => unres.or(col(":from").lt_eq(lit(f))),
        Need::Current(f) => unres.or(col(":from")
            .lt_eq(lit(f))
            .and(col(":to").is_null().or(col(":to").gt(lit(f))))),
    };
    let table = table.clone();
    let (mut staged, retained) = scan_files(
        engine,
        tenant,
        &files,
        Some(pred),
        None,
        (Vec::new(), engine.admission.lease("mirror rows")),
        move |(staged, retained), rec| {
            let rows = read_rows(rec, &table)?;
            let bytes = Version::retained_bytes(rows.iter().map(|(_, row)| &row.version));
            df(retained.try_grow(bytes))?;
            staged.extend(rows);
            Ok(())
        },
    )?;
    staged.sort_by(|(as_, a), (bs, b)| {
        (as_, a.version.id.as_bytes(), a.version.v, a.ord).cmp(&(
            bs,
            b.version.id.as_bytes(),
            b.version.v,
            b.ord,
        ))
    });
    let mut kept = Vec::<Version>::new();
    let mut open = BTreeMap::<String, usize>::new();
    let mut rows = staged.into_iter().peekable();
    while let Some((_, first)) = rows.peek() {
        let previous = open.remove(&first.version.id);
        let mut from = first.version.from;
        while let Some((segment, row)) = rows.next() {
            let mut ver = row.version;
            from = from.min(ver.from);
            let next = rows
                .peek()
                .filter(|(s, r)| *s == segment && r.version.id == ver.id)
                .map(|(_, r)| r.version.from);
            if row.kind != SegKind::Tombstone {
                if row.kind == SegKind::Staged {
                    ver.to = next;
                }
                if ver.to.is_none() {
                    open.insert(ver.id.clone(), kept.len());
                }
                kept.push(ver);
            }
            if next.is_none() {
                break;
            }
        }
        if let Some(ver) = previous.and_then(|idx| kept.get_mut(idx)) {
            ver.to = Some(from);
        }
    }
    kept.retain(|v| match need {
        Need::History(f) => v.from <= f,
        Need::Current(f) => v.current_at(f),
    });
    kept.shrink_to_fit();
    df(retained.try_resize(Version::retained_bytes(&kept)))?;
    Ok((kept, retained))
}

fn read_rows(rec: &RecordBatch, table: &TableSchema) -> Outcome<Vec<(u64, SegRow)>> {
    let miss = || engine_error("a segment row is incomplete");
    let downcast_u64 = |name: &str| -> Outcome<TypedArray<'_>> {
        TypedArray::from_array(named(rec, name)?.as_ref()).ok_or_else(miss)
    };
    let downcast_str = |name: &str| -> Outcome<TypedArray<'_>> {
        TypedArray::from_array(named(rec, name)?.as_ref()).ok_or_else(miss)
    };
    let downcast_bool = |name: &str| -> Outcome<&BooleanArray> {
        named(rec, name)?
            .as_any()
            .downcast_ref::<BooleanArray>()
            .ok_or_else(miss)
    };
    let (seg, ord, ver, from, to) = (
        downcast_u64(":seg")?,
        downcast_u64(":ord")?,
        downcast_u64(":v")?,
        downcast_u64(":from")?,
        downcast_u64(":to")?,
    );
    let (id, kind, scope, model) = (
        downcast_str(":id")?,
        downcast_str(":type")?,
        downcast_str(":scope")?,
        downcast_str(":model")?,
    );
    let (resolved, bad, tomb) = (
        downcast_bool(":resolved")?,
        downcast_bool(":bad")?,
        downcast_bool(":tomb")?,
    );
    let cols = table
        .columns
        .iter()
        .map(|c| column_cells(rec, c))
        .collect::<Outcome<Vec<_>>>()?;
    let read_bool = |a: &BooleanArray, r: usize| -> Outcome<bool> {
        (!a.is_null(r)).then(|| a.value(r)).ok_or_else(miss)
    };
    (0..rec.num_rows())
        .map(|r| {
            let u = |a: TypedArray<'_>| a.u64_value(r).ok_or_else(miss);
            let s = |a: TypedArray<'_>| a.str_value(r).map(str::to_owned).ok_or_else(miss);
            Ok((
                u(seg)?,
                SegRow {
                    ord: u(ord)?,
                    kind: match (read_bool(tomb, r)?, read_bool(resolved, r)?) {
                        (true, true | false) => SegKind::Tombstone,
                        (false, true) => SegKind::Resolved,
                        (false, false) => SegKind::Staged,
                    },
                    version: Version {
                        id: s(id)?,
                        kind: s(kind)?,
                        v: u(ver)?,
                        from: u(from)?,
                        to: to.u64_value(r),
                        scope: s(scope)?,
                        bad: read_bool(bad, r)?,
                        model: s(model)?,
                        cells: cols
                            .iter()
                            .map(|c| c.get(r).cloned().unwrap_or(Cell::Null))
                            .collect(),
                    },
                },
            ))
        })
        .collect()
}

fn remove_unnamed(tenant: &Tenant, path: &Path) {
    if !tenant
        .catalog
        .read(|s| Ok(catalog::named(s, path)))
        .unwrap_or(true)
    {
        let _rm = std::fs::remove_file(path);
    }
}

pub(super) fn edges(tenant: &Tenant, link: &str, world: &str) -> Vec<Edge> {
    tenant.catalog.edges(link, world)
}

#[cfg(test)]
mod tests {
    use super::{MAX_VERIFIED_ENTRIES, PathBuf, Verified};

    #[test]
    fn verification_cache_evicts_only_the_oldest_unique_entry() {
        let mut verified = Verified::default();
        let key = |n: usize| (PathBuf::from(n.to_string()), "digest".to_owned());
        for n in 0..MAX_VERIFIED_ENTRIES {
            verified.insert(key(n));
        }
        verified.insert(key(1));
        verified.insert(key(MAX_VERIFIED_ENTRIES));
        assert_eq!(verified.keys.len(), MAX_VERIFIED_ENTRIES);
        assert_eq!(verified.order.len(), MAX_VERIFIED_ENTRIES);
        assert!(!verified.keys.contains(&key(0)));
        assert!(verified.keys.contains(&key(1)));
        assert!(verified.keys.contains(&key(MAX_VERIFIED_ENTRIES)));
    }
}

#[cfg(all(test, feature = "native"))]
mod scan_tests {
    use super::{
        Arc, DataFrame, EXHAUSTED, Engine, ParquetScan, RecordBatch, Sink, UInt64Array, col,
        engine_error, lit, run, scan_parquet, scan_parquet_fold,
    };
    use crate::datafusion::{Cancellation, Settings, TenantId};
    use datafusion::arrow::array::ArrayRef;

    type TestResult<T = ()> = Result<T, String>;

    fn fixture() -> TestResult<(tempfile::TempDir, Engine, DataFrame)> {
        let root = tempfile::tempdir().map_err(|err| err.to_string())?;
        let engine = Engine::new(Settings {
            root: root.path().to_owned(),
            memory_limit: "1MiB".to_owned(),
            threads: 1,
        })
        .map_err(|err| err.to_string())?;
        let tenant = TenantId::try_from("a".repeat(64))?;
        let frame = engine
            .with(&tenant, |t| {
                assert!(Arc::ptr_eq(
                    &t.runtime.memory_pool,
                    &engine.admission.pool()
                ));
                let file = t.objects().join("rows.parquet");
                let values: ArrayRef = Arc::new(UInt64Array::from_iter_values(0..4096));
                let batch = RecordBatch::try_from_iter([("id", values)])
                    .map_err(|err| engine_error(err.to_string()))?;
                let mut sink = Sink::create(&file, &batch.schema())?;
                sink.write(&batch)?;
                assert_eq!(sink.finish()?, 4096);
                let scan = ParquetScan::new(&engine, t, &[file])?;
                run(scan.frame(
                    Some(col("id").gt_eq(lit(7_u64))),
                    Some(vec!["id".to_owned()]),
                ))
            })
            .map_err(|err| format!("{err:?}"))?;
        Ok((root, engine, frame))
    }

    fn ids(batch: &RecordBatch) -> TestResult<&[u64]> {
        Ok(batch
            .column(0)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .ok_or_else(|| "expected u64 id column".to_owned())?
            .values())
    }

    #[tokio::test]
    async fn nested_runtime_scans_reuse_the_worker_pool() -> TestResult {
        let (_root, engine, _frame) = fixture()?;
        let tenant = TenantId::try_from("a".repeat(64))?;
        let rows = engine
            .with(&tenant, |t| {
                super::scan_files(
                    &engine,
                    t,
                    &[t.objects().join("rows.parquet")],
                    None,
                    None,
                    0_usize,
                    |count, rec| {
                        assert!(
                            std::thread::current()
                                .name()
                                .is_some_and(|name| name.starts_with("norn-olap-rt-"))
                        );
                        *count = count.saturating_add(rec.num_rows());
                        Ok(())
                    },
                )
            })
            .map_err(|err| format!("{err:?}"))?;
        assert_eq!(rows, 4096);
        assert_eq!(engine.admission.pool().reserved(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn parquet_fold_matches_materialized_rows_with_one_batch_of_headroom() -> TestResult {
        let (_root, engine, frame) = fixture()?;
        let admission = &engine.admission;
        let pool = admission.pool();
        let materialized = scan_parquet(frame.clone(), admission)
            .await
            .map_err(|err| format!("{err:?}"))?;
        assert!(materialized.batches.len() > 1);
        let sizes = materialized
            .batches
            .iter()
            .map(RecordBatch::get_array_memory_size);
        let peak = sizes
            .clone()
            .max()
            .ok_or_else(|| "missing batch peak".to_owned())?;
        let total: usize = sizes.sum();
        assert_eq!(pool.reserved(), total);
        let mut expected = Vec::new();
        for batch in &materialized.batches {
            expected.extend_from_slice(ids(batch)?);
        }
        assert_eq!(expected, (7..4096).collect::<Vec<u64>>());
        drop(materialized);
        assert_eq!(pool.reserved(), 0);

        let pad = admission.lease("other work");
        pad.try_grow(engine.memory.saturating_sub(peak))
            .map_err(|err| err.to_string())?;
        assert!(
            matches!(scan_parquet(frame.clone(), admission).await, Err(err) if err.code == EXHAUSTED)
        );
        assert_eq!(pool.reserved(), pad.size());
        let mut actual = Vec::new();
        scan_parquet_fold(frame, admission, |rec| {
            assert_eq!(
                pool.reserved().saturating_sub(pad.size()),
                rec.get_array_memory_size()
            );
            let slice = ids(rec).map_err(engine_error)?;
            actual.extend_from_slice(slice);
            Ok(())
        })
        .await
        .map_err(|err| format!("{err:?}"))?;
        assert_eq!(actual, expected);
        drop(pad);
        assert_eq!(pool.reserved(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn visitor_error_and_cancellation_release_charged_batches() -> TestResult {
        let (_root, engine, frame) = fixture()?;
        let admission = &engine.admission;
        let pool = admission.pool();
        let failed = scan_parquet_fold(frame.clone(), admission, |_rec| {
            assert!(pool.reserved() > 0);
            Err(engine_error("visitor stopped"))
        })
        .await;
        assert!(matches!(failed, Err(err) if err.detail == "visitor stopped"));
        assert_eq!(pool.reserved(), 0);

        let signal = Cancellation::default();
        let trigger = signal.clone();
        let cancelled = signal.run(|| {
            run(async move {
                let batches = scan_parquet(frame, &engine.admission).await?;
                assert!(engine.admission.pool().reserved() > 0);
                trigger.cancel();
                std::future::pending::<()>().await;
                Ok(batches)
            })
        });
        assert!(matches!(cancelled, Err(err) if err.code == "analytics.busy"));
        assert_eq!(pool.reserved(), 0);
        Ok(())
    }
}
