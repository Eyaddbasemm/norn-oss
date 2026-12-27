use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use datafusion::execution::memory_pool::{
    GreedyMemoryPool, MemoryConsumer, MemoryPool, MemoryReservation,
};
use datafusion::object_store::path::Path as ObjectPath;
use datafusion::object_store::{
    Attributes, CopyOptions, Error as ObjectStoreError, GetOptions, GetRange, GetResult,
    GetResultPayload, ListResult, MultipartUpload, ObjectMeta, ObjectStore, PutMultipartOptions,
    PutOptions, PutPayload, PutResult, RenameOptions, Result as ObjectStoreResult,
};
use futures::future::BoxFuture;
use futures::stream::{BoxStream, StreamExt as _};
use serde::{Deserialize, Serialize};

use super::manifest::{ExpectedManifestPin, RemoteBlockIndex, RemoteClearance, RemoteLakeManifest};
use super::{RemoteLakeError, RemoteQueryBudget, sha256_hex};

pub(crate) type StoreBytes = <PutPayload as IntoIterator>::Item;

type Blocks = BTreeMap<u64, Arc<[u8]>>;
type CachedBlockScan = (Blocks, Vec<u64>);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteIoSnapshot {
    pub get_requests: u64,
    pub bytes_fetched: u64,
    pub bytes_from_cache: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_evictions: u64,
    pub corrupt_rejections: u64,
}

impl RemoteIoSnapshot {
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            get_requests: self.get_requests.saturating_add(other.get_requests),
            bytes_fetched: self.bytes_fetched.saturating_add(other.bytes_fetched),
            bytes_from_cache: self.bytes_from_cache.saturating_add(other.bytes_from_cache),
            cache_hits: self.cache_hits.saturating_add(other.cache_hits),
            cache_misses: self.cache_misses.saturating_add(other.cache_misses),
            cache_evictions: self.cache_evictions.saturating_add(other.cache_evictions),
            corrupt_rejections: self
                .corrupt_rejections
                .saturating_add(other.corrupt_rejections),
        }
    }
}

#[derive(Debug, Default)]
pub struct RemoteIoTelemetry {
    get_requests: AtomicU64,
    bytes_fetched: AtomicU64,
    bytes_from_cache: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    cache_evictions: AtomicU64,
    corrupt_rejections: AtomicU64,
}

impl RemoteIoTelemetry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            get_requests: AtomicU64::new(0),
            bytes_fetched: AtomicU64::new(0),
            bytes_from_cache: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            cache_evictions: AtomicU64::new(0),
            corrupt_rejections: AtomicU64::new(0),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> RemoteIoSnapshot {
        RemoteIoSnapshot {
            get_requests: self.get_requests.load(Ordering::Relaxed),
            bytes_fetched: self.bytes_fetched.load(Ordering::Relaxed),
            bytes_from_cache: self.bytes_from_cache.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            cache_evictions: self.cache_evictions.load(Ordering::Relaxed),
            corrupt_rejections: self.corrupt_rejections.load(Ordering::Relaxed),
        }
    }

    pub fn merge_snapshot(&self, delta: RemoteIoSnapshot) {
        self.get_requests
            .fetch_add(delta.get_requests, Ordering::Relaxed);
        self.bytes_fetched
            .fetch_add(delta.bytes_fetched, Ordering::Relaxed);
        self.bytes_from_cache
            .fetch_add(delta.bytes_from_cache, Ordering::Relaxed);
        self.cache_hits
            .fetch_add(delta.cache_hits, Ordering::Relaxed);
        self.cache_misses
            .fetch_add(delta.cache_misses, Ordering::Relaxed);
        self.cache_evictions
            .fetch_add(delta.cache_evictions, Ordering::Relaxed);
        self.corrupt_rejections
            .fetch_add(delta.corrupt_rejections, Ordering::Relaxed);
    }

    fn record_get_request(&self) {
        self.get_requests.fetch_add(1, Ordering::Relaxed);
    }

    fn record_cache_hit(&self, bytes: u64) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_from_cache.fetch_add(bytes, Ordering::Relaxed);
    }

    fn record_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    fn record_cache_evictions(&self, count: u64) {
        if count > 0 {
            self.cache_evictions.fetch_add(count, Ordering::Relaxed);
        }
    }

    fn record_corrupt_rejection(&self) {
        self.corrupt_rejections.fetch_add(1, Ordering::Relaxed);
    }

    fn try_reserve_fetch_bytes(&self, bytes: u64, limit: u64) -> Result<(), RemoteLakeError> {
        self.bytes_fetched
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                let next = current.checked_add(bytes)?;
                (next <= limit).then_some(next)
            })
            .map(|_prev| ())
            .map_err(|current| RemoteLakeError::IoBudgetExceeded {
                attempted_bytes: current.saturating_add(bytes),
                limit_bytes: limit,
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CacheKey {
    fingerprint: String,
    length: u64,
    expected_sha256: String,
}

#[derive(Debug)]
struct CacheEntry {
    data: Option<Arc<[u8]>>,
    size_bytes: u64,
    last_access: u64,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: BTreeMap<CacheKey, CacheEntry>,
    lru_order: BTreeMap<u64, CacheKey>,
    next_access: u64,
    total_bytes: u64,
}

#[derive(Debug, Clone)]
enum CacheBackend {
    InMemory,
    LocalDir(PathBuf),
}

#[derive(Debug)]
pub struct VerifiedRangeCache {
    max_bytes: u64,
    backend: CacheBackend,
    state: Mutex<CacheState>,
    disk_writer: Mutex<()>,
}

impl VerifiedRangeCache {
    #[must_use]
    pub fn new_in_memory(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            backend: CacheBackend::InMemory,
            disk_writer: Mutex::new(()),
            state: Mutex::new(CacheState::default()),
        }
    }

    pub fn new_local_dir(dir: PathBuf, max_bytes: u64) -> Result<Self, RemoteLakeError> {
        std::fs::create_dir_all(&dir)
            .map_err(|err| RemoteLakeError::CacheIo(format!("create cache dir: {err}")))?;
        Ok(Self {
            max_bytes,
            backend: CacheBackend::LocalDir(dir),
            disk_writer: Mutex::new(()),
            state: Mutex::new(CacheState::default()),
        })
    }

    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    #[must_use]
    pub fn cached_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes
    }

    #[must_use]
    pub fn entry_count(&self) -> u64 {
        let len = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len();
        u64::try_from(len).unwrap_or(u64::MAX)
    }

    fn get(&self, key: &CacheKey) -> Option<Arc<[u8]>> {
        let (data, access) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            touch_entry(&mut state, key);
            let entry = state.entries.get(key)?;
            (entry.data.as_ref().map(Arc::clone), entry.last_access)
        };
        let loaded = match &self.backend {
            CacheBackend::InMemory => data,
            CacheBackend::LocalDir(dir) => {
                let path = block_file_path(dir, key);
                std::fs::metadata(&path)
                    .ok()
                    .filter(|meta| meta.is_file() && meta.len() == key.length)
                    .and_then(|_| std::fs::read(&path).ok())
                    .map(Arc::from)
            }
        };
        if let Some(bytes) = loaded
            && u64::try_from(bytes.len()).ok() == Some(key.length)
            && sha256_hex(&bytes) == key.expected_sha256
        {
            return Some(bytes);
        }
        let _writer = self.lock_disk();
        let removed = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.entries.get(key)?.last_access != access {
                return None;
            }
            remove_entry(&mut state, key)
        };
        if let Some(entry) = removed {
            drop(entry);
            remove_disk_file(&self.backend, key);
        }
        None
    }

    fn lock_disk(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        matches!(self.backend, CacheBackend::LocalDir(_)).then(|| {
            self.disk_writer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        })
    }

    fn insert(&self, key: CacheKey, data: Arc<[u8]>) -> Result<u64, RemoteLakeError> {
        let size_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if self.max_bytes == 0 || size_bytes > self.max_bytes {
            return Ok(0);
        }
        let _writer = self.lock_disk();
        let stored_data = match &self.backend {
            CacheBackend::InMemory => Some(data),
            CacheBackend::LocalDir(dir) => {
                write_block_file(dir, &key, &data)?;
                None
            }
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.entries.contains_key(&key) {
            touch_entry(&mut state, &key);
            return Ok(0);
        }
        let mut evicted = Vec::new();
        while state.total_bytes > self.max_bytes.saturating_sub(size_bytes) {
            let Some((_, oldest_key)) = state.lru_order.pop_first() else {
                break;
            };
            if let Some(entry) = remove_entry(&mut state, &oldest_key) {
                evicted.push((oldest_key, entry));
            }
        }
        state.next_access = state.next_access.saturating_add(1);
        let access = state.next_access;
        state.lru_order.insert(access, key.clone());
        state.entries.insert(
            key,
            CacheEntry {
                data: stored_data,
                size_bytes,
                last_access: access,
            },
        );
        state.total_bytes = state.total_bytes.saturating_add(size_bytes);
        drop(state);
        for (old, _) in &evicted {
            remove_disk_file(&self.backend, old);
        }
        Ok(u64::try_from(evicted.len()).unwrap_or(u64::MAX))
    }

    pub fn wipe(&self) -> Result<(), RemoteLakeError> {
        let _writer = self.lock_disk();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entries = std::mem::take(&mut state.entries);
        let order = std::mem::take(&mut state.lru_order);
        state.total_bytes = 0;
        drop(state);
        drop((entries, order));
        if let CacheBackend::LocalDir(dir) = &self.backend {
            let entries = std::fs::read_dir(dir)
                .map_err(|err| RemoteLakeError::CacheIo(format!("read cache dir: {err}")))?;
            for entry in entries {
                let path = entry
                    .map_err(|err| RemoteLakeError::CacheIo(format!("cache entry: {err}")))?
                    .path();
                if path
                    .extension()
                    .is_some_and(|ext| ext == "blk" || ext == "tmp")
                {
                    std::fs::remove_file(path)
                        .map_err(|err| RemoteLakeError::CacheIo(format!("remove block: {err}")))?;
                }
            }
        }
        Ok(())
    }
}

fn block_file_path(dir: &std::path::Path, key: &CacheKey) -> PathBuf {
    dir.join(format!("{}.blk", key.fingerprint))
}

fn write_block_file(
    dir: &std::path::Path,
    key: &CacheKey,
    data: &[u8],
) -> Result<(), RemoteLakeError> {
    let target = block_file_path(dir, key);
    let tmp = target.with_extension("tmp");
    std::fs::write(&tmp, data)
        .map_err(|err| RemoteLakeError::CacheIo(format!("write cache block: {err}")))?;
    std::fs::rename(tmp, target)
        .map_err(|err| RemoteLakeError::CacheIo(format!("commit cache block: {err}")))
}

fn remove_disk_file(backend: &CacheBackend, key: &CacheKey) {
    if let CacheBackend::LocalDir(dir) = backend {
        let _removed = std::fs::remove_file(block_file_path(dir, key));
    }
}

fn remove_entry(state: &mut CacheState, key: &CacheKey) -> Option<CacheEntry> {
    let removed = state.entries.remove(key)?;
    state.lru_order.remove(&removed.last_access);
    state.total_bytes = state.total_bytes.saturating_sub(removed.size_bytes);
    Some(removed)
}

fn touch_entry(state: &mut CacheState, key: &CacheKey) {
    if let Some(entry) = state.entries.get_mut(key) {
        state.lru_order.remove(&entry.last_access);
        state.next_access = state.next_access.saturating_add(1);
        entry.last_access = state.next_access;
        state.lru_order.insert(entry.last_access, key.clone());
    }
}

pub struct AuthenticatedLakeStore {
    inner: Arc<dyn ObjectStore>,
    trusted_segments: BTreeMap<ObjectPath, RemoteBlockIndex>,
    scope: String,
    cache: Arc<VerifiedRangeCache>,
    telemetry: RemoteIoTelemetry,
    budget: RemoteQueryBudget,
    memory: Arc<dyn MemoryPool>,
    cancelled: AtomicBool,
    pub(super) started: Instant,
}

impl fmt::Debug for AuthenticatedLakeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedLakeStore")
            .field("trusted_segment_count", &self.trusted_segments.len())
            .field("max_bytes_fetched", &self.budget.max_bytes_fetched)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for AuthenticatedLakeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AuthenticatedLakeStore(segments={}, budget={})",
            self.trusted_segments.len(),
            self.budget.max_bytes_fetched
        )
    }
}

impl AuthenticatedLakeStore {
    pub fn from_manifest(
        inner: Arc<dyn ObjectStore>,
        manifest: &RemoteLakeManifest,
        pin: &ExpectedManifestPin,
        clearance: &RemoteClearance,
        cache: Arc<VerifiedRangeCache>,
        budget: RemoteQueryBudget,
    ) -> Result<Self, RemoteLakeError> {
        let started = Instant::now();
        budget.validate()?;
        pin.authorize(manifest, clearance)?;
        let bytes = usize::try_from(budget.memory_pool_bytes).unwrap_or(usize::MAX);
        let mut trusted = BTreeMap::new();
        for segment in &manifest.segments {
            let path = ObjectPath::parse(&segment.object_path).map_err(|err| {
                RemoteLakeError::InvalidInput(format!(
                    "invalid segment path `{}`: {err}",
                    segment.object_path
                ))
            })?;
            if trusted.insert(path, segment.index.clone()).is_some() {
                return Err(RemoteLakeError::InvalidInput(format!(
                    "duplicate trusted segment path `{}`",
                    segment.object_path
                )));
            }
        }
        Ok(Self {
            inner,
            trusted_segments: trusted,
            scope: pin.manifest_sha256.clone(),
            cache,
            telemetry: RemoteIoTelemetry::new(),
            budget,
            memory: Arc::new(GreedyMemoryPool::new(bytes)),
            started,
            cancelled: AtomicBool::new(false),
        })
    }

    #[must_use]
    pub fn telemetry(&self) -> &RemoteIoTelemetry {
        &self.telemetry
    }

    #[must_use]
    pub fn cache(&self) -> &Arc<VerifiedRangeCache> {
        &self.cache
    }

    pub(super) fn memory_pool(&self) -> &Arc<dyn MemoryPool> {
        &self.memory
    }

    pub(super) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub(super) fn remaining(&self) -> Result<Duration, RemoteLakeError> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(RemoteLakeError::Query("query cancelled".to_owned()));
        }
        Duration::from_millis(self.budget.max_elapsed_ms)
            .checked_sub(self.started.elapsed())
            .ok_or(RemoteLakeError::Timeout {
                max_elapsed_ms: self.budget.max_elapsed_ms,
            })
    }

    fn trusted_index(&self, location: &ObjectPath) -> ObjectStoreResult<&RemoteBlockIndex> {
        self.trusted_segments
            .get(location)
            .ok_or_else(|| ObjectStoreError::NotFound {
                path: location.to_string(),
                source: Box::new(RemoteLakeError::InvalidInput(format!(
                    "object `{location}` is not in the trusted manifest"
                ))),
            })
    }

    fn meta_for(&self, location: &ObjectPath, index: &RemoteBlockIndex) -> ObjectMeta {
        let identity =
            sha256_hex(format!("{}|{location}|{}", self.scope, index.whole_sha256).as_bytes());
        let nanos = identity
            .get(..16)
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .unwrap_or_default();
        let epoch = std::time::UNIX_EPOCH;
        ObjectMeta {
            location: location.clone(),
            last_modified: epoch
                .checked_add(std::time::Duration::from_nanos(nanos))
                .unwrap_or(epoch)
                .into(),
            size: index.total_bytes,
            e_tag: Some(identity),
            version: Some(self.scope.clone()),
        }
    }

    fn key(
        &self,
        location: &ObjectPath,
        index: &RemoteBlockIndex,
        block: u64,
    ) -> ObjectStoreResult<CacheKey> {
        let invalid = || {
            object_store_generic(RemoteLakeError::InvalidInput(format!(
                "unknown block {block} for `{location}`"
            )))
        };
        let range = index.block_byte_range(block).ok_or_else(invalid)?;
        let digest = index.expected_block_sha256(block).ok_or_else(invalid)?;
        let material = format!(
            "{}|{}|{}|{digest}|{location}",
            self.scope, range.start, range.end
        );
        Ok(CacheKey {
            fingerprint: sha256_hex(material.as_bytes()),
            length: range.end.saturating_sub(range.start),
            expected_sha256: digest.to_owned(),
        })
    }

    async fn get_opts_impl(
        &self,
        location: &ObjectPath,
        options: GetOptions,
    ) -> ObjectStoreResult<GetResult> {
        let index = self.trusted_index(location)?;
        let meta = self.meta_for(location, index);
        options.check_preconditions(&meta)?;
        if options.head {
            return Ok(GetResult {
                payload: GetResultPayload::Stream(futures::stream::empty().boxed()),
                meta,
                range: 0..0,
                attributes: Attributes::default(),
            });
        }
        let resolved =
            match options.range {
                Some(get_range) => get_range.as_range(index.total_bytes).map_err(|err| {
                    ObjectStoreError::Generic {
                        store: "AuthenticatedLakeStore",
                        source: Box::new(err),
                    }
                })?,
                None => 0..index.total_bytes,
            };
        let bytes = self
            .fetch_verified_ranges_impl(location, index, std::slice::from_ref(&resolved))
            .await?
            .into_iter()
            .next()
            .unwrap_or_else(|| StoreBytes::from(Vec::new()));
        let stream = futures::stream::once(futures::future::ready(Ok(bytes))).boxed();
        Ok(GetResult {
            payload: GetResultPayload::Stream(stream),
            meta,
            range: resolved,
            attributes: Attributes::default(),
        })
    }

    async fn get_ranges_impl(
        &self,
        location: &ObjectPath,
        ranges: &[Range<u64>],
    ) -> ObjectStoreResult<Vec<StoreBytes>> {
        let index = self.trusted_index(location)?;
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        let mut resolved = Vec::with_capacity(ranges.len());
        for range in ranges {
            let valid = GetRange::Bounded(range.clone())
                .as_range(index.total_bytes)
                .map_err(|err| ObjectStoreError::Generic {
                    store: "AuthenticatedLakeStore",
                    source: Box::new(err),
                })?;
            resolved.push(valid);
        }
        self.fetch_verified_ranges_impl(location, index, &resolved)
            .await
    }

    async fn fetch_verified_ranges_impl(
        &self,
        location: &ObjectPath,
        index: &RemoteBlockIndex,
        ranges: &[Range<u64>],
    ) -> ObjectStoreResult<Vec<StoreBytes>> {
        self.remaining().map_err(object_store_generic)?;
        let needed_blocks = collect_covering_blocks(index, ranges)?;
        let held = MemoryConsumer::new("remote verified blocks").register(&self.memory);
        for &idx in &needed_blocks {
            let range = index.block_byte_range(idx).ok_or_else(|| {
                object_store_generic(RemoteLakeError::InvalidInput("unknown block".to_owned()))
            })?;
            reserve_bytes(&held, range.end.saturating_sub(range.start))?;
        }
        let (mut blocks, missing) = self.load_cached_blocks(location, index, &needed_blocks)?;
        let runs = coalesce_block_runs(&missing);
        for (first_block, last_block) in runs {
            self.fetch_and_verify_run(location, index, first_block, last_block, &mut blocks)
                .await?;
        }
        self.remaining().map_err(object_store_generic)?;
        assemble_ranges(index, ranges, &blocks, &held)
    }

    fn load_cached_blocks(
        &self,
        location: &ObjectPath,
        index: &RemoteBlockIndex,
        needed_blocks: &BTreeSet<u64>,
    ) -> ObjectStoreResult<CachedBlockScan> {
        let mut blocks = BTreeMap::new();
        let mut missing = Vec::new();
        for &block_idx in needed_blocks {
            let key = self.key(location, index, block_idx)?;
            if let Some(data) = self.cache.get(&key) {
                self.telemetry
                    .record_cache_hit(u64::try_from(data.len()).unwrap_or(u64::MAX));
                blocks.insert(block_idx, data);
            } else {
                self.telemetry.record_cache_miss();
                missing.push(block_idx);
            }
        }
        Ok((blocks, missing))
    }

    async fn fetch_and_verify_run(
        &self,
        location: &ObjectPath,
        index: &RemoteBlockIndex,
        first_block: u64,
        last_block: u64,
        blocks: &mut Blocks,
    ) -> ObjectStoreResult<()> {
        let first_range = index.block_byte_range(first_block).ok_or_else(|| {
            object_store_generic(RemoteLakeError::InvalidInput(format!(
                "block {first_block} out of range for `{location}`"
            )))
        })?;
        let last_range = index.block_byte_range(last_block).ok_or_else(|| {
            object_store_generic(RemoteLakeError::InvalidInput(format!(
                "block {last_block} out of range for `{location}`"
            )))
        })?;
        let byte_start = first_range.start;
        let byte_end = last_range.end;
        let run_len = byte_end.saturating_sub(byte_start);
        self.remaining().map_err(object_store_generic)?;
        let fetching = MemoryConsumer::new("remote fetch").register(&self.memory);
        reserve_bytes(&fetching, run_len)?;
        self.telemetry
            .try_reserve_fetch_bytes(run_len, self.budget.max_bytes_fetched)
            .map_err(object_store_generic)?;
        self.telemetry.record_get_request();
        let expected = byte_start..byte_end;
        let result = self
            .inner
            .get_opts(
                location,
                GetOptions::new().with_range(Some(expected.clone())),
            )
            .await?;
        let fetched = self
            .read_response(location, first_block, &expected, result)
            .await?;
        let run = BlockRun {
            byte_start,
            first_block,
            last_block,
        };
        self.verify_and_cache_run(location, index, run, &fetched, blocks)
    }

    pub(super) async fn read_response(
        &self,
        location: &ObjectPath,
        first_block: u64,
        expected: &Range<u64>,
        result: GetResult,
    ) -> ObjectStoreResult<Vec<u8>> {
        let mismatch = |actual| {
            self.telemetry.record_corrupt_rejection();
            object_store_generic(RemoteLakeError::DigestMismatch {
                path: location.to_string(),
                block_index: Some(first_block),
                expected: format!("range:{expected:?}"),
                actual,
            })
        };
        if &result.range != expected {
            return Err(mismatch(format!("range:{:?}", result.range)));
        }
        let length = usize::try_from(expected.end.saturating_sub(expected.start))
            .map_err(|_err| mismatch("range length overflow".to_owned()))?;
        let mut stream = result.into_stream();
        let mut bytes = Vec::with_capacity(length);
        while let Some(chunk) = stream.next().await {
            self.remaining().map_err(object_store_generic)?;
            let chunk = chunk?;
            if chunk.len() > length.saturating_sub(bytes.len()) {
                return Err(mismatch("response exceeds requested range".to_owned()));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() != length {
            return Err(mismatch(format!("bytes:{}", bytes.len())));
        }
        self.remaining().map_err(object_store_generic)?;
        Ok(bytes)
    }

    fn verify_and_cache_run(
        &self,
        location: &ObjectPath,
        index: &RemoteBlockIndex,
        run: BlockRun,
        raw: &[u8],
        blocks: &mut Blocks,
    ) -> ObjectStoreResult<()> {
        for block_idx in run.first_block..=run.last_block {
            let br = index.block_byte_range(block_idx).ok_or_else(|| {
                object_store_generic(RemoteLakeError::InvalidInput(format!(
                    "block {block_idx} out of range for `{location}`"
                )))
            })?;
            let rel_start =
                usize::try_from(br.start.saturating_sub(run.byte_start)).map_err(|_err| {
                    object_store_generic(RemoteLakeError::InvalidInput(
                        "range offset overflow".to_owned(),
                    ))
                })?;
            let rel_end =
                usize::try_from(br.end.saturating_sub(run.byte_start)).map_err(|_err| {
                    object_store_generic(RemoteLakeError::InvalidInput(
                        "range end overflow".to_owned(),
                    ))
                })?;
            let slice = raw.get(rel_start..rel_end).ok_or_else(|| {
                self.telemetry.record_corrupt_rejection();
                object_store_generic(RemoteLakeError::DigestMismatch {
                    path: location.to_string(),
                    block_index: Some(block_idx),
                    expected: format!("slice:{rel_start}..{rel_end}"),
                    actual: format!("len:{}", raw.len()),
                })
            })?;
            if let Err(err) = index.verify_block(location.as_ref(), block_idx, slice) {
                self.telemetry.record_corrupt_rejection();
                return Err(object_store_generic(err));
            }
            let block_vec = Arc::<[u8]>::from(slice);
            let evictions = self
                .cache
                .insert(
                    self.key(location, index, block_idx)?,
                    Arc::clone(&block_vec),
                )
                .map_err(object_store_generic)?;
            self.telemetry.record_cache_evictions(evictions);
            blocks.insert(block_idx, block_vec);
        }
        Ok(())
    }

    fn list_with_delimiter_sync(&self, prefix: Option<&ObjectPath>) -> ListResult {
        let root = ObjectPath::ROOT;
        let prefix = prefix.unwrap_or(&root);
        let mut common_prefixes = BTreeSet::new();
        let mut objects = Vec::new();
        for (path, index) in &self.trusted_segments {
            let Some(mut parts) = path.prefix_match(prefix) else {
                continue;
            };
            let Some(first) = parts.next() else {
                continue;
            };
            if parts.next().is_some() {
                common_prefixes.insert(prefix.clone().join(first));
            } else {
                objects.push(self.meta_for(path, index));
            }
        }
        ListResult {
            common_prefixes: common_prefixes.into_iter().collect(),
            objects,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct BlockRun {
    byte_start: u64,
    first_block: u64,
    last_block: u64,
}

fn collect_covering_blocks(
    index: &RemoteBlockIndex,
    ranges: &[Range<u64>],
) -> ObjectStoreResult<BTreeSet<u64>> {
    let block_size = u64::from(index.block_size);
    if block_size == 0 {
        return Err(object_store_generic(RemoteLakeError::InvalidInput(
            "`block_size` must be greater than zero".to_owned(),
        )));
    }
    let mut needed = BTreeSet::new();
    for range in ranges {
        if range.start >= range.end {
            continue;
        }
        let first = range.start.checked_div(block_size).unwrap_or(0);
        let last = range
            .end
            .saturating_sub(1)
            .checked_div(block_size)
            .unwrap_or(0);
        for block_idx in first..=last {
            needed.insert(block_idx);
        }
    }
    Ok(needed)
}

fn coalesce_block_runs(sorted_blocks: &[u64]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &block in sorted_blocks {
        match runs.last_mut() {
            Some((_, last)) if *last == block.saturating_sub(1) && block > 0 => {
                *last = block;
            }
            Some(_) | None => runs.push((block, block)),
        }
    }
    runs
}

fn reserve_bytes(held: &MemoryReservation, bytes: u64) -> ObjectStoreResult<()> {
    let count = usize::try_from(bytes).map_err(|_err| {
        object_store_generic(RemoteLakeError::InvalidInput(
            "range length overflow".to_owned(),
        ))
    })?;
    held.try_grow(count)
        .map_err(|err| object_store_generic(RemoteLakeError::Query(err.to_string())))
}

struct ReservedRange {
    bytes: Vec<u8>,
    _held: MemoryReservation,
}

impl AsRef<[u8]> for ReservedRange {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

fn assemble_ranges(
    index: &RemoteBlockIndex,
    ranges: &[Range<u64>],
    blocks: &Blocks,
    reservation: &MemoryReservation,
) -> ObjectStoreResult<Vec<StoreBytes>> {
    let block_size = u64::from(index.block_size);
    let mut out = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.start >= range.end {
            out.push(StoreBytes::from(Vec::new()));
            continue;
        }
        let held = reservation.new_empty();
        reserve_bytes(&held, range.end.saturating_sub(range.start))?;
        let mut buf = Vec::with_capacity(held.size());
        let first = range.start.checked_div(block_size).unwrap_or(0);
        let last = range
            .end
            .saturating_sub(1)
            .checked_div(block_size)
            .unwrap_or(0);
        for block_idx in first..=last {
            let br = index.block_byte_range(block_idx).ok_or_else(|| {
                object_store_generic(RemoteLakeError::InvalidInput(format!(
                    "block {block_idx} out of range during assembly"
                )))
            })?;
            let block_data = blocks.get(&block_idx).ok_or_else(|| {
                object_store_generic(RemoteLakeError::InvalidInput(format!(
                    "missing verified block {block_idx}"
                )))
            })?;
            let copy_start = range.start.max(br.start);
            let copy_end = range.end.min(br.end);
            let rel_start = usize::try_from(copy_start.saturating_sub(br.start)).unwrap_or(0);
            let rel_end = usize::try_from(copy_end.saturating_sub(br.start)).unwrap_or(0);
            if let Some(slice) = block_data.get(rel_start..rel_end) {
                buf.extend_from_slice(slice);
            }
        }
        if buf.len() != held.size() {
            return Err(object_store_generic(RemoteLakeError::Query(
                "incomplete verified range".to_owned(),
            )));
        }
        out.push(StoreBytes::from_owner(ReservedRange {
            bytes: buf,
            _held: held,
        }));
    }
    Ok(out)
}

fn object_store_generic(err: RemoteLakeError) -> ObjectStoreError {
    ObjectStoreError::Generic {
        store: "AuthenticatedLakeStore",
        source: Box::new(err),
    }
}

fn not_implemented(operation: &str) -> ObjectStoreError {
    ObjectStoreError::NotImplemented {
        operation: operation.to_owned(),
        implementer: "AuthenticatedLakeStore".to_owned(),
    }
}

impl ObjectStore for AuthenticatedLakeStore {
    fn put_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _location: &'life1 ObjectPath,
        _payload: PutPayload,
        _opts: PutOptions,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<PutResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(futures::future::ready(Err(not_implemented("put_opts"))))
    }

    fn put_multipart_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _location: &'life1 ObjectPath,
        _opts: PutMultipartOptions,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<Box<dyn MultipartUpload>>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(futures::future::ready(Err(not_implemented(
            "put_multipart_opts",
        ))))
    }

    fn get_opts<'life0, 'life1, 'async_trait>(
        &'life0 self,
        location: &'life1 ObjectPath,
        options: GetOptions,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<GetResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.get_opts_impl(location, options))
    }

    fn get_ranges<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        location: &'life1 ObjectPath,
        ranges: &'life2 [Range<u64>],
    ) -> BoxFuture<'async_trait, ObjectStoreResult<Vec<StoreBytes>>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.get_ranges_impl(location, ranges))
    }

    fn delete_stream(
        &self,
        _locations: BoxStream<'static, ObjectStoreResult<ObjectPath>>,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectPath>> {
        futures::stream::once(futures::future::ready(Err(not_implemented(
            "delete_stream",
        ))))
        .boxed()
    }

    fn list(
        &self,
        prefix: Option<&ObjectPath>,
    ) -> BoxStream<'static, ObjectStoreResult<ObjectMeta>> {
        let root = ObjectPath::ROOT;
        let prefix = prefix.unwrap_or(&root);
        let metas: Vec<ObjectStoreResult<ObjectMeta>> = self
            .trusted_segments
            .iter()
            .filter(|(path, _)| {
                prefix.is_root()
                    || path
                        .prefix_match(prefix)
                        .is_some_and(|mut parts| parts.next().is_some())
            })
            .map(|(path, index)| Ok(self.meta_for(path, index)))
            .collect();
        futures::stream::iter(metas).boxed()
    }

    fn list_with_delimiter<'life0, 'life1, 'async_trait>(
        &'life0 self,
        prefix: Option<&'life1 ObjectPath>,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<ListResult>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let result = self.list_with_delimiter_sync(prefix);
        Box::pin(futures::future::ready(Ok(result)))
    }

    fn copy_opts<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _from: &'life1 ObjectPath,
        _to: &'life2 ObjectPath,
        _options: CopyOptions,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(futures::future::ready(Err(not_implemented("copy_opts"))))
    }

    fn rename_opts<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _from: &'life1 ObjectPath,
        _to: &'life2 ObjectPath,
        _options: RenameOptions,
    ) -> BoxFuture<'async_trait, ObjectStoreResult<()>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(futures::future::ready(Err(not_implemented("rename_opts"))))
    }
}
