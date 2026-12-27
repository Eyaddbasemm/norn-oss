mod cancellation;
mod catalog;
mod ingest;
mod laws;
mod page;
mod query;
mod storage;
mod values;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use datafusion::execution::disk_manager::{DiskManagerBuilder, DiskManagerMode};
use datafusion::execution::runtime_env::{RuntimeEnv, RuntimeEnvBuilder};
use serde_json::value::RawValue;

use crate::shared_runtime::MemoryAdmission;
use catalog::Catalog;
use norn_cell::analytics::backend::{AnalyticalEngineId, EngineCapabilities, StoreBody};
use norn_cell::analytics::{
    EngineRefusal, EvaluateRequest, EvaluateResponse, FrontierRequest, FrontierResponse,
    LandRequest, LandResponse, LineageRequest, LineageResponse, LoadRequest, LoadResponse,
    MembersRequest, MembersResponse, PageRequest, PageResponse, ProfileRequest, ProfileResponse,
    SettleRequest, StoreRequest, SyncRequest, TenantId,
};
use storage::Tenant;

pub use cancellation::Cancellation;
pub use ingest::{ATTEMPT_BUSY, ATTEMPT_UNKNOWN};

pub type Outcome<T> = Result<T, EngineRefusal>;

pub const ENGINE_ID: AnalyticalEngineId = AnalyticalEngineId::DataFusion;
pub const MAX_PAGE_ROWS: u32 = 200;
pub const DATASET_COLD: &str = "analytics.dataset_cold";

const STALE: &str = "core.compute.stale_input";
const UNSUPPORTED: &str = "core.compute.unsupported_engine";
const EXHAUSTED: &str = "analytics.resource_exhausted";

fn refusal(code: &str, detail: impl Into<String>) -> EngineRefusal {
    EngineRefusal {
        code: code.to_owned(),
        detail: detail.into(),
    }
}

fn engine_error(detail: impl Into<String>) -> EngineRefusal {
    refusal("analytics.engine", detail)
}

fn df<T>(value: datafusion::error::Result<T>) -> Outcome<T> {
    value.map_err(|error| {
        if matches!(
            error.find_root(),
            datafusion::error::DataFusionError::ResourcesExhausted(_)
        ) {
            refusal(EXHAUSTED, "the analytical memory budget is exhausted")
        } else {
            engine_error(error.to_string())
        }
    })
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub root: PathBuf,
    pub memory_limit: String,
    pub threads: u32,
}

fn parse_memory(limit: &str) -> std::io::Result<usize> {
    let limit = limit.trim();
    let split = limit
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(limit.len());
    let (digits, unit) = limit.split_at(split);
    let shift = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 0_u32,
        "KB" | "KIB" | "K" => 10,
        "MB" | "MIB" | "M" => 20,
        "GB" | "GIB" | "G" => 30,
        _other => return Err(std::io::Error::other("an unreadable memory limit")),
    };
    digits
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(1_usize.checked_shl(shift)?))
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| std::io::Error::other("an unreadable memory limit"))
}

const MAX_OPEN_TENANTS: usize = 128;

#[derive(Default)]
struct TenantCache {
    clock: u64,
    entries: BTreeMap<TenantId, (u64, Arc<TenantSlot>)>,
}

fn try_lock_idle<T>(lock: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match lock.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(err)) => Some(err.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

impl TenantCache {
    fn get_or_insert(&mut self, tenant: &TenantId) -> Outcome<Arc<TenantSlot>> {
        self.clock = self.clock.saturating_add(1);
        let now = self.clock;
        if let Some((touched, slot)) = self.entries.get_mut(tenant) {
            *touched = now;
            return Ok(Arc::clone(slot));
        }
        if self.entries.len() >= MAX_OPEN_TENANTS {
            self.evict_idle()?;
        }
        let slot = Arc::new(TenantSlot::default());
        self.entries
            .insert(tenant.clone(), (now, Arc::clone(&slot)));
        Ok(slot)
    }

    fn evict_idle(&mut self) -> Outcome<()> {
        let mut oldest: Option<(u64, TenantId)> = None;
        for (id, (touched, slot)) in &self.entries {
            if Arc::strong_count(slot) > 1 {
                continue;
            }
            let Some(guard) = try_lock_idle(&slot.0) else {
                continue;
            };
            let idle = guard
                .as_ref()
                .is_none_or(|open| Arc::strong_count(open) == 1 && try_lock_idle(open).is_some());
            if idle && oldest.as_ref().is_none_or(|(t, _)| *touched < *t) {
                oldest = Some((*touched, id.clone()));
            }
        }
        let (_, id) = oldest.ok_or_else(|| {
            refusal(
                EXHAUSTED,
                "all tenant slots are busy, retry when a tenant is idle",
            )
        })?;
        self.entries.remove(&id);
        Ok(())
    }
}

pub struct Engine {
    settings: Settings,
    memory: usize,
    runtime: Arc<RuntimeEnv>,
    admission: MemoryAdmission,
    tenants: Mutex<TenantCache>,
    attempts: Mutex<ingest::Attempts>,
    attempt_ttl: std::time::Duration,
}

#[derive(Default)]
struct TenantSlot(Mutex<Option<Arc<Mutex<Tenant>>>>);

impl Engine {
    pub fn configure_process_memory_limit(bytes: std::num::NonZeroUsize) -> std::io::Result<()> {
        MemoryAdmission::configure_process_limit(bytes)
    }

    pub fn new(settings: Settings) -> std::io::Result<Self> {
        std::fs::create_dir_all(settings.root.join("tmp"))?;
        let spill_dir = settings.root.join("spill");
        std::fs::create_dir_all(&spill_dir)?;
        let admission = MemoryAdmission::new(parse_memory(&settings.memory_limit)?);
        let memory = admission.limit();
        let disk = DiskManagerBuilder::default()
            .with_mode(DiskManagerMode::Directories(vec![spill_dir]))
            .with_max_temp_directory_size(u64::try_from(memory).unwrap_or(u64::MAX));
        let runtime = RuntimeEnvBuilder::new()
            .with_memory_pool(admission.pool())
            .with_disk_manager_builder(disk)
            .build_arc()
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        Ok(Self {
            runtime,
            admission,
            memory,
            settings,
            tenants: Mutex::new(TenantCache::default()),
            attempts: Mutex::new(BTreeMap::new()),
            attempt_ttl: ingest::ATTEMPT_TTL,
        })
    }

    fn private(&self, tenant: &TenantId) -> Outcome<PathBuf> {
        let dir = self.settings.root.join("t").join(tenant.as_str());
        for sub in ["scratch", "objects", "spill", "staging"] {
            catalog::private_dir(&dir.join(sub))?;
        }
        catalog::private_dir(&dir)?;
        Ok(dir)
    }

    fn tenant(&self, tenant: &TenantId) -> Outcome<Arc<Mutex<Tenant>>> {
        let slot = {
            let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
            tenants.get_or_insert(tenant)?
        };
        let mut guard = slot.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = guard.as_ref() {
            return Ok(Arc::clone(open));
        }
        let dir = self.private(tenant)?;
        let catalog = Catalog::open(&dir.join(catalog::FILE_NAME))?;
        let open = Arc::new(Mutex::new(Tenant {
            dir,
            catalog,
            runtime: Arc::clone(&self.runtime),
            verified: Mutex::default(),
        }));
        *guard = Some(Arc::clone(&open));
        Ok(open)
    }

    fn with<T>(&self, tenant: &TenantId, f: impl FnOnce(&mut Tenant) -> Outcome<T>) -> Outcome<T> {
        cancellation::check()?;
        let open = self.tenant(tenant)?;
        let mut held = open.lock().unwrap_or_else(PoisonError::into_inner);
        cancellation::check()?;
        f(&mut held)
    }

    fn attempts(&self) -> MutexGuard<'_, ingest::Attempts> {
        self.attempts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn frontier(&self, request: &FrontierRequest) -> Outcome<FrontierResponse> {
        self.with(&request.tenant, |t| storage::frontier(t, request))
    }
    pub fn sync(&self, request: &SyncRequest) -> Outcome<FrontierResponse> {
        self.with(&request.tenant, |t| storage::sync(self, t, request))
    }
    pub fn evaluate(&self, request: &EvaluateRequest) -> Outcome<EvaluateResponse> {
        self.with(&request.tenant, |t| query::evaluate(self, t, request))
    }
    pub fn members(&self, request: &MembersRequest) -> Outcome<MembersResponse> {
        self.with(&request.tenant, |t| query::members(self, t, request))
    }
    pub fn load(&self, request: &LoadRequest, file: &Path) -> Outcome<LoadResponse> {
        self.with(&request.tenant, |t| ingest::load(self, t, request, file))
    }
    pub fn land(
        &self,
        request: &LandRequest,
        fetch: impl FnOnce(std::fs::File) -> Outcome<()>,
    ) -> Outcome<LandResponse> {
        ingest::land(self, request, fetch)
    }
    pub fn settle(&self, request: &SettleRequest) -> Outcome<LandResponse> {
        ingest::settle(self, request)
    }
    pub fn store(
        &self,
        request: &StoreRequest,
        send: impl FnOnce(&Path, &Path) -> Outcome<()>,
    ) -> Outcome<LandResponse> {
        ingest::store(self, request, send).map(|s| s.answer)
    }
    pub fn store_json(
        &self,
        body: &StoreBody,
        send: impl FnOnce(&Path, &Path) -> Outcome<()>,
    ) -> Outcome<Box<RawValue>> {
        ingest::store_json(self, body, send)
    }
    pub fn lineage(&self, request: &LineageRequest) -> Outcome<LineageResponse> {
        self.with(&request.tenant, |t| ingest::lineage(self, t, request))
    }
    pub fn page(&self, request: &PageRequest) -> Outcome<PageResponse> {
        self.with(&request.tenant, |t| page::page(self, t, request))
    }
    pub fn profile(&self, request: &ProfileRequest) -> Outcome<ProfileResponse> {
        self.with(&request.tenant, |t| query::profile(self, t, request))
    }
}

impl norn_cell::analytics::AnalyticalEngine for Engine {
    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities::DATAFUSION
    }
    fn mirror_frontier(&self, r: &FrontierRequest) -> Outcome<FrontierResponse> {
        self.frontier(r)
    }
    fn mirror_sync(&self, r: &SyncRequest) -> Outcome<FrontierResponse> {
        self.sync(r)
    }
    fn evaluate_question(&self, r: &EvaluateRequest) -> Outcome<EvaluateResponse> {
        self.evaluate(r)
    }
    fn query_members(&self, r: &MembersRequest) -> Outcome<MembersResponse> {
        self.members(r)
    }
    fn land_dataset(
        &self,
        r: &LandRequest,
        f: &mut dyn FnMut(std::fs::File) -> Outcome<()>,
    ) -> Outcome<LandResponse> {
        self.land(r, f)
    }
    fn settle_dataset(&self, r: &SettleRequest) -> Outcome<LandResponse> {
        self.settle(r)
    }
    fn store_dataset(
        &self,
        b: &StoreBody,
        s: &mut dyn FnMut(&Path, &Path) -> Outcome<()>,
    ) -> Outcome<Box<RawValue>> {
        self.store_json(b, s)
    }
    fn query_lineage(&self, r: &LineageRequest) -> Outcome<LineageResponse> {
        self.lineage(r)
    }
    fn query_page(&self, r: &PageRequest) -> Outcome<PageResponse> {
        self.page(r)
    }
    fn profile_objects(&self, r: &ProfileRequest) -> Outcome<ProfileResponse> {
        self.profile(r)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, EXHAUSTED, Engine, MAX_OPEN_TENANTS, Settings, TenantCache, TenantId, df, parse_memory,
    };
    use crate::shared_runtime::DEFAULT_GLOBAL_MEMORY_BYTES;
    use datafusion::execution::memory_pool::{MemoryConsumer, MemoryLimit};

    #[test]
    fn engine_uses_the_effective_limit_for_compaction_and_spill() {
        let root = tempfile::tempdir().unwrap();
        let engine = Engine::new(Settings {
            root: root.path().to_owned(),
            memory_limit: "2GB".to_owned(),
            threads: 1,
        })
        .unwrap();
        assert_eq!(engine.memory, DEFAULT_GLOBAL_MEMORY_BYTES);
        assert!(
            matches!(engine.runtime.memory_pool.memory_limit(), MemoryLimit::Finite(n) if n == engine.memory)
        );
        assert_eq!(
            engine.runtime.disk_manager.max_temp_directory_size(),
            u64::try_from(engine.memory).unwrap()
        );
    }

    #[test]
    fn memory_refusal_hides_other_consumers() {
        let admission = super::MemoryAdmission::new(10);
        let other = MemoryConsumer::new("other tenant").register(&admission.pool());
        other.try_grow(10).unwrap();
        let err = admission.lease("scan").try_grow(1).unwrap_err();
        assert!(err.to_string().contains("other tenant"));
        let refusal = df::<()>(Err(err.context("private operator"))).unwrap_err();
        assert_eq!(refusal.code, EXHAUSTED);
        assert_eq!(refusal.detail, "the analytical memory budget is exhausted");
    }

    #[test]
    fn poisoned_slots_and_tenants_are_evictable_only_after_unpinning() {
        let root = tempfile::tempdir().unwrap();
        let engine = Engine::new(Settings {
            root: root.path().to_owned(),
            memory_limit: "1MiB".to_owned(),
            threads: 1,
        })
        .unwrap();
        let id = |n: usize| TenantId::try_from(format!("{n:064x}")).unwrap();
        let open = engine.tenant(&id(0)).unwrap();
        let mut cache = engine.tenants.lock().unwrap();
        let slot = cache.get_or_insert(&id(0)).unwrap();
        let pins: Vec<_> = (1..MAX_OPEN_TENANTS)
            .map(|n| cache.get_or_insert(&id(n)).unwrap())
            .collect();
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _slot = slot.0.lock().unwrap();
                let _tenant = open.lock().unwrap();
                panic!("poison both locks");
            }))
            .is_err()
        );
        assert!(slot.0.is_poisoned() && open.is_poisoned());
        drop(slot);
        let next = id(MAX_OPEN_TENANTS);
        assert!(matches!(cache.get_or_insert(&next), Err(err) if err.code == EXHAUSTED));
        drop(open);
        assert!(cache.get_or_insert(&next).is_ok());
        assert!(!cache.entries.contains_key(&id(0)));
        assert_eq!(cache.entries.len(), MAX_OPEN_TENANTS);
        drop(pins);
    }

    #[test]
    fn pinned_tenants_refuse_new_ids_until_one_unpins() {
        let tenant = |n: usize| TenantId::try_from(format!("{n:064x}")).unwrap();
        let mut cache = TenantCache::default();
        let mut pins: Vec<_> = (0..MAX_OPEN_TENANTS)
            .map(|n| cache.get_or_insert(&tenant(n)).unwrap())
            .collect();
        let next = tenant(MAX_OPEN_TENANTS);
        assert_eq!(pins.len(), 128);
        assert!(matches!(cache.get_or_insert(&next), Err(err) if err.code == EXHAUSTED));
        assert_eq!(cache.entries.len(), MAX_OPEN_TENANTS);
        assert!(Arc::ptr_eq(
            &pins[0],
            &cache.get_or_insert(&tenant(0)).unwrap()
        ));
        drop(pins.pop());
        let admitted = cache.get_or_insert(&next).unwrap();
        assert_eq!(cache.entries.len(), MAX_OPEN_TENANTS);
        assert!(Arc::ptr_eq(&admitted, &cache.get_or_insert(&next).unwrap()));
        assert!(!cache.entries.contains_key(&tenant(pins.len())));
    }

    #[test]
    fn parses_memory_limits() {
        assert_eq!(parse_memory("64MB").ok(), Some(64 << 20));
        assert_eq!(parse_memory("2GB").ok(), Some(2 << 30));
        assert!(parse_memory("0MB").is_err());
        assert!(parse_memory("bad").is_err());
    }
}
