use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use datafusion::catalog::{
    CatalogProvider, CatalogProviderList, MemoryCatalogProvider, MemoryCatalogProviderList,
    MemorySchemaProvider,
};
use datafusion::error::DataFusionError;
use datafusion::execution::SessionState;
use datafusion::execution::disk_manager::{DiskManagerBuilder, DiskManagerMode};
use datafusion::execution::memory_pool::{
    FairSpillPool, MemoryConsumer, MemoryLimit, MemoryPool, MemoryReservation, TrackConsumersPool,
};
use datafusion::execution::runtime_env::{RuntimeEnv, RuntimeEnvBuilder};
use datafusion::execution::session_state::SessionStateBuilder;
use datafusion::prelude::{SessionConfig, SessionContext};

pub(crate) const DEFAULT_GLOBAL_MEMORY_BYTES: usize = 256_usize * 1024 * 1024;

const TOP_CONSUMERS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(15);

#[derive(Debug)]
struct ProcessBudget {
    limit: usize,
    used: Mutex<usize>,
}

static PROCESS: OnceLock<Arc<ProcessBudget>> = OnceLock::new();

impl ProcessBudget {
    fn initialize(slot: &OnceLock<Arc<Self>>, limit: usize) -> &Arc<Self> {
        slot.get_or_init(|| {
            Arc::new(Self {
                limit,
                used: Mutex::new(0),
            })
        })
    }

    fn global() -> &'static Arc<Self> {
        Self::initialize(&PROCESS, DEFAULT_GLOBAL_MEMORY_BYTES)
    }

    fn configure(slot: &OnceLock<Arc<Self>>, limit: NonZeroUsize) -> std::io::Result<()> {
        if Self::initialize(slot, limit.get()).limit == limit.get() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "the analytical process memory limit is already set",
            ))
        }
    }

    fn used(&self) -> MutexGuard<'_, usize> {
        self.used.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn scope(self: &Arc<Self>, limit: usize) -> MemoryAdmission {
        let limit = limit.min(self.limit);
        let pool = ScopedPool {
            process: Arc::clone(self),
            limit,
            local: FairSpillPool::new(limit),
        };
        MemoryAdmission {
            limit,
            pool: Arc::new(TrackConsumersPool::new(pool, TOP_CONSUMERS)),
        }
    }
}

#[derive(Debug)]
struct ScopedPool {
    process: Arc<ProcessBudget>,
    limit: usize,
    local: FairSpillPool,
}

impl std::fmt::Display for ScopedPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.local, f)
    }
}

impl MemoryPool for ScopedPool {
    fn name(&self) -> &'static str {
        "scoped_fair"
    }

    fn register(&self, consumer: &MemoryConsumer) {
        self.local.register(consumer);
    }

    fn unregister(&self, consumer: &MemoryConsumer) {
        self.local.unregister(consumer);
    }

    fn grow(&self, reservation: &MemoryReservation, additional: usize) {
        let mut used = self.process.used();
        self.local.grow(reservation, additional);
        *used = used.saturating_add(additional);
    }

    fn shrink(&self, reservation: &MemoryReservation, bytes: usize) {
        let mut used = self.process.used();
        self.local.shrink(reservation, bytes);
        *used = used.saturating_sub(bytes);
    }

    fn try_grow(
        &self,
        reservation: &MemoryReservation,
        additional: usize,
    ) -> datafusion::error::Result<()> {
        let mut used = self.process.used();
        if additional > self.process.limit.saturating_sub(*used)
            || additional > self.limit.saturating_sub(self.local.reserved())
        {
            return Err(DataFusionError::ResourcesExhausted(
                "the analytical memory budget is exhausted".to_owned(),
            ));
        }
        self.local.try_grow(reservation, additional)?;
        *used = used.saturating_add(additional);
        Ok(())
    }

    fn reserved(&self) -> usize {
        self.local.reserved()
    }

    fn memory_limit(&self) -> MemoryLimit {
        MemoryLimit::Finite(self.limit)
    }
}

#[derive(Clone)]
pub(crate) struct MemoryAdmission {
    limit: usize,
    pool: Arc<dyn MemoryPool>,
}

pub(crate) type MemoryLease = MemoryReservation;

impl MemoryAdmission {
    pub(crate) fn new(limit: usize) -> Self {
        ProcessBudget::global().scope(limit)
    }

    pub(crate) fn configure_process_limit(limit: NonZeroUsize) -> std::io::Result<()> {
        ProcessBudget::configure(&PROCESS, limit)
    }

    pub(crate) const fn limit(&self) -> usize {
        self.limit
    }

    pub(crate) fn pool(&self) -> Arc<dyn MemoryPool> {
        Arc::clone(&self.pool)
    }

    pub(crate) fn lease(&self, name: &'static str) -> MemoryLease {
        MemoryConsumer::new(name).register(&self.pool)
    }
}

#[must_use]
pub(crate) fn global_runtime_env() -> Arc<RuntimeEnv> {
    static ENV: OnceLock<Arc<RuntimeEnv>> = OnceLock::new();
    Arc::clone(ENV.get_or_init(|| {
        let disk = DiskManagerBuilder::default().with_mode(DiskManagerMode::Disabled);
        let process = ProcessBudget::global();
        RuntimeEnvBuilder::new()
            .with_memory_pool(process.scope(process.limit).pool())
            .with_disk_manager_builder(disk)
            .build_arc()
            .unwrap_or_else(|err| unreachable!("bounded runtime with disabled disk failed: {err}"))
    }))
}

#[must_use]
pub(crate) fn session_state_template() -> &'static SessionState {
    static TEMPLATE: OnceLock<SessionState> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let config = SessionConfig::new()
            .with_target_partitions(1)
            .with_information_schema(false);
        SessionContext::new_with_config_rt(config, global_runtime_env()).state()
    })
}

#[must_use]
pub(crate) fn fresh_catalog_list(template: &SessionState) -> Arc<dyn CatalogProviderList> {
    let opts = &template.config().options().catalog;
    let schema = Arc::new(MemorySchemaProvider::new());
    let catalog = Arc::new(MemoryCatalogProvider::new());
    let _registered = catalog.register_schema(&opts.default_schema, schema);
    let list = Arc::new(MemoryCatalogProviderList::new());
    let _catalog = list.register_catalog(opts.default_catalog.clone(), catalog);
    list
}

#[must_use]
pub(crate) fn build_context(runtime: Arc<RuntimeEnv>, config: SessionConfig) -> SessionContext {
    let template = session_state_template();
    let state = SessionStateBuilder::new_from_existing(template.clone())
        .with_config(config)
        .with_runtime_env(runtime)
        .with_catalog_list(fresh_catalog_list(template))
        .build();
    SessionContext::new_with_state(state)
}

#[cfg(feature = "native")]
mod native_rt {
    use std::sync::{Mutex, OnceLock, mpsc};

    type Job = Box<dyn FnOnce(&tokio::runtime::Runtime) + Send + 'static>;

    struct WorkerPool {
        tx: mpsc::SyncSender<Job>,
    }

    impl WorkerPool {
        fn global() -> &'static Self {
            static POOL: OnceLock<WorkerPool> = OnceLock::new();
            POOL.get_or_init(|| {
                let workers = std::thread::available_parallelism()
                    .map_or(2, std::num::NonZeroUsize::get)
                    .clamp(2, 4);
                let (tx, rx) = mpsc::sync_channel::<Job>(workers);
                let shared_rx = std::sync::Arc::new(Mutex::new(rx));
                for idx in 0..workers {
                    let rx_clone = std::sync::Arc::clone(&shared_rx);
                    let _spawned = std::thread::Builder::new()
                        .name(format!("norn-olap-rt-{idx}"))
                        .spawn(move || {
                            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                                .enable_time()
                                .build()
                            else {
                                return;
                            };
                            loop {
                                let job = {
                                    let Ok(guard) = rx_clone.lock() else {
                                        break;
                                    };
                                    guard.recv()
                                };
                                match job {
                                    Ok(run) => {
                                        let _result = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| run(&rt)),
                                        );
                                    }
                                    Err(_) => break,
                                }
                            }
                        });
                }
                Self { tx }
            })
        }

        fn dispatch<R: Send + 'static>(
            &self,
            f: impl FnOnce(&tokio::runtime::Runtime) -> R + Send + 'static,
        ) -> Result<R, String> {
            let (reply_tx, reply_rx) = mpsc::sync_channel::<R>(1);
            let job: Job = Box::new(move |rt| {
                let res = f(rt);
                let _sent = reply_tx.send(res);
            });
            self.tx
                .send(job)
                .map_err(|_e| "OLAP runtime worker pool closed".to_owned())?;
            reply_rx
                .recv()
                .map_err(|_e| "OLAP runtime worker panicked".to_owned())
        }
    }

    pub(crate) fn with_local_runtime<R>(
        f: impl FnOnce(&tokio::runtime::Runtime) -> R,
    ) -> Result<R, String> {
        thread_local! {
            static LOCAL_RT: std::cell::OnceCell<Result<tokio::runtime::Runtime, String>> =
                const { std::cell::OnceCell::new() };
        }
        LOCAL_RT.with(|cell| {
            let rt = cell
                .get_or_init(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .build()
                        .map_err(|err| err.to_string())
                })
                .as_ref()
                .map_err(Clone::clone)?;
            Ok(f(rt))
        })
    }

    pub(crate) fn block_on_static<F>(future: F) -> Result<F::Output, String>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if tokio::runtime::Handle::try_current().is_ok() {
            WorkerPool::global().dispatch(move |rt| rt.block_on(future))
        } else {
            with_local_runtime(|rt| rt.block_on(future))
        }
    }
}

#[cfg(feature = "native")]
pub(crate) use native_rt::block_on_static;

#[cfg(not(feature = "native"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "matches the native fallible runtime bridge signature"
)]
pub(crate) fn block_on_static<F>(future: F) -> Result<F::Output, String>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    Ok(futures::executor::block_on(future))
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, DEFAULT_GLOBAL_MEMORY_BYTES, MemoryConsumer, MemoryLimit, Mutex, NonZeroUsize,
        OnceLock, ProcessBudget, global_runtime_env, session_state_template,
    };

    #[test]
    fn process_limit_can_be_set_once_before_first_use() {
        let slot = OnceLock::new();
        let limit = NonZeroUsize::new(512 << 20).unwrap();
        ProcessBudget::configure(&slot, limit).unwrap();
        let process = ProcessBudget::initialize(&slot, DEFAULT_GLOBAL_MEMORY_BYTES);
        let scope = process.scope(1024 << 20);
        assert_eq!(scope.limit(), limit.get());
        assert!(matches!(scope.pool().memory_limit(), MemoryLimit::Finite(n) if n == limit.get()));
        ProcessBudget::configure(&slot, limit).unwrap();
        assert_eq!(
            ProcessBudget::configure(&slot, NonZeroUsize::MIN)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        assert_eq!(scope.limit(), limit.get());
    }

    #[test]
    fn operators_and_decoded_leases_share_local_and_process_limits() {
        let process = Arc::new(ProcessBudget {
            limit: 100,
            used: Mutex::new(0),
        });
        let first = process.scope(80);
        let second = process.scope(200);
        assert!(matches!(
            second.pool().memory_limit(),
            MemoryLimit::Finite(100)
        ));
        let op = MemoryConsumer::new("sort")
            .with_can_spill(true)
            .register(&first.pool());
        let decoded = first.lease("decoded");
        op.try_grow(50).unwrap();
        decoded.try_grow(22).unwrap();
        assert_eq!(first.pool().reserved(), 72);
        assert_eq!(*process.used(), 72);
        decoded.try_grow(8).unwrap();
        assert!(decoded.try_grow(1).is_err());
        assert!(op.try_grow(1).is_err());
        let other = second.lease("other");
        other.try_grow(20).unwrap();
        assert!(other.try_grow(1).is_err());
        assert_eq!(*process.used(), 100);
        drop(op);
        other.try_grow(50).unwrap();
        assert_eq!(*process.used(), 100);
        drop(decoded);
        other.try_grow(30).unwrap();
        assert!(other.try_grow(usize::MAX).is_err());
        drop(other);
        assert_eq!(*process.used(), 0);
    }

    #[test]
    fn spill_refusal_and_infallible_growth_preserve_accounting() {
        let process = Arc::new(ProcessBudget {
            limit: 100,
            used: Mutex::new(0),
        });
        let admission = process.scope(100);
        let spill = || {
            MemoryConsumer::new("sort")
                .with_can_spill(true)
                .register(&admission.pool())
        };
        let first = spill();
        let second = spill();
        assert!(first.try_grow(51).is_err());
        assert_eq!(*process.used(), 0);
        first.try_grow(50).unwrap();
        second.grow(50);
        assert!(admission.lease("batch").try_grow(1).is_err());
        second.shrink(40);
        let lease = admission.lease("batch");
        lease.try_grow(40).unwrap();
        assert_eq!(*process.used(), 100);
        drop((first, second, lease));
        assert_eq!(*process.used(), 0);
    }

    #[test]
    fn template_and_global_runtime_share_a_finite_pool() {
        let env = global_runtime_env();
        assert!(matches!(
            env.memory_pool.memory_limit(),
            MemoryLimit::Finite(DEFAULT_GLOBAL_MEMORY_BYTES)
        ));
        assert!(Arc::ptr_eq(
            &env.memory_pool,
            &session_state_template().runtime_env().memory_pool
        ));
        assert!(!env.disk_manager.tmp_files_enabled());
    }
}
