//! The store-data type both binaries hand to wasmtime, and the ceiling on what
//! one instance may hold.

use wasmtime::component::ResourceTable;
use wasmtime::Store;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};

/// What one guest instance may hold in linear memories and tables together.
///
/// A component instance holds several core memories, so `wasmtime::StoreLimits`,
/// which bounds each memory on its own, is no ceiling on the instance; this
/// sums their growth. Over the cap, growth fails as the wasm spec allows
/// (`memory.grow` answers -1), the guest's allocator fails, and that one call
/// ends. Nothing else in the enclave notices. Eight request instances at once
/// ([`crate::serve::http`]), eight task attempts and one run of each guest that
/// is called ([`crate::calls`]) are the total: 2 GiB, which a 3 GiB enclave has,
/// and this again for each of those guests.
pub(crate) const INSTANCE_MEMORY_LIMIT: usize = 128 << 20;

/// The accounting behind [`INSTANCE_MEMORY_LIMIT`], one per store.
#[derive(Default)]
pub(crate) struct InstanceLimits {
    /// Bytes approved and not since given back.
    used: usize,
    /// The last approval, given back if wasmtime reports the allocation failed
    /// anyway: approving a growth does not make it succeed.
    pending: usize,
    warned: bool,
}

impl InstanceLimits {
    fn grow(&mut self, delta: usize) -> wasmtime::Result<bool> {
        match self.used.checked_add(delta) {
            Some(total) if total <= INSTANCE_MEMORY_LIMIT => {
                self.used = total;
                self.pending = delta;
                Ok(true)
            }
            _ => {
                if !self.warned {
                    tracing::warn!(
                        used = self.used,
                        asked = delta,
                        limit = INSTANCE_MEMORY_LIMIT,
                        "a guest instance asked for more memory than its ceiling; the growth failed"
                    );
                    self.warned = true;
                }
                self.pending = 0;
                Ok(false)
            }
        }
    }

    fn give_back(&mut self) {
        self.used = self.used.saturating_sub(self.pending);
        self.pending = 0;
    }
}

impl wasmtime::ResourceLimiter for InstanceLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow(desired.saturating_sub(current))
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.give_back();
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.grow(
            desired
                .saturating_sub(current)
                .saturating_mul(std::mem::size_of::<usize>()),
        )
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.give_back();
        Ok(())
    }
}

/// Implements `WasiView`, so `wasmtime-wasi` serves every WASI interface —
/// the filesystem included, over the directory the guest was preopened.
pub struct State {
    pub(crate) tasks: Option<crate::tasks::TaskContext>,
    pub(crate) notify: Option<crate::notify::NotifyContext>,
    /// This invocation's trace and where its metrics go — see [`crate::telemetry`]. Its trace is
    /// shipped when this is dropped, which is when the store is.
    pub(crate) telemetry: Option<crate::telemetry::TelemetryContext>,
    /// This tenant's wallet key, on an authenticated request only — see [`crate::signer`].
    pub(crate) signer: Option<crate::signer::SignerContext>,
    /// This run's part of the KV store: its tenant's keys, or the guest's own when it was called —
    /// see [`crate::keyvalue`].
    pub(crate) key_value: Option<crate::keyvalue::KeyValueContext>,
    /// The guests it may call and who for, when that is a user who signed in — see
    /// [`crate::calls`].
    pub(crate) caller: Option<crate::calls::CallerContext>,
    /// The instance's memory ceiling; the store's limiter points here.
    pub(crate) limits: InstanceLimits,
    wasi: WasiCtx,
    table: ResourceTable,
    http: wasmtime_wasi_http::WasiHttpCtx,
    /// What `wasi:http/outgoing-handler` reaches: the public internet, and the
    /// same for every guest — see [`crate::serve::GuestEgress`].
    egress: crate::serve::GuestEgress,
}

impl State {
    pub fn new(wasi: WasiCtx) -> Self {
        State {
            tasks: None,
            notify: None,
            telemetry: None,
            signer: None,
            key_value: None,
            caller: None,
            limits: InstanceLimits::default(),
            wasi,
            table: ResourceTable::new(),
            http: wasmtime_wasi_http::WasiHttpCtx::new(),
            egress: crate::serve::GuestEgress,
        }
    }

    /// The telemetry context and the resource table at once. A guest's span is an entry in the
    /// table that points into the context's trace, so every span call needs both halves.
    pub(crate) fn telemetry_and_table(
        &mut self,
    ) -> (
        Option<&mut crate::telemetry::TelemetryContext>,
        &mut ResourceTable,
    ) {
        (self.telemetry.as_mut(), &mut self.table)
    }
}

impl State {
    pub(crate) fn table(&mut self) -> &mut ResourceTable {
        &mut self.table
    }
}

impl WasiView for State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

/// `wasi:http` needs its own context and its own hooks, projected out of the
/// same `ResourceTable` as everything else — a second table would hand the
/// guest stream handles that look valid and resolve to nothing.
impl wasmtime_wasi_http::p2::WasiHttpView for State {
    fn http(&mut self) -> wasmtime_wasi_http::p2::WasiHttpCtxView<'_> {
        wasmtime_wasi_http::p2::WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.egress,
        }
    }
}

/// The one way a `Store` is made: with its instance's memory ceiling attached.
/// Every request, task attempt and boot check goes through here.
pub fn new_store(engine: &wasmtime::Engine, state: State) -> Store<State> {
    let mut store = Store::new(engine, state);
    store.limiter(|state| &mut state.limits);
    store
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::{Engine, Memory, MemoryType};

    const PAGE: usize = 64 * 1024;

    fn store() -> Store<State> {
        let engine = Engine::default();
        let wasi = wasmtime_wasi::WasiCtxBuilder::new().build();
        new_store(&engine, State::new(wasi))
    }

    /// Two memories of three quarters of the ceiling each: the second is
    /// refused, which is the sum being bounded and not each memory alone; and
    /// what a refused growth asked for is not held against the instance.
    #[test]
    fn an_instance_cannot_grow_past_the_ceiling() {
        let mut store = store();
        let three_quarters = (INSTANCE_MEMORY_LIMIT / 4 * 3 / PAGE) as u32;
        Memory::new(&mut store, MemoryType::new(three_quarters, None)).expect("the first fits");
        Memory::new(&mut store, MemoryType::new(three_quarters, None))
            .expect_err("the second takes the instance past its ceiling");
        // Nothing was reserved for the refusal: a small memory still fits.
        Memory::new(&mut store, MemoryType::new(1, None)).expect("a page still fits");
        assert_eq!(
            store.data().limits.used,
            INSTANCE_MEMORY_LIMIT / 4 * 3 + PAGE
        );
    }

    /// Growth within the ceiling is approved and counted.
    #[test]
    fn growth_within_the_ceiling_is_counted() {
        let mut store = store();
        let memory = Memory::new(&mut store, MemoryType::new(1, None)).unwrap();
        memory
            .grow(&mut store, 3)
            .expect("4 pages are well within the ceiling");
        assert_eq!(store.data().limits.used, 4 * PAGE);
    }
}
