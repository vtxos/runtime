//! The table in memory: what the tests, and an enclave run without AWS, keep the KV store in.

use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;

use anyhow::{ensure, Result};
use async_trait::async_trait;
use parking_lot::Mutex;

use super::{version, Table, PAGE};

/// Clones are the same table. It is gone with the last of them.
#[derive(Clone, Debug, Default)]
pub struct MemoryTable(Arc<Mutex<Contents>>);

#[derive(Debug, Default)]
struct Contents {
    items: BTreeMap<(String, String), Vec<u8>>,
    /// Have the next write fail, and whether it is stored all the same.
    fault: Option<bool>,
}

impl Contents {
    fn store(&mut self, at: (String, String), sealed: Vec<u8>) -> Result<()> {
        let fault = self.fault.take();
        if fault != Some(false) {
            self.items.insert(at, sealed);
        }
        ensure!(fault.is_none(), "the write's answer was lost");
        Ok(())
    }
}

impl MemoryTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next write is not stored, and answers with an error.
    pub fn fail_next_put(&self) {
        self.0.lock().fault = Some(false);
    }

    /// The next write is stored, and answers with an error.
    pub fn fail_next_put_after_storing(&self) {
        self.0.lock().fault = Some(true);
    }

    /// Put a value there as the host could, whatever was there before.
    pub fn overwrite(&self, scope: &str, name: &str, sealed: Vec<u8>) {
        let at = (scope.to_string(), name.to_string());
        self.0.lock().items.insert(at, sealed);
    }
}

#[async_trait]
impl Table for MemoryTable {
    async fn get(&self, scope: &str, name: &str) -> Result<Option<Vec<u8>>> {
        let at = (scope.to_string(), name.to_string());
        Ok(self.0.lock().items.get(&at).cloned())
    }

    async fn put(&self, scope: &str, name: &str, sealed: Vec<u8>) -> Result<()> {
        let at = (scope.to_string(), name.to_string());
        self.0.lock().store(at, sealed)
    }

    async fn swap(
        &self,
        scope: &str,
        name: &str,
        sealed: Vec<u8>,
        expected: Option<&[u8]>,
    ) -> Result<bool> {
        let mut contents = self.0.lock();
        let at = (scope.to_string(), name.to_string());
        if contents.items.get(&at).map(|found| version(found)) != expected {
            return Ok(false);
        }
        contents.store(at, sealed).map(|()| true)
    }

    async fn delete(&self, scope: &str, name: &str) -> Result<()> {
        let at = (scope.to_string(), name.to_string());
        self.0.lock().items.remove(&at);
        Ok(())
    }

    async fn list(&self, scope: &str, after: Option<&str>) -> Result<(Vec<String>, bool)> {
        let contents = self.0.lock();
        let from = (scope.to_string(), after.unwrap_or_default().to_string());
        let mut names = (contents.items.range((Excluded(from), Unbounded)))
            .take_while(|((found, _), _)| found == scope)
            .map(|((_, name), _)| name.clone());
        let page: Vec<_> = names.by_ref().take(PAGE as usize).collect();
        let more = names.next().is_some();
        Ok((page, more))
    }
}
