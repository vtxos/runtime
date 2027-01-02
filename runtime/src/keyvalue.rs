//! `wasi:keyvalue`: somewhere to keep data that is not sensitive, for any guest.
//!
//! The values live in a DynamoDB table, `<name>-kv` ([`dynamo`]), apart from the tenants' pools and
//! with nothing anchored behind them. That is what makes it simple: no size to fix in advance, and no
//! signed-in user needed to open it, so a guest that is called ([`crate::calls`]) can keep its data
//! here and find it again at its next `tick`.
//!
//! What a guest may count on against the host, which has the same access to the table:
//!
//! - it cannot read a value, alter one, or move it to another key. Each is sealed with AES-256-GCM
//!   for its own name, under a key derived from the operator master. Every release reads the same
//!   master, so a new one opens what the last one wrote;
//! - it **can** see the keys, delete a value, and put back an older one. Data that must not go back
//!   in time belongs in the guest's files, which are anchored.
//!
//! With `set` the last write wins. A guest that changes what it read uses `wasi:keyvalue/atomics`
//! instead: its `swap` goes through only over the value it read. What came between is then not
//! overwritten: another request of the same user, another enclave, or an earlier swap that the
//! client gave up on and that arrived late.
//!
//! Serving a tenant's request, a guest reaches that tenant's keys; called, it reaches its own. Which
//! of the two it is, and whose, is the runtime's to say: there is one bucket to open, [`BUCKET`], and
//! no way to name anybody else's.

pub mod dynamo;
pub mod memory;

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use aws_lc_rs::aead::LessSafeKey;
use wasmtime::component::{ComponentType, Linker, Lower, Resource, ResourceType};
use wasmtime::StoreContextMut;
use zeroize::Zeroizing;

use crate::keys::OperatorMaster;
use crate::state::State;
use crate::store::crypto::keys::{aes_key, hkdf_raw};
use crate::store::crypto::seal::{seal, unseal, NONCE_LEN};

/// The one bucket there is to open.
pub const BUCKET: &str = "default";

/// The largest value a guest may keep. DynamoDB's items are at most 400 KB, names included.
pub const MAX_VALUE: usize = 384 << 10;

/// The longest key, in bytes. Written in hex it is twice that, and DynamoDB takes names of 1024.
const MAX_KEY: usize = 255;

/// The most keys one `list-keys` answers with.
const PAGE: u32 = 1000;

/// The HKDF salt of the keys values are sealed under.
const SALT: &[u8] = b"aegira/keyvalue/v1";

/// Where sealed values are kept: each under a scope, which is one guest's or one user's, and a
/// name. Every read sees the last write.
#[async_trait]
pub trait Table: std::fmt::Debug + Send + Sync + 'static {
    async fn get(&self, scope: &str, name: &str) -> Result<Option<Vec<u8>>>;

    /// Store a value, whatever is there.
    async fn put(&self, scope: &str, name: &str, sealed: Vec<u8>) -> Result<()>;

    /// Store a value if what is there has this [`version`], or for `None` if nothing is there.
    /// `false` if not.
    async fn swap(
        &self,
        scope: &str,
        name: &str,
        sealed: Vec<u8>,
        expected: Option<&[u8]>,
    ) -> Result<bool>;

    async fn delete(&self, scope: &str, name: &str) -> Result<()>;

    /// The names in a scope in order, those after `after`, at most [`PAGE`] of them, and whether
    /// there may be more.
    async fn list(&self, scope: &str, after: Option<&str>) -> Result<(Vec<String>, bool)>;
}

/// What tells one sealed value from every other: its nonce, which is random.
fn version(sealed: &[u8]) -> &[u8] {
    &sealed[..sealed.len().min(NONCE_LEN)]
}

/// The deployment's KV store: its table, and what its values are sealed from.
pub struct KeyValue {
    table: Arc<dyn Table>,
    master: Arc<OperatorMaster>,
}

impl KeyValue {
    pub fn new(table: Arc<dyn Table>, master: Arc<OperatorMaster>) -> Arc<Self> {
        Arc::new(KeyValue { table, master })
    }

    /// What a guest serving `tenant` sees.
    pub fn user(self: &Arc<Self>, tenant: [u8; 16]) -> KeyValueContext {
        self.scoped(format!("user/{}/", hex::encode(tenant)))
    }

    /// What the guest `id` sees when it is called.
    pub fn guest(self: &Arc<Self>, id: &str) -> KeyValueContext {
        self.scoped(format!("guest/{id}/"))
    }

    fn scoped(self: &Arc<Self>, scope: String) -> KeyValueContext {
        KeyValueContext {
            store: self.clone(),
            scope,
        }
    }
}

/// One guest's part of the store: everything under `scope`, sealed under a key of its own.
///
/// A value is kept at its key in hex, and sealed for `<scope><key in hex>`, so the host cannot pass
/// one key's value off as another's.
#[derive(Clone)]
pub struct KeyValueContext {
    store: Arc<KeyValue>,
    scope: String,
}

impl KeyValueContext {
    async fn sealing_key(&self) -> Result<LessSafeKey> {
        let mut key = Zeroizing::new([0u8; 32]);
        let master = self.store.master.get().await?;
        hkdf_raw(master, SALT, self.scope.as_bytes(), &mut key[..])?;
        Ok(aes_key(&key)?)
    }

    fn name(key: &str) -> Result<String> {
        ensure!(
            (1..=MAX_KEY).contains(&key.len()),
            "a key is 1 to {MAX_KEY} bytes, not {}",
            key.len()
        );
        Ok(hex::encode(key))
    }

    /// The key whose value is at `name`.
    fn key(name: &str) -> Result<String> {
        (hex::decode(name).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .with_context(|| format!("{name} is in the table, and no guest wrote it"))
    }

    /// What a value at `name` is sealed for.
    fn sealed_for(&self, name: &str) -> Vec<u8> {
        format!("{}{name}", self.scope).into_bytes()
    }

    async fn seal(&self, name: &str, value: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            value.len() <= MAX_VALUE,
            "a value is at most {MAX_VALUE} bytes, not {}",
            value.len()
        );
        Ok(seal(
            &self.sealing_key().await?,
            &self.sealed_for(name),
            value,
        )?)
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.compare(key).await?.value)
    }

    /// Returns once the value is stored, over whatever was there. An error leaves it open whether
    /// it was.
    pub async fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        let name = Self::name(key)?;
        let sealed = self.seal(&name, value).await?;
        let put = self.store.table.put(&self.scope, &name, sealed).await;
        put.context("storing a value")
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        let name = Self::name(key)?;
        let deleted = self.store.table.delete(&self.scope, &name).await;
        deleted.context("deleting a value")
    }

    /// Reads a value in order to replace it with [`Compared::swap`].
    pub async fn compare(&self, key: &str) -> Result<Compared> {
        let name = Self::name(key)?;
        let found = self.store.table.get(&self.scope, &name).await;
        let sealed = found.context("reading a value")?;
        let value = match &sealed {
            None => None,
            Some(sealed) => {
                let value = unseal(&self.sealing_key().await?, &self.sealed_for(&name), sealed);
                Some(value.with_context(|| {
                    format!("the value of {key:?} is not what was written there")
                })?)
            }
        };
        Ok(Compared {
            context: self.clone(),
            key: key.to_string(),
            value,
            version: sealed.map(|sealed| version(&sealed).to_vec()),
        })
    }

    /// A page of this guest's keys in order, those after `after`, and where the next page starts.
    pub async fn list(&self, after: Option<&str>) -> Result<(Vec<String>, Option<String>)> {
        let after = after.map(Self::name).transpose()?;
        let page = self.store.table.list(&self.scope, after.as_deref()).await;
        let (names, more) = page.context("listing keys")?;
        let keys = names.iter().map(|name| Self::key(name));
        let keys = keys.collect::<Result<Vec<_>>>()?;
        let next = keys.last().filter(|_| more).cloned();
        Ok((keys, next))
    }
}

/// A value as it was read, to be replaced only if it is still there: the WIT `cas`.
// ponytail: each holds its value, and nothing but a run's time limits how many a guest has.
#[derive(Clone)]
pub struct Compared {
    context: KeyValueContext,
    key: String,
    value: Option<Vec<u8>>,
    version: Option<Vec<u8>>,
}

impl Compared {
    /// What was read.
    pub fn current(&self) -> Option<&[u8]> {
        self.value.as_deref()
    }

    /// Replaces the value. If another is there by now, nothing is stored and that one comes back,
    /// to be compared anew. An error leaves it open whether the value was stored.
    pub async fn swap(self, value: &[u8]) -> Result<std::result::Result<(), Compared>> {
        let context = &self.context;
        let name = KeyValueContext::name(&self.key)?;
        let sealed = context.seal(&name, value).await?;
        let ours = version(&sealed).to_vec();
        let expected = self.version.as_deref();
        let table = &context.store.table;
        let swapped = table.swap(&context.scope, &name, sealed, expected).await;
        if swapped.context("storing a value")? {
            return Ok(Ok(()));
        }
        let now = context.compare(&self.key).await?;
        // The client tries again when an answer is lost, and then finds its own first try.
        Ok(match now.version == Some(ours) {
            true => Ok(()),
            false => Err(now),
        })
    }
}

/// The WIT `error`.
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(variant)]
enum Error {
    #[component(name = "no-such-store")]
    NoSuchStore,
    #[component(name = "access-denied")]
    AccessDenied,
    #[component(name = "other")]
    Other(String),
}

/// The WIT `key-response`.
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(record)]
struct KeyResponse {
    #[component(name = "keys")]
    keys: Vec<String>,
    #[component(name = "cursor")]
    cursor: Option<String>,
}

/// What a guest's `bucket` handle refers to.
struct Bucket(KeyValueContext);

/// The WIT `cas-error`.
#[derive(ComponentType, Lower)]
#[component(variant)]
enum CasError {
    #[component(name = "store-error")]
    Store(Error),
    #[component(name = "cas-failed")]
    Failed(Resource<Compared>),
}

/// The guest is told what went wrong in a sentence, and the log the rest.
fn error(e: anyhow::Error) -> Error {
    tracing::warn!(error = %format!("{e:#}"), "a guest's key-value call failed");
    Error::Other(e.to_string())
}

fn answer<T>(result: Result<T>) -> (std::result::Result<T, Error>,) {
    (result.map_err(error),)
}

/// Owned, so the store is not borrowed across an await.
fn opened(
    store: &mut StoreContextMut<'_, State>,
    bucket: &Resource<Bucket>,
) -> wasmtime::Result<KeyValueContext> {
    Ok(store.data_mut().table().get(bucket)?.0.clone())
}

pub fn add_to_linker(linker: &mut Linker<State>) -> wasmtime::Result<()> {
    let mut store = linker.instance("wasi:keyvalue/store@0.2.0-draft2")?;

    store.resource(
        "bucket",
        ResourceType::host::<Bucket>(),
        |mut store, rep| {
            let bucket = Resource::<Bucket>::new_own(rep);
            store.data_mut().table().delete(bucket)?;
            Ok(())
        },
    )?;

    store.func_wrap("open", |mut store, (name,): (String,)| {
        let result = match store.data().key_value.clone() {
            None => Err(Error::AccessDenied),
            Some(_) if name != BUCKET => Err(Error::NoSuchStore),
            Some(context) => Ok(store.data_mut().table().push(Bucket(context))?),
        };
        Ok((result,))
    })?;

    store.func_wrap_async(
        "[method]bucket.get",
        |mut store, (bucket, key): (Resource<Bucket>, String)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                Ok(answer(bucket.get(&key).await))
            })
        },
    )?;

    store.func_wrap_async(
        "[method]bucket.set",
        |mut store, (bucket, key, value): (Resource<Bucket>, String, Vec<u8>)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                Ok(answer(bucket.set(&key, &value).await))
            })
        },
    )?;

    store.func_wrap_async(
        "[method]bucket.delete",
        |mut store, (bucket, key): (Resource<Bucket>, String)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                Ok(answer(bucket.delete(&key).await))
            })
        },
    )?;

    // By reading it, so the answer is as good as `get`'s: a name the host made up is not a value.
    store.func_wrap_async(
        "[method]bucket.exists",
        |mut store, (bucket, key): (Resource<Bucket>, String)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                Ok(answer(bucket.get(&key).await.map(|value| value.is_some())))
            })
        },
    )?;

    store.func_wrap_async(
        "[method]bucket.list-keys",
        |mut store, (bucket, cursor): (Resource<Bucket>, Option<String>)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                let page = bucket.list(cursor.as_deref()).await;
                Ok(answer(
                    page.map(|(keys, cursor)| KeyResponse { keys, cursor }),
                ))
            })
        },
    )?;

    let mut atomics = linker.instance("wasi:keyvalue/atomics@0.2.0-draft2")?;

    atomics.resource("cas", ResourceType::host::<Compared>(), |mut store, rep| {
        let compared = Resource::<Compared>::new_own(rep);
        store.data_mut().table().delete(compared)?;
        Ok(())
    })?;

    atomics.func_wrap_async(
        "[static]cas.new",
        |mut store, (bucket, key): (Resource<Bucket>, String)| {
            Box::new(async move {
                let bucket = opened(&mut store, &bucket)?;
                let compared = match bucket.compare(&key).await {
                    Ok(compared) => Ok(store.data_mut().table().push(compared)?),
                    Err(e) => Err(error(e)),
                };
                Ok((compared,))
            })
        },
    )?;

    atomics.func_wrap(
        "[method]cas.current",
        |mut store, (compared,): (Resource<Compared>,)| {
            let current = store.data_mut().table().get(&compared)?.value.clone();
            Ok((Ok::<_, Error>(current),))
        },
    )?;

    atomics.func_wrap_async(
        "swap",
        |mut store, (compared, value): (Resource<Compared>, Vec<u8>)| {
            Box::new(async move {
                let compared = store.data_mut().table().delete(compared)?;
                let swapped = match compared.swap(&value).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(now)) => {
                        let now = store.data_mut().table().push(now)?;
                        Err(CasError::Failed(now))
                    }
                    Err(e) => Err(CasError::Store(error(e))),
                };
                Ok((swapped,))
            })
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::memory::MemoryTable;
    use super::*;

    const ALICE: [u8; 16] = [0xa1; 16];
    const BOB: [u8; 16] = [0xb0; 16];

    /// `a ledger` at the guest `settlement`'s key `channel`, under the master `[7; 32]` and the
    /// nonce `000102…0b`. Made outside this crate, by Python's `cryptography`.
    const SEALED: &str = "000102030405060708090a0ba568f7d19aba02d992317c62f1b3c2020f23d7aa255514a2";

    fn store(master: u8) -> (MemoryTable, Arc<KeyValue>) {
        let table = MemoryTable::new();
        let master = Arc::new(OperatorMaster::fixed([master; 32]));
        let store = KeyValue::new(Arc::new(table.clone()), master);
        (table, store)
    }

    #[tokio::test]
    async fn a_value_is_kept_replaced_and_deleted() {
        let (_, kv) = store(7);
        let alice = kv.user(ALICE);
        assert_eq!(alice.get("channel").await.unwrap(), None);
        alice.set("channel", b"first").await.unwrap();
        alice.set("channel", b"second").await.unwrap();
        assert_eq!(alice.get("channel").await.unwrap().unwrap(), b"second");
        alice.set("empty", b"").await.unwrap();
        assert_eq!(alice.get("empty").await.unwrap().unwrap(), b"");
        alice.delete("channel").await.unwrap();
        alice.delete("channel").await.unwrap();
        assert_eq!(alice.get("channel").await.unwrap(), None);
    }

    /// One key each, under one name: nobody reads or lists anybody else's.
    #[tokio::test]
    async fn users_and_guests_keep_apart() {
        let (_, kv) = store(7);
        let guests = [
            kv.user(ALICE),
            kv.user(BOB),
            kv.guest("settlement"),
            kv.guest("settle"),
        ];
        for (i, guest) in guests.iter().enumerate() {
            guest.set("k", &[i as u8]).await.unwrap();
            guest.set(&format!("own{i}"), b"").await.unwrap();
        }
        for (i, guest) in guests.iter().enumerate() {
            assert_eq!(guest.get("k").await.unwrap().unwrap(), [i as u8]);
            let (keys, _) = guest.list(None).await.unwrap();
            assert_eq!(keys, ["k".to_string(), format!("own{i}")]);
        }
    }

    /// The host can write to the table. What it changed, moved to another key, took from another
    /// guest or kept from another deployment does not open.
    #[tokio::test]
    async fn a_value_the_host_touched_is_refused() {
        let (table, kv) = store(7);
        let (alice, bob) = (kv.user(ALICE), kv.user(BOB));
        alice.set("one", b"1").await.unwrap();
        alice.set("two", b"2").await.unwrap();
        bob.set("one", b"3").await.unwrap();
        let name = |key: &str| KeyValueContext::name(key).unwrap();
        let raw = |scope: &str, key: &str| {
            let (scope, name) = (scope.to_string(), name(key));
            let table = table.clone();
            async move { table.get(&scope, &name).await.unwrap().unwrap() }
        };
        let sealed = raw(&alice.scope, "one").await;

        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        for body in [
            altered,
            raw(&alice.scope, "two").await,
            raw(&bob.scope, "one").await,
            vec![],
            sealed[..sealed.len() - 1].to_vec(),
        ] {
            table.overwrite(&alice.scope, &name("one"), body);
            let err = alice.get("one").await.unwrap_err().to_string();
            assert!(err.contains("not what was written"), "{err}");
        }
        // Untouched, it still opens; and under another operator master it does not.
        table.overwrite(&alice.scope, &name("one"), sealed);
        assert_eq!(alice.get("one").await.unwrap().unwrap(), b"1");
        let master = Arc::new(OperatorMaster::fixed([8; 32]));
        let other = KeyValue::new(Arc::new(table), master);
        assert!(other.user(ALICE).get("one").await.is_err());
    }

    /// Any release must open what another wrote, so where a value is kept and how it is sealed
    /// never change.
    #[tokio::test]
    async fn the_format_is_fixed() {
        let (table, kv) = store(7);
        let sealed = hex::decode(SEALED).unwrap();
        table.overwrite("guest/settlement/", "6368616e6e656c", sealed);
        let guest = kv.guest("settlement");
        assert_eq!(guest.get("channel").await.unwrap().unwrap(), b"a ledger");
        assert_eq!(
            kv.user(ALICE).scope,
            "user/a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1/"
        );
    }

    /// What was read is replaced only if it is still there, and a swap that arrives late finds
    /// another value.
    #[tokio::test]
    async fn a_swap_does_not_undo_another() {
        let (table, kv) = store(7);
        let guest = kv.guest("s");
        let absent = guest.compare("k").await.unwrap();
        assert_eq!(absent.current(), None);
        let late = absent.clone();
        assert!(absent.swap(b"1").await.unwrap().is_ok());
        let now = late.swap(b"2").await.unwrap().unwrap_err();
        assert_eq!(now.current(), Some(&b"1"[..]));

        // What comes back can be swapped. The same bytes written again are another value.
        let late = now.clone();
        assert!(now.swap(b"1").await.unwrap().is_ok());
        assert!(late.swap(b"2").await.unwrap().is_err());

        let gone = guest.compare("k").await.unwrap();
        guest.delete("k").await.unwrap();
        let absent = gone.swap(b"2").await.unwrap().unwrap_err();
        assert_eq!(absent.current(), None);
        assert!(guest.get("k").await.unwrap().is_none());

        // An answer that is lost is an error, stored or not, and nothing else.
        table.fail_next_put();
        assert!(absent.clone().swap(b"3").await.is_err());
        assert_eq!(guest.get("k").await.unwrap(), None);
        table.fail_next_put_after_storing();
        assert!(absent.swap(b"3").await.is_err());
        assert_eq!(guest.get("k").await.unwrap().unwrap(), b"3");
        let too_large = vec![0; MAX_VALUE + 1];
        let compared = guest.compare("k").await.unwrap();
        assert!(compared.swap(&too_large).await.is_err());
    }

    #[tokio::test]
    async fn keys_are_listed_a_page_at_a_time() {
        let (table, kv) = store(7);
        let guest = kv.guest("s");
        let total = PAGE as usize + 5;
        for i in 0..total {
            guest.set(&format!("k{i:04}"), b"").await.unwrap();
        }
        let (first, next) = guest.list(None).await.unwrap();
        assert_eq!(first.len(), PAGE as usize);
        let (second, end) = guest.list(next.as_deref()).await.unwrap();
        assert_eq!(end, None);
        let all = [first, second].concat();
        let expected: Vec<_> = (0..total).map(|i| format!("k{i:04}")).collect();
        assert_eq!(all, expected);
        // A name no guest wrote is not passed on as a key.
        table.overwrite("guest/s/", "not hex", vec![]);
        assert!(guest.list(next.as_deref()).await.is_err());
    }

    #[tokio::test]
    async fn keys_and_values_have_limits() {
        let (_, kv) = store(7);
        let alice = kv.user(ALICE);
        let longest = "k".repeat(MAX_KEY);
        let largest = vec![1; MAX_VALUE];
        alice.set(&longest, &largest).await.unwrap();
        assert_eq!(alice.get(&longest).await.unwrap().unwrap(), largest);
        assert!(alice.set("", b"").await.is_err());
        assert!(alice.set(&"k".repeat(MAX_KEY + 1), b"").await.is_err());
        assert!(alice.set("k", &vec![1; MAX_VALUE + 1]).await.is_err());
    }

    /// A write that failed is an error, never a value the guest believes it kept.
    #[tokio::test]
    async fn a_failed_write_is_an_error() {
        let (table, kv) = store(7);
        let alice = kv.user(ALICE);
        table.fail_next_put();
        assert!(alice.set("k", b"v").await.is_err());
        assert_eq!(alice.get("k").await.unwrap(), None);
    }
}
