//! `wasi:keyvalue/store`: somewhere to keep data that is not sensitive, for any guest.
//!
//! The values live in a bucket of their own, `<name>-kv`, apart from the tenants' pools and with
//! nothing anchored behind them. That is what makes it simple: no size to fix in advance, and no
//! signed-in user needed to open it, so a guest that is called ([`crate::calls`]) can keep its data
//! here and find it again at its next `tick`.
//!
//! What a guest may count on against the host, which runs the bucket:
//!
//! - it cannot read a value, alter one, or move it to another key. Each is sealed with AES-256-GCM
//!   for its own name, under a key derived from the operator master. Every release reads the same
//!   master, so a new one opens what the last one wrote;
//! - it **can** see the keys, delete a value, and put back an older one. Data that must not go back
//!   in time belongs in the guest's files, which are anchored.
//!
//! Serving a tenant's request, a guest reaches that tenant's keys; called, it reaches its own. Which
//! of the two it is, and whose, is the runtime's to say: there is one bucket to open, [`BUCKET`], and
//! no way to name anybody else's.

use std::sync::Arc;

use anyhow::{anyhow, ensure, Context, Result};
use aws_lc_rs::aead::LessSafeKey;
use wasmtime::component::{ComponentType, Linker, Lower, Resource, ResourceType};
use wasmtime::StoreContextMut;
use zeroize::Zeroizing;

use crate::keys::OperatorMaster;
use crate::state::State;
use crate::store::backend::{Backend, ListBlobsInput, PutBlobInput};
use crate::store::crypto::keys::{aes_key, hkdf_raw};
use crate::store::crypto::seal::{seal, unseal};
use crate::store::StoreError;

/// The one bucket there is to open.
pub const BUCKET: &str = "default";

/// The largest value a guest may keep.
pub const MAX_VALUE: usize = 4 << 20;

/// The longest key, in bytes. Written in hex it is twice that, and S3 takes names of 1024.
const MAX_KEY: usize = 255;

/// The most keys one `list-keys` answers with: as many as S3 lists at once.
const PAGE: u32 = 1000;

/// The HKDF salt of the keys values are sealed under.
const SALT: &[u8] = b"aegira/keyvalue/v1";

/// The deployment's KV store: its bucket, and what its values are sealed from.
pub struct KeyValue {
    backend: Arc<dyn Backend>,
    master: Arc<OperatorMaster>,
}

impl KeyValue {
    pub fn new(backend: Arc<dyn Backend>, master: Arc<OperatorMaster>) -> Arc<Self> {
        Arc::new(KeyValue { backend, master })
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
/// A value is kept as `<scope><key in hex>`, which is also what it is sealed for, so the host
/// cannot pass one key's value off as another's.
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

    fn object(&self, key: &str) -> Result<String> {
        ensure!(
            (1..=MAX_KEY).contains(&key.len()),
            "a key is 1 to {MAX_KEY} bytes, not {}",
            key.len()
        );
        Ok(format!("{}{}", self.scope, hex::encode(key)))
    }

    /// The key whose value is at `object`.
    fn key(&self, object: &str) -> Result<String> {
        object
            .strip_prefix(&self.scope)
            .and_then(|name| hex::decode(name).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .with_context(|| format!("{object} is in the bucket, and no guest wrote it"))
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let object = self.object(key)?;
        // Past the largest sealed value and no further, whatever the host put there: what is cut
        // off does not open.
        let most = 0..(MAX_VALUE + 1024) as u64;
        let sealed = match self.store.backend.get_blob(&object, Some(most)).await {
            Ok(found) => found.body,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(anyhow!(e).context("reading a value")),
        };
        let value = unseal(&self.sealing_key().await?, object.as_bytes(), &sealed)
            .with_context(|| format!("the value of {key:?} is not what was written there"))?;
        Ok(Some(value))
    }

    /// Returns once the value is stored. An error leaves it open whether it was.
    // ponytail: last write wins. A request S3 kept after the SDK gave up on it could still land on
    // a later one; an If-Match on what was read closes that, and lets two enclaves share a bucket.
    pub async fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        ensure!(
            value.len() <= MAX_VALUE,
            "a value is at most {MAX_VALUE} bytes, not {}",
            value.len()
        );
        let object = self.object(key)?;
        let sealed = seal(&self.sealing_key().await?, object.as_bytes(), value)?;
        let put = PutBlobInput::new(object, sealed.into());
        self.store
            .backend
            .put_blob(put)
            .await
            .context("storing a value")?;
        Ok(())
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        match self.store.backend.delete_blob(&self.object(key)?).await {
            Ok(()) | Err(StoreError::NotFound) => Ok(()),
            Err(e) => Err(anyhow!(e).context("deleting a value")),
        }
    }

    /// A page of this guest's keys in order, those after `after`, and where the next page starts.
    pub async fn list(&self, after: Option<&str>) -> Result<(Vec<String>, Option<String>)> {
        let after = after.map(|key| self.object(key)).transpose()?;
        let page = ListBlobsInput {
            prefix: &self.scope,
            max_keys: Some(PAGE),
            start_after: after.as_deref(),
            ..Default::default()
        };
        let page = self.store.backend.list_blobs(page).await;
        let page = page.context("listing keys")?;
        let keys = page.items.iter().map(|item| self.key(&item.key));
        let keys = keys.collect::<Result<Vec<_>>>()?;
        let next = keys.last().filter(|_| page.is_truncated).cloned();
        Ok((keys, next))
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

/// The guest is told what went wrong in a sentence, and the log the rest.
fn answer<T>(result: Result<T>) -> (std::result::Result<T, Error>,) {
    (result.map_err(|e| {
        tracing::warn!(error = %format!("{e:#}"), "a guest's key-value call failed");
        Error::Other(e.to_string())
    }),)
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

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::backend::memory::MemoryBackend;

    const ALICE: [u8; 16] = [0xa1; 16];
    const BOB: [u8; 16] = [0xb0; 16];

    /// `a ledger` at the guest `settlement`'s key `channel`, under the master `[7; 32]` and the
    /// nonce `000102…0b`. Made outside this crate, by Python's `cryptography`.
    const SEALED: &str = "000102030405060708090a0ba568f7d19aba02d992317c62f1b3c2020f23d7aa255514a2";

    fn store(master: u8) -> (MemoryBackend, Arc<KeyValue>) {
        let bucket = MemoryBackend::new();
        let master = Arc::new(OperatorMaster::fixed([master; 32]));
        let store = KeyValue::new(Arc::new(bucket.clone()), master);
        (bucket, store)
    }

    async fn raw(bucket: &MemoryBackend, object: &str) -> bytes::Bytes {
        bucket.get_blob(object, None).await.unwrap().body
    }

    async fn overwrite(bucket: &MemoryBackend, object: &str, body: bytes::Bytes) {
        let put = PutBlobInput::new(object, body);
        bucket.put_blob(put).await.unwrap();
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

    /// The host runs the bucket. What it changed, moved to another key, took from another guest or
    /// kept from another deployment does not open.
    #[tokio::test]
    async fn a_value_the_host_touched_is_refused() {
        let (bucket, kv) = store(7);
        let alice = kv.user(ALICE);
        alice.set("one", b"1").await.unwrap();
        alice.set("two", b"2").await.unwrap();
        kv.user(BOB).set("one", b"3").await.unwrap();
        let (one, two) = (alice.object("one").unwrap(), alice.object("two").unwrap());
        let theirs = kv.user(BOB).object("one").unwrap();
        let sealed = raw(&bucket, &one).await;

        let mut altered = sealed.to_vec();
        *altered.last_mut().unwrap() ^= 1;
        for body in [
            altered.into(),
            raw(&bucket, &two).await,
            raw(&bucket, &theirs).await,
            bytes::Bytes::new(),
            sealed.slice(..sealed.len() - 1),
        ] {
            overwrite(&bucket, &one, body).await;
            let err = alice.get("one").await.unwrap_err().to_string();
            assert!(err.contains("not what was written"), "{err}");
        }
        // Untouched, it still opens; and under another operator master it does not.
        overwrite(&bucket, &one, sealed).await;
        assert_eq!(alice.get("one").await.unwrap().unwrap(), b"1");
        let master = Arc::new(OperatorMaster::fixed([8; 32]));
        let other = KeyValue::new(Arc::new(bucket), master);
        assert!(other.user(ALICE).get("one").await.is_err());
    }

    /// Any release must open what another wrote, so where a value is kept and how it is sealed
    /// never change.
    #[tokio::test]
    async fn the_format_is_fixed() {
        let (bucket, kv) = store(7);
        let object = "guest/settlement/6368616e6e656c";
        overwrite(&bucket, object, hex::decode(SEALED).unwrap().into()).await;
        let guest = kv.guest("settlement");
        assert_eq!(guest.get("channel").await.unwrap().unwrap(), b"a ledger");
        assert_eq!(
            kv.user(ALICE).object("channel").unwrap(),
            "user/a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1/6368616e6e656c"
        );
    }

    #[tokio::test]
    async fn keys_are_listed_a_page_at_a_time() {
        let (bucket, kv) = store(7);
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
        overwrite(&bucket, "guest/s/not hex", bytes::Bytes::new()).await;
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
        let (bucket, kv) = store(7);
        let alice = kv.user(ALICE);
        bucket.fail_next_put(StoreError::Io("down".into()));
        assert!(alice.set("k", b"v").await.is_err());
        assert_eq!(alice.get("k").await.unwrap(), None);
    }
}
