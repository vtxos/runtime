# Compatibility

What a Wasm guest gets from `wasi:filesystem`, and where it differs from a local filesystem.

The guest's filesystem is `wasmtime-wasi`'s own implementation over a real directory: its tenant's ZFS dataset, preopened as `/`. Operations behave as they do on a Linux ZFS mount, with the exceptions below. See [STORAGE.md](STORAGE.md) for what is underneath.

## The same as Linux on ZFS

Reads, writes, streams, `stat`, `set-times`, `set-size`, directories, `rename-at` (atomic), `link-at`, `symlink-at` and `readlink-at`, unlinking an open file, `is-same-object` and `metadata-hash` behave as ZFS does. There is no translation layer of our own in between.

## Different

| What | How | Why |
|---|---|---|
| `sync`, `sync-data` | Return without making anything durable (`sync=disabled`). | Durability is the anchor, taken before a response ends, a task's outcome is recorded, or a message reply is sent. A guest cannot be told its write is durable earlier than that, and is never told later. |
| A crash | Goes on from whatever reached the disk: writes no anchor covered may survive in part or not at all — as a crash on a local disk may keep part of an unsynced write. Anchors cover the whole pool, so another request's anchor may already have kept part of an unfinished request's writes. | Nothing unanchored was acknowledged. |
| Paths out of the preopen | `..` past it, absolute paths and symlinks out of it are refused by `cap-std`. | The tenant's directory is a capability. |
| `atime` | Not updated. | Reads must not write. |
| `.zfs` | ZFS's control directory (`snapdir=hidden`) may be reachable by name inside a tenant's own dataset. It holds nothing: no snapshots are taken. | A ZFS default, not exercised by the tests. |

## Not available

Shared memory, `mmap` and advisory locks are not in WASI, so SQLite needs `locking_mode=EXCLUSIVE` and `temp_store=MEMORY`, and cannot use WAL. See [STORAGE.md](STORAGE.md#running-sqlite).

## Storage format versions

| Layout | |
|---|---|
| v1 | One ZFS pool for the whole enclave, its anchors under `{prefix}zfs/`. Retired. |
| v2 | A control pool and a pool per tenant keyed from a release, anchors under `{prefix}zfs/control/` and `{prefix}zfs/pools/<id>/`. Retired. |
| Current | A pool per tenant, keyed from its owner, its anchors (`ZFSANCH3`) and generations under `{prefix}zfs/pools/<pool_id>/`; the registry (`tenants/`, `regions/`, `revoked/`) and each release's own keys (`versions/<vid>/`) in the roots bucket. See [STORAGE.md](STORAGE.md). |

This runtime has **no check for an older layout**: nothing in it looks for a v1 or v2 store, so nothing refuses one. Do not boot it against one.

### Moving from an older store

There is no in-place migration: the layouts put the bytes in different places, and v1 and v2 pools are keyed from a release, not from their owners. The procedure is offline and keeps the original until the new store is proven:

1. Leave the old EBS volume and its roots-bucket prefix **untouched**: do not boot this runtime against them.
2. Bring this runtime up on a **new** volume and a **new** bucket prefix.
3. Re-establish each tenant from the application's own source of truth, or copy guest data out of the old store with a one-off reader for its layout and back in through this runtime. Tenant pools are created on first use.
4. Retire the old volume and prefix only once the new store is verified serving.

## Test coverage

The runtime's in-process suites run guests over a plain directory standing in for the pool (`zfs::Disk::Directory`):
- tenant isolation, including a hostile guest's escape attempts;
- restarts;
- background tasks, against an in-memory table, scheduler and queue, and devices;
- streaming responses over HTTP/1.1, HTTP/2 and gRPC.

ZFS itself (the anchor, crash recovery, rollback and fork refusal) is exercised in the QEMU emulator by [`run-zfs-spike.sh`](../tests/qemu/run-zfs-spike.sh) and the end-to-end suite.
