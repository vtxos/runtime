# Guests

An enclave runs one guest or several, up to 16. Each is a WASI component in a file of its own, measured into a register of its own. They all get the same treatment: what one may do in a run depends on what started the run, not on which guest it is.

- [The files](#the-files)
- [Which register](#which-register)
- [The guest id](#the-guest-id)
- [What a run can use](#what-a-run-can-use)
- [Calling another guest](#calling-another-guest)
- [Ticks](#ticks)
- [The KV store](#the-kv-store)
- [Secrets](#secrets)
- [Deploying](#deploying)
- [Limits](#limits)

## The files

Every `.wasm` file directly in `guest/` of the roots bucket is a guest. Other files there, and folders, are ignored. Together the guests may come to 64 MiB.

Users reach one of them: the guest that exports `wasi:http/incoming-handler` or `enclave:rpc/service`. Exactly one has to. Every other guest exports `handle` and `tick` ([`wit/calls`](../wit/calls/calls.wit)) and has a guest id, so that guests can call it. A guest that nobody could reach stops the boot.

## Which register

The runtime hashes each file with SHA-256 and sorts the hashes. The guest with the lowest hash goes into PCR16, the next into PCR17, and so on up to PCR31. Each register is extended once and locked, all before the enclave asks KMS for anything. Registers without a guest stay unlocked, so they appear in no attestation.

File names and the order of the bucket change nothing. A guest measures to the same value in any register, and `nitro-attest` prints where each one lands:

```console
$ nitro-attest --measure operator.wasm settlement.wasm
{"sha256": "…", "PCR16": "…"}
{"sha256": "…", "PCR17": "…"}
```

Three things follow:

- **Replacing one guest can move the others.** The new file has another hash, so it may sort elsewhere. Take the values for a key policy from `--measure` over all the files, each time.
- **Clients pin a set, not registers.** `nitro-attest` takes a `--guest-pcr` for every guest, in any order, and [`enclave-client`](../crates/enclave-client/src/connection.rs) a list. They refuse an enclave that runs another guest, one guest more, or one fewer.
- **A release is PCR0 and every guest's register**, in order: its id is `sha256(pcr0 ‖ pcr16 ‖ pcr17 …)`. With one guest that is what it always was.

## The guest id

A guest's settings give it its id, in the file that is measured:

```bash
tests/qemu/guest-env.py settlement.wasm AEGIRA_GUEST_ID=settlement
```

It is 1 to 32 lowercase letters, digits and hyphens, and no two guests of an enclave may have the same. Other guests call it by this id, its part of the KV store is kept under it, and its secrets are named by it. The id is not the hash, because the hash changes with every update: the next version of a guest keeps its callers and its data by keeping its id.

A guest that only serves users needs none.

## What a run can use

Every run gets a fresh instance with its own memory, the guest's own settings and secrets, `wasi:http` out, and logs and telemetry. The rest depends on what started it:

| What started the run | Files, and the wallet's key | KV store | Can call other guests |
|---|---|---|---|
| A signed-in user's request | The user's | The user's part | Yes, for that user |
| A call from another guest | None | The guest's own part | Yes, for the same user |
| `tick` | None | The guest's own part | No |
| `run-task` ([background tasks](BACKGROUND_TASKS.md)) | The user's | The user's part | No |
| A request without a user | None | None | No |

## Calling another guest

```rust
use enclave_wit::enclave::calls::caller;

let answer = caller::call("settlement", "accept", &message)?;
```

The guest that is called implements [`enclave_wit::callee`](../wit/src/lib.rs):

```rust
struct Settlement;

impl enclave_wit::callee::Guest for Settlement {
    fn handle(user: String, method: String, request: Vec<u8>) -> Result<Vec<u8>, String> { … }
    fn tick() -> Result<(), String> { … }
}

enclave_wit::callee::export!(Settlement);
```

[`guest-notes`](../examples/guest-notes/src/main.rs) is a whole one, and [`guest-http`](../examples/guest-http/src/main.rs) calls it.

- **The runtime says whose call it is.** `user` is the tenant of the signed-in user whose request set the first call off, as 32 hex digits. No guest can name another, so it cannot act on anybody else's data. A call that leads to more calls passes the same user on.
- **One run at a time for each guest**, in order of arrival, ticks included. A guest can read its data, decide and write it back with nothing happening in between.
- **A run that has begun goes on**, also when its caller has gone.
- **Two errors.** `refused` means nothing was done. `unknown` means the guest stopped before it answered, and may have done what it was asked: call again, with a message it can recognise. So a guest returns an error from `handle` only when it did nothing. When it cannot tell, for example because a KV write failed, it traps.

A guest that calls itself, or one that is waiting for it, is refused once the wait for a turn is over.

## Ticks

`tick` runs when the enclave starts serving and every minute after that, with nobody signed in. What a guest has to do on time belongs here. It waits its turn with the calls, so calls cannot keep it from running, and a tick that fails is logged and followed by the next.

The parent cannot delete or delay a tick, as it can a [background task](BACKGROUND_TASKS.md), except by stopping the enclave. Keep each one short: calls wait while it runs.

## The KV store

`wasi:keyvalue/store` ([WIT](../wit/keyvalue/store.wit)), for any guest: `open("default")`, then `get`, `set`, `delete`, `exists` and `list-keys`, and `swap` of [`wasi:keyvalue/atomics`](../wit/keyvalue/atomic.wit). A `set` or `swap` that returned is stored. `ENCLAVE_KV` turns it on; without it, `open` is refused.

It is kept in DynamoDB. It needs no signed-in user and has no fixed size, and the next release opens what the last one wrote. A key is at most 255 bytes and a value 384 KiB.

With `set` and `delete`, the last one wins. To change what it read, a guest uses compare-and-swap: `Cas::new` reads the value, and `swap` replaces it only if it is still there. If not, nothing is stored, and the guest gets the newer value to decide anew. That also stops a write of an earlier run that arrives late.

The store is for data that is not sensitive. Against the parent, which has the same access to the table:

| The parent can | The parent cannot |
|---|---|
| See which keys there are, and how large the values are | Read a value |
| Delete a value | Alter one |
| Put back an older value | Move one to another key, user or guest |

Values are sealed with AES-256-GCM for their own name, under a key derived from the operator master for that user or guest alone. Anything that must not go back in time, and any private key, belongs in the guest's [files](STORAGE.md) or its secrets.

## Secrets

`ENCLAVE_GUEST_SECRETS` names each secret by the guest it is for: `settlement/NODE_PASSWORD=<sha256>` is handed to the guest with the id `settlement` and to no other, and a bare `NAME=<sha256>` to the guest that has no id. The ciphertext is at `/<name>/guest-secret/settlement/NODE_PASSWORD` in SSM. A secret for a guest that is not there stops the boot.

## Deploying

For a deployment with one guest, nothing changes. With more:

1. **Upload every guest** to `guest/` in the roots bucket, and delete the version each one replaces. Two versions of a guest have the same id, and the enclave refuses to start with both.
2. **Pin every guest in the operator master's KMS policy**, next to PCR0, with the values of `nitro-attest --measure` over all the files. A policy that leaves one out lets the parent swap that guest's file and still be given the master.
3. **Close the register after the last guest** in the same policy. The parent can add a file to the bucket, and its guest takes a register the policy says nothing about. For two guests:

   ```json
   "Null": { "kms:RecipientAttestation:PCR18": "true" }
   ```

   What an added guest could do is little: clients refuse the enclave, no approved guest calls it, and it reaches nobody else's data. This has not been tried against the real KMS.
4. **Pin every guest in the clients.**
5. **With `ENCLAVE_KV`, make the `<name>-kv` DynamoDB table**, with the string `pk` as its partition key and the string `sk` as its sort key, and allow the instance role `dynamodb:GetItem`, `PutItem`, `DeleteItem` and `Query` on it. The enclave does not start without it.

## Limits

| | |
|---|---:|
| Guests | 16 |
| All guest files together | 64 MiB |
| A message, or an answer | 4 MiB |
| Wait for a guest's turn | 10 s |
| One run of a guest that is called, with the calls it makes | 15 s |
| Time between ticks | 60 s |
| A KV key | 255 bytes |
| A KV value | 4 MiB |

The mobile binding ([`vtxos-uniffi`](../clients/react-native/rust/vtxos-uniffi/)) takes one PCR16, so it refuses an enclave with several guests.

Two enclaves of one deployment must not run at once: a KV write replaces whatever is there, and the one run at a time is per enclave.
