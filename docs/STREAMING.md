# Bidirectional streams

A signing session is interactive: each round's messages depend on the last
round's replies. That needs a channel open in both directions at once, not a
sequence of requests. This is how one works here, what opening one is allowed
to authorize, and what it costs.

The prototype carries **no cryptography**. `examples/guest-grpc` exchanges
dummy signing-session messages so the transport and the authorization are
settled before a key depends on either.

## What works

There are two ways to serve one, by what the guest exports.

**`enclave:rpc/service`: the runtime ends gRPC** ([`wit/rpc`](../wit/rpc/rpc.wit)).
The guest's `call` gets the method and a stream of the client's messages,
already deframed, and returns a stream of replies and a future for its status.
The runtime frames the replies, sends the status as `grpc-status` and
`grpc-message` trailers, and refuses a compressed, oversized or truncated frame
itself. The guest has no HTTP or gRPC code at all.
[`examples/guest-grpc`](../examples/guest-grpc/) and
[`examples/guest-signer`](../examples/guest-signer/) are built this way. It is the component model's async ABI (WASI 0.3's streams and
futures), which the runtime's engine enables for every guest.

**`wasi:http/incoming-handler`: the guest serves HTTP itself.** It holds the
request body and the response body at the same time and answers each message as
it arrives. This is specified behaviour rather than a trick: `wasi:http`'s
`response-outparam.set` is documented to *"allow execution to continue after
the response has been sent"*, and `incoming-request.consume` borrows the request
rather than consuming it, so the two resource trees are independent.

Either way, the response head goes out before the first message, and the end of
the response (the trailers) waits until the tenant's writes are anchored.

The runtime negotiates HTTP/2 by ALPN, per connection. There is no
configuration for it, and HTTP/1.1 clients are unaffected.

## Authorization: one model, and what it names

A stream and an ordinary request are approved the same way. That unification is
recent and deliberate: a stream's body **is** its message sequence, so it could
never be bound by a body hash, and rather than keep a second weaker path for it,
the approval now names something both shapes have — the interaction.

```console
POST /auth/request/options   { group_key, method, path, query }  →  { challenge_id }
        ↓                     response is attested: check it, pin the certificate,
        ↓                     sign the challenge and the interaction with the wallet share
POST /auth/request/verify    { challenge_id, signature, ecdh }   →  { token, expires_in_secs, ecdh }
        ↓
<the interaction>            Authorization: Bearer <token>
```

### What it authorizes

**One interaction, at that method, path and query.** Not one message, and not
one payload.

The token commits to no bytes. A token issued for `POST /sign` authorizes
whatever body follows, so a client compromised between the approval and the
request can substitute the payload — the runtime will not catch it, because it
is no longer looking. That is the trade this model makes, and it is stated here
rather than left to be discovered.

What the runtime still refuses: moving a token to another route, spending one
twice, spending one after it expires, and spending one belonging to another
tenant. Redeeming removes it before anything about it is checked, so two callers
racing one token have exactly one winner and a token offered for the wrong route
is spent by the attempt.

### Per-message approval: not built

If a guest wants "the person approved *these bytes*", it must obtain that
itself, per message, inside the interaction. **The runtime cannot do it**: it
hands the body through without reading it, and teaching it to parse a guest's
message format would make it care about a protocol it deliberately knows
nothing about.

**No guest does it yet.** An approval is a BIP-340 signature by the owner's
share of the wallet key. `enclave:signer`'s `wallet-key` gives a guest the
public key package, with the owner's verifying share. So a guest could check
such a signature itself. What it would have to add is freshness: a challenge of
its own for each message, used once, because the runtime's challenges are not
visible to it.

`examples/guest-grpc` deliberately carries **no** approval fields on
`ClientMsg`. An earlier draft carried `challenge_id` and `assertion` and refused
messages without them, which promised a check nothing performed; fields that
look like a credential and are never verified read as a guarantee, and are worse
than their absence.

**It should be designed before a real key depends on it**, because until then
"someone opened an interaction" is the only thing between a compromised client
and whatever the guest will do.

### What a stolen token buys

It is single-use, expires in 60 seconds, and
is bound to one route. Spending one gets: one interaction with that tenant's
guest, and whatever the guest will do
without a further check. It gets nothing about another tenant, and no replay —
the token is gone the moment it is used.

## What it costs: one stream occupies one tenant slot

Concurrency is **one active guest handler per tenant**. That is the isolation
model, not a limit to be raised — a tenant's SQLite database is only safe
because exactly one of their requests is ever in flight (WASI has no `fcntl`,
so `locking_mode=EXCLUSIVE` is the only option).

A stream is a request. **An open stream holds its tenant's slot for its entire
life**, and that tenant's next request waits behind it. Different tenants are
unaffected and run concurrently.

Anonymous callers share a single lock, so a stream with no gate configured
holds every other anonymous caller behind it until it ends. Nothing refuses
it: a deployment without a gate is a development arrangement, and says so at
startup.

## Lifetime and failure

| event | what happens |
|---|---|
| **half-close** (client sends END_STREAM) | the orderly end: the guest's request stream ends, it finishes, and its status goes out as `grpc-status` trailers |
| **client cancels or disconnects** | the guest's next write fails, the call ends, the instance is dropped and never reused, the tenant lock frees |
| **head timeout** (`request_timeout`) | bounds only the *response head*. It does not apply once the head is out, so it never ends a healthy stream |
| **no traffic either way** | the epoch watchdog asks whether bytes moved, not how long the call ran. Sustained silence while executing wasm ends the call |
| **interaction deadline** (300s) | a wall clock, checked whether or not wasm is executing — so it reaches a guest blocked in a host call, which the epoch never can. Ends the interaction and frees the tenant |
| **guest spins** | trapped by the epoch, on the same schedule as before streams existed |
| **guest traps** | the instance is discarded, never reused — a partially-executed call leaves a store that cannot be re-entered |
| **`grpc-timeout` header** | **not enforced by the runtime.** A `wasi:http` guest gets the header and owns it; an `enclave:rpc` guest never sees headers. The runtime's deadlines are its own, so a client cannot lengthen them |
| **`wasi:http` 600s between-bytes** | hardcoded in `wasmtime-wasi-http` and not configurable. A ceiling above ours |
| **request body over 8 MiB** (`wasi:http` guest) | declared up front → 413 before any instance exists; otherwise the guest's read of the body fails with `HttpRequestBodySize`. An `enclave:rpc` guest's messages are capped one by one instead |
| **sized response over 8 MiB** | a `Content-Length` the runtime will not hold → 502, declared or found out while collecting; a response without `Content-Length` streams unbounded |
| **instance over 128 MiB** | `memory.grow` fails inside the guest, that call ends, nothing else notices |
| **every instance in use** | a ninth request instance waits 5 s for one, then 503 |

## Sessions, retries, duplicates

The `session_id` is the client's; the runtime never reads it. A stream that
dies takes its in-memory session with it — **nothing about a session survives a
stream except what the guest committed to storage**, which is the same rule as
every other request.

The runtime does not retry, resume, or deduplicate anything. **There is no
exactly-once guarantee and no automatic replay of signing rounds.** A client
that reconnects opens a *new* stream with a *new* approval, and
any message it re-sends is simply a new message.
Duplicates are the guest's to detect by sequence number, and its round handling
must be idempotent because the transport promises nothing.

## Attestation

A stream carries no document of its own. The client verified one on the
challenge for the sign-in that bought its token, against the nonce it chose and
the leaf from its own handshake, and pinned that certificate. It opens the stream on a connection
serving the same certificate, and TLS proves the peer still holds its key. That
is all done **before it sends anything signing-sensitive**.

**The document attests the connection**: that this enclave terminates it and is
alive now. It says nothing about individual messages and nothing about signing
results.

## Known limits

- **A signing guest alternates.** A signing round reads and writes in turn,
  which a request/response signing protocol is. An `enclave:rpc` guest has two
  independent streams and may write while a read is pending; a `wasi:http`
  guest written as one body polling the other cannot.
- **Per-message authorization is not built.** See above.
- **`grpc-timeout` is never enforced.** The runtime's deadlines are its own so a
  client cannot lengthen them by asking. A `wasi:http` guest may interpret a
  client's deadline; an `enclave:rpc` guest is not told it.
- **HTTP/1.1 trailers need a `Trailer:` header** or hyper drops them silently.
  The runtime sends one for an `enclave:rpc` guest; a `wasi:http` guest must
  set its own. HTTP/2 needs no such thing.
