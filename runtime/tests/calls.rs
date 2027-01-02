//! Guests calling guests, and the KV store: the real server, over TLS, with real components.
//!
//! Users reach `examples/guest-http`, which passes `/call/<guest id>/<method>` on and keeps
//! `/kv/<key>` in the KV store. The guest it calls, `notes`, is `examples/guest-notes`.
//!
//! ```console
//! $ scripts/build-guest.sh http && scripts/build-guest.sh notes
//! $ cargo test -p enclave-runtime --test calls -- --include-ignored
//! ```
//!
//! More than one worker, as in an enclave: a single one that runs a spinning guest looks at its
//! timers only now and then, and here those are what stops the guest.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use enclave_runtime::env::with_settings_section;
use enclave_runtime::keyvalue::memory::MemoryTable;
use enclave_runtime::keyvalue::{KeyValue, KeyValueContext, Table};
use enclave_runtime::testing::{Credential, Enclave, EnclaveBuilder, OPERATOR_MASTER};
use enclave_runtime::{Guest, OperatorMaster, GUEST_ID_SETTING};
use futures::future::join_all;
use nitro_attestation::{guest_pcr, Expectations, VerifyOptions};

const REFUSED: u16 = 409;
const UNKNOWN: u16 = 502;

fn built(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../examples/guest-{name}/target/wasm32-wasip2/release/guest-{name}.wasm"
    ));
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; scripts/build-guest.sh {name}", path.display()))
}

/// `examples/guest-notes`, going by `id` and with `settings` of its own.
fn notes(id: &str, settings: &[(&str, &str)]) -> Guest {
    let settings = [&[(GUEST_ID_SETTING, id)], settings].concat();
    Guest::new(with_settings_section(&built("notes"), &settings)).unwrap()
}

/// An enclave with the guest `notes` beside the one users reach, and the table of its KV store.
fn with_notes() -> (EnclaveBuilder, MemoryTable) {
    let table = MemoryTable::new();
    let builder = Enclave::builder(built("http"))
        .guest(notes("notes", &[]))
        .key_value(Arc::new(table.clone()));
    (builder, table)
}

/// What the guest `notes` keeps, read the way another release would read it.
fn kept(table: &MemoryTable) -> KeyValueContext {
    let master = Arc::new(OperatorMaster::fixed(OPERATOR_MASTER));
    KeyValue::new(Arc::new(table.clone()), master).guest("notes")
}

async fn ticks(table: &MemoryTable) -> usize {
    let ticks = kept(table).get("ticks").await.unwrap();
    ticks.unwrap_or_default().len()
}

/// Wait for `n` more ticks than there have been, and say how long that took.
async fn more_ticks(table: &MemoryTable, n: usize) -> Duration {
    let (from, started) = (ticks(table).await, Instant::now());
    while ticks(table).await < from + n {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the ticks stopped"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    started.elapsed()
}

async fn call(enclave: &Enclave, who: &Credential, method: &str, body: &str) -> (u16, String) {
    let path = format!("/call/notes/{method}");
    enclave.signed(who, "POST", &path, body).await.unwrap()
}

/// Every guest is in the enclave's own attestation, in a register of its own, the lowest hash
/// first. A client that did not pin one of them, or pinned another build, refuses the enclave; and
/// an enclave with one guest attests what it always did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn each_guest_is_attested_in_its_own_register() {
    let verified = |enclave: &Enclave, document: &[u8]| {
        let verify = VerifyOptions {
            trust_root: enclave.trust_root(),
            now: SystemTime::now(),
            allow_untrusted_root: false,
        };
        nitro_attestation::verify(document, &verify).unwrap()
    };
    let check = |enclave: &Enclave, document: &[u8], guests: &[&[u8]]| {
        let guests = guests.iter().map(|guest| guest_pcr(guest).to_vec());
        let pins = Expectations::default().pcr0(enclave.pcr0()).guests(guests);
        verified(enclave, document).expect(&pins, SystemTime::now())
    };

    let (http, notes) = (built("http"), notes("notes", &[]).component);
    let both = with_notes().0.start().await.unwrap();
    let document = attestation(&both).await;
    let mut by_hash = [&http, &notes];
    by_hash.sort_by_key(|guest| hex::encode(nitro_attestation::sha256(guest)));
    let registers = verified(&both, &document).document.pcrs;
    for (index, guest) in (16..).zip(by_hash) {
        assert_eq!(registers[&index], guest_pcr(guest), "PCR{index}");
    }
    assert_eq!(registers.range(16..).count(), 2);
    check(&both, &document, &[&http, &notes]).unwrap();
    check(&both, &document, &[&notes, &http]).unwrap();
    check(&both, &document, &[&http]).unwrap_err();
    check(&both, &document, &[&http, b"another build"]).unwrap_err();

    let alone = Enclave::builder(http.clone()).start().await.unwrap();
    let document = attestation(&alone).await;
    assert_eq!(alone.pcr16(), guest_pcr(&http));
    check(&alone, &document, &[&http]).unwrap();
    check(&alone, &document, &[&http, &notes]).unwrap_err();
}

/// The document an enclave signs for a wallet that wants to register.
async fn attestation(enclave: &Enclave) -> Vec<u8> {
    use base64::Engine as _;
    let registering = enclave_runtime::auth::client::Registering::new();
    let (status, head, body) = enclave
        .request(
            "POST",
            "/auth/register/options",
            &[("content-type", "application/json".into())],
            &registering.options_body().to_string(),
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{body}");
    let mut headers = head.lines().filter_map(|line| line.split_once(": "));
    let (_, document) = headers
        .find(|(name, _)| name.eq_ignore_ascii_case("x-enclave-attestation"))
        .expect("the answer is attested");
    base64::engine::general_purpose::STANDARD
        .decode(document)
        .unwrap()
}

/// The user a called guest sees is the one who signed the request, and each has data of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_call_is_made_for_the_user_who_signed_in() {
    let (builder, table) = with_notes();
    let enclave = builder.start().await.unwrap();
    let (alice, bob) = (
        enclave.enrol().await.unwrap(),
        enclave.enrol().await.unwrap(),
    );
    for who in [&alice, &bob] {
        let seen = call(&enclave, who, "whoami", "").await;
        assert_eq!(seen, (200, who.tenant().to_string()));
    }
    call(&enclave, &alice, "write", "a secret").await;
    call(&enclave, &alice, "write", "another").await;
    call(&enclave, &bob, "write", "bob's").await;
    let read = call(&enclave, &alice, "read", "").await;
    assert_eq!(read, (200, "a secret\nanother\n".into()));
    assert_eq!(call(&enclave, &bob, "read", "").await.1, "bob's\n");

    // A guest replaces only what it has read.
    let raced = call(&enclave, &alice, "race", "").await;
    assert_eq!(raced, (200, "first, then second".into()));

    // Nobody reaches a guest through another without signing in.
    let (status, _, _) = enclave
        .request("POST", "/call/notes/read", &[], "")
        .await
        .unwrap();
    assert_eq!(status, 401);

    // The next release, with another build of the guest, finds what this one kept: its data goes
    // by its id, and not by its hash.
    enclave.stop().await;
    let next = Enclave::builder(built("http"))
        .guest(notes("notes", &[("V", "2")]))
        .key_value(Arc::new(table.clone()))
        .start()
        .await
        .unwrap();
    assert!(!next
        .guests()
        .contains(&guest_pcr(&notes("notes", &[]).component)));
    let key = format!("notes/{}", alice.tenant());
    let found = kept(&table).get(&key).await.unwrap().unwrap();
    assert_eq!(found, b"a secret\nanother\n");
}

/// A guest that is called calls others, for the same user; and what has no user calls nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_that_is_called_can_call() {
    let (builder, table) = with_notes();
    let every = Duration::from_millis(50);
    let builder = builder.guest(notes("archive", &[])).tick_every(every);
    let enclave = builder.start().await.unwrap();
    let alice = enclave.enrol().await.unwrap();

    let seen = call(&enclave, &alice, "ask", "archive/whoami").await;
    assert_eq!(seen, (200, alice.tenant().to_string()));
    call(&enclave, &alice, "write", "in notes").await;
    let read = call(&enclave, &alice, "ask", "archive/read").await;
    assert_eq!(read, (200, String::new()), "each keeps its own data");

    let (status, why) = call(&enclave, &alice, "ask", "nobody/whoami").await;
    assert_eq!(status, REFUSED);
    assert!(why.contains("there is no guest"), "{why}");

    // Round in a circle, the last one waits for the first, which waits for it. It gives up, and
    // everybody hears of it.
    let (status, why) = call(&enclave, &alice, "ask", "notes/whoami").await;
    assert_eq!(status, REFUSED);
    assert!(why.contains("notes is busy"), "{why}");

    call(&enclave, &alice, "next-tick", "call").await;
    more_ticks(&table, 2).await;
    let called = kept(&table).get("called").await.unwrap().unwrap();
    let called = String::from_utf8(called).unwrap();
    assert!(called.contains("Refused"), "{called}");
    assert!(called.contains("signed-in user"), "{called}");
}

/// What goes wrong in a guest is its caller's to hear of, and nobody else's problem.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_that_fails_is_an_error_and_the_next_call_works() {
    let (builder, _) = with_notes();
    let enclave = builder.start().await.unwrap();
    let alice = enclave.enrol().await.unwrap();

    let refused = call(&enclave, &alice, "refuse", "").await;
    assert_eq!(refused, (REFUSED, "no, and nothing was done".into()));

    for broken in ["trap", "spin"] {
        let (status, why) = call(&enclave, &alice, broken, "").await;
        assert_eq!(status, UNKNOWN, "{broken}: {why}");
        assert!(!why.contains("this guest broke"), "{why}");
        let echo = call(&enclave, &alice, "echo", "still here").await;
        assert_eq!(echo, (200, "still here".into()), "after {broken}");
    }

    let most = 4 << 20;
    let (status, answer) = call(&enclave, &alice, "fill", &most.to_string()).await;
    assert_eq!((status, answer.len()), (200, most));
    let (status, _) = call(&enclave, &alice, "fill", &(most + 1).to_string()).await;
    assert_eq!(status, UNKNOWN);
    let (status, _) = call(&enclave, &alice, "echo", &"x".repeat(most + 1)).await;
    assert_eq!(status, REFUSED);
}

/// Each guest has its own settings and secrets and sees nobody else's. What a user's request
/// brings, their files and their wallet's key, stays with the guest that serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_has_only_what_is_its_own() {
    let mut guest = notes("notes", &[("NODE", "regtest")]);
    guest.env.push(("TOKEN".into(), "its secret".into()));
    assert!(!format!("{guest:?} {guest}").contains("secret"));
    let http = [(GUEST_ID_SETTING, "http"), ("MAIN", "1")];
    let enclave = Enclave::builder(with_settings_section(&built("http"), &http))
        .guest(guest)
        .key_value(Arc::new(MemoryTable::new()))
        .start()
        .await
        .unwrap();
    let alice = enclave.enrol().await.unwrap();
    let (_, env) = call(&enclave, &alice, "env", "").await;
    assert_eq!(
        env,
        r#"[("AEGIRA_GUEST_ID", "notes"), ("NODE", "regtest"), ("TOKEN", "its secret")]"#
    );
    let (_, env) = enclave.signed(&alice, "GET", "/env", "").await.unwrap();
    assert_eq!(env, "AEGIRA_GUEST_ID=http\nMAIN=1\n");

    let (_, reached) = call(&enclave, &alice, "reach", "").await;
    let reached: Vec<&str> = reached.lines().collect();
    assert!(reached[0].starts_with("Err("), "{reached:?}");
    assert!(reached[1].starts_with("Err("), "{reached:?}");
}

/// The KV store through the guest that serves users: each user has keys of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn any_guest_can_use_the_key_value_store() {
    let (builder, table) = with_notes();
    let enclave = builder.start().await.unwrap();
    let (alice, bob) = (
        enclave.enrol().await.unwrap(),
        enclave.enrol().await.unwrap(),
    );
    let kv = async |who: &Credential, method: &str, key: &str, value: &str| {
        let path = format!("/kv/{key}");
        enclave.signed(who, method, &path, value).await.unwrap()
    };
    assert_eq!(kv(&alice, "GET", "colour", "").await.0, 404);
    assert_eq!(kv(&alice, "HEAD", "colour", "").await.0, 404);
    assert_eq!(kv(&alice, "PUT", "colour", "green").await.0, 200);
    assert_eq!(kv(&alice, "PUT", "colour", "blue").await.0, 200);
    assert_eq!(kv(&alice, "PUT", "shape", "round").await.0, 200);
    assert_eq!(kv(&bob, "PUT", "colour", "red").await.0, 200);
    assert_eq!(kv(&alice, "GET", "colour", "").await, (200, "blue".into()));
    assert_eq!(kv(&alice, "HEAD", "colour", "").await.0, 200);
    assert_eq!(kv(&bob, "GET", "colour", "").await, (200, "red".into()));
    assert_eq!(kv(&alice, "GET", "", "").await.1, "colour\nshape");
    assert_eq!(kv(&alice, "DELETE", "shape", "").await.0, 200);
    assert_eq!(kv(&alice, "GET", "", "").await.1, "colour");

    // The host sees which keys there are. What it changes, the guest does not get.
    let user = |who: &Credential| format!("user/{}/", who.tenant());
    let (alice_s, colour) = (user(&alice), hex::encode("colour"));
    let listed = table.list(&alice_s, None).await.unwrap();
    assert_eq!(listed, (vec![colour.clone()], false));
    let moved = table.get(&user(&bob), &colour).await.unwrap().unwrap();
    table.overwrite(&alice_s, &colour, moved);
    let (status, why) = kv(&alice, "GET", "colour", "").await;
    assert_eq!(status, 502);
    assert!(why.contains("not what was written"), "{why}");

    let open = async |enclave: &Enclave, name: &str| {
        let who = enclave.enrol().await.unwrap();
        let path = format!("/kv-open/{name}");
        enclave.signed(&who, "GET", &path, "").await.unwrap().1
    };
    assert_eq!(open(&enclave, "default").await, "opened");
    assert_eq!(open(&enclave, "other").await, "Error::NoSuchStore");
    let without = Enclave::builder(built("http")).start().await.unwrap();
    assert_eq!(open(&without, "default").await, "Error::AccessDenied");
}

/// A `tick` with nobody signed in, as soon as the enclave serves and then again and again, whatever
/// the last one came to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_ticks_with_nobody_signed_in() {
    let (builder, table) = with_notes();
    let _once = builder.start().await.unwrap();
    more_ticks(&table, usize::from(ticks(&table).await == 0)).await;
    assert_eq!(ticks(&table).await, 1, "then a minute goes by");

    let (builder, table) = with_notes();
    let every = Duration::from_millis(50);
    let enclave = builder.tick_every(every).start().await.unwrap();
    more_ticks(&table, 3).await;
    for failure in ["fail", "trap"] {
        kept(&table)
            .set("next-tick", failure.as_bytes())
            .await
            .unwrap();
        more_ticks(&table, 3).await;
    }
    enclave.stop().await;
    let stopped = ticks(&table).await;
    tokio::time::sleep(every * 6).await;
    assert!(
        ticks(&table).await <= stopped + 1,
        "a stopped enclave ticks no more"
    );
}

/// Users who take every place there is for requests do not take the other guests'.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn busy_users_do_not_hold_up_the_ticks() {
    let (builder, table) = with_notes();
    let every = Duration::from_millis(50);
    let enclave = builder.tick_every(every).start().await.unwrap();
    let users = join_all((0..8).map(|_| enclave.enrol())).await;
    let users: Vec<Credential> = users.into_iter().map(Result::unwrap).collect();

    // Parked: eight requests that hold their places for 30 seconds.
    let parked = join_all(
        users
            .iter()
            .map(|who| enclave.signed(who, "GET", "/park", "")),
    );
    let ticking = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        more_ticks(&table, 5).await
    };
    tokio::select! {
        _ = parked => panic!("they were to be parked for longer"),
        took = ticking => assert!(took < Duration::from_secs(3), "{took:?}"),
    }
    enclave.stop().await;

    // Calling: each one again as soon as it is answered, so there is always a queue.
    let (builder, table) = with_notes();
    let enclave = builder.tick_every(every).start().await.unwrap();
    let users = join_all((0..8).map(|_| enclave.enrol())).await;
    let users: Vec<Credential> = users.into_iter().map(Result::unwrap).collect();
    let calling = join_all(users.iter().map(|who| async {
        loop {
            assert_eq!(call(&enclave, who, "sleep", "20").await.0, 200);
        }
    }));
    tokio::select! {
        _ = calling => unreachable!("they never stop"),
        took = more_ticks(&table, 5) => assert!(took < Duration::from_secs(5), "{took:?}"),
    }
}

/// One run at a time, whoever calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_has_one_run_at_a_time() {
    let (builder, _) = with_notes();
    let enclave = builder.start().await.unwrap();
    let alice = enclave.enrol().await.unwrap();
    let bob = enclave.enrol().await.unwrap();
    let started = Instant::now();
    let slept = join_all([
        call(&enclave, &alice, "sleep", "300"),
        call(&enclave, &bob, "sleep", "300"),
    ]);
    assert!(slept.await.iter().all(|(status, _)| *status == 200));
    assert!(started.elapsed() >= Duration::from_millis(600));
}

/// A caller that is cut off while the guest it called works does not stop the work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_run_goes_on_when_its_caller_has_gone() {
    let (builder, table) = with_notes();
    let timeout = Duration::from_secs(1);
    let enclave = builder.request_timeout(timeout).start().await.unwrap();
    let alice = enclave.enrol().await.unwrap();
    let cut_off = enclave.signed(&alice, "POST", "/call/notes/sleep", "2500");
    let answer = cut_off.await;
    assert!(!matches!(answer, Ok((200, _))), "{answer:?}");
    assert_eq!(kept(&table).get("slept").await.unwrap(), None);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(kept(&table).get("slept").await.unwrap().unwrap(), b"2500");
}

/// A guest that neither users nor guests could reach stops the boot, and so does one that cannot
/// start. The error says which.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs examples/guest-http and examples/guest-notes built for wasm32-wasip2"]
async fn a_guest_nobody_could_call_stops_the_boot() {
    let refused = async |guest: Vec<u8>| {
        let guest = Guest::new(guest).unwrap();
        let started = Enclave::builder(built("http")).guest(guest).start().await;
        format!("{:#}", started.err().expect("it started"))
    };
    let id = [(GUEST_ID_SETTING, "odd")];
    let empty = with_settings_section(b"\0asm\x0d\x00\x01\x00", &id);
    let err = refused(empty).await;
    assert!(err.contains("starting the guest odd"), "{err}");
    assert!(err.contains("exports `handle`"), "{err}");

    let err = refused(built("notes")).await;
    assert!(err.contains("is there twice"), "{err}");
    let err = refused(with_settings_section(&built("http"), &id)).await;
    assert!(err.contains("users reach exactly one"), "{err}");
}
