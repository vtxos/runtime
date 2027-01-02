//! A guest that other guests call, and that keeps its data in the KV store.
//!
//! It is a shared notebook. A call to `write` adds the message to the notes of the user it was
//! made for, and `read` gives them back. Two things are worth copying from it:
//!
//! - it takes `user` from the runtime and never from the message, so nobody writes in anybody
//!   else's notes;
//! - it reads, changes and writes back without a lock, because the runtime has one run of it at a
//!   time. It swaps the notes for the changed ones instead of setting them, which also keeps out a
//!   write of an earlier run that arrives late.
//!
//! Its guest id is a setting in its file, as any guest's is: `AEGIRA_GUEST_ID=notes`.
//!
//! The rest of the methods are what the runtime's own tests need of a guest that is called
//! (runtime/tests/calls.rs): to refuse, to break, never to return, to call another.

use std::time::Duration;

use enclave_wit::callee::enclave::calls::caller;
use enclave_wit::callee::wasi::keyvalue::atomics::{swap, Cas, CasError};
use enclave_wit::callee::wasi::keyvalue::store::{self, Bucket};
use enclave_wit::callee::Guest;

/// It panics when the store fails, on purpose: that is what a guest does when it cannot tell
/// whether its work was done. The runtime tells the caller that it does not know either.
fn bucket() -> Bucket {
    store::open("default").expect("this guest needs the KV store")
}

fn read(key: &str) -> Vec<u8> {
    bucket().get(key).expect("reading").unwrap_or_default()
}

fn write(key: &str, value: &[u8]) {
    bucket().set(key, value).expect("writing")
}

struct Notebook;

impl Guest for Notebook {
    fn handle(user: String, method: String, request: Vec<u8>) -> Result<Vec<u8>, String> {
        let text = || String::from_utf8(request.clone()).map_err(|e| e.to_string());
        let notes = format!("notes/{user}");
        match method.as_str() {
            "write" => {
                let cas = Cas::new(&bucket(), &notes).expect("reading");
                let before = cas.current().expect("reading").unwrap_or_default();
                let all = [before, request, b"\n".to_vec()].concat();
                swap(cas, &all).expect("writing");
                Ok(all)
            }
            "read" => Ok(read(&notes)),

            // Two that read the same: the first to write wins, and the other gets to see it.
            "race" => {
                let compare = || Cas::new(&bucket(), "race").expect("reading");
                let (first, second) = (compare(), compare());
                swap(first, b"first").expect("writing");
                let Err(CasError::CasFailed(now)) = swap(second, b"second") else {
                    return Err("the second replaced what it had not read".into());
                };
                let seen = now.current().expect("reading").unwrap_or_default();
                swap(now, &[&seen, &b", then second"[..]].concat()).expect("writing");
                Ok(read("race"))
            }

            "whoami" => Ok(user.into_bytes()),
            "echo" => Ok(request),
            "refuse" => Err("no, and nothing was done".into()),
            "trap" => panic!("this guest broke"),
            "spin" => loop {
                std::hint::spin_loop();
            },
            // Waits that many milliseconds, then writes down that it got there.
            "sleep" => {
                let millis = text()?.parse().map_err(|_| "how many milliseconds?")?;
                std::thread::sleep(Duration::from_millis(millis));
                write("slept", &request);
                Ok(Vec::new())
            }
            // How many bytes to answer with.
            "fill" => Ok(vec![7; text()?.parse().map_err(|_| "how many bytes?")?]),
            "env" => {
                let mut vars: Vec<_> = std::env::vars().collect();
                vars.sort();
                Ok(format!("{vars:?}").into_bytes())
            }
            // `<guest id>/<method>`, which another guest is asked and nothing is sent to.
            "ask" => {
                let asked = text()?;
                let (guest_id, method) = asked.split_once('/').ok_or("ask whom?")?;
                caller::call(guest_id, method, b"").map_err(|e| format!("{e:?}"))
            }
            // What a request leaves with the guest that serves it: what answers is the runtime,
            // and each has to be a refusal.
            "reach" => {
                let key = enclave_wit::enclave::signer::wallet::wallet_key();
                let key = key.map(|key| key.group_key);
                let files = std::fs::write("/file", b"").map_err(|e| e.kind());
                Ok(format!("{key:?}\n{files:?}").into_bytes())
            }
            // What the next `tick` does.
            "next-tick" => {
                write("next-tick", &request);
                Ok(Vec::new())
            }
            _ => Err(format!("no method {method}")),
        }
    }

    fn tick() -> Result<(), String> {
        let count = read("ticks").len() + 1;
        write("ticks", &vec![b'.'; count]);
        let next = read("next-tick");
        write("next-tick", b"");
        match next.as_slice() {
            b"fail" => Err("this tick failed".into()),
            b"trap" => panic!("this tick broke"),
            // Nobody has signed in, so there is nobody to call another guest for.
            b"call" => {
                let called = caller::call("notes", "whoami", b"");
                write("called", format!("{called:?}").as_bytes());
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

enclave_wit::callee::export!(Notebook);

fn main() {}
