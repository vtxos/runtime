//! Guests calling guests.
//!
//! A guest calls another one in its enclave by that one's guest id ([`crate::guest`]), through
//! `enclave:calls/caller`. What a guest exports to be called is in wit/calls/calls.wit:
//!
//! - `handle` answers a call: whose it is, a method and a message;
//! - `tick` is the runtime's to call, when the enclave starts serving and every minute after that,
//!   with nobody signed in. What a guest has to do on time, it does there.
//!
//! What a guest that is called can rely on:
//!
//! - **The runtime says whose call it is.** That is the user who signed in and whose request set
//!   the first call off. Every call that one leads to is for the same user, and no guest can name
//!   another, so it cannot act on anybody else's data. So there are calls only while a signed-in
//!   user is being served: an anonymous request, a background task and a `tick` cannot make one.
//! - **One run of it at a time**, in order of arrival, `tick` included. It may read its data,
//!   decide, and write it back with nothing happening in between, and calling it often does not
//!   keep it from its `tick`.
//! - **A run that has begun goes on** until it ends or its time is up, whether or not the guest
//!   that called is still there to hear the answer.
//!
//! Every run gets a fresh instance, as every request does. It has the guest's own settings and
//! secrets, the guest's own part of the KV store ([`crate::keyvalue`]) and `wasi:http` out. What a
//! user's request brings with it stays with the guest that serves the request: the user's files
//! and their wallet's key.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use wasmtime::component::{
    Component, ComponentNamedList, ComponentType, Instance, InstancePre, Lift, Linker, Lower,
    TypedFunc,
};
use wasmtime::{Engine, Store};

use crate::guest::{Guest, GUEST_ID_SETTING};
use crate::keyvalue::{KeyValue, KeyValueContext};
use crate::linker::build_linker;
use crate::run::GuestEnvironment;
use crate::state::State;
use crate::telemetry::{Invocation, Telemetry};
use crate::tenant::ANONYMOUS;

/// The largest message or answer a call carries.
const MAX_MESSAGE: usize = 4 << 20;

/// How long a call waits for its turn. Past it the call is refused, and nothing was done. That is
/// also what a guest hears that calls itself, or one that is waiting for it.
///
/// This and [`RUN_LIMIT`] together are less than a request has for its own answer
/// ([`crate::serve::http`]), so a guest that called one that hangs is still there to say so.
const TURN_LIMIT: Duration = Duration::from_secs(10);

/// How long one run may take, the calls it makes included.
const RUN_LIMIT: Duration = Duration::from_secs(15);

/// A run's answer, as its export gives it.
type Answer<T> = std::result::Result<T, String>;

/// The guests that can be called, compiled and ready.
pub struct Guests {
    callable: Vec<Arc<Callable>>,
    /// How often each has its `tick`.
    every: Duration,
}

struct Callable {
    id: String,
    pre: InstancePre<State>,
    environment: GuestEnvironment,
    key_value: Option<KeyValueContext>,
    telemetry: Telemetry,
    /// Held by the one run there is at a time. Tokio hands it on in the order it was asked for.
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Guests {
    /// Compile each guest, and see that it starts and exports what it is called by: one that
    /// cannot be called stops the boot, not the first call.
    pub async fn start(
        engine: &Engine,
        guests: Vec<Guest>,
        every: Duration,
        environment: &GuestEnvironment,
        key_value: Option<&Arc<KeyValue>>,
        telemetry: &Telemetry,
    ) -> Result<Self> {
        let mut callable = Vec::with_capacity(guests.len());
        for guest in guests {
            let what = guest.to_string();
            let guest = Callable::start(engine, guest, environment, key_value, telemetry).await;
            callable.push(Arc::new(guest.with_context(|| format!("starting {what}"))?));
        }
        Ok(Guests { callable, every })
    }

    /// Call the guest `id` for `user`, and wait for its answer.
    async fn call(
        self: Arc<Self>,
        user: [u8; 16],
        id: &str,
        method: String,
        request: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Error> {
        let Some(guest) = self.callable.iter().find(|guest| guest.id == id) else {
            return Err(Error::Refused(format!("there is no guest {id:?} to call")));
        };
        if request.len() > MAX_MESSAGE {
            return Err(Error::Refused(format!(
                "a message is at most {MAX_MESSAGE} bytes"
            )));
        }
        let turn = guest.turn.clone().lock_owned();
        let Ok(turn) = tokio::time::timeout(TURN_LIMIT, turn).await else {
            return Err(Error::Refused(format!("{id} is busy")));
        };
        // In a task of its own from here: a caller that goes away does not stop it half-way.
        let run = tokio::spawn({
            let guest = guest.clone();
            let caller = CallerContext {
                guests: self.clone(),
                user,
            };
            async move {
                let _turn = turn;
                let params = (hex::encode(user), method, request);
                let answer: Answer<Vec<u8>> = guest.run(Some(caller), "handle", params).await?;
                if let Ok(answer) = &answer {
                    anyhow::ensure!(answer.len() <= MAX_MESSAGE, "its answer is too large");
                }
                Ok(answer)
            }
        });
        match run.await.context("its run panicked").and_then(|run| run) {
            Ok(answer) => answer.map_err(Error::Refused),
            Err(e) => {
                // The caller learns that it stopped, and the log why.
                tracing::error!(guest_id = id, error = %format!("{e:#}"), "a guest did not answer a call");
                Err(Error::Unknown(format!("{id} stopped before it answered")))
            }
        }
    }

    /// Each guest's `tick`s, for as long as the enclave serves. None of them ends.
    pub(crate) fn ticks(
        &self,
    ) -> impl Iterator<Item = impl std::future::Future<Output = Result<()>>> + '_ {
        self.callable
            .iter()
            .map(|guest| guest.clone().keep_ticking(self.every))
    }
}

impl Callable {
    async fn start(
        engine: &Engine,
        guest: Guest,
        environment: &GuestEnvironment,
        key_value: Option<&Arc<KeyValue>>,
        telemetry: &Telemetry,
    ) -> Result<Self> {
        let id = guest.id.with_context(|| {
            format!("users do not reach it, and no guest can: its file sets no {GUEST_ID_SETTING}")
        })?;
        let pre = Component::new(engine, guest.component)
            .and_then(|component| build_linker(engine)?.instantiate_pre(&component))
            .map_err(|e| anyhow!("{e:#}"))
            .context("compiling it")?;
        let guest = Callable {
            pre,
            environment: environment.with_env(guest.env),
            key_value: key_value.map(|store| store.guest(&id)),
            telemetry: telemetry.clone(),
            turn: Arc::default(),
            id,
        };
        let (mut store, instance) =
            tokio::time::timeout(RUN_LIMIT, guest.instantiate(None)).await??;
        type Handle = (String, String, Vec<u8>);
        instance
            .get_typed_func::<Handle, (Answer<Vec<u8>>,)>(&mut store, "handle")
            .map_err(|e| anyhow!("{e:#}"))
            .context("a guest exports `handle` to be called")?;
        instance
            .get_typed_func::<(), (Answer<()>,)>(&mut store, "tick")
            .map_err(|e| anyhow!("{e:#}"))
            .context("a guest that is called exports `tick` too")?;
        Ok(guest)
    }

    async fn instantiate(&self, caller: Option<CallerContext>) -> Result<(Store<State>, Instance)> {
        let user = caller.as_ref().map_or(ANONYMOUS, |caller| caller.user);
        let mut state = self.environment.new_state(None)?;
        state.key_value = self.key_value.clone();
        state.telemetry = Some(self.telemetry.context(user, Invocation::Call));
        state.caller = caller;
        let mut store = crate::state::new_store(self.pre.engine(), state);
        // Yield every epoch, even in a loop that does nothing else, so its time limit can end it.
        store.set_epoch_deadline(1);
        store.epoch_deadline_async_yield_and_update(1);
        let instance = self.pre.instantiate_async(&mut store).await?;
        Ok((store, instance))
    }

    /// One run of an export, in an instance of its own.
    async fn run<P, T>(
        &self,
        caller: Option<CallerContext>,
        export: &str,
        params: P,
    ) -> Result<Answer<T>>
    where
        P: ComponentNamedList + Lower + Send + Sync + 'static,
        T: ComponentType + Lift + Send + Sync + 'static,
    {
        let run = async {
            let (mut store, instance) = self.instantiate(caller).await?;
            let export: TypedFunc<P, (Answer<T>,)> = instance.get_typed_func(&mut store, export)?;
            let (answer,) = export.call_async(&mut store, params).await?;
            Ok(answer)
        };
        tokio::time::timeout(RUN_LIMIT, run)
            .await
            .with_context(|| format!("it ran for {RUN_LIMIT:?}"))?
    }

    /// A `tick` now and then `every` so often. One that failed is made up for by the next, so it is
    /// only logged.
    async fn keep_ticking(self: Arc<Self>, every: Duration) -> Result<()> {
        loop {
            let turn = self.turn.lock().await;
            let ticked = self.run::<_, ()>(None, "tick", ()).await;
            drop(turn);
            if let Err(e) = ticked.and_then(|answer| answer.map_err(anyhow::Error::msg)) {
                tracing::error!(guest_id = %self.id, error = %format!("{e:#}"), "a guest's tick failed");
            }
            tokio::time::sleep(every).await;
        }
    }
}

impl std::fmt::Debug for Guests {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids = self.callable.iter().map(|guest| &guest.id);
        f.debug_list().entries(ids).finish()
    }
}

/// Which guests a run may call, and for whom: the user its request or its call is for.
#[derive(Clone)]
pub(crate) struct CallerContext {
    pub(crate) guests: Arc<Guests>,
    pub(crate) user: [u8; 16],
}

/// The WIT `error`.
#[derive(ComponentType, Lower, Clone, Debug, PartialEq, Eq)]
#[component(variant)]
enum Error {
    /// The guest said no, or was never asked.
    #[component(name = "refused")]
    Refused(String),
    /// It was asked and did not answer, so whatever it was asked may have been done.
    #[component(name = "unknown")]
    Unknown(String),
}

pub fn add_to_linker(linker: &mut Linker<State>) -> wasmtime::Result<()> {
    linker
        .instance("enclave:calls/caller@0.1.0")?
        .func_wrap_async(
            "call",
            |store, (guest_id, method, request): (String, String, Vec<u8>)| {
                let caller = store.data().caller.clone();
                Box::new(async move {
                    let result = match caller {
                        Some(CallerContext { guests, user }) => {
                            guests.call(user, &guest_id, method, request).await
                        }
                        None => Err(Error::Refused(
                            "a guest calls another for a signed-in user, and nobody is".into(),
                        )),
                    };
                    Ok((result,))
                })
            },
        )
}
