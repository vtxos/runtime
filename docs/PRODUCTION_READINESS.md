# Vault production readiness

Reviewed 2026-12-01. **Not ready for mainnet.** Three layers were read independently and every
finding below was then verified line by line in the code: `wave-space/infra` (`vault/`), this
runtime (`main` at b468001) and `wave-space/matter-money` (`vault/` and `src/services/cosigner/`,
branch `cosigner` at 85f1a316).

Scope: only the Vault goes to production. Production is Bitcoin mainnet; mutinynet is staging. The
backend is not deployed to production and appears here only where it shares a host, role or
security group with the Vault.

Severity: **Blocker** = must change before mainnet. **Should** = before launch or in the first
weeks after. **Later** = housekeeping. Tick an item when its change is merged (for the guest and the app, released) and add a
row to the done log; whether it is applied or deployed is the done log's business. Fix order: layer 2
(infra) first, then layer 1, then layer 3. File references are `repo: path:line` at review time.

## Decisions only the owner can make

These gate the fixes below; none can be picked by an engineer alone.

- [x] **D1 · Production Object Lock retention: one month (2,592,000 s), decided 2026-12-01, to be
  raised later.** The runtime applies it as COMPLIANCE at first write and it is measured into
  PCR0; nobody, AWS included, can shorten what is written, but a later release can write longer.
  Staging is one week. Consequence of one month: anything older becomes deletable by whoever
  holds the destructive rights (I3), and the runtime's anchor-chain search (R1) is exposed on
  mainnet, not only on staging.
- [ ] **D2 · Push notifications or an explicit "open the app" rule.** A delegate covers one
  renewal. After the Vault renews on its own the new coin has no delegate and no exit until the
  user opens the app (G3). Either build the wake path the design accepted (§8.4, FCM is off today)
  or put "open the app at least every N weeks" into the product and accept that residual.
- [ ] **D3 · Fee cap.** The guest signs whatever the operator's fee program asks (G1). Suggested:
  at most 1% of the inputs and an absolute ceiling, refuse above either.
- [ ] **D4 · Mainnet renewal margin.** Default is 1800 s (G2). Suggested about one day: the
  mainnet program charges nothing for a coin with under 2,505,216 s left, so a long margin costs
  nothing and gives many retries.
- [x] **D5 · IAM split: plain IAM, decided 2026-12-01.** The deployer user keeps only day-to-day
  rights; a break-glass IAM role assumable only with MFA holds the destructive ones (I3).
- [x] **D6 · Mainnet account and host: the same AWS account as staging (2026-12-01), in
  eu-north-1 (2026-12-02).** The mainnet host runs the enclave only (I11). Consequences: a
  multi-region trail, an alarm topic per environment (CloudWatch pages only its own region), the
  tofu state and account-level alarms stay in the home region us-east-1, no push application in
  eu-north-1 (Pinpoint is not offered there), the AMI id is per region.
- [x] **D7 · Alarm destination: one email address, decided 2026-12-01** (the owner's; set as the
  SNS subscription in each environment's config, not in this file).

## Layer 2 · Infra (`wave-space/infra`, `vault/`) — fix first

Ticked below: merged in wave-space/infra PR #11 (main 8665d2b, 2026-12-02), not yet applied. I1, I2 (new `tofu/account`: SNS topic + email, CloudTrail with alarms on destructive
calls and on break-glass use; `enclave-silent` and `status-check` alarms; actions on every
alarm), I3 (deployer policy down to the actions the tofu and scripts call + break-glass role with
MFA, `iam/`), I4, I5/I6/I14 (RUNBOOK §6 checklist, §13 "When things go wrong", status header),
I7 (SSM status + running-PCR0 check), I8 (selftest in the release job, actions pinned by SHA), I9
(`verify-release.sh`; the `d2cee83` bypass stays until matter-money builds the guest against the
image's runtime commit), I10, I11, I12, I13 (comment; no disk-full alarm: no metric exists), I16,
I20 (hash pin); I19 closed by decision (no budget: owner, 2026-12-02). Open: I13 (only the
comment is fixed), I15, I17, I18, an external HTTPS probe (needs a 200 route in the runtime),
the rehearsals in I5, GitHub tag protection in I8, and the `d2cee83` bypass in I9.

- [x] **I1 · Blocker · No production environment exists.**
  Where: `lib.sh:11-13` (`net=mutinynet`), `tofu/base/main.tf`, `tofu/host/main.tf`,
  `tofu/parent/main.tf`, `iam/mm-vault-deployer.json` (every ARN), `deploy.sh:20`,
  `.github/workflows/vault-release.yml:28`, `mutinynet/deployment.nix`, `mutinynet/guest.env`
  (margin is the hourly test value 601072), `selftest.mjs:130-134` (margin checked only as an
  integer).
  Consequence: the only path to mainnet is copy-and-edit; one missed line ships an enclave that
  renews hourly at 0.2% a time, or the wrong retention (irreversible), or staging names.
  Change: parameterise on `net`; a `mainnet/` directory; a per-env selftest that bounds the margin
  and asserts the retention; no backend ENI or extra ports in the mainnet host.

- [x] **I2 · Blocker · Alarms page nobody; nothing watches the enclave.**
  Where: `tofu/parent/main.tf:512-540` (`tasks_dead`, `tasks_waiting`: no `alarm_actions`, no SNS
  topic anywhere); `host/units/enclave.service:26-27` (`Restart=always`, silent crash loop).
  Consequence: outages are found by users. `tasks_waiting` cannot see a dead enclave right after
  a release (every firing is `waiting-for-owner` then).
  Change: one SNS topic to a person; actions on both alarms; EC2 status-check alarm; an external
  HTTPS probe of :443; CloudTrail metric alarms on `kms:ScheduleKeyDeletion`,
  `ssm:DeleteParameter`, `ec2:DeleteVolume`, `s3:PutBucketObjectLockConfiguration`; a budget alarm.

- [x] **I3 · Blocker · One deployer call destroys every Vault, irreversibly, without MFA.**
  Where: `iam/mm-vault-deployer.json`: `ec2:DeleteVolume` (the pool volume is the state; a
  restored snapshot is refused as a rollback), `ssm:DeleteParameter` on the operator master's
  path (`operator-master.sh --no-overwrite` is client-side only), `kms:ScheduleKeyDeletion`,
  `s3:Delete*` and `s3:Put*` on the roots bucket (includes `PutBucketObjectLockConfiguration`,
  `PutObjectRetention`), `ec2:ReleaseAddress`. No `aws:MultiFactorAuthPresent` condition;
  long-lived access keys. `prevent_destroy` guards tofu, not the CLI.
  Change: strip the destructive actions from the deployer; a break-glass role behind MFA (D5);
  explicit Deny on deleting the operator master and on bucket lock configuration (mirror the
  parent's `NeverWeakenRetention`); `prevent_destroy` on the EIP.

- [x] **I4 · Blocker · `force_destroy = true` on the roots bucket.**
  Where: `tofu/base/main.tf:45-49`.
  Consequence: once retention lapses, `tofu destroy` or a bucket replacement removes every
  tenant's sealed cosigner share. Right for staging teardown, not for mainnet.
  Change: mainnet `force_destroy = false` and `lifecycle { prevent_destroy = true }`.

- [x] **I5 · Blocker · No disaster recovery and no rollback; the RUNBOOK documents neither.**
  Where: `mutinynet/aws.env:10` (single AZ), `tofu/parent/main.tf:619-643`, `deploy.sh:80` and
  `host/install.sh:23` (`--delete`: no previous image stays on the host); runtime `STORAGE.md:101`
  and `README.md:384` (a pool anchored by a higher release never opens on a lower one).
  Consequence: volume or AZ lost means every user re-registers and falls back to exits (G4). A bad
  release has no undo once it anchors one tenant. Instance-only loss should recover with
  `tofu/host apply` + `deploy.sh` but is untested and undocumented.
  Change: write both sections; rehearse on staging: instance replaced with the same volume, cold
  EBS snapshot taken with `enclave.service` stopped (is it admitted on restore?), disk grow.

- [x] **I6 · Blocker · Every release halts background renewals until each user updates the app.**
  Where: `RUNBOOK.md §6:176`, runtime `STORAGE.md:31,220`, `BACKGROUND_TASKS.md:197-207`,
  `RUNBOOK.md §12:230` (pins compiled into the app).
  Consequence: old app builds refuse the new enclave; the new release needs genesis and holds no
  tenant keys until each user signs in; a user who does not update within a coin lifetime misses
  the renewal. Upstream design; what is missing is the procedure.
  Change: a release checklist: list scheduled renewals (task table) and pick a window when none
  is due for the longest stretch; ship the app with the new pins first; soak the image on staging;
  define cadence. Waiting for a window with no pending renewal helps only while users are few: a
  tenant with no pending delegate is already in G3's state and must open the app anyway, and with
  many users there is never a quiet window. Push (D2) is what removes the dependence.

- [x] **I7 · Should · `deploy.sh` publishes pins on any HTTP answer and tolerates a failed install.**
  Where: `deploy.sh:104` (`|| true`), `:109-118` (any `http_code != 000` publishes pins).
  Consequence: pins for PCRs that are not running can be published while the old enclave still
  answers.
  Change: fail on SSM status ≠ Success; `nitro-attest` the served endpoint and compare PCR0/PCR16
  before publishing (already in the flake).

- [x] **I8 · Should · The release workflow skips the selftest; any tag on any branch builds.**
  Where: `.github/workflows/vault-release.yml:25-32` (only greps `CHANGE-ME`;
  `nix-installer-action@main` floating).
  Consequence: a tag from an unmerged branch with another `rootRetentionSecs` builds, and the
  value is applied as COMPLIANCE at first write.
  Change: run `node vault/selftest.mjs` in the release job; protect `vault-*` tags; pin actions
  by SHA.

- [x] **I9 · Should · Supply chain: the deployer trusts CI's PCR0 without reproducing it.**
  Where: `deploy.sh:36-39` (SHA256SUMS from the same release), `:46` (pins derived from the
  downloaded `pcr.json`), `lib.sh:39-46` (`guest_runtime_rev=d2cee83` exempts `vault.wasm` from
  the same-commit rule for good).
  Change: rebuild the EIF locally and compare PCR0 in `deploy.sh` before publishing pins; build
  the guest against the image's runtime commit and remove the bypass.

- [x] **I10 · Should · Host role can read every SSM parameter in the account.**
  Where: `tofu/parent/main.tf:543-546` attaches `AmazonSSMManagedInstanceCore`;
  `tofu/host/main.tf:156-165` grants `kms:Decrypt` via SSM on every key.
  Consequence: the scoped `OperatorMaster` statement at `:134-139` is undercut (verify the
  managed policy's current text).
  Change: replace the managed policy with the agent's subset (`ssm:UpdateInstanceInformation`,
  `ssmmessages:*`, `ec2messages:*`, the Describe/List it needs).

- [x] **I11 · Should · Shared host, security group and role with the backend.**
  Where: `tofu/host/main.tf:65-68` (80 and 8443 open to the world), `:95-120` (second ENI/EIP in
  the same SG, same instance role).
  Change: the mainnet host runs the enclave only; ports and the ENI become per-env variables.

- [x] **I12 · Should · Task table unprotected.**
  Where: `tofu/parent/main.tf:343-382`: no `deletion_protection_enabled`, no PITR; deployer has
  `dynamodb:*Table`.
  Change: deletion protection and PITR on mainnet.

- [ ] **I13 · Should · Capacity fixed at genesis; the repo disagrees with itself.**
  Where: `tofu/host/main.tf:61-64` says 200 MiB regions; runtime `store/zfs.rs:190` and
  `STORAGE.md:37` say 64 MiB (32 GiB ≈ 511 tenants) and that a larger disk adds regions.
  Change: size mainnet `pool_size_gib` from expected users; verify growth on staging; a "disk
  full → registration refused" alarm; fix the comment.

- [x] **I14 · Later · Stale RUNBOOK and README statements.** `RUNBOOK.md:3-7` ("Nothing exists in
  AWS yet"), `README.md:22` and `vault-checks.yml:6` ("one-day retention"), `deployment.nix:10`
  (keys found by alias; the runtime finds them by tag). No incident playbooks (DLQ message, tasks
  waiting, crash loop, key deleted, disk full, EIP gone, instance impaired).
- [ ] **I15 · Later · Superseded release keys and parameters never retired.** About $1/month per
  key; `destroy.sh:36-44` handles teardown only.
- [x] **I16 · Later · Guest uploaded before the old enclave stops.** `deploy.sh:72` vs
  `host/install.sh:46`: a restart in between boots old-PCR0/new-PCR16 and mints a stray key.
- [ ] **I17 · Later · `kms:TagResource` on `*`** with only a request-tag condition
  (`tofu/host/main.tf:144-153`); add a resource-tag condition.
- [ ] **I18 · Later · Artifacts bucket permits public policies** (`tofu/base/main.tf:84-90`);
  a separate tiny public bucket for `pins/` makes it structural.
- [x] **I19 · Later · Cost unwatched.** Per-tenant firings every 30 minutes; anchors accumulate
  (storage GC outstanding in the runtime); no budget alarm (see I2).
- [x] **I20 · Later · `deploy.sh:52-53` fetches `guest-env.py` from raw.githubusercontent.com**
  at deploy time by commit, without a hash; vendor it.

## Layer 1 · Guest and app (`wave-space/matter-money`)

- [ ] **G1 · Blocker · The operator's fee is unbounded.**
  Where: `vault/ark/src/client/fees.rs:98-105` (`after_fee` floors only at dust),
  `vault/src/renew.rs:255-264`, `vault/ark/src/client/batch.rs:398-401` (output = total − fee, no
  cap); `src/services/cosigner/conversations.ts:101-108` (the phone never sees the delegate's
  output amount); `vault/proto/cosign_session.proto:643-646`.
  Consequence: a compromised or buggy operator publishing `amount * 0.9` has the Vault sign away
  90% of every renewal and boarding with the user's own key, without the user present.
  Change: cap in the guest (D3) and show the delegate's fee to the phone before it signs. New
  PCR16, new pins.

- [ ] **G2 · Blocker · 30-minute margin and 30-minute interval give one attempt before expiry.**
  Where: `vault/src/config.rs:34-37` (default 1800), `vault/src/policy.rs:45`
  (`WATCH_INTERVAL_MS`), `vault/src/renew.rs:534-538` (first run at `valid_at`),
  `vault/src/policy.rs:423-431` (failure is `eprintln` + a wake nobody receives),
  `vault/src/store.rs:271-276` (`now_secs()` returns 0 on a clock error → `NotDue` forever).
  Consequence: one failed round at `valid_at` (operator down, `BatchFailed`, stream drop, raised
  fee program) and the coins expire.
  Change: margin per D4; shorter or backed-off retry; a clock error is an error; `Woke` reaches a
  person.

- [ ] **G3 · Blocker · After a background renewal nothing protects the new coin.**
  Where: `vault/src/policy.rs:391-401` (new coin stored with `expires_at: 0`, delegate gone),
  `:308-311` (next run cancels itself), `vault/src/renew.rs:422-427` (no delegate without a known
  expiry), `src/components/composed/CosignerProtectPass.tsx:5-9` (protect only on an open app).
  Consequence: the user must open the app within one coin lifetime after each renewal; otherwise
  the coins expire and the operator can sweep them. The stored exits spend coins that were
  forfeited in that renewal.
  Change: D2.

- [ ] **G4 · Blocker · The way out cannot be used.**
  Where: no broadcast or CPFP code under `src/services/cosigner/`;
  `src/services/cosigner/unroll.ts:88-97` (key-path signatures copied unverified;
  `docs/vault-security.md` item 3 open); `conversations.ts:121-126, 245-246` (a new exit needs
  the operator and the indexer); `app/(cosigner)/vault-detail.tsx:54-60` ("Way out · Ready"
  whatever `covered` vs held says). Design §4.4: mainnet relay of zero-fee TRUC parent + P2A
  child "unknown".
  Consequence: if the operator disappears right after a renewal the user holds stale exits and
  cannot get valid ones even though the Vault is up.
  Change: exits on demand from the Vault's sealed state without operator calls; a verified unroll
  kept per coin; broadcast + CPFP proven on mainnet relay; UI marks exits stale when
  `covered ≠ held`.

- [ ] **G5 · Blocker · No mainnet in the app or the guest.**
  Where: `src/services/cosigner/pins.ts:43-60` (mutinynet only; `cosignerAvailable` false on
  mainnet); `src/services/wallet/network.ts:68-70` (`aspUrl` must equal
  `DEFAULT_OPERATOR_BY_NETWORK.mainnet`); guest needs a mainnet `guest.env` (I1).
  Change: mainnet `enclaveUrl`, `pcr0`, `pcr16`; a release process that treats any PCR16 change
  as an app release.

- [ ] **G6 · Should · The background round has no deadline; a dropped registration is never recovered.**
  Where: `vault/src/policy.rs:346-381` (loops until `Complete`, `Err` or stream end; only HTTP
  timers, which arkd's heartbeats keep alive), `vault/ark/src/client/batch.rs:929-932` (a sealed
  delegate has `expire_at = 0`, so the client's deadline rule does not apply),
  `vault/src/policy.rs:403-411` (`intent_id` cleared only on "batch failed";
  `docs/vault-security.md` item 6 open).
  Change: bound a run (k × `session_duration`); after a short run re-check or clear the
  registration.

- [ ] **G7 · Should · A renewal is acknowledged even if the seal failed.**
  Where: `vault/src/renew.rs:554` (`c.seal()` after the watch is armed at `:537-553`, only
  logs); `try_seal` exists (`vault/src/policy.rs:444-448`); `docs/vault-security.md` item 5 open.
  Consequence: the phone shows a renewal date for a delegate the next run cannot find.

- [ ] **G8 · Should · Fee priced at signing; a program raised later makes the delegate unregistrable.**
  Where: `vault/src/renew.rs:255-260` (priced at `max(valid_at, now)` with phone-relayed
  programs); `vault/src/policy.rs:331` (`get_info` used only for `exit_delay`).
  Consequence: `INTENT_INSUFFICIENT_FEE` on every retry, silently. Needs G2's margin plus an
  alert; the phone's halfway refresh then covers it.

- [ ] **G9 · Should · Boarding: stuck payments shown as incoming forever; stranded UTXOs.**
  Where: `src/services/cosigner/index.ts:291-306` (`incomingSat` counts confirmed and
  unconfirmed), `src/hooks/useVaultAccount.ts:85` (added into `balanceSat`),
  `src/services/cosigner/protection.ts:43-45, 71-85` (no age check; retries forever),
  `index.ts:382-384` (failure counts in memory only), `vault/src/renew.rs:446-463` (exits only
  for `c.vtxos`, never a boarding UTXO). Mainnet `boardingExitDelay` is 7,776,256 s (90 days).
  Consequence: a payment the operator will never take (under 330 sats after fee, or confirmed
  longer ago than `boardingExitDelay`) costs no sats but is never reported and cannot leave.
  Change: age check against `boardingExitDelay`; surface stuck incoming; persist failure counts;
  a path to spend a stranded boarding UTXO through its exit leaf.

- [ ] **G10 · Should · Failures are silent; copy is debug copy.**
  Where: `src/services/cosigner/index.ts:554-560` (every pass error swallowed),
  `src/components/composed/CosignerDebugSection.tsx:128` ("Exits: N"),
  `app/(cosigner)/vault-detail.tsx:48-52` (no missed/failed state even when `protectStep`
  detected a missed renewal).
  Change: user-visible failure and missed-renewal states; retire debug copy from user paths.

- [ ] **G11 · Later · ANYONECANPAY forfeits.** `vault/ark/src/client/batch.rs:1067-1068`:
  ark-core design, handed over only after the tree, cosigner, recipient and connector checks;
  the operator can still complete one with any input. Documented in `docs/vault-security.md`;
  keep in the trust row.

- [ ] **G12 · Should · Test gaps.** Not covered: a successful background renewal end to end
  against arkd (`vault/tests/live_arkd.rs` exists, not on CI); any fee cap; a program change
  between signing and `valid_at`; stale-exit UX after a background renewal; exit broadcast;
  boarding past `boardingExitDelay`; mainnet `GetInfo` values; clock skew.

- [ ] **R13 · Blocker · Operator master readable with the parent instance role.** See #21.
- [ ] **R14 · Blocker · Release key pointer is unattested.** See #20.
- [ ] **R15 · Blocker (client) · Passkey PRF output crosses the JS bridge.** See #22.
- [ ] **R16 · Should (docs) · Any script on the passkey's RP ID gets the phone's share.** See #23.

R13–R16 are the 2026-12-07 security-review issues; detail, repro and proposed fixes live in each issue.
R13 with R15 or R16 yields both halves of the 2-of-2 key with no guest policy in the path, so fix R13 first.

Verified sound, for the record: output address derived from the group key and the caller's
`signer_pk`/`exit_delay`/`network` (`renew.rs:244-251`); input ownership checked by exit delay
(`policy.rs:186-220`); cosigner-key, tree, intent-output, commitment and connector checks
(`validate.rs:58-157`); `Replay` refuses changed messages (`sighashes.rs:110-125`); exits built
on both sides, sighash-compared and witness-verified (`exits.ts:116-167`,
`vault/ark/src/exit.rs:119-175`); delegate bound to its outpoints, dropped by a send
(`policy.rs:604-606`); pins fail closed (`index.ts:213-217`).

## Layer 3 · Enclave runtime (this repo)

Merged to main in pull request #17 (2026-12-03): R1 (chain resumed only
from its highest surviving anchor: the narrowed guarantee), R2 (publish retried behind the fence,
anchors only), R3 (per-instance memory limiter, 8 live request instances, 8 MiB body caps),
`/enclave/health`, a pending anchor blocks the tenant not the worker (T; a timed-out anchor
drops the attempt's wakes), one parked row per task: a park sweeps the task's newest rows, folds
its own row when a newer one exists, and sweeps again on redelivery (R10), R4a (4 auth calls in flight per connection, 32 h2 streams, failed attaches give their
slot back), R4b/R4c (stateless sign-in and registration tickets: HMAC under a per-boot key; the
spent set holds 65,536; the client crate and docs follow; the RN package must be republished and
matter-money's e2e pack repinned), R5 (release workflow with input rebuilds, cargo-deny,
enclave-auth tests, flake honours rust-toolchain.toml: PCR0 changes), R7, R8, R9. Not written:
the h2 per-connection cap test (`#[ignore]`, CI), R6 (deferred by decision). Reviewed twice
before commit (2026-12-03); what both reviews raised is in the branch. Boxes are ticked when the
pull request merged (ticked 2026-12-03). Open: R6 (deferred), R11 and R12 (blockers, own pull requests), R13–R16 (security review
issues #20–#23, 2026-12-07).

Residual, R4: the spent-ticket set is one set for every tenant. Registration is open, so one
registered caller doing verified sign-ins can fill it (65,536 entries, 60 s each: about a
thousand sign-ins a second for a minute) and every tenant's verify answers 503 while the flood
lasts. A per-tenant bound is the follow-up if that ever matters; the parent proxy's rate limit
(I-layer) is the first line.

Dependency gate, first run (2026-12-03, on the pull request): the licence list is now what the
tree uses (three workspace crates gained the workspace licence; BlueOak-1.0.0 for `minicbor`);
17 crates moved to their patched versions within their majors (tokio, rustls 0.23, h2 0.4, url,
zstd, rustix, cap-primitives, anyhow, crossbeam-epoch, ctutils, webpki-roots, astral-tokio-tar,
and the yanked chacha20 and spin); the AWS SDKs use their default HTTPS client (rustls 0.23 on
aws-lc-rs) instead of the legacy hyper 0.14 client, which removes rustls 0.21, webpki 0.101,
h2 0.3 and ring from the image; wasmtime is pinned at 44.0.3, the last patch of its line. Still
open, and not fixable inside this change: 24 wasmtime advisories need wasmtime ≥ 48.0.10, 49.0.7
or 50.0.3 (the 44 line is no longer patched), and crypto-bigint 0.5.5 (RUSTSEC-2026-0387, timing
variability in constant-time arithmetic) needs k256 0.14 / elliptic-curve 0.14 in `threshold`
and `enclave-auth`. Decision (2026-12-03): both groups are accepted in `deny.toml` by id with the
reason, and tracked as R11 and R12, blockers before mainnet; the entries go when the upgrades land.

- [x] **R1 · Decision + Should · Anchor-chain discovery assumes anchors are never deleted.**
  Where: `runtime/src/store/zfs.rs:408-432` (`chain_tip`: gallop then bisect on existence),
  `:757-768` (`verified_tip` checks tip and tip−1 only), `:1302-1351` (no tip → `zpool create`),
  `:1642-1676` (`admit` validates the disk against the tip found).
  `runtime/src/store/backend/aws.rs:273-313`: existence goes through `ListObjectVersions`, so a
  delete marker cannot hide an anchor; a hole needs `s3:DeleteObjectVersion` on an anchor whose
  retention lapsed. The parent role lacks that right; the deployer's `s3:Delete*` has it (I3).
  Consequence: with a hole the search returns the anchor below it, `admit` accepts a disk as of
  that anchor and the next write publishes over the hole: every acknowledged write above is
  rolled back. Deleting anchor 0 reformats the tenant's pool. Open on staging (one-week
  retention) to anyone with the deployer key; closed on mainnet for as long as the retention
  lasts (D1).
  Change: list versions under `anchors/`, take the highest retained key, refuse a chain with a
  hole; never treat "no anchor 0" as genesis for a tenant with a registry record.

- [x] **R2 · Should · One uncertain anchor publish disables a tenant until the enclave restarts.**
  Where: `runtime/src/store/zfs.rs:808-811, 841-843` (`last = Err(..)` latched),
  `runtime/src/serve/http.rs:673-688, 1079-1082, 475-480`; `runtime/src/store/backend/aws.rs:140-144`
  (30 s × 3 attempts).
  Consequence: one S3 timeout between marker and publish fails every request and task for that
  tenant; the fix is a process restart that interrupts every other tenant.
  Change: re-read the retained `anchors/<seq>`: ours → continue; another writer's → stop;
  absent → retry the publish.

- [x] **R3 · Should · Guest memory and forwarded request bodies are unbounded.**
  Where: no `ResourceLimiter` anywhere in `runtime/src` (README:474 says so);
  `runtime/src/serve/http.rs:1385-1406` caps auth-route bodies (`MAX_BODY`), the guest path at
  `:1436-1454` does not; gRPC messages capped at 4 MiB (`serve/grpc.rs:42`).
  Consequence: a registered tenant sends a multi-GB body; a guest that buffers it OOMs the
  enclave for everyone.
  Change: per-instance memory limiter on every `Store`; per-request body cap.

- [x] **R4 · Should · Anonymous callers can exhaust registration, sign-in and disk for good.**
  Where: `runtime/src/auth/routes.rs:79-83` (64 pending registrations, 300 s),
  `runtime/src/auth/challenge.rs:29-33` (1024 challenges, 60 s, refuse not evict),
  `runtime/src/auth/token.rs:44-51`, `runtime/src/store/registry.rs:295-331, 362-388` (a region
  claim is write-once; never reclaimed), `runtime/src/store/zfs.rs:1235-1246`.
  Consequence: ~0.2 `register/options` per second keeps registration full for everyone; ~17
  `request/options` per second does the same to sign-in; ~16,000 open registrations commit a
  1 TiB disk permanently. The enclave never sees a client IP.
  Change: rate-limit `/auth/*` at the parent proxy; gate registration (app attestation, invite
  or proof of work) or make a never-anchored region reclaimable.

- [x] **R5 · Should · No reproducibility or dependency audit in CI.**
  Where: `.github/workflows/ci.yml` and `scripts/ci-check.sh` (no `nix build .#eif --rebuild`,
  no cargo-audit/cargo-deny); `flake.nix:224-228` (kernel, `init`, `nsm.ko` are AWS prebuilt
  blobs pinned by hash). Pinned otherwise: `flake.lock`, `rust-toolchain.toml` 1.98.0, wasmtime
  `=44.0.3`, `Cargo.lock` with no git sources.
  Change: a CI job that rebuilds the release EIF and publishes PCR0/PCR16 per tag;
  cargo-audit/deny.

- [ ] **R6 · Later · The attestation binds code, not the deployment.** A reproducible clone in
  another account attests the same PCR0/PCR16; the KMS role pin keeps existing data out of its
  reach, but a new registration phished to the clone's URL gets a 2-of-2 key cosigned by the
  attacker. Include the enclave's role ARN (`keys/kms.rs:248-256`) in `user_data` and pin it in
  the app.
- [x] **R7 · Later · Non-canonical scalars accepted on the wire.** `crates/threshold/src/scalar.rs:14-18`
  reduces mod n; used by `auth.rs:104-107` and `signer/signing.rs:103-104`. Not exploitable here;
  a BIP-340 conformance gap. Use `Scalar::from_repr`.
- [x] **R8 · Later · Plaintext key buffers not zeroized in the KMS unwrap path.**
  `runtime/src/keys/recipient.rs:125-142, 193-207`, `runtime/src/keys/kms.rs:596-602`,
  `crates/threshold/src/keys.rs:71`. `Zeroizing<Vec<u8>>`.
- [x] **R9 · Later · Revocation unreachable; tenant-existence timing oracle.**
  `runtime/src/store/registry.rs:335` (`revoke()` has no production caller) while every sign-in
  pays a retained-version read of `revoked/<tid>` (`auth/routes.rs:464`);
  `routes.rs:456-487` (known vs unknown key differ in cost).
- [x] **R10 · Later · Parked task rows uncapped.** `runtime/src/tasks/mod.rs:891-924` stores any
  forged message for an unattached tenant; `:928-957` replays all at catch-up. Park only for a
  live task, one waiting row per task.

- [ ] **R11 · Blocker · wasmtime 44 is no longer patched.** `Cargo.toml`, `runtime/Cargo.toml`
  pin `=44.0.3`, the last patch of a line the project stopped patching; 24 advisories against
  wasmtime, wasmtime-wasi and wasmtime-wasi-http (sandbox escapes on trailing-slash paths and
  renames, unbounded host memory on empty writes, component handle tables capped per instance
  only, a native stack overflow from an async-lifted callback) are fixed in 48.0.10, 49.0.7 and
  50.0.3; 51.0.0 is current. The guest is trusted code pinned by PCR16, which lowers but does not
  remove the weight of guest-driven escapes. Change: upgrade the engine to the newest line in its
  own pull request, and drop the 24 entries from `deny.toml`. PCR0 changes.

- [ ] **R12 · Blocker · The signer's scalar arithmetic sits on crypto-bigint 0.5.** `threshold`
  and `enclave-auth` use k256 0.13 / elliptic-curve 0.13, which pin crypto-bigint 0.5.5;
  RUSTSEC-2026-0387 names secret-dependent branches in its subtraction, division and Montgomery
  multiplication, fixed in 0.7.6, reachable only through k256 0.14 / elliptic-curve 0.14.
  Change: migrate both crates (and the React Native client's workspace, which carries its own
  lock) to k256 0.14, in its own pull request, and drop the entry from `deny.toml`.

- [ ] **R13 · Later · The phone's share passes through JavaScript (issue #22, hardening).** The
  React Native package takes the 32 secret bytes from JS
  (`clients/react-native/rust/vtxos-uniffi/src/lib.rs:216-236`), and the record is not secret
  (`clients/react-native/rust/vtxos-client/src/core/keys.rs:127-171`), so code running in the
  app's JS (a compromised dependency, a debug build) can copy the phone's share for good; while a
  `Session` is open, any JS caller can sign through it. Not a blocker: the share alone signs
  nothing, since the Vault's policy still decides, and matter-money derives these bytes from the
  wallet seed it already keeps in JS (`matter-money: src/services/cosigner/index.ts:147`), which
  spends ordinary funds without the enclave. Already in place: `Session.close()` drops the client
  and its `Drop` zeroizes the share (`crates/enclave-auth/src/client.rs:331`). Change, once the
  app keeps the seed out of JS: a native `open` that gets the secret itself, so JS holds only the
  `Session`. A per-signature confirmation helps only if native code shows what is signed (the
  phone sees sighashes).

- [ ] **R14 · Blocker · The parent's role reads the operator master (issue #21).**
  `runtime/src/keys/operator.rs` read it as an SSM SecureString with the instance role, so a
  compromised host or a leaked role credential could compute every tenant's cosigner share; with
  one phone's share that is a signature no policy saw, and the master cannot rotate. Decided
  2026-12-07: take the issue's fix. Change: the master is kept only as KMS ciphertext
  (`/<name>/operator-master-ciphertext`) under one key per environment whose policy allows
  `Decrypt` only with a recipient attestation for approved PCR0 + PCR16 pairs; the runtime
  checks what KMS releases against `ENCLAVE_OPERATOR_MASTER_SHA256` (measured), so a parent
  cannot substitute a master of its own. Infra: the key, `deploy.sh` approving the published
  release and the new one before each install, `operator-master.sh` sealing, and the host role
  losing the SecureString. PCR0 changes.

- [ ] **R15 · Blocker · A release's key pointer is unattested (issue #20).** Every check on a
  release's KMS key (`keys/policy.rs`) is of the key as it is now. A key the parent's role created
  open, generated a data key from in the clear, then locked with exactly the release policy passes
  them all, so a pointer to it planted at `versions/<vid>/sealed-key` before the release's first
  boot (or after its Object Lock lapses) gives the release a master secret the parent knows, and
  with it the release's cache of tenant keys. Change: `mint` ends by having the NSM attest the
  pointer's exact bytes (`user_data = sha256(domain ‖ pointer)`), and the record becomes
  `[2, pointer, receipt]`; `open` requires the receipt to verify against the AWS Nitro root at its
  own signing time and to carry this PCR0 and PCR16 before KMS is asked anything. A version-1 record
  is refused, never re-minted. PCR0 changes, so each environment's next release is a new `vid` that
  mints with a receipt; old releases' records are never read by it. Left: the receipt shows
  origin, not freshness. Once a record's retention lapses, an earlier genuine record of the same
  release can be put back (continuity, not secrecy).

Verified sound, for the record: attestation binds `sha256(leaf) ‖ sha256(guest)` and the nonce
(`serve/attest.rs:232-238`), header stripped on unattested responses, no resumed TLS sessions;
PCR16 extended once and locked before any key is asked (`guest.rs:128-181`, `boot.rs:70-94`);
KMS key created immutable, released only to role + PCR0 + PCR16 on `Decrypt` and
`GenerateDataKey`, `CiphertextForRecipient` only (`keys/policy.rs`, `keys/kms.rs:287-353`); signed
sign-in covers challenge id, X, id_w, cert hash, method/path/query; challenge and token consumed
under one lock; tid = H(X), shares must interpolate to X, sealed share AEAD with tid as AAD;
signing nonce = H(32 NSM bytes ‖ share) per message, consumed on `finish`, zeroized; per-tenant
HKDF keys, Ed25519-signed anchors with generation fence; guest gets one preopen, no sockets,
public-IPv4 egress only; RNG is NSM-only and panics rather than degrades.

## Not verified — confirm before acting

- [ ] Mainnet coin lifetime. Not in `GetInfo` (fetched 2026-12-01: `unilateralExitDelay` 605184,
  `boardingExitDelay` 7776256, `sessionDuration` 60, fee threshold 2,505,216 s, 200 sats per
  on-chain output, dust 330). The threat model says about 4 weeks.
- [ ] Whether arkd keeps an `expire_at = 0` intent registered across a failed batch (then
  re-registration after `BatchFailed` may be refused forever).
- [ ] Whether arkd refuses an intent whose coins are within a minimum gap of expiry.
- [ ] Whether the runtime bounds a `run-task` run (a hung background round could hold the tenant).
- [ ] Whether mainnet Fulcrum/Esplora relay zero-fee TRUC parents with P2A children.
- [ ] The current text of `AmazonSSMManagedInstanceCore`; whether CloudTrail, GitHub tag
  protection or IAM MFA exist at account level (none is in the repos).
- [ ] Whether a cold EBS snapshot taken with `enclave.service` stopped is admitted on restore.
- [ ] Whether `zfs set enclave:anchor` can fail with ENOSPC on a full pool (then a full tenant
  is un-anchorable and, via R2, unserviceable until restart).
- [ ] Whether enlarging the EBS volume yields new regions on a live store.
- [ ] Whether a lost `tenants/<tid>` record is re-derivable from the operator master.
- [ ] Closure of the 2026-11-23 runtime review's items (fixed in PR #13; no document found).

## Done log

| Date | Item | Where |
| --- | --- | --- |
| 2026-12-07 | Security review issues #20–#23 verified on main ccf2073 and tracked as R13–R16 | this file |
| 2026-12-03 | Layer 3 merged: R1–R5, R7–R10 (storage, limits, stateless tickets, CI gate and release workflow, small fixes); R11 and R12 opened | this repo, PR #17, main f0a7381 |
| 2026-12-02 | Layer 2 code merged (not applied): mainnet env in eu-north-1, alarms, IAM split, deploy checks, RUNBOOK | wave-space/infra PR #11, main 8665d2b |
| 2026-12-01 | Review delivered; this tracker opened | this file |
