# Standing up the whole stack in an emulated enclave.
#
# Sourced, never run. Two things need this and they need exactly the same
# thing: `run-e2e.sh`, which brings the stack up and then asserts against it,
# and `dev-enclave.sh`, which brings it up and leaves it running for somebody to
# develop a client against. Every difference between them belongs after the
# enclave is serving, so everything before that lives here.
#
#   host                                        QEMU enclave
#   ────                                        ────────────
#   MinIO :9000 ◀── gvproxy ──192.168.127.254──  anchors, boot records, the guest
#   LocalEmu :4566 ◀── gvproxy ─192.168.127.254─  the KV store's table
#   nbd-stub.py vsock:10809 ◀── NBD over vsock ── the ZFS pool, on dm-crypt
#   gvproxy ◀── vsock-relay.py vsock:1024 ─────▶ gvforwarder → tap0 .2
#           expose :8443 → 192.168.127.2:443 ──▶ rustls :443
#   vhost-device-vsock --forward-cid 1
#   heartbeat.py :9000  ───────────────────────▶ init's boot heartbeat
#
# ---------------------------------------------------------------------------
# What a caller sets before sourcing, all optional:
#
#   PREFIX        names the run: $WORK/$PREFIX, and every container and docker
#                 label. Default `e2e`. It keeps two runs' files and containers
#                 apart; it does not let them run at the same time, because
#                 MinIO's :9000, LocalEmu's :4566, the push stub's :9180 and the enclave's vsock CID
#                 are fixed — the last two by the image, which dials them.
#   HTTPS_PORT    host port gvproxy forwards to the enclave's :443. Default 8443.
#   GUEST_WASM    a component to serve instead of the one Nix builds. This is
#                 what makes the emulator useful to somebody else's guest.
#   OTHER_GUESTS  an array: the files of the guests that run beside it.
#   WITH_SUBSTITUTE  also stage a second, altered guest, for a caller that
#                 wants to show what happens when the object is replaced.
#   TIMEOUT       seconds for each wait. Default 240.
#   QEMU_MEMORY   the enclave's memory, as QEMU's -m. Default 3G.
#   STORE_BIND    the address MinIO is published on. Default all of them.
#   PUSH_APP_ID   real notifications through that AWS End User Messaging Push
#                 application, signed as this host's instance role, instead of
#                 the stub.
#   PACK_DIR      build everything a run needs into this directory and stop.
#   BUNDLE        run from a directory PACK_DIR made: no Nix, no cargo, no git
#                 on this machine — see `enclave_pack`.
#
# What it gets back, after `enclave_bring_up`:
#
#   EXPECTED_PCR0 / EXPECTED_PCR16   what the builds said the measurements are
#   GUEST_PCRS                       what clients pin: a value for each guest
#   TRUST_ROOT                       DER the enclave's documents chain to
#   ATTEST / WALLET                  client binaries, built here
#   WALLET_ARGS                      the trust flags the wallet client needs
#   signed / signed2                 two identities, each with its own wallet
#   CONSOLE, RUNDIR, plain, fail, say, nonce, boot_enclave, upload_guests,
#   guest_pcrs, wait_for_serving, wait_for_https
# ---------------------------------------------------------------------------

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${WORK:-$REPO/target/qemu-nitro}"
PREFIX="${PREFIX:-e2e}"
RUNDIR="${RUNDIR:-$WORK/$PREFIX}"

# The store, when it is kept across runs: MinIO's data. Beside RUNDIR rather
# than in it, because RUNDIR is cleared on every start.
STORE_DIR="$WORK/$PREFIX-store"
KEEP_STORE="${KEEP_STORE:-}"
FRESH_STORE="${FRESH_STORE:-}"
# A bundle records what its image was built with and which container images it runs on. Read
# before the defaults below so those names reach them, and read here rather than only in
# dev-enclave.sh so that run-e2e.sh can drive a bundle too. Every line of it is written so a
# caller's environment still wins.
BUNDLE="${BUNDLE:-}"
if [[ -n "$BUNDLE" && -f "$BUNDLE/image.env" ]]; then
    # shellcheck source=/dev/null
    source "$BUNDLE/image.env"
fi
IMAGE="${QEMU_IMAGE:-enclave-qemu-nitro:latest}"
TIMEOUT="${TIMEOUT:-240}"
QEMU_MEMORY="${QEMU_MEMORY:-3G}"
STORE_BIND="${STORE_BIND:-}"
[[ -v OTHER_GUESTS ]] || OTHER_GUESTS=()
PUSH_APP_ID="${PUSH_APP_ID:-}"
PACK_DIR="${PACK_DIR:-}"

CONSOLE="$RUNDIR/console.log"

# Host-side port that gvproxy forwards into the enclave's :443.
HTTPS_PORT="${HTTPS_PORT:-8443}"

# Every container this run creates carries it, so cleanup can find them without
# a hard-coded list that the next container to be added would not appear in.
LABEL="enclave-harness=$PREFIX"

# These do *not* follow PREFIX, and must not. They are baked into the emulator
# image as ENCLAVE_NAME=e2e, whose bucket is `e2e-roots` (deployment.nix), which
# means they are covered by PCR0 — an enclave image is its configuration as much
# as its code. A run that named its buckets after itself would stand up a store
# the enclave does not look in, and the enclave would fail at boot with
# "connecting to the roots bucket: not found".
ROOTS_BUCKET=e2e-roots
KV_TABLE=e2e-kv

say() { printf '\n== %s ==\n' "$*"; }

# ---------------------------------------------------------------------------
# Preconditions, each with the fix rather than just the symptom.
# ---------------------------------------------------------------------------
enclave_preflight() {
    if [[ -n "$BUNDLE" ]]; then
        enclave_preflight_host
        return
    fi
    command -v nix >/dev/null || {
        echo "nix is not on PATH; see nix/README.md" >&2; exit 1; }

    # Flakes copy only what git tracks, which cost twenty minutes to learn: a *source* file
    # that git does not track is invisible to the build no matter that the
    # workspace compiles here. A new module declared in lib.rs and never added
    # fails as `file not found for module`, from a sandbox, after everything
    # before it has been rebuilt. Caught in a second instead.
    #
    # Scoped to the trees that feed the image, and to the extensions whose
    # absence breaks resolution rather than merely losing a file: a stray
    # untracked note somewhere should not stop a run, and an untracked module,
    # crate manifest, WIT package or flake input always should.
    local untracked
    untracked="$(git -C "$REPO" ls-files --others --exclude-standard \
        -- 'runtime/**/*.rs'   'runtime/**/*.toml' \
           'crates/**/*.rs'    'crates/**/*.toml' \
           'examples/**/*.rs'  'examples/**/*.toml' \
           '**/*.wit'          '**/*.nix' 2>/dev/null || true)"
    if [[ -n "$untracked" ]]; then
        echo "these source files are not tracked by git, so nix will not see them:" >&2
        echo "$untracked" | sed 's/^/  /' >&2
        echo "  git add <them>, or remove them" >&2
        exit 1
    fi
    VSOCK_BIN="$WORK/tools/bin/vhost-device-vsock"
    [[ -x "$VSOCK_BIN" ]] || {
        echo "missing $VSOCK_BIN (cargo install vhost-device-vsock --root $WORK/tools)" >&2
        exit 1
    }
    enclave_preflight_host
}

# What running needs, as opposed to building. A bundle is run on a machine that has none of the
# build's tools, so this is all it checks.
enclave_preflight_host() {
    if [[ -n "$BUNDLE" ]]; then
        [[ -f "$BUNDLE/eif/enclave-qemu.eif" && -x "$BUNDLE/bin/gvproxy" ]] \
            || { echo "$BUNDLE is not a bundle: pack one with dev-enclave.sh --pack" >&2; exit 1; }
        VSOCK_BIN="$BUNDLE/bin/vhost-device-vsock"
        # The container images travel in the bundle, tagged as image.env names them. Loaded only
        # when missing: a host that ran this bundle before already has them.
        if [[ -f "$BUNDLE/images/qemu.tar.gz" ]] && ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
            echo "loading the QEMU image from the bundle"
            docker load -i "$BUNDLE/images/qemu.tar.gz" >/dev/null
        fi
        if [[ -n "${MINIO_IMAGE:-}" && -f "$BUNDLE/images/minio.tar.gz" ]] \
            && ! docker image inspect "$MINIO_IMAGE" >/dev/null 2>&1; then
            echo "loading the MinIO image from the bundle"
            docker load -i "$BUNDLE/images/minio.tar.gz" >/dev/null
        fi
        if [[ -n "${LOCALEMU_IMAGE:-}" && -f "$BUNDLE/images/localemu.tar.gz" ]] \
            && ! docker image inspect "$LOCALEMU_IMAGE" >/dev/null 2>&1; then
            echo "loading the LocalEmu image from the bundle"
            docker load -i "$BUNDLE/images/localemu.tar.gz" >/dev/null
        fi
    fi
    # Packing only builds, so nothing it produces needs this machine to be able to run it.
    if [[ -z "$PACK_DIR" ]]; then
        [[ -e /dev/kvm ]] || { echo "no /dev/kvm — the nitro-enclave machine needs KVM" >&2; exit 1; }
        [[ -e /dev/vsock ]] || {
            echo "no /dev/vsock — the host needs: sudo modprobe vsock_loopback" >&2
            exit 1
        }
        docker image inspect "$IMAGE" >/dev/null 2>&1 || {
            echo "missing QEMU image $IMAGE — build it:" >&2
            echo "  docker build -t $IMAGE tests/qemu" >&2
            exit 1
        }
    fi

    # Checked immediately before the `rm -rf`, because RUNDIR is overridable and
    # this is the one line here that destroys something. `$WORK/` with an empty
    # PREFIX, or an exported RUNDIR pointing anywhere else, would take the tools
    # installed under target/qemu-nitro with it — or worse.
    case "$RUNDIR" in
        "$WORK"/?*) ;;
        *)
            echo "refusing to clear $RUNDIR: it must be a directory under $WORK" >&2
            exit 1
            ;;
    esac
    [[ "$RUNDIR" != *..* ]] || { echo "refusing to clear $RUNDIR: it contains .." >&2; exit 1; }

    rm -rf "$RUNDIR"; mkdir -p "$RUNDIR"
}

pids=()
cleanup() {
    # `kill 0` signals the whole process group, this script included, so a stray
    # 0 in this array ends the harness by SIGTERM instead of letting it exit —
    # which is how a run that had already printed PASS still reported 143.
    for p in "${pids[@]:-}"; do
        if [[ "$p" =~ ^[0-9]+$ ]] && (( p > 0 )); then
            kill "$p" 2>/dev/null || true
        fi
    done
    # `docker logs -f` never ends on its own, so the job table has to be killed
    # rather than waited on.
    local remaining
    remaining="$(jobs -p 2>/dev/null || true)"
    if [[ -n "$remaining" ]]; then
        # shellcheck disable=SC2086
        kill $remaining 2>/dev/null || true
    fi
    # By label, not by name. A name list has to be kept in step with every
    # container the harness learns to start, and the one that gets forgotten is
    # the one left running.
    local stragglers
    stragglers="$(docker ps -aq --filter "label=$LABEL" 2>/dev/null || true)"
    if [[ -n "$stragglers" ]]; then
        # shellcheck disable=SC2086
        docker rm -f $stragglers >/dev/null 2>&1 || true
    fi
    return 0
}

# ---------------------------------------------------------------------------
# The image, the guest, and the measurements they claim.
# ---------------------------------------------------------------------------

# nix-portable keeps its store outside /nix except inside its own namespace, so
# `result/` may not resolve. Ask nix for the path and translate it if the
# symlink is dangling — on a machine with a normal Nix install the first branch
# is always the one taken.
resolve_out_link() {
    local link="$1" dir
    dir="$(readlink -f "$link" 2>/dev/null || true)"
    if [[ ! -d "$dir" ]]; then
        dir="$HOME/.nix-portable$(readlink "$link")"
    fi
    [[ -d "$dir" ]] || { echo "cannot resolve $link" >&2; exit 1; }
    printf '%s' "$dir"
}

# `| tail -3` on the build, which is what this replaces, kept the last three
# lines of a nix log — which on failure are the derivation summary and not the
# compiler error forty lines above it. The log is kept whole and only the tail
# shown, so a failure can say what actually went wrong.
nix_build() {
    local attr="$1" link="$2" log="$RUNDIR/nix-${1//[^a-zA-Z0-9]/-}.log"
    if ! nix build "$REPO#$attr" --out-link "$link" --print-build-logs > "$log" 2>&1; then
        echo "nix build of $attr failed:" >&2
        grep -E 'error(\[|:)' "$log" | head -20 >&2 || true
        echo "  full log: $log" >&2
        exit 1
    fi
    tail -3 "$log"
}

nix_expr() {
    local what="$1" link="$2" expr="$3" log="$RUNDIR/nix-eif-qemu.log"
    if ! nix build --impure --expr "$expr" --out-link "$link" --print-build-logs > "$log" 2>&1; then
        echo "nix build of $what failed:" >&2
        grep -E 'error(\[|:)' "$log" | head -20 >&2 || true
        echo "  full log: $log" >&2
        exit 1
    fi
    tail -3 "$log"
}

enclave_build_image() {
    if [[ -n "$BUNDLE" ]]; then
        EIF_DIR="$BUNDLE/eif"
        EIF="$EIF_DIR/enclave-qemu.eif"
        EXPECTED_PCR0="$(jq -r .PCR0 "$EIF_DIR/pcr.json")"
        echo "EIF   $EIF (prebuilt)"
        echo "PCR0  $EXPECTED_PCR0"
        return
    fi
    say "building the enclave image"
    if [[ -n "${PUSH_APP_ID}" ]]; then
        # The same image configured differently. Not a package — flake outputs take no arguments —
        # so the flake's `lib.eifQemu` is called directly, which reading the flake by path needs
        # --impure for. dev-enclave.sh has already held the value to a shape that cannot break
        # out of the string.
        local args=" pushAppId = \"$PUSH_APP_ID\";"
        nix_expr "eif-qemu (${args# })" "$RUNDIR/eif" \
            "((builtins.getFlake \"git+file://$REPO\").lib.\${builtins.currentSystem}.eifQemu {$args })"
    else
        nix_build eif-qemu "$RUNDIR/eif"
    fi
    EIF_DIR="$(resolve_out_link "$RUNDIR/eif")"
    EIF="$EIF_DIR/enclave-qemu.eif"
    EXPECTED_PCR0="$(jq -r .PCR0 "$EIF_DIR/pcr.json")"
    echo "EIF   $EIF ($(du -h "$EIF" | cut -f1))"
    echo "PCR0  $EXPECTED_PCR0"
}

# The guest is not in the image. It is uploaded to the store and the enclave
# measures what it fetches into PCR16 — so the build says what PCR16 should be,
# the same way `pcr.json` says what PCR0 should be.
enclave_build_guest() {
    mkdir -p "$RUNDIR/guests"
    if [[ -n "${GUEST_WASM:-}" ]]; then
        # Somebody else's component. Nothing claims what it measures to, so the
        # measurement comes from the verifier below rather than from a build.
        say "staging the guest"
        [[ -f "$GUEST_WASM" ]] || { echo "no such component: $GUEST_WASM" >&2; exit 1; }
        install -m 0644 "$GUEST_WASM" "$RUNDIR/guests/guest.wasm"
        echo "guest $GUEST_WASM ($(du -h "$GUEST_WASM" | cut -f1))"
    else
        say "building the guest release"
        nix_build guest-release "$RUNDIR/guest"
        GUEST_DIR="$(resolve_out_link "$RUNDIR/guest")"
        EXPECTED_PCR16="$(jq -r .PCR16 "$GUEST_DIR/guest-pcr16.json")"
        install -m 0644 "$GUEST_DIR/guest.wasm" "$RUNDIR/guests/guest.wasm"
        echo "PCR16 $EXPECTED_PCR16"
    fi

    if [[ -n "${GUEST_ENV:-}" ]]; then
        # The guest's settings go into its file, where the runtime reads them once it has hashed
        # the file into PCR16 — so they are measured with the guest's code, and the image carries
        # none. What PCR16 should be is then this configured file's, measured below.
        local settings
        IFS=, read -ra settings <<<"$GUEST_ENV"
        python3 "$REPO/tests/qemu/guest-env.py" "$RUNDIR/guests/guest.wasm" "${settings[@]}"
        EXPECTED_PCR16=""
        echo "guest settings: ${settings[*]%%=*}"
    fi

    STAGED=(guest.wasm)
    local other
    for other in "${OTHER_GUESTS[@]}"; do
        install -m 0644 "$other" "$RUNDIR/guests/other-${#STAGED[@]}.wasm"
        STAGED+=("other-${#STAGED[@]}.wasm")
        echo "guest $other ($(du -h "$other" | cut -f1))"
    done

    if [[ -n "${WITH_SUBSTITUTE:-}" ]]; then
        # A second guest differing from the first only by an appended custom
        # section: a valid component with a different hash, which is all a
        # substituted object needs to be.
        install -m 0644 "$RUNDIR/guests/guest.wasm" "$RUNDIR/guests/substitute.wasm"
        printf '\x00\x0b\x0asubstitute' >> "$RUNDIR/guests/substitute.wasm"
    fi
}

# Built with the host's cargo rather than Nix. These are client-side tools that
# nothing attests, so they gain nothing from a reproducible build — and a
# Nix-built dynamic binary links against a glibc in the Nix store, which will
# not run on a machine that has no such store path. Only what goes *inside* the
# enclave has to come from Nix.
enclave_build_clients() {
    if [[ -n "$BUNDLE" ]]; then
        ATTEST="$BUNDLE/bin/nitro-attest"
        WALLET="$BUNDLE/bin/wallet-client"
        EXPECTED_PCR16="$("$ATTEST" --measure "$RUNDIR/guests/guest.wasm" | jq -r .PCR16)"
        echo "PCR16 $EXPECTED_PCR16"
        enclave_measure_substitute
        return
    fi
    say "building the verifier"
    ( cd "$REPO" && cargo build --release -p nitro-attestation --features cli ) 2>&1 | tail -2
    ATTEST="$REPO/target/release/nitro-attest"
    [[ -x "$ATTEST" ]] || { echo "nitro-attest did not build" >&2; exit 1; }

    if [[ -n "$PACK_DIR" ]]; then
        :   # No guest in a bundle: the run names its own, and measures it then.
    elif [[ -n "${EXPECTED_PCR16:-}" ]]; then
        # The release build measured the guest with a Nix-built nitro-attest;
        # this one was built here. They must agree, or a key policy and a client
        # would pin different numbers for the same guest.
        [[ "$("$ATTEST" --measure "$RUNDIR/guests/guest.wasm" | jq -r .PCR16)" == "$EXPECTED_PCR16" ]] \
            || { echo "the release build and this verifier disagree about the guest's PCR16" >&2; exit 1; }
    else
        EXPECTED_PCR16="$("$ATTEST" --measure "$RUNDIR/guests/guest.wasm" | jq -r .PCR16)"
        echo "PCR16 $EXPECTED_PCR16"
    fi

    enclave_measure_substitute

    # The client half of the gate. Nothing reaches the guest without an approval
    # signed with its tenant's wallet share, and a shell script cannot make one —
    # so the harness drives the gate with a wallet in software.
    ( cd "$REPO" && cargo build --release -p enclave-runtime --features testing \
        --bin wallet-client ) 2>&1 | tail -2
    WALLET="$REPO/target/release/wallet-client"
    [[ -x "$WALLET" ]] || { echo "wallet-client did not build" >&2; exit 1; }
}

# What an enclave running these staged guests attests, a line for each.
guest_pcrs() {
    ( cd "$RUNDIR/guests" && "$ATTEST" --measure "$@" ) \
        | jq -r 'del(.sha256) | to_entries[].value'
}

# The altered guest run-e2e.sh's leg 8 boots, measured with whichever verifier the run has — the
# one just built, or the bundle's. It used to be measured only on the build path, so the
# runtime's own e2e could not run against a pack: leg 8 read a variable nothing had set.
enclave_measure_substitute() {
    if [[ -n "${WITH_SUBSTITUTE:-}" ]]; then
        SUBSTITUTE_PCR16="$("$ATTEST" --measure "$RUNDIR/guests/substitute.wasm" | jq -r .PCR16)"
        [[ "$SUBSTITUTE_PCR16" != "$EXPECTED_PCR16" ]] \
            || { echo "the substitute guest measures the same as the real one" >&2; exit 1; }
    fi
}

# Two identities, each with its own wallet file, so a caller can show that one
# tenant cannot see another's data.
#
# `WALLET_ARGS` is empty until the enclave has booted and reported the root its
# documents chain to — see `enclave_trust_root`. Both functions read it at call
# time for that reason, and because each reboot mints a new chain.
signed()  { "$WALLET" --url "https://127.0.0.1:$HTTPS_PORT" --state "$RUNDIR/alice.json" "${WALLET_ARGS[@]}" "$@"; }
signed2() { "$WALLET" --url "https://127.0.0.1:$HTTPS_PORT" --state "$RUNDIR/bob.json"   "${WALLET_ARGS[@]}" "$@"; }

# ---------------------------------------------------------------------------
# The store the enclave will mount, and the guest it will fetch.
# ---------------------------------------------------------------------------
enclave_start_store() {
    local data_dir=""
    if [[ -n "$KEEP_STORE" ]]; then
        if [[ -n "$FRESH_STORE" && -d "$STORE_DIR" ]]; then
            # The same guard RUNDIR has: this is the other line that destroys.
            case "$STORE_DIR" in
                "$WORK"/?*-store) ;;
                *) echo "refusing to clear $STORE_DIR: not a store under $WORK" >&2; exit 1 ;;
            esac
            say "clearing the kept store"
            rm -rf "$STORE_DIR"
            docker volume rm -f "$PREFIX-kv" >/dev/null
        fi
        mkdir -p "$STORE_DIR"
        # A stable name for this store, for clients that keep state per store:
        # the trust root changes every boot, so it cannot be that.
        [[ -s "$STORE_DIR/id" ]] || openssl rand -hex 16 > "$STORE_DIR/id"
        data_dir="$STORE_DIR/minio"
        say "starting MinIO on the kept store ($STORE_DIR)"
    else
        say "starting MinIO"
    fi
    # The same recipe the SQLite CI job used. It lived in run-e2e.sh in full
    # until both copies had to agree with nothing making them agree.
    MINIO_LABEL="$LABEL" MINIO_BIND="$STORE_BIND" "$REPO/scripts/minio-up.sh" \
        "$PREFIX-minio" 9000 "$ROOTS_BUCKET" $data_dir
    enclave_start_kv
    upload_guests "${STAGED[@]}"
    echo "MinIO ready with $ROOTS_BUCKET, and in $ROOTS_BUCKET/guest: ${STAGED[*]}"
}

# The KV store's table, in LocalEmu, which stands in for DynamoDB. On the loopback only: gvproxy
# delivers the enclave's calls there. A kept store keeps it in a Docker volume, since LocalEmu
# runs as root and would leave files in STORE_DIR that its owner cannot delete.
enclave_start_kv() {
    local image answer volume=()
    image="$("$REPO/scripts/localemu-image.sh")"
    [[ -z "$KEEP_STORE" ]] || volume=(-e PERSISTENCE=1 -v "$PREFIX-kv:/var/lib/localemu")
    say "starting LocalEmu"
    docker rm -f "$PREFIX-localemu" >/dev/null 2>&1 || true
    docker run -d --rm --name "$PREFIX-localemu" --label "$LABEL" \
        -p 127.0.0.1:4566:4566 "${volume[@]}" "$image" >/dev/null
    for _ in $(seq 60); do
        answer="$(curl -s http://127.0.0.1:4566/ \
            -H 'content-type: application/x-amz-json-1.0' \
            -H 'x-amz-target: DynamoDB_20120810.CreateTable' \
            -H 'authorization: AWS4-HMAC-SHA256 Credential=test/20270101/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0' \
            -d '{"TableName":"'"$KV_TABLE"'","BillingMode":"PAY_PER_REQUEST",
                 "AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},
                                         {"AttributeName":"sk","AttributeType":"S"}],
                 "KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},
                              {"AttributeName":"sk","KeyType":"RANGE"}]}' || true)"
        # The second is a kept store's.
        if [[ "$answer" == *TableDescription* || "$answer" == *ResourceInUseException* ]]; then
            echo "LocalEmu ready with the table $KV_TABLE"
            return
        fi
        sleep 1
    done
    echo "could not create the table $KV_TABLE: $answer" >&2
    docker logs "$PREFIX-localemu" 2>&1 | tail -20 >&2
    exit 1
}

# The guests the next boot finds: these staged files, and no others. Every
# image takes the `.wasm` files in `guest/` of the roots bucket.
upload_guests() {
    store "mc rm --recursive --force m/$ROOTS_BUCKET/guest/ 2>/dev/null
        cd /guests && mc cp $* m/$ROOTS_BUCKET/guest/" \
        || { echo "could not upload $* to the store" >&2; exit 1; }
}

# MinIO's own client on the store, which it calls `m`. The staged guests are in
# /guests.
store() {
    local image
    image="$("$REPO/scripts/minio-image.sh")"
    docker run --rm --network host --label "$LABEL" -v "$RUNDIR/guests:/guests:ro" \
        --entrypoint sh "$image" -c "
        mc alias set m http://127.0.0.1:9000 minioadmin minioadmin >/dev/null
        $1" >/dev/null
}

# ---------------------------------------------------------------------------
# The parent side: heartbeat, notifications, vsock transport, and the network.
# ---------------------------------------------------------------------------
enclave_start_parent() {
    say "starting the parent-side services"

    # init writes 0xB7 to the parent on port 9000 and waits. Unanswered, the
    # kernel boots and then nothing happens at all.
    python3 "$REPO/tests/qemu/heartbeat.py" 9000 > "$RUNDIR/heartbeat.log" 2>&1 &
    pids+=($!)
    hooks_start

    # AWS would refuse an invented registration token, and a laptop has no
    # instance role to sign with. The stub answers the two calls the runtime
    # makes and records every message, so a caller can assert on what the
    # runtime *sent*.
    #
    # Not with real notifications: the image then talks to AWS, and has no stub to dial.
    PUSH_RECORD="$RUNDIR/push-messages.jsonl"
    if [[ -z "$PUSH_APP_ID" ]]; then
        python3 "$REPO/tests/qemu/push-stub.py" "$PUSH_RECORD" > "$RUNDIR/push-stub.log" 2>&1 &
        pids+=($!)
        # Listening, or dead because the port is taken. Whatever holds it — Dart DevTools, another
        # run's stub — would answer the runtime in this stub's place: its boot refuses most answers
        # that are not a push channel's, and a wake would land in somebody else's record. Asking
        # the port proves nothing, since that listener answers too; the stub says once it is bound.
        for _ in $(seq 50); do
            grep -q listening "$RUNDIR/push-stub.log" && break
            kill -0 "${pids[-1]}" 2>/dev/null || break
            sleep 0.1
        done
        kill -0 "${pids[-1]}" 2>/dev/null && grep -q listening "$RUNDIR/push-stub.log" \
            || { echo "the push stub is not serving on :9180:" >&2; cat "$RUNDIR/push-stub.log" >&2; exit 1; }
    fi

    # forward-cid 1 turns the guest's vsock connections into host vsock loopback
    # connections, which is the only arrangement that reaches a listener for the
    # CID 3 the enclave dials.
    RUST_LOG="${VSOCK_LOG:-info}" "$VSOCK_BIN" \
        --guest-cid 4 \
        --socket "$RUNDIR/vhost.socket" \
        --forward-cid 1 \
        > "$RUNDIR/vsock.log" 2>&1 &
    pids+=($!)

    for _ in $(seq 50); do [[ -S "$RUNDIR/vhost.socket" ]] && break; sleep 0.1; done
    [[ -S "$RUNDIR/vhost.socket" ]] \
        || { echo "vhost-device-vsock never came up:" >&2; cat "$RUNDIR/vsock.log" >&2; exit 1; }

    # Tenant data's disk, where nbdkit and an EBS volume are on Nitro. Kept
    # with the store when the store is kept, so it is cleared and kept with it.
    ZFS_IMG="$RUNDIR/zfs.img"
    [[ -n "$KEEP_STORE" ]] && ZFS_IMG="$STORE_DIR/zfs.img"
    [[ -e "$ZFS_IMG" ]] || truncate -s "${ZFS_SIZE:-4G}" "$ZFS_IMG"
    python3 "$REPO/tests/qemu/nbd-stub.py" 10809 "$ZFS_IMG" > "$RUNDIR/nbd.log" 2>&1 &
    pids+=($!)

    # The enclave's only route to anything. Without it the runtime waits for the
    # gateway and then says so.
    #
    # The same pin as the gvforwarder inside the image, and built static for the
    # same reason: it has to run here, and later on Amazon Linux, neither of
    # which has a Nix store.
    if [[ -n "$BUNDLE" ]]; then
        GV_DIR="$BUNDLE"
    else
        nix_build gvproxy "$RUNDIR/gvproxy" >/dev/null
        GV_DIR="$(resolve_out_link "$RUNDIR/gvproxy")"
    fi

    # A configuration file rather than gvproxy's defaults, so what the enclave can reach is
    # written down: the address its DHCP hands gvforwarder's fixed MAC, and this host on `.254`.
    # A file also leaves out the defaults nothing here uses — an ssh forward into the enclave, and
    # DNS names for the host. With real notifications, `.253` is the host's metadata service, for
    # the runtime's instance role; guests are refused that address like every private one, and
    # `-ec2-metadata-access` would have opened all of 169.254/16 instead.
    local imds_nat="" imds_ip=""
    if [[ -n "$PUSH_APP_ID" ]]; then
        imds_nat='"192.168.127.253": "169.254.169.254"'
        imds_ip=', "192.168.127.253"'
    fi
    cat > "$RUNDIR/gvproxy.yml" <<EOF
stack:
  nat: { "192.168.127.254": "127.0.0.1"${imds_nat:+, $imds_nat} }
  gatewayVirtualIPs: [ "192.168.127.254"$imds_ip ]
  dhcpStaticLeases: { "192.168.127.2": "5a:94:ef:e4:0c:ee" }
EOF
    "$GV_DIR/bin/gvproxy" \
        --config "$RUNDIR/gvproxy.yml" \
        --listen "unix://$RUNDIR/network.sock" \
        > "$RUNDIR/gvproxy.log" 2>&1 &
    pids+=($!)
    for _ in $(seq 50); do [[ -S "$RUNDIR/network.sock" ]] && break; sleep 0.1; done
    [[ -S "$RUNDIR/network.sock" ]] \
        || { echo "gvproxy never opened its API socket:" >&2; cat "$RUNDIR/gvproxy.log" >&2; exit 1; }

    # The enclave reaches gvproxy on vsock port 1024. Not gvproxy's own vsock listener: that
    # binds one CID, the kernel's choice, and the enclave's connections arrive on the loopback's.
    # vsock-relay.py binds every CID and hands each connection to the socket above.
    python3 "$REPO/tests/qemu/vsock-relay.py" 1024 "$RUNDIR/network.sock" \
        > "$RUNDIR/vsock-relay.log" 2>&1 &
    pids+=($!)
    for _ in $(seq 50); do
        grep -q listening "$RUNDIR/vsock-relay.log" && break
        kill -0 "${pids[-1]}" 2>/dev/null || break
        sleep 0.1
    done
    grep -q listening "$RUNDIR/vsock-relay.log" \
        || { echo "nothing is listening on vsock port 1024:" >&2; cat "$RUNDIR/vsock-relay.log" >&2; exit 1; }
    echo "gvproxy reached on host vsock port 1024"
}

# Before the enclave boots, so the first client to try finds the forward there.
enclave_expose_https() {
    say "forwarding :$HTTPS_PORT into the enclave"
    curl -sf --unix-socket "$RUNDIR/network.sock" \
        http://localhost/services/forwarder/expose \
        -X POST -H 'Content-Type: application/json' \
        -d "{\"local\":\":${HTTPS_PORT}\",\"remote\":\"192.168.127.2:443\"}" \
        || { echo "gvproxy refused to forward :$HTTPS_PORT" >&2; exit 1; }
}

# ---------------------------------------------------------------------------
# Boot.
# ---------------------------------------------------------------------------

# /dev/kvm is handed to the container, but qemu still picks its own accelerator
# unless told; a silent fall back to TCG leaves the guest kernel unable to
# calibrate its TSC and the boot stalls there past any timeout. That is what
# made this harness fail roughly half its runs while the runtime under test was
# fine, so the accelerator is named rather than hoped for.
boot_enclave() {
    docker run --rm -d --name "$1" --label "$LABEL" \
        --device /dev/kvm \
        --network none \
        -v "$EIF_DIR:/eif:ro" \
        -v "$RUNDIR:/run/vsock" \
        "$IMAGE" \
        qemu-system-x86_64 \
            -M nitro-enclave,vsock=chr0,id="$PREFIX" \
            -accel kvm -cpu host \
            -kernel /eif/enclave-qemu.eif \
            -chardev socket,id=chr0,path=/run/vsock/vhost.socket \
            -m "$QEMU_MEMORY" -smp 2 -nographic -no-reboot >/dev/null
    docker logs -f "$1" > "$2" 2>&1 &
}

# The runtime colourises its logs, so escape sequences land between a field name
# and its value — `addr<esc>[0m<esc>[2m=` — and a grep for "addr=" simply never
# matches. Everything that reads a console goes through this.
# Read through process substitution, never `plain | grep -q`. `grep -q` exits on
# its first match and closes the pipe; the `sed` upstream then dies of SIGPIPE,
# and under `set -o pipefail` that makes the whole pipeline report failure even
# though the pattern matched. It bites in proportion to how much of the file is
# left unread, so a pattern early in this console fails while a later one passes
# — which is exactly how it was found.
plain_of() { sed -e 's/\x1b\[[0-9;]*[a-zA-Z]//g' "$1" 2>/dev/null; }
plain() { plain_of "$CONSOLE"; }

fail() {
    echo
    echo "FAIL: $*" >&2
    echo "--- console (last 40) ---" >&2; plain | tail -40 >&2
    echo "--- gvproxy ---" >&2;          tail -10 "$RUNDIR/gvproxy.log" >&2
    echo "--- vsock relay ---" >&2;      tail -10 "$RUNDIR/vsock-relay.log" >&2
    echo "--- heartbeat ---" >&2;        cat "$RUNDIR/heartbeat.log" >&2
    exit 1
}

nonce() { openssl rand 20 | basenc --base64url | tr -d '='; }

# Points in an anchor where the testing build asks the host whether to go on
# (test-hooks.py). The parent always runs the listener: with no rule every
# point continues at once, where with nobody listening each ask would wait out
# vsock's two-second connect timeout.
#   hooks_start                   a fresh listener, with no rules
#   hook_rule after-marker hold   the next anchor to reach it waits there
#   hook_wait after-marker        until one has arrived
#   hook_release after-marker     and lets it go
hooks_start() {
    [[ -n "${HOOKS_PID:-}" ]] && { kill "$HOOKS_PID" 2>/dev/null || true; wait "$HOOKS_PID" 2>/dev/null || true; }
    : > "$RUNDIR/hooks.rules"; : > "$RUNDIR/hooks.release"
    python3 "$REPO/tests/qemu/test-hooks.py" 9101 "$RUNDIR" > "$RUNDIR/hooks.log" 2>&1 &
    HOOKS_PID=$!
    pids+=("$HOOKS_PID")
    for _ in $(seq 50); do grep -q listening "$RUNDIR/hooks.log" && return; sleep 0.1; done
    fail "test-hooks.py did not start: $(cat "$RUNDIR/hooks.log")"
}
hooks_stop() { : > "$RUNDIR/hooks.rules"; }
hook_rule() { echo "$1 $2" >> "$RUNDIR/hooks.rules"; }
hook_release() { echo "$1" >> "$RUNDIR/hooks.release"; }
hook_wait() {
    for _ in $(seq $((TIMEOUT * 5))); do
        grep -q "^$1 " "$RUNDIR/hooks.log" && return
        sleep 0.2
    done
    fail "no anchor reached $1 within ${TIMEOUT}s"
}

# The enclave takes its address by DHCP from gvproxy, fetches and measures its
# guest, then mounts over the network before it listens, so this waits on the
# whole chain rather than on the boot alone.
wait_for_serving() {
    local ready=""
    for _ in $(seq "$TIMEOUT"); do
        # "serving " with the bound address, not the earlier "serving guest" —
        # that one is logged before the listener exists and racing it produces
        # a connection-refused that looks like a networking fault.
        if grep -qE "serving +addr=" <(plain); then ready=1; break; fi
        grep -qE "Kernel panic|failed to start the guest" <(plain) && fail "the enclave died during boot"
        sleep 1
    done
    [[ -n "$ready" ]] || fail "the enclave never started serving within ${TIMEOUT}s"
}

# Capture the root this boot's attestation documents chain to, and point the
# clients at it.
#
# The emulator image sets `ENCLAVE_COSIGN_ATTESTATIONS`, so the runtime re-signs
# what QEMU's NSM produces — QEMU does not sign at all, and a client meeting an
# unsigned document has to skip the signature, the chain and the validity
# windows, which is most of what a client does. The contents stay the device's;
# only the envelope is added. It says nothing about *who* produced a document,
# because the key is minted inside an image whoever runs it controls. What it
# buys is that the client code being developed here is the code that will run
# against hardware, rather than a relaxed variant of it.
#
# The root is minted fresh at every boot and reported on the console, which is
# why this is called again after each reboot rather than once.
enclave_trust_root() {
    local console="${1:-$CONSOLE}"
    local b64=""
    for _ in $(seq "$TIMEOUT"); do
        # `|| true` is load-bearing under `set -o pipefail`. Before the line has
        # been written grep matches nothing and exits 1; once it has, `head`
        # closes the pipe and grep exits 141 instead. Either takes the whole
        # script down inside this assignment, and *silently* — a failed
        # assignment prints nothing, so the run ends with the last thing it said
        # being the step header. That is exactly how this was found.
        b64="$(plain_of "$console" | grep -oE 'trust_root=[A-Za-z0-9+/=]+' | head -1 | cut -d= -f2- || true)"
        [[ -n "$b64" ]] && break
        sleep 1
    done
    [[ -n "$b64" ]] || fail "the enclave never reported a trust root; is ENCLAVE_COSIGN_ATTESTATIONS set in the image?"

    TRUST_ROOT="$RUNDIR/trust-root.der"
    printf '%s' "$b64" | base64 -d > "$TRUST_ROOT" \
        || { echo "the reported trust root is not base64" >&2; exit 1; }
    openssl x509 -inform der -in "$TRUST_ROOT" -noout >/dev/null 2>&1 \
        || { echo "the reported trust root is not a certificate" >&2; exit 1; }

    # No `--allow-untrusted-root`, deliberately. With it, `verify` accepts
    # whatever root a document arrived with and reports it as self-signed, so a
    # "pinned" root pins nothing. Without it the presented root must equal this
    # one — the same comparison a client makes against AWS's — and passing
    # --pcr0 and a --guest-pcr for every guest becomes mandatory.
    local pcr
    WALLET_ARGS=(--trust-root "$TRUST_ROOT" --pcr0 "$EXPECTED_PCR0")
    for pcr in "${GUEST_PCRS[@]}"; do WALLET_ARGS+=(--guest-pcr "$pcr"); done
}

# The enclave says it measured these guests, each by what it measures to.
check_measured() {
    local pcr
    for pcr in "$@"; do
        grep -qE "guest measured into PCR[0-9]+ and locked.* pcr=$pcr" <(plain) \
            || fail "the enclave did not report measuring a guest that measures to $pcr"
    done
}

# The enclave serves the certificate it made at boot as soon as its listener is
# up, so this waits for the listener and nothing else.
wait_for_https() {
    local answered=""
    for _ in $(seq "$TIMEOUT"); do
        if curl -sk --max-time 2 "https://127.0.0.1:$HTTPS_PORT/" >/dev/null 2>&1; then
            answered=yes
            break
        fi
        sleep 1
    done
    [[ -n "$answered" ]]
}

# What the enclave serves: a certificate it made for itself at boot. No CA
# vouches for it, and nothing needs to — a client trusts it because an
# attestation document binds its hash, which every client here checks.
enclave_check_certificate() {
    echo | openssl s_client -connect "127.0.0.1:$HTTPS_PORT" -servername enclave.test \
        2>/dev/null | sed -n '/BEGIN CERT/,/END CERT/p' > "$RUNDIR/served.pem"
    [[ -s "$RUNDIR/served.pem" ]] || { echo "the enclave presented no certificate" >&2; exit 1; }
    local subject issuer
    subject="$(openssl x509 -in "$RUNDIR/served.pem" -noout -subject | sed 's/^subject=//')"
    issuer="$(openssl x509 -in "$RUNDIR/served.pem" -noout -issuer | sed 's/^issuer=//')"
    [[ "$subject" == "$issuer" ]] \
        || { echo "expected the self-signed certificate the enclave made, not one issued by $issuer" >&2; exit 1; }
    echo "serving the certificate it made at boot, sha256 $(openssl x509 -in "$RUNDIR/served.pem" \
        -outform der | sha256sum | cut -d' ' -f1)"
}

# Everything above, in the one order that works. The ordering constraints are
# recorded at each step; this is the only place they are all satisfied at once.
enclave_bring_up() {
    enclave_preflight
    trap cleanup EXIT

    enclave_build_image
    enclave_build_guest
    enclave_build_clients
    mapfile -t GUEST_PCRS < <(guest_pcrs "${STAGED[@]}")

    enclave_start_store
    enclave_start_parent
    enclave_expose_https

    say "booting the enclave"
    boot_enclave "$PREFIX-qemu" "$CONSOLE"

    say "waiting for the enclave to come up"
    wait_for_serving
    plain | grep -E "enclave networking is up|guest measured into PCR|zfs pool|serving +addr=" | tail -4

    # Measured before anything asked for a key, and measured as the build said
    # it would be.
    check_measured "${GUEST_PCRS[@]}"

    enclave_trust_root

    say "waiting for HTTPS"
    wait_for_https || {
        echo "the enclave never answered HTTPS" >&2
        echo "--- console ---" >&2; plain | tail -30 >&2
        exit 1
    }
    enclave_check_certificate
}

# Everything a run builds, in one directory, for a machine that should not build.
#
# The image is a file and its measurement is beside it; gvproxy is static; the verifier, the wallet
# client and vhost-device-vsock link only against the C library. So a host with Docker, KVM and
# vsock runs the whole stack from this with `--prebuilt` — no Nix store, no toolchain, no checkout
# that has to match — which is what makes a small VM enough. The image configuration is recorded
# beside it, because it is fixed by the image: a run cannot change it, only read it.
enclave_pack() {
    enclave_preflight
    # Packing does not run the image, but it does ship it.
    docker image inspect "$IMAGE" >/dev/null 2>&1 || {
        echo "missing QEMU image $IMAGE — build it:" >&2
        echo "  docker build -t $IMAGE tests/qemu" >&2
        exit 1
    }
    enclave_build_image
    enclave_build_clients
    nix_build gvproxy "$RUNDIR/gvproxy" >/dev/null
    GV_DIR="$(resolve_out_link "$RUNDIR/gvproxy")"

    say "packing into $PACK_DIR"
    rm -rf "$PACK_DIR"; mkdir -p "$PACK_DIR/eif" "$PACK_DIR/bin" "$PACK_DIR/images"
    cp -L "$EIF_DIR/enclave-qemu.eif" "$EIF_DIR/pcr.json" "$PACK_DIR/eif/"
    cp -L "$GV_DIR/bin/gvproxy" "$ATTEST" "$WALLET" "$VSOCK_BIN" "$PACK_DIR/bin/"
    chmod -R u+w "$PACK_DIR"

    # The harness itself, the MinIO scripts it calls, the wasi-sdk pin a guest build needs, and
    # the WIT guests are built against — tracked files only, as the image build saw them. A
    # bundle then runs from its own copy of tests/qemu: lib.sh's REPO is the bundle, and
    # nothing has to be checked out beside it.
    git -C "$REPO" ls-files -z tests/qemu scripts/lib.sh scripts/minio-up.sh \
        scripts/minio-image.sh scripts/localemu-image.sh scripts/wasi-sdk.sh wit \
        | (cd "$REPO" && xargs -0 cp --parents -t "$PACK_DIR")

    # The container images, so a host needs to build none. The QEMU image is retagged by content
    # so two bundles from two builds never claim one tag; MinIO keeps the release tag its script
    # looks for.
    local qemu_id qemu_tag minio_image localemu_image
    qemu_id="$(docker image inspect -f '{{.Id}}' "$IMAGE")"
    qemu_tag="enclave-qemu-nitro:${qemu_id:7:12}"
    docker tag "$IMAGE" "$qemu_tag"
    say "saving $qemu_tag"
    docker save "$qemu_tag" | gzip -1 > "$PACK_DIR/images/qemu.tar.gz"
    minio_image="$("$REPO/scripts/minio-image.sh")"
    say "saving $minio_image"
    docker save "$minio_image" | gzip -1 > "$PACK_DIR/images/minio.tar.gz"
    localemu_image="$("$REPO/scripts/localemu-image.sh")"
    say "saving $localemu_image"
    docker save "$localemu_image" | gzip -1 > "$PACK_DIR/images/localemu.tar.gz"

    {
        printf 'PUSH_APP_ID=%q\n' "$PUSH_APP_ID"
        printf 'ENCLAVE_RUNTIME_REV=%q\n' "$(git -C "$REPO" describe --always --dirty)"
        # The images this bundle runs on, unless the caller names others: read before lib.sh
        # sets its defaults, and exported for the MinIO scripts, which are child processes.
        printf ': "${QEMU_IMAGE:=%q}"\n' "$qemu_tag"
        printf 'export MINIO_IMAGE="${MINIO_IMAGE:-%q}"\n' "$minio_image"
        printf 'LOCALEMU_IMAGE=%q\n' "$localemu_image"
    } > "$PACK_DIR/image.env"
    echo "PCR0  $EXPECTED_PCR0"
    du -sh "$PACK_DIR" | cut -f1 | sed 's/^/size  /'
}
