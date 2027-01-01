#!/usr/bin/env bash
# A real enclave, on this machine, for developing a client against.
#
# Same stack as the e2e — the same emulated Nitro machine, the same block store,
# the same attested boot — but it stays up, and it will run *your* guest. The e2e
# brings this up to assert against it and then tears it down; this brings it up
# and gets out of the way.
#
#   tests/qemu/dev-enclave.sh --guest path/to/component.wasm
#
# It prints what a client needs to talk to it, and then waits. Ctrl-C stops
# everything it started.
#
# ---------------------------------------------------------------------------
# What is real here, and what is not
#
# Real: the enclave boots as an EIF under QEMU's nitro-enclave machine, takes
# its address by DHCP over emulated vsock, mounts the encrypted block store over
# that link, fetches your component from the store and measures it into PCR16
# before it can obtain a key, serves a certificate it made for itself at boot,
# and gates every request on an approval signed with the tenant's wallet share
# and bound to that request. A client verifies the attestation document by
# signature, certificate chain, validity window, pinned root and both
# measurements — the same code path with the same flags it will use against
# hardware.
#
# Not real: the key that signs those documents. QEMU's NSM does not sign
# anything, so this image mints a chain at boot and re-signs what the device
# produced. The key is inside an image you control, so a verified document here
# means "this image said so" and not "a Nitro enclave said so". The root changes
# every boot for that reason — there is deliberately nothing here to hardcode.
# KMS is not real either: it will not release a key against a document it cannot
# trace to a Nitro root, so this image uses a static master key.
#
# What that leaves is everything except the hardware's signature, which is the
# part you cannot develop against anyway.
# ---------------------------------------------------------------------------
set -euo pipefail

GUEST_WASM=""
OTHER_GUESTS=()
PREFIX="${PREFIX:-dev}"
HTTPS_PORT="${HTTPS_PORT:-8443}"
GUEST_ENV=""
PUSH_APP_ID=""
QEMU_MEMORY="${QEMU_MEMORY:-3G}"
STORE_BIND=""
PUBLISH_HOOK=""
PACK_DIR=""
BUNDLE=""

usage() {
    cat >&2 <<EOF
usage: ${0##*/} [--guest COMPONENT.wasm]... [--port PORT] [--name NAME]
                     [--keep-store [--fresh]]
                     [--guest-env NAME=VALUE]...
                     [--push-app-id ID]
                     [--memory SIZE] [--store-bind ADDR] [--publish-hook CMD]
                     [--pack DIR | --prebuilt DIR]

  --guest   a wasm component to serve. Without one, the example guest in
            examples/guest-http is built and used. Repeatable: the others run
            beside it (docs/GUESTS.md).
  --port    host port forwarded to the enclave's :443. Default $HTTPS_PORT.
  --name    names this run's containers and its directory under
            target/qemu-nitro. Default $PREFIX. It keeps runs apart on disk;
            only one can be up at a time.
  --keep-store
            keep the store — tenants, wallet keys, everything guests wrote — in
            target/qemu-nitro/<name>-store, so the next start with the same name
            resumes it instead of booting into genesis. A new guest is an
            upgrade of the same store. The trust root, the attestation chain and
            the certificate are still new every boot, so clients re-read their
            pins.
  --fresh   with --keep-store, discard the kept store first.
  --guest-env NAME=VALUE
            a setting for the one guest, e.g. ASP_URL=http://192.168.127.254:7070.
            Repeatable. Written into the guest file before it is uploaded, so it
            is measured into PCR16 with the guest's code, not baked into the
            image: it can be given with --prebuilt.

  A guest may send requests to the public internet, and from this emulator also to the host
  running this script — 192.168.127.254 from inside — on every port but the runtime's own. There
  is no option for it: the rule is by address, in the runtime.

  For an emulator on a public host — test infrastructure, not a trust boundary: whoever runs the
  host can read every tenant's data and sign attestation documents. See docs/DEV_ENCLAVE.md.

  --push-app-id ID
            real notifications, through that AWS End User Messaging Push
            application, instead of the stub. Signed as this host's instance
            role, so the host must be on EC2, with a role allowed to send
            through the application. Not a secret: the application's FCM
            channel holds the Firebase credential, and the image only names it.
  --memory SIZE
            the enclave's memory, as QEMU's -m. Default $QEMU_MEMORY.
  --store-bind ADDR
            publish MinIO on ADDR only, e.g. 127.0.0.1 — its credentials are
            the well-known defaults.
  --publish-hook CMD
            run CMD with this run's directory once the enclave is up: the trust
            root is new every boot, so whatever pins it needs the new one.
  --pack DIR
            build the image and every host binary into DIR and stop. Image
            options apply; run options do not.
  --prebuilt DIR
            run from a DIR --pack made, on a host with Docker, KVM and vsock but
            no Nix, cargo or git. Image options are fixed by the pack and refused.
EOF
    exit 2
}

# Each value is required rather than defaulted to empty, and `--name` is
# checked against a pattern. lib.sh derives RUNDIR from it and clears that
# directory before a run, so an empty or `..`-bearing name would have it delete
# a directory nobody asked it to — including the tools installed under
# target/qemu-nitro.
need() { [[ -n "${2:-}" ]] || { echo "$1 needs a value" >&2; usage; }; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --guest) need "$1" "${2:-}"
            # An absolute path, resolved before lib.sh changes anything: the component is named
            # relative to wherever the caller ran this from, which is very unlikely to be this
            # directory.
            guest="$(readlink -e "$2")" || { echo "no such component: $2" >&2; exit 1; }
            if [[ -z "$GUEST_WASM" ]]; then GUEST_WASM="$guest"; else OTHER_GUESTS+=("$guest"); fi
            shift 2 ;;
        --port)  need "$1" "${2:-}"; HTTPS_PORT="$2"; shift 2 ;;
        --name)  need "$1" "${2:-}"; PREFIX="$2";     shift 2 ;;
        --keep-store) KEEP_STORE=1; shift ;;
        --guest-env) need "$1" "${2:-}"; GUEST_ENV="${GUEST_ENV:+$GUEST_ENV,}$2"; shift 2 ;;
        --fresh) FRESH_STORE=1; shift ;;
        --push-app-id) need "$1" "${2:-}"; PUSH_APP_ID="$2"; shift 2 ;;
        --memory) need "$1" "${2:-}"; QEMU_MEMORY="$2"; shift 2 ;;
        --store-bind) need "$1" "${2:-}"; STORE_BIND="$2"; shift 2 ;;
        --publish-hook) need "$1" "${2:-}"; PUBLISH_HOOK="$2"; shift 2 ;;
        --pack) need "$1" "${2:-}"; PACK_DIR="$2"; shift 2 ;;
        --prebuilt) need "$1" "${2:-}"; BUNDLE="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done

[[ "$PREFIX" =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] \
    || { echo "--name must be letters, digits, _ or -, and start with a letter or digit" >&2; exit 1; }
[[ "$HTTPS_PORT" =~ ^[0-9]+$ ]] && (( HTTPS_PORT > 0 && HTTPS_PORT < 65536 )) \
    || { echo "--port must be a port number" >&2; exit 1; }

# Each ends up inside a Nix expression or the guest's file, so it is held to exactly the shapes it
# can take.
IFS=, read -ra guest_env <<<"$GUEST_ENV"
for kv in "${guest_env[@]}"; do
    [[ "$kv" =~ ^[A-Z_][A-Z0-9_]*=[A-Za-z0-9:/._-]*$ ]] \
        || { echo "--guest-env $kv: expected NAME=VALUE (letters, digits and :/._- in the value)" >&2; exit 1; }
    [[ "$kv" != ENCLAVE_* && "$kv" != AWS_* ]] \
        || { echo "--guest-env $kv: ENCLAVE_ and AWS_ variables are withheld from guests" >&2; exit 1; }
done
[[ -z "$GUEST_ENV" || ${#OTHER_GUESTS[@]} -eq 0 ]] \
    || { echo "--guest-env configures the one guest: write several guests' settings with tests/qemu/guest-env.py" >&2; exit 1; }
[[ -z "$PUSH_APP_ID" || "$PUSH_APP_ID" =~ ^[0-9a-f]{32}$ ]] \
    || { echo "--push-app-id must be an application id: 32 hex characters" >&2; exit 1; }
[[ "$QEMU_MEMORY" =~ ^[1-9][0-9]*[MG]$ ]] || { echo "--memory must be like 1536M or 3G" >&2; exit 1; }
[[ -z "$STORE_BIND" || "$STORE_BIND" =~ ^[0-9.]+$ ]] || { echo "--store-bind must be an IPv4 address" >&2; exit 1; }
[[ -z "$PACK_DIR" || -z "$BUNDLE" ]] || { echo "--pack and --prebuilt are exclusive" >&2; exit 1; }
[[ -z "$PACK_DIR" || -z "$GUEST_ENV" ]] \
    || { echo "--guest-env configures a guest, and a bundle carries none: give it when the bundle boots" >&2; exit 1; }
if [[ -n "$PACK_DIR" ]]; then
    mkdir -p "$PACK_DIR" && PACK_DIR="$(readlink -f "$PACK_DIR")"
fi
if [[ -n "$BUNDLE" ]]; then
    # The image is what it was packed as. An image option here would describe an enclave that is
    # not the one about to boot, and the summary would believe it.
    [[ -z "$PUSH_APP_ID" ]] \
        || { echo "--prebuilt fixes the image: pass image options to --pack instead" >&2; exit 1; }
    BUNDLE="$(readlink -f "$BUNDLE")" && [[ -f "$BUNDLE/image.env" ]] \
        || { echo "--prebuilt $BUNDLE: not a bundle (no image.env)" >&2; exit 1; }
    [[ -n "$GUEST_WASM" ]] || { echo "--prebuilt needs --guest: a bundle carries no guest" >&2; exit 1; }
    # lib.sh reads image.env itself, for run-e2e.sh's sake as much as this script's.
fi

if [[ -n "${FRESH_STORE:-}" && -z "${KEEP_STORE:-}" ]]; then
    echo "--fresh only means something with --keep-store: without it every start is fresh" >&2
    exit 1
fi

export GUEST_WASM PREFIX HTTPS_PORT KEEP_STORE FRESH_STORE GUEST_ENV PUSH_APP_ID \
    QEMU_MEMORY STORE_BIND PACK_DIR BUNDLE
# shellcheck source=lib.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

if [[ -n "$PACK_DIR" ]]; then
    enclave_pack
    exit 0
fi

enclave_bring_up

# The wallet the summary below is written against, so the command it prints
# works as printed. Registration is open — any wallet may register and gets its
# own tenant — so this is one identity among however many a client goes on to
# create, not a credential the enclave holds.
#
# `enrol`, not a signed request to some route: this serves whichever component
# was handed to it, and a guest of somebody else's has no route this script
# could know to ask for. Registration goes to the runtime and never reaches the
# guest, so it works against any of them. It also checks the attestation, and
# keeps the proof for the command below.
say "registering a wallet, so there is something to try"
signed --dump-proof "$RUNDIR/proof" enrol >/dev/null || fail "the enclave refused to register a wallet"

if [[ -n "$PUBLISH_HOOK" ]]; then
    say "publishing this boot's pins"
    # Not fatal: the enclave is up and serving either way, and a hook that failed says so itself.
    $PUBLISH_HOOK "$RUNDIR" || echo "the publish hook failed; clients still hold the previous pins" >&2
fi

if [[ -n "${KEEP_STORE:-}" ]]; then
    store_note="The store in $STORE_DIR is kept: it resumes, with its tenants and
their data, and the new guest is an upgrade of it. --fresh discards it."
else
    store_note="That is a fresh start, not a reload: the store is rebuilt, so the
enclave boots into genesis rather than resuming. --keep-store keeps it."
fi

guest_pins="$(printf ' --guest-pcr %s' "${GUEST_PCRS[@]}")"

if [[ -n "$PUSH_APP_ID" ]]; then
    wakes="push application $PUSH_APP_ID"
else
    wakes="$PUSH_RECORD  (every notification the guest raised, as JSON)"
fi

cat <<EOF

== the enclave is up ==

  url      https://127.0.0.1:$HTTPS_PORT
  egress   the public internet, and this host on every port but the runtime's own

What a client has to pin. All of it, and none of it stands in for another: PCR0
is the image, taken by the hypervisor and unforgeable from inside; PCR16 is your
component, measured by the runtime before it could obtain a key, and with more
guests there is a value for each; the trust root is what the documents chain to.

  --pcr0        $EXPECTED_PCR0
$(printf '  --guest-pcr   %s\n' "${GUEST_PCRS[@]}")
  --trust-root  $TRUST_ROOT

The certificate is self-signed: the enclave made it at boot, and makes a new one
every boot. No CA vouches for it, and none needs to — a client accepts whatever
certificate is presented, checks that an attestation document binds its hash,
and pins it from there.

Try it with the client this repo builds. It signs an approval with its wallet
share for each request, which is the only way anything reaches the guest:

  $WALLET \\
      --url https://127.0.0.1:$HTTPS_PORT --state $RUNDIR/alice.json \\
      --trust-root $TRUST_ROOT \\
      --pcr0 $EXPECTED_PCR0$guest_pins \\
      get --path /counter

The path /counter is one the example guest serves; against your own component,
ask for one of its own. The enrol subcommand reaches only the runtime, so it
works whichever guest is loaded.

Or verify the attestation the registration above was answered with, on its own:

  $ATTEST --document $RUNDIR/proof/document.b64 \\
      --peer-certificate $RUNDIR/proof/certificate.der \\
      --nonce \$(cat $RUNDIR/proof/nonce.hex) \\
      --trust-root $TRUST_ROOT \\
      --pcr0 $EXPECTED_PCR0$guest_pins

Console:  $CONSOLE
Store:    http://127.0.0.1:9000  (minioadmin/minioadmin, bucket $ROOTS_BUCKET)
Disk:     $ZFS_IMG (the pool, served on vsock 10809)
Wakes:    $wakes

To run a new build of your guest, stop this and start it again with the new
component. $store_note PCR16 changes either way, and the trust root and the
certificate are new every boot — a client still pinning the old ones will refuse
this enclave, which is the point.

  $REPO/tests/qemu/dev-enclave.sh --guest <new.wasm>${KEEP_STORE:+ --keep-store}

Ctrl-C to stop everything.
EOF

# The trap in lib.sh does the tearing down; this only has to stay alive for it.
# `wait` rather than a sleep loop, so Ctrl-C is handled at once.
while true; do
    if ! docker inspect -f '{{.State.Running}}' "$PREFIX-qemu" 2>/dev/null | grep -q true; then
        echo
        echo "the enclave stopped. Last of its console:" >&2
        plain | tail -20 >&2
        exit 1
    fi
    sleep 5 &
    wait $!
done
