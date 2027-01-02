# The deployment the e2e boots: `packages.eif-qemu`, and `packages.eif`, the
# same settings under the production binary, which `nix build .#eif --rebuild`
# checks reproduces. Its values are the e2e's own: MinIO's `e2e-roots` bucket,
# a store thrown away after every run.
#
# A real deployment keeps a file of this shape with its own infrastructure and
# builds its image from it:
#
#   packages.x86_64-linux.eif = enclave-runtime.lib.x86_64-linux.mkEif (import ./deployment.nix);
#
# Everything here is baked into the image, so PCR0 covers it, and that is the
# point: **changing any value here changes PCR0**. Two deployments are two
# images, a KMS key policy pinned to one will not release to the other, and
# clients pin different measurements. The enclave's identity includes what it
# operates on.
{
  # The deployment's name, which names every AWS resource it uses, by one rule
  # its infrastructure must follow:
  #
  #   <name>-roots                    the Object-Locked roots bucket, made
  #                                   before the deployment and kept after it
  #   <name>-kv                       the KV store's DynamoDB table, with `kv`:
  #                                   keyed by the strings `pk` and `sk`, which
  #                                   the role may get, put, delete and query
  #   KMS keys tagged enclave-name    each release's key, which the enclave
  #                                   creates at its first boot; the role may
  #                                   create keys with that tag
  #   /<name>/master-key/…            each release's sealed master secret (SSM),
  #                                   under its id, sha256(pcr0 ‖ pcr16), with
  #                                   PCR17 and on after those when there are
  #                                   more guests
  #   /<name>/operator-master-ciphertext
  #                                   the operator's master as KMS ciphertext
  #                                   (SSM), under a key that releases it only
  #                                   to approved PCR0 and PCR16 pairs, and
  #                                   PCR17 and on with more guests: a policy
  #                                   that leaves one out lets the host swap
  #                                   that guest's file (docs/GUESTS.md)
  #   /<name>/guest                   the guest output log group
  #   <name>                          the guest metrics namespace
  #   <name>-tasks, <name>-scheduler  the background tasks' table, queue and
  #                                   schedule group, and the scheduler's role
  #
  # 1-50 lowercase letters, digits and hyphens.
  name = "e2e";

  # A key prefix inside the roots bucket. Empty for a bucket of its own.
  bucketPrefix = "";

  # 32 hex characters: the HKDF salt, so two filesystems under one master
  # secret stay independent. Not a secret, and supplied rather than read from
  # the store: the keys that verify a root record derive from it, so taking it
  # from the store would mean trusting the store to say which key checks its
  # own signature.
  fsId = "00000000000000000000000000000000";

  # The operator master's SHA-256. The runtime takes the master KMS releases
  # only if it hashes to this, so the parent cannot hand it a master of its
  # own. Not a secret: the master is 32 random bytes. This is the hash of the
  # emulator's fixed master (flake.nix, `ENCLAVE_OPERATOR_MASTER`).
  operatorMasterSha256 = "4bb06f8e4e3a7715d201d573d0aa423762e55dabd61a2c02278fa56cc6d294e0";

  # Optional, and none here: secrets handed to the guest as environment
  # variables, `{ NAME = "<sha256 of its value>"; }`. Each is KMS ciphertext
  # at `/<name>/guest-secret/<NAME>` in SSM, read at boot and taken only if it
  # hashes to what is named (`ENCLAVE_GUEST_SECRETS`). `"<guest id>/<NAME>"`
  # is for the guest with that id, and no other is handed it.
  # guestSecrets = { };

  region = "us-east-1";

  # The AWS account's 12 digits, which the task queue's URL and the scheduler
  # role's ARN carry. Needed only with `tasks`.
  accountId = "";

  # This runtime release's number. Bump it with every release and never reuse
  # one: a pool last written by a higher number is refused.
  release = 1;

  # How long each root record is locked against deletion, in seconds (Object
  # Lock, COMPLIANCE: nobody can shorten it, AWS support included). It is the
  # horizon of the rollback guarantee, and how long the roots bucket outlives
  # the deployment. The runtime's default is a week; a deployment that holds
  # real value sets longer, and a test deployment says a day, the least the
  # runtime accepts, so it can be retired.
  rootRetentionSecs = 86400;

  # Guest stdout and stderr to CloudWatch as well as the console, in the
  # `/<name>/guest` group's `guest` stream, which the deployment creates. The
  # e2e has no CloudWatch: its credentials are MinIO's.
  guestLogs = false;

  # Guest telemetry (wit/telemetry): each guest invocation to X-Ray as one
  # trace attributed to its tenant, and guest metrics to CloudWatch under the
  # `<name>` namespace. Each needs the instance role's grant.
  xray = false;
  metrics = false;

  # Background tasks through AWS, for a guest that exports `run-task`: the
  # `<name>-tasks` table, queue and schedule group, and the `<name>-scheduler`
  # role, which the deployment creates. Off, a production enclave runs no
  # background tasks, and a testing one (the e2e's) holds them in memory.
  tasks = false;

  # `wasi:keyvalue` for any guest, in the `<name>-kv` table. Values are
  # encrypted here, so the host reads none, but it can delete one or put an
  # older one back: keep what that would hurt in a guest's files. Off unless a
  # deployment says so; the e2e's table is made by `tests/qemu/lib.sh`.
  kv = true;

  # The AWS End User Messaging Push application wake signals go through, or ""
  # for none. Its FCM channel holds the Firebase credential, so the image
  # carries no secret: the runtime signs as the instance's role. The e2e's
  # goes to a stub on the host instead.
  pushAppId = "e2e";

  # The guests are not here. The runtime fetches every `.wasm` file from
  # `guest/` in the roots bucket and measures each into a register of its own,
  # PCR16 and on, before it asks KMS for a key, so changing a guest is an
  # upload and a new key, not a new image. A guest's own settings travel inside
  # its file (`tests/qemu/guest-env.py`) and are measured with it
  # (docs/GUESTS.md).
}
