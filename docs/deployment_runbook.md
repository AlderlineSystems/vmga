# VMGA Deployment Runbook

This runbook describes the minimum deployment posture needed before VMGA can be
described as a hard Gmail governance boundary.

## Required Preconditions

1. The agent process cannot read Gmail OAuth tokens, approval verifier secrets,
   VMGA policy files, or executor credentials.
2. The agent cannot call Gmail write-capable APIs outside VMGA.
3. Approval happens through a channel the agent cannot spoof or operate.
4. VMGA state and evidence paths are not writable by the agent.
5. Kinetic actions fail closed when policy, state, approval, or evidence writes
   are unavailable.

## Local Broker Operations

For a local production-adjacent setup, run VMGA as an operator-owned broker
process on loopback. Keep the broker environment file, policy file, SQLite
state, JSONL evidence, gog OAuth material, and keyring password outside the
agent-readable repository.

Minimum broker environment:

```text
VMGA_APPROVAL_SECRET=<operator-owned secret>
VMGA_BROKER_TOKEN=<operator-owned broker bearer token>
VMGA_EVIDENCE_HMAC_KEY=<operator-owned evidence HMAC secret>
VMGA_EVIDENCE_HMAC_KEY_ID=<stable evidence key id>
GOG_KEYRING_PASSWORD=<operator-owned keyring password>
VMGA_BROKER_URL=http://127.0.0.1:8765
```

Minimum broker command shape:

```bash
vmga-broker \
  --host 127.0.0.1 \
  --port 8765 \
  --backend gogcli \
  --gog-binary /opt/homebrew/bin/gog-agent-safe \
  --gog-home /path/outside/agent/gog-home \
  --policy /path/outside/agent/policy.yaml \
  --state-db /path/outside/agent/state.sqlite3 \
  --ledger /path/outside/agent/evidence.jsonl \
  --canary-registry /path/outside/agent/canaries.yaml \
  --agent-root /path/to/agent/workspace \
  --ledger-rotate-bytes 10485760 \
  --ledger-backups 500
```

The broker CLI refuses unauthenticated startup by default. Use
`--allow-unauthenticated` only for loopback-only fake-backend development, never
for live mailbox credentials or remote ingress. The built-in HTTP server does
not provide TLS; put it behind an authenticated local/private-network boundary
or an external TLS-terminating ingress when it is not loopback-only.

Use `launchd`, systemd, or another operator-owned supervisor for restart and log
capture. The supervisor wrapper should source secrets from the operator-owned
environment file and should not live in an agent-writable directory.

Health and recovery checks:

```bash
curl -fsS http://127.0.0.1:8765/health
curl -fsS http://127.0.0.1:8765/v1/posture
vmga-operator --json posture --local \
  --agent-root /path/to/agent/workspace
vmga-operator --state-db /path/outside/agent/state.sqlite3 list \
  --policy /path/outside/agent/policy.yaml
vmga-verify-evidence /path/outside/agent/evidence.jsonl \
  --state-db /path/outside/agent/state.sqlite3 \
  --hmac-key "$VMGA_EVIDENCE_HMAC_KEY_ID=$VMGA_EVIDENCE_HMAC_KEY" \
  --json
```

Policy files are checked when the broker starts, and it refuses to start on a
value it cannot apply. `approval_workflow.expiration` is a whole number of
seconds, or a number followed by `m` or `h`, from one second to one year.
`content_analysis.enabled` and `domain_policy.log_external_senders` are accepted
but have no effect: content risk is always evaluated, and external senders are not
logged separately.

`/v1/posture` is a runtime self-check, not a formal sandbox proof. It reports
whether VMGA can locally see hard-enforcement preconditions such as broker auth,
backend wrapper choice, obvious path placement, evidence rotation, approval
mode, and evidence-integrity mode. `unknown` never counts as hard-ready.
Path-isolation checks report `unknown` unless the operator supplies the
agent-readable roots with `--agent-root`. Direct Gmail/Workspace bypass closure
is not locally provable by VMGA; it becomes `pass` only when the operator
supplies `--attest-no-direct-bypass` and a `--direct-bypass-evidence` reference.
If the posture mode is `advisory` or `cannot_determine`, describe the
deployment that way until missing credential-isolation, direct-bypass, and
evidence-anchor proof is collected.

Use `--attest-no-direct-bypass` only after collecting evidence that the
mailbox-capable agent cannot reach direct Gmail, Workspace, browser, CLI, MCP,
cron, or plugin write paths outside VMGA. Include a durable reference with
`--direct-bypass-evidence`; do not use a bare attestation as a substitute for
reviewable deployment evidence.

### Canary tripwire

Operators may configure a dedicated canary registry with
`--canary-registry /path/outside/agent/canaries.yaml`; see
[Canary tripwire](canary_tripwire.md) for the registry schema, trip behavior,
evidence, and limits. Keep the registry operator-owned and non-writable by the
agent, separate from policy and proposal inputs. Supply every relevant
`--agent-root`: broker startup refuses a registry under a configured agent root,
and posture reports registry placement, but this path comparison is not a
filesystem-permission proof. Follow the canary document's staging check before
arming a deployment; it also describes the optional operator-hosted decoy
beacon pattern, which VMGA neither hosts nor ingests.

The posture self-check distinguishes declared modes from operative ones.
`signature` approval mode passes only when an approver keyring with at least
one active, parseable Ed25519 key is actually loaded; declared-but-unloaded
signature mode reports `warn` as non-operative. A chain evidence-integrity mode
passes only when the evidence HMAC key is configured, an expected-head
checkpoint exists, and the existing chain verifier returns `verified_intact`
over the current ledger; `verified_tampered` is `fail` (mode advisory) and
`cannot_verify` is `unknown` with the verifier's reason surfaced — for example,
`vmga-operator posture --local` without the evidence key honestly reports
`unknown` rather than guessing. Operative posture is still not proof of
deployment-boundary isolation: `signature` approval
mode verifies Ed25519 detached approvals with broker-held public keys only; it
supports hard approval-enforcement claims only when the approver private key is
isolated from both broker and agent authority domains. Residuals: private-key
compromise, operator signing-device compromise, and intentional operator
approval are outside VMGA's approval-signature boundary. HMAC approval mode
remains broker-forgeable and advisory/dev. Evidence integrity is active only
when both evidence HMAC environment variables are present and the expected-head
checkpoint is stored outside the agent-writable workspace. Without that anchor,
JSONL evidence remains advisory and `vmga-verify-evidence` reports
`cannot_verify`, never success.

`vmga-operator list` and `show` read the database directly and include proposals
the broker no longer accepts. With the broker's `--policy` they mark each one
`expired` true or false; without it `expired` is unknown.

If `/health` reports lockdown, inspect evidence first, then reset only through
an operator-controlled maintenance path. `reset_lockdown` is an in-process
maintenance API, not a public broker route; do not expose it to agents or remote
callers without separate operator authentication. If state or evidence writes
fail, preserve the failed files for diagnosis and restart only after
permissions, disk space, and policy paths are corrected.

SQLite state uses Write-Ahead Logging and a busy timeout so simultaneous broker
callers can read while another request writes. This is not a queue by itself;
high-volume batch callers should still serialize kinetic work at the agent or
operator layer.

VMGA uses at-most-once approval-consumption semantics for kinetic execution.
With `SQLiteStateStore`, an approval is transactionally marked `used` before the
backend side effect begins; concurrent broker processes against the same SQLite
database cannot both consume the same approval. If the broker or backend fails
after consumption but before the mailbox side effect completes, replay is denied
on restart. That can lose a draft/send attempt, but it fails safer than
replaying a mailbox side effect. Operators should inspect evidence and submit a
new proposal when a consumed execution fails. If the ledger shows
`vmga_state_saved` with operation `approval_consumed` for a proposal and no
`vmga_action_executed` after it, the outcome is unknown: check the mailbox
before submitting that work again.

Run one broker process per state database and ledger; several writers are not
supported. SQLite stops two brokers from using the same approval, but that is
the only such guarantee. Each process keeps its own denial counts, so a second
broker can save old counts back after a lockdown reset and the next denial then
locks down again. Two writers also corrupt an HMAC evidence chain. If a second
broker was running during a reset, stop it, reset again and restart. Never run
brokers of different versions against the same database: an older version drops
fields it does not know when it saves.

The built-in broker still uses an in-process adapter lock for proposal,
approval, execution, and lockdown-reset mutations inside one process. For
hard-enforcement claims, multi-process deployments must use the SQLite state
store or another state backend with equivalent transactional consume before
execution semantics. That covers approval consumption only and does not make
several brokers on one database a supported setup.

Each broker proposal receives a `correlation_id`. Supplying one in the request
preserves the caller's ID; otherwise the broker generates one. Proposal, state,
approval, and execution evidence events carry that ID so a single lifecycle can
be traced in the JSONL ledger.

The JSONL ledger supports size-based rotation through `--ledger-rotate-bytes`
and `--ledger-backups`. Operators can also use OS log rotation if compression or
central collection is required. Rotate before local disk pressure becomes a
mailbox availability risk.

Rotation deletes nothing until the first event of the new file is on disk, so
one file more than `--ledger-backups` can exist for a moment. That first event
is written to `<ledger>.new` and renamed into place in one step. If a rename or
delete fails, stored segments stay in place and a later append finishes the job. One missing number among the rotated files is normal until
then. The oldest segment is renamed to `<ledger>.expired` first, and that is the
only ledger file VMGA ever deletes.

Keep your own copies and archives in a different folder. Beside the ledger, the
names `<ledger>.1` up to `<ledger>.<--ledger-backups>`, `<ledger>.expired` and
`<ledger>.new` belong to VMGA. A dated file such as `<ledger>.20261225` is neither read nor
deleted, and `vmga-verify-evidence` warns about it. If a numbered file may not
belong to the rotation, for example after lowering `--ledger-backups`, VMGA
keeps every file, pauses rotation, says so in the broker log and goes on
recording in the current file. To resume, stop the broker and either restore the
higher count or move the files that are not VMGA's to another folder. Moving real
segments away breaks an HMAC chain.

With evidence HMAC mode enabled, set `--ledger-backups` high enough that no
segment is ever pruned. To archive evidence, copy segments and leave the
originals in place: there is no supported way yet to start a new chain on an
existing state database. Once the oldest segment is pruned or moved, the chain
no longer starts at its recorded genesis and verification reports
`verified_tampered` with `genesis_mismatch` from then on. An edited record is
still reported as `mac_mismatch`, but a removed segment or a cut-off end can no
longer be told apart from normal pruning.

When evidence HMAC mode is enabled, VMGA verifies the ordered retained segment
set from the oldest rotated backup through the active file. It checks per-record
MACs, sequence continuity, cross-file seams, the genesis anchor, and the
expected head. Deleting a retained rotated segment is reported as tampering.
History pruned beyond the retained backups is outside Tier 1 and needs an
external append-only or WORM sink if older history must remain verifiable.

Tier 1 does not protect against a compromised broker/operator context that can
both rewrite evidence and read the evidence HMAC key, or forge the checkpoint in
state. Keep the key, state DB, and ledger outside the agent authority domain and
record that placement in deployment evidence.

### Repairing An Unfinished Evidence Write

A crash or a full disk can cut off the last line of the ledger. The complete
records before it stay readable, and `vmga-verify-evidence` reports the file as
invalid until the line is dealt with. VMGA never appends after such a line.

With evidence HMAC enabled, the broker checks the complete records against the
checkpoint when it starts. If they are intact it moves the cut-off bytes to
`<file>.unfinished-<id>`, says so in its log and continues. In every other case
it refuses to start and changes nothing: the records do not match, older
segments were pruned, or HMAC is off, so there is nothing to compare with. Then:

1. Keep the broker stopped and copy the whole ledger folder and the state
   database somewhere else.
2. Run `vmga-verify-evidence` with `--state-db` and look at the error and the
   integrity result. Anything other than `verified_intact` for the records
   themselves, apart from a `genesis_mismatch` you can explain by earlier
   pruning, needs an investigation first. Without HMAC, compare the last
   complete records with the state database and the mailbox.
3. When you accept the complete records, move the cut-off bytes aside for each
   file named in the error:

   ```bash
   python -c 'import sys; from vmga.evidence_integrity import set_aside_unfinished_line; print(set_aside_unfinished_line(sys.argv[1]))' \
     /path/outside/agent/evidence.jsonl
   ```

4. Verify again, keep the `.unfinished-` file with the evidence, and start the
   broker. The event that was cut off was never confirmed, so check the mailbox
   before repeating the work it belonged to.

If a write fails and cannot be undone while the broker is running, it records
nothing more until it is restarted.

## Upgrading From v0.3.0 Or Earlier

1. **Check the policy file with the new version.** This touches no state:

   ```bash
   python -c 'import sys; from vmga.vmga_adapter import load_vmga_policy; load_vmga_policy(sys.argv[1]); print("policy OK")' \
     /path/outside/agent/policy.yaml
   ```

   Fix blank files or files that are not a mapping, quoted or blank booleans,
   wrong list types and invalid durations. Then review the action lists,
   per-action approval flags, label allowlist and risk threshold, which are now
   enforced. An external Reply-To counts as an external recipient, and
   `recipient_count` includes Cc and Bcc. The three packaged profiles load
   unchanged. Set the Hermes broker URL and token in the host environment, not
   in tool arguments. Callers must send recipients and IDs as lists of strings.
2. **Stop every broker and other writer.**
3. **Back up before running any new command.** Even `vmga-operator list` adds a
   table to an older database. SQLite's own backup includes work still in the
   write-ahead log; the evidence checkpoint is stored in the same database:

   ```bash
   sqlite3 /path/outside/agent/state.sqlite3 ".backup '/path/to/backup/state.sqlite3'"
   cp -p /path/outside/agent/evidence.jsonl* /path/to/backup/
   ```

   Keep access to the original evidence HMAC keys and approval public keys.
   If the ledger folder already holds your own `<ledger>.expired` or
   `<ledger>.new`, move it elsewhere first. VMGA now overwrites or deletes both
   names.
4. **Inspect a second copy, not the backup.** Run `vmga-verify-evidence` on it
   and record the result, then list the stored work. Without `--policy`, expiry
   is unknown:

   ```bash
   vmga-operator --state-db /path/to/copy/state.sqlite3 list \
     --policy /path/outside/agent/policy.yaml
   ```

   An older version could leave a cut-off line behind. The new broker then
   refuses to start, or repairs it as described above.
   Investigate gaps that already exist separately: raising the backup count
   does not restore lost history, and evidence written without HMAC stays
   unverified.
5. **Check the mailbox before resubmitting anything** that was consumed or whose
   outcome is unclear, including old records with no consumption event. An
   unused approval does not prove that the work is still outstanding.
6. **Start one broker** per database and ledger, never two versions together.
   With evidence HMAC enabled, set `--ledger-backups` explicitly, because the
   default is 5. Watch free space and the number of segments, and raise the
   limit before anything is pruned: no finite number lasts forever. Verify the
   evidence again.
7. **Replace unused approvals.** Approvals from older versions are refused with
   `vmga_approval_binding_mismatch`. For work still wanted and confirmed not
   done, submit a new proposal and approve that. Proposals still pending and
   unexpired can be approved under the current rules. Denial counts now survive
   a restart.

To roll back, stop every writer and check unfinished work first. An older
version drops the new approval fields when it saves. Do not restore an old
database over newer work, and never replay work that was already consumed.

## Real-Account Smoke Test

Use `scripts/vmga_live_smoke.py` only after the broker is running and gog auth
has been configured in an operator-owned gog home. The smoke script calls the
broker, not gog directly.

**Live draft warning:** `--create-draft` creates a real Gmail draft. Use the
default `[VMGA-SMOKE]` tag or another unique subject/body marker, verify the
draft in Gmail, then search for that marker in Drafts and delete the generated
drafts before sharing evidence or tagging a release.

The smoke script uses a per-run actor for its intentional send-denial probe so
repeated smoke runs do not accumulate denial counts toward the broker lockdown
threshold for the main smoke actor.

Read/search and send-denial probe:

```bash
python scripts/vmga_live_smoke.py \
  --live \
  --broker-url http://127.0.0.1:8765 \
  --safe-recipient operator@example.com
```

Approved draft creation:

```bash
export VMGA_APPROVAL_SECRET=<operator-owned secret>
python scripts/vmga_live_smoke.py \
  --live \
  --create-draft \
  --broker-url http://127.0.0.1:8765 \
  --safe-recipient operator@example.com
```

Draft creation is a real Gmail side effect. The script expects `send` to remain
denied and writes a redacted transcript under `artifacts/`. Draft smoke tests
add a `[VMGA-SMOKE]` marker to the subject and body so generated drafts can be
searched and bulk-deleted later.

Redaction happens in memory before the transcript is written. Do not pipe raw
broker responses to temporary files before redaction.

## OpenClaw Deployments

For OpenClaw, VMGA assumes one trusted operator boundary per gateway. Use
separate gateways, OS users, hosts, VMs, or containers for materially different
trust boundaries. Shared routing labels and `sessionKey` values are context
selectors, not VMGA authorization boundaries.

Before exposing an OpenClaw-backed VMGA deployment, run:

```bash
openclaw config set gateway.mode local
openclaw doctor
openclaw security audit --deep
openclaw secrets audit --check
openclaw sandbox explain --json
openclaw approvals get --gateway --json
openclaw health
openclaw plugins inspect plugin.vmga
```

Record the audit output, accepted residual warnings, gateway config hash, VMGA
policy hash, plugin manifest hash, secrets audit output, and proof that non-VMGA
Gmail write paths are denied. If `openclaw secrets apply` or
`openclaw secrets reload` is part of the deployment, keep the plan and reload
result in release evidence. See `docs/openclaw_integration.md` for the detailed
OpenClaw checklist.

`plugin.vmga` being loaded is not sufficient. Gateway mode, token auth, command
owner, session storage, plugin status, sandbox posture, secrets posture, and
direct-bypass denial evidence must all be captured before calling OpenClaw
runtime wiring ready.

If sandbox configuration, OpenShell policy, SSH sandbox auth, Docker image,
backend, mode, or setup commands change, recreate the affected sandbox runtimes
with `openclaw sandbox recreate` before treating the new policy as active.
Capture the effective sandbox mode, backend, scope, workspace access, sandbox
tool policy, elevated gates, bind mounts, and OpenShell mode/policy where
applicable.

Sandboxing, tool policy, and elevated mode are separate controls. Sandboxing
decides where tools run, tool policy decides what is callable, and elevated mode
is an exec-only path outside the sandbox. A hard VMGA deployment should deny
elevated exec for mailbox-capable agents and prove `exec` cannot mutate Gmail
state outside VMGA.

Treat OpenClaw `/tools/invoke` as a gateway operator surface. A deployment must
prove that direct mailbox write tools cannot be invoked through it unless they
emit VMGA proposals and pass through VMGA execution.

OpenClaw exec approvals and node pairing are not substitutes for VMGA approval.
VMGA approval remains proposal-bound, non-replayable, and verified by VMGA before
any Gmail side effect.

SecretRefs are useful but do not isolate secrets from an agent that can read
files or execute commands in the same authority context. If plaintext
credentials, OAuth refresh material, copied configs, backups, generated model
catalogs, or unsupported credential classes remain readable by the agent,
describe the deployment as advisory.

OpenClaw fs-safe and secure file helpers are guardrails for trusted OpenClaw code
handling untrusted paths; they are not a sandbox. VMGA state, evidence, Gmail
credentials, browser profiles, Docker sockets, and OpenClaw config/auth material
must stay outside any agent-readable or sandbox-mounted path.

## Hermes Deployments

For Hermes, VMGA hard enforcement requires a shell-free VMGA mail tool surface
and credential isolation from the Hermes agent process. Hermes dangerous-command
approval, YOLO state, Docker isolation, MCP environment filtering, Tool Gateway
routing, and credential pools are useful controls, but none replaces VMGA's
proposal-bound Gmail approval.

Before exposing a Hermes-backed VMGA deployment, record:

- Effective `~/.hermes/config.yaml` and `~/.hermes/.env` hashes with secrets
  redacted.
- Gateway allowlists or DM pairing state proving only intended senders can
  trigger the mailbox-capable agent.
- `approvals.mode`, `approvals.cron_mode`, `HERMES_YOLO_MODE`, and permanent
  `command_allowlist` posture.
- Terminal backend and Docker/remote runtime settings, including mounted
  volumes, forwarded env vars, credential files, resource limits, and whether
  `/var/run/docker.sock` is mounted.
- Proof that native Hermes Gmail/Workspace tools, direct Workspace CLIs, MCP
  servers, hooks, plugins, cron jobs, and browser sessions cannot mutate Gmail
  outside VMGA.
- Location and permissions for `~/.hermes/state.db`, gateway logs, VMGA evidence,
  VMGA state, and VMGA credential material.

If Hermes can read Gmail OAuth tokens, Google client secrets, VMGA verifier
secrets, VMGA policy/evidence, or direct Workspace credentials, describe the
deployment as advisory.

## Advisory Mode

If VMGA runs in the same authority context as the agent, or if the agent can read
tokens and policy files, describe the deployment as advisory governance only.

## Evidence To Collect

- Service identity and filesystem permission output.
- Network egress rules showing direct Gmail write paths are unavailable to the
  agent.
- Policy file hash and deployment config hash.
- Broker health output and VMGA operator proposal listing.
- Runtime posture output, including supplied agent roots and any direct-bypass
  attestation evidence reference.
- `gog-agent-safe` version and gog auth health, redacted.
- Hermes plugin status and VMGA handler smoke output, redacted.
- OpenClaw doctor, plugin inspect, secrets audit, sandbox explain, and approvals
  output, redacted.
- Redacted live smoke transcript when a real account is tested.
- Sample ledger entries for allow, deny, review-required, approval, execution,
  lockdown, and reset.

## Approval Token Hardening

VMGA approval tokens are HMAC values bound to `proposal_id`, `proposal_hash`,
`approver_id`, and a short UTC time window. The default generated token window
is five minutes, with one previous-window grace for clock skew. Approval records
also persist a proposal binding hash and a used flag so tokens cannot be applied
to a different proposal or replayed after successful execution.
