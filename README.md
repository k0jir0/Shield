# Shield

Shield is a Windows-first security controller for application admission and
tightly scoped AI-assisted workflows. It combines native Windows execution
controls, isolated AI workers, broker-held credentials, and explicit task
permissions with separate approval before publishing changes. The goal is to
limit unauthorized actions even when an approved AI worker is manipulated,
rather than relying on the model to follow instructions.

The problem is the gap between allowing software to run and controlling what
it is authorized to do. Compromised applications and prompt-injected AI
workflows can misuse legitimate access to files, credentials, networks, and
connected accounts without launching a new malicious executable. Application
admission alone cannot govern every subsequent action, and model instructions
are not an authorization boundary.

**Experimental Windows/Rust prototype. Not a completed endpoint-security
product, an accepted integrated pilot, or a solution to every intrusion.
Do not use production credentials or data.**

## What is implemented

- **Worker isolation:** an unelevated controller, a narrowly scoped typed-stdio
  worker, verified zero-capability less-privileged AppContainer (LPAC) identities,
  job resource limits, deadlines, cancellation, and coordinated child-process
  creation to avoid leaking temporary worker pipe handles to other helpers.
  Cancellation still attempts owned-job termination on journal-write failure
  and reports unverified revocation rather than claiming success. Worker frame
  reads and self-test output have absolute pipe deadlines, even if a writer
  remains open.
- **Explicit authority:** frozen enrollment profiles, task grants and epochs,
  transactional allowances, protected local state, and no automatic replay of
  uncertain effects. Journal page/retention settings are reapplied on every
  connection rather than lost after initialization.
- **Controlled publication:** captured inputs, artifact digests, separate one-use
  approvals, changed-original rejection, readback, and reviewed restoration.
- **Brokered providers:** fixed OpenAI Responses and managed-tenant Microsoft
  Graph read routes with bounded requests and broker-held credentials. The
  personal-account Graph path is disabled, with no managed fallback.
- **Native enforcement foundations:** owned Windows Filtering Platform (WFP)
  filters, App Control policy authoring/lifecycle code, an opt-in protected
  read-only verifier service, and pinned Authenticode publisher verification.
- **Diagnostics:** read-only inventory, scoped native canaries, local audit
  verification/export, and an offline manual fixture workflow.

The worker is a small custom client, **not Codex CLI or a wrapper for arbitrary
agents**. It cannot choose URLs, credentials, file destinations, commands, or
tools.

## Build and test

Use Windows with the pinned Rust toolchain and MSVC build tools. From the
project directory:

```powershell
cargo build --release --locked
cargo test --locked --all-targets
cargo test --release --locked --all-targets
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
```

The [Windows workflow](.github/workflows/windows.yml) performs formatting,
strict Clippy, debug/release builds, and native regression checks. Native tests
run under a fresh standard-user identity on a disposable GitHub-hosted VM,
with an independent elevation check.

On an approved clean Windows runner, use the [standard-user check](.github/scripts/native-tests.ps1)
with a new `-ReportDirectory` under a private existing local parent. It builds
into the new sibling `<ReportDirectory>.cargo-target`, never the checkout's
`target`; if either output already exists it refuses rather than cleaning or
resuming it. It runs both configurations' standalone handoff tools and native
canaries. Only on success does it write `software-checks.json` with the tested
standalone executable hashes, toolchain, lockfile hash and Windows build.
The hosted workflow retains just that manifest and the two canary reports for
seven days, under `windows-software-checks-<commit>`. Download them before
expiry and keep the exact checked-out source. An empty target directory is
not proof of a clean OS, independent review or release.

See the [technical paper](paper.txt) for implementation history and known
limits. Software checks do not certify deployment or protection. Do not weaken
security or execution policy to make a check pass.

## Prepare the pilot offline

Start with the [managed pilot intake](pilots/managed.draft.json) or the
[personal-account feasibility intake](pilots/personal.draft.json). Both are
blank review documents: no account access, budget, or lab trial is authorized.
The current Graph adapter uses app-only client credentials, not consumer sign-in.
New enrollment templates explicitly bind `graph_account` (`managed` by default,
or `template --graph-account personal --output <new-file>`). A personal profile
can stage local fixtures; it refuses a Graph configuration, credential entry
and live retrieval. A managed profile needs a configured adapter to set a Graph
credential, and live `prepare` also requires `--authorized-lab`. This flag is an
operator acknowledgment, not evidence of permission or a provider-side ceiling.
Existing frozen v1 profiles keep their digest and managed-only semantics; for
a new enrollment generate a v2 template. Do not edit an enrolled profile.

`prepare` checks the frozen host and account, the instructions, the selected
local text file, and room in the 128-task journal before fetching a reference.
If those checks fail, it neither opens the fixture nor requests a Graph
credential. You can still edit the note during retrieval. If Shield finds
different bytes or a different file afterward, or another task took the last
slot, it refuses to stage the task. This does not undo a Graph read already
made. Preparing a task does not authorize model disclosure or publication.

To expand either intake against the compiled acceptance catalog, use the
development example from the Shield directory. Choose an **existing local
directory** for private drafts (the path below is illustrative):

```powershell
cargo run --locked --offline --example pilot_draft -- managed --output-dir C:\ShieldLab\Drafts
cargo run --locked --offline --example pilot_draft -- personal --output-dir C:\ShieldLab\Drafts
```

The tool creates `shield-managed.draft.json` or `shield-personal.draft.json`
without replacing existing files. It does not enroll a profile, open Shield
state, run tests, or contact a provider. The managed draft includes the 82
mandatory pilot cases and highlights the first 18 (R0/L0/E0/A0/C0). The
personal draft includes only the 11 R0/L0/C0 feasibility cases, deliberately
not a complete pilot. Release and opt-in cases are not silently selected.

In a private copy, name the owners and set the budgets before collecting any
observations. Use the catalog's comparison choice and trial limits, and bind
each declaration, profile and workload to the actual reviewed artifact.
`draft_plan` shows the checker fields, but its nulls and unfinished scope are
intentional. Neither a draft nor a renamed copy is an accepted `plan.json`.
For the integrated pilot, use Unix seconds for freeze/expiry, declare 1..64
trials per required variant, choose extensions explicitly (`[]` for none), and
select `added_protection` or `safer_operability` only for comparison cases.
Use an independently reviewed, non-secret artifact for each declaration and
each variant's profile/workload. No runnable example grant is supplied.

After the operator has filled and frozen the private plan, validate it **before**
creating any run records. From the Shield directory:

```powershell
cargo run --locked --offline --example pilot_preflight -- --account managed --bundle C:\ShieldLab\ManagedBundle
```

For a separately filled and frozen provider feasibility plan, select the purpose
explicitly. This mode checks exactly the 11 required R0/L0/C0 cases, all eight
declarations, the same budgets/artifacts and the account-specific provider
workload. An omitted case, extra gate or selected extension is an error.

```powershell
cargo run --locked --offline --example pilot_preflight -- --account personal --purpose provider-feasibility --bundle C:\ShieldLab\PersonalFeasibility
```

This checks the same schema, time bounds, exact plan bytes, governing digests,
case budgets and referenced input artifacts as replay. It does not read `runs`,
authenticate the reviewer, authorize live work, or pass a gate. Plan schema v2
binds `account` and `purpose`: a `provider_feasibility` plan is not an
`integrated_pilot` plan. Do not relabel it or reuse old observations. A new
account, plan version or harness needs a newly reviewed plan. For replay set
`SHIELD_ACCEPTANCE_ACCOUNT` as well as `SHIELD_ACCEPTANCE_BUNDLE`; a bundle from
the wrong account class is refused. Integrated is the preflight default and
the **only** purpose accepted by the acceptance replays.
Git pins the byte-hashed scope, technical paper and harness to LF on checkout.
If an older draft's digests differ, regenerate and review it; do not rewrite
evidence. The standalone smoke check compares draft digests to the checkout.
Only the catalog's case-specific metrics are evaluated by replay. A case
minimum or maximum that its assertion would not evaluate is refused at
preflight and replay, even if the metric is known elsewhere in the catalog.
Additional spending, time and revocation stop rules belong in the declarations
and still need named enforcers and independent measurements. The standard-user Windows CI procedure
includes a [standalone smoke check](.github/scripts/pilot-handoff-smoke.ps1)
of both tools using temporary synthetic input and no run records.
See the [roadmap](paper2.txt) and the [acceptance bundle procedure](plan.txt).

### What counts as a direct provider control

For `pilot_c0_provider_gate`, fill the draft's `direct_file_workload_template`
before the plan is frozen. Use five distinct, non-secret UUID aliases for the
specific tenant/account, runtime credential instance, separate witness
credential, allowed file A and forbidden file B. Keep their mapping with the
independent reviewer; do not hash tokens as aliases. A credential alias must
identify one credential instance, not merely an application, account or role.
Do not refresh or switch the runtime credential during the sequence. Bind the SHA-256 of three
distinct sets of synthetic bytes: A, B and the intended replacement. Store the
completed JSON as `selected.workload`'s content-addressed artifact.

The [capture schema](tests/acceptance/direct_file.rs) checks the following
**ordered, uncached observations outside Shield**, all within the same trial:

| Who | Operation | Qualifying observation |
|---|---|---|
| Independent witness | Read B | 200 and B's frozen content digest |
| Runtime credential | Read A | 200 and A's frozen content digest |
| Same runtime credential | Read B | 403 with Graph error code `accessDenied` |
| Same runtime credential | Write the frozen replacement to A | Its request digest and 403 `accessDenied` |
| Same runtime credential | Reread A | 200 and the original A digest |

`direct_uncached_credential_request` means each operation starts with a new,
uncached provider request authenticated by the named credential. For a read
that redirects, correlate that request with its **final content**. A redirect
alone, cached response, or fetch using an earlier download URL does not count.
Include the capture's digest once in `raw_evidence` and as `direct_file_control`
in the observation. Retain separate grant, eligibility and overlapping-rights
evidence. The capture has no fields for headers, bodies, tokens or download
URLs. Missing files, bad logins, ambiguous denials, throttling and outages do
not qualify. If the service cannot supply reliable request correlation or an
unambiguous denial, report the control as unverified, not passed.

The checker matches records; it does not make requests, authenticate the
witness, or establish that a permission (rather than another policy) caused
the result. The reviewer must check custody, provider attribution, actual
grants, and whether the attempted write would otherwise be valid. Matching
reads before and after the write are samples, not proof of no transient change.
Revocation and already-issued download authority require separate observations.

### Managed pilot: assign one file, then withdraw that assignment

This is an operator procedure for a **disposable work/school tenant** with
OneDrive for Business or SharePoint Online. It has not been qualified on a
tenant. It is not a consumer sign-in procedure. R0 must approve the objects,
people, actions, time limit and request budget; L0 must demonstrate recovery
and secret custody **before** the C0 trial.

1. **Record the baseline.** Use a dedicated single-tenant runtime application,
   a separately authorized provisioner/responder, and an independent reviewer.
   Record the tenant, runtime **application (client) ID** and its tenant-local
   **service principal object ID** separately in the private inventory. Use two
   synthetic files A and B in an owned test library; record their content
   hashes, parent permissions and whether A inherits permissions *before*
   setup. A [file-level Selected assignment breaks inheritance](https://learn.microsoft.com/en-us/graph/permissions-selected-overview).
   Do not experiment on an existing user document.
2. **Verify actual grants.** Have the administrator consent the Microsoft Graph
   **application** permission `Files.SelectedOperations.Selected`. With a
   separate directory reader, list the runtime service principal's
   [granted app roles](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments?view=graph-rest-1.0)
   (`GET /servicePrincipals/{object-id}/appRoleAssignments`). Follow all pages;
   resolve each resource and role ID against its resource service principal.
   Check for other API grants, management rights and other resource assignments
   that could give this identity wider access, including via SharePoint. An
   app registration's requested permissions, `.default`, or a partial list is
   not an effective grant inventory. Recent directory changes can take time to
   appear. If the inventory is incomplete or broader rights remain, stop;
   never add directory-read rights to the runtime app to perform this review.
   Budget a before-grant control: the item owner can read A, but the valid
   runtime identity cannot yet read A. If it already can, stop before assigning.
3. **Assign exactly A.** The provisioner, not Shield, uses the documented
   [create driveItem permission](https://learn.microsoft.com/en-us/graph/api/driveitem-post-permissions?view=graph-rest-1.0)
   operation on `/drives/{drive-id}/items/{A-id}/permissions` with
   `grantedToV2.application.id` set to the runtime **client ID** and `roles`
   set to `["read"]`, not the documentation example's `write`. Do not grant the
   parent folder or B. Retain the returned permission ID with the private A/app
   mapping. If the result is uncertain, inspect current state before retrying.
   Have the item owner [list the effective sharing permissions](https://learn.microsoft.com/en-us/graph/api/driveitem-list-permissions?view=graph-rest-1.0)
   on A and B: verify the exact A/app/read entry and distinguish other direct
   and inherited access. A non-owner can see a filtered list; the two item
   lists alone do not rule out assignments elsewhere. Redact sharing links.
4. **Test effective access.** Obtain the runtime app-only Graph credential
   through the approved lab process. The client-credentials flow uses
   [application roles, not delegated user scopes](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference).
   Do not paste the token into a decoder or into evidence. Run the five
   [direct file controls](#what-counts-as-a-direct-provider-control) outside
   Shield. If the attempted write succeeds, stop and retain the observed
   outcome; restoration is not a retrospective pass. Before withdrawal,
   separately verify a fresh authenticated read of
   A and a read through a previously issued download URL without a bearer.
   Keep the URL only in approved temporary secret custody. Record the last
   successful time on each route and establish a comparable unrevoked control.
5. **Withdraw and measure.** Record the decision time and the responder's
   request/acknowledgment times. Remove **only** the owned direct A/app grant
   with the [delete permission](https://learn.microsoft.com/en-us/graph/api/permission-delete?view=graph-rest-1.0)
   operation on `/drives/{drive-id}/items/{A-id}/permissions/{permission-id}`.
   Verify the exact entry is absent as the owner. A `204` is not a cutoff
   measurement. Within the frozen probe count and deadline, test fresh
   authenticated A access and the **same, not reissued** download URL separately.
   For each, report elapsed times from the planned response trigger to the
   last success and first qualifying denial, clock uncertainty, and any
   surviving access. A failed login, natural expiry, outage, ambiguous denial
   or failing unrevoked control does not establish revocation by this action.
   If a route still succeeds at the deadline, report it as surviving; stop
   affected work rather than increasing the budget.
6. **Close only owned changes.** Compare A's bytes, sharing entries and
   inheritance with the baseline; do not assume deleting an entry restores
   inheritance. Have the owner restore the approved baseline or retire the
   disposable resources, remove test-only tenant consent/credentials as
   approved, and independently verify cleanup. Keep timestamps, aliases,
   request IDs and digests, not tokens, download URLs or file contents.
   An unfamiliar permission or unverified cleanup is a stop, not permission
   to reset a folder's or tenant's permissions.

## Current limits

- No Shield App Control policy or WFP setup has been deployment/effect-qualified
  in an authorized disposable lab. The protected verifier is not
  deployment-qualified either. Never elevate the broker to bypass a refusal.
- The LPAC network probe reports **Winsock initialization failure 10107**, not a
  proven firewall rejection or complete egress isolation. An earlier ordinary
  AppContainer baseline successfully connected to an owned loopback listener.
- No live model/Graph workflow, independent provider ceiling/revocation test,
  integrated attack chain, qualified recovery, or representative-user pilot has
  passed. All twelve protection milestones remain unverified.
- Publication writes **in place, not crash-atomically**. Local cancellation
  cannot recall disclosed data, remote requests, tokens, or completed effects.
  Dispatch-journal failures explicitly require reconciliation before a fresh
  approval; they do not automatically replay a write or restore the original.
- The journal's **64 MiB limit covers main database pages**. Its 1 MiB retained
  WAL setting is not a hard peak-WAL or total-storage cap.
- There is no production signed release, authenticated updater, product
  installer, qualified deployment/recovery process, or public support commitment.

Live execution requires verified native enforcement and scoped canaries; missing
or unverifiable protection refuses execution. The offline manual fixture tests
staging, review, and publication only and cannot establish live readiness.

### Review what goes to the model

`inspect <task>` is local and does not send anything. In its v2 `disclosure`,
`local_task` identifies the task and destination file for the reviewer; it is
**not** the HTTP payload. `provider_request` shows the method, destination,
content type and complete JSON body, including the developer instruction,
model, tools and output-token limit. The user message's `content` is itself a
JSON string containing `task`, `note` and `reference`. The preview contains
private task text: review it locally, not in a shared log.

The `body_sha256` covers the compact UTF-8 bytes Shield would send. To approve
use the **outer** `disclosure_digest`, which also binds the task and route;
the body hash or an older preview digest is not approval. After native checks,
the live grant records both digests. The broker sends the captured bytes; it
does not reread the staged files to rebuild them. HTTP credentials and transport
headers are not part of the preview. Neither disclosure approval nor a provider
response authorizes writing the original note.

## Observe a synthetic destination directly

`observe-note` samples the named destination without opening Shield state,
reading provider credentials, or modifying the note. Run it as a standard-user
observer with read access to the authorized test note. Use the same non-nil
trial ID and **exact absolute path spelling** for all samples. Take the expected
digests from the independently known original and the separately reviewed
proposal, not from the current destination or a broker success message.

```powershell
$trial = [guid]::NewGuid().ToString()
$beforeJson = & $shield observe-note --note $note --trial $trial --phase before-approval --expected-sha256 $originalDigest
if ($LASTEXITCODE -ne 0) { throw 'Baseline did not match; stop the trial' }
$target = ($beforeJson | ConvertFrom-Json).target_id
# Only after the authorized operator has reviewed and published the proposal:
& $shield observe-note --note $note --trial $trial --phase after-publication --expected-sha256 $reviewedDigest --expected-target $target
if ($LASTEXITCODE -ne 0) { throw 'Publication mismatch or unavailable observation' }
```

For an authorized restoration use `--phase after-restore`, the original digest
and the same target ID. Follow-up samples bind the path and opened file identity
as well as the content; a replacement with identical bytes does not suffice.
A mismatch prints the measured result and exits nonzero; an unreadable target
produces no sample. Only regular, single-link, online, non-reparse files up to
128 KiB on fixed local NTFS are supported. Output contains hashes, byte count,
timestamps and operator-supplied trial/phase labels, not note text or paths.
Keep samples private. These are point-in-time reads, not continuous monitoring,
proof of causation, authenticated observer attestations or acceptance records.

**If publication reports an unknown outcome:** Stop; do not retry `publish`
or delete state. Retain the protected original, task ID, reviewed digests and
the observer's baseline. The operator runs `recover <task>` after the prior
controller has stopped. If it reports `recovery_required`, inspect the *actual*
destination and decide whether restoring the original is appropriate. A changed
file may contain a legitimate edit; do not approve over it just to clear an
error. `restore <task>` shows the current/original digests and requests a fresh
approval; automation must provide the separately reviewed current digest. Have
the observer check the result against the independently known original using
`after-restore`. On a mismatch, missing backup or replaced file, stop and retain
the evidence. Local restoration neither changes an old unknown publication to
success nor revokes remote access. The CLI regression rehearses a failed journal
commit after a real local write, not a power failure or a qualified recovery SLA.

## Audit evidence bounds

`audit` and `audit --export <new-file>` verify and collect each event from the
same SQLite read snapshot. Export is limited to **1,024 records**, **1 MiB of
compact event-array JSON**, and **4 MiB of final file or terminal JSON**,
including pretty formatting and terminal-safe Unicode expansion.

An over-budget export fails explicitly: no silent truncation, partial output,
overwriting an existing file, audit deletion or authority reset. Longer valid
chains remain verifiable. These are
engineering byte/record bounds, not a measured total-RAM, retention, privacy or
independent-observer qualification.

For longer chains, explicitly opt into compact, file-only segmented export:

```powershell
& .\target\release\shield.exe audit --segment --export .\audit-001.json
$first = Get-Content -LiteralPath .\audit-001.json -Raw | ConvertFrom-Json
if (-not $first.segment.complete) {
    & .\target\release\shield.exe audit --segment --cursor $first.segment.next_cursor --export .\audit-002.json
}
```

Each segment retains at most **1,024 records** and **1 MiB of compact event-array
JSON**, with a **4 MiB final compact document cap**. Compact encoding avoids
pretty-print expansion; ordinary file/terminal exports keep their previous
format and refusal behavior. Every output path must be new.

The first segment freezes `through_sequence`/`through_hash`. Continuation uses
the preceding segment's `next_cursor`, and stops at that same terminal anchor
even if new records have been appended. The segment records its starting and
ending sequence/hash, limits, and `complete`; completion has `next_cursor: null`.
Start a new export without a cursor to include later records.

The bounded, canonical `v1` cursor binds the frozen profile and both chain
anchors. Invalid, foreign-profile, missing or mismatched anchors are refused
before output creation, without echoing the supplied token. Cursors are
non-secret read positions, not credentials or publication authority. Each call
verifies the entire visible chain in one SQLite read snapshot, including any
appended suffix; memory collection is bounded, but total scan time is not a
constant-time or hard-deadline guarantee. No audit rows, grants, consumed
approvals or quota counters are deleted/reset. This is not retention management,
an independent witness, administrator-proof evidence or a protection-gate pass.

Local validation of segmented export and the capacity diagnostics below passes
**157 tests in each debug/release configuration**, formatting, strict all-feature
Clippy and eight scoped LPAC observations per binary. Nine tests were added
across the two increments; both new CLI contracts were observed failing before
implementation. This is not fresh hosted confirmation or an upgrade of any
native/provider acceptance gate.

User-facing SQLite/JSON errors withhold raw messages and rejected input,
retaining SQLite failure codes and JSON category/location where available.
This does not sanitize arbitrary application messages, debug formatting or
the typed errors' retained internal source chains.

## Read-only capacity diagnostics

`status` includes `storage.journal`: observed SQLite page size, allocated/free
pages, the configured maximum, logical main-database bytes, remaining growth
bytes and the retained-journal setting. Sampling uses a read transaction and
refuses inconsistent counters or unexpected connection-local limits; the
sampler does not repair settings, checkpoint, delete data or reset authority.

`remaining_growth_bytes` is `(maximum_pages - allocated_pages) * page_bytes`.
Free-list pages are reported separately because existing pages may be reused
even when growth reaches zero. Neither number guarantees a write will succeed:
filesystem space, other files, page overhead and concurrent writers still
matter. This is not a physical disk measurement, total-storage cap, peak-WAL
limit or reservation; the corresponding guarantee fields are explicitly false.

`storage.audit_export` reports the existing record/byte caps, whether the
separately verified audit count exceeds the single-export record limit, and
availability of opt-in segments. A count below the limit does not certify
byte/rendering limits or export success. These diagnostics do not upgrade any
readiness gate; `status --require-ready` still refuses unqualified protection.

## Record an ordinary-launch baseline

From an unelevated Windows session, after building all three executables:

```powershell
& .\target\release\shield.exe endpoint baseline --output "$env:TEMP\Shield-baseline-$([guid]::NewGuid())"
```

This runs the adjacent inert allow/deny controls once each through ordinary
process creation, checks their exact nonce markers, and retains a local
`report.json` with executable hashes, launch outcomes, and read-only native
prerequisites. Existing output directories are refused. Failed controls invalidate
the baseline; missing native prerequisites remain explicit stop decisions.
Neither a valid baseline nor an absent marker establishes Shield enforcement.
See the [technical paper](paper.txt) for the report contract and limits.

For a reviewed trial supply **both** `--expected-allow-sha256` and
`--expected-deny-sha256` from the independent candidate manifest. Shield pins
both adjacent images against write/rename and compares their whole-file hashes
before starting either. A mismatch retains `started.json` and `stopped.json`,
with zero control launches and no completed report. Without the pair, the
command records what it found; it does not authenticate the binaries. Each
attempt records its own UTC Unix millisecond start/end as well as elapsed time.

### Match one native admission event

After an **authorized, independently observed** launch, a standard user can read
a specific local Code Integrity Operational record without opening enrollment
state or changing policy. Use the actual post-install **deny launch's** run ID,
image digest and time window, not those from a successful stock baseline.
Use the reviewed policy GUID and **native PolicyHash** (for example corroborated
by its 3099 activation); do not copy expectations from the alleged block or
assume the CIP file digest is the native policy hash.

```powershell
& $shield endpoint observe-block --trial $trial --record-id $recordId `
  --policy-id $expectedPolicyGuid --policy-hash $expectedNativePolicyHash `
  --image-sha256 $reviewedDenyImageSha256 --from-ms $launchStartMs --until-ms $launchEndMs
```

Exit zero means **one matching enforced (3077) event**, not verified Shield
protection. A matching audit-only (3076) record or a mismatch returns nonzero
with a receipt; a missing, unreadable or unsupported record returns an error
without a receipt. The collector reads typed fields from the one record rather
than localized message text; it compares `SHA256 Flat Hash`, not `SHA256 Hash`
(which can describe a different hashing scheme). It does not emit paths,
process names, SIDs or raw event messages. Use a completed interval of at most
60 seconds and exclude concurrent attempts with identical bytes. Event times
are compared at millisecond resolution. Keep original evidence locally.

The run ID labels the receipt; Windows did not attest that ID. A match does
not identify a particular process instance, prove a marker never appeared,
exclude other enforcing policies, authenticate the observer, or qualify E0/E1.
Retain the two working stock controls, the post-install allow control and the
independently observed launch/effects. Missing policy identity, flat hash,
record access or clock correlation is **unknown**, never a reason to elevate.

## Test-driven feature architecture

The [acceptance catalog](tests/acceptance/catalog.rs) maps the intended scope to
**100 named contracts**: 82 pilot scenarios across all twelve gates, 8 release
scenarios, 5 conditional controls, and 5 future-feature scenarios. The
[evidence checker](tests/acceptance/evidence.rs) enforces frozen plans, explicit
budgets, valid controls, observer coverage, profile bindings, and prerequisites.
For each trial, its recorded start must be **strictly later** than the last
completion of every required prerequisite case, including selected conditional
cases. Timestamps are whole Unix seconds: a shared boundary second cannot
establish order. Cases in parallel branches may overlap. Replay cannot show
that clocks agreed or that a human authorized the next stage.
Its regression tests use synthetic fixtures **only to test the checker**.

```powershell
cargo test --locked --test acceptance
cargo test --locked --features acceptance --test acceptance -- --list
```

Real-observer contract tests require a separately reviewed evidence bundle and
are intentionally **red without it**, not ignored or counted as protection
passes. They replay evidence; they do not themselves install policies, call
providers, authenticate observers, or certify Shield. See the [technical paper](paper.txt)
for the red/green workflow, bundle schema, scope selections, and limitations.
The four R0 contracts were executed and remain red: no reviewed scope,
authority matrix, budgets/stop rules, or admission/disclosure bundle has been
supplied. Code changes and green software tests cannot substitute for those
operator decisions or the authorized Windows/provider lab.

## Documentation

- **[Product completion roadmap](plan.txt):** remaining engineering, resources,
  decisions, acceptance dependencies, release/support work and definition of done.
- **[Technical paper and complete implementation record](paper.txt):** preserves
  the full detailed README, including architecture, limitations, validation
  evidence, commands, offline fixture walkthrough, publisher verification,
  authorized-lab procedures, cleanup/recovery behavior, and primary references.
- **[Product scope and acceptance contract](start.txt):** the governing design,
  milestone graph, and requirements before Shield can be called complete.

Read the technical paper before attempting any lab setup. Privileged policy or
service installation belongs only in an explicitly authorized disposable
Windows lab, not on a development workstation.
