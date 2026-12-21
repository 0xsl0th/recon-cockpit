# Recon Cockpit — Secure Agent Mode

Secure mode has a dedicated command, `python -m recon_cockpit.secure_agent`.
Milestone 1 established isolated individual actions; milestone 2 adds bounded
mock planning sessions. The existing interactive cockpit and case formats remain
intact. These milestones validate deterministic mocks and security controls,
not an autonomous model.

## Repository assessment

The existing `runner.py` validates individual IPs, constructs argument arrays,
and restricts custom Nmap options. `cli.py` provides default-no confirmations,
known-secret redaction, and command records. `case.py` provides private case
storage. Existing regression tests verify those behaviors.

Those mechanisms are useful precedents but do not provide agent isolation:
the runner executes on the host; its transcript can grow without a total output
cap; command records follow execution; and noninteractive legacy startup can run
a Quick scan. Secure mode never invokes that runner, imports legacy scan content,
or exposes interactive commands as agent tools. The new modules use the same
standard-library approach and argument-array construction, without widening the
old builders' responsibilities.

## Control flow and ownership

| Boundary | Input | Enforcement / output |
| --- | --- | --- |
| Fixed mock subprocess → controller | Untrusted JSON | Bounded read, strict versioned schema, duplicate-key rejection |
| Schema → policy | Immutable canonical action | Scope, tool, method, port, timeout, output, target-count checks |
| Controller → human terminal | Exact action + action/policy digests | Default-no exact challenge; no rationale in trusted review |
| Human UI → approval store | Controller-only grant | Monotonic expiry, full content binding, atomic single use |
| Controller → audit | Structured decision/start event | Private JSONL, synchronous write + fsync required before launch |
| Controller → Linux backend | Revalidated action and policy | Fresh namespaces, exact destination firewall, restricted runtime |
| Tool → controller | Bounded untrusted result | Allowlisted metadata in audit and CLI; session feedback remains untrusted |
| Session → fixed mock → controller | Previous response excerpt, then a fresh proposal | Step/deadline/output budgets; full validation and authorization for every follow-up |
| Isolated API parser → trusted offline broker | One framed canonical API request | Exact reconstruction from trusted configuration/observation; reserve budgets and durable audit before a synthetic exchange |
| Offline broker → isolated API parser → session | Bounded synthetic Responses JSON, then proposal | No credentials/network; strict response parsing in Linux isolation; full controller checks still apply |

`ProposalProvider.propose() -> str` is the small future provider interface.
`MockProvider` invokes only the bundled fixed mock script with an empty credential
environment and isolated Python import mode. This is trusted fixture code; its
process separation is not a sandbox for arbitrary Python/model plugins. There is
no configurable provider executable or API credential support. A real provider
must be separately sandboxed before integration; importing arbitrary provider
code into the controller is outside this interface's security contract.

The controller owns policy, approval store, audit, and backend. Sandboxed planners
receive none of those objects. The trusted offline broker also records audit
events, through a host adapter whose Python APIs are internal trusted components,
not independently authenticated services. Request and proposal bytes crossing
the sandbox boundary remain untrusted.

Authority sessions can select the R5 [isolated audit writer](isolated-audit.md)
and [isolated terminal approval service](isolated-approvals.md). With those options,
the controller holds narrow clients: the audit worker owns its append descriptor,
and the approval worker owns terminal review and ephemeral grant state. Policy,
accounting and launch decisions remain host-owned. These are explicit opt-in
boundaries; the earlier/default modes described here keep their local services.

The explicit [launch-admission gate](isolated-launch-admission.md) adds a separate
fixed policy/profile/limit decision and one-use permit store. Its worker cannot
launch processes, read human grants, access audit storage or reach targets. A
trusted wrapper redeems a permit before calling the existing owned executor.
Host and executor checks remain defense in depth; this does not move physical
launcher custody out of the host or independently authenticate consent/audit truth.

With `--fixture`, the additional [confined launcher](isolated-fixture-launcher.md)
owns admission-client custody, permit redemption, executor-envelope construction
and child supervision. The host holds only its typed execute client. A separate
nested worker still owns admission state, and each executor retains its own
namespace/policy checks. The launcher has no host network, terminal or audit
storage. The [persistent-lab extension](isolated-owned-lab-launcher.md) also moves
the owner, management pipe and pinned namespace handles into that worker for
`--owned-lab`. Executors keep the same fixed lab network across actions, while
their other namespaces remain fresh. Host closure evidence uses the last
acknowledged totals only after verified tree teardown. Consent/audit ordering
remains a controller precondition; independent authentication is still pending.

With [direct launch-audit verification](launch-audit-witness.md), the audit writer
also holds the sole sending endpoint of a one-way seqpacket channel. The launcher
receives its endpoint once during committed bootstrap and requires a matching,
fresh, sequenced witness after the writer's fsync, before admission or execution.
The host retains neither endpoint after startup; child executors receive neither.
Producer event claims and fresh human consent remain separate from durability.
With [direct approval verification](launch-approval-witness.md), the approval
worker also holds a sole sending endpoint, transferred during its lazy startup.
Successful grant consumption emits proof with the original expiry. The launcher
requires matching policy/action/session/source and sequences before admission,
and rechecks freshness after redemption before execution. The controller's
consumption reply no longer establishes consent at this boundary. Policy-allowed
actions need no review. The terminal, fixed approval worker and bootstrap remain
trusted. Bounded assessment planning on R5a/R5b is the next planned integration.

`SessionRunner` adds a single-use loop around that same controller. Its fixed
`SessionMockProvider.propose(observation, control=...)` adapter supervises a
bundled subprocess; the process receives JSON observation bytes only. Shared
trusted `ExecutionControl` state bounds planning, terminal approval waiting,
runtime discovery and worker supervision. Every planner call costs one step;
every accepted action reserves its full response allowance before approval,
without refunds. Session configuration never arrives through proposal fields.
See [bounded-sessions.md](bounded-sessions.md) for exact limits, events and stops.

The explicit `--isolated-session-mock` provider now wraps the fixed planner in
a dedicated Linux boundary. It grants no capabilities, mounts no probe/network
bootstrap, and blocks socket/process/namespace creation before reading feedback.
It never falls back to the portable mock. A separate offline OpenAI Responses
codec prepares and validates JSON without any network or credential access.
The `--openai-offline` provider connects that codec to an offline broker through
bounded framed pipes. Each step starts a fresh Linux parser process, builds one
request, receives one synthetic response, and returns one proposal. The host
broker requires the request to exactly match its own reconstruction, enforces
operator call/output-token/request-byte budgets without refunds, and audits
before handing off to the fixed offline transport. The parser has no audit,
credential, controller or network handle. TLS/network transport, credential
retrieval and live evaluation remain unimplemented. See
[offline-openai-broker.md](offline-openai-broker.md) and the earlier
[provider-isolation.md](provider-isolation.md).

The explicit `--control-plane-mock` path now runs a persistent coordinator in its
own Linux sandbox. `AuthoritySession` receives only session-bound, sequenced
proposal envelopes and owns mode, policy, approval, accounting and audit. Each
launch uses `AuthorizedFixtureBackend` and a fresh executor that validates the
complete launch context received over a separate bootstrap-owned pipe. There is
no coordinator operation for approvals, policy changes, session creation, audit
writes or direct execution. The host authority/UI/audit/launcher still share a
trusted process; the coordinator cannot access it through filesystem, process
memory or inherited descriptors. See [control-plane.md](control-plane.md) for
the IPC state machines, compromise matrix and remaining privilege separation.

The [bounded assessment-planning adapter](bounded-assessment-planning.md) composes
these boundaries without changing their protocols. The evidence store durably
selects an eligible workflow candidate; a separate explicit release codec
constructs the planning descriptor. The host reserves simulated money and
consumes one durable dispatch claim before a finite mock exchange. Recognized
usage settles before bytes reach the unchanged isolated parser. The adapter
matches its complete output to the eligible candidate before the coordinator
receives a proposal. Audit/approval/admission/launcher authority remains separate.
The adapter has no network or credential path, and default workflows retain
their deterministic provider.

## Schema and policy

Schema version `"1"` requires all action fields: UUID `action_id`, `tool_id`,
literal `target`, typed `parameters`, and bounded `rationale`. `http_probe`
parameters are `port`, `method`, `path`, `timeout_seconds`, and `max_output_bytes`.
`tcp_connect` has only `port`, `timeout_seconds` and `max_output_bytes`, with an
exact parameter type selected by tool identity. It executes only through the
explicit owned discovery backend at `127.0.0.1:8080`; existing HTTP backends
reject it. See [the discovery contract](discovery-assessment.md).
No command, output file, headers, proxy, URL, environment,
approval flag, policy override, or arbitrary extra field is accepted.

Methods are GET and HEAD; paths are bounded simple absolute paths without query
strings, fragments, percent escapes or traversal. HTTP redirects are never
followed. There is no TLS or Nmap tool in this milestone.

Policy is operator-supplied strict JSON, with explicit allowlists and bounds.
Missing/malformed policy blocks operation. Empty allowlists deny everything.
Targets are literal IPv4/IPv6 addresses or strict CIDRs; scope must contain the
entire proposed network. Expansion counts all CIDR addresses, including endpoints,
and is capped at 16. Hostnames, zones, mapped IPv6 and selected ambiguous/special
ranges are rejected. There is no DNS resolution.

Policy decisions are `allow`, `deny`, or `approval_required`, with stable reason
codes. Successful human approval does not change the original policy decision:
`approval_consumed` and execution status show how that condition was satisfied.
The full canonical policy digest is checked as well as its human version label,
so editing policy without changing the label still invalidates a grant.

## Approval lifecycle

The trusted UI displays the action without rationale and both SHA-256 digests.
Approval requires a controlling terminal and typing `approve <digest-prefix>`.
The grant binds the **full** action digest, including rationale and action ID,
and full policy digest. No approve-all CLI flag or agent approval field exists.
Noninteractive execution of an approval-required action always blocks, even if
a caller supplies a reference. Policies may explicitly allow unattended actions.

Grants live only in controller memory, expire after the policy TTL (maximum 300
seconds), and are consumed under a lock. A changed action/policy or expired grant
burns the grant. A new controller session has no old grants. A failed launch
requires a fresh approval. The store is not an external authorization service.

## Linux execution boundary

`LinuxFixtureBackend` is an explicitly selected, fixture-only backend. It runs an
owned HTTP service in a fresh network namespace and accepts only `127.0.0.1` or
the equivalent singleton CIDR. This address refers to the sandbox fixture, not
the operator's localhost. The policy engine supports wider literal scopes, but
this backend refuses to execute against them. There is no fixture-to-host fallback.

The separate `LinuxRoutedBackend`, selected by `--routed`, now supports one
policy-authorized canonical IPv4 literal and TCP port through a supervised slirp
transport. It preserves the worker boundary below, using distinct routed
firewall rules and an explicit firewall-ready/transport-ready release handshake.
Only the separately sandboxed trusted transport retains the controller's network
namespace. It uses existing routes; no host network configuration changes occur.
The transport adds slirp4netns/libslirp to the trusted computing base. See
[routed-http.md](routed-http.md) for lifecycle, filesystem isolation, limits,
operator examples and the owned-service test topology.

Bubblewrap creates user, network, mount, PID, IPC and UTS isolation. A minimal
read-only runtime contains the fixed worker, system Python/standard library, nft
and their required libraries. It excludes the repository, policy, approvals,
audit, home directories, credentials and Docker socket. A small private writable
temporary filesystem and process resource limits bound tool resources.

The namespace bootstrap installs nftables default-deny output rules for the
exact action IP and TCP destination port. Established **reply-direction** traffic
supports the fixture; it is not a general outbound established-connection bypass.
For routed execution, output admits only the original destination tuple on
`tap0`, while input admits only established replies matching that tuple. There
is no incoming-listener allowance in the routed worker.
The bootstrap then drops capabilities and sets no-new-privileges. A seccomp filter
restricts new processes, execution, namespace changes and dangerous syscalls.
Worker checks prevent applying namespace firewall setup to the host namespace.

These layers matter separately: network namespaces isolate network stacks but
do not express a routed destination allowlist; Bubblewrap is a sandbox builder,
so the caller must supply the restrictions. See the
[Linux namespace documentation](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)
and [Bubblewrap manual](https://manpages.debian.org/bookworm/bubblewrap/bwrap.1.en.html).

The fixed worker bounds response bytes and request duration; the parent also
bounds total execution time and subprocess output and kills the process group on
violation. Output content remains data. The malicious fixture never changes
policy. In session mode a fixed adversarial mock can turn it into another
proposal, which must independently pass validation, policy and approval.

## Event contract

JSONL events are independently consumable; PivotTrail is not a dependency.
Each has `event_schema_version`, UUID `event_id`, UTC `timestamp`, and `source`.
Controller events include:

```json
{
  "event_schema_version": "1",
  "event_type": "execution_started",
  "source": "recon-cockpit.secure-agent",
  "action_id": "11111111-1111-4111-8111-111111111111",
  "action_digest": "<sha256 of full canonical action>",
  "policy_version": "local-lab-v1",
  "policy_digest": "<sha256 of full canonical policy>",
  "decision": "approval_required",
  "reasons": ["human_approval_required"],
  "approval_reference": "<single-session reference>",
  "execution_status": "started"
}
```

Actual events also contain timestamp/event ID. Schema-invalid proposals have
null action identity because their claimed fields are untrusted; event ID still
identifies the rejection. Rationale is explicitly labeled untrusted and fully
redacted. Headers, bodies, raw proposals, exceptions and environment are omitted.
Completion metadata contains only bounded numeric/boolean allowlisted fields.
The controller API returns body data separately under `untrusted_result`; the
CLI does not display it.

Audit errors before launch prevent execution. Failure recording completion
cannot undo a request already sent: the CLI returns an audit error and the
controller refuses later execution. Reconcile unmatched `execution_started`
events after interruption or failure. Local logs are not tamper-proof. Hashes
bind content for approval; no hash chain or host-compromise protection is claimed.

## Read-only portal development slice

The portal is a stdlib-only modular monolith under `recon_cockpit.portal`:

```text
loopback HTTP transport -> application service -> independent portal read store
                           |-> HTML/JSON presenters <- immutable read models
```

`PortalReadStore` loads the bundled synthetic JSON fixture once, validates its
schema and relationships, and returns frozen models. The service contains only
read queries. The HTTP layer has fixed `GET`/`HEAD` routes; presenters serialize
JSON and escape all model text embedded in HTML.

This read store is separate from case, credential, authority, approval, audit,
and execution stores. The portal neither imports the legacy runner nor exposes
evidence content or secret-bearing case files. It is not a synchronization or
migration layer. A later importer must validate and sanitize explicitly selected
records into an independent portal snapshot before the read store can use them.

The transport binds `127.0.0.1` and has no authentication or TLS. Non-loopback
exposure requires a separate reviewed authentication and transport-security
milestone. Remote execution is outside the portal architecture.
