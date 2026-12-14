# S4.3 authority store implementation scope

This later, narrow scope amendment permits only an inert schema and offline inspector foundation on the current S4.3 design branch. It supersedes the earlier source-path allowance only for the three literal new paths and the preservation-test amendment listed below; it does not alter the canonical inventory's operational implementation flags. It does not close the integrated D3/D4 design gate, authorize native execution, grant credential access, or change an S4.3/S4.4 acceptance result. The strategy retains its original bytes. The inventory changes only by the narrow source-scope amendment; its parent obligations, node counts, and locked readiness flags remain unchanged.

## Exact file and import scope

- Add `recon_cockpit_synthetic/authority.py` for a private disk SQLite store. Its 42 schema statements are the exact `authority_sql_contract.ddl_statements` from the pinned inventory, embedded in source so runtime never reads project documentation. Only reviewed standard-library imports and the package's existing `contract`/`codec` are permitted. No accepted S4.2, provider, legacy, competition, CLI, dependency or packaging source changes.
- Add `tests/test_secure_synthetic_custody_authority.py` for offline storage behavior. It is an engineering regression suite, not a formal S4.3 native test or evidence node.
- Add this scope document and amend only `tests/test_secure_engagement_live_preservation.py` to pin the exact new paths, bytes and imports. Preserve all existing historical assertions, manifests, counts and hashes. No wildcard or inventory-derived file permission.

## Allowed behavior

The module may create an empty SQLite store only inside an explicitly supplied, already verified owned private directory under exclusive trusted custody using the fixed database and journal names; it may never search ambient paths. The Linux path checks detect inode changes before and after SQLite opens its pathname, but cannot prove confinement against a malicious concurrent process with the same UID; that belongs to the later native isolation review. It must use race-resistant inode checks and reject symlinks, orphan journals, non-regular paths and unsafe ownership/modes; set and read back every declared SQLite setting; install and identify the exact 42-statement schema; and reopen the store read-only for offline bounded integrity checks. This inspector cannot perform live owner recovery, which separately requires exclusive ownership, old-graph closure, physical quotas and pinned runtime conditions. It must fail closed on schema, PRAGMA, path, integrity or declared capacity mismatch. An empty schema lacks the required `store_state` row. Offline inspection may return the fixed `uninitialized` status for an exact pristine schema; this status is unavailable for every live operation and can never be interpreted as valid authority or ready. A preexisting store with any unexpected content, path or sidecar must be refused. Opening never creates a lease, authenticates a role, recovers an owner, or authorizes an operation. A read-only inspector must not repair, migrate or mutate the store.

This slice does not implement ROE adoption, lease preparation, reservation, release, revocation, owner recovery, original K02/K07 refusal authorship, K03 clock causation, independent archive ingress, or the isolated service/runtime. These remain required for S4.3. In particular, an empty store or an intrinsic codec result is not a positive authority decision. Later transaction APIs must resolve live broker-controlled contexts and original observation references; a caller-supplied ID or serialized record alone never grants authority. A failed or uncertain commit cannot be retried into permission.

## Validation and review

Run focused offline Linux tests for private disk creation and reopen, exact schema/setting readback, pristine emptiness (not the future row-cap transaction rules), missing-state and orphan-journal refusal, path and symlink refusal, unexpected schema/corruption refusal, and read-only behavior. Ubuntu portable CI executes the storage tests; non-Linux CI deselects them with the project's existing integration marker because `O_PATH` and `/proc/self/fd` are Linux interfaces. These tests do not establish project quota enforcement, physical owner or native runtime readiness. Compare the embedded DDL byte for byte to the pinned inventory in tests; do not use the inventory as a runtime source. Run the affected preservation check after exact pins are recorded. Preserve any failed test output and correct the cause. Independent review must check the implementation and the amended preservation rule before publication. This validation cannot substitute for original refusal/clock issuance, authenticated credential use, physical cleanup, native isolation, trust/fixture/runtime pins, or an accepted S4.3 node.

## Ext4 compatibility amendment

The preceding foundation scope and its original pins remain historical.
This later amendment covers the seven existing paths in
`source_scope.later_ext4_storage_compatibility`. It updates the [storage
specification](stage4-synthetic-custody.md#authority-storage-on-the-reference-platform)
and its runtime references. All existing operational gates remain closed.

The reference machine is the Lenovo with Kali Linux x86_64 and standard ext4.
Offline schema creation, management tests and cold inspection need no project
setup. The inventory now matches the existing store's sole names,
`authority.sqlite3` and `authority.sqlite3-journal`. Never search for the
old proposed spelling or copy data to a new store on failure.

The shared audit bounds enumeration to the permitted names and counts the
directory and each member. It checks device, ownership and logical sizes and
separately sums [Linux allocated blocks](https://man7.org/linux/man-pages/man7/inode.7.html)
in 512-byte units. Excess and unknown allocation metadata cause refusal.
Preallocation can exceed logical length and sparse files can consume less.
This snapshot misses transient charges and unlinked open inodes, so the hard
kernel limit remains mandatory. Creation syncs the held directory after SQL
commit. A sync failure leaves creation unavailable without automatic cleanup
or retry. A management sync failure after COMMIT leaves `commit_unknown`.
Cold inspection never syncs, repairs or grants authority.

`authority.inspect_storage_project(directory)` is a separate read-only
diagnostic for an explicitly owned, empty 0700 directory on Linux x86_64.
The locally imported `fcntl` reads the fixed `FS_IOC_FSGETXATTR` request.
Project zero or absent inheritance yields `project_inheritance_missing`.
Even a stable nonzero project with inheritance yields only
`project_quota_unverified`. Unsafe paths, unsupported platforms, metadata
drift or query failures raise the existing fixed `AuthorityStoreUnavailable`.
The diagnostic is outside broker execution and introduces no broker syscall
permission. It never configures, mounts, enables or certifies a project.

### Reproduce the offline storage checks

From a checkout on the target filesystem, use an owned private temporary
directory on that filesystem. Confirm its type before attributing results.
The tests use new synthetic stores only.

```sh
scratch=$(mktemp -d "$PWD/.storage-check.XXXXXXXX") || exit 1
findmnt -n -T "$scratch" -o FSTYPE
TMPDIR="$scratch" RECON_LINUX_INTEGRATION=0 python3 -m pytest -q --strict-markers \
  -m 'not integration' tests/test_secure_synthetic_custody_authority.py
```

Retain failed evidence and remove only disposable fixtures after review.
The tests cover the real SQLite page limit, rollback and reopen, child-only
file-size denial, injected allocation and sync faults and project diagnostics.
An ordinary ext4 directory may still permit a fourth inode or preallocation
past 80 MiB. Check [project quota status](https://man7.org/linux/man-pages/man2/quotactl.2.html)
separately. Inability to verify hard enforcement blocks native eligibility
without blocking these offline tests. Successful reopens cannot demonstrate
power-loss recovery, continuous quota enforcement or the AUTH05/06/07 faults.

S4.4 remains separately gated. Restored defensive-tool access is not an engagement authorization. A named real credential, owned target, operation/effects, window, trust/routing, cleanup and revocation need the distinct operator authorization in `docs/stage4-engagement-custody.md` after S4.3 acceptance; no real credential is used by this slice.

## Later offline populated-store verifier scope

The additional `inspect_populated_store(directory)` entry point may cold-open an existing, externally quiescent private SQLite store read-only and return only the fixed status `offline_consistent`. Quiescence is a caller precondition, not something this scan proves. An exact empty store must fail this populated API. It must refuse any sidecar, unexpected file, path or inode change, unsafe ownership or mode, schema or PRAGMA mismatch, failed SQLite integrity or foreign-key check, or exceeded declared capacity. It must use one read-transaction snapshot with directory/file inode rechecks before returning. The seven exact row caps in `authority_storage_contract.tables` and all nine `authority_sql_contract.transaction_sql.precommit_checks` in the pinned inventory are mandatory cold checks; the inventory is design data, not a runtime import. Within that snapshot, decode each canonical ROE, event and lease record, compare every stored SQL projection to its decoded value, reconstruct ROE/event SHA-256 and predecessor chains and the event head, and verify contiguous revisions/sequences, transaction ranges, owner/management counts, lease/reservation links and budget relations. For `leases.immutable_sha256`, derive the exact immutable public binding by removing the ten literal `authority_lease_schema.mutable_fields` keys from the decoded 33-field lease, canonical ASCII JSON encoding the remaining fields with the existing codec rule, and hashing those bytes with SHA-256. Compare that digest both to the stored immutable hash and the corresponding `lease_prepared.details.lease_binding_sha256`. This is a byte and relation check, not proof of live approval or source provenance. Its failure is the existing fixed `AuthorityStoreUnavailable` class. It neither authenticates a live owner nor establishes current authority, so `offline_consistent` is never an operation grant or S4.3 evidence credit.

This later slice modifies only `authority.py`, its focused test, this document, the narrow source-scope inventory entry and exact preservation pins. `create_empty_store` and `verify_empty_store` retain their original pristine-only behavior. No write, migration, recovery, ROE adoption, lease transition, credential read, native execution or accepted-case claim is in scope. Tests need a realistic populated canonical positive store and single-field byte, hash, chain, projection, count, link and foreign-key corruptions. Synthetic populated stores cannot substitute for broker-owned events. The exact API and checks require independent scope review before implementation and independent code review after affected validation.
