"""Cold structural check of an independently anchored K07 owner archive.

The anchor must come from the private owner before any public candidate, while
the owner holds exclusive custody. A same-UID writer able to replace a coherent
archive during a scan is outside this hash-only boundary. This reader has no
live producer authentication, effect proof, or acceptance API.
"""

from dataclasses import dataclass
import hashlib
import os
import stat
import sys
import time

import recon_cockpit_synthetic.codec as codec
import recon_cockpit_synthetic.contract as contract
import recon_cockpit_synthetic.evidence as evidence


@dataclass(frozen=True)
class OwnerArchiveAnchor:
    directory_fd: int
    seal_ack: evidence.OwnerRevisionAck


def _inspect(anchor, candidate_physical_member):
    if type(anchor) is not OwnerArchiveAnchor:
        evidence._fail('archive_unavailable')
    evidence._ack(anchor.seal_ack, 2)
    directory, members = evidence._snapshot(anchor.directory_fd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    selection_frame = evidence._read_regular(
        anchor.directory_fd, 'selection.json', contract.K07_ARCHIVE_SELECTION_MAX_BYTES,
        expected=members['selection.json'])
    ingress_frame = evidence._read_regular(
        anchor.directory_fd, 'ingress.json', contract.K07_ARCHIVE_INGRESS_MAX_BYTES,
        expected=members['ingress.json'])
    final_frame = evidence._read_regular(
        anchor.directory_fd, 'final.json', contract.K07_ARCHIVE_FINAL_MAX_BYTES,
        expected=members['final.json'])
    selection = evidence._decode_selection(selection_frame)
    ingress = evidence._decode_ingress(ingress_frame)
    final = evidence._decode_final(final_frame)
    if (selection['archive_id'] != anchor.seal_ack.archive_id
            or ingress['archive_id'] != anchor.seal_ack.archive_id
            or final['archive_id'] != anchor.seal_ack.archive_id):
        evidence._fail('identity_conflict')
    if hashlib.sha256(final_frame).hexdigest() != anchor.seal_ack.sha256:
        evidence._fail('custody_conflict')
    if (ingress['previous_sha256'] != hashlib.sha256(selection_frame).hexdigest()
            or final['previous_sha256'] != hashlib.sha256(ingress_frame).hexdigest()
            or final['cutoff_observation_ref'] != selection['cutoff_reference_id']):
        evidence._fail('custody_conflict')
    index_frame = codec.encode_k07_archive_index(ingress['physical_index'])
    if final['owner_index_sha256'] != hashlib.sha256(index_frame).hexdigest():
        evidence._fail('custody_conflict')
    member = evidence._read_regular(
        anchor.directory_fd, 'physical.jsonl',
        contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX, expected=members['physical.jsonl'])
    if (final['original_physical_member_bytes'] != len(member)
            or final['original_physical_member_sha256'] != hashlib.sha256(member).hexdigest()):
        evidence._fail('custody_conflict')
    evidence._relations(selection, ingress, member)
    evidence._check_snapshot(anchor.directory_fd, directory, members)
    if candidate_physical_member is None:
        return 'structural_consistency'
    outcome = _compare_candidate(candidate_physical_member, member, selection, ingress)
    evidence._check_snapshot(anchor.directory_fd, directory, members)
    return outcome


def _compare_candidate(candidate_physical_member, member, selection, ingress):
    if (type(candidate_physical_member) is not bytes
            or len(candidate_physical_member) > contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX
            or evidence._has_public_marker(candidate_physical_member)):
        return 'invalid_candidate'
    if candidate_physical_member == member:
        return 'structural_consistency'
    try:
        candidate_lines, _ = evidence._physical_rows(candidate_physical_member)
    except evidence.ArchiveIntegrityError:
        return 'invalid_candidate'
    ordinal = ingress['physical_index']['ordinal']
    if ordinal > len(candidate_lines):
        return 'identity_conflict'
    try:
        candidate = codec.decode_source_refusal_effects_record(
            candidate_lines[ordinal - 1], selection['owner_id'],
            selection['operation_id'], selection['graph_id'],
            selection['selected_receipt_id'])
    except codec.ResultCodecError:
        return 'identity_conflict'
    if (candidate['issuer_instance_id'] != selection['source_instance_id']
            or candidate['payload']['actual_class'] != selection['variant_id']):
        return 'identity_conflict'
    return 'custody_conflict'


def inspect_k07_archive(anchor: OwnerArchiveAnchor,
                        candidate_physical_member: bytes | None = None) -> str:
    """Return a fixed structural result; never a native or issuer verdict."""
    try:
        return _inspect(anchor, candidate_physical_member)
    except evidence.ArchiveIntegrityError as error:
        return str(error)


# This is an offline file-consistency boundary for owned public *copies*. It is
# deliberately not the original S4.3 Python/CLI reader or a valid reader receipt.
_PUBLIC_FILES = frozenset((*contract.PUBLIC_MANIFEST_NAMES, 'manifest.json'))
_PUBLIC_JSONL = frozenset(name for name in contract.PUBLIC_MANIFEST_NAMES
                          if name.endswith('.jsonl'))
_PUBLIC_READ_NS = 2_000_000_000

_copy_has_marker = evidence._has_public_marker


class _PublicCopyRefusal(ValueError):
    """One closed public reason; rejected paths and values are never rendered."""


def _copy_fail(reason: str) -> None:
    raise _PublicCopyRefusal(reason)


def _copy_check_time(deadline_ns: int) -> None:
    if time.monotonic_ns() >= deadline_ns:
        _copy_fail('budget')


def _copy_same_path(directory_fd: int, name: str, opened_fd: int,
                    original: os.stat_result) -> None:
    try:
        if (not evidence._same_file(original, os.fstat(opened_fd))
                or not evidence._same_file(
                    original, os.stat(name, dir_fd=directory_fd,
                                      follow_symlinks=False))):
            _copy_fail('changed_member')
    except OSError:
        _copy_fail('changed_member')


def _copy_read_once(opened_fd: int, maximum: int, deadline_ns: int) -> bytes:
    _copy_check_time(deadline_ns)
    os.lseek(opened_fd, 0, os.SEEK_SET)
    parts = []
    remaining = maximum + 1
    while remaining:
        _copy_check_time(deadline_ns)
        part = os.read(opened_fd, min(65536, remaining))
        if not part:
            break
        parts.append(part)
        remaining -= len(part)
    _copy_check_time(deadline_ns)
    if not remaining:
        _copy_fail('oversize')
    return b''.join(parts)


def _copy_member(directory_fd: int, name: str, maximum: int,
                 deadline_ns: int) -> tuple[int, os.stat_result, bytes]:
    """Hold one screened regular member across both reads and path checks."""
    probe = opened = None
    try:
        _copy_check_time(deadline_ns)
        probe = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=directory_fd)
        original = os.fstat(probe)
        if not evidence._regular_info(original, maximum):
            _copy_fail('unsafe_path' if not stat.S_ISREG(original.st_mode)
                       or original.st_nlink != 1 or stat.S_IMODE(original.st_mode) != 0o600
                       or original.st_uid != os.geteuid() else 'oversize')
        _copy_same_path(directory_fd, name, probe, original)
        opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                         | os.O_CLOEXEC, dir_fd=directory_fd)
        _copy_same_path(directory_fd, name, opened, original)
        frame = _copy_read_once(opened, maximum, deadline_ns)
        if len(frame) != original.st_size:
            _copy_fail('changed_member')
        _copy_same_path(directory_fd, name, opened, original)
        _copy_check_time(deadline_ns)
        flagged = _copy_has_marker(frame)
        _copy_check_time(deadline_ns)
        if flagged:
            _copy_fail('schema')
        # A close error cancels the return. Keep the data FD locally owned
        # until the probe is closed, and never retry its descriptor number.
        closing, probe = probe, None
        try:
            os.close(closing)
        except OSError:
            _copy_fail('changed_member')
        result = opened, original, frame
        opened = None
        return result
    except OSError:
        _copy_fail('unsafe_path')
    finally:
        close_failed = False
        for fd in (probe, opened):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    close_failed = True
        if close_failed:
            _copy_fail('changed_member')


def _copy_names(directory_fd: int, deadline_ns: int) -> set[str]:
    names = set()
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            _copy_check_time(deadline_ns)
            if len(names) >= len(_PUBLIC_FILES) or entry.name in names:
                _copy_fail('unknown_member')
            names.add(entry.name)
    if names - _PUBLIC_FILES:
        _copy_fail('unknown_member')
    if _PUBLIC_FILES - names:
        _copy_fail('missing_member')
    return names


def _copy_check_progress(records: list[dict], runtime_lock_sha256: str) -> None:
    """Check local consistency of verified rows, without authenticating producers."""
    if len(records) > 48:
        _copy_fail('budget')
    # Recovery may retain multiple operations. Only the sample budget is
    # shared across them. Never partition a stream by a claimed instance ID.
    role_counts = {}
    operations = {}
    for row in records:
        if row['runtime_lock_sha256'] != runtime_lock_sha256:
            _copy_fail('identity')
        role = row['issuer_role']
        role_counts[role] = role_counts.get(role, 0) + 1
        if role_counts[role] > 16:
            _copy_fail('budget')
        roles = operations.setdefault(row['operation_id'], {})
        samples = roles.setdefault(role, [])
        if samples and row['issuer_instance_id'] != samples[0]['issuer_instance_id']:
            _copy_fail('identity')
        samples.append(row)

    for roles in operations.values():
        subjects = {
            (row['owner_id'], row['graph_id'], row['session_id'], row['clock_epoch_id'])
            for samples in roles.values() for row in samples
        }
        instances = {samples[0]['issuer_instance_id'] for samples in roles.values()}
        if len(subjects) != 1 or len(instances) != len(roles):
            _copy_fail('identity')
        for samples in roles.values():
            try:
                codec._check_progress_producer_claims(samples)
            except codec.ResultCodecError:
                _copy_fail('ordering')


def _copy_lookup_chain(events: list[dict], linked: dict) -> None:
    """Refuse ambiguous references and check visible predecessors in a partial export."""
    ids = {event['event_id'] for event in linked.values()}
    if len(ids) != len(linked) or sum(e['event_id'] in ids for e in events) != len(ids):
        _copy_fail('identity')
    by_sequence = {row['sequence']: row for row in events}
    if len(by_sequence) != len(events):
        _copy_fail('identity')
    for row in linked.values():
        prior = by_sequence.get(row['sequence'] - 1)
        if prior is not None:
            frame = codec.encode_public_event(
                prior, prior['engagement_id'], prior['operation_id'], prior['lease_id'], prior['event_id'])
            if hashlib.sha256(frame).hexdigest() != row['previous_event_sha256']:
                _copy_fail('identity')


def _copy_stage_order(engagement: str, stages: tuple, events: list[dict]) -> None:
    """Mandatory omitted stages must fit between the visible anchors."""
    previous = None
    missing = 0
    for stage, required in stages:
        if stage is None:
            if previous is not None and required:
                missing += 1
            continue
        current = stage['sequence']
        if previous is not None:
            if current <= previous:
                _copy_fail('ordering')
            if missing:
                # Count bounded decoded rows, never the range of sequence values.
                occupied = sum(row['engagement_id'] == engagement
                               and previous < row['sequence'] < current for row in events)
                if current - previous - 1 - occupied < missing:
                    _copy_fail('ordering')
        previous = current
        missing = 0


def _copy_lookup_bindings(lease: dict, linked: dict, events: list[dict]) -> None:
    """Check visible stages across gaps, without assuming a complete authority export."""
    prepared = linked.get('lease_prepared')
    if prepared is not None:
        mutable = contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS + (
            'state', 'cancel_requested', 'close_kind')
        binding = {key: value for key, value in lease.items() if key not in mutable}
        digest = hashlib.sha256(codec._canonical(binding)).hexdigest()
        if digest != prepared['details']['lease_binding_sha256']:
            _copy_fail('identity')
    reserved = linked.get('allowance_reserved')
    if reserved is not None and any(reserved['details'][key] != lease[key]
                                    for key in ('reservation_id',) + contract.LEASE_TIME_FIELDS):
        _copy_fail('identity')
    release = linked.get('credential_released')
    if release is not None:
        if (release['event_id'] != lease['release_event_id']
                or release['details']['reservation_id'] != lease['reservation_id']):
            _copy_fail('identity')
    elif lease['release_event_id'] is not None and any(
            row['event_id'] == lease['release_event_id'] for row in events):
        # A missing release cannot point at a different visible event.
        _copy_fail('identity')
    exchange = linked.get('exchange_observed')
    if exchange is not None and exchange['details']['release_event_id'] != lease['release_event_id']:
        _copy_fail('identity')

    # Only these stages must still belong to the original active lease owner.
    # Recovery can close the lease under a different owner and session.
    for row in (prepared, reserved, release, exchange):
        if row is None:
            continue
        if (row['revision'], row['generation'], row['actor_owner_id'], row['actor_session_id']) != (
                lease['revision'], lease['generation'], lease['store_owner_id'], lease['session_id']):
            _copy_fail('identity')
    if 'cancellation_requested' in linked and not lease['cancel_requested']:
        _copy_fail('identity')
    # Cancellation and observation can follow one another in either order.
    end = min((linked[kind] for kind in (
        'cancellation_requested', 'result_observed', 'lease_closed') if kind in linked),
        key=lambda row: row['sequence'], default=None)
    _copy_stage_order(lease['engagement_id'], (
        (prepared, True), (reserved, lease['reservation_id'] is not None),
        (release, lease['release_event_id'] is not None), (exchange, False), (end, True),
    ), events)
    singles = [row['transaction_id'] for kind, row in linked.items()
               if kind not in ('result_recorded', 'lease_closed')]
    ids = set(singles)
    if len(ids) != len(singles) or sum(row['transaction_id'] in ids for row in events) != len(ids):
        _copy_fail('ordering')


def _copy_lookup_observation(lease: dict, linked: dict) -> None:
    observed = linked.get('result_observed')
    if observed is None:
        return
    if lease['reservation_id'] is None:
        _copy_fail('identity')
    status = observed['details']['result']['http_status']
    if status is None:
        return
    # A 200, 401 or 403 cannot be observed through a pre-release refusal.
    if ('credential_released' not in linked or 'exchange_observed' not in linked
            or (status == 200 and lease['close_kind'] == 'completed' and lease['cancel_requested'])):
        _copy_fail('identity')


def _copy_auth04_recovery(lookup: dict, lease: dict, closed: dict, events: list[dict]) -> None:
    """Join a selected historical completion to its visible recovery transition."""
    if (lookup['owner_id'] == lease['store_owner_id'] or lookup['session_id'] == lease['session_id']
            or lookup['issuer_instance_id'] == lease['broker_id']
            or lookup['clock_epoch_id'] != lease['clock_epoch_id']
            or lookup['runtime_lock_sha256'] != lease['runtime_lock_sha256']):
        _copy_fail('identity')
    transitions = [e for e in events if e['kind'] == 'owner_recovered']
    if not transitions:
        # A failed export may omit this row. No recovery is inferred from a lookup.
        return
    if len(transitions) != 1:
        _copy_fail('identity')
    recovered = transitions[0]
    if (recovered['details']['previous_owner_id'] != lease['store_owner_id']
            or recovered['actor_owner_id'] != lookup['owner_id']
            or recovered['actor_session_id'] != lookup['session_id']
            or sum(e['transaction_id'] == recovered['transaction_id'] for e in events) != 1
            or any(recovered[k] != closed[k] for k in ('engagement_id', 'revision', 'generation'))):
        _copy_fail('identity')
    if recovered['sequence'] != closed['sequence'] + 1:
        _copy_fail('ordering')
    _copy_lookup_chain(events, {'owner_recovered': recovered})


def _copy_closed_lookup(lookup: dict, authority: list[dict], selected: dict, context: dict) -> None:
    """Resolve bounded, already decoded claims. A later observer may be a new owner."""
    operation, lease_id = lookup['operation_id'], lookup['lease_id']
    leases = [row for row in authority if row['schema_version'] == 's43-lease-v1'
              and (row['operation_id'] == operation or row['lease_id'] == lease_id)]
    if len(leases) != 1:
        _copy_fail('identity')
    lease = leases[0]
    if (lease['state'] != 'closed' or any(lookup[key] != lease[key] for key in (
            'lease_id', 'operation_id', 'closure_event_id', 'completion_event_id'))):
        _copy_fail('identity')

    events = [row for row in authority if row['schema_version'] == 's43-event-v1']
    linked = {}
    for event in events:
        if event['operation_id'] != operation and event['lease_id'] != lease_id:
            continue
        kind = event['kind']
        if (kind in linked or event['lease_id'] != lease_id or event['operation_id'] != operation
                or event['engagement_id'] != lease['engagement_id']):
            _copy_fail('identity')
        linked[kind] = event
    closed = linked.get('lease_closed')
    if (closed is None or closed['event_id'] != lease['closure_event_id']
            or closed['details']['close_kind'] != lease['close_kind']
            or closed['details']['completion_event_id'] != lease['completion_event_id']):
        _copy_fail('identity')
    if any(row['sequence'] >= closed['sequence'] for kind, row in linked.items()
           if kind != 'lease_closed'):
        _copy_fail('ordering')
    _copy_lookup_chain(events, linked)
    _copy_lookup_bindings(lease, linked, events)
    _copy_lookup_observation(lease, linked)
    observed = linked.get('result_observed')
    terminal_count = sum(e['transaction_id'] == closed['transaction_id'] for e in events)
    recorded = linked.get('result_recorded')
    if lease['close_kind'] != 'completed':
        # The codec already requires null result references. An earlier observed
        # result can survive interruption without ever becoming durable.
        if (recorded is not None or terminal_count != 1
                or (selected['operation_id'] == operation and selected['http_status'] is not None)):
            _copy_fail('identity')
        return
    if (recorded is None or recorded['event_id'] != lease['completion_event_id']
            or observed is None or observed['event_id'] != recorded['details']['observation_event_id']):
        _copy_fail('identity')
    if (observed['sequence'] >= recorded['sequence']
            or recorded['sequence'] + 1 != closed['sequence']
            or recorded['transaction_id'] != closed['transaction_id']):
        _copy_fail('ordering')
    if terminal_count != 2 or any(recorded[key] != closed[key] for key in (
            'revision', 'generation', 'actor_owner_id', 'actor_session_id')):
        _copy_fail('identity')
    result = observed['details']['result']
    digest = hashlib.sha256(codec.encode_public_result(result, operation)).hexdigest()
    if (recorded['details']['result_sha256'] != digest
            or (selected['operation_id'] == operation and result != selected)):
        _copy_fail('identity')
    if selected['operation_id'] != operation:
        return
    if context['parent_id'] == 'S43-AUTH04':
        _copy_auth04_recovery(lookup, lease, closed, events)
    elif context['parent_id'] == 'S4-K06' and context['variant_id'] == 'lost_completion_ack':
        # Only the original broker can report this selected completion. Nothing
        # in a consistent lookup proves that the caller missed an acknowledgment.
        if (lookup['owner_id'] != lease['store_owner_id']
                or lookup['session_id'] != lease['session_id']
                or lookup['issuer_instance_id'] != lease['broker_id']
                or lookup['clock_epoch_id'] != lease['clock_epoch_id']
                or lookup['runtime_lock_sha256'] != lease['runtime_lock_sha256']):
            _copy_fail('identity')
        if lookup['observed_monotonic_ns'] < lease['operation_started_ns']:
            _copy_fail('ordering')
        # An invalidation cancels the open lease. A historical failure may
        # survive it. The atomic recorded/closed pair was checked above.
        for key in ('revision', 'generation'):
            if not lease[key] <= observed[key] <= recorded[key]:
                _copy_fail('identity')
            if recorded[key] != lease[key] and (
                    not lease['cancel_requested'] or result['http_status'] == 200):
                _copy_fail('identity')


def _copy_result_events(rows: dict, events: list[dict]) -> None:
    """Check visible result IDs and the space for either missing half of a commit."""
    lease = rows.get('lease')
    observed = rows.get('result_observed')
    recorded = rows.get('result_recorded')
    closed = rows.get('lease_closed')
    if lease is not None and closed is not None and (
            closed['details']['close_kind'] != lease['close_kind']
            or closed['details']['completion_event_id'] != lease['completion_event_id']):
        _copy_fail('identity')
    release = rows.get('credential_released')
    exchange = rows.get('exchange_observed')
    pre_write = rows.get('pre_write_reached')
    source = rows.get('source_custody')
    reserved = rows.get('allowance_reserved')
    if reserved is not None and release is not None and (
            reserved['details']['reservation_id'] != release['details']['reservation_id']):
        _copy_fail('identity')
    # The same event may be referenced by several records, but two distinct
    # stages cannot claim one event ID, even when both events are omitted.
    visible = {row['event_id'] for row in events}
    roles = {}
    for parent, key, kind in (
            (lease, 'release_event_id', 'credential_released'),
            (exchange and exchange['details'], 'release_event_id', 'credential_released'),
            (pre_write and pre_write['payload'], 'release_event_id', 'credential_released'),
            (source and source['payload'], 'release_event_id', 'credential_released'),
            (lease, 'closure_event_id', 'lease_closed'),
            (lease, 'completion_event_id', 'result_recorded'),
            (closed and closed['details'], 'completion_event_id', 'result_recorded'),
            (recorded and recorded['details'], 'observation_event_id', 'result_observed')):
        if parent is None:
            continue
        target = parent[key]
        if kind in rows:
            if target != rows[kind]['event_id']:
                _copy_fail('identity')
        elif target in visible:
            _copy_fail('identity')
        if target is not None and roles.setdefault(target, kind) != kind:
            _copy_fail('identity')

    if observed is not None and sum(
            row['transaction_id'] == observed['transaction_id'] for row in events) != 1:
        _copy_fail('ordering')
    if recorded is None and closed is None:
        return
    terminal = recorded or closed
    count = sum(row['transaction_id'] == terminal['transaction_id'] for row in events)
    if recorded is not None and closed is not None:
        if (recorded['sequence'] + 1 != closed['sequence']
                or recorded['transaction_id'] != closed['transaction_id'] or count != 2):
            _copy_fail('ordering')
        if any(recorded[k] != closed[k] for k in ('revision', 'generation')):
            _copy_fail('identity')
    elif count != 1:
        _copy_fail('ordering')
    elif recorded is not None or closed['details']['close_kind'] == 'completed':
        # A completed pair is adjacent, even if unrelated records share the export.
        slot = terminal['sequence'] + (1 if recorded is not None else -1)
        if not 1 <= slot <= 2147483647 or any(
                e['engagement_id'] == terminal['engagement_id'] and e['sequence'] == slot
                for e in events):
            _copy_fail('ordering')


def _copy_result_history(engagement: str, rows: dict, selected: dict | None,
                         events: list[dict], samples: list[dict], runtime: str) -> tuple:
    """Compare result claims and return the work stages implied by the visible history."""
    lease = rows.get('lease')
    guard = rows.get('result_released')
    observed = rows.get('result_observed')
    recorded = rows.get('result_recorded')
    closed = rows.get('lease_closed')
    _copy_result_events(rows, events)
    _copy_custody_history(rows)
    close_kind = lease['close_kind'] if lease is not None else None
    if closed is not None:
        close_kind = closed['details']['close_kind']
    completed = recorded is not None or close_kind == 'completed'
    result = guard['payload']['result'] if guard is not None else None

    # Generation can advance before a historical observation. Only noncompleted
    # cleanup may be recorded by a fresh owner after recovery.
    actors = {(row['actor_owner_id'], row['actor_session_id'])
              for row in (rows.get('lease_prepared'), rows.get('allowance_reserved'),
                          rows.get('credential_released'),
                          rows.get('exchange_observed'), observed, recorded,
                          closed if completed else None) if row is not None}
    actors.update((row['observer_owner_id'], row['observer_session_id'])
                  for row in (rows.get('tls_verified'), rows.get('pre_write_reached')) if row is not None)
    actors.update((row['owner_id'], row['session_id']) for row in samples)
    actors.update((row['subject_owner_id'], row['observer_session_id'])
                  for row in (rows.get('socket_custody'), rows.get('source_custody')) if row is not None)
    if lease is not None:
        actors.add((lease['store_owner_id'], lease['session_id']))
        if (observed is not None or recorded is not None) and lease['reservation_id'] is None:
            _copy_fail('identity')
    if guard is not None:
        actors.add((guard['observer_owner_id'], guard['observer_session_id']))
        if guard['observer_owner_id'] != guard['subject_owner_id']:
            _copy_fail('identity')
        if lease is not None and (
                guard['subject_generation'] != lease['generation']
                or any(guard[k] != lease[k] for k in (
                    'action_sha256', 'runtime_lock_sha256', 'clock_epoch_id'))):
            _copy_fail('identity')
    if len(actors) > 1:
        _copy_fail('identity')
    if observed is not None:
        if close_kind == 'unadmitted' or (
                result is not None and result != observed['details']['result']):
            _copy_fail('identity')
        result = observed['details']['result']
    if selected is not None and (completed or selected['http_status'] is not None):
        if not completed and (lease is not None or closed is not None):
            _copy_fail('identity')
        if result is not None and result != selected:
            _copy_fail('identity')
        result = selected
    if recorded is not None and result is not None:
        canonical = codec.encode_public_result(result, recorded['operation_id'])
        if hashlib.sha256(canonical).hexdigest() != recorded['details']['result_sha256']:
            _copy_fail('identity')

    http = result is not None and result['http_status'] is not None
    released = (http or 'credential_released' in rows or 'exchange_observed' in rows
                or 'pre_write_reached' in rows or 'source_custody' in rows
                or (lease is not None and lease['release_event_id'] is not None))
    reserved = (released or observed is not None or completed or 'allowance_reserved' in rows
                or 'tls_verified' in rows or 'socket_custody' in rows
                or close_kind in ('unreleased', 'interrupted_unknown')
                or (lease is not None and lease['reservation_id'] is not None))
    if ((reserved and close_kind == 'unadmitted')
            or (released and close_kind == 'unreleased')):
        _copy_fail('identity')
    _copy_worker_history(rows, samples, runtime, released, http or 'exchange_observed' in rows)
    cancellation = rows.get('cancellation_requested')
    cancelled = cancellation is not None or (lease is not None and lease['cancel_requested'])
    if http:
        if lease is not None and lease['release_event_id'] is None:
            _copy_fail('identity')
        if result['http_status'] == 200 and cancelled and (
                completed or (selected is not None and selected['http_status'] == 200)):
            _copy_fail('identity')
    if guard is not None and selected is not None and selected['http_status'] == 200:
        # Original owner/session and any visible lease epoch were joined above.
        # Compare the guard, never the later cleanup or readback time.
        charge = rows.get('allowance_reserved')
        timing = lease or (charge and charge['details'])
        if timing is not None:
            if (guard['runtime_lock_sha256'] != runtime or (charge is not None and
                    guard['subject_generation'] != charge['generation'])):
                _copy_fail('identity')
            tick = guard['observed_monotonic_ns']
            if not timing['operation_started_ns'] <= tick < timing['work_deadline_ns']:
                _copy_fail('ordering')
    prefix = (
        (rows.get('lease_prepared'), True), (rows.get('allowance_reserved'), reserved),
        (rows.get('credential_released'), released),
        (rows.get('exchange_observed'), http),
    )
    terminal = ((recorded, completed), (closed, False))
    # Either observation or cancellation may come first. Both must follow
    # any release and precede the terminal transaction.
    _copy_stage_order(engagement, prefix + ((observed, completed),) + terminal, events)
    if cancellation is not None:
        _copy_stage_order(engagement, prefix + ((cancellation, True),) + terminal, events)
    return prefix


def _copy_worker_references(observations: list[dict], events: list[dict], leases: list[dict]) -> None:
    """Resolve single-use worker references in the observation namespace only."""
    by_id = {row['reference_id']: row for row in observations}
    if len(by_id) != len(observations):
        _copy_fail('identity')
    consumers = {
        'credential_released': ('tls_observation_id', 'tls_verified'),
        'exchange_observed': ('progress_observation_id', 'pre_write_reached'),
    }
    # Even when both targets are absent, one registry ID cannot name two kinds.
    other_kinds = {row['payload']['action_reference_id'] for row in observations
                   if row['kind'] == 'approval_recorded'}
    other_kinds.update(row['details']['cleanup_observation_id'] for row in events
                       if 'cleanup_observation_id' in row['details'])
    if any(row['reference_id'] in other_kinds and row['kind'] in (
            'tls_verified', 'pre_write_reached', 'result_released') for row in observations):
        _copy_fail('identity')
    subject = ('engagement_id', 'operation_id', 'lease_id')
    sockets = {}
    for row in observations:
        if row['kind'] in ('tls_verified', 'pre_write_reached'):
            socket = (row['observer_owner_id'], row['observer_session_id'],
                      row['payload']['socket_observation_id'])
            binding = tuple(row[k] for k in subject) + (row['issuer_instance_id'],)
            if sockets.setdefault(socket, binding) != binding:
                _copy_fail('identity')
    # Even an omitted release event cannot belong to two operations.
    releases = {}
    for row in observations + events + leases:
        details = row.get('payload', row.get('details', row))
        release_id = details.get('release_event_id')
        if release_id is not None:
            owner = tuple(row[k] for k in subject)
            if releases.setdefault(release_id, owner) != owner:
                _copy_fail('identity')
    claimed = set()
    for event in events:
        if event['kind'] not in consumers:
            continue
        key, kind = consumers[event['kind']]
        reference = event['details'][key]
        if reference in claimed or reference in other_kinds:
            _copy_fail('identity')
        claimed.add(reference)
        target = by_id.get(reference)
        if target is not None and (
                target['kind'] != kind or any(target[k] != event[k] for k in subject)):
            _copy_fail('identity')


def _copy_worker_history(rows: dict, samples: list[dict], runtime: str,
                         released: bool, exchanged: bool) -> None:
    """Compare visible original-session claims, without inferring activity from samples."""
    tls = rows.get('tls_verified')
    pre = rows.get('pre_write_reached')
    worker = tls or pre
    lease = rows.get('lease')
    reserved = rows.get('allowance_reserved')
    release = rows.get('credential_released')
    exchange = rows.get('exchange_observed')
    if (worker is None and not samples and release is None and exchange is None
            and 'socket_custody' not in rows and 'source_custody' not in rows):
        return
    original = [row for row in (rows.get('lease_prepared'), reserved, release, exchange)
                if row is not None]
    generations = {row['generation'] for row in original}
    revisions = {row['revision'] for row in original}
    epochs = {row['clock_epoch_id'] for row in (
        rows.get('socket_custody'), rows.get('source_custody')) if row is not None}
    actions = set()
    if lease is not None:
        generations.add(lease['generation'])
        revisions.add(lease['revision'])
        epochs.add(lease['clock_epoch_id'])
        actions.add(lease['action_sha256'])
        if lease['runtime_lock_sha256'] != runtime:
            _copy_fail('identity')
    for row in (tls, pre, rows.get('result_released')):
        if row is None:
            continue
        if (row['subject_owner_id'] != row['observer_owner_id']
                or row['runtime_lock_sha256'] != runtime):
            _copy_fail('identity')
        generations.add(row['subject_generation'])
        epochs.add(row['clock_epoch_id'])
        actions.add(row['action_sha256'])
    for sample in samples:
        epochs.add(sample['clock_epoch_id'])
        if worker is not None and (sample['issuer_role'] == 'operation_worker') != (
                sample['issuer_instance_id'] == worker['issuer_instance_id']):
            _copy_fail('identity')
    if any(len(values) > 1 for values in (generations, revisions, epochs, actions)):
        _copy_fail('identity')

    if tls is not None and lease is not None and tls['payload']['trust_sha256'] != lease['trust_sha256']:
        _copy_fail('identity')
    if tls is not None and pre is not None:
        if (tls['issuer_instance_id'] != pre['issuer_instance_id']
                or tls['payload']['socket_observation_id'] != pre['payload']['socket_observation_id']):
            _copy_fail('identity')
        if tls['observed_monotonic_ns'] > pre['observed_monotonic_ns']:
            _copy_fail('ordering')
    if pre is not None:
        release_id = pre['payload']['release_event_id']
        if ((lease is not None and lease['release_event_id'] != release_id)
                or (exchange is not None and exchange['details']['release_event_id'] != release_id)):
            _copy_fail('identity')
    timing = lease or (reserved and reserved['details'])
    guard = rows.get('result_released')
    http_guard = guard is not None and guard['payload']['result']['http_status'] is not None
    for observation, event, key, consumed in (
            (tls, release, 'tls_observation_id', released),
            (pre, exchange, 'progress_observation_id', exchanged)):
        if observation is None:
            continue
        if event is not None and event['details'][key] != observation['reference_id']:
            _copy_fail('identity')
        observed = observation['observed_monotonic_ns']
        if http_guard and guard['observed_monotonic_ns'] < observed:
            _copy_fail('ordering')
        if timing is None:
            continue
        if timing['operation_started_ns'] is None:
            _copy_fail('identity')
        if (observed <= timing['operation_started_ns']
                or (consumed and observed >= timing['work_deadline_ns'])):
            _copy_fail('ordering')


def _copy_custody_links(physical: list[dict], observations: list[dict], events: list[dict],
                        leases: list[dict], progress: list[dict], runtime: str) -> dict:
    """Join claimed worker transfers only. No physical identity or authorization follows."""
    custody = {}
    earliest = {}
    sockets = {}
    releases = {}
    for row in physical:
        kind = row['kind']
        if kind not in ('socket_custody', 'source_custody'):
            continue
        if row['runtime_lock_sha256'] != runtime:
            _copy_fail('identity')
        op = row['operation_id']
        if op is None:
            continue
        tick = row['observed_monotonic_ns']
        earliest[op] = min(earliest.get(op, tick), tick)
        links = custody.setdefault(op, {})
        for other in links.values():
            if any(row[key] != other[key] for key in (
                    'subject_owner_id', 'observer_session_id', 'issuer_instance_id',
                    'clock_epoch_id', 'graph_id')):
                _copy_fail('identity')
        previous = links.setdefault(kind, row)
        payload = row['payload']
        if kind == 'socket_custody':
            key = payload['socket_observation_id']
            socket = row['subject_owner_id'], row['observer_session_id'], key
            if (sockets.setdefault(socket, op) != op
                    or key != previous['payload']['socket_observation_id']):
                _copy_fail('identity')
            # Keep the strictest time bound across snapshots of one transfer.
            if row['observed_monotonic_ns'] > previous['observed_monotonic_ns']:
                links[kind] = row
        else:
            key = payload['release_event_id']
            if (releases.setdefault(key, op) != op or key != previous['payload']['release_event_id']
                    or payload['fixture_id'] != previous['payload']['fixture_id']):
                _copy_fail('identity')
            if row['observed_monotonic_ns'] < previous['observed_monotonic_ns']:
                links[kind] = row

    if not custody:
        return custody
    for row in observations:
        if row['kind'] in ('tls_verified', 'pre_write_reached'):
            socket = (row['observer_owner_id'], row['observer_session_id'],
                      row['payload']['socket_observation_id'])
            if socket in sockets and sockets[socket] != row['operation_id']:
                _copy_fail('identity')
    for row in events:
        if row['event_id'] in releases and (
                row['kind'] != 'credential_released' or row['operation_id'] != releases[row['event_id']]):
            _copy_fail('identity')
    for row in leases + observations + events:
        fields = row.get('payload', row.get('details', row))
        claim = fields.get('release_event_id')
        op = row['operation_id']
        if claim in releases and releases[claim] != op:
            _copy_fail('identity')
        # Even an omitted terminal event has a specific, non-release role.
        if any(fields.get(k) in releases for k in (
                'closure_event_id', 'completion_event_id', 'observation_event_id')):
            _copy_fail('identity')
        # Compare every snapshot against the original operation's start. A
        # later socket sample can otherwise conceal a pre-reservation receipt.
        if op in earliest and fields.get('operation_started_ns') is not None:
            receipt = custody[op].get('socket_custody') or custody[op]['source_custody']
            # A lease explicitly names the epoch. The reservation event fixes
            # the same original start and names its actor instead.
            if 'clock_epoch_id' in row and row['clock_epoch_id'] != receipt['clock_epoch_id']:
                _copy_fail('identity')
            if row.get('kind') == 'allowance_reserved' and (
                    row['actor_owner_id'] != receipt['subject_owner_id']
                    or row['actor_session_id'] != receipt['observer_session_id']):
                _copy_fail('identity')
            if earliest[op] < fields['operation_started_ns']:
                _copy_fail('ordering')
    for row in progress:
        links = custody.get(row['operation_id'])
        if links is None:
            continue
        worker = links.get('socket_custody') or links['source_custody']
        if (row['owner_id'] != worker['subject_owner_id']
                or row['session_id'] != worker['observer_session_id']
                or row['clock_epoch_id'] != worker['clock_epoch_id']
                or row['graph_id'] != worker['graph_id']
                or (row['issuer_role'] == 'operation_worker') != (
                    row['issuer_instance_id'] == worker['issuer_instance_id'])):
            _copy_fail('identity')
    for links in custody.values():
        if ('socket_custody' in links and 'source_custody' in links
                and links['socket_custody']['observed_monotonic_ns']
                > links['source_custody']['observed_monotonic_ns']):
            _copy_fail('ordering')
    return custody


def _copy_custody_history(rows: dict) -> None:
    """Compare a transfer to visible original-session witnesses, allowing partial exports."""
    socket = rows.get('socket_custody')
    source = rows.get('source_custody')
    worker = socket or source
    if worker is None:
        return
    lease = rows.get('lease')
    if lease is not None and (lease['reservation_id'] is None
            or (source is not None and source['payload']['fixture_id'] != lease['fixture_id'])):
        _copy_fail('identity')
    tls = rows.get('tls_verified')
    pre = rows.get('pre_write_reached')
    for row in (tls, pre):
        if row is None:
            continue
        if (row['clock_epoch_id'] != worker['clock_epoch_id']
                or row['issuer_instance_id'] != worker['issuer_instance_id']):
            _copy_fail('identity')
        if socket is not None:
            if socket['payload']['socket_observation_id'] != row['payload']['socket_observation_id']:
                _copy_fail('identity')
            if socket['observed_monotonic_ns'] > row['observed_monotonic_ns']:
                _copy_fail('ordering')
    if source is not None:
        if tls is not None and tls['observed_monotonic_ns'] > source['observed_monotonic_ns']:
            _copy_fail('ordering')
        exchange = rows.get('exchange_observed')
        release = source['payload']['release_event_id']
        if ((lease is not None and lease['release_event_id'] != release)
                or (pre is not None and pre['payload']['release_event_id'] != release)
                or (exchange is not None and exchange['details']['release_event_id'] != release)):
            _copy_fail('identity')


def _copy_reconciliation_tail(recovered: dict, events: list[dict]) -> list[dict]:
    """After recovery the only possible mutations are two single-event closes at most."""
    start = recovered['sequence']
    tail = [e for e in events if e['sequence'] > start]
    if len(tail) > 2:
        _copy_fail('ordering')
    # Both old leases may be open, but only one can hold an active reservation.
    if sum(e['kind'] == 'lease_closed' and e['details']['close_kind'] != 'unadmitted'
           for e in tail) > 1:
        _copy_fail('identity')
    prior = None
    for row in sorted(tail, key=lambda e: e['sequence']):
        if (row['sequence'] > start + 2 or row['kind'] != 'lease_closed'
                or (prior is not None and prior >= row['lease_id'])):
            _copy_fail('ordering')
        if (row['details']['close_kind'] == 'completed'
                or any(row[k] != recovered[k] for k in (
                    'engagement_id', 'revision', 'generation', 'actor_owner_id', 'actor_session_id'))
                or sum(e['transaction_id'] == row['transaction_id'] for e in events) != 1):
            _copy_fail('identity')
        prior = row['lease_id']
    _copy_lookup_chain(events, {e['event_id']: e for e in [recovered, *tail]})
    return tail


def _copy_interrupted_owner(parent: str, engagement: str, lease_id: str,
                            rows: dict, events: list[dict]) -> None:
    """Check visible AUTH02/03 claims. A failed copy need not contain the whole history."""
    transitions = [row for row in events if row['kind'] == 'owner_recovered']
    if not transitions:
        return
    if len(transitions) != 1:
        _copy_fail('identity')
    recovered = transitions[0]
    previous = recovered['details']['previous_owner_id']
    session = recovered['actor_session_id']
    if (recovered['engagement_id'] != engagement
            or sum(e['transaction_id'] == recovered['transaction_id'] for e in events) != 1):
        _copy_fail('identity')
    tail = _copy_reconciliation_tail(recovered, events)
    lease = rows.get('lease')
    if lease is not None and (lease['store_owner_id'] != previous or lease['session_id'] == session):
        _copy_fail('identity')
    for kind in ('lease_prepared', 'allowance_reserved', 'credential_released',
                 'exchange_observed', 'result_observed', 'result_recorded'):
        stage = rows.get(kind)
        if stage is None:
            continue
        if stage['actor_owner_id'] != previous or stage['actor_session_id'] == session:
            _copy_fail('identity')
        if stage['sequence'] >= recovered['sequence']:
            _copy_fail('ordering')
    closed = rows.get('lease_closed')
    if closed is not None and closed['sequence'] < recovered['sequence']:
        # An already closed lease is immutable. Its owner did not inherit it.
        if closed['actor_owner_id'] == recovered['actor_owner_id']:
            _copy_fail('ordering')
        if closed['actor_owner_id'] != previous or closed['actor_session_id'] == session:
            _copy_fail('identity')
        return

    released = parent == 'S43-AUTH03'
    cut = rows.get('credential_released' if released else 'allowance_reserved')
    if (closed is None and lease is not None and lease['state'] == 'closed'
            and (cut is None or cut['sequence'] + 1 < recovered['sequence'])):
        # A missing closure could predate recovery. Only a visible cut directly
        # before recovery proves the old lease was still open at that point.
        return
    if cut is not None:
        if cut['sequence'] + 1 != recovered['sequence']:
            _copy_fail('ordering')
        if any(cut[k] != recovered[k] for k in ('revision', 'generation')):
            _copy_fail('identity')
    elif any(e['sequence'] == recovered['sequence'] - 1 for e in events):
        # The cut can be omitted, but a different visible event cannot occupy its slot.
        _copy_fail('identity')
    if (not released and 'credential_released' in rows) or any(
            kind in rows for kind in ('exchange_observed', 'result_observed', 'result_recorded')):
        _copy_fail('identity')
    if lease is not None and (
            not lease['cancel_requested'] or lease['reservation_id'] is None
            or (lease['release_event_id'] is not None) != released
            or any(lease[k] > recovered[k] for k in ('revision', 'generation'))):
        _copy_fail('identity')
    if cut is not None or lease is not None or closed is not None:
        # The selected operation occupies the only reservation even if its
        # closure was omitted. Leave its ordered slot available in either case.
        siblings = [e for e in tail if e['lease_id'] != lease_id]
        if len(siblings) > 1:
            _copy_fail('ordering')
        for event in siblings:
            if event['details']['close_kind'] != 'unadmitted':
                _copy_fail('identity')
            slot = 1 if event['lease_id'] < lease_id else 2
            if (event['sequence'] != recovered['sequence'] + slot
                    or (slot == 2 and lease is not None and lease['state'] != 'closed')):
                _copy_fail('ordering')
    allowed = ('interrupted_unknown',) if released else ('unreleased', 'interrupted_unknown')
    if closed is not None and closed['details']['close_kind'] not in allowed:
        _copy_fail('identity')


def _copy_fault_result(context: dict, transactions: list[dict], rows: dict, selected: dict) -> dict | None:
    """Separate a failed AUTH07 publication from an uncertain historical completion."""
    if context['parent_id'] != 'S43-AUTH07':
        return selected
    # A receipt for a different call cannot replace the exact selected result.
    # The lookup path has already checked its own immutable result and links.
    calls = {}
    uncertain = set()
    for row in transactions:
        if row['schema_version'] == 's43-lookup-observed-v1':
            if row['result_operation_id'] == selected['operation_id']:
                return selected
        elif row['schema_version'] == 's43-transaction-witness-v1' and row['method'] == 'close_lease':
            key = row['writer_id'], row['call_id']
            calls.setdefault(key, set()).update(row['event_ids'])
            if (row['barrier'] == 'unknown_commit'
                    or (row['transaction_result'] or {}).get('status') == 'uncertain'):
                uncertain.add(key)
    if not uncertain:
        return selected
    ids = {rows[k]['event_id'] for k in ('lease_closed', 'result_recorded') if k in rows}
    if 'lease' in rows:
        ids.update((rows['lease']['closure_event_id'], rows['lease']['completion_event_id']))
    if 'lease_closed' in rows:
        ids.add(rows['lease_closed']['details']['completion_event_id'])
    ids.discard(None)
    if not any(calls[key] & ids for key in uncertain):
        return selected
    if (selected['http_status'] is not None or context['case_status'] not in ('failed', 'interrupted_unknown')
            or selected['outcome'] != 'interrupted_unknown'):
        _copy_fail('identity')
    if 'result_recorded' in rows and 'result_observed' not in rows and 'result_released' not in rows:
        # The interrupted export cannot stand in for the original digest input.
        _copy_fail('identity')
    # The ordinary history checks still compare every visible historical byte.
    return None


def _copy_charge_space(previous: tuple, event: dict, gap: list[dict], total: int) -> tuple:
    """Bound omitted ledger work without iterating over untrusted sequence numbers."""
    start, count, spare, prior_lease = previous
    end = event['sequence']
    if end <= start:
        _copy_fail('ordering')
    increase = total - count
    if increase <= 0 or end < 3 * total:
        # Initial policy, one preparation per reservation, and all earlier
        # charged leases closed before the next one can take the active slot.
        _copy_fail('budget')
    slots = end - start - 1 - len(gap)
    if not start and not any(r['kind'] == 'roe_adopted' and r['sequence'] == 1 for r in gap):
        slots -= 1
    # Reserve space for hidden charges and their mandatory predecessors.
    slots -= increase - 1
    closed = {r['lease_id'] for r in gap if r['kind'] == 'lease_closed'
              and r['details']['close_kind'] != 'unadmitted'}
    needed = increase - int(not start)
    slots -= max(0, needed - len(closed), int(bool(start) and prior_lease not in closed))
    prepared = sum(r['kind'] == 'lease_prepared' for r in gap)
    if slots < 0 or slots + prepared + spare < increase:
        _copy_fail('budget')
    # At most two nonclosed leases, one already reserved at this anchor.
    extra = int(slots + prepared + spare > increase)
    return end, total, extra, event['lease_id']


def _copy_check_charges(authority: list[dict], events: list[dict], leases: list[dict]) -> None:
    """Reservations consume one fixed vector, even when traffic is unknown."""
    budgets = {}
    for row in authority:
        if row['schema_version'] == 's43-roe-v1':
            key = row['engagement_id'], row['revision']
            if budgets.setdefault(key, row['budgets']) != row['budgets']:
                _copy_fail('identity')
    claims = {}
    for lease in leases:
        if lease['reservation_id'] is not None:
            key = lease['engagement_id'], lease['reservation_id']
            if claims.setdefault(key, lease['lease_id']) != lease['lease_id']:
                _copy_fail('identity')

    # File order is not transaction order. Count only holes in a bounded
    # export; do not enumerate missing sequences or assume a complete prefix.
    prior = {}
    gaps = {}
    charged = set()
    if len({(r['engagement_id'], r['sequence']) for r in events}) != len(events):
        _copy_fail('ordering')
    for event in sorted(events, key=lambda r: r['sequence']):
        engagement = event['engagement_id']
        if event['kind'] != 'allowance_reserved':
            gaps.setdefault(engagement, []).append(event)
            continue
        details = event['details']
        key = engagement, details['reservation_id']
        subject = engagement, event['lease_id']
        if subject in charged or claims.setdefault(key, event['lease_id']) != event['lease_id']:
            _copy_fail('identity')
        charged.add(subject)
        usage = details['usage_after']
        total = usage['actions']
        ceiling = budgets.get((engagement, event['revision']))
        if (any(usage[k] != total * unit for k, unit in contract.EVENT_BUDGET_VECTOR)
                or (ceiling is not None and any(usage[k] > ceiling[k] for k in usage))):
            _copy_fail('budget')
        prior[engagement] = _copy_charge_space(
            prior.get(engagement, (0, 0, 0, None)), event, gaps.pop(engagement, []), total)


def _copy_policy_versions(engagement: str, authority: list[dict], lease: dict | None) -> dict:
    """Resolve public revision digests and the visible portion of the ledger."""
    digests = {}

    def bind(revision, digest):
        if digests.setdefault(revision, digest) != digest:
            _copy_fail('identity')

    visible = {}
    for row in authority:
        if row['engagement_id'] != engagement:
            continue
        revision = row['revision']
        # Store lifetime cap, distinct from the public integer grammar.
        if revision > 64:
            _copy_fail('budget')
        if row['schema_version'] == 's43-event-v1':
            visible[row['sequence']] = row
            if row['kind'] != 'roe_adopted':
                continue
            policy = row['details']
            bind(revision, policy['roe_sha256'])
        elif row['schema_version'] == 's43-roe-v1':
            policy = row
            bind(revision, hashlib.sha256(codec._canonical(row)).hexdigest())
        else:
            continue
        if revision > 1:
            bind(revision - 1, policy['previous_revision_sha256'])
    if lease is not None:
        bind(lease['revision'], lease['roe_sha256'])
    if len(set(digests.values())) != len(digests):
        _copy_fail('identity')
    # Include invalidations in the chain even if no operation event follows.
    _copy_lookup_chain(list(visible.values()), visible)
    return visible


def _copy_check_versions(engagement: str, authority: list[dict], linked: dict,
                         lease: dict | None, prefix: tuple) -> None:
    """Check the selected K03 history in ledger order, never by event UTC."""
    visible = _copy_policy_versions(engagement, authority, lease)
    # An automatic invalidation leaves no second explicit cancellation.
    # A later observation or cleanup can belong to the new generation.
    originals = [r for r, _ in prefix] + [lease, linked.get('cancellation_requested')]
    versions = {(r['revision'], r['generation']) for r in originals if r is not None}
    if len(versions) > 1 or any(g != r - 1 for r, g in versions):
        _copy_fail('identity')
    original = next((g for _, g in versions), None)
    pending = [r for r, required in prefix if required or r is not None]

    # The incoming owner may perform cleanup for its predecessor. Only
    # original work and explicit cancellation must fit the original owner.
    owner = (lease['store_owner_id'] if lease is not None else
             next((r['actor_owner_id'] for r in originals if r is not None), None))
    recoveries = [r for r in visible.values() if r['kind'] == 'owner_recovered']
    joined = max((r['sequence'] for r in recoveries if r['actor_owner_id'] == owner), default=0)
    left = min((r['sequence'] for r in recoveries
                if r['details']['previous_owner_id'] == owner), default=None)
    if left is not None and joined >= left:
        _copy_fail('identity')

    available = 0
    previous, last_revision, generation = 0, 0, -1
    revoked = False
    for sequence in sorted(visible):
        row = visible[sequence]
        revision, current = row['revision'], row['generation']
        kind = row['kind']
        # Creation starts at (1, 0). Each adoption increments both values.
        # A single irreversible revocation increments only generation.
        stopped = current == revision
        if (current not in (revision - 1, revision) or current < generation
                or revision < last_revision
                or (revoked and (not stopped or current != generation))
                or (kind == 'engagement_revoked' and not stopped)
                or (stopped and kind in ('roe_adopted', 'lease_prepared', 'allowance_reserved',
                                         'credential_released', 'exchange_observed'))):
            _copy_fail('identity')
        transition = kind in ('roe_adopted', 'engagement_revoked')
        if transition and current == generation:
            _copy_fail('identity')
        if kind == 'roe_adopted' and revision == 1 and sequence != 1:
            _copy_fail('ordering')

        # Allocate each gap once. After omitted transitions, remaining
        # slots may hold missing work only within its original generation.
        # At most four stages are consumed, regardless of sequence size.
        before = current - int(transition)
        free = sequence - previous - 1 - (before - generation)
        if free < 0:
            _copy_fail('ordering')
        in_session = sequence > joined and (left is None or sequence <= left)
        if in_session and (original is None or generation <= original <= before):
            available += free
        if all(stage is None for stage in pending) and len(pending) <= available:
            # A fully hidden suffix may fit before a stop. Keep the whole
            # suffix pending until it fits on one side of the boundary.
            pending.clear()
        if linked.get(kind) is row:
            if not in_session and any(stage is row for stage in originals):
                _copy_fail('ordering')
            while available and pending and pending[0] is None:
                pending.pop(0)
                available -= 1
            if pending:
                if pending[0] is not row:
                    _copy_fail('ordering')
                pending.pop(0)
            available = 0
        if pending and (stopped or sequence == left or (original is not None and current > original)):
            _copy_fail('ordering')
        if transition or kind == 'owner_recovered':
            available = 0
        elif current > generation:
            # A hidden adoption can leave this gap's free slots on the
            # new side. It cannot carry any earlier slots across the cut.
            available = min(available, free)
        if lease is not None and linked.get(kind) is row and (
                revision < lease['revision'] or current < lease['generation']
                or (current > lease['generation'] and not lease['cancel_requested'])):
            _copy_fail('identity')
        previous, last_revision, generation, revoked = sequence, revision, current, stopped


def _copy_check_stops(engagement: str, rows: dict, linked: dict, events: list[dict],
                      prefix: tuple) -> None:
    """A historical result can remain visible after stop. New work cannot."""
    if not linked:
        return
    first = min(row['sequence'] for row in linked.values())
    last = max(row['sequence'] for row in linked.values())
    work = max((row['sequence'] for row, _ in prefix if row is not None), default=0)
    cancelled = linked.get('cancellation_requested')
    if cancelled is not None and cancelled['sequence'] < work:
        _copy_fail('ordering')
    for event in events:
        if event['engagement_id'] != engagement:
            continue
        cut = event['sequence']
        if event['kind'] == 'engagement_revoked' and cut < work:
            _copy_fail('ordering')
        if event['kind'] not in ('engagement_revoked', 'roe_adopted', 'owner_recovered') or cut >= last:
            continue
        if any(r['sequence'] > cut and (r['generation'] < event['generation']
               or r['revision'] < event['revision']) for r in linked.values()):
            _copy_fail('identity')
        if first >= cut and event['kind'] != 'engagement_revoked':
            continue
        if cut < work or (cancelled is not None and cut < cancelled['sequence']):
            _copy_fail('ordering')
        lease = rows.get('lease')
        if lease is not None and not lease['cancel_requested']:
            _copy_fail('identity')
        # A closure or result can imply omitted work even without a lease.
        # These stages must fit before the stop, not merely before closure.
        _copy_stage_order(engagement, prefix + ((event, True),), events)


def _copy_check_results(observations: list[dict], authority: list[dict], transactions: list[dict],
                        progress: list[dict], physical: list[dict], context: dict, selected: dict) -> None:
    """Resolve worker and result evidence even when no terminal lookup was exported."""
    operation = selected['operation_id']
    if context['parent_id'] in ('S43-AUTH02', 'S43-AUTH03', 'S43-AUTH04'):
        # Recovery publishes an original result only after the AUTH04 lookup.
        persisted = context['parent_id'] == 'S43-AUTH04' and any(
            row['schema_version'] == 's43-lookup-observed-v1' and row['status'] == 'closed'
            and row['result_operation_id'] == operation for row in transactions)
        if not persisted:
            if selected['http_status'] is not None:
                _copy_fail('identity')
            if context['case_status'] in ('failed', 'interrupted_unknown'):
                selected = None

    events = [row for row in authority if row['schema_version'] == 's43-event-v1']
    leases = [row for row in authority if row['schema_version'] == 's43-lease-v1']
    _copy_check_charges(authority, events, leases)
    _copy_worker_references(observations, events, leases)
    custody = _copy_custody_links(physical, observations, events, leases, progress,
                                  context['runtime_lock_sha256'])
    samples = {}
    for row in progress:
        samples.setdefault(row['operation_id'], []).append(row)
    stages = [row for row in observations if row['kind'] in (
        'tls_verified', 'pre_write_reached', 'result_released')]
    evidence = leases + stages + events
    interrupted = context['parent_id'] in ('S43-AUTH02', 'S43-AUTH03')
    reviewed = context['parent_id'] in ('S4-K01', 'S4-A01')
    stop_case = context['parent_id'] in ('S4-A08', 'S4-K03')
    subjects = dict.fromkeys(
        (row['engagement_id'], row['operation_id'], row['lease_id']) for row in evidence
        if row.get('kind') in ('tls_verified', 'pre_write_reached', 'allowance_reserved', 'credential_released',
                               'exchange_observed', 'result_released', 'result_observed',
                               'result_recorded', 'lease_closed')
        or row['operation_id'] in samples or row['operation_id'] in custody
        or ((reviewed or context['parent_id'] == 'S4-K02')
            and row['operation_id'] == operation and row.get('kind') == 'lease_prepared')
        or ((interrupted or stop_case) and row['operation_id'] == operation)
        or (selected is not None and selected['http_status'] is not None
            and row['operation_id'] == operation))
    for engagement, op, lease_id in subjects:
        rows = {}
        for row in evidence:
            if row['operation_id'] != op and row['lease_id'] != lease_id:
                continue
            kind = row.get('kind', 'lease')
            if (kind in rows or row['operation_id'] != op or row['lease_id'] != lease_id
                    or row['engagement_id'] != engagement):
                _copy_fail('identity')
            rows[kind] = row
        linked = {k: v for k, v in rows.items() if v['schema_version'] == 's43-event-v1'}
        rows.update(custody.get(op, {}))
        _copy_lookup_chain(events, linked)
        exported = selected if operation == op else None
        if exported is not None:
            exported = _copy_fault_result(context, transactions, rows, exported)
        prefix = _copy_result_history(engagement, rows, exported, events, samples.get(op, []),
                                      context['runtime_lock_sha256'])
        if (reviewed or stop_case) and exported is not None and exported['http_status'] == 200:
            # A historical observation can survive invalidation. A published
            # success cannot cross an authority change within its operation.
            versions = {(r['revision'], r['generation']) for r in linked.values()}
            if 'lease' in rows:
                versions.add((rows['lease']['revision'], rows['lease']['generation']))
            if len(versions) > 1:
                _copy_fail('identity')
            # Engagement-level events carry no operation ID. Only reject
            # transitions visibly inside this operation, never later changes.
            if len(linked) > 1:
                order = [r['sequence'] for r in linked.values()]
                first, last = min(order), max(order)
                if any(r['engagement_id'] == engagement and first < r['sequence'] < last
                       and r['kind'] in ('engagement_revoked', 'roe_adopted', 'owner_recovered')
                       for r in events):
                    _copy_fail('identity')
        if stop_case and op == operation:
            _copy_check_stops(engagement, rows, linked, events, prefix)
            if context['parent_id'] == 'S4-K03':
                _copy_check_versions(engagement, authority, linked, rows.get('lease'), prefix)
                if 'lease' in rows:
                    _copy_review_policy(rows['lease'], authority, window_only=True)
        if 'lease' in rows:
            _copy_lookup_bindings(rows['lease'], linked, events)
        if interrupted and op == operation:
            _copy_interrupted_owner(context['parent_id'], engagement, lease_id, rows, events)


def _copy_check_trust(records: list[dict], authority: list[dict]) -> None:
    """Compare public pins claimed for the same lock. No claim proves a handshake."""
    ca_by_lock = {}
    leaf_by_lock = {}
    by_revision = {}
    by_action = {}
    verified = {}

    def bind_revision(engagement, revision, pins):
        # A revision is immutable even if its policy row is absent.
        if by_revision.setdefault((engagement, revision), pins) != pins:
            _copy_fail('identity')

    def bind(row, data):
        lock = row['runtime_lock_sha256']
        ca = data['trust_sha256']
        if ca_by_lock.setdefault(lock, ca) != ca:
            _copy_fail('identity')
        # An operation alone does not select an action or review.
        action = row['engagement_id'], row['operation_id'], row['action_sha256']
        pins = lock, ca
        if by_action.setdefault(action, pins) != pins:
            _copy_fail('identity')
        if 'revision' in data:
            bind_revision(row['engagement_id'], data['revision'], pins)
        return pins

    for row in records:
        if row['kind'] not in ('action_prepared', 'tls_verified'):
            continue
        data = row['payload']
        pins = bind(row, data)
        if row['kind'] == 'tls_verified':
            lock = row['runtime_lock_sha256']
            leaf = data['peer_certificate_sha256']
            if leaf_by_lock.setdefault(lock, leaf) != leaf:
                _copy_fail('identity')
            verified[row['engagement_id'], row['operation_id'], row['lease_id']] = pins

    for row in authority:
        engagement = row['engagement_id']
        if row['schema_version'] == 's43-lease-v1':
            bind(row, row)
        elif row.get('kind') in ('lease_prepared', 'allowance_reserved',
                                 'credential_released', 'exchange_observed'):
            # A verified observation omits revision. Only original work on
            # this exact subject can supply it, never later cleanup events.
            pins = verified.get((engagement, row['operation_id'], row['lease_id']))
            if pins is not None:
                bind_revision(engagement, row['revision'], pins)

    for row in authority:
        if row['schema_version'] == 's43-roe-v1':
            pins = by_revision.get((row['engagement_id'], row['revision']))
            if pins is not None and pins != (row['runtime_lock_sha256'], row['trust_sha256']):
                _copy_fail('identity')


def _copy_review_policy(lease: dict, authority: list[dict], *, window_only: bool = False) -> None:
    """Compare only the visible policy for this lease. Missing rows prove nothing."""
    for row in authority:
        if row['engagement_id'] != lease['engagement_id']:
            continue
        if not window_only and row['schema_version'] == 's43-lease-v1' and row is not lease:
            # References are unique for the store lifetime. Review claims
            # belong to the original owner/session, including spent claims.
            claim = ('store_owner_id', 'session_id', 'approval_id')
            if (row['credential_reference'] == lease['credential_reference']
                    or all(row[k] == lease[k] for k in claim)):
                _copy_fail('identity')
        if row['schema_version'] != 's43-roe-v1' or row['revision'] != lease['revision']:
            continue
        # Both records already have canonical timestamps and positive intervals.
        if (lease['prepared_utc'] < row['not_before_utc']
                or lease['expires_utc'] > row['expires_utc']
                or hashlib.sha256(codec._canonical(row)).hexdigest() != lease['roe_sha256']):
            _copy_fail('identity')
        if not window_only and (row['excluded_operations']
                or lease['fixture_id'] not in row['allowed_fixture_ids']
                or any(row[k] != lease[k] for k in (
                    'operation_profile_sha256', 'runtime_lock_sha256', 'trust_sha256'))):
            _copy_fail('identity')


def _copy_k02_bindings(leases: list[dict], reviews: list[dict]) -> None:
    """Check saved public identities even if approval observations were omitted."""
    references = {}
    approvals = set()
    actions = {}
    for lease in leases:
        engagement = lease['engagement_id']
        reference = engagement, lease['credential_reference']
        approval = engagement, lease['store_owner_id'], lease['session_id'], lease['approval_id']
        if reference in references or approval in approvals:
            _copy_fail('identity')
        subject = engagement, lease['operation_id'], lease['action_sha256']
        references[reference] = subject
        approvals.add(approval)
        actions[subject] = lease

    claims = {}
    for action in reviews:
        if action['kind'] != 'action_prepared':
            continue
        # An operation alone cannot select a tentative action. An opaque
        # reference cannot name another action even if both leases are absent.
        engagement = action['engagement_id']
        payload = action['payload']
        subject = engagement, action['operation_id'], action['action_sha256']
        reference = engagement, payload['credential_reference']
        claim = (action['observer_owner_id'], action['observer_session_id'], action['subject_generation'],
                 action['clock_epoch_id'], action['runtime_lock_sha256'], payload)
        if (references.setdefault(reference, subject) != subject
                or claims.setdefault(subject, claim) != claim):
            _copy_fail('identity')
        lease = actions.get(subject)
        if lease is None:
            continue
        if claim != (lease['store_owner_id'], lease['session_id'], lease['generation'],
                     lease['clock_epoch_id'], lease['runtime_lock_sha256'], {k: lease[k] for k in payload}):
            _copy_fail('identity')
        started = lease['operation_started_ns']
        if started is not None and action['observed_monotonic_ns'] > started:
            _copy_fail('ordering')


def _copy_check_reviews(records: list[dict], authority: list[dict], context: dict,
                        operation_id: str) -> None:
    """Compare visible review claims only. A partial copy cannot authenticate a review."""
    leases = [row for row in authority if row['schema_version'] == 's43-lease-v1']
    bind_selected = context['parent_id'] in ('S4-K01', 'S4-A01')
    check_sources = context['parent_id'] == 'S4-K02'
    if bind_selected or check_sources:
        # Bind the selected lease even when its review is absent. Other
        # operations or unselected approvals may legitimately use another view.
        fields = ('review_view', 'fixture_id', 'runtime_lock_sha256')
        selected = [row for row in leases if row['operation_id'] == operation_id]
        if len(selected) > 1:
            _copy_fail('identity')
        if selected:
            lease = selected[0]
            if bind_selected and any(lease[k] != context[k] for k in fields):
                _copy_fail('identity')
            _copy_review_policy(lease, authority)
    reviews = [row for row in records if row['kind'] in ('action_prepared', 'approval_recorded')]
    if check_sources:
        _copy_k02_bindings(leases, reviews)
    if not reviews:
        return
    by_reference = {row['reference_id']: row for row in records}
    if len(by_reference) != len(records):
        _copy_fail('identity')
    fields = ('engagement_id', 'operation_id', 'subject_owner_id', 'subject_generation',
              'observer_owner_id', 'observer_session_id', 'clock_epoch_id',
              'runtime_lock_sha256', 'action_sha256')
    subjects = {}
    selected_approvals = set()
    selected_actions = set()
    for review in reviews:
        if review['subject_owner_id'] != review['observer_owner_id']:
            _copy_fail('identity')
        if review['kind'] != 'approval_recorded':
            continue
        payload = review['payload']
        action_id = payload['action_reference_id']
        # Repeated reviews in the same session must describe one subject
        # even if the referenced action is absent from this partial export.
        key = review['observer_owner_id'], review['observer_session_id'], action_id
        subject = tuple(review[field] for field in fields)
        if subjects.setdefault(key, subject) != subject:
            _copy_fail('identity')
        action = by_reference.get(action_id)
        if action is not None:
            if (action['kind'] != 'action_prepared'
                    or tuple(action[field] for field in fields) != subject):
                _copy_fail('identity')
            if action['observed_monotonic_ns'] > review['observed_monotonic_ns']:
                _copy_fail('ordering')

        # A lease stores the approval ID, not the observation reference. Other
        # reviews of the same operation need not have been selected.
        approval_id = payload['approval_id']
        matches = [row for row in leases if row['approval_id'] == approval_id]
        if not matches:
            continue
        # A prior owner can have an independent registry. An exported
        # approval with a claimed lease still needs exactly one matching
        # session. A foreign session is never treated as an omitted review.
        scope = ()
        if bind_selected or check_sources:
            scope = (review['engagement_id'], review['observer_owner_id'], review['observer_session_id'])
            scoped = [row for row in matches if (
                row['engagement_id'], row['store_owner_id'], row['session_id']) == scope]
            if check_sources and not scoped and not any(
                    row['engagement_id'] == review['engagement_id']
                    and row['operation_id'] == review['operation_id'] for row in matches):
                # An independent session can reuse this approval number for
                # a different operation whose lease is absent from the copy.
                continue
            matches = scoped
        if (len(matches) != 1 or (scope, approval_id) in selected_approvals
                or (scope, action_id) in selected_actions):
            _copy_fail('identity')
        selected_approvals.add((scope, approval_id))
        selected_actions.add((scope, action_id))
        lease = matches[0]
        if (any(review[key] != lease[key] for key in (
                'engagement_id', 'operation_id', 'action_sha256', 'runtime_lock_sha256',
                'clock_epoch_id'))
                or review['subject_owner_id'] != lease['store_owner_id']
                or review['observer_session_id'] != lease['session_id']
                or review['subject_generation'] != lease['generation']
                or payload['review_view'] != lease['review_view']):
            _copy_fail('identity')
        if action is not None and any(
                lease[key] != value for key, value in action['payload'].items()):
            _copy_fail('identity')
        started = lease['operation_started_ns']
        if started is not None and review['observed_monotonic_ns'] > started:
            _copy_fail('ordering')


# Only compare claims visible in this bounded export. A witness cannot
# authenticate a writer, prove a SQL hook ran, or resolve a lost acknowledgement.
_WITNESS_METHODS = {
    'roe_adopted': 'adopt_roe',
    'lease_prepared': 'prepare_lease',
    'allowance_reserved': 'reserve',
    'credential_released': 'release',
    'exchange_observed': 'observe_exchange',
    'result_observed': 'observe_result',
    'result_recorded': 'close_lease',
    'lease_closed': 'close_lease',
    'cancellation_requested': 'cancel_lease',
    'engagement_revoked': 'revoke_engagement',
    'owner_recovered': 'recover_owner',
}
_TERMINAL_BARRIERS = ('after_commit_before_ack', 'refused', 'unknown_commit')


def _copy_recovery_schedule(rows: list[dict]) -> None:
    # AUTH01–04 share this allocation. Missing stages are not filled in.
    if len(rows) > 4:
        _copy_fail('budget')
    stages = ('call_entered', 'before_begin', 'before_commit')
    last_ordinal, last_stage = 0, -1
    for row in sorted(rows, key=lambda r: r['ordinal']):
        barrier = row['barrier']
        if barrier in _TERMINAL_BARRIERS:
            stage = 3
        elif barrier in stages:
            stage = stages.index(barrier)
        else:
            _copy_fail('ordering')
        if row['ordinal'] <= last_ordinal or stage <= last_stage:
            _copy_fail('ordering')
        last_ordinal, last_stage = row['ordinal'], stage


def _copy_commit_endpoint(result: dict, method: str, events: list[dict], subjects: set) -> None:
    # Committed scope follows the method's audit kind even if its rows
    # were omitted. Two null subject fields do not locate an engagement.
    management = method in ('adopt_roe', 'revoke_engagement', 'recover_owner')
    operation, lease = result['operation_id'], result['lease_id']
    if management != (operation is None):
        _copy_fail('identity')
    if management:
        return
    # Either key uniquely identifies the pair, even across distinct calls.
    if any((op == operation) != (key == lease) for op, key in subjects):
        _copy_fail('identity')
    subjects.add((operation, lease))
    for event in events:
        if (event['operation_id'] == operation and event['sequence'] == result['last_event_sequence']
                and event['transaction_id'] != result['transaction_id']):
            _copy_fail('identity')


def _copy_closure_links(authority: list[dict]) -> dict:
    """Index explicit closing and completion links, even in partial exports."""
    links = {}
    owners = {}
    for row in authority:
        kind = row.get('kind')
        if row['schema_version'] == 's43-lease-v1':
            if row['closure_event_id'] is None:
                continue
            fields = {'lease_closed': row['closure_event_id'],
                      'result_recorded': row['completion_event_id']}
        elif kind == 'lease_closed':
            fields = {kind: row['event_id'], 'result_recorded': row['details']['completion_event_id']}
        elif kind == 'result_recorded':
            fields = {kind: row['event_id'], 'result_observed': row['details']['observation_event_id']}
        else:
            continue
        subject = row['operation_id'], row['lease_id']
        binding = links.setdefault(subject, {})
        for role, value in fields.items():
            if binding.setdefault(role, value) != value:
                _copy_fail('identity')
            if value is not None and owners.setdefault(value, (subject, role)) != (subject, role):
                _copy_fail('identity')
        if kind is not None:
            transaction = row['transaction_id']
            if binding.setdefault('transaction_id', transaction) != transaction:
                _copy_fail('ordering')
    return links


def _copy_link_commit(links: dict, method: str, receipt: dict | None,
                      claimed: set, transactions: set) -> None:
    # A missing closing event has an unknown ID only when neither its
    # own row nor the closed lease supplies one. The earlier observation
    # belongs to a separate transaction, never to that empty slot.
    subject = None if receipt is None else (receipt['operation_id'], receipt['lease_id'])
    match = None
    for key, binding in links.items():
        if binding.get('result_observed') in claimed:
            if method != 'observe_result' or (subject is not None and key != subject):
                _copy_fail('identity')
        known = {binding.get('lease_closed'), binding.get('result_recorded')} - {None}
        transaction = binding.get('transaction_id')
        if not (known & claimed or transaction in transactions
                or (method == 'close_lease' and key == subject)):
            continue
        if method != 'close_lease' or match is not None or (subject is not None and key != subject):
            _copy_fail('identity')
        if len(claimed - known) > int('lease_closed' not in binding):
            _copy_fail('identity')
        match = known
        if transaction is not None:
            transactions.add(transaction)
    if match is not None:
        claimed.update(match)


def _copy_witness_call(rows: list[dict], events: list[dict], links: dict,
                       subjects: set, *, references: dict | None) -> tuple[str | None, int | None, set]:
    """Return visible transaction, confirmed final sequence and bound event IDs."""
    method = rows[0]['method']
    terminal = None
    result = None
    ids = set()
    claimed = set()
    for row in rows:
        if row['method'] != method:
            _copy_fail('identity')
        if row['barrier'] in _TERMINAL_BARRIERS:
            if terminal is not None:
                _copy_fail('ordering')
            terminal = row['barrier']
        claim = row['transaction_result']
        if claim is not None:
            if result is not None and result != claim:
                _copy_fail('identity')
            result = claim
        ids.update(row['event_ids'])
        if (row['barrier'] == 'after_commit_before_ack'
                or (claim is not None and claim['status'] == 'committed')):
            claimed.update(row['event_ids'])

    # IDs can be preallocated. Only a visible event or explicit receipt
    # identifies a transaction. Unknown commit does not imply rollback.
    transactions = {e['transaction_id'] for e in events if e['event_id'] in ids}
    status = result['status'] if result is not None else None
    last = None
    if status == 'committed':
        _copy_commit_endpoint(result, method, events, subjects)
        transactions.add(result['transaction_id'])
        last = result['last_event_sequence']
    if references is not None:
        if status == 'committed' and method in ('release', 'observe_result'):
            key = method, result['operation_id'], result['lease_id']
            known = {i for i, subject in references.items() if subject == key}
            if known:
                if len(known) != 1 or (ids and ids != known):
                    _copy_fail('identity')
                ids.update(known)
                claimed.update(known)
                for event in events:
                    if event['sequence'] == last and event['event_id'] not in known:
                        _copy_fail('identity')
                    if event['event_id'] in known and event['transaction_id'] != result['transaction_id']:
                        _copy_fail('identity')
                    # Both references name an earlier, separate transaction.
                    if (event['details'].get('release_event_id') in known
                            or event['details'].get('observation_event_id') in known):
                        if event['sequence'] <= last:
                            _copy_fail('ordering')
        # A persisted event or an explicit closure link binds the whole call.
        # Check even preallocated IDs against that single transaction. Purely
        # tentative failures without a durable link claim no committed slot.
        bound = {references[i] for i in ids if i in references}
        if status == 'committed' and bound and bound != {
                (method, result['operation_id'], result['lease_id'])}:
            _copy_fail('identity')
        if transactions or bound:
            if (terminal == 'refused' or status in ('refused', 'unavailable')
                    or len(bound) > 1 or any(key[0] != method for key in bound)
                    or len(ids) > (2 if method == 'close_lease' else 1)):
                _copy_fail('identity')
            claimed.update(ids)
    _copy_link_commit(links, method, result if status == 'committed' else None, claimed, transactions)
    if terminal == 'refused' or status in ('refused', 'unavailable'):
        if transactions or terminal == 'after_commit_before_ack':
            _copy_fail('identity')
    if not transactions:
        return None, None, claimed
    if len(transactions) != 1:
        _copy_fail('identity')
    transaction = transactions.pop()
    linked = [e for e in events if e['transaction_id'] == transaction]
    if not linked:
        return transaction, last, claimed
    kinds = {e['kind']: e for e in linked}
    if len(kinds) != len(linked) or any(_WITNESS_METHODS[k] != method for k in kinds):
        _copy_fail('identity')
    _copy_lookup_chain(events, kinds)
    if method != 'close_lease':
        known = {e['event_id'] for e in linked}
        if claimed - known:
            _copy_fail('identity')
        claimed.update(known)
    if last is not None:
        for event in linked:
            if any(event[k] != result[k] for k in ('operation_id', 'lease_id')):
                _copy_fail('identity')
            # A completed closure records its result immediately before
            # lease_closed. Partial exports may contain either half alone.
            offset = 1 if event['kind'] == 'result_recorded' else 0
            if event['sequence'] + offset != last:
                _copy_fail('ordering')
    return transaction, last, claimed


def _copy_possible_guard(rows: list[dict]) -> bool:
    """Can these visible rows fit the single restricted pre-BEGIN refusal?"""
    for row in rows:
        result = row['transaction_result']
        if row['event_ids']:
            return False
        if row['barrier'] == 'call_entered':
            if result is not None:
                return False
        elif row['barrier'] == 'refused':
            if result is None or (result['status'], result['reason']) != ('refused', 'scope_refused'):
                return False
        else:
            return False
    return True


def _copy_fault_references(authority: list[dict], links: dict) -> dict:
    """Recover method bindings from durable public references even when event rows are absent."""
    references = {}
    for subject, binding in links.items():
        for kind in ('lease_closed', 'result_recorded', 'result_observed'):
            value = binding.get(kind)
            if value is not None:
                references[value] = _WITNESS_METHODS[kind], *subject
    for row in authority:
        if row['schema_version'] == 's43-lease-v1':
            release = row['release_event_id']
        elif row.get('kind') == 'exchange_observed':
            release = row['details']['release_event_id']
        else:
            continue
        key = 'release', row['operation_id'], row['lease_id']
        if release is not None and references.setdefault(release, key) != key:
            _copy_fail('identity')
    return references


def _copy_fault_schedule(rows: list[dict]) -> None:
    """Compare reached SQL boundaries for one writer/call, allowing omitted stages."""
    stages = ('call_entered', 'before_begin', 'after_begin', 'before_event_insert', 'before_commit')
    terminals = {'after_commit_before_ack': ('committed',), 'unknown_commit': ('uncertain',),
                 'refused': ('refused', 'unavailable')}
    insertions = 0
    last_ordinal, last_stage = 0, -1
    for row in sorted(rows, key=lambda r: r['ordinal']):
        barrier = row['barrier']
        stage = len(stages) if barrier in terminals else stages.index(barrier)
        if row['ordinal'] <= last_ordinal or stage < last_stage:
            _copy_fail('ordering')
        if barrier == 'before_event_insert':
            # Only a completed close can insert both result_recorded and lease_closed.
            insertions += 1
            if insertions > (2 if row['method'] == 'close_lease' else 1):
                _copy_fail('ordering')
        elif stage == last_stage:
            _copy_fail('ordering')
        result = row['transaction_result']
        if result is not None and result['status'] not in terminals.get(barrier, ()):
            _copy_fail('identity')
        last_ordinal, last_stage = row['ordinal'], stage


def _copy_check_witnesses(records: list[dict], authority: list[dict], parent: str) -> None:
    contenders = parent == 'S43-AUTH01'
    recovery = contenders or parent in ('S43-AUTH02', 'S43-AUTH03', 'S43-AUTH04')
    calls = {}
    seen = set()
    lookups = 0
    for row in records:
        if row['schema_version'] == 's43-lookup-observed-v1':
            lookups += 1
            continue
        if row['schema_version'] != 's43-transaction-witness-v1':
            continue
        if row['record_id'] in seen:
            _copy_fail('identity')
        seen.add(row['record_id'])
        calls.setdefault((row['writer_id'], row['call_id']), []).append(row)
    if recovery and (len(records) > (51 if contenders else 50) or lookups > 2 or len(calls) > 12
                     or sum(rows[0]['method'] == 'close_lease' for rows in calls.values()) > 2):
        _copy_fail('budget')
    if contenders:
        # An omitted call cannot finance a different method, even in a failed prefix.
        remaining = {'adopt_roe': 1, 'prepare_lease': 2, 'reserve': 3, 'release': 1,
                     'observe_exchange': 1, 'observe_result': 1, 'close_lease': 2,
                     'recover_owner': 1}
        for rows in calls.values():
            method = rows[0]['method']
            if not remaining.get(method):
                _copy_fail('budget')
            remaining[method] -= 1
        # Two original calls can reach SQL. The third allocation can only
        # contain a restricted guard, regardless of export order or omissions.
        if sum(rows[0]['method'] == 'reserve' and not _copy_possible_guard(rows)
               for rows in calls.values()) > 2:
            _copy_fail('budget')

    events = [e for e in authority if e['schema_version'] == 's43-event-v1']
    if not calls:
        return
    links = _copy_closure_links(authority)
    subjects = {(row['operation_id'], row['lease_id']) for row in authority if row.get('lease_id')}
    transactions = set()
    committed_calls = set()
    final_sequences = set()
    bound_events = set()
    references = None
    if parent in ('S43-AUTH05', 'S43-AUTH06', 'S43-AUTH07', 'S43-AUTH08', 'S43-AUTH09'):
        references = _copy_fault_references(authority, links)
    for (_, call_id), rows in calls.items():
        if recovery:
            _copy_recovery_schedule(rows)
        elif references is not None:
            _copy_fault_schedule(rows)
        transaction, last, claimed = _copy_witness_call(
            rows, events, links, subjects, references=references)
        if claimed & bound_events:
            _copy_fail('identity')
        bound_events.update(claimed)
        if transaction is not None:
            if transaction in transactions:
                _copy_fail('identity')
            transactions.add(transaction)
        if last is not None or any(row['barrier'] == 'after_commit_before_ack' for row in rows):
            if call_id in committed_calls:
                _copy_fail('identity')
            committed_calls.add(call_id)
        if last is not None:
            if last in final_sequences:
                _copy_fail('ordering')
            final_sequences.add(last)


def _copy_check_allowance(records: list[dict], authority: list[dict], context: dict) -> None:
    """Reject contradictions in a retained snapshot. Missing rows prove nothing."""
    snapshots = [r for r in records if r['schema_version'] == 's43-allowance-observed-v1']
    if not snapshots:
        return
    if context['parent_id'] != 'S43-AUTH01':
        _copy_fail('identity')
    if len(snapshots) != 1:
        _copy_fail('budget')
    snapshot = snapshots[0]
    if (snapshot['runtime_lock_sha256'] != context['runtime_lock_sha256']
            or sum(r['record_id'] == snapshot['record_id'] for r in records) != 1):
        _copy_fail('identity')
    vector = dict(contract.EVENT_BUDGET_VECTOR)
    budgets = snapshot['budgets']
    if (snapshot['reservation_count'] != 1 or snapshot['next_reservation_fits']
            or budgets['actions'] != 1 or any(budgets[k] < unit for k, unit in vector.items())):
        _copy_fail('budget')
    fresh = snapshot['owner_id'], snapshot['session_id']
    for row in records:
        if row['schema_version'] == 's43-lookup-observed-v1' and (
                row['owner_id'] == fresh[0] or row['session_id'] == fresh[1]):
            if ((row['owner_id'], row['session_id']) != fresh
                    or row['clock_epoch_id'] != snapshot['clock_epoch_id']):
                _copy_fail('identity')

    _copy_allowance_history(authority, records, snapshot, fresh)


def _copy_allowance_commits(records: list[dict], events: list[dict], head: int) -> tuple:
    """Merge explicit receipts with visible events without treating a proposal as a commit."""
    by_sequence = {e['sequence']: e for e in events}
    charges = {e['transaction_id'] for e in events if e['kind'] == 'allowance_reserved'}
    subjects = set()
    winners = set()
    losers = set()
    for row in records:
        result = row.get('transaction_result')
        if not result or result['status'] != 'committed':
            continue
        method = row['method']
        last = result['last_event_sequence']
        transaction = result['transaction_id']
        if last in by_sequence and by_sequence[last]['transaction_id'] != transaction:
            _copy_fail('identity')
        if last > head or (last == head - 1) != (method == 'recover_owner'):
            _copy_fail('ordering')
        # The final three committed events are winner closure, recovery and loser closure.
        if (last in (head - 2, head)) != (method == 'close_lease'):
            _copy_fail('ordering')
        if method == 'reserve':
            charges.add(transaction)
            if len(charges) > 1:
                _copy_fail('budget')
        if result['lease_id'] is not None:
            subject = result['operation_id'], result['lease_id']
            subjects.add(subject)
            if last == head:
                losers.add(subject)
            elif method != 'prepare_lease':
                winners.add(subject)
    return subjects, winners, losers


def _copy_allowance_history(authority: list[dict], records: list[dict],
                            snapshot: dict, fresh: tuple) -> None:
    """Bind the head and retained charge to the two distinct original actions."""
    for row in authority:
        if any(row[key] != snapshot[key] for key in (
                'engagement_id', 'revision', 'generation', 'runtime_lock_sha256') if key in row):
            _copy_fail('identity')
    events = [r for r in authority if r['schema_version'] == 's43-event-v1']
    _copy_lookup_chain(events, {r['sequence']: r for r in events})
    head = snapshot['last_event_sequence']
    subjects, winners, losers = _copy_allowance_commits(records, events, head)
    original = set()
    recovered = reserved = loser = None
    for event in events:
        kind, details = event['kind'], event['details']
        actor = event['actor_owner_id'], event['actor_session_id']
        if kind == 'owner_recovered':
            if recovered is not None or actor != fresh or details['previous_owner_id'] == fresh[0]:
                _copy_fail('identity')
            recovered = event
        elif kind == 'lease_closed' and details['close_kind'] == 'unadmitted':
            if loser is not None or actor != fresh or event['sequence'] != head:
                _copy_fail('identity')
            loser = event
        else:
            original.add(actor)
            if (event['sequence'] == head - 1
                    or ((event['sequence'] == head - 2) != (kind == 'lease_closed'))):
                _copy_fail('ordering')
            if kind in ('allowance_reserved', 'credential_released', 'exchange_observed',
                        'result_observed', 'result_recorded', 'lease_closed'):
                winners.add((event['operation_id'], event['lease_id']))
            if kind == 'allowance_reserved':
                if reserved is not None or details['usage_after'] != dict(contract.EVENT_BUDGET_VECTOR):
                    _copy_fail('budget')
                reserved = event
        if event['sequence'] > head:
            _copy_fail('ordering')
        if event['sequence'] == head:
            frame = codec.encode_public_event(event, event['engagement_id'], event['operation_id'],
                                              event['lease_id'], event['event_id'])
            if event is not loser or hashlib.sha256(frame).hexdigest() != snapshot['last_event_sha256']:
                _copy_fail('identity')

    leases = [r for r in authority if r['schema_version'] == 's43-lease-v1']
    policies = [r for r in authority if r['schema_version'] == 's43-roe-v1']
    subjects.update((r['operation_id'], r['lease_id']) for r in authority if r.get('lease_id'))
    if len(subjects) > 2 or len(leases) > 2 or len(policies) > 1:
        _copy_fail('identity')
    if policies and policies[0]['budgets'] != snapshot['budgets']:
        _copy_fail('budget')
    policy_hashes = {row['roe_sha256'] for row in leases}
    policy_hashes.update(e['details']['roe_sha256'] for e in events if e['kind'] == 'roe_adopted')
    if policies:
        policy_hashes.add(hashlib.sha256(codec._canonical(policies[0])).hexdigest())
    unique = ('action_sha256', 'approval_id', 'credential_reference', 'closure_event_id')
    if (len(policy_hashes) > 1 or len({r['broker_id'] for r in leases}) > 1
            or any(len({r[key] for r in leases}) != len(leases) for key in unique)):
        _copy_fail('identity')
    if loser:
        losers.add((loser['operation_id'], loser['lease_id']))
    for lease in leases:
        original.add((lease['store_owner_id'], lease['session_id']))
        if lease['state'] != 'closed':
            _copy_fail('identity')
        subject = lease['operation_id'], lease['lease_id']
        if lease['reservation_id'] is None:
            losers.add(subject)
            if (lease['close_kind'] != 'unadmitted' or not lease['cancel_requested']
                    or (loser and lease['closure_event_id'] != loser['event_id'])):
                _copy_fail('identity')
        else:
            winners.add(subject)
            if (lease['clock_epoch_id'] == snapshot['clock_epoch_id']
                    and lease['operation_started_ns'] > snapshot['observed_monotonic_ns']):
                _copy_fail('ordering')
        linked = {e['kind']: e for e in events if (e['operation_id'], e['lease_id']) == subject}
        _copy_lookup_bindings(lease, linked, events)
    if (len(original) > 1 or any(owner == fresh[0] or session == fresh[1]
            or (recovered and owner != recovered['details']['previous_owner_id'])
            for owner, session in original)):
        _copy_fail('identity')
    if recovered and recovered['sequence'] != head - 1:
        _copy_fail('ordering')
    if len(winners) > 1 or len(losers) > 1 or winners & losers:
        _copy_fail('identity')



def _copy_check_lookups(records: list[dict], context: dict,
                        authority: list[dict], selected: dict) -> None:
    """Check lookup IDs across retained operations and sessions in this copy."""
    seen = set()
    recovery_reader = None
    for row in records:
        # Positional decoding already validated each schema against the caller's plan.
        if row['schema_version'] != 's43-lookup-observed-v1':
            continue
        if (row['record_id'] in seen
                or row['runtime_lock_sha256'] != context['runtime_lock_sha256']):
            _copy_fail('identity')
        seen.add(row['record_id'])
        if row['status'] == 'closed':
            _copy_closed_lookup(row, authority, selected, context)
            if (context['parent_id'] == 'S43-AUTH04' and row['operation_id'] == selected['operation_id']
                    and row['completion_event_id'] is not None):
                # Repeated observations may differ in record ID and time, but
                # the selected recovery has one broker even in a partial copy.
                reader = (row['owner_id'], row['session_id'], row['issuer_instance_id'], row['clock_epoch_id'])
                if recovery_reader is not None and reader != recovery_reader:
                    _copy_fail('identity')
                recovery_reader = reader


def _copy_cleanup_events(observations: list[dict], events: list[dict]) -> None:
    """A cleanup reference has a single scope and consumer, even if its row is absent."""
    by_id = {row['reference_id']: row for row in observations}
    action_ids = {row['payload']['action_reference_id'] for row in observations
                  if row['kind'] == 'approval_recorded'}
    consumers = {}
    for event in events:
        details = event['details']
        if 'cleanup_observation_id' not in details:
            continue
        reference = details['cleanup_observation_id']
        previous = details.get('previous_owner_id')
        if previous == event['actor_owner_id']:
            _copy_fail('identity')
        scope = 'owner_graph' if previous is not None else 'operation_graph'
        subject = (event['engagement_id'], event['operation_id'], event['lease_id'],
                   event['actor_owner_id'], event['actor_session_id'])
        consumer = subject + (scope, previous)
        if reference in action_ids or consumers.setdefault(reference, consumer) != consumer:
            _copy_fail('identity')
        target = by_id.get(reference)
        if target is None:
            continue
        if (target['kind'] != 'graph_closed' or target['payload']['scope'] != scope
                or (previous is not None and previous != target['subject_owner_id'])
                or (details.get('close_kind') == 'completed'
                    and target['subject_owner_id'] != target['observer_owner_id'])
                or subject != (target['engagement_id'], target['operation_id'], target['lease_id'],
                               target['observer_owner_id'], target['observer_session_id'])):
            _copy_fail('identity')


def _copy_cleanup_graph(records: list[dict], lease: dict | None, originals: list[dict],
                        closed: dict | None, context: dict) -> None:
    """Keep the original graph, its closure and any later consumer distinct."""
    anchors = {(row['subject_owner_id'], row['operation_id'], row['issuer_instance_id'],
                row['clock_epoch_id'], row['runtime_lock_sha256']) for row in records}
    if len(anchors) != 1:
        _copy_fail('identity')
    owner, operation, _, epoch, runtime = anchors.pop()
    if runtime != context['runtime_lock_sha256']:
        _copy_fail('identity')
    original_sessions = set()
    subjects = set()
    closure_time = min(row['observed_monotonic_ns'] for row in records)
    if lease is not None:
        if (owner, epoch, runtime) != (
                lease['store_owner_id'], lease['clock_epoch_id'], lease['runtime_lock_sha256']):
            _copy_fail('identity')
        subjects.add((lease['engagement_id'], lease['lease_id'], lease['generation'], lease['action_sha256']))
        original_sessions.add(lease['session_id'])
    for row in originals:
        if row['clock_epoch_id'] != epoch or row['runtime_lock_sha256'] != runtime:
            _copy_fail('identity')
        if row['schema_version'] == 's43-progress-v1':
            if row['owner_id'] != owner:
                _copy_fail('identity')
            original_sessions.add(row['session_id'])
        else:
            if row['subject_owner_id'] != owner:
                _copy_fail('identity')
            original_sessions.add(row['observer_session_id'])
            if row['schema_version'] == 's43-physical-receipt-v1':
                # Worker receipts carry a graph, but no lease or action fields.
                if row['observed_monotonic_ns'] > closure_time:
                    _copy_fail('ordering')
                continue
            subjects.add((row['engagement_id'], row['lease_id'],
                          row['subject_generation'], row['action_sha256']))

    receipts = {row['kind']: row for row in records if row['kind'] != 'graph_closed'}
    closure = receipts.get('graph_closure')
    binding = receipts.get('recovery_closure_binding')
    if closure is not None:
        original_sessions.add(closure['observer_session_id'])
        if closure['payload']['graph_manifest_sha256'] != context['graph_manifest_sha256']:
            _copy_fail('identity')
    recovery = context['parent_id'] in ('S43-AUTH01', 'S43-AUTH02', 'S43-AUTH03', 'S43-AUTH04')
    if binding is not None:
        # The recovery response covers even already completed operations.
        # Only a nonclosed operation can get a new authority observation.
        if not recovery or binding['payload']['consumer_owner_id'] == owner:
            _copy_fail('identity')
        if closure is not None:
            if len(binding['payload']['termination_receipt_ids']) != closure['payload']['expected_processes']:
                _copy_fail('identity')
            if binding['observed_monotonic_ns'] < closure['observed_monotonic_ns']:
                _copy_fail('ordering')

    consumers = set()
    if closed is not None:
        if closed['actor_owner_id'] == owner:
            original_sessions.add(closed['actor_session_id'])
        else:
            consumers.add((closed['actor_owner_id'], closed['actor_session_id']))
    original_times = []
    fresh_times = []
    for row in records:
        if row['kind'] != 'graph_closed':
            continue
        if operation is not None:
            subjects.add((row['engagement_id'], row['lease_id'],
                          row['subject_generation'], row['action_sha256']))
        if row['observer_owner_id'] == owner:
            original_sessions.add(row['observer_session_id'])
            original_times.append(row['observed_monotonic_ns'])
            backing = closure
        else:
            if not recovery or (operation is not None and (
                    context['parent_id'] == 'S43-AUTH04'
                    or (lease is not None and lease['close_kind'] == 'completed')
                    or (closed is not None and closed['actor_owner_id'] == owner))):
                _copy_fail('identity')
            consumers.add((row['observer_owner_id'], row['observer_session_id']))
            fresh_times.append(row['observed_monotonic_ns'])
            backing = binding or closure
        if backing is not None and row['observed_monotonic_ns'] < backing['observed_monotonic_ns']:
            _copy_fail('ordering')
    if binding is not None:
        consumers.add((binding['payload']['consumer_owner_id'], binding['observer_session_id']))
        fresh_times.append(binding['observed_monotonic_ns'])
    if original_times and fresh_times and max(original_times) > min(fresh_times):
        _copy_fail('ordering')
    if (len(subjects) > 1 or len(original_sessions) > 1 or len(consumers) > 1
            or any(session in original_sessions for _, session in consumers)):
        _copy_fail('identity')


def _copy_cleanup_recovery(receipts: list[dict], closures: list[dict],
                           events: list[dict], leases: dict) -> None:
    """A single recovery challenge covers the original owner and its operation subsets."""
    challenges = {
        (row['subject_owner_id'], row['issuer_instance_id'], row['clock_epoch_id'],
         row['observer_session_id'], row['payload']['consumer_owner_id'],
         row['payload']['monitor_session_id'], row['payload']['activation_id'],
         row['payload']['challenge_id'])
        for row in receipts if row['kind'] == 'recovery_closure_binding'}
    if len(challenges) > 1:
        _copy_fail('identity')
    original_sessions = {}
    for row in receipts:
        if row['kind'] == 'graph_closure' and original_sessions.setdefault(
                row['subject_owner_id'], row['observer_session_id']) != row['observer_session_id']:
            _copy_fail('identity')
    recovered = [event for event in events if event['kind'] == 'owner_recovered']
    transitions = {(row['subject_owner_id'], row['observer_owner_id'], row['observer_session_id'])
                   for row in closures if row['subject_owner_id'] != row['observer_owner_id']}
    transitions.update((row['subject_owner_id'], row['payload']['consumer_owner_id'],
                        row['observer_session_id']) for row in receipts
                       if row['kind'] == 'recovery_closure_binding')
    transitions.update((row['details']['previous_owner_id'], row['actor_owner_id'],
                        row['actor_session_id']) for row in recovered)
    for event in events:
        if event['kind'] != 'lease_closed':
            continue
        lease = leases.get(event['operation_id'])
        if lease is None:
            continue
        original = lease['store_owner_id']
        actor = event['actor_owner_id'], event['actor_session_id']
        if actor[0] == original:
            if actor[1] != lease['session_id']:
                _copy_fail('identity')
            continue
        if not lease['cancel_requested'] or actor[1] == lease['session_id']:
            _copy_fail('identity')
        transitions.add((original, *actor))
        for prior in recovered:
            if prior['actor_owner_id'] == actor[0]:
                if prior['actor_session_id'] != actor[1] or prior['engagement_id'] != event['engagement_id']:
                    _copy_fail('identity')
                if prior['sequence'] >= event['sequence']:
                    _copy_fail('ordering')
    if len(transitions) > 1:
        _copy_fail('identity')


def _copy_cleanup_leases(authority: list[dict], observations: list[dict]) -> dict:
    """Resolve partial subjects in both directions, independently of JSONL order."""
    leases = {}
    by_operation = {}
    by_lease = {}
    for row in authority + observations:
        # Engagement policy rows have no operation or lease fields.
        if row.get('lease_id') is None:
            continue
        operation, lease = row['operation_id'], row['lease_id']
        subject = row['engagement_id'], operation, lease
        if (by_operation.setdefault(operation, subject) != subject
                or by_lease.setdefault(lease, subject) != subject):
            _copy_fail('identity')
        if row['schema_version'] == 's43-lease-v1':
            if operation in leases:
                _copy_fail('identity')
            leases[operation] = row
    return leases


def _copy_check_cleanup(observations: list[dict], authority: list[dict], physical: list[dict],
                        progress: list[dict], context: dict) -> None:
    """Join only visible claims. No digest, count or boolean proves physical closure."""
    events = [row for row in authority if row['schema_version'] == 's43-event-v1']
    _copy_cleanup_events(observations, events)
    closures = [row for row in observations if row['kind'] == 'graph_closed']
    receipts = [row for row in physical if row['kind'] in ('graph_closure', 'recovery_closure_binding')]
    leases = _copy_cleanup_leases(authority, observations)
    _copy_cleanup_recovery(receipts, closures, events, leases)
    if not closures and not receipts and not any(
            row['kind'] in ('socket_custody', 'source_custody') for row in physical):
        return
    physical_kinds = {row['receipt_id']: row['kind'] for row in physical}
    if len(physical_kinds) != len(physical):
        _copy_fail('identity')
    if not closures and not receipts:
        return
    graphs = {}
    by_subject = {}
    by_receipt = {}
    by_graph = {}
    # Both ends of a partial link constrain its type and identity. A fresh
    # evaluation may point to an old closure but cannot replace that closure.
    def link(receipt_id, kind, graph):
        key = kind, graph
        if (physical_kinds.setdefault(receipt_id, kind) != kind
                or by_receipt.setdefault(receipt_id, key) != key
                or by_graph.setdefault(key, receipt_id) != receipt_id):
            _copy_fail('identity')

    workers = progress + [row for row in physical if row['operation_id'] is not None
                          and row['kind'] in ('socket_custody', 'source_custody')]
    for sample in workers:
        by_subject[('operation', sample['operation_id'])] = sample['graph_id']
    for row in receipts + closures:
        payload = row['payload']
        operation = row['operation_id']
        graph = payload['graph_id'] if row['kind'] == 'graph_closed' else row['graph_id']
        subject = ('operation', operation) if operation else ('owner', row['subject_owner_id'])
        if by_subject.setdefault(subject, graph) != graph:
            _copy_fail('identity')
        graphs.setdefault(graph, []).append(row)
        if row['kind'] == 'graph_closed':
            direct = row['observer_owner_id'] == row['subject_owner_id']
            link(payload['physical_receipt_id'],
                 'graph_closure' if direct else 'recovery_closure_binding', graph)
        else:
            link(row['receipt_id'], row['kind'], graph)
            if row['kind'] == 'recovery_closure_binding':
                link(payload['graph_closure_receipt_id'], 'graph_closure', graph)
                identities, kind = payload['termination_receipt_ids'], 'monitor_termination'
            else:
                identities, kind = payload['member_process_receipt_ids'], 'process_identity'
            if any(physical_kinds.setdefault(value, kind) != kind for value in identities):
                _copy_fail('identity')

    originals = workers + [row for row in observations if row['kind'] in (
        'tls_verified', 'pre_write_reached', 'result_released')]
    closed = {row['operation_id']: row for row in events if row['kind'] == 'lease_closed'}
    for graph, records in graphs.items():
        operation = records[0]['operation_id']
        if any(row['graph_id'] == graph and row['operation_id'] != operation for row in workers):
            _copy_fail('identity')
        _copy_cleanup_graph(records, leases.get(operation),
                            [row for row in originals if row['operation_id'] == operation],
                            closed.get(operation), context)


def _copy_plan(plan: dict) -> dict | None:
    """Freeze a bounded plan before using any caller keys for lookup."""
    if type(plan) is not dict or len(plan) != len(_PUBLIC_JSONL):
        return None
    records = {}
    for name, rows in tuple(plan.items()):
        if type(name) is not str or len(name) > 18 or name not in _PUBLIC_JSONL:
            return None
        if type(rows) is not tuple or len(rows) > contract.PUBLIC_MANIFEST_MEMBER_LIMITS[name][1]:
            return None
        for row in rows:
            if type(row) is not tuple or len(row) not in (2, 4, 5, 8):
                return None
            if any(value is not None and (type(value) is not str or len(value) > 36)
                   for value in row):
                return None
            if len(row) == 8 and (name != 'transactions.jsonl' or row[0] != 'allowance_observed'):
                return None
        records[name] = rows
    return records if records.keys() == _PUBLIC_JSONL else None


def _copy_validate_inputs(inputs: tuple | None, positions: tuple) -> None:
    """Require the independent public-input pins for every declared binding."""
    if inputs is None and not positions:
        return
    if type(inputs) is not tuple or len(inputs) != 5:
        _copy_fail('unavailable_context')
    mapping, code, runtime, graph, bindings = inputs
    if (type(mapping) is not tuple or len(mapping) != 3
            or any(type(s) is not str or len(s) > cap for s, cap in zip(mapping, (64, 64, 256)))
            or mapping not in contract.CASE_CONTEXT_NATIVE_MAPPINGS
            or type(bindings) is not tuple or len(bindings) != len(positions)):
        _copy_fail('unavailable_context')
    try:
        for digest in (code, runtime, graph):
            codec._event_scalar(digest, 'sha256')
        for pair, claim in zip(positions, bindings):
            if len(pair) != 2 or type(claim) is not tuple or len(claim) != 3:
                _copy_fail('unavailable_context')
            for identifier in pair:
                codec._expected_subject(identifier)
            kind, digest, related = claim
            codec._public_binding_scalar(kind, 'binding_kind')
            codec._event_scalar(digest, 'sha256')
            if type(related) is not tuple or len(related) > contract.PUBLIC_BINDING_MAX_RELATED_IDS:
                _copy_fail('unavailable_context')
            codec._public_binding_related_ids(list(related))
    except codec.ResultCodecError:
        _copy_fail('unavailable_context')


def _copy_read_cap(name: str, limits: dict) -> int:
    """Bound the descriptor probe using the grammar, never a claimed size or count."""
    cap, records = contract.PUBLIC_MANIFEST_MEMBER_LIMITS[name]
    if name == 'context.json':
        cap = min(cap, contract.CASE_CONTEXT_MAX_BYTES)
    elif name in ('authority.jsonl', 'observations.jsonl'):
        # The public JSONL codecs allow 3072 bytes plus LF per record.
        cap = min(cap, records * 3073)
    elif name == 'bindings.jsonl':
        cap = min(cap, records * max(_binding_line_sizes()))  # Already includes LF.
    if name in limits:
        max_records, width = limits[name]
        cap = min(cap, max_records * (width + 1))
    return cap


def _copy_context(frame, entry, case_id, bundle_id, expected_inputs):
    context = codec.decode_case_context_record(frame, case_id, bundle_id)
    if expected_inputs is not None:
        mapping = context['parent_id'], context['variant_id'], context['node_id']
        if (mapping, context['code_manifest_sha256'], context['runtime_lock_sha256'],
                context['graph_manifest_sha256']) != expected_inputs[:4]:
            _copy_fail('identity')
    if (entry['records'] != 1 or entry['bytes'] != len(frame)
            or entry['sha256'] != hashlib.sha256(frame).hexdigest()):
        _copy_fail('custody')
    return context


def _copy_profile_lines(frame: bytes, limits: tuple, planned: int, *, budget_first: bool) -> None:
    max_records, width = limits
    count = frame.count(b'\n')
    # AUTH01 transactions already require a budget check before plan matching.
    if not budget_first and count != planned:
        _copy_fail('schema')
    if count > max_records:
        _copy_fail('budget')
    # Avoid allocating a list of lines from untrusted bytes. A missing final
    # newline within the width is still rejected by the member codec.
    start = 0
    for _ in range(count):
        end = frame.find(b'\n', start, start + width + 1)
        if end < 0:
            _copy_fail('budget')
        start = end + 1
    if len(frame) - start > width:
        _copy_fail('budget')


def _copy_inspect(parent_fd: int, bundle_name: str, expected_case_id: str,
                  expected_bundle_id: str, expected_operation_id: str,
                  expected_jsonl_records: dict[str, tuple], expected_inputs: tuple | None) -> str:
    """Check owned stable files, grammar and local histories, never case semantics."""
    deadline_ns = time.monotonic_ns() + _PUBLIC_READ_NS
    if (type(parent_fd) is not int or not 0 <= parent_fd <= 2147483647
            or type(bundle_name) is not str
            or not 1 <= len(bundle_name) <= 64 or not bundle_name.isascii()
            or not all(ch.isalnum() or ch in '-_' for ch in bundle_name)):
        _copy_fail('unavailable_context')
    plan = _copy_plan(expected_jsonl_records)
    if plan is None:
        _copy_fail('unavailable_context')
    try:
        for subject in (expected_case_id, expected_bundle_id, expected_operation_id):
            codec._expected_subject(subject)
    except codec.ResultCodecError:
        _copy_fail('unavailable_context')
    _copy_validate_inputs(expected_inputs, plan['bindings.jsonl'])
    _copy_check_time(deadline_ns)
    try:
        evidence._directory(parent_fd)
        parent_before = os.fstat(parent_fd)
        root_before = os.stat(bundle_name, dir_fd=parent_fd,
                              follow_symlinks=False)
        if (not stat.S_ISDIR(root_before.st_mode)
                or root_before.st_uid != os.geteuid()
                or stat.S_IMODE(root_before.st_mode) != 0o700):
            _copy_fail('unsafe_path')
        root_fd = os.open(bundle_name, os.O_RDONLY | os.O_DIRECTORY
                          | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    except evidence.ArchiveIntegrityError:
        _copy_fail('unsafe_path')
    except OSError:
        _copy_fail('unsafe_path')
    held: dict[str, tuple[int, os.stat_result, bytes]] = {}
    try:
        evidence._directory(root_fd)
        _copy_same_path(parent_fd, bundle_name, root_fd, root_before)
        _copy_names(root_fd, deadline_ns)
        held['manifest.json'] = _copy_member(
            root_fd, 'manifest.json', contract.PUBLIC_MANIFEST_MAX_BYTES, deadline_ns)
        manifest_frame = held['manifest.json'][2]
        manifest = codec.decode_public_manifest_claims(manifest_frame, expected_bundle_id)
        total_bytes = len(manifest_frame)
        context = None
        limits = {}
        for entry in manifest['members']:
            name = entry['name']
            held[name] = _copy_member(root_fd, name, _copy_read_cap(name, limits), deadline_ns)
            total_bytes += len(held[name][2])
            if total_bytes > contract.PUBLIC_MANIFEST_TOTAL_BYTES_MAX:
                _copy_fail('oversize')
            # The manifest codec fixes context before every profile-limited member.
            if name == 'context.json':
                context = _copy_context(held[name][2], entry, expected_case_id, expected_bundle_id, expected_inputs)
                limits = _recovery_member_limits(context['parent_id'])
        if (context is None or manifest['total_bytes'] != total_bytes - len(manifest_frame)
                or sum(entry['records'] for entry in manifest['members']) > 1530):
            _copy_fail('custody')
        selected = codec.decode_public_result_member(
            manifest_frame, held['result.json'][2], expected_bundle_id,
            expected_operation_id)
        authority = []
        observations = []
        physical = []
        progress = []
        transactions = []
        for name in contract.PUBLIC_MANIFEST_NAMES:
            if name in _PUBLIC_JSONL:
                if name in limits:
                    _copy_profile_lines(
                        held[name][2], limits[name], len(plan[name]),
                        budget_first=name == 'transactions.jsonl' and context['parent_id'] == 'S43-AUTH01')
                records = codec.decode_public_jsonl_member(
                    manifest_frame, held[name][2], expected_bundle_id,
                    name, plan[name])
                if name == 'authority.jsonl':
                    authority = records
                elif name == 'bindings.jsonl' and expected_inputs is not None:
                    # The codec checked each subject and record ID and the exact count.
                    for row, claim in zip(records, expected_inputs[4], strict=True):
                        actual = row['kind'], row['public_manifest_sha256'], tuple(row['related_ids'])
                        if actual != claim:
                            _copy_fail('identity')
                elif name == 'observations.jsonl':
                    observations = records
                elif name == 'physical.jsonl':
                    physical = records
                elif name == 'progress.jsonl':
                    _copy_check_progress(records, context['runtime_lock_sha256'])
                    progress = records
                elif name == 'transactions.jsonl':
                    transactions = records
        _copy_check_reviews(observations, authority, context, expected_operation_id)
        _copy_check_trust(observations, authority)
        _copy_check_witnesses(transactions, authority, context['parent_id'])
        _copy_check_allowance(transactions, authority, context)
        _copy_check_lookups(transactions, context, authority, selected)
        _copy_check_results(observations, authority, transactions, progress, physical, context, selected)
        _copy_check_cleanup(observations, authority, physical, progress, context)
        for name, (opened_fd, original, frame) in held.items():
            _copy_check_time(deadline_ns)
            _copy_same_path(root_fd, name, opened_fd, original)
            if _copy_read_once(opened_fd, len(frame), deadline_ns) != frame:
                _copy_fail('changed_member')
            _copy_same_path(root_fd, name, opened_fd, original)
        _copy_names(root_fd, deadline_ns)
        _copy_same_path(parent_fd, bundle_name, root_fd, root_before)
        if not evidence._same_file(parent_before, os.fstat(parent_fd)):
            _copy_fail('changed_member')
        _copy_check_time(deadline_ns)
    except (evidence.ArchiveIntegrityError, codec.ResultCodecError):
        _copy_fail('schema')
    except OSError:
        _copy_fail('changed_member')
    finally:
        close_failed = False
        for opened_fd, _, _ in held.values():
            try:
                os.close(opened_fd)
            except OSError:
                close_failed = True
        try:
            os.close(root_fd)
        except OSError:
            close_failed = True
        if close_failed:
            _copy_fail('changed_member')
    # Cleanup can consume the remaining budget. Only a successful read
    # reaches this point, so expiration cannot mask an earlier refusal.
    _copy_check_time(deadline_ns)
    return 'structural_consistency'


def inspect_owned_public_copy(parent_fd: int, bundle_name: str,
                              expected_case_id: str, expected_bundle_id: str,
                              expected_operation_id: str,
                              expected_jsonl_records: dict[str, tuple], *,
                              expected_inputs: tuple | None = None) -> str:
    """Check a copy against an independent caller's frozen expectations.

    Supply ((parent, variant, node), code_sha256, runtime_sha256, graph_sha256,
    bindings). Each binding is (kind, public_manifest_sha256, related_ids_tuple)
    at the corresponding (subject_id, record_id) position in the JSONL plan.
    Inputs must come from separately validated public sources. The comparison
    cannot establish their provenance or issue an original reader receipt.
    Without pins only empty binding plans get the legacy structural check.
    """
    try:
        return _copy_inspect(parent_fd, bundle_name, expected_case_id,
                             expected_bundle_id, expected_operation_id,
                             expected_jsonl_records, expected_inputs)
    except _PublicCopyRefusal as error:
        return str(error)


def _binding_line_sizes() -> set[int]:
    # Only the kind and number of related UUIDs vary in width. Include LF.
    ids = [f'00000000-0000-4000-8000-{n:012x}' for n in range(contract.PUBLIC_BINDING_MAX_RELATED_IDS)]
    return {
        len(codec._canonical(dict(schema_version='s43-public-binding-v1', kind=kind,
                                  subject_id=ids[0], record_id=ids[0], public_manifest_sha256='0' * 64,
                                  related_ids=ids[:count]))) + 1
        for kind in contract.PUBLIC_BINDING_KINDS for count in range(len(ids) + 1)
    }


def _reader_payload_bounds() -> tuple:
    # An operation UUID always occupies the same canonical width. This sizes
    # the closed grammar only and supplies no outcome or operation identity.
    result_sizes = {
        len(codec._canonical(dict(schema_version='1', operation_id='00000000-0000-4000-8000-000000000000',
                                  outcome=outcome, service_identifier=identifier,
                                  service_status=status, http_status=http)))
        for outcome, identifier, status, http in contract.RESULT_RELATIONS
    }

    def minimum(*variants):
        # Braces and LF, plus each quoted key, colon, at least one byte
        # per value and the intervening commas. No optional fields assumed.
        return min(2 + sum(len(key) + 5 for key in fields) for fields in variants)

    line_minima = {
        'authority.jsonl': minimum(contract.ROE_FIELDS, contract.LEASE_FIELDS, contract.EVENT_FIELDS),
        'bindings.jsonl': minimum(contract.PUBLIC_BINDING_FIELDS),
        'observations.jsonl': minimum(contract.OBSERVATION_FIELDS),
        'physical.jsonl': minimum(
            contract.CUSTODY_RECEIPT_FIELDS, contract.DESCRIPTOR_RECEIPT_FIELDS,
            contract.PROCESS_RECEIPT_FIELDS, contract.TERMINATION_RECEIPT_FIELDS,
            contract.GRAPH_CLOSURE_RECEIPT_FIELDS, contract.RECOVERY_BINDING_FIELDS,
            contract.RECOVERY_LIFECYCLE_FIELDS, contract.RECOVERY_PREPARED_FIELDS,
            contract.RECOVERY_ACTIVATE_FIELDS, contract.RECOVERY_CHALLENGE_FIELDS,
            contract.RECOVERY_RESPONSE_FIELDS, contract.RECOVERY_REFUSED_FIELDS,
            contract.RECOVERY_FIXED_FAILURE_FIELDS),
        'progress.jsonl': minimum(contract.PROGRESS_FIELDS),
        # The seven subject keys alone give a conservative allowance floor.
        'transactions.jsonl': minimum(contract.LOOKUP_OBSERVED_FIELDS, contract.TRANSACTION_WITNESS_FIELDS,
                                      codec._ALLOWANCE_SUBJECTS),
    }
    # Bit zero is the only possible total for zero lines. Keep the table
    # local to this inventory, shared across its 89 manifest comparisons.
    return result_sizes, line_minima, _binding_line_sizes(), [1]


def _binding_total_possible(records: int, size: int, widths: set[int], totals: list[int]) -> bool:
    # The manifest codec bounds records at 64. Bit b in row n means exactly
    # n lines can occupy b bytes. The largest row ends at bit 64 * 708.
    while len(totals) <= records:
        previous = totals[-1]
        reachable = 0
        for width in widths:
            reachable |= previous << width
        totals.append(reachable)
    return bool((totals[records] >> size) & 1)


def _recovery_member_limits(parent: str) -> dict:
    # Selected reservations apply to failed prefixes too. Widths exclude the LF.
    if parent not in ('S43-AUTH01', 'S43-AUTH02', 'S43-AUTH03', 'S43-AUTH04'):
        return {}
    contention = parent == 'S43-AUTH01'
    return {
        'physical.jsonl': (1072 if contention else 1070, 2048),
        'progress.jsonl': (48, 1024),
        'transactions.jsonl': (51 if contention else 50, 2048),
    }


def _reader_pair_matches(expected: tuple, frames: tuple, bounds: tuple, payloads: dict) -> bool:
    mapping, case, bundle, digest, count, python_code, cli_code = expected
    context_frame, manifest_frame, python_frame, cli_frame = frames
    # A null observed identity is never a wildcard for a selected bundle.
    # Check both readers before any digest work on this position.
    for kind, code, raw in (('python', python_code, python_frame), ('cli', cli_code, cli_frame)):
        receipt = codec.decode_reader_receipt_record(raw, bundle)
        if (receipt['status'] != 'valid' or receipt['reader_kind'] != kind
                or receipt['reader_code_sha256'] != code or receipt['manifest_sha256'] != digest
                or receipt['member_count'] != 9 or receipt['record_count'] != count):
            return False
    context = codec.decode_case_context_record(context_frame, case, bundle)
    if (context['parent_id'], context['variant_id'], context['node_id']) != mapping:
        return False
    manifest = codec.decode_public_manifest_claims(manifest_frame, bundle)
    entries = manifest['members']  # The codec validated the eight names in order.
    result_sizes, line_minima, binding_widths, binding_totals = bounds
    # The manifest counts as one record and consumes space in the all-nine
    # budget. Its own bytes are deliberately excluded from total_bytes.
    if (manifest['total_bytes'] + len(manifest_frame) > contract.PUBLIC_MANIFEST_TOTAL_BYTES_MAX
            or 1 + sum(entry['records'] for entry in entries) != count
            or entries[2]['records'] != 1 or entries[2]['bytes'] != len(context_frame)
            or entries[6]['records'] != 1 or entries[6]['bytes'] not in result_sizes):
        return False
    # Nonempty files have disjoint schema versions across member names.
    # All empty JSONL files share the same bytes. Only payload digests are keys.
    empty_digest = hashlib.sha256(b'').hexdigest()
    limits = _recovery_member_limits(context['parent_id'])
    for entry in entries:
        name, size, records = entry['name'], entry['bytes'], entry['records']
        if (size == 0) != (entry['sha256'] == empty_digest):
            return False
        # Every progress row carries the context lock checked by _copy_check_progress.
        lock = context['runtime_lock_sha256'] if size and name == 'progress.jsonl' else None
        claim = size, records, name if size else None, lock
        if payloads.setdefault(entry['sha256'], claim) != claim:
            return False
        if name not in _PUBLIC_JSONL:
            continue
        if not line_minima[name] * records <= size <= 3073 * records:
            return False
        if name in limits:
            # Reject impossible totals. Only the reader can verify each line.
            max_records, width = limits[name]
            if records > max_records or size > records * (width + 1):
                return False
        if name == 'bindings.jsonl' and not _binding_total_possible(records, size, binding_widths, binding_totals):
            return False
        if name == 'progress.jsonl' and records > 48:
            return False
    return (hashlib.sha256(context_frame).hexdigest() == manifest['context_sha256']
            and hashlib.sha256(manifest_frame).hexdigest() == digest)


def reader_inventory_claims_match(expected: tuple, observations: tuple) -> bool:
    """Compare all V02 metadata claims in memory without invoking either reader.

    Independently supplied rows are ((parent, variant, node), case UUID,
    bundle UUID, manifest SHA256, record count, Python SHA256, CLI SHA256).
    Each corresponding observation holds canonical context, manifest, Python
    and CLI bytes. Order is caller-selected. These are local arguments only.

    True means the supplied claims agree. An inspection can be claimed valid
    even when the recorded case failed. Selection, actual payloads and counts,
    immutable custody and reader provenance still require independent proof.
    False never excuses discarding a failed observation.
    No transcript, authority, inspection receipt or acceptance can be recovered.
    """
    if (type(expected) is not tuple or type(observations) is not tuple
            or len(expected) != 89 or len(observations) != 89):
        return False
    remaining = set(contract.CASE_CONTEXT_VALUES['planned_node_id'])
    bundles = set()
    try:
        for row, frames in zip(expected, observations):
            if (type(row) is not tuple or len(row) != 7
                    or type(frames) is not tuple or len(frames) != 4):
                return False
            mapping, case, bundle, digest, count, python_code, cli_code = row
            if (type(mapping) is not tuple or len(mapping) != 3
                    or any(type(s) is not str or len(s) > cap
                           for s, cap in zip(mapping, (64, 64, 256)))
                    or mapping not in contract.CASE_CONTEXT_NATIVE_MAPPINGS
                    or mapping[2] not in remaining
                    or any(type(s) is not str or len(s) != 64 for s in (digest, python_code, cli_code))
                    or type(count) is not int or not 3 <= count <= 1530):
                return False
            # Validate exact UUID types before membership or comparison. Two
            # aliases of the same native observation must never consume two slots.
            codec._expected_subject(case)
            codec._expected_subject(bundle)
            if bundle in bundles:
                return False
            remaining.remove(mapping[2])
            bundles.add(bundle)
        bounds = _reader_payload_bounds()
        payloads = {}  # At most 89 x 8 claims, never shared across inventories.
        return not remaining and all(_reader_pair_matches(row, frames, bounds, payloads)
                                     for row, frames in zip(expected, observations))
    except codec.ResultCodecError:
        return False


def _cli_copy_plan(expected: tuple, subjects: tuple) -> dict | None:
    """Bind an independent caller's bounded plan before opening the copy."""
    if type(expected) is not tuple or len(expected) != 4:
        return None
    try:
        for subject in expected[:3]:
            codec._expected_subject(subject)
    except codec.ResultCodecError:
        return None
    if expected[:3] != subjects:
        return None
    return _copy_plan(expected[3])


def _main(*, expected_copy: tuple | None = None, expected_inputs: tuple | None = None) -> int:
    # A caller must open and pass its private parent FD explicitly. CLI input is
    # never used as a filesystem path, diagnostic or trusted record expectation.
    if (len(sys.argv) != 7 or any(type(arg) is not str for arg in sys.argv[1:])
            or sys.argv[1] != 'public-copy'):
        print('unavailable_context')
        return 1
    raw_fd, bundle_name, case_id, bundle_id, operation_id = sys.argv[2:]
    if not raw_fd.isascii() or not raw_fd.isdecimal() or len(raw_fd) > 10:
        print('unavailable_context')
        return 1
    subjects = case_id, bundle_id, operation_id
    if expected_copy is None:
        # The standalone module has no trusted source of nonempty expectations.
        if expected_inputs is not None:
            print('unavailable_context')
            return 1
        plan = {name: () for name in _PUBLIC_JSONL}
    else:
        plan = _cli_copy_plan(expected_copy, subjects)
        if plan is None:
            print('unavailable_context')
            return 1
    result = inspect_owned_public_copy(int(raw_fd), bundle_name, *subjects, plan,
                                       expected_inputs=expected_inputs)
    print(result)
    return 0 if result == 'structural_consistency' else 1


if __name__ == '__main__':
    raise SystemExit(_main())
