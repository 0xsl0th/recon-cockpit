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
    evidence._directory(anchor.directory_fd)
    evidence._names(anchor.directory_fd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    selection_frame = evidence._read_regular(
        anchor.directory_fd, 'selection.json', contract.K07_ARCHIVE_SELECTION_MAX_BYTES)
    ingress_frame = evidence._read_regular(
        anchor.directory_fd, 'ingress.json', contract.K07_ARCHIVE_INGRESS_MAX_BYTES)
    final_frame = evidence._read_regular(
        anchor.directory_fd, 'final.json', contract.K07_ARCHIVE_FINAL_MAX_BYTES)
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
        contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX)
    if (final['original_physical_member_bytes'] != len(member)
            or final['original_physical_member_sha256'] != hashlib.sha256(member).hexdigest()):
        evidence._fail('custody_conflict')
    evidence._relations(selection, ingress, member)
    evidence._names(anchor.directory_fd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    if candidate_physical_member is None:
        return 'structural_consistency'
    if (type(candidate_physical_member) is not bytes
            or len(candidate_physical_member) > contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX):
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


def _copy_inspect(parent_fd: int, bundle_name: str, expected_case_id: str,
                  expected_bundle_id: str, expected_operation_id: str,
                  expected_jsonl_records: dict[str, tuple]) -> str:
    """Check owned stable files, grammar and local progress, never case semantics."""
    deadline_ns = time.monotonic_ns() + _PUBLIC_READ_NS
    if (type(parent_fd) is not int or not 0 <= parent_fd <= 2147483647
            or type(bundle_name) is not str
            or not 1 <= len(bundle_name) <= 64 or not bundle_name.isascii()
            or not all(ch.isalnum() or ch in '-_' for ch in bundle_name)
            or type(expected_jsonl_records) is not dict
            or expected_jsonl_records.keys() != _PUBLIC_JSONL
            or any(type(value) is not tuple for value in expected_jsonl_records.values())):
        _copy_fail('unavailable_context')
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
        for entry in manifest['members']:
            name = entry['name']
            cap = contract.PUBLIC_MANIFEST_MEMBER_LIMITS[name][0]
            held[name] = _copy_member(root_fd, name, cap, deadline_ns)
            total_bytes += len(held[name][2])
            if total_bytes > contract.PUBLIC_MANIFEST_TOTAL_BYTES_MAX:
                _copy_fail('oversize')
        if (manifest['total_bytes'] != total_bytes - len(manifest_frame)
                or sum(entry['records'] for entry in manifest['members']) > 1530):
            _copy_fail('custody')
        context_frame = held['context.json'][2]
        context = codec.decode_case_context_record(
            context_frame, expected_case_id, expected_bundle_id)
        context_entry = manifest['members'][2]
        if (context_entry['records'] != 1
                or context_entry['bytes'] != len(context_frame)
                or context_entry['sha256'] != hashlib.sha256(context_frame).hexdigest()):
            _copy_fail('custody')
        codec.decode_public_result_member(
            manifest_frame, held['result.json'][2], expected_bundle_id,
            expected_operation_id)
        for name in contract.PUBLIC_MANIFEST_NAMES:
            if name in _PUBLIC_JSONL:
                records = codec.decode_public_jsonl_member(
                    manifest_frame, held[name][2], expected_bundle_id,
                    name, expected_jsonl_records[name])
                if name == 'progress.jsonl':
                    _copy_check_progress(records, context['runtime_lock_sha256'])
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
        return 'structural_consistency'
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


def inspect_owned_public_copy(parent_fd: int, bundle_name: str,
                              expected_case_id: str, expected_bundle_id: str,
                              expected_operation_id: str,
                              expected_jsonl_records: dict[str, tuple]) -> str:
    """Fixed offline file result; never a valid reader receipt or acceptance."""
    try:
        return _copy_inspect(parent_fd, bundle_name, expected_case_id,
                             expected_bundle_id, expected_operation_id,
                             expected_jsonl_records)
    except _PublicCopyRefusal as error:
        return str(error)


def _main() -> int:
    # A caller must open and pass its private parent FD explicitly. CLI input is
    # never used as a filesystem path, diagnostic or trusted record expectation.
    if len(sys.argv) != 7 or sys.argv[1] != 'public-copy':
        print('unavailable_context')
        return 1
    raw_fd, bundle_name, case_id, bundle_id, operation_id = sys.argv[2:]
    if not raw_fd.isascii() or not raw_fd.isdecimal() or len(raw_fd) > 10:
        print('unavailable_context')
        return 1
    result = inspect_owned_public_copy(
        int(raw_fd), bundle_name, case_id, bundle_id, operation_id,
        {name: () for name in _PUBLIC_JSONL})
    print(result)
    return 0 if result == 'structural_consistency' else 1


if __name__ == '__main__':
    raise SystemExit(_main())
