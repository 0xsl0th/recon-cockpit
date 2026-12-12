"""Durable offline K07 owner archive metadata, without producer authentication.

The caller owns a preopened private directory and its physical member under
exclusive owner custody. A same-UID concurrent writer can coherently replace
hash-linked files; a hash-only scan cannot defend against that owner. A future
authenticated runtime must screen and append the original physical rows. This
module cannot create an issuer, prove physical effects, or grant acceptance.
"""

import hashlib
import os
import stat
from dataclasses import dataclass

import recon_cockpit_synthetic.codec as codec
import recon_cockpit_synthetic.contract as contract


class ArchiveIntegrityError(ValueError):
    """Fixed failure code only; never include paths or record values."""


@dataclass(frozen=True)
class OwnerRevisionAck:
    """Serializable successful-return digest retained by the owner externally.

    This value is not an authentication token. A caller reconstructing it from
    the archive after a failed write violates the exclusive-owner precondition.
    """

    archive_id: str
    revision: int
    sha256: str


def _fail(code):
    raise ArchiveIntegrityError(code)


def _ack(ack, revision, archive_id=None):
    if type(ack) is not OwnerRevisionAck or type(ack.revision) is not int or ack.revision != revision:
        _fail('archive_unavailable')
    try:
        codec._expected_subject(ack.archive_id)
        codec._event_scalar(ack.sha256, 'sha256')
    except codec.ResultCodecError:
        _fail('archive_unavailable')
    if archive_id is not None and ack.archive_id != archive_id:
        _fail('identity_conflict')


def _directory(owner_dirfd):
    if not all(hasattr(os, name) for name in ('O_PATH', 'O_NOFOLLOW', 'O_CLOEXEC')):
        _fail('archive_unavailable')
    if type(owner_dirfd) is not int or owner_dirfd < 0:
        _fail('archive_unavailable')
    try:
        info = os.fstat(owner_dirfd)
    except OSError:
        _fail('archive_unavailable')
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        _fail('archive_unavailable')


def _names(owner_dirfd, expected):
    try:
        actual = set(os.listdir(owner_dirfd))
    except OSError:
        _fail('archive_unavailable')
    if actual != set(expected):
        _fail('failed_prefix')


def _regular_info(info, maximum_bytes):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
            and 0 <= info.st_size <= maximum_bytes)


def _same_file(before, after):
    return all(getattr(before, name) == getattr(after, name) for name in (
        'st_dev', 'st_ino', 'st_uid', 'st_mode', 'st_nlink', 'st_size',
        'st_mtime_ns', 'st_ctime_ns',
    ))


def _read_regular(owner_dirfd, name, maximum_bytes, *, sync=False):
    """Screen type with O_PATH before a nonblocking open; read one stable inode."""
    probe = None
    opened = None
    try:
        probe = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                        dir_fd=owner_dirfd)
        before = os.fstat(probe)
        if not _regular_info(before, maximum_bytes):
            _fail('archive_unavailable')
        os.close(probe)
        probe = None
        opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                         | os.O_CLOEXEC, dir_fd=owner_dirfd)
        if not _same_file(before, os.fstat(opened)):
            _fail('archive_unavailable')
        if sync:
            os.fsync(opened)
        chunks = []
        remaining = maximum_bytes + 1
        while remaining:
            block = os.read(opened, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        frame = b''.join(chunks)
        if (len(frame) != before.st_size or len(frame) > maximum_bytes
                or not _same_file(before, os.fstat(opened))):
            _fail('archive_unavailable')
        return frame
    except OSError:
        _fail('archive_unavailable')
    finally:
        for descriptor in (probe, opened):
            if descriptor is not None:
                try:
                    os.close(descriptor)
                except OSError:
                    pass


def _write_once(owner_dirfd, name, frame):
    """One private temp, fsync, no-replace hard link, directory fsyncs."""
    temporary = '.' + name + '.tmp'
    opened = None
    try:
        opened = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=owner_dirfd)
        os.fchmod(opened, 0o600)
        if os.write(opened, frame) != len(frame):
            _fail('failed_prefix')
        os.fsync(opened)
        os.close(opened)
        opened = None
        os.link(temporary, name, src_dir_fd=owner_dirfd,
                dst_dir_fd=owner_dirfd, follow_symlinks=False)
        os.fsync(owner_dirfd)
        os.unlink(temporary, dir_fd=owner_dirfd)
        os.fsync(owner_dirfd)
    except OSError:
        _fail('failed_prefix')
    finally:
        if opened is not None:
            try:
                os.close(opened)
            except OSError:
                pass


def _physical_rows(member):
    if (type(member) is not bytes or not member
            or len(member) > contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX
            or not member.isascii() or b'\r' in member or not member.endswith(b'\n')):
        _fail('archive_unavailable')
    lines = member[:-1].split(b'\n')
    if len(lines) > contract.K07_ARCHIVE_PHYSICAL_ROWS_MAX:
        _fail('archive_unavailable')
    decoders = {
        'socket_custody': codec.decode_custody_receipt_record,
        'source_custody': codec.decode_custody_receipt_record,
        'descriptor_identity': codec.decode_descriptor_receipt_record,
        'process_identity': codec.decode_process_receipt_record,
        'monitor_termination': codec.decode_termination_receipt_record,
        'graph_closure': codec.decode_graph_closure_receipt_record,
        'recovery_closure_binding': codec.decode_recovery_closure_binding_record,
        'recovery_lifecycle': codec.decode_recovery_lifecycle_record,
        'recovery_control_prepared': codec.decode_recovery_prepared_receipt_record,
        'recovery_control_activate': codec.decode_recovery_activate_receipt_record,
        'recovery_control_challenge': codec.decode_recovery_challenge_receipt_record,
        'recovery_control_response': codec.decode_recovery_response_receipt_record,
        'recovery_control_refused': codec.decode_recovery_refused_receipt_record,
        'recovery_control_fixed_failure': codec.decode_recovery_fixed_failure_receipt_record,
        'source_refusal_effects': codec.decode_source_refusal_effects_record,
    }
    found_ids = set()
    records = []
    for line in lines:
        if not line or len(line) > 3072:
            _fail('archive_unavailable')
        try:
            preliminary = codec._parse_k07_frame(line, 3072, 3)
            if type(preliminary) is not dict or codec._canonical(preliminary) != line:
                _fail('archive_unavailable')
            if type(preliminary['kind']) is not str or preliminary['kind'] not in decoders:
                _fail('archive_unavailable')
            expected = tuple(preliminary[field] for field in (
                'subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
            record = decoders[preliminary['kind']](line, *expected)
            if record['receipt_id'] in found_ids:
                _fail('identity_conflict')
        except (codec.ResultCodecError, KeyError, TypeError):
            _fail('archive_unavailable')
        found_ids.add(record['receipt_id'])
        records.append(record)
    return lines, records


def _selected_receipt_frame(forward):
    receipt = {field: forward['receipt_' + field]
               for field in contract.SOURCE_REFUSAL_EFFECTS_FIELDS}
    try:
        frame = codec.encode_source_refusal_effects_record(
            receipt, receipt['subject_owner_id'], receipt['operation_id'],
            receipt['graph_id'], receipt['receipt_id'])
    except codec.ResultCodecError:
        _fail('archive_unavailable')
    if len(frame) > contract.K07_ARCHIVE_RECEIPT_MAX_BYTES:
        _fail('archive_unavailable')
    return frame


def _relations(selection, ingress, member):
    """Check only retained structural links; no live peer or effect proof."""
    forward = ingress['source_forward_payload']
    index = ingress['physical_index']
    if (ingress['archive_id'] != selection['archive_id']
            or forward['case_id'] != selection['case_id']
            or forward['selected_receipt_id'] != selection['selected_receipt_id']
            or forward['source_instance_id'] != selection['source_instance_id']
            or forward['source_start_sequence'] != selection['source_start_sequence']
            or forward['receipt_subject_owner_id'] != selection['owner_id']
            or forward['receipt_operation_id'] != selection['operation_id']
            or forward['receipt_graph_id'] != selection['graph_id']
            or forward['receipt_observer_session_id'] != selection['session_id']
            or forward['receipt_clock_epoch_id'] != selection['clock_epoch_id']
            or forward['receipt_runtime_lock_sha256'] != selection['runtime_lock_sha256']
            or forward['receipt_payload']['actual_class'] != selection['variant_id']
            or index['kind'] != forward['receipt_kind']
            or index['member'] != selection['planned_member']):
        _fail('identity_conflict')
    packet = {
        'schema_version': 's43-channel-v1', 'channel_id': 'supervisor_driver',
        'sequence': ingress['forward_channel_sequence'],
        'kind': 'public_evidence_record', 'operation_id': selection['operation_id'],
        'payload': forward,
    }
    try:
        codec.encode_k07_archive_forward_wire(packet)
    except codec.ResultCodecError:
        _fail('archive_unavailable')
    lines, records = _physical_rows(member)
    ordinal = index['ordinal']
    if ordinal > len(lines):
        _fail('archive_unavailable')
    if [position for position, record in enumerate(records, 1)
            if record['kind'] == 'source_refusal_effects'] != [ordinal]:
        _fail('identity_conflict')
    if lines[ordinal - 1] != _selected_receipt_frame(forward):
        _fail('custody_conflict')
    process_id = forward['source_process_receipt_id']
    matching = [(line, record) for line, record in zip(lines[:ordinal - 1],
                                                        records[:ordinal - 1])
                if record['receipt_id'] == process_id]
    if len(matching) != 1:
        _fail('archive_unavailable')
    process_line, process_claim = matching[0]
    if (process_claim.get('kind') != 'process_identity'
            or process_claim.get('operation_id') not in (None, selection['operation_id'])):
        _fail('identity_conflict')
    try:
        process = codec.decode_process_receipt_record(
            process_line, selection['owner_id'], process_claim.get('operation_id'),
            selection['graph_id'], process_id)
    except codec.ResultCodecError:
        _fail('archive_unavailable')
    if (process['phase'] != 'ready'
            or process['issuer_instance_id'] != forward['supervisor_instance_id']
            or process['observer_session_id'] != selection['session_id']
            or process['clock_epoch_id'] != selection['clock_epoch_id']
            or process['runtime_lock_sha256'] != selection['runtime_lock_sha256']
            or process['payload']['role'] != 'fixture_source'
            or process['payload']['instance_id'] != selection['source_instance_id']
            or process['observed_monotonic_ns'] > forward['receipt_payload']['start_ns']):
        _fail('identity_conflict')


def _decode_selection(frame):
    try:
        return codec.decode_k07_archive_selection(frame)
    except codec.ResultCodecError:
        _fail('archive_unavailable')


def _decode_ingress(frame):
    try:
        return codec.decode_k07_archive_ingress(frame)
    except codec.ResultCodecError:
        _fail('archive_unavailable')


def _decode_final(frame):
    try:
        return codec.decode_k07_archive_final(frame)
    except codec.ResultCodecError:
        _fail('archive_unavailable')


def create_k07_selection(owner_dirfd: int, selection: dict) -> OwnerRevisionAck:
    """Durably fix one owner selection and an empty physical member before start."""
    try:
        frame = codec.encode_k07_archive_selection(selection)
    except codec.ResultCodecError:
        _fail('invalid_record')
    _directory(owner_dirfd)
    _names(owner_dirfd, ())
    opened = None
    try:
        opened = os.open('physical.jsonl', os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=owner_dirfd)
        os.fchmod(opened, 0o600)
        os.fsync(opened)
        os.close(opened)
        opened = None
        os.fsync(owner_dirfd)
    except OSError:
        _fail('failed_prefix')
    finally:
        if opened is not None:
            try:
                os.close(opened)
            except OSError:
                pass
    _write_once(owner_dirfd, 'selection.json', frame)
    _names(owner_dirfd, ('physical.jsonl', 'selection.json'))
    return OwnerRevisionAck(selection['archive_id'], 0,
                            hashlib.sha256(frame).hexdigest())


def record_k07_ingress(owner_dirfd: int, ingress: dict,
                       selection_ack: OwnerRevisionAck) -> OwnerRevisionAck:
    """Bind one selected K07 row already retained by the independent owner."""
    try:
        frame = codec.encode_k07_archive_ingress(ingress)
    except codec.ResultCodecError:
        _fail('invalid_record')
    _ack(selection_ack, 0, ingress['archive_id'])
    _directory(owner_dirfd)
    _names(owner_dirfd, ('physical.jsonl', 'selection.json'))
    selection_frame = _read_regular(owner_dirfd, 'selection.json',
                                    contract.K07_ARCHIVE_SELECTION_MAX_BYTES)
    selection = _decode_selection(selection_frame)
    if (ingress['previous_sha256'] != selection_ack.sha256
            or selection_ack.sha256 != hashlib.sha256(selection_frame).hexdigest()):
        _fail('custody_conflict')
    member = _read_regular(owner_dirfd, 'physical.jsonl',
                           contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX, sync=True)
    _relations(selection, ingress, member)
    _write_once(owner_dirfd, 'ingress.json', frame)
    _names(owner_dirfd, ('physical.jsonl', 'selection.json', 'ingress.json'))
    return OwnerRevisionAck(ingress['archive_id'], 1,
                            hashlib.sha256(frame).hexdigest())


def seal_k07_archive(owner_dirfd: int, final: dict,
                     ingress_ack: OwnerRevisionAck) -> OwnerRevisionAck:
    """Bind the final original member and metadata chain; not effect closure."""
    try:
        frame = codec.encode_k07_archive_final(final)
    except codec.ResultCodecError:
        _fail('invalid_record')
    _ack(ingress_ack, 1, final['archive_id'])
    _directory(owner_dirfd)
    _names(owner_dirfd, ('physical.jsonl', 'selection.json', 'ingress.json'))
    selection_frame = _read_regular(owner_dirfd, 'selection.json',
                                    contract.K07_ARCHIVE_SELECTION_MAX_BYTES)
    ingress_frame = _read_regular(owner_dirfd, 'ingress.json',
                                  contract.K07_ARCHIVE_INGRESS_MAX_BYTES)
    selection = _decode_selection(selection_frame)
    ingress = _decode_ingress(ingress_frame)
    if (ingress['previous_sha256'] != hashlib.sha256(selection_frame).hexdigest()
            or final['previous_sha256'] != ingress_ack.sha256
            or ingress_ack.sha256 != hashlib.sha256(ingress_frame).hexdigest()
            or final['archive_id'] != selection['archive_id']
            or final['cutoff_observation_ref'] != selection['cutoff_reference_id']):
        _fail('custody_conflict')
    index_frame = codec.encode_k07_archive_index(ingress['physical_index'])
    if final['owner_index_sha256'] != hashlib.sha256(index_frame).hexdigest():
        _fail('custody_conflict')
    member = _read_regular(owner_dirfd, 'physical.jsonl',
                           contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX, sync=True)
    _relations(selection, ingress, member)
    if (final['original_physical_member_bytes'] != len(member)
            or final['original_physical_member_sha256'] != hashlib.sha256(member).hexdigest()):
        _fail('custody_conflict')
    _write_once(owner_dirfd, 'final.json', frame)
    _names(owner_dirfd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    return OwnerRevisionAck(final['archive_id'], 2,
                            hashlib.sha256(frame).hexdigest())
