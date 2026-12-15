"""Offline K07 archive grammar; no issuer, effect, or native acceptance proof."""

import base64
import hashlib
import json
import os
import sys

import pytest

from recon_cockpit_synthetic import codec, contract, evidence, inspect


MAX_NS = 9223372036854775807
MAX_SEQUENCE = 2147483647
linux_archive = pytest.mark.integration if sys.platform != 'linux' else lambda test: test


def _id(n):
    return f'00000000-0000-4000-8000-{n:012d}'


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True).encode('ascii')


def _receipt():
    return {
        'schema_version': 's43-physical-receipt-v1',
        'clock_epoch_id': _id(3), 'graph_id': _id(4),
        'issuer_instance_id': _id(5), 'issuer_role': 'fixture_source',
        'kind': 'source_refusal_effects', 'observed_monotonic_ns': MAX_NS,
        'observer_session_id': _id(6), 'operation_id': _id(7),
        'phase': 'credential_transferred', 'receipt_id': _id(8),
        'runtime_lock_sha256': 'a' * 64, 'subject_owner_id': _id(2),
        'payload': {
            'actual_class': 'environment_name', 'checked_ns': MAX_NS,
            'decision_ns': MAX_NS, 'fallback_attempted': False,
            'forbidden_open_attempted': False,
            'forbidden_read_attempted': False, 'mode': 'selected_refusal',
            'mode_change_attempted': False, 'outcome': 'refused',
            'start_ns': MAX_NS, 'terminal_ns': MAX_NS,
        },
    }


def _forward():
    receipt = _receipt()
    result = {
        'schema_version': 's43-k07-forward-v1', 'case_id': _id(9),
        'source_channel_id': 'fixture_source_supervisor',
        'source_message_sequence': MAX_SEQUENCE,
        'source_process_receipt_id': _id(10),
        'source_instance_id': _id(5), 'supervisor_instance_id': _id(11),
        'source_start_sequence': 1, 'selected_receipt_id': _id(8),
        'original_receipt_sha256': hashlib.sha256(_canonical(receipt)).hexdigest(),
    }
    result.update({'receipt_' + key: value for key, value in receipt.items()})
    return result


def _packet():
    return {
        'schema_version': 's43-channel-v1', 'channel_id': 'supervisor_driver',
        'sequence': MAX_SEQUENCE, 'kind': 'public_evidence_record',
        'operation_id': _id(7), 'payload': _forward(),
    }


def _selection():
    return {
        'schema_version': 's43-owner-selection-v1', 'archive_id': _id(1),
        'revision': 0, 'case_id': _id(9), 'variant_id': 'environment_name',
        'owner_id': _id(2), 'session_id': _id(6), 'clock_epoch_id': _id(3),
        'graph_id': _id(4), 'operation_id': _id(7),
        'source_instance_id': _id(5), 'runtime_lock_sha256': 'a' * 64,
        'bootstrap_manifest_sha256': 'b' * 64, 'fd_layout_sha256': 'c' * 64,
        'mount_policy_sha256': 'd' * 64, 'syscall_policy_sha256': 'e' * 64,
        'session_deadline_ns': MAX_NS, 'source_start_sequence': 1,
        'selected_receipt_id': _id(8), 'planned_member': 'physical.jsonl',
        'logical_slot': 'k07_source_decision',
        'cutoff_kind': 'source_first_possible_effect',
        'cutoff_reference_id': _id(12),
    }


def _index():
    return {
        'member': 'physical.jsonl', 'ordinal': 1075,
        'kind': 'source_refusal_effects',
        'expected_ids': [_id(2), _id(7), _id(4), _id(8)],
        'producer_instance_id': _id(5),
    }


def _ingress():
    return {
        'schema_version': 's43-owner-ingress-v1', 'archive_id': _id(1),
        'revision': 1, 'previous_sha256': 'f' * 64,
        'source_forward_payload': _forward(),
        'forward_channel_sequence': MAX_SEQUENCE,
        'physical_index': _index(),
    }


def _final():
    return {
        'schema_version': 's43-owner-final-v1', 'archive_id': _id(1),
        'revision': 2, 'previous_sha256': 'f' * 64,
        'original_physical_member_sha256': 'a' * 64,
        'original_physical_member_bytes': 3145728,
        'owner_index_sha256': 'b' * 64,
        'cutoff_observation_ref': _id(12), 'source_coverage_ref': _id(13),
        'worker_effect_ref': _id(14), 'service_effect_ref': _id(15),
        'graph_closure_ref': _id(16),
    }


def test_closed_archive_roundtrips_and_maximum_width_witnesses():
    receipt = _receipt()
    receipt_frame = codec.encode_source_refusal_effects_record(
        receipt, _id(2), _id(7), _id(4), _id(8))
    assert len(receipt_frame) == 1011
    assert len(receipt_frame) <= contract.K07_ARCHIVE_RECEIPT_MAX_BYTES
    records = (
        (_forward(), codec.encode_k07_archive_forward_payload,
         codec.decode_k07_archive_forward_payload),
        (_packet(), codec.encode_k07_archive_forward_wire,
         codec.decode_k07_archive_forward_wire),
        (_index(), codec.encode_k07_archive_index,
         codec.decode_k07_archive_index),
        (_selection(), codec.encode_k07_archive_selection,
         codec.decode_k07_archive_selection),
        (_ingress(), codec.encode_k07_archive_ingress,
         codec.decode_k07_archive_ingress),
        (_final(), codec.encode_k07_archive_final,
         codec.decode_k07_archive_final),
    )
    for record, encode, decode in records:
        assert decode(encode(record)) == record
    assert len(codec.encode_k07_archive_forward_payload(_forward())) == 1666
    assert len(codec.encode_k07_archive_forward_wire(_packet())) == 1853
    assert len(codec.encode_k07_archive_index(_index())) == 309
    assert len(codec.encode_k07_archive_selection(_selection())) == 1267
    assert len(codec.encode_k07_archive_ingress(_ingress())) == 2248
    assert len(codec.encode_k07_archive_final(_final())) == 722


def test_forward_reconstructs_receipt_without_input_or_credentials():
    forward = _forward()
    encoded = codec.encode_k07_archive_forward_payload(forward)
    assert b'RECON_S43_OWNED_ENV_CANDIDATE_V1' not in encoded
    assert b'original_receipt":{' not in encoded
    assert b'"receipt_payload":{' in encoded
    changed = dict(forward, receipt_phase='closed')
    with pytest.raises(codec.ResultCodecError, match='^invalid_result$'):
        codec.encode_k07_archive_forward_payload(changed)


@pytest.mark.parametrize('field,value', [
    ('source_message_sequence', True), ('source_message_sequence', 0),
    ('source_start_sequence', 2), ('source_process_receipt_id', _id(8)),
    ('source_instance_id', _id(11)), ('receipt_payload', {}),
    ('unexpected', 'value'),
])
def test_forward_refuses_ambiguous_or_unbound_fields(field, value):
    forward = _forward()
    forward[field] = value
    with pytest.raises(codec.ResultCodecError):
        codec.encode_k07_archive_forward_payload(forward)


def test_forward_wire_depth_and_canonicality_are_bounded():
    packet = _packet()
    packet['payload']['original_receipt'] = _receipt()
    with pytest.raises(codec.ResultCodecError):
        codec.encode_k07_archive_forward_wire(packet)
    frame = codec.encode_k07_archive_forward_wire(_packet())
    with pytest.raises(codec.ResultCodecError, match='^invalid_encoding$'):
        codec.decode_k07_archive_forward_wire(b' ' + frame)
    with pytest.raises(codec.ResultCodecError):
        codec.decode_k07_archive_forward_wire(frame.replace(b'"sequence":2147483647',
                                                       b'"sequence":2147483647,"sequence":2147483647'))


def test_index_is_ordered_four_uuid_array_and_ingress_binds_it():
    index = _index()
    index['expected_ids'] = {
        key: value for key, value in zip(contract.K07_ARCHIVE_INDEX_EXPECTED_ID_ORDER,
                                         index['expected_ids'])
    }
    with pytest.raises(codec.ResultCodecError):
        codec.encode_k07_archive_index(index)
    ingress = _ingress()
    ingress['physical_index']['expected_ids'][0] = _id(99)
    with pytest.raises(codec.ResultCodecError, match='^invalid_result$'):
        codec.encode_k07_archive_ingress(ingress)


@pytest.mark.parametrize('record_factory,encode,field,value', [
    (_selection, codec.encode_k07_archive_selection, 'variant_id', 'unknown'),
    (_selection, codec.encode_k07_archive_selection, 'revision', True),
    (_ingress, codec.encode_k07_archive_ingress, 'revision', 2),
    (_final, codec.encode_k07_archive_final, 'source_coverage_ref', None),
    (_final, codec.encode_k07_archive_final, 'original_physical_member_bytes', 3145729),
])
def test_archive_revision_fields_and_bounds_refuse(record_factory, encode, field, value):
    record = record_factory()
    record[field] = value
    with pytest.raises(codec.ResultCodecError):
        encode(record)


def _process():
    return {
        'schema_version': 's43-physical-receipt-v1',
        'clock_epoch_id': _id(3), 'graph_id': _id(4),
        'issuer_instance_id': _id(11), 'issuer_role': 'supervisor',
        'kind': 'process_identity', 'observed_monotonic_ns': 1,
        'observer_session_id': _id(6), 'operation_id': _id(7),
        'phase': 'ready', 'receipt_id': _id(10),
        'runtime_lock_sha256': 'a' * 64, 'subject_owner_id': _id(2),
        'payload': {
            'boot_id': _id(17), 'effective_capabilities': '0' * 16,
            'gid': 0, 'instance_id': _id(5), 'no_new_privileges': True,
            'observer_pid_namespace_inode': 1, 'parent_instance_id': _id(11),
            'pid_in_observer_namespace': 2, 'pid_in_subject_namespace': 2,
            'pidfd_reference': _id(18), 'role': 'fixture_source',
            'runtime_image_sha256': 'f' * 64, 'start_ticks': 1,
            'subject_pid_namespace_inode': 1, 'task_count': 1, 'uid': 0,
        },
    }


def _member():
    process = codec.encode_process_receipt_record(
        _process(), _id(2), _id(7), _id(4), _id(10))
    receipt = codec.encode_source_refusal_effects_record(
        _receipt(), _id(2), _id(7), _id(4), _id(8))
    return process + b'\n' + receipt + b'\n'


def _open_owner(tmp_path):
    path = tmp_path / 'owner'
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path, os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def _append_member(owner_dirfd, frame):
    opened = os.open('physical.jsonl', os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW,
                     dir_fd=owner_dirfd)
    try:
        assert os.write(opened, frame) == len(frame)
        os.fsync(opened)
    finally:
        os.close(opened)


def _prepared_ingress(owner_dirfd):
    selection = _selection()
    selection_ack = evidence.create_k07_selection(owner_dirfd, selection)
    member = _member()
    _append_member(owner_dirfd, member)
    ingress = _ingress()
    ingress['physical_index']['ordinal'] = 2
    ingress['previous_sha256'] = selection_ack.sha256
    return member, selection_ack, ingress


def _prepared_final(owner_dirfd):
    member, selection_ack, ingress = _prepared_ingress(owner_dirfd)
    ingress_ack = evidence.record_k07_ingress(owner_dirfd, ingress, selection_ack)
    final = _final()
    final['previous_sha256'] = ingress_ack.sha256
    final['original_physical_member_bytes'] = len(member)
    final['original_physical_member_sha256'] = hashlib.sha256(member).hexdigest()
    final['owner_index_sha256'] = hashlib.sha256(
        codec.encode_k07_archive_index(ingress['physical_index'])).hexdigest()
    return member, ingress_ack, final


def _sealed(owner_dirfd):
    member, ingress_ack, final = _prepared_final(owner_dirfd)
    seal_ack = evidence.seal_k07_archive(owner_dirfd, final, ingress_ack)
    anchor = inspect.OwnerArchiveAnchor(owner_dirfd, seal_ack)
    return member, anchor


def _write_error(code, action):
    with pytest.raises(evidence.ArchiveIntegrityError) as caught:
        action()
    assert str(caught.value) == code


def _replace_archive_file(path):
    """Same owner, bytes and permissions, different temporary-fixture inode."""
    copy = path.with_name('copy')
    copy.write_bytes(path.read_bytes())
    copy.chmod(0o600)
    assert copy.stat().st_ino != path.stat().st_ino
    copy.replace(path)


@linux_archive
@pytest.mark.parametrize('target', [
    'selection.json', 'ingress.json', 'physical.jsonl', 'final.json',
    'directory', 'in_place', 'mode', 'hardlink',
])
def test_archive_stability_cold(tmp_path, monkeypatch, capfd, target):
    path, owner = _open_owner(tmp_path)
    try:
        _, anchor = _sealed(owner)
        original = evidence._relations
        seen = []

        def after_reads(*args):
            original(*args)
            seen.append(True)
            if target == 'directory':
                path.chmod(0o500)
            elif target == 'in_place':
                (path / 'selection.json').write_bytes(b'X')
            elif target == 'mode':
                (path / 'ingress.json').chmod(0o400)
            elif target == 'hardlink':
                os.link(path / 'physical.jsonl', tmp_path / 'alias')
            else:
                _replace_archive_file(path / target)

        monkeypatch.setattr(evidence, '_relations', after_reads)
        assert inspect.inspect_k07_archive(anchor) == 'archive_unavailable'
        assert seen == [True] and os.path.samestat(os.fstat(owner), path.stat())
        assert capfd.readouterr() == ('', '')
    finally:
        os.close(owner)
        path.chmod(0o700)


@linux_archive
@pytest.mark.parametrize('candidate_kind', ['equal', 'invalid', 'different'])
def test_archive_stability_candidate(tmp_path, monkeypatch, candidate_kind):
    path, owner = _open_owner(tmp_path)
    try:
        member, anchor = _sealed(owner)
        candidate = {'equal': member, 'invalid': b'bad', 'different': member.split(b'\n')[0] + b'\n'}[candidate_kind]
        screen = evidence._has_public_marker
        seen = []

        def during_candidate(frame):
            if frame is candidate:
                seen.append(True)
                _replace_archive_file(path / 'final.json')
            return screen(frame)

        monkeypatch.setattr(evidence, '_has_public_marker', during_candidate)
        assert inspect.inspect_k07_archive(anchor, candidate) == 'archive_unavailable'
        assert seen == [True]
    finally:
        os.close(owner)


@linux_archive
@pytest.mark.parametrize('stage', ['ingress', 'final'])
@pytest.mark.parametrize('target', ['selection.json', 'physical.jsonl'])
def test_archive_stability_prefix(tmp_path, monkeypatch, stage, target):
    path, owner = _open_owner(tmp_path)
    try:
        if stage == 'ingress':
            _, ack, record = _prepared_ingress(owner)
            write = evidence.record_k07_ingress
        else:
            _, ack, record = _prepared_final(owner)
            write = evidence.seal_k07_archive
        original = evidence._relations
        original_names = set(os.listdir(path))

        def drift(*args):
            original(*args)
            _replace_archive_file(path / target)

        monkeypatch.setattr(evidence, '_relations', drift)
        _write_error('archive_unavailable', lambda: write(owner, record, ack))
        assert set(os.listdir(path)) == original_names
    finally:
        os.close(owner)


@linux_archive
@pytest.mark.parametrize('stage', ['selection', 'ingress', 'final'])
@pytest.mark.parametrize('change', ['installed', 'prefix', 'rewrite', 'linked'])
def test_archive_stability_publication(tmp_path, monkeypatch, capfd, stage, change):
    path, owner = _open_owner(tmp_path)
    try:
        if stage == 'selection':
            write, args = evidence.create_k07_selection, (_selection(),)
        elif stage == 'ingress':
            _, ack, record = _prepared_ingress(owner)
            write, args = evidence.record_k07_ingress, (record, ack)
        else:
            _, ack, record = _prepared_final(owner)
            write, args = evidence.seal_k07_archive, (record, ack)
        published = path / (stage + '.json')
        temporary = path / ('.' + published.name + '.tmp')
        sync = os.fsync
        faults = []

        def publish_fault(fd):
            sync(fd)
            if fd != owner or not published.exists() or faults:
                return
            if change == 'linked':
                assert temporary.exists()
                _replace_archive_file(temporary)
            elif temporary.exists():
                return
            elif change == 'rewrite':
                raw = published.read_bytes()
                published.write_bytes(b'X' + raw[1:])
            elif change == 'prefix':
                _replace_archive_file(path / 'physical.jsonl')
            else:
                _replace_archive_file(published)
            faults.append(True)

        monkeypatch.setattr(os, 'fsync', publish_fault)
        with pytest.raises(evidence.ArchiveIntegrityError) as failure:
            write(owner, *args)
        assert failure.value.args[0] in ('archive_unavailable', 'failed_prefix')
        assert faults == [True] and published.exists()
        assert temporary.exists() == (change == 'linked')
        assert os.path.samestat(os.fstat(owner), path.stat())
        assert capfd.readouterr() == ('', '')
    finally:
        os.close(owner)


@linux_archive
def test_archive_stability_bounded_scan(tmp_path, monkeypatch):
    _, owner = _open_owner(tmp_path)
    calls = []

    class Entries:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            calls.append('closed')

        def __iter__(self):
            for name in (*contract.K07_ARCHIVE_FINAL_FILENAMES, 'unexpected'):
                calls.append(name)
                self.name = name
                yield self
            pytest.fail('enumeration continued after excess entry')

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, 'scandir', lambda fd: Entries())
            patch.setattr(os, 'listdir', lambda fd: pytest.fail('unbounded listing'))
            _write_error('failed_prefix', lambda: evidence._names(owner, contract.K07_ARCHIVE_FINAL_FILENAMES))
        assert calls == [*contract.K07_ARCHIVE_FINAL_FILENAMES, 'unexpected', 'closed']
        os.fstat(owner)
    finally:
        os.close(owner)


@linux_archive
def test_archive_stability_directory_cursor(tmp_path):
    _, owner = _open_owner(tmp_path)
    try:
        _, anchor = _sealed(owner)
        offset = os.lseek(owner, 2 ** 63 - 1, os.SEEK_SET)
        assert inspect.inspect_k07_archive(anchor) == 'structural_consistency'
        assert os.lseek(owner, 0, os.SEEK_CUR) == offset
    finally:
        os.close(owner)



@linux_archive
@pytest.mark.parametrize('count', [1075, 1076])
def test_archive_stability_physical_limit(monkeypatch, count):
    record = _process()
    member = b''.join(_canonical(dict(record, receipt_id=_id(i))) + b'\n'
                      for i in range(1000, 1000 + count))
    if count == 1075:
        lines, records = evidence._physical_rows(member)
        assert len(lines) == len(records) == 1075
        assert records[-1]['receipt_id'] == _id(2074)
    else:
        monkeypatch.setattr(codec, '_parse_k07_frame', _unexpected_delivery)
        _write_error('archive_unavailable', lambda: evidence._physical_rows(member))


@linux_archive
@pytest.mark.parametrize('size', [3145728, 3145729])
def test_archive_stability_dense_member(monkeypatch, size):
    monkeypatch.setattr(codec, '_parse_k07_frame', _unexpected_delivery)
    _write_error('archive_unavailable', lambda: evidence._physical_rows(b'\n' * size))


@linux_archive
@pytest.mark.parametrize('change', ['exact', 'early_eof', 'overrun', 'marker'])
def test_archive_stability_short_reads(tmp_path, monkeypatch, capfd, change):
    path, owner = _open_owner(tmp_path)
    try:
        frame = _member()
        physical = path / 'physical.jsonl'
        physical.write_bytes(frame)
        physical.chmod(0o600)
        observed = []
        marker = _marker('escaped_base64', monkeypatch) if change == 'marker' else b''
        original = os.read

        def short(fd, length):
            start = os.lseek(fd, 0, os.SEEK_CUR)
            part = original(fd, min(length, 7))
            observed.append((start, length))
            if change == 'early_eof' and start == 7:
                return b''
            if change == 'overrun' and start == len(frame):
                return b'X'
            if change == 'marker' and start < len(marker):
                match = marker[start:start + len(part)]
                return match + part[len(match):]
            return part

        with monkeypatch.context() as patch:
            patch.setattr(os, 'read', short)
            def read():
                return evidence._read_regular(owner, 'physical.jsonl', len(frame))
            if change == 'exact':
                data = read()
                assert type(data) is bytes and data == frame
            else:
                _write_error('archive_unavailable', read)
        if change != 'early_eof':
            assert observed[-1] == (len(frame), 1)
        assert physical.read_bytes() == frame and capfd.readouterr() == ('', '')
    finally:
        os.close(owner)



def _marker(form, monkeypatch):
    # Construct only public controls in memory, never as test IDs or files.
    raw = b'RECON_PUBLIC_SYNTHETIC_' + b'RESTRICTED_V1'
    if form == 'literal':
        marker = raw
    elif form == 'escaped':
        marker = raw[:3] + b'\\u004f' + raw[4:]
    elif form == 'base64':
        marker = base64.b64encode(raw)
    elif form == 'escaped_base64':
        encoded = base64.b64encode(raw)
        marker = encoded[:1] + b'\\u%04X' % encoded[1] + encoded[2:]
    else:
        raise AssertionError('unknown test form')

    sha256 = hashlib.sha256

    def checked_hash(data=b'', **kwargs):
        if marker in data:
            _unexpected_delivery()
        return sha256(data, **kwargs)

    monkeypatch.setattr(hashlib, 'sha256', checked_hash)
    return marker


def _unexpected_delivery(*args, **kwargs):
    pytest.fail('unscreened archive delivery', pytrace=False)


@linux_archive
@pytest.mark.parametrize('name,form', [
    ('selection.json', 'literal'), ('ingress.json', 'escaped'),
    ('final.json', 'base64'), ('physical.jsonl', 'escaped'),
    ('physical.jsonl', 'escaped_base64'),
])
def test_archive_marker_read_before_delivery(tmp_path, monkeypatch, capsys, name, form):
    path, owner = _open_owner(tmp_path)
    try:
        member, anchor = _sealed(owner)
        target = (path / name).stat().st_ino
        marker = _marker(form, monkeypatch)
        read, read_regular = os.read, evidence._read_regular
        injected = []

        def inject(fd, size):
            part = read(fd, size)
            if part and os.fstat(fd).st_ino == target:
                assert len(part) >= len(marker)
                injected.append(fd)
                return part[:-len(marker)] + marker
            return part

        def guarded_read(*args, **kwargs):
            frame = read_regular(*args, **kwargs)
            if marker in frame:
                _unexpected_delivery()
            return frame

        with monkeypatch.context() as patch:
            patch.setattr(os, 'read', inject)
            patch.setattr(evidence, '_read_regular', guarded_read)
            assert inspect.inspect_k07_archive(anchor) == 'archive_unavailable'
        assert len(injected) == 1
        with pytest.raises(OSError):
            os.fstat(injected[0])
        assert inspect.inspect_k07_archive(anchor, member) == 'structural_consistency'
        assert capsys.readouterr() == ('', '')
    finally:
        os.close(owner)


@linux_archive
@pytest.mark.parametrize('stage,form', [
    ('selection', 'base64'), ('ingress', 'literal'), ('final', 'escaped'),
    ('selection', 'escaped_base64'), ('ingress', 'escaped_base64'), ('final', 'escaped_base64'),
])
def test_archive_marker_metadata_before_mutation(tmp_path, monkeypatch, capsys, stage, form):
    path, owner = _open_owner(tmp_path)
    try:
        if stage == 'selection':
            write, args = evidence.create_k07_selection, (_selection(),)
        elif stage == 'ingress':
            _, ack, record = _prepared_ingress(owner)
            write, args = evidence.record_k07_ingress, (record, ack)
        else:
            _, ack, record = _prepared_final(owner)
            write, args = evidence.seal_k07_archive, (record, ack)
        before = {p.name: p.read_bytes() for p in path.iterdir()}
        encoder = 'encode_k07_archive_' + stage
        encode, marker = getattr(codec, encoder), _marker(form, monkeypatch)
        injections = []

        def inject(value):
            frame = encode(value)
            injections.append(True)
            return frame[:-len(marker)] + marker

        with monkeypatch.context() as patch:
            patch.setattr(codec, encoder, inject)
            patch.setattr(evidence, '_directory', _unexpected_delivery)
            patch.setattr(evidence, '_write_once', _unexpected_delivery)
            _write_error('invalid_record', lambda: write(owner, *args))
        assert injections == [True]
        assert {p.name: p.read_bytes() for p in path.iterdir()} == before
        assert write(owner, *args).revision == ('selection', 'ingress', 'final').index(stage)
        assert capsys.readouterr() == ('', '')
    finally:
        os.close(owner)


@linux_archive
@pytest.mark.parametrize('form', ['literal', 'escaped', 'base64', 'escaped_base64'])
def test_archive_marker_append_before_io(monkeypatch, capsys, form):
    from recon_cockpit_synthetic import driver

    calls = []

    def stop_at_read(owner):
        calls.append(owner)
        raise driver.DriverRefusal()

    monkeypatch.setattr(driver, '_member_bytes', stop_at_read)
    monkeypatch.setattr(driver, '_fd_budget', _unexpected_delivery)
    with pytest.raises(driver.DriverRefusal, match='^driver_refused$'):
        driver._append_original(-1, _marker(form, monkeypatch), b'')
    assert not calls
    with pytest.raises(driver.DriverRefusal, match='^driver_refused$'):
        driver._append_original(-1, _member().splitlines()[0], b'')
    assert calls == [-1]
    assert capsys.readouterr() == ('', '')


@linux_archive
def test_archive_marker_candidate_after_anchor(tmp_path, monkeypatch, capsys):
    _check_flagged_candidate(tmp_path, monkeypatch, capsys, 'base64')


@linux_archive
def test_archive_escaped_marker_candidate_after_anchor(tmp_path, monkeypatch, capsys):
    _check_flagged_candidate(tmp_path, monkeypatch, capsys, 'escaped_base64')


def _check_flagged_candidate(tmp_path, monkeypatch, capsys, form):
    _, owner = _open_owner(tmp_path)
    try:
        member, anchor = _sealed(owner)
        marker = _marker(form, monkeypatch)
        flagged = member[:-len(marker)] + marker
        physical_rows = evidence._physical_rows
        calls = []

        def guarded_rows(frame):
            if marker in frame:
                _unexpected_delivery()
            calls.append(True)
            return physical_rows(frame)

        monkeypatch.setattr(evidence, '_physical_rows', guarded_rows)
        assert inspect.inspect_k07_archive(None, flagged) == 'archive_unavailable'
        assert not calls
        assert inspect.inspect_k07_archive(anchor, flagged) == 'invalid_candidate'
        assert calls == [True]
        assert capsys.readouterr() == ('', '')
    finally:
        os.close(owner)


@linux_archive
@pytest.mark.parametrize('stage,name,role', [
    ('selection', 'physical.jsonl', 'write'),
    ('selection', '.selection.json.tmp', 'write'),
    ('ingress', 'selection.json', 'probe'),
    ('ingress', 'selection.json', 'read'),
    ('ingress', 'physical.jsonl', 'read'),
    ('ingress', '.ingress.json.tmp', 'write'),
    ('seal', 'physical.jsonl', 'read'),
    ('seal', '.final.json.tmp', 'write'),
    ('cold', 'selection.json', 'probe'),
    ('cold', 'final.json', 'read'),
    ('cold', 'physical.jsonl', 'read'),
])
def test_archive_close_fault_retains_prefix_and_reused_fd(tmp_path, monkeypatch, capfd,
                                                          stage, name, role):
    path, owner = _open_owner(tmp_path)
    real_open, real_close = os.open, os.close
    target = reused = None

    def track_open(member, flags, *args, **kwargs):
        nonlocal target
        assert reused is None, 'continued archive access after a close error'
        fd = real_open(member, flags, *args, **kwargs)
        kind = 'probe' if flags & os.O_PATH else 'write' if flags & os.O_WRONLY else 'read'
        if (member, kind) == (name, role):
            assert kwargs['dir_fd'] == owner
            target = fd
        return fd

    def close_then_fail(fd):
        nonlocal reused
        assert fd != owner and fd != reused, 'retried a released descriptor'
        real_close(fd)
        if fd == target:
            # The next owner of this number must survive the error path.
            reused = os.dup(owner)
            assert reused == fd
            raise OSError('synthetic close fault')

    try:
        if stage == 'selection':
            record = _selection()
            action = lambda: evidence.create_k07_selection(owner, record)
            pending = codec.encode_k07_archive_selection(record)
        elif stage == 'ingress':
            _, ack, record = _prepared_ingress(owner)
            action = lambda: evidence.record_k07_ingress(owner, record, ack)
            pending = codec.encode_k07_archive_ingress(record)
        elif stage == 'seal':
            _, ack, record = _prepared_final(owner)
            action = lambda: evidence.seal_k07_archive(owner, record, ack)
            pending = codec.encode_k07_archive_final(record)
        else:
            _, anchor = _sealed(owner)
        expected = {p.name: p.read_bytes() for p in path.iterdir()}
        if stage == 'selection':
            expected['physical.jsonl'] = b''
        if role == 'write' and name.endswith('.tmp'):
            expected[name] = pending
        with monkeypatch.context() as patch:
            patch.setattr(os, 'open', track_open)
            patch.setattr(os, 'close', close_then_fail)
            if stage == 'cold':
                assert inspect.inspect_k07_archive(anchor) == 'archive_unavailable'
            else:
                reason = 'failed_prefix' if role == 'write' else 'archive_unavailable'
                with pytest.raises(evidence.ArchiveIntegrityError) as caught:
                    action()
                assert caught.value.args == (reason,)
                assert caught.value.__suppress_context__
        assert reused is not None
        assert os.path.samestat(os.fstat(reused), os.fstat(owner))
        assert os.path.samestat(os.fstat(owner), path.stat())
        assert {p.name: p.read_bytes() for p in path.iterdir()} == expected
        assert capfd.readouterr() == ('', '')
    finally:
        if reused is not None:
            real_close(reused)
        real_close(owner)


@linux_archive
def test_offline_archive_cold_reopen_is_structural_only(tmp_path):
    path, owner_dirfd = _open_owner(tmp_path)
    try:
        member, anchor = _sealed(owner_dirfd)
        assert inspect.inspect_k07_archive(anchor) == 'structural_consistency'
        assert inspect.inspect_k07_archive(anchor, member) == 'structural_consistency'
        assert set(os.listdir(path)) == set(contract.K07_ARCHIVE_FINAL_FILENAMES)
        for name in contract.K07_ARCHIVE_FINAL_FILENAMES:
            assert os.stat(name, dir_fd=owner_dirfd).st_nlink == 1
            assert os.stat(name, dir_fd=owner_dirfd).st_mode & 0o777 == 0o600
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_archive_refuses_duplicate_revision_and_retains_original(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        first = evidence.create_k07_selection(owner_dirfd, _selection())
        _write_error('failed_prefix', lambda: evidence.create_k07_selection(
            owner_dirfd, _selection()))
        frame = os.open('selection.json', os.O_RDONLY, dir_fd=owner_dirfd)
        try:
            original = os.read(frame, 2049)
        finally:
            os.close(frame)
        assert hashlib.sha256(original).hexdigest() == first.sha256
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_archive_detects_partial_write_without_repair(tmp_path, monkeypatch):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        original_write = evidence.os.write
        monkeypatch.setattr(evidence.os, 'write',
                            lambda fd, frame: original_write(fd, frame[:17]))
        _write_error('failed_prefix', lambda: evidence.create_k07_selection(
            owner_dirfd, _selection()))
        assert set(os.listdir(owner_dirfd)) == {'physical.jsonl', '.selection.json.tmp'}
        assert os.stat('.selection.json.tmp', dir_fd=owner_dirfd).st_size == 17
        _write_error('failed_prefix', lambda: evidence.create_k07_selection(
            owner_dirfd, _selection()))
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_ingress_requires_preexisting_process_and_selected_row(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection_ack = evidence.create_k07_selection(owner_dirfd, _selection())
        receipt = codec.encode_source_refusal_effects_record(
            _receipt(), _id(2), _id(7), _id(4), _id(8))
        _append_member(owner_dirfd, receipt + b'\n')
        ingress = _ingress()
        ingress['previous_sha256'] = selection_ack.sha256
        ingress['physical_index']['ordinal'] = 1
        _write_error('archive_unavailable', lambda: evidence.record_k07_ingress(
            owner_dirfd, ingress, selection_ack))
        assert 'ingress.json' not in os.listdir(owner_dirfd)
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_ingress_rejects_wrong_class_or_original_row(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection = _selection()
        selection['variant_id'] = 'legacy_case_path'
        selection_ack = evidence.create_k07_selection(owner_dirfd, selection)
        _append_member(owner_dirfd, _member())
        ingress = _ingress()
        ingress['physical_index']['ordinal'] = 2
        ingress['previous_sha256'] = selection_ack.sha256
        _write_error('identity_conflict', lambda: evidence.record_k07_ingress(
            owner_dirfd, ingress, selection_ack))
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_cold_reader_detects_candidate_identity_and_custody_conflicts(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        member, anchor = _sealed(owner_dirfd)
        changed = _receipt()
        changed['payload']['forbidden_open_attempted'] = True
        changed_row = codec.encode_source_refusal_effects_record(
            changed, _id(2), _id(7), _id(4), _id(8))
        process_row = member.split(b'\n', 1)[0]
        assert inspect.inspect_k07_archive(
            anchor, process_row + b'\n' + changed_row + b'\n') == 'custody_conflict'
        foreign = _receipt()
        foreign['receipt_id'] = _id(99)
        foreign_row = codec.encode_source_refusal_effects_record(
            foreign, _id(2), _id(7), _id(4), _id(99))
        assert inspect.inspect_k07_archive(
            anchor, process_row + b'\n' + foreign_row + b'\n') == 'identity_conflict'
        assert inspect.inspect_k07_archive(anchor, b'bad') == 'invalid_candidate'
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_cold_reader_rejects_wrong_anchor_and_extra_temp(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        _, anchor = _sealed(owner_dirfd)
        foreign = inspect.OwnerArchiveAnchor(owner_dirfd, evidence.OwnerRevisionAck(
            anchor.seal_ack.archive_id, 2, '0' * 64))
        assert inspect.inspect_k07_archive(foreign) == 'custody_conflict'
        opened = os.open('.final.json.tmp', os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                         0o600, dir_fd=owner_dirfd)
        os.close(opened)
        assert inspect.inspect_k07_archive(anchor) == 'failed_prefix'
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_cold_reader_refuses_symlink_without_following(tmp_path):
    path, owner_dirfd = _open_owner(tmp_path)
    try:
        _, anchor = _sealed(owner_dirfd)
        os.unlink('ingress.json', dir_fd=owner_dirfd)
        os.symlink(path / 'final.json', path / 'ingress.json')
        assert inspect.inspect_k07_archive(anchor) == 'archive_unavailable'
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_cold_reader_rechecks_directory_after_scanning(tmp_path, monkeypatch):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        _, anchor = _sealed(owner_dirfd)
        original = evidence._names
        calls = 0

        def switch_after_first_scan(fd, expected):
            nonlocal calls
            calls += 1
            if calls == 2:
                opened = os.open('.ingress.json.tmp', os.O_CREAT | os.O_EXCL
                                 | os.O_WRONLY, 0o600, dir_fd=fd)
                os.close(opened)
            return original(fd, expected)

        monkeypatch.setattr(evidence, '_names', switch_after_first_scan)
        assert inspect.inspect_k07_archive(anchor) == 'failed_prefix'
        assert calls == 2
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_archive_rejects_nonregular_member_without_blocking(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection_ack = evidence.create_k07_selection(owner_dirfd, _selection())
        os.unlink('physical.jsonl', dir_fd=owner_dirfd)
        os.mkfifo('physical.jsonl', mode=0o600, dir_fd=owner_dirfd)
        ingress = _ingress()
        ingress['previous_sha256'] = selection_ack.sha256
        ingress['physical_index']['ordinal'] = 1
        _write_error('archive_unavailable', lambda: evidence.record_k07_ingress(
            owner_dirfd, ingress, selection_ack))
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_seal_rejects_changed_physical_member_and_keeps_prefix(tmp_path):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection_ack = evidence.create_k07_selection(owner_dirfd, _selection())
        member = _member()
        _append_member(owner_dirfd, member)
        ingress = _ingress()
        ingress['previous_sha256'] = selection_ack.sha256
        ingress['physical_index']['ordinal'] = 2
        ingress_ack = evidence.record_k07_ingress(owner_dirfd, ingress, selection_ack)
        final = _final()
        final['previous_sha256'] = ingress_ack.sha256
        final['original_physical_member_bytes'] = len(member)
        final['original_physical_member_sha256'] = hashlib.sha256(member).hexdigest()
        final['owner_index_sha256'] = hashlib.sha256(
            codec.encode_k07_archive_index(ingress['physical_index'])).hexdigest()
        added = _process()
        added['receipt_id'] = _id(19)
        added_row = codec.encode_process_receipt_record(
            added, _id(2), _id(7), _id(4), _id(19))
        _append_member(owner_dirfd, added_row + b'\n')
        _write_error('custody_conflict', lambda: evidence.seal_k07_archive(
            owner_dirfd, final, ingress_ack))
        assert 'final.json' not in os.listdir(owner_dirfd)
    finally:
        os.close(owner_dirfd)


@linux_archive
@pytest.mark.parametrize('middle', ['unknown_kind', 'missing_process_operation'])
def test_ingress_refuses_unknown_or_malformed_prior_row_with_fixed_code(tmp_path, middle):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection_ack = evidence.create_k07_selection(owner_dirfd, _selection())
        process = _process()
        if middle == 'missing_process_operation':
            process.pop('operation_id')
            member = _canonical(process) + b'\n'
            ordinal = 2
        else:
            process_frame = codec.encode_process_receipt_record(
                process, _id(2), _id(7), _id(4), _id(10))
            unknown = _canonical({'kind': 'fabricated_physical',
                                  'receipt_id': _id(20)})
            member = process_frame + b'\n' + unknown + b'\n'
            ordinal = 3
        receipt_frame = codec.encode_source_refusal_effects_record(
            _receipt(), _id(2), _id(7), _id(4), _id(8))
        _append_member(owner_dirfd, member + receipt_frame + b'\n')
        ingress = _ingress()
        ingress['previous_sha256'] = selection_ack.sha256
        ingress['physical_index']['ordinal'] = ordinal
        _write_error('archive_unavailable', lambda: evidence.record_k07_ingress(
            owner_dirfd, ingress, selection_ack))
        assert 'ingress.json' not in os.listdir(owner_dirfd)
    finally:
        os.close(owner_dirfd)


@linux_archive
def test_failed_last_directory_fsync_issues_no_owner_seal_ack(tmp_path, monkeypatch):
    _, owner_dirfd = _open_owner(tmp_path)
    try:
        selection_ack = evidence.create_k07_selection(owner_dirfd, _selection())
        member = _member()
        _append_member(owner_dirfd, member)
        ingress = _ingress()
        ingress['previous_sha256'] = selection_ack.sha256
        ingress['physical_index']['ordinal'] = 2
        ingress_ack = evidence.record_k07_ingress(owner_dirfd, ingress, selection_ack)
        final = _final()
        final['previous_sha256'] = ingress_ack.sha256
        final['original_physical_member_bytes'] = len(member)
        final['original_physical_member_sha256'] = hashlib.sha256(member).hexdigest()
        final['owner_index_sha256'] = hashlib.sha256(
            codec.encode_k07_archive_index(ingress['physical_index'])).hexdigest()
        original_fsync = evidence.os.fsync
        directory_calls = 0

        def fail_second_directory_fsync(fd):
            nonlocal directory_calls
            if fd == owner_dirfd:
                directory_calls += 1
                if directory_calls == 2:
                    raise OSError('injected fsync failure')
            return original_fsync(fd)

        monkeypatch.setattr(evidence.os, 'fsync', fail_second_directory_fsync)
        _write_error('failed_prefix', lambda: evidence.seal_k07_archive(
            owner_dirfd, final, ingress_ack))
        assert directory_calls == 2
        assert 'final.json' in os.listdir(owner_dirfd)
        assert '.final.json.tmp' not in os.listdir(owner_dirfd)
        assert inspect.inspect_k07_archive(
            inspect.OwnerArchiveAnchor(owner_dirfd, None)) == 'archive_unavailable'
    finally:
        os.close(owner_dirfd)
