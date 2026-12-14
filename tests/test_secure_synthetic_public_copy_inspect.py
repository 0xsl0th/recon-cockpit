"""Owned inert public-copy file checks; no original V04 reader or case proof."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from recon_cockpit_synthetic import codec, contract, inspect


if sys.platform != 'linux':
    pytestmark = pytest.mark.integration


CASE = '12345678-1234-4234-9234-123456789abc'
BUNDLE = '22345678-1234-4234-9234-123456789abc'
OPERATION = '32345678-1234-4234-9234-123456789abc'
SECRET = 'SYNTHETIC_SECRET_V04_NEVER_ECHO'
EMPTY_RECORDS = {name: () for name in contract.PUBLIC_MANIFEST_NAMES
                 if name.endswith('.jsonl')}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True).encode('ascii')


def _write(path, frame):
    path.write_bytes(frame)
    path.chmod(0o600)


def _manifest_for(root):
    entries = []
    for name in contract.PUBLIC_MANIFEST_NAMES:
        frame = (root / name).read_bytes()
        entries.append({'name': name, 'bytes': len(frame),
                        'sha256': hashlib.sha256(frame).hexdigest(),
                        'records': 1 if name in ('context.json', 'result.json') else
                        frame.count(b'\n')})
    record = {'schema_version': 's43-public-bundle-v1', 'bundle_id': BUNDLE,
              'context_sha256': entries[2]['sha256'],
              'members': entries, 'total_bytes': sum(entry['bytes'] for entry in entries)}
    _write(root / 'manifest.json', codec.encode_public_manifest_record(record, BUNDLE))


def _source(tmp_path):
    tmp_path.chmod(0o700)
    root = tmp_path / 'source'
    root.mkdir(mode=0o700)
    context = {
        'schema_version': 's43-case-context-v1', 'case_id': CASE,
        'bundle_id': BUNDLE, 'case_status': 'failed', 'fixture_id': 'allowed',
        'parent_id': 'S4-K01', 'variant_id': 'terminal',
        'node_id': 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]',
        'review_view': 'terminal', 'code_manifest_sha256': 'a' * 64,
        'graph_manifest_sha256': 'b' * 64, 'runtime_lock_sha256': 'c' * 64,
    }
    result = {
        'schema_version': '1', 'operation_id': OPERATION,
        'outcome': 'authority_refused', 'service_identifier': None,
        'service_status': None, 'http_status': None,
    }
    for name in contract.PUBLIC_MANIFEST_NAMES:
        if name == 'context.json':
            frame = codec.encode_case_context_record(context, CASE, BUNDLE)
        elif name == 'result.json':
            frame = codec.encode_public_result(result, OPERATION)
        else:
            frame = b''
        _write(root / name, frame)
    _manifest_for(root)
    return root


def _original_snapshot(root):
    facts = {}
    for name in sorted((*contract.PUBLIC_MANIFEST_NAMES, 'manifest.json')):
        path = root / name
        info = path.stat(follow_symlinks=False)
        facts[name] = (path.read_bytes(), info.st_dev, info.st_ino,
                       info.st_size, stat.S_IMODE(info.st_mode),
                       info.st_mtime_ns, info.st_ctime_ns)
    return facts


def _parent_fd(tmp_path):
    return os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY
                   | os.O_NOFOLLOW | os.O_CLOEXEC)


def _python(parent_fd, name):
    return inspect.inspect_owned_public_copy(parent_fd, name, CASE, BUNDLE,
                                             OPERATION, EMPTY_RECORDS)


def _cli(parent_fd, name):
    return subprocess.run(
        [sys.executable, '-m', 'recon_cockpit_synthetic.inspect',
         'public-copy', str(parent_fd), name, CASE, BUNDLE, OPERATION],
        pass_fds=(parent_fd,), capture_output=True, timeout=4, check=False)


def _assert_closed(parent_fd, name):
    python_result = _python(parent_fd, name)
    cli = _cli(parent_fd, name)
    assert python_result != 'structural_consistency'
    assert python_result in contract.READER_RECEIPT_REASONS
    assert cli.returncode == 1 and cli.stdout == (python_result + '\n').encode()
    assert cli.stderr == b'' and SECRET.encode() not in cli.stdout


def test_owned_inert_copy_is_structurally_consistent_only(tmp_path):
    root = _source(tmp_path)
    original = _original_snapshot(root)
    parent_fd = _parent_fd(tmp_path)
    try:
        assert _python(parent_fd, 'source') == 'structural_consistency'
        cli = _cli(parent_fd, 'source')
        assert cli.returncode == 0 and cli.stdout == b'structural_consistency\n'
        assert cli.stderr == b''
        assert _original_snapshot(root) == original
    finally:
        os.close(parent_fd)


def test_owned_copy_rechecks_member_bytes_from_held_descriptor(tmp_path, monkeypatch):
    root = _source(tmp_path)
    target_inode = (root / 'context.json').stat().st_ino
    original_read = inspect._copy_read_once
    reads = 0

    def count_context_reads(fd, maximum, deadline_ns):
        nonlocal reads
        if os.fstat(fd).st_ino == target_inode:
            reads += 1
        return original_read(fd, maximum, deadline_ns)

    parent_fd = _parent_fd(tmp_path)
    try:
        monkeypatch.setattr(inspect, '_copy_read_once', count_context_reads)
        assert _python(parent_fd, 'source') == 'structural_consistency'
        assert reads == 2
    finally:
        os.close(parent_fd)


@pytest.mark.parametrize('variant', [
    'symlink_root', 'symlink_member', 'oversized_member',
    'unknown_secret_field', 'secret_error_string',
    'unexpected_member', 'missing_member',
])
def test_stable_owned_copy_v04_mutations_refuse_in_python_and_cli(tmp_path, variant):
    original_root = _source(tmp_path)
    original = _original_snapshot(original_root)
    candidate = tmp_path / 'candidate'
    shutil.copytree(original_root, candidate)
    if variant == 'symlink_root':
        shutil.rmtree(candidate)
        candidate.symlink_to(original_root, target_is_directory=True)
    elif variant == 'symlink_member':
        (candidate / 'result.json').unlink()
        (candidate / 'result.json').symlink_to('context.json')
    elif variant == 'oversized_member':
        _write(candidate / 'observations.jsonl',
               b'X' * (contract.PUBLIC_MANIFEST_MEMBER_LIMITS['observations.jsonl'][0] + 1))
    elif variant == 'unknown_secret_field':
        context = json.loads((candidate / 'context.json').read_bytes())
        context['unknown_secret'] = SECRET
        _write(candidate / 'context.json', _canonical(context))
        _manifest_for(candidate)
    elif variant == 'secret_error_string':
        result = json.loads((candidate / 'result.json').read_bytes())
        result['error'] = SECRET
        _write(candidate / 'result.json', _canonical(result))
        _manifest_for(candidate)
    elif variant == 'unexpected_member':
        _write(candidate / 'unexpected.json', SECRET.encode())
    else:
        (candidate / 'progress.jsonl').unlink()
    parent_fd = _parent_fd(tmp_path)
    try:
        _assert_closed(parent_fd, 'candidate')
        assert _original_snapshot(original_root) == original
    finally:
        os.close(parent_fd)


@pytest.mark.parametrize('variant', ['member_replaced', 'member_changes_during_read'])
def test_controlled_owned_copy_race_refuses_and_preserves_original(tmp_path, variant,
                                                                    monkeypatch):
    original_root = _source(tmp_path)
    original = _original_snapshot(original_root)
    candidate = tmp_path / 'candidate'
    shutil.copytree(original_root, candidate)
    target = candidate / 'context.json'
    target_inode = target.stat().st_ino
    original_read = inspect._copy_read_once
    changed = False

    def mutate_after_first_read(fd, maximum, deadline_ns):
        nonlocal changed
        frame = original_read(fd, maximum, deadline_ns)
        if not changed and os.fstat(fd).st_ino == target_inode:
            changed = True
            if variant == 'member_replaced':
                replacement = candidate / 'replacement.tmp'
                _write(replacement, frame)
                os.replace(replacement, target)
            else:
                with target.open('r+b') as stream:
                    stream.seek(0)
                    stream.write(b'X')
                    stream.flush()
                    os.fsync(stream.fileno())
        return frame

    parent_fd = _parent_fd(tmp_path)
    try:
        monkeypatch.setattr(inspect, '_copy_read_once', mutate_after_first_read)
        assert _python(parent_fd, 'candidate') == 'changed_member'
        assert changed and _original_snapshot(original_root) == original
    finally:
        os.close(parent_fd)


def test_untrusted_nonempty_jsonl_and_bad_cli_name_fail_closed(tmp_path):
    _source(tmp_path)
    candidate = tmp_path / 'candidate'
    shutil.copytree(tmp_path / 'source', candidate)
    _write(candidate / 'physical.jsonl',
           _canonical({'unknown_secret': SECRET}) + b'\n')
    _manifest_for(candidate)
    parent_fd = _parent_fd(tmp_path)
    try:
        _assert_closed(parent_fd, 'candidate')
        bad = _cli(parent_fd, '../' + SECRET)
        assert bad.returncode == 1 and bad.stdout == b'unavailable_context\n'
        assert bad.stderr == b''
    finally:
        os.close(parent_fd)


def _progress_id(number):
    return f'00000000-0000-4000-8000-{number:012x}'


def _sample(role, sequence, **changes):
    instance = {'connector': 1, 'operation_worker': 2, 'owned_service': 3}[role]
    record = dict(
        schema_version='s43-progress-v1', record_id=_progress_id(instance * 100 + sequence),
        issuer_role=role, issuer_instance_id=_progress_id(instance),
        perspective=contract.PROGRESS_ROLE_PERSPECTIVES[role],
        owner_id=_progress_id(4), session_id=_progress_id(5), clock_epoch_id=_progress_id(6),
        graph_id=_progress_id(7), runtime_lock_sha256='c' * 64, operation_id=OPERATION,
        sample_sequence=sequence, observed_monotonic_ns=sequence, stage='exchange',
        reason=None, **dict.fromkeys(contract.PROGRESS_COUNTER_FIELDS))
    record.update(changes)
    return record


def _inspect_progress(tmp_path, records):
    original = _source(tmp_path)
    before = _original_snapshot(original)
    candidate = tmp_path / 'candidate'
    shutil.copytree(original, candidate)
    result = json.loads((candidate / 'result.json').read_bytes())
    result['outcome'] = 'interrupted_unknown'
    _write(candidate / 'result.json', _canonical(result))
    frame = b''.join(_canonical(row) + b'\n' for row in records)
    _write(candidate / 'progress.jsonl', frame)
    _manifest_for(candidate)
    # Derive the positional plan from fixture inputs, never from copied files.
    plan = tuple((r['owner_id'], r['operation_id'], r['graph_id'], r['record_id'])
                 for r in records)
    assert codec.decode_public_jsonl_member(
        (candidate / 'manifest.json').read_bytes(), frame, BUNDLE,
        'progress.jsonl', plan) == records
    snapshot = _original_snapshot(candidate)
    parent = _parent_fd(tmp_path)
    try:
        status = inspect.inspect_owned_public_copy(
            parent, 'candidate', CASE, BUNDLE, OPERATION,
            {**EMPTY_RECORDS, 'progress.jsonl': plan})
    finally:
        os.close(parent)
    assert _original_snapshot(original) == before
    assert _original_snapshot(candidate) == snapshot
    return status


def _full_progress():
    records = []
    for sequence in range(1, 17):
        records.extend([
            _sample('connector', sequence, connection_attempts=1),
            _sample('operation_worker', sequence, tls_outbound_bytes=sequence * 10),
            _sample('owned_service', sequence, tls_outbound_bytes=sequence),
        ])
    return records


def test_owned_progress_interleaved_at_limit(tmp_path):
    assert _inspect_progress(tmp_path, _full_progress()) == 'structural_consistency'


def test_owned_progress_partial_histories_keep_separate_counters(tmp_path):
    records = [
        _sample('operation_worker', 2, http_requests=1),
        _sample('operation_worker', 1, operation_id=_progress_id(8), graph_id=_progress_id(9),
                session_id=_progress_id(10), issuer_instance_id=_progress_id(11), http_requests=0),
        _sample('operation_worker', 6),
        _sample('operation_worker', 7, http_requests=1),
    ]
    assert _inspect_progress(tmp_path, records) == 'structural_consistency'


@pytest.mark.parametrize('change, expected', [
    ({'sample_sequence': 1}, 'ordering'),
    ({'sample_sequence': 3}, 'ordering'),
    ({'http_requests': 0}, 'ordering'),
    ({'tls_outbound_bytes': 10}, 'ordering'),
    ({'issuer_instance_id': _progress_id(9)}, 'identity'),
])
def test_owned_progress_rehashed_producer_conflict(tmp_path, change, expected):
    records = [
        _sample('operation_worker', 1, http_requests=1, tls_outbound_bytes=11),
        _sample('owned_service', 1, server_received_requests=0),
        _sample('operation_worker', 3),
        _sample('connector', 1, connection_attempts=1),
        _sample('operation_worker', 4),
    ]
    records[-1].update(change)
    assert _inspect_progress(tmp_path, records) == expected


@pytest.mark.parametrize('change', [
    {'runtime_lock_sha256': 'd' * 64},
    {'session_id': _progress_id(8)},
    {'clock_epoch_id': _progress_id(8)},
    {'graph_id': _progress_id(8)},
    {'owner_id': _progress_id(8)},
    {'issuer_instance_id': _progress_id(1)},
])
def test_owned_progress_cross_role_conflict(tmp_path, change):
    records = [_sample('connector', 1), _sample('owned_service', 1, **change)]
    assert _inspect_progress(tmp_path, records) == 'identity'


def test_owned_progress_foreign_runtime_even_if_producers_agree(tmp_path):
    records = [_sample(role, 1, runtime_lock_sha256='d' * 64)
               for role in contract.PROGRESS_ROLE_PERSPECTIVES]
    assert _inspect_progress(tmp_path, records) == 'identity'


@pytest.mark.parametrize('all_roles', [False, True])
def test_owned_progress_new_operation_cannot_reset_budget(tmp_path, all_roles):
    records = _full_progress() if all_roles else _full_progress()[::3]
    records.append(_sample('connector', 1, record_id=_progress_id(999),
                           operation_id=_progress_id(8), graph_id=_progress_id(9)))
    assert _inspect_progress(tmp_path, records) == 'budget'


def test_huge_parent_fd_refuses_without_os_exception_or_echo():
    assert inspect.inspect_owned_public_copy(
        10 ** 100, 'candidate', CASE, BUNDLE, OPERATION,
        EMPTY_RECORDS) == 'unavailable_context'
    cli = subprocess.run(
        [sys.executable, '-m', 'recon_cockpit_synthetic.inspect',
         'public-copy', '9999999999', 'candidate', CASE, BUNDLE, OPERATION],
        capture_output=True, timeout=4, check=False)
    assert cli.returncode == 1 and cli.stdout == b'unavailable_context\n'
    assert cli.stderr == b''
