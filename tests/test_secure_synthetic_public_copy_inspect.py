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
