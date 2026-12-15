"""Owned inert public-copy checks. No original reader or case proof."""

import base64
from contextlib import ExitStack
import hashlib
import json
import os
import runpy
import select
import shutil
import stat
import subprocess
import sys

import pytest


def _cli_read_barrier():
    """Test subprocess only. Signal after the first actual context read."""
    module = 'recon_cockpit_synthetic.inspect'
    identity = (int(sys.argv.pop(1)), int(sys.argv.pop(1)))
    reached = False

    def observe(frame, event, value):
        nonlocal reached
        if (event != 'return' or frame.f_code.co_name != '_copy_read_once'
                or frame.f_globals['__spec__'].name != module):
            return
        info = os.fstat(frame.f_locals['opened_fd'])
        if (info.st_dev, info.st_ino) != identity:
            return
        sys.setprofile(None)
        if not value or len(value) != info.st_size:
            raise SystemExit(2)
        reached = True
        # Test handshake on stderr/stdin. Keep the CLI's stdout untouched.
        os.write(2, b'R')
        if os.read(0, 1) != b'C':
            raise SystemExit(2)

    sys.setprofile(observe)
    try:
        runpy.run_module(module, run_name='__main__', alter_sys=True)
    finally:
        sys.setprofile(None)
        if not reached:
            raise SystemExit(2)


if __name__ == '__main__':
    _cli_read_barrier()
    raise SystemExit(2)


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


@pytest.mark.parametrize('member,secondary', [
    ('manifest.json', False), ('context.json', False), ('context.json', True),
])
def test_probe_close_error_releases_every_owned_fd(tmp_path, monkeypatch, capsys,
                                                   member, secondary):
    root = _source(tmp_path)
    original = _original_snapshot(root)
    parent = _parent_fd(tmp_path)
    real_open, real_close = os.open, os.close
    active = {}
    faults = [(member, 'probe')]
    if secondary:
        faults.extend([(member, 'data'), ('manifest.json', 'data'), ('source', 'root')])
    closed = []

    def track_open(name, flags, **kwargs):
        fd = real_open(name, flags, **kwargs)
        assert fd not in active
        kind = 'root' if flags & os.O_DIRECTORY else 'probe' if flags & os.O_PATH else 'data'
        active[fd] = (name, kind)
        return fd

    def close_then_fail(fd):
        # A number can be reused by the next open, but never retried after error.
        assert fd in active and fd != parent
        item = active.pop(fd)
        real_close(fd)
        closed.append(item)
        if item in faults:
            raise OSError(SECRET)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, 'open', track_open)
            patch.setattr(os, 'close', close_then_fail)
            assert _python(parent, 'source') == 'changed_member'
        assert not active, list(active.values())
        assert [item for item in closed if item in faults] == faults
        assert closed.count((member, 'data')) == 1
        assert closed.count(('manifest.json', 'data')) == 1
        assert closed.count(('source', 'root')) == 1
        assert os.path.samestat(os.fstat(parent), tmp_path.stat())
        assert _original_snapshot(root) == original
        assert capsys.readouterr() == ('', '')
    finally:
        for fd in active:
            real_close(fd)
        real_close(parent)


@pytest.mark.parametrize('label', ['allowed', 'invalid', 'restricted', 'unlisted'])
def test_copy_marker_forms_are_finite_and_case_sensitive(label):
    raw = ('RECON_PUBLIC_SYNTHETIC_' + label.upper() + '_V1').encode('ascii')
    encoded = base64.b64encode(raw)
    for text in (raw, encoded):
        lower = [b'\\u%04x' % ch for ch in text]
        upper = [b'\\u%04X' % ch for ch in text]
        mixed = b''.join(code if i % 2 else text[i:i+1] for i, code in enumerate(lower))
        forms = [text, b''.join(lower), b''.join(upper), mixed]
        forms.extend(text[:i] + code + text[i+1:] for i, code in enumerate(upper))
        for form in forms:
            if inspect._copy_has_marker(b'prefix:' + form + b':end') is not True:
                pytest.fail('public marker was missed', pytrace=False)
            if inspect._copy_has_marker(form[:-1]) is not False:
                pytest.fail('truncated marker was matched', pytrace=False)
    for near in (raw.lower(), encoded.swapcase(), b'\\u0072' + raw[1:],
                 b'\\u0055' + encoded[1:].swapcase(), b'\\U0055' + encoded[1:],
                 b'\\u0052' + raw[1:].lower(), b'\\U0052' + raw[1:], b''):
        if inspect._copy_has_marker(near) is not False:
            pytest.fail('unrelated input was matched', pytrace=False)


@pytest.mark.parametrize('interface', ['python', 'cli'])
@pytest.mark.parametrize('delay_at,elapsed_ns,fault,expected', [
    ('source', 1_999_999_999, None, 'structural_consistency'),
    ('source', 2_000_000_000, None, 'budget'),
    ('manifest.json', 2_000_000_001, None, 'budget'),
    ('manifest.json', 2_000_000_000, 'close', 'changed_member'),
    ('source', 2_000_000_000, 'wrong_operation', 'schema'),
])
def test_copy_deadline_includes_final_close(tmp_path, monkeypatch, capsys, interface,
                                            delay_at, elapsed_ns, fault, expected):
    root = _source(tmp_path)
    original = _original_snapshot(root)
    parent = _parent_fd(tmp_path)
    real_open, real_close = os.open, os.close
    active, closed = {}, []
    start = 37_000_000_000

    class Clock:
        now = start

        def monotonic_ns(self):
            return self.now

    clock = Clock()

    def track_open(name, flags, **kwargs):
        fd = real_open(name, flags, **kwargs)
        assert fd != parent and fd not in active
        active[fd] = (name, bool(flags & os.O_PATH))
        return fd

    def close(fd):
        name, probe = active.pop(fd)
        real_close(fd)
        closed.append((name, probe))
        if not probe and name == delay_at:
            clock.now += elapsed_ns
            if fault == 'close':
                raise OSError(SECRET)

    try:
        operation = BUNDLE if fault == 'wrong_operation' else OPERATION
        with monkeypatch.context() as patch:
            patch.setattr(os, 'open', track_open)
            patch.setattr(os, 'close', close)
            patch.setattr(inspect, 'time', clock)
            if interface == 'python':
                result = inspect.inspect_owned_public_copy(
                    parent, 'source', CASE, BUNDLE, operation, EMPTY_RECORDS)
                assert result == expected
            else:
                patch.setattr(sys, 'argv', [
                    'inspect', 'public-copy', str(parent), 'source', CASE, BUNDLE, operation])
                assert inspect._main() == (0 if expected == 'structural_consistency' else 1)
        assert capsys.readouterr() == ('' if interface == 'python' else expected + '\n', '')
        assert clock.now == start + elapsed_ns
        assert not active
        members = ('manifest.json', *contract.PUBLIC_MANIFEST_NAMES)
        assert len(closed) == 2 * len(members) + 1
        assert set(closed) == {(name, probe) for name in members for probe in (False, True)} | {
            ('source', False)}
        assert os.path.samestat(os.fstat(parent), tmp_path.stat())
        assert _original_snapshot(root) == original
    finally:
        for fd in active:
            real_close(fd)
        real_close(parent)


def test_copy_marker_screen_observes_original_deadline(tmp_path, monkeypatch):
    _source(tmp_path)

    class Clock:
        now = 0

        def monotonic_ns(self):
            return self.now

    clock = Clock()

    def expire_during_scan(frame):
        clock.now = 2_000_000_000
        return True

    monkeypatch.setattr(inspect, 'time', clock)
    monkeypatch.setattr(inspect, '_copy_has_marker', expire_during_scan)
    parent = _parent_fd(tmp_path)
    try:
        assert _python(parent, 'source') == 'budget'
    finally:
        os.close(parent)
    assert clock.now == 2_000_000_000


@pytest.mark.parametrize('name', ('manifest.json', *contract.PUBLIC_MANIFEST_NAMES))
def test_copy_screens_before_member_delivery(tmp_path, monkeypatch, capsys, name):
    marker = base64.b64encode(b'RECON_PUBLIC_SYNTHETIC_INVALID_V1')
    _check_member_screen(tmp_path, monkeypatch, capsys, name, marker)


def _check_member_screen(tmp_path, monkeypatch, capture, name, marker):
    original = _source(tmp_path)
    before = _original_snapshot(original)
    candidate = tmp_path / 'candidate'
    shutil.copytree(original, candidate)
    target = candidate / name
    # Only neutral padding ever reaches disk. Use the largest permitted frame
    # for the physical member and leave manifest claims stale on purpose.
    size = 3145728 if name == 'physical.jsonl' else 256
    _write(target, b'.' * size)
    inode = target.stat().st_ino
    real_read = inspect._copy_read_once
    real_member = inspect._copy_member
    sha256 = hashlib.sha256
    reads = []

    def checked_hash(data=b'', **kwargs):
        if marker in data:
            pytest.fail('flagged frame reached hashing', pytrace=False)
        return sha256(data, **kwargs)

    def inject(fd, limit, deadline):
        frame = real_read(fd, limit, deadline)
        reads.append(fd)
        if os.fstat(fd).st_ino != inode:
            return frame
        return frame[:-len(marker)] + marker

    def require_early_refusal(directory, member, limit, deadline):
        result = real_member(directory, member, limit, deadline)
        if member == name:
            os.close(result[0])
            pytest.fail('flagged frame delivered to decoder boundary', pytrace=False)
        return result

    monkeypatch.setattr(inspect, '_copy_read_once', inject)
    monkeypatch.setattr(inspect, '_copy_member', require_early_refusal)
    monkeypatch.setattr(hashlib, 'sha256', checked_hash)
    parent = _parent_fd(tmp_path)
    try:
        monkeypatch.setattr(sys, 'argv', [
            'inspect', 'public-copy', str(parent), 'candidate', CASE, BUNDLE, OPERATION])
        order = ('manifest.json', *contract.PUBLIC_MANIFEST_NAMES)
        for interface in ('python', 'cli_entry'):
            reads.clear()
            if interface == 'python':
                assert _python(parent, 'candidate') == 'schema'
            else:
                assert inspect._main() == 1
            out, err = capture.readouterr()
            if out != ('' if interface == 'python' else 'schema\n') or err:
                pytest.fail('unexpected public copy output', pytrace=False)
            assert len(reads) == len(set(reads)) == order.index(name) + 1
            for fd in reads:
                with pytest.raises(OSError):
                    os.fstat(fd)
    finally:
        os.close(parent)
    assert _original_snapshot(original) == before


def block_k04_diagnostic_io(patch):
    def refuse(*args, **kwargs):
        pytest.fail('diagnostic reached hash or write boundary', pytrace=False)

    patch.setattr(hashlib, 'sha256', refuse)
    patch.setattr(os, 'write', refuse)
    patch.setattr(os, 'open', refuse)



def check_k04_retained(tmp_path, monkeypatch, capture, encoded):
    """Observe the reader's actual screen on matching and conflicting reviews."""
    members = ('manifest.json', 'authority.jsonl', 'bindings.jsonl', 'context.json',
               'observations.jsonl', 'physical.jsonl', 'progress.jsonl', 'result.json',
               'transactions.jsonl')
    assert members[1:] == contract.PUBLIC_MANIFEST_NAMES
    plan = _review_expectations()[3]['observations.jsonl']
    screen = inspect._copy_has_marker
    for view, other in (('terminal', 'graphical'), ('graphical', 'terminal')):
        for conflict in (False, True):
            root = tmp_path / (view + ('-conflict' if conflict else '-matching'))
            root.mkdir(mode=0o700)
            action, approval, lease = _review_history(view)
            if conflict:
                approval['payload']['review_view'] = other
            checked = []

            def observe(frame):
                checked.append(frame)
                return screen(frame)

            with monkeypatch.context() as patch:
                patch.setattr(inspect, '_copy_has_marker', observe)
                result = _inspect_history(root, 'observations.jsonl', [action, approval],
                                          plan, history=[lease], review_case='S4-K04')
            assert result == ('identity' if conflict else 'structural_consistency')
            retained = root / 'candidate'
            assert set(os.listdir(retained)) == set(members)
            if checked != [(retained / name).read_bytes() for name in members]:
                pytest.fail('incomplete public output screen', pytrace=False)
            if capture.readouterr() != ('', ''):
                pytest.fail('unexpected review output', pytrace=False)

    # Escape the final padding character of the unlisted public declaration.
    assert encoded.endswith(b'==')
    marked = encoded[:-1] + b'\\u003d'
    for index, name in enumerate(members):
        root = tmp_path / f'member-{index}'
        root.mkdir(mode=0o700)
        with monkeypatch.context() as patch:
            _check_member_screen(root, patch, capture, name, marked)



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


def test_copy_second_read_disagreement_still_reports_change(tmp_path, monkeypatch):
    root = _source(tmp_path)
    inode = (root / 'context.json').stat().st_ino
    real_read = inspect._copy_read_once
    reads = 0

    def disagree(fd, limit, deadline):
        nonlocal reads
        frame = real_read(fd, limit, deadline)
        if os.fstat(fd).st_ino == inode:
            reads += 1
            if reads == 2:
                marker = b'RECON_PUBLIC_SYNTHETIC_ALLOWED_V1'
                return frame[:-len(marker)] + marker
        return frame

    monkeypatch.setattr(inspect, '_copy_read_once', disagree)
    parent = _parent_fd(tmp_path)
    try:
        assert _python(parent, 'source') == 'changed_member'
        assert reads == 2
    finally:
        os.close(parent)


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
    _mutate_stable_copy(candidate, original_root, variant, rehash=True)
    parent_fd = _parent_fd(tmp_path)
    try:
        _assert_closed(parent_fd, 'candidate')
        assert _original_snapshot(original_root) == original
    finally:
        os.close(parent_fd)


def _mutate_stable_copy(candidate, original_root, variant, *, rehash):
    if variant == 'symlink_root':
        shutil.rmtree(candidate)
        candidate.symlink_to(original_root, target_is_directory=True)
    elif variant == 'symlink_member':
        (candidate / 'result.json').unlink()
        (candidate / 'result.json').symlink_to('context.json')
    elif variant == 'oversized_member':
        _write(candidate / 'observations.jsonl',
               b'X' * (contract.PUBLIC_MANIFEST_MEMBER_LIMITS['observations.jsonl'][0] + 1))
    elif variant in ('unknown_secret_field', 'secret_error_string'):
        name, key = (('context.json', 'unknown_secret') if variant == 'unknown_secret_field'
                     else ('result.json', 'error'))
        record = json.loads((candidate / name).read_bytes())
        record[key] = SECRET
        frame = _canonical(record)
        _write(candidate / name, frame)
        if rehash:
            _manifest_for(candidate)
        else:
            # Check the field rejection independently of any digest mismatch.
            with pytest.raises(codec.ResultCodecError) as caught:
                if name == 'context.json':
                    codec.decode_case_context_record(frame, CASE, BUNDLE)
                else:
                    codec.decode_public_result(frame, OPERATION)
            if caught.value.args != ('invalid_shape',):
                pytest.fail('unexpected injected field diagnostic', pytrace=False)
            # Reach the closed decoder without hashing the injected field.
            path = candidate / 'manifest.json'
            manifest = json.loads(path.read_bytes())
            entry, = (e for e in manifest['members'] if e['name'] == name)
            manifest['total_bytes'] += len(frame) - entry['bytes']
            entry['bytes'] = len(frame)
            _write(path, codec.encode_public_manifest_record(manifest, BUNDLE))
    elif variant == 'unexpected_member':
        _write(candidate / 'unexpected.json', SECRET.encode())
    elif variant == 'missing_member':
        (candidate / 'progress.jsonl').unlink()
    else:
        raise AssertionError('unexpected mutation')


def _custody_snapshot(source, root_fd, members, *, authority_limit=4096):
    """Cross-check the original paths and the descriptors held across all runs."""
    def facts(info):
        return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
                info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    root = os.fstat(root_fd)
    assert facts(root) == facts(source.lstat())
    assert stat.S_ISDIR(root.st_mode) and stat.S_IMODE(root.st_mode) == 0o700
    assert set(os.listdir(root_fd)) == set(members)
    snapshot = {'root': facts(root)}
    for name, fd in members.items():
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
        assert before.st_nlink == 1 and before.st_uid == root.st_uid == os.geteuid()
        assert facts(before) == facts((source / name).lstat())
        cap = authority_limit if name == 'authority.jsonl' else 4096
        assert before.st_size <= cap  # These inert fixtures only.
        frame = os.pread(fd, cap + 1, 0)
        assert len(frame) == before.st_size
        assert facts(before) == facts(os.fstat(fd)) == facts((source / name).lstat())
        snapshot[name] = (facts(before), frame)
    assert facts(root) == facts(os.fstat(root_fd)) == facts(source.lstat())
    return snapshot


def _paused_cli(parent, name, identity, mutate):
    # Fixed child bootstrap from the test tree, never a production option.
    bootstrap = ('import runpy; runpy.run_path("tests/test_secure_synthetic_public_copy_inspect.py", '
                 'run_name="__main__")')
    command = [sys.executable, '-B', '-c', bootstrap, str(identity.st_dev), str(identity.st_ino),
               'public-copy', str(parent), name, CASE, BUNDLE, OPERATION]
    with subprocess.Popen(command, cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          pass_fds=(parent,), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        try:
            if (not select.select([child.stderr], [], [], 4)[0]
                    or os.read(child.stderr.fileno(), 1) != b'R'):
                pytest.fail('missing CLI read barrier', pytrace=False)
            mutate()
            out, err = child.communicate(b'C', timeout=4)
            return subprocess.CompletedProcess(command, child.returncode, out, err)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=4)


def _race_interface(parent, candidate, variant, interface, monkeypatch):
    target = candidate / 'context.json'
    original = target.read_bytes()
    initial = target.lstat()
    changed = False

    def change():
        nonlocal changed
        assert not changed and os.path.samestat(initial, target.lstat())
        if variant == 'member_replaced':
            replacement = candidate / 'replacement.tmp'
            _write(replacement, original)
            os.replace(replacement, target)
        else:
            assert variant == 'member_changes_during_read'
            with target.open('r+b') as stream:
                stream.write(b'X')
                stream.flush()
                os.fsync(stream.fileno())
        changed = True

    if interface == 'cli':
        result = _paused_cli(parent, candidate.name, initial, change)
    else:
        read = inspect._copy_read_once

        def after_read(fd, maximum, deadline_ns):
            frame = read(fd, maximum, deadline_ns)
            if not changed and os.path.samestat(initial, os.fstat(fd)):
                assert frame == original
                change()
            return frame

        with monkeypatch.context() as patch:
            patch.setattr(inspect, '_copy_read_once', after_read)
            result = _python(parent, candidate.name)
    assert changed
    if variant == 'member_replaced':
        assert not os.path.samestat(initial, target.lstat())
        assert target.read_bytes() == original
    else:
        assert os.path.samestat(initial, target.lstat())
        assert target.read_bytes() == b'X' + original[1:] != original
    return result


def check_v04_copies(tmp_path, monkeypatch, capfd, expected):
    """Exercise both offline interfaces on distinct copies of one inert source."""
    source = _source(tmp_path)
    checked = []
    with ExitStack() as stack:
        parent = _parent_fd(tmp_path)
        stack.callback(os.close, parent)
        root_fd = _parent_fd(source)
        stack.callback(os.close, root_fd)
        members = {}
        for name in ('manifest.json', *contract.PUBLIC_MANIFEST_NAMES):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            stack.callback(os.close, fd)
            members[name] = fd
        assert len(members) == 9
        baseline = _custody_snapshot(source, root_fd, members)
        for variant, reason in (('control', 'structural_consistency'), *expected):
            for interface in ('python', 'cli'):
                candidate = tmp_path / (interface + '_' + variant)
                shutil.copytree(source, candidate)
                if variant in ('member_replaced', 'member_changes_during_read'):
                    result = _race_interface(parent, candidate, variant, interface, monkeypatch)
                else:
                    if variant != 'control':
                        _mutate_stable_copy(candidate, source, variant, rehash=False)
                    read = _python if interface == 'python' else _cli
                    result = read(parent, candidate.name)
                assert _custody_snapshot(source, root_fd, members) == baseline
                if capfd.readouterr() != ('', ''):
                    pytest.fail('unexpected output from copy check', pytrace=False)
                if interface == 'python':
                    if result != reason:
                        pytest.fail(f'wrong Python result for {variant}', pytrace=False)
                    python_reason = result
                else:
                    if (result.returncode != int(variant != 'control') or result.stderr
                            or result.stdout != (python_reason + '\n').encode('ascii')):
                        pytest.fail(f'wrong CLI result for {variant}', pytrace=False)
            if variant != 'control':
                checked.append((variant, python_reason))
    return tuple(checked)


@pytest.mark.parametrize('variant,interface', [
    pytest.param('member_replaced', 'python', id='member_replaced'),
    pytest.param('member_changes_during_read', 'python', id='member_changes_during_read'),
    ('member_replaced', 'cli_entry'),
    ('member_changes_during_read', 'cli_entry'),
])
def test_controlled_owned_copy_race_refuses_and_preserves_original(tmp_path, variant,
                                                                 interface, monkeypatch, capsys):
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
        if interface == 'python':
            assert _python(parent_fd, 'candidate') == 'changed_member'
        else:
            # Keep the change at the same read boundary in the CLI entry point.
            monkeypatch.setattr(sys, 'argv', [
                'inspect', 'public-copy', str(parent_fd), 'candidate', CASE, BUNDLE, OPERATION])
            assert inspect._main() == 1
            captured = capsys.readouterr()
            assert (captured.out, captured.err) == ('changed_member\n', '')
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


def _inspect_history(tmp_path, member, records, plan, *, history=(), outcome='interrupted_unknown',
                     graphical=False, recovery=False, progress=(), physical=(), review_case=None,
                     recovery_runtime='c' * 64, fault_variant=None):
    original = _source(tmp_path)
    before = _original_snapshot(original)
    candidate = tmp_path / 'candidate'
    shutil.copytree(original, candidate)
    if fault_variant is not None:
        _fault_context(candidate, fault_variant)
    elif recovery:
        context = json.loads((candidate / 'context.json').read_bytes())
        parent_id, variant = {
            'contenders': ('S43-AUTH01', 'distinct_actions_final_allowance'),
            'reserved': ('S43-AUTH02', 'broker_restart_after_reservation'),
            'released': ('S43-AUTH03', 'broker_restart_after_release'),
            True: ('S43-AUTH04', 'broker_restart_after_completion_before_ack'),
        }[recovery]
        context.update(parent_id=parent_id, variant_id=variant, runtime_lock_sha256=recovery_runtime,
                       node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[{variant}]')
        _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    elif review_case:
        context = json.loads((candidate / 'context.json').read_bytes())
        variant, node = {
            'S4-A01': ('terminal', 'k01'), 'S4-K04': ('both_review_views', 'k04')
        }[review_case]
        context.update(parent_id=review_case, variant_id=variant,
                       node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_{node}[{variant}]')
        _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    elif graphical:
        context = json.loads((candidate / 'context.json').read_bytes())
        context.update(review_view='graphical', variant_id='graphical',
                       node_id='tests/test_secure_synthetic_custody_linux.py::test_s43_k01[graphical]')
        _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    result = json.loads((candidate / 'result.json').read_bytes())
    result['outcome'] = outcome
    if outcome == 'ready':
        result.update(http_status=200, service_status='ready',
                      service_identifier='recon-owned-status-v1')
    elif outcome in ('authentication_refused', 'authorization_refused'):
        result['http_status'] = 401 if outcome == 'authentication_refused' else 403
    _write(candidate / 'result.json', _canonical(result))
    authority_plan = []
    for row in history:
        if row['schema_version'] == 's43-roe-v1':
            authority_plan.append(('roe', row['engagement_id']))
            continue
        subject = row['engagement_id'], row['operation_id'], row['lease_id']
        if row['schema_version'] == 's43-lease-v1':
            authority_plan.append(('lease', *subject))
        else:
            authority_plan.append(('event', *subject, row['event_id']))
    authority_frame = b''.join(_canonical(row) + b'\n' for row in history)
    if history:
        _write(candidate / 'authority.jsonl', authority_frame)
    expected = {**EMPTY_RECORDS, member: plan, 'authority.jsonl': tuple(authority_plan)}
    if physical:
        assert member != 'physical.jsonl'
        expected['physical.jsonl'] = tuple(
            (selector, row['subject_owner_id'], row['operation_id'], row['graph_id'], row['receipt_id'])
            for selector, row in physical)
        physical_frame = b''.join(_canonical(row) + b'\n' for _, row in physical)
        _write(candidate / 'physical.jsonl', physical_frame)
    if progress:
        assert member != 'progress.jsonl'
        expected['progress.jsonl'] = _progress_plan(progress)
        progress_frame = b''.join(_canonical(row) + b'\n' for row in progress)
        _write(candidate / 'progress.jsonl', progress_frame)
    frame = b''.join(_canonical(row) + b'\n' for row in records)
    _write(candidate / member, frame)
    _manifest_for(candidate)
    assert codec.decode_public_jsonl_member(
        (candidate / 'manifest.json').read_bytes(), frame, BUNDLE,
        member, plan) == records
    if history:
        assert codec.decode_public_jsonl_member(
            (candidate / 'manifest.json').read_bytes(), authority_frame, BUNDLE,
            'authority.jsonl', tuple(authority_plan)) == list(history)
    if progress:
        assert codec.decode_public_jsonl_member(
            (candidate / 'manifest.json').read_bytes(), progress_frame, BUNDLE,
            'progress.jsonl', expected['progress.jsonl']) == list(progress)
    if physical:
        assert codec.decode_public_jsonl_member(
            (candidate / 'manifest.json').read_bytes(), physical_frame, BUNDLE,
            'physical.jsonl', expected['physical.jsonl']) == [row for _, row in physical]
    snapshot = _original_snapshot(candidate)
    parent = _parent_fd(tmp_path)
    try:
        if member == 'transactions.jsonl':
            # The standalone CLI cannot infer a caller's plan from untrusted data.
            reason = 'budget' if recovery == 'contenders' and len(records) > 51 and not history else 'schema'
            assert _python(parent, 'candidate') == reason
            cli = _cli(parent, 'candidate')
            assert (cli.returncode, cli.stdout, cli.stderr) == (1, (reason + '\n').encode(), b'')
        status = inspect.inspect_owned_public_copy(
            parent, 'candidate', CASE, BUNDLE, OPERATION, expected)
    finally:
        os.close(parent)
    assert _original_snapshot(original) == before
    assert _original_snapshot(candidate) == snapshot
    return status


def _profile_copy(tmp_path, parent_id):
    source = _source(tmp_path)
    candidate = tmp_path / 'candidate'
    shutil.copytree(source, candidate)
    if parent_id != 'S4-K01':
        variant = {
            'S43-AUTH01': 'distinct_actions_final_allowance',
            'S43-AUTH02': 'broker_restart_after_reservation',
            'S43-AUTH03': 'broker_restart_after_release',
            'S43-AUTH04': 'broker_restart_after_completion_before_ack',
        }[parent_id]
        context = json.loads((source / 'context.json').read_bytes())
        context.update(parent_id=parent_id, variant_id=variant,
                       node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[{variant}]')
        _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
        _manifest_for(candidate)
    return candidate


@pytest.mark.parametrize('profile,member,cap', [
    ('S4-K01', 'authority.jsonl', 393344), ('S43-AUTH01', 'authority.jsonl', 393344),
    ('S4-K01', 'bindings.jsonl', 45312), ('S43-AUTH02', 'bindings.jsonl', 45312),
    ('S4-K01', 'context.json', 3072), ('S43-AUTH03', 'context.json', 3072),
    ('S4-K01', 'observations.jsonl', 98336), ('S43-AUTH04', 'observations.jsonl', 98336),
    ('S43-AUTH01', 'physical.jsonl', 2196528), ('S43-AUTH02', 'physical.jsonl', 2192430),
    ('S43-AUTH01', 'transactions.jsonl', 104499), ('S43-AUTH03', 'transactions.jsonl', 102450),
    ('S43-AUTH04', 'progress.jsonl', 49200), ('S4-K01', 'progress.jsonl', 65536),
])
@pytest.mark.parametrize('extra', [0, 1])
def test_profile_member_before_read(tmp_path, monkeypatch, capsys, profile, member, cap, extra):
    candidate = _profile_copy(tmp_path, profile)
    # Stale declaration. Actual file size governs the descriptor probe.
    _write(candidate / member, b'.' * (cap + extra))
    source = tmp_path / 'source'
    before = _original_snapshot(source), _original_snapshot(candidate)
    inode = (candidate / member).stat().st_ino
    opened, reads = [], []
    real_open, real_read = os.open, inspect._copy_read_once

    def capture_open(name, flags, *args, **kwargs):
        fd = real_open(name, flags, *args, **kwargs)
        if name == member:
            opened.append((fd, bool(flags & os.O_PATH)))
        return fd

    def capture_read(fd, maximum, deadline):
        if os.fstat(fd).st_ino == inode:
            reads.append(maximum)
        return real_read(fd, maximum, deadline)

    parent = _parent_fd(tmp_path)
    try:
        monkeypatch.setattr(os, 'open', capture_open)
        monkeypatch.setattr(inspect, '_copy_read_once', capture_read)
        monkeypatch.setattr(sys, 'argv', ['inspect', 'public-copy', str(parent), 'candidate', CASE, BUNDLE, OPERATION])
        # At the exact cap, invalid context padding reaches the context codec.
        reason = 'oversize' if extra else ('schema' if member == 'context.json' else 'custody')
        for cli in (False, True):
            opened.clear()
            reads.clear()
            if cli:
                assert inspect._main() == 1
                assert capsys.readouterr() == (reason + '\n', '')
            else:
                assert _python(parent, 'candidate') == reason
            assert [probe for _, probe in opened] == ([True] if extra else [True, False])
            assert reads == ([] if extra else [cap])
            for fd, _ in opened:
                with pytest.raises(OSError):
                    os.fstat(fd)
    finally:
        os.close(parent)
    assert before == (_original_snapshot(source), _original_snapshot(candidate))


@pytest.mark.parametrize('member,count,width', [
    ('physical.jsonl', 1070, 2048), ('transactions.jsonl', 50, 2048), ('progress.jsonl', 48, 1024),
])
@pytest.mark.parametrize('change', ['edge', 'count', 'interior', 'unterminated'])
def test_profile_lines_before_decode(tmp_path, monkeypatch, capsys, member, count, width, change):
    candidate = _profile_copy(tmp_path, 'S43-AUTH04')
    # Inert, deliberately invalid JSON. Only in-budget input may reach the codec.
    if change in ('edge', 'count'):
        frame = (b'.' * width + b'\n') + b'.\n' * (count - 1 + int(change == 'count'))
    else:
        frame = b'.\n' + b'.' * (width + 1) + (b'\n.\n' if change == 'interior' else b'')
    _write(candidate / member, frame)
    _manifest_for(candidate)
    records = {**EMPTY_RECORDS, member: ((CASE, OPERATION),) * frame.count(b'\n')}
    real_decode = codec.decode_public_jsonl_member
    decoded = []

    def capture_decode(manifest, data, bundle, name, expected):
        if name == member:
            decoded.append(name)
        return real_decode(manifest, data, bundle, name, expected)

    monkeypatch.setattr(codec, 'decode_public_jsonl_member', capture_decode)
    parent = _parent_fd(tmp_path)
    try:
        reason = 'schema' if change == 'edge' else 'budget'
        assert inspect.inspect_owned_public_copy(parent, 'candidate', CASE, BUNDLE, OPERATION, records) == reason
        monkeypatch.setattr(sys, 'argv', ['inspect', 'public-copy', str(parent), 'candidate', CASE, BUNDLE, OPERATION])
        assert inspect._main(expected_copy=(CASE, BUNDLE, OPERATION, records)) == 1
        assert capsys.readouterr() == (reason + '\n', '')
        assert decoded == ([member, member] if change == 'edge' else [])
    finally:
        os.close(parent)


def test_profile_context_before_later_members(tmp_path, monkeypatch):
    _profile_copy(tmp_path, 'S43-AUTH02')
    mapping = ('S4-K01', 'terminal', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]')
    pins = mapping, 'a' * 64, 'c' * 64, 'b' * 64, ()
    seen = []
    real_member = inspect._copy_member

    def capture_member(directory, name, maximum, deadline):
        seen.append(name)
        return real_member(directory, name, maximum, deadline)

    monkeypatch.setattr(inspect, '_copy_member', capture_member)
    parent = _parent_fd(tmp_path)
    try:
        assert inspect.inspect_owned_public_copy(
            parent, 'candidate', CASE, BUNDLE, OPERATION, EMPTY_RECORDS, expected_inputs=pins) == 'identity'
        assert seen == ['manifest.json', 'authority.jsonl', 'bindings.jsonl', 'context.json']
    finally:
        os.close(parent)


def _progress_plan(records):
    # Derive the positional plan from fixture inputs, never from copied files.
    return tuple((r['owner_id'], r['operation_id'], r['graph_id'], r['record_id'])
                 for r in records)


def _inspect_progress(tmp_path, records):
    return _inspect_history(tmp_path, 'progress.jsonl', records, _progress_plan(records))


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


def _lookup(number, *, prior=False):
    return dict(
        schema_version='s43-lookup-observed-v1', record_id=_progress_id(number),
        owner_id=_progress_id(1 if prior else 4), session_id=_progress_id(2 if prior else 5),
        issuer_instance_id=_progress_id(3 if prior else 6), clock_epoch_id=_progress_id(7),
        operation_id=_progress_id(8) if prior else OPERATION, runtime_lock_sha256='c' * 64,
        observed_monotonic_ns=number, status='absent', lease_id=None,
        closure_event_id=None, completion_event_id=None, result_operation_id=None)


def _witness(number):
    return dict(
        schema_version='s43-transaction-witness-v1', record_id=_progress_id(number),
        writer_id=_progress_id(20), call_id=_progress_id(21), ordinal=1,
        method='recover_owner', barrier='call_entered', event_ids=[], transaction_result=None)


def _allowance_calls():
    methods = ('adopt_roe', 'prepare_lease', 'prepare_lease', 'reserve', 'reserve',
               'release', 'observe_exchange', 'observe_result', 'close_lease',
               'recover_owner', 'close_lease', 'reserve')
    return [dict(_witness(100 + i), method=method, ordinal=i + 1,
                 call_id=_progress_id(200 + i)) for i, method in enumerate(methods)]


def _allowance():
    uid = _progress_id
    return dict(schema_version='s43-allowance-observed-v1', record_id=uid(11),
                owner_id=uid(4), session_id=uid(5), writer_id=uid(20), clock_epoch_id=uid(38),
                engagement_id=uid(32), store_id=uid(13), runtime_lock_sha256='c' * 64,
                last_event_sha256='d' * 64, last_event_sequence=8, revision=1, generation=0,
                observed_monotonic_ns=100, reservation_count=1, next_reservation_fits=False,
                budgets=dict(contract.EVENT_BUDGET_VECTOR))


def _allowance_plan(row):
    return ('allowance_observed', row['owner_id'], row['session_id'], row['writer_id'],
            row['engagement_id'], row['store_id'], row['clock_epoch_id'], row['record_id'])


@pytest.mark.parametrize('count', [0, 1, 63, 64])
def test_allowance_budget_boundary(count):
    row = dict(_allowance(), reservation_count=count, budgets=dict(contract.ROE_BUDGET_MAXIMA),
               next_reservation_fits=count < 64)
    plan = (_allowance_plan(row),)
    decode = codec.decode_public_transactions_jsonl
    assert decode(_canonical(row) + b'\n', plan) == [row]
    with pytest.raises(codec.ResultCodecError, match='invalid_result'):
        decode(_canonical(dict(row, next_reservation_fits=count == 64)) + b'\n', plan)


@pytest.mark.parametrize('key,unit', contract.EVENT_BUDGET_VECTOR)
def test_allowance_each_budget_independently_limits_next(key, unit):
    row = dict(_allowance(), budgets=dict(contract.ROE_BUDGET_MAXIMA))
    plan = (_allowance_plan(row),)
    for delta in (-1, 0):
        row['budgets'][key] = 2 * unit + delta
        row['next_reservation_fits'] = delta == 0
        assert codec.decode_public_transactions_jsonl(_canonical(row) + b'\n', plan) == [row]
        row['next_reservation_fits'] = delta != 0
        with pytest.raises(codec.ResultCodecError, match='invalid_result'):
            codec.decode_public_transactions_jsonl(_canonical(row) + b'\n', plan)


@pytest.mark.parametrize('change', [
    {'schema_version': 's43-allowance-observed-v2'}, {'extra': 0}, {'record_id': 'bad'},
    {'revision': 0}, {'generation': True}, {'last_event_sequence': 0},
    {'observed_monotonic_ns': 2**63}, {'reservation_count': -1}, {'reservation_count': 65},
    {'reservation_count': True}, {'next_reservation_fits': 0}, {'runtime_lock_sha256': 'A' * 64},
    {'last_event_sha256': 'a' * 63}, {'budgets': {}},
    {'budgets': dict(contract.EVENT_BUDGET_VECTOR, runtime_ms=320001)},
    {'budgets': dict(contract.EVENT_BUDGET_VECTOR, connections=True)},
])
def test_allowance_closed_grammar(change):
    row = _allowance()
    with pytest.raises(codec.ResultCodecError):
        codec.decode_public_transactions_jsonl(
            _canonical(dict(row, **change)) + b'\n', (_allowance_plan(row),))


def test_allowance_canonical_frame_and_selectors():
    row = _allowance()
    claim = _allowance_plan(row)
    frame = _canonical(row) + b'\n'
    decode = codec.decode_public_transactions_jsonl
    for i in range(1, 8):
        with pytest.raises(codec.ResultCodecError, match='wrong_subject'):
            decode(frame, (claim[:i] + (_progress_id(99),) + claim[i+1:],))
    for bad in (claim[:4], claim[:-1], ('transaction_witness', *claim[1:]),
                ('lookup_observed', *claim[1:]), (*claim[:-1], object()), (object(), *claim[1:])):
        with pytest.raises(codec.ResultCodecError, match='invalid_shape'):
            decode(None, (bad,))
    for bad in (b' ' + frame, frame[:-1], b'{"generation":0,' + frame[1:],
                frame.replace(b'"actions":1', b'"actions":[1]'), b'{' + b' ' * 2048 + b'\n'):
        with pytest.raises(codec.ResultCodecError):
            decode(bad, (claim,))
    with pytest.raises(codec.ResultCodecError):
        decode(_canonical(_witness(77)) + b'\n', (claim,))
    with pytest.raises(codec.ResultCodecError):
        decode(frame, (('transaction_witness', *claim[1:4]),))


def test_allowance_cap_before_parsing(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail('oversized allowance reached the parser')

    claim = _allowance_plan(_allowance())
    with monkeypatch.context() as patch:
        patch.setattr(codec.json, 'loads', unexpected)
        with pytest.raises(codec.ResultCodecError, match='invalid_encoding'):
            codec.decode_public_transactions_jsonl(b' ' * 2049 + b'\n', (claim,))
    for name in EMPTY_RECORDS:
        if name != 'transactions.jsonl':
            assert inspect._copy_plan({**EMPTY_RECORDS, name: (claim,)}) is None
    for tag in ('lookup_observed', 'transaction_witness', object()):
        plan = {**EMPTY_RECORDS, 'transactions.jsonl': ((tag, *claim[1:]),)}
        assert inspect._copy_plan(plan) is None



def _inspect_transactions(tmp_path, records, **options):
    plan = tuple(
        _allowance_plan(r) if r['schema_version'] == 's43-allowance-observed-v1' else
        ('lookup_observed', r['owner_id'], r['operation_id'], r['record_id'])
        if r['schema_version'] == 's43-lookup-observed-v1' else
        ('transaction_witness', r['writer_id'], r['call_id'], r['record_id'])
        for r in records)
    return _inspect_history(tmp_path, 'transactions.jsonl', records, plan, **options)


def _closed_lookup(kind, *, historical=False):
    # A partial, synthetic export. The lookup has a different observer than the
    # historical lease, and terminal event order comes from sequence, not lines.
    uid = _progress_id
    lookup = dict(_lookup(10, prior=historical), status='closed',
                  lease_id=uid(30), closure_event_id=uid(31))
    operation = lookup['operation_id']
    lease = dict(
        schema_version='s43-lease-v1', engagement_id=uid(32), revision=1, generation=0,
        roe_sha256='a' * 64, lease_id=uid(30), operation_id=operation,
        broker_id=uid(33), store_owner_id=uid(34), session_id=uid(35), reviewer_id=uid(36),
        approval_id=uid(37), clock_epoch_id=uid(38), credential_reference=uid(39),
        fixture_id='allowed', review_view='terminal', action_sha256='b' * 64,
        prepared_utc='2026-01-01T00:00:01.000000Z', expires_utc='2026-01-01T00:00:30.000000Z',
        request_template_sha256='d' * 64, operation_profile_sha256=contract.ROE_PROFILE_SHA256,
        runtime_lock_sha256='c' * 64, trust_sha256='e' * 64, state='closed', close_kind=kind,
        cancel_requested=False, reservation_id=None, operation_started_ns=None,
        work_deadline_ns=None, cleanup_deadline_ns=None, closure_event_id=uid(31),
        release_event_id=None, completion_event_id=None)
    if kind != 'unadmitted':
        lease.update(reservation_id=uid(40), operation_started_ns=0,
                     work_deadline_ns=4000000000, cleanup_deadline_ns=5000000000)
    event = dict(
        schema_version='s43-event-v1', transaction_id=uid(41), engagement_id=uid(32),
        revision=1, generation=0, actor_owner_id=uid(34), actor_session_id=uid(35),
        operation_id=operation, lease_id=uid(30), recorded_utc='2026-01-01T00:00:02.000000Z')
    history = [lease]
    previous = 'a' * 64
    if kind == 'completed':
        lease['completion_event_id'] = uid(42)
        lookup.update(completion_event_id=uid(42), result_operation_id=operation)
        result = dict(schema_version='1', operation_id=operation, outcome='tls_refused',
                      service_identifier=None, service_status=None, http_status=None)
        observed = dict(event, event_id=uid(43), transaction_id=uid(44), sequence=4,
                        previous_event_sha256=previous, kind='result_observed',
                        details={'result': result})
        recorded = dict(event, event_id=uid(42), sequence=5, kind='result_recorded',
                        previous_event_sha256=hashlib.sha256(_canonical(observed)).hexdigest(),
                        details={'observation_event_id': uid(43),
                                 'result_sha256': hashlib.sha256(_canonical(result)).hexdigest()})
        previous = hashlib.sha256(_canonical(recorded)).hexdigest()
        history.extend((observed, recorded))
    closed = dict(event, event_id=uid(31), sequence=6, previous_event_sha256=previous,
                  kind='lease_closed', details={'cleanup_observation_id': uid(45),
                                               'close_kind': kind,
                                               'completion_event_id': lease['completion_event_id']})
    return lookup, [*history, closed]


def _lookup_lifecycle():
    """One interrupted lease with an explicit cancellation and non-HTTP observation."""
    lookup, (lease, closed) = _closed_lookup('interrupted_unknown')
    uid = _progress_id
    lease.update(cancel_requested=True, release_event_id=uid(54))
    mutable = {
        'state', 'cancel_requested', 'close_kind', 'reservation_id', 'release_event_id',
        'completion_event_id', 'closure_event_id', 'operation_started_ns', 'work_deadline_ns',
        'cleanup_deadline_ns',
    }
    immutable = {k: v for k, v in lease.items() if k not in mutable}
    vector = dict(contract.EVENT_BUDGET_VECTOR)

    def event(number, kind, **details):
        return dict(closed, kind=kind, details=details, event_id=uid(number),
                    transaction_id=uid(number + 1))

    prepared = event(50, 'lease_prepared',
                     lease_binding_sha256=hashlib.sha256(_canonical(immutable)).hexdigest())
    reserved = event(52, 'allowance_reserved', reservation_id=lease['reservation_id'],
                     operation_started_ns=0, work_deadline_ns=4000000000,
                     cleanup_deadline_ns=5000000000, reserved=vector, usage_after=vector)
    released = event(54, 'credential_released', reservation_id=lease['reservation_id'],
                     tls_observation_id=uid(62))
    exchange = event(56, 'exchange_observed', release_event_id=uid(54),
                     phase='pre_write', progress_observation_id=uid(63))
    cancelled = event(58, 'cancellation_requested', reason='operator_cancel')
    observed = event(60, 'result_observed', result=dict(
        schema_version='1', operation_id=lease['operation_id'], outcome='cancelled',
        service_identifier=None, service_status=None, http_status=None))
    return lookup, lease, [prepared, reserved, released, exchange, cancelled, observed, closed]


def _allowance_history():
    """Failed synthetic prefix. The original lease was closed without a release."""
    uid = _progress_id
    snapshot = _allowance()
    _, (winner, closed) = _closed_lookup('unreleased')
    roe = dict(_engagement_policy(winner), budgets=snapshot['budgets'].copy())
    winner['roe_sha256'] = hashlib.sha256(_canonical(roe)).hexdigest()
    reserved = _lookup_lifecycle()[2][1]
    reserved.update(sequence=4, previous_event_sha256='f' * 64)
    closed.update(sequence=5, previous_event_sha256=hashlib.sha256(_canonical(reserved)).hexdigest())
    loser = dict(_closed_lookup('unadmitted')[1][0], operation_id=uid(80), lease_id=uid(81),
                 closure_event_id=uid(82), approval_id=uid(83), credential_reference=uid(84),
                 cancel_requested=True, action_sha256='f' * 64, roe_sha256=winner['roe_sha256'])
    recovery = dict(closed, operation_id=None, lease_id=None, kind='owner_recovered',
                    event_id=uid(85), transaction_id=uid(86), sequence=6,
                    previous_event_sha256=hashlib.sha256(_canonical(closed)).hexdigest(),
                    actor_owner_id=snapshot['owner_id'], actor_session_id=snapshot['session_id'],
                    details=dict(previous_owner_id=winner['store_owner_id'], cleanup_observation_id=uid(87)))
    head = dict(recovery, kind='lease_closed', event_id=loser['closure_event_id'],
                transaction_id=uid(88), sequence=7, operation_id=loser['operation_id'],
                lease_id=loser['lease_id'], previous_event_sha256=hashlib.sha256(_canonical(recovery)).hexdigest(),
                details=dict(close_kind='unadmitted', completion_event_id=None, cleanup_observation_id=uid(89)))
    snapshot.update(last_event_sequence=7, last_event_sha256=hashlib.sha256(_canonical(head)).hexdigest())
    return snapshot, [roe, winner, loser, reserved, closed, recovery, head]


@pytest.mark.parametrize('case,expected', [
    ('retained', 'structural_consistency'), ('partial', 'structural_consistency'),
    ('duplicate', 'budget'), ('collision', 'identity'), ('other_profile', 'identity'),
    ('reset', 'budget'), ('short', 'budget'), ('actions', 'budget'), ('policy', 'budget'),
    ('usage', 'budget'), ('runtime', 'identity'), ('generation', 'identity'), ('revision', 'identity'),
    ('engagement', 'identity'), ('owner', 'identity'), ('session', 'identity'),
    ('head', 'identity'), ('sequence', 'identity'), ('epoch', 'identity'),
    ('winner', 'identity'), ('loser', 'identity'), ('old_owner', 'identity'),
    ('reservation_repeated', 'budget'), ('uncharged', 'identity'), ('policy_hash', 'identity'),
    ('same_action', 'identity'), ('other_operation', 'identity'),
    ('broker', 'identity'), ('reference', 'identity'), ('charged_close', 'identity'),
    ('missing_recovery_slot', 'ordering'), ('third_subject', 'identity'),
    ('late_winner', 'ordering'), ('other_clock', 'structural_consistency'),
    ('past_head', 'ordering'), ('released', 'structural_consistency'),
    ('partial_close', 'structural_consistency'), ('reused_closure', 'identity'),
])
def test_owned_allowance_consistency(tmp_path, case, expected):
    snapshot, history = _allowance_history()
    roe, winner, loser, reserved, closed, recovery, head = history
    rows = [snapshot]
    profile = 'contenders'
    if case == 'partial':
        history = [reserved, recovery]
    elif case == 'duplicate':
        rows.append(dict(snapshot, record_id=_progress_id(23)))
    elif case == 'collision':
        rows.append(_witness(11))
    elif case == 'other_profile':
        profile = 'released'
    elif case == 'reset':
        snapshot.update(reservation_count=0, next_reservation_fits=True)
    elif case == 'short':
        snapshot['budgets']['connections'] = 0
    elif case == 'actions':
        snapshot['budgets']['actions'] = 2
    elif case == 'policy':
        roe['budgets']['runtime_ms'] += 1
    elif case == 'usage':
        reserved['details']['usage_after'] = dict(contract.EVENT_BUDGET_VECTOR, connections=2)
    elif case == 'runtime':
        snapshot['runtime_lock_sha256'] = 'a' * 64
    elif case in ('generation', 'revision', 'sequence'):
        snapshot['last_event_sequence' if case == 'sequence' else case] += 1
    elif case in ('engagement', 'owner', 'session'):
        snapshot[case + '_id'] = _progress_id(77)
    elif case == 'head':
        snapshot['last_event_sha256'] = '0' * 64
    elif case == 'epoch':
        rows.append(_lookup(12))
    elif case == 'winner':
        winner['session_id'] = snapshot['session_id']
    elif case == 'loser':
        loser['cancel_requested'] = False
    elif case == 'old_owner':
        recovery['details']['previous_owner_id'] = snapshot['owner_id']
    elif case == 'reservation_repeated':
        history = [reserved, dict(reserved, sequence=2, event_id=_progress_id(77))]
    elif case == 'uncharged':
        history = [reserved, dict(loser, operation_id=winner['operation_id'], lease_id=winner['lease_id'])]
    elif case == 'policy_hash':
        loser['roe_sha256'] = '0' * 64
    elif case == 'same_action':
        loser['action_sha256'] = winner['action_sha256']
    elif case == 'other_operation':
        reserved['operation_id'] = _progress_id(92)
    elif case in ('late_winner', 'other_clock'):
        for key in contract.LEASE_TIME_FIELDS:
            winner[key] += 101
        history = [winner]
        if case == 'other_clock':
            snapshot['clock_epoch_id'] = _progress_id(90)
    elif case == 'past_head':
        result = dict(_witness_result('committed'), last_event_sequence=9)
        rows.append(dict(_witness(66), method='reserve', transaction_result=result,
                         barrier='after_commit_before_ack'))
        history = []
    elif case == 'released':
        release = _lookup_lifecycle()[2][2]
        release.update(sequence=5, previous_event_sha256=hashlib.sha256(_canonical(reserved)).hexdigest())
        winner.update(close_kind='interrupted_unknown', release_event_id=release['event_id'])
        history = [winner, reserved, release]
        snapshot['last_event_sequence'] = 8
    elif case == 'broker':
        loser['broker_id'] = _progress_id(92)
    elif case == 'reference':
        loser['credential_reference'] = winner['credential_reference']
    elif case == 'charged_close':
        history = [reserved, dict(closed, operation_id=_progress_id(93), lease_id=_progress_id(94))]
    elif case == 'missing_recovery_slot':
        history = [closed]
        snapshot['last_event_sequence'] = 6
    elif case == 'third_subject':
        prepared = dict(_lookup_lifecycle()[2][0], sequence=2, previous_event_sha256='a' * 64,
                        operation_id=_progress_id(93), lease_id=_progress_id(94))
        history = [prepared, reserved, head]
    elif case == 'partial_close':
        history = [closed]
    elif case == 'reused_closure':
        history = [winner, dict(loser, closure_event_id=winner['closure_event_id'])]
    if case in ('old_owner', 'usage', 'other_operation'):
        # Repair all integrity hashes to isolate semantic contradictions.
        for previous, current in zip(history[3:], history[4:]):
            current['previous_event_sha256'] = hashlib.sha256(_canonical(previous)).hexdigest()
        snapshot['last_event_sha256'] = hashlib.sha256(_canonical(head)).hexdigest()
    assert _inspect_transactions(tmp_path, rows, recovery=profile, history=history[::-1]) == expected
    if case in ('partial', 'head'):
        _check_visible_cli(tmp_path, 'allowance_' + case, expected)


@pytest.mark.parametrize('case,expected', [
    ('allocated', 'structural_consistency'), ('overflow', 'budget'), ('method', 'budget'),
    ('three_begin', 'budget'), ('third_ids', 'budget'), ('third_budget', 'budget'),
    ('third_empty', 'budget'), ('partial_guard', 'structural_consistency'),
    ('first_guard', 'structural_consistency'), ('guard_sql', 'budget'),
    ('substitution', 'budget'), ('lookup', 'budget'), ('barrier', 'ordering'),
    ('barrier_count', 'budget'), ('noncanonical_stage', 'ordering'),
])
def test_owned_allowance_profile_bounds(tmp_path, case, expected):
    calls = _allowance_calls()
    if case == 'method':
        rows = [dict(calls[0], method='cancel_lease')]
    elif case == 'substitution':
        rows = [dict(r, method='reserve') for r in calls[:4]]
    elif case == 'lookup':
        rows = [_lookup(n) for n in range(40, 43)]
    elif case == 'noncanonical_stage':
        rows = [dict(calls[0], barrier='after_begin')]
    elif case in ('three_begin', 'third_ids', 'third_budget', 'third_empty',
                  'partial_guard', 'first_guard', 'guard_sql'):
        rows = [dict(r, barrier='before_begin') for r in calls if r['method'] == 'reserve']
        result = dict(_witness_result('refused', call=211), reason='scope_refused')
        if case == 'third_ids':
            rows[2].update(barrier='call_entered', event_ids=[_progress_id(92)])
        elif case == 'third_empty':
            rows[2]['barrier'] = 'refused'
        elif case == 'third_budget':
            rows[2].update(barrier='refused', transaction_result=dict(result, reason='budget_exhausted'))
        elif case == 'partial_guard':
            rows[2]['barrier'] = 'call_entered'
        elif case in ('first_guard', 'guard_sql'):
            guard = dict(rows[2], record_id=_progress_id(95), ordinal=13,
                         barrier='refused', transaction_result=result)
            rows = [guard, *rows[:2]] if case == 'first_guard' else [guard, *rows]
    else:
        stages = ('call_entered', 'before_begin', 'before_commit', 'unknown_commit')
        rows = [dict(r, record_id=_progress_id(400 + 4 * n + i), barrier=stage,
                     ordinal=1 + i + n * 4)
                for n, r in enumerate(calls) for i, stage in enumerate(stages)]
        if case == 'barrier':
            rows = rows[:4]
            rows[1]['ordinal'] = rows[0]['ordinal']
        elif case == 'barrier_count':
            rows = rows[:4] + [dict(rows[0], record_id=_progress_id(500), ordinal=5)]
        else:
            # The guard consumes its four-slot allocation but reaches only two barriers.
            rows = rows[:-3] + [dict(rows[-1], barrier='refused', transaction_result=dict(
                _witness_result('refused', call=211), reason='scope_refused'))]
            rows.extend((_lookup(31, prior=True), dict(_lookup(32), clock_epoch_id=_progress_id(38)),
                         _allowance()))
            if case == 'overflow':
                rows.extend(_lookup(n) for n in range(33, 36))
    assert _inspect_transactions(tmp_path, rows, recovery='contenders') == expected



def _v03_expectations():
    """Fixed caller inputs, independent of all source/copy bytes and filenames."""
    uid = _progress_id
    subject = (uid(32), OPERATION, uid(30))
    authority = (
        ('lease', *subject),
        *(('event', *subject, uid(number)) for number in (50, 52, 54, 56, 43, 42, 31)),
        ('lease', uid(32), uid(80), uid(81)),
    )
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'authority.jsonl': authority,
        'transactions.jsonl': (('lookup_observed', uid(4), OPERATION, uid(10)),),
    }


@pytest.mark.parametrize('case,expected', [
    ('one', 'structural_consistency'), ('same_commit', 'structural_consistency'),
    ('repeat_receipt', 'structural_consistency'), ('uncertain', 'structural_consistency'),
    ('distinct', 'budget'), ('same_subject', 'budget'), ('recovery_slot', 'ordering'),
    ('loser_slot', 'ordering'), ('visible_reservation', 'budget'), ('other_release', 'identity'),
    ('same_slot', 'identity'), ('closed_loser', 'identity'), ('wrong_recovery', 'ordering'),
    ('missing_winner_closure', 'ordering'), ('three_candidates', 'identity'),
    ('early_close', 'ordering'), ('early_event', 'ordering'),
    ('winner_close', 'structural_consistency'), ('loser_close', 'structural_consistency'),
])
def test_owned_allowance_committed_witnesses(tmp_path, case, expected):
    snapshot, history = _allowance_history()
    reserved = history[3]
    uid = _progress_id
    first = dict(_witness_result('committed'), last_event_sequence=4,
                 transaction_id=reserved['transaction_id'])
    second = dict(_witness_result('committed', call=22), operation_id=uid(80), lease_id=uid(81),
                  transaction_id=uid(90), last_event_sequence=5)
    a = dict(_witness(101), method='reserve', barrier='after_commit_before_ack',
             transaction_result=first, event_ids=[reserved['event_id']])
    b = dict(_witness(102), method='reserve', barrier='after_commit_before_ack', call_id=uid(22),
             transaction_result=second, event_ids=[uid(91)])
    rows = [a, snapshot]
    history = []
    if case == 'same_commit':
        history = [reserved]
    elif case == 'early_event':
        history = [_allowance_history()[1][4]]
        snapshot['last_event_sequence'] = 8
    elif case in ('early_close', 'winner_close', 'loser_close'):
        a.update(method='close_lease', event_ids=[])
        first['last_event_sequence'] = {'early_close': 4, 'winner_close': 5, 'loser_close': 7}[case]
    elif case == 'repeat_receipt':
        rows.append(dict(a, barrier='before_commit', record_id=uid(102)))
        a['ordinal'] = 2
    elif case == 'uncertain':
        rows.append(dict(b, barrier='unknown_commit',
                         transaction_result=_witness_result('uncertain', call=22)))
    elif case in ('distinct', 'same_subject'):
        snapshot['last_event_sequence'] = 8
        if case == 'same_subject':
            second.update(operation_id=OPERATION, lease_id=uid(30))
        rows.append(b)
    elif case in ('recovery_slot', 'loser_slot', 'missing_winner_closure'):
        first['last_event_sequence'] = {'recovery_slot': 6, 'loser_slot': 7,
                                        'missing_winner_closure': 5}[case]
    elif case == 'visible_reservation':
        snapshot['last_event_sequence'] = 8
        rows = [snapshot, b]
        history = [reserved]
    elif case == 'other_release':
        snapshot['last_event_sequence'] = 8
        rows.append(dict(b, method='release'))
    elif case == 'same_slot':
        first['transaction_id'] = uid(93)
        a['event_ids'] = []
        first.update(operation_id=uid(80), lease_id=uid(81))
        history = [reserved]
    elif case == 'closed_loser':
        second.update(operation_id=OPERATION, lease_id=uid(30), last_event_sequence=7)
        rows.append(dict(b, method='close_lease'))
    elif case == 'wrong_recovery':
        second.update(operation_id=None, lease_id=None)
        rows.append(dict(b, method='recover_owner'))
    elif case == 'three_candidates':
        history = [dict(_lookup_lifecycle()[2][0], sequence=2, previous_event_sha256='b' * 64,
                        operation_id=uid(95), lease_id=uid(96))]
        second['last_event_sequence'] = 3
        rows.append(dict(b, method='prepare_lease'))
    assert _inspect_transactions(tmp_path, rows, recovery='contenders', history=history) == expected


# Fixed caller inputs, independent of the test database, receipts and copies.
_FAULT_PLANS = {
    'reservation_commit_failure': ('S43-AUTH05', 'reserve', 1021, 2),
    'release_commit_failure': ('S43-AUTH06', 'release', 1025, 3),
    'completion_commit_failure': ('S43-AUTH07', 'close_lease', 1037, 6),
    'audit_failure_before_release': ('S43-AUTH08', 'release', 1025, 3),
    'audit_failure_after_release': ('S43-AUTH09', 'observe_exchange', 1029, 4),
}


def fault_expectations(variant, fault):
    uid = _progress_id
    _, method, call, length = _FAULT_PLANS[variant]
    if fault == 'lost_return':
        length += 2 if method == 'close_lease' else 1
    subject = uid(1002), OPERATION, uid(1007)
    events = (1016, 1019, 1023, 1027, 1030, 1033, 1036)
    history = (('roe', uid(1002)), ('lease', *subject), ('event', uid(1002), None, None, uid(1013)),
               *(('event', *subject, uid(n)) for n in events[:length - 1]))
    count = 3 if fault == 'audit' else 5 if method == 'close_lease' else 4
    witnesses = tuple(('transaction_witness', uid(1005), uid(call), uid(2000 + n)) for n in range(count))
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'authority.jsonl': history, 'transactions.jsonl': witnesses}


def _fault_projection(method, fault, call, attempted):
    # Synthetic partial observer views. IDs are allocations, not proof of COMMIT.
    uid = _progress_id
    stages = [('after_begin', [])]
    stages.extend(('before_event_insert', [uid(i)]) for i in attempted)
    allocated = [uid(i) for i in attempted]
    if fault == 'audit':
        stages.append(('refused', allocated))
        status = 'unavailable'
    else:
        stages.extend([('before_commit', allocated), ('unknown_commit', allocated)])
        status = 'uncertain'
    rows = [dict(_witness(2000 + n), writer_id=uid(1005), call_id=uid(call), ordinal=n + 1,
                 method=method, barrier=barrier, event_ids=ids)
            for n, (barrier, ids) in enumerate(stages)]
    rows[-1]['transaction_result'] = _witness_result(status, call=call)
    return rows


def _fault_context(source, variant):
    parent_id = _FAULT_PLANS[variant][0]
    context = json.loads((source / 'context.json').read_bytes())
    assert context['case_status'] == 'failed'
    context.update(parent_id=parent_id, variant_id=variant, runtime_lock_sha256='b' * 64,
                   node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[{variant}]')
    _write(source / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))


def check_fault_copies(tmp_path, plan, variant, fault, history, call, attempted):
    _, method, expected_call, _ = _FAULT_PLANS[variant]
    assert call == expected_call
    rows = _fault_projection(method, fault, call, attempted)
    source = _source(tmp_path)
    _fault_context(source, variant)
    result = json.loads((source / 'result.json').read_bytes())
    result.update(outcome='interrupted_unknown')
    _write(source / 'result.json', codec.encode_public_result(result, OPERATION))
    _write(source / 'authority.jsonl', b''.join(_canonical(row) + b'\n' for row in history))
    _write(source / 'transactions.jsonl', b''.join(_canonical(row) + b'\n' for row in rows))
    _manifest_for(source)
    before = _original_snapshot(source)
    cases = ['retained', 'null_result', 'reversed_barriers', 'tied_ordinals',
             'contradictory_status', 'early_terminal']
    if fault == 'lost_return':
        cases.append('mixed_allocations')
    if method == 'close_lease' and fault == 'lost_return':
        cases.extend(['unconfirmed_success', 'wrong_digest', 'unrelated_uncertainty'])
    results = {}
    for name in cases:
        candidate = tmp_path / name
        shutil.copytree(source, candidate)
        records = [dict(row) for row in rows]
        if name == 'null_result':
            records[-1]['transaction_result'] = None
        elif name == 'reversed_barriers':
            records[0]['ordinal'], records[-2]['ordinal'] = rows[-2]['ordinal'], rows[0]['ordinal']
        elif name == 'tied_ordinals':
            records[1]['ordinal'] = records[0]['ordinal']
        elif name == 'contradictory_status':
            status = 'uncertain' if fault == 'audit' else 'committed'
            claim = _witness_result(status, call=call)
            if status == 'committed':
                claim.update(transaction_id=_progress_id(attempted[0] + 1), lease_id=_progress_id(1007),
                             last_event_sequence={'reserve': 3, 'release': 4, 'close_lease': 8}[method])
            records[-1]['transaction_result'] = claim
        elif name == 'early_terminal':
            records[-1]['ordinal'], records[-2]['ordinal'] = rows[-2]['ordinal'], rows[-1]['ordinal']
        elif name == 'mixed_allocations':
            # The preceding insert still names the real event(s).
            records[-1]['event_ids'] = [_progress_id(i) for i in (*attempted[:-1], 3001)]
        elif name == 'unconfirmed_success':
            ready = history[-3]['details']['result']
            assert ready['outcome'] == 'ready'
            _write(candidate / 'result.json', codec.encode_public_result(ready, OPERATION))
        elif name == 'wrong_digest':
            observed, recorded, closed = history[-3:]
            assert observed['kind'] == 'result_observed'
            recorded = dict(recorded, details=dict(recorded['details'], result_sha256='f' * 64))
            closed = dict(closed, previous_event_sha256=hashlib.sha256(_canonical(recorded)).hexdigest())
            frame = b''.join(_canonical(r) + b'\n' for r in (*history[:-2], recorded, closed))
            _write(candidate / 'authority.jsonl', frame)
        elif name == 'unrelated_uncertainty':
            for row in records:
                row['event_ids'] = [_progress_id(3000 + attempted.index(i))
                                    for i in attempted if _progress_id(i) in row['event_ids']]
        else:
            assert name == 'retained'
        _write(candidate / 'transactions.jsonl', b''.join(_canonical(r) + b'\n' for r in records))
        _manifest_for(candidate)
        results[name] = _check_recovery_copy(tmp_path, name, plan, (variant, fault))
        assert before == _original_snapshot(source)
    return results


def check_fault_links(tmp_path, variant, history, *, exchange_only=False):
    """An omitted event still has a durable ID when a retained record explicitly links it."""
    uid = _progress_id
    if exchange_only:
        method, target, evidence = 'release', uid(1023), [history[6]]
        assert evidence[0]['kind'] == 'exchange_observed'
        assert evidence[0]['details']['release_event_id'] == target
    elif variant == 'release_commit_failure':
        # The lease references the missing credential_released event.
        method, target, evidence = 'release', uid(1023), history[:-1]
        assert evidence[1]['release_event_id'] == target
    else:
        # Isolate the witness check for an omitted observation. No result or
        # publication comparison is possible with just this pair of links.
        method, target, evidence = 'observe_result', uid(1030), history[-2:]
        assert evidence[0]['details']['observation_event_id'] == target
    call = 1025 if method == 'release' else 1032
    row = dict(_witness(2080), method=method, writer_id=uid(1005), call_id=uid(call),
               event_ids=[target], barrier='unknown_commit')
    second = dict(row, record_id=uid(2081), ordinal=2)
    claim = dict(_witness_result('committed', call=call), transaction_id=uid(call - 1),
                 last_event_sequence=4 if method == 'release' else 6, lease_id=uid(1007))
    acknowledged = dict(row, barrier='after_commit_before_ack', transaction_result=claim)
    controls = {
        'single': [row],
        'committed': [acknowledged],
        'wrong_allocation': [dict(acknowledged, event_ids=[uid(2086)])],
        'wrong_position': [dict(acknowledged, transaction_result=dict(
            claim, last_event_sequence=2 if method == 'release' and not exchange_only else 9))],
        'wrong_subject': [dict(acknowledged, transaction_result=dict(
            claim, operation_id=uid(2084), lease_id=uid(2085)))],
        'extra': [dict(row, barrier='before_event_insert'), dict(second, event_ids=[uid(2082)])],
        'refused': [dict(row, barrier='refused')],
        'other_method': [dict(row, method='reserve')],
        'reused': [row, dict(second, call_id=uid(2083))],
    }
    outcomes = {}
    for name, rows in controls.items():
        if method == 'release' and not exchange_only:
            root = tmp_path / ('indirect_' + name)
            root.mkdir(mode=0o700)
            outcomes[name] = _inspect_transactions(root, rows, history=evidence, fault_variant=variant)
        else:
            try:
                inspect._copy_check_witnesses(rows, evidence, 'S43-AUTH07')
            except inspect._PublicCopyRefusal as failure:
                outcomes[name] = failure.args[0]
            else:
                outcomes[name] = 'structural_consistency'
    return outcomes


def check_fault_partials(tmp_path, variant, history):
    """Missing rows neither identify a second caller nor create a new completion."""
    uid = _progress_id
    lease, observed, recorded, closed = history[1], history[-3], history[-2], history[-1]
    partial = [lease, observed]
    first = dict(_witness(2010), method='close_lease', barrier='unknown_commit',
                 event_ids=[uid(1033)], writer_id=uid(1005), call_id=uid(1037))
    second = dict(first, record_id=uid(2011), call_id=uid(2012), event_ids=[uid(1036)])
    other = dict(lease, operation_id=uid(2013), lease_id=uid(2014),
                 closure_event_id=uid(2015), completion_event_id=uid(2016), reservation_id=uid(2017),
                 release_event_id=uid(2018), credential_reference=uid(2019), approval_id=uid(2020))
    unbound = dict(second, event_ids=[uid(2021)])
    attempt = dict(first, barrier='before_event_insert', record_id=uid(2022))
    inserts = [dict(attempt, ordinal=i, record_id=uid(2030 + i), event_ids=[]) for i in (1, 2, 3)]
    unrelated = dict(first, event_ids=[uid(2040)], barrier='before_event_insert', ordinal=1)
    lookup = dict(_lookup(2041), runtime_lock_sha256='b' * 64, status='closed',
                  lease_id=uid(1007), closure_event_id=uid(1036), completion_event_id=uid(1033),
                  result_operation_id=OPERATION)
    cases = {
        'selected_pair': ([first], partial),
        'separate_failure': ([unbound, first], partial),
        'other_call': ([second, first], partial),
        'other_writer': ([first, dict(second, call_id=first['call_id'], writer_id=uid(2023))], partial),
        'split_ack': ([first, dict(second, barrier='after_commit_before_ack')], partial),
        'foreign_lease': ([dict(first, event_ids=[uid(1033), uid(2015)])], [*partial, other]),
        'uncharged_ids': ([unbound, dict(unbound, record_id=uid(2025), call_id=uid(2026))], []),
        'only_recorded': ([first], [observed, recorded]),
        'wrong_visible_pair': ([dict(first, event_ids=[uid(1033), uid(2050)])], partial),
        'missing_digest_input': ([first], [lease, recorded, closed]),
        'third_insert': (inserts, []),
        'prefix_reversed': ([dict(first, ordinal=5), attempt], partial),
        'early_result': ([dict(attempt, transaction_result=_witness_result('uncertain', call=1037))], []),
        'prior_claim': ([unrelated, dict(first, ordinal=2)], partial),
        'unmatched_status': ([dict(first, barrier='after_commit_before_ack',
                                   transaction_result=_witness_result('uncertain', call=1037))], []),
        'lookup_mismatch': ([first, lookup], history),
    }
    outcomes = {}
    for name, (rows, evidence) in cases.items():
        root = tmp_path / name
        root.mkdir(mode=0o700)
        outcomes[name] = _inspect_transactions(root, rows, history=evidence, fault_variant=variant)
    return outcomes


def _check_recovery_copy(tmp_path, name, expected, caller):
    candidate = tmp_path / name
    # Keep every replacement intrinsically valid and correctly hashed.
    manifest = (candidate / 'manifest.json').read_bytes()
    for member in ('authority.jsonl', 'transactions.jsonl'):
        codec.decode_public_jsonl_member(manifest, (candidate / member).read_bytes(),
                                         BUNDLE, member, expected[3][member])
    snapshot = _original_snapshot(candidate)
    parent = _parent_fd(tmp_path)
    try:
        status = inspect.inspect_owned_public_copy(parent, name, *expected)
        child = _planned_cli(parent, name, caller=caller)
    finally:
        os.close(parent)
    assert child.stderr == b'' and child.stdout.count(b'\n') == 1
    cli_status = child.stdout.removesuffix(b'\n').decode('ascii')
    assert cli_status in ('structural_consistency', 'identity', 'ordering')
    assert child.returncode == int(cli_status != 'structural_consistency')
    assert snapshot == _original_snapshot(candidate)
    return status, cli_status


def interrupted_expectations(released):
    """Pin the two plans independently of every selected SQLite or copy row."""
    uid = _progress_id
    subject = uid(1002), OPERATION, uid(1007)
    stages = (1016, 1019, 1023) if released else (1016, 1019)
    recovered = 1030 if released else 1026
    plan = (('roe', uid(1002)), ('lease', *subject), ('event', uid(1002), None, None, uid(1013)),
            *(('event', *subject, uid(i)) for i in stages),
            ('event', uid(1002), None, None, uid(recovered)), ('event', *subject, uid(recovered + 4)))
    return CASE, BUNDLE, OPERATION, {**EMPTY_RECORDS, 'authority.jsonl': plan}


def _interrupted_partials(tmp_path, history, profile, old_close):
    lease, recovered, closed = history[1], history[-2], history[-1]
    inherited = dict(lease, state=profile, close_kind=None, closure_event_id=None)
    foreign = _progress_id(1100)
    wrong = dict(recovered['details'], previous_owner_id=foreign)
    if profile == 'reserved':
        other = dict(inherited, state='released', release_event_id=_progress_id(1110))
    else:
        other = dict(inherited, state='reserved', release_event_id=None)
    cancellation = dict(closed, kind='cancellation_requested', details={'reason': 'operator_cancel'})
    unknown = dict(closed, details=dict(closed['details'], close_kind='interrupted_unknown'))
    historical = dict(old_close, previous_event_sha256='e' * 64)
    # Allow a prior immutable closure separated from recovery by an omitted
    # commit. An omitted closure cannot establish post-recovery cancellation.
    after = dict(recovered, sequence=historical['sequence'] + 2, previous_event_sha256='a' * 64)
    prior = dict(lease, cancel_requested=False)
    previous = dict(prior, operation_id=foreign, lease_id=_progress_id(980))
    related = dict(historical, operation_id=foreign, lease_id=_progress_id(980))
    cut = history[-3]
    changed = dict(recovered, generation=recovered['generation'] + 1)
    if profile == 'released':
        wrong_cut = history[-4]  # The reservation cannot occupy the required release slot.
    else:
        wrong_cut = dict(cut, sequence=4, kind='credential_released', details=dict(
            reservation_id=lease['reservation_id'], tls_observation_id=_progress_id(1114)))
    wrong_owner = dict(recovered, sequence=wrong_cut['sequence'] + 1,
                       previous_event_sha256=hashlib.sha256(_canonical(wrong_cut)).hexdigest())

    # Leave room for an omitted prior preparation of the second lease.
    pair_cut = dict(cut, sequence=cut['sequence'] + 1, previous_event_sha256='a' * 64)
    pair_owner = dict(recovered, sequence=recovered['sequence'] + 1,
                      previous_event_sha256=hashlib.sha256(_canonical(pair_cut)).hexdigest())

    def with_sibling(number, kind='unadmitted'):
        sibling = dict(closed, operation_id=foreign, lease_id=_progress_id(number),
                       sequence=pair_owner['sequence'] + 1,
                       previous_event_sha256=hashlib.sha256(_canonical(pair_owner)).hexdigest(),
                       transaction_id=_progress_id(1111), event_id=_progress_id(1112),
                       details=dict(closed['details'], close_kind=kind,
                                    cleanup_observation_id=_progress_id(1113)))
        last = dict(closed, sequence=sibling['sequence'] + 1,
                    previous_event_sha256=hashlib.sha256(_canonical(sibling)).hexdigest())
        return [lease, pair_owner, sibling, last]

    def omitted_close(number, slot, kind='unadmitted'):
        sibling = with_sibling(number, kind)[2]
        if slot == 2:
            sibling.update(sequence=pair_owner['sequence'] + 2, previous_event_sha256='f' * 64)
        return [lease, pair_cut, pair_owner, sibling]

    # Two distinct unadmitted siblings could each fit its own order
    # constraint, but together leave no slot for the selected inherited lease.
    early = omitted_close(990, 1)[-1]
    late = dict(omitted_close(1120, 2)[-1], operation_id=_progress_id(1121),
                event_id=_progress_id(1122), transaction_id=_progress_id(1123),
                details=dict(early['details'], cleanup_observation_id=_progress_id(1124)),
                previous_event_sha256=hashlib.sha256(_canonical(early)).hexdigest())

    # Other leases may reconcile first. Never require a contiguous closure
    # sequence in a partial export, or infer a recovery from an omitted row.
    cases = {
        'cancelled': [inherited, recovered],
        'without_transition': [lease, closed],
        'earlier_inherited_close': [lease, pair_owner, dict(
            closed, sequence=pair_owner['sequence'] + 2, previous_event_sha256='f' * 64)],
        'missing_cancellation': [dict(inherited, cancel_requested=False), recovered],
        'same_session': [inherited, dict(recovered, actor_session_id=lease['session_id'])],
        'foreign_predecessor': [inherited, dict(recovered, details=wrong)],
        'wrong_engagement': [inherited, dict(recovered, engagement_id=foreign)],
        'old_actor_no_lease': [recovered, old_close],
        'unrelated_operation': [dict(inherited, operation_id=foreign), recovered],
        'other_cut': [other, recovered],
        'changed_cut': [inherited, cut, changed],
        'wrong_cut_without_lease': [wrong_cut, wrong_owner],
        'omitted_cut': [inherited, history[-4], recovered],
        'cut_gap': [inherited, cut, dict(recovered, sequence=recovered['sequence'] + 1,
                                         previous_event_sha256='e' * 64)],
        'extra_cancellation': [inherited, recovered, cancellation],
        'third_close': [lease, recovered, dict(
            closed, sequence=closed['sequence'] + 2, previous_event_sha256='f' * 64)],
        'visible_sibling': with_sibling(990), 'reversed_leases': with_sibling(1120),
        'prior_historical_close': [prior, historical, after],
        'omitted_historical_close': [prior, after],
        'prior_unrelated': [previous, related, after],
        'prior_unrelated_omitted': [previous, after],
        'two_reserved': with_sibling(990, 'unreleased'),
        'two_unknown': with_sibling(990, 'interrupted_unknown'),
        'old_closed_at_cut': [prior, cut, recovered],
        'charged_sibling': omitted_close(990, 1, 'unreleased'),
        'charged_sibling_no_lease': omitted_close(990, 1, 'interrupted_unknown')[1:],
        'uncharged_first': omitted_close(990, 1),
        'uncharged_second': omitted_close(1120, 2),
        'larger_first': omitted_close(1120, 1),
        'smaller_second': omitted_close(990, 2),
        'two_siblings': [lease, pair_cut, pair_owner, early, late],
        'two_siblings_no_lease': [pair_cut, pair_owner, early, late],
        'inherited_unknown': [dict(lease, close_kind='interrupted_unknown'), recovered, unknown],
    }
    outcomes = {}
    for name, rows in cases.items():
        root = tmp_path / name
        root.mkdir(mode=0o700)
        outcomes[name] = _inspect_transactions(root, [], recovery=profile, history=rows,
                                               recovery_runtime='b' * 64)
    return outcomes


def check_interrupted_copies(tmp_path, plan, history, reader, released):
    """Compare inert, interrupted fixtures without a successful result or live witness."""
    uid = _progress_id
    profile = 'released' if released else 'reserved'
    parent_id = 'S43-AUTH03' if released else 'S43-AUTH02'
    variant = 'broker_restart_after_release' if released else 'broker_restart_after_reservation'
    first = 1026 if released else 1022
    assert (reader['owner_id'], reader['session_id'], reader['broker_id']) == (
        uid(first), uid(first + 1), uid(first + 2))
    lease, recovered, closed = history[1], history[-2], history[-1]
    assert lease['close_kind'] == ('interrupted_unknown' if released else 'unreleased')
    assert lease['release_event_id'] == (uid(1023) if released else None)
    assert lease['cancel_requested'] and lease['completion_event_id'] is None
    assert (recovered['kind'], closed['kind']) == ('owner_recovered', 'lease_closed')
    source = _source(tmp_path)
    context = json.loads((source / 'context.json').read_bytes())
    assert context['case_status'] == 'failed'
    context.update(parent_id=parent_id, variant_id=variant, runtime_lock_sha256='b' * 64,
                   node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[{variant}]')
    _write(source / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    result = json.loads((source / 'result.json').read_bytes())
    result.update(outcome='interrupted_unknown')
    _write(source / 'result.json', codec.encode_public_result(result, OPERATION))
    _write(source / 'authority.jsonl', b''.join(_canonical(row) + b'\n' for row in history))
    _manifest_for(source)
    before = _original_snapshot(source)
    old = dict(closed, actor_owner_id=lease['store_owner_id'], actor_session_id=lease['session_id'])
    changes = {
        'unchanged': (recovered, closed),
        'late_old_owner': (recovered, old),
        'aliased_owner_tx': (dict(recovered, transaction_id=history[2]['transaction_id']), closed),
        'aliased_close_tx': (recovered, dict(closed, transaction_id=recovered['transaction_id'])),
        'changed_head': (dict(recovered, previous_event_sha256='d' * 64), closed),
        'changed_revision': (recovered, dict(closed, revision=2)),
        'changed_generation': (recovered, dict(closed, generation=1)),
    }
    results = {}
    for name, (owner, end) in changes.items():
        candidate = tmp_path / name
        shutil.copytree(source, candidate)
        if name != 'unchanged':
            end = dict(end, previous_event_sha256=hashlib.sha256(_canonical(owner)).hexdigest())
            frame = b''.join(_canonical(row) + b'\n' for row in (*history[:-2], owner, end))
            _write(candidate / 'authority.jsonl', frame)
            _manifest_for(candidate)
        results[name] = _check_recovery_copy(tmp_path, name, plan, profile)
        assert before == _original_snapshot(source)
    return results, _interrupted_partials(tmp_path, history, profile, old)


def check_auth04_partial_lookups(tmp_path):
    """A failed copy may lack owner_recovered. Visible reader claims still have to agree."""
    lookup, history = _closed_lookup('completed')
    aligned = dict(lookup, clock_epoch_id=history[0]['clock_epoch_id'])
    second = dict(aligned, record_id=_progress_id(11), observed_monotonic_ns=11)
    cases = {'epoch_mismatch': [lookup], 'same_reader': [aligned, second],
             'unrelated': [aligned, _lookup(11, prior=True)]}
    for key in ('owner_id', 'session_id', 'issuer_instance_id'):
        cases[key] = [aligned, dict(second, **{key: _progress_id(98)})]
    results = {}
    for name, rows in cases.items():
        root = tmp_path / name
        root.mkdir(mode=0o700)
        results[name] = _inspect_transactions(root, rows, history=history,
                                              outcome='tls_refused', recovery=True)
    return results


def auth04_expectations(pair=False):
    """Independent selectors for the fixed SQLite fixture, shared with the CLI caller."""
    uid = _progress_id
    subject = uid(1002), OPERATION, uid(1007)
    plan = (('roe', uid(1002)), ('lease', *subject), ('event', uid(1002), None, None, uid(1013)),
            *(('event', *subject, uid(i)) for i in (1016, 1019, 1023, 1027, 1030, 1033, 1036)),
            ('event', uid(1002), None, None, uid(1042)))
    lookups = (('lookup_observed', uid(1038), OPERATION, uid(1045)),)
    if pair:
        lookups += (('lookup_observed', uid(1038), OPERATION, uid(1046)),)
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'authority.jsonl': plan, 'transactions.jsonl': lookups}


def check_auth04_copies(tmp_path, pins, history, reader, result):
    """Compare failed-context copies only. The lookup projection is synthetic."""
    uid = _progress_id
    assert (reader['owner_id'], reader['session_id'], reader['broker_id'],
            reader['clock_epoch_id']) == (uid(1038), uid(1039), uid(1040), uid(1010))
    assert history[1]['closure_event_id'] == uid(1036)
    assert history[1]['completion_event_id'] == uid(1033)
    assert history[-1]['kind'] == 'owner_recovered'
    lookup = dict(_lookup(1045), owner_id=reader['owner_id'], session_id=reader['session_id'],
                  issuer_instance_id=reader['broker_id'], clock_epoch_id=reader['clock_epoch_id'],
                  runtime_lock_sha256='b' * 64, status='closed', lease_id=uid(1007),
                  closure_event_id=uid(1036), completion_event_id=uid(1033),
                  result_operation_id=OPERATION)
    source = _source(tmp_path)
    variant = 'broker_restart_after_completion_before_ack'
    context = json.loads((source / 'context.json').read_bytes())
    context.update(parent_id='S43-AUTH04', variant_id=variant, runtime_lock_sha256='b' * 64,
                   node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[{variant}]')
    assert context['case_status'] == 'failed'
    _write(source / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    _write(source / 'result.json', codec.encode_public_result(result, OPERATION))
    _write(source / 'authority.jsonl', b''.join(_canonical(r) + b'\n' for r in history))
    _write(source / 'transactions.jsonl', _canonical(lookup) + b'\n')
    _manifest_for(source)
    before = _original_snapshot(source)
    mutations = {
        'unchanged': None, 'old_session': dict(session_id=uid(1004)),
        'old_broker': dict(issuer_instance_id=uid(1005)),
        'other_epoch': dict(clock_epoch_id=uid(1100)),
        'wrong_actor': dict(actor_session_id=uid(1101)),
        'wrong_predecessor': dict(previous_owner_id=uid(1102)),
        'earlier_recovery': dict(sequence=7),
        'recovery_gap': dict(sequence=10),
        'shared_transaction': dict(transaction_id=history[2]['transaction_id']),
        'second_lookup': {}, 'other_issuer': dict(issuer_instance_id=uid(1104)),
        'changed_head_link': dict(previous_event_sha256='d' * 64),
        'changed_result': dict(outcome='degraded', service_status='degraded'),
        'changed_completion': dict(completion_event_id=uid(1103)),
    }
    results = {}
    for name, change in mutations.items():
        candidate = tmp_path / name
        shutil.copytree(source, candidate)
        pair = name in ('second_lookup', 'other_issuer')
        expected = auth04_expectations(True) if pair else pins
        if pair:
            second = dict(lookup, record_id=uid(1046), observed_monotonic_ns=1046, **change)
            _write(candidate / 'transactions.jsonl', _canonical(lookup) + b'\n' + _canonical(second) + b'\n')
        elif name == 'changed_result':
            frame = codec.encode_public_result(dict(result, **change), OPERATION)
            _write(candidate / 'result.json', frame)
        elif name in ('wrong_actor', 'wrong_predecessor', 'earlier_recovery', 'changed_head_link',
                      'recovery_gap', 'shared_transaction'):
            recovery = history[-1]
            if name == 'wrong_predecessor':
                change = dict(details=dict(recovery['details'], **change))
            records = [*history[:-1], dict(recovery, **change)]
            if name == 'earlier_recovery':
                # Move recovery before the completion pair. Keep all sequences
                # and predecessor links coherent to isolate the order violation.
                recorded, closed, recovery = records[-3:]
                recovery['previous_event_sha256'] = recorded['previous_event_sha256']
                recorded = dict(recorded, sequence=8,
                                previous_event_sha256=hashlib.sha256(_canonical(recovery)).hexdigest())
                closed = dict(closed, sequence=9,
                              previous_event_sha256=hashlib.sha256(_canonical(recorded)).hexdigest())
                records[-3:] = [recorded, closed, recovery]
            _write(candidate / 'authority.jsonl', b''.join(_canonical(r) + b'\n' for r in records))
        elif change:
            _write(candidate / 'transactions.jsonl', _canonical(dict(lookup, **change)) + b'\n')
        _manifest_for(candidate)
        caller = 'auth04_pair' if pair else 'auth04'
        results[name] = _check_recovery_copy(tmp_path, name, expected, caller)
        assert before == _original_snapshot(source)
    return results


def _allowance_expectations(partial):
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    second = uid(32), uid(80), uid(81)
    authority = (('event', *second, uid(82)), ('event', uid(32), None, None, uid(85)),
                 ('event', *subject, uid(31)), ('event', *subject, uid(52)),
                 ('lease', *second), ('lease', *subject), ('roe', uid(32)))
    snapshot = ('allowance_observed', uid(4), uid(5), uid(20), uid(32), uid(13), uid(38), uid(11))
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'transactions.jsonl': (snapshot,),
        'authority.jsonl': (authority[1], authority[3]) if partial else authority}


def _planned_cli(parent, name, *, caller='v03'):
    # A separate fixed caller supplies the plan to the actual CLI entry point.
    # It cannot take record expectations from argv, the environment or the copy.
    fault_plans = {(variant, fault): f'h["fault_expectations"]({variant!r}, {fault!r})'
                   for variant in _FAULT_PLANS for fault in ('busy', 'lost_return', 'audit')}
    call = {**fault_plans, 'review': 'h["_review_expectations"]()', 'result': 'h["_result_expectations"]()',
            'witness': 'h["_witness_expectations"]()',
            'auth04': 'h["auth04_expectations"]()',
            'auth04_pair': 'h["auth04_expectations"](True)',
            'original_lookup': 'h["_original_lookup_expectations"]()',
            'reserved': 'h["interrupted_expectations"](False)',
            'released': 'h["interrupted_expectations"](True)',
            'allowance_partial': 'h["_allowance_expectations"](True)',
            'allowance_head': 'h["_allowance_expectations"](False)',
            'custody': 'h["_custody_plan"]()',
            'worker': 'h["_worker_expectations"]()',
            'cleanup': 'h["_cleanup_expectations"]()',
            'v03': 'h["_v03_expectations"]()'}[caller]
    bootstrap = ('import runpy; '
                 'h=runpy.run_path("tests/test_secure_synthetic_public_copy_inspect.py"); '
                 f'raise SystemExit(h["inspect"]._main(expected_copy={call}))')
    return subprocess.run(
        [sys.executable, '-B', '-c', bootstrap, 'public-copy', str(parent), name,
         CASE, BUNDLE, OPERATION],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        pass_fds=(parent,), stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=False)


# Independent public test inputs. Neither the plan nor its pins read the copy.
_BINDING_KINDS = ('input', 'runtime', 'role', 'graph', 'source_manifest')
_COPY_MAPPING = ('S4-K01', 'terminal',
                 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]')


def _binding_inputs(count, *, maximum_width=False):
    uid = _progress_id
    ids = tuple((uid(500 + i), uid(500 if i == 0 else 600 + i)) for i in range(count))
    plan = {**EMPTY_RECORDS, 'bindings.jsonl': ids}
    claims = []
    for i, (subject, _) in enumerate(ids):
        digest = hashlib.sha256(b'fixed public input ' + str(i).encode('ascii')).hexdigest()
        related = () if i == 1 and not maximum_width else (subject, *(uid(800 + n) for n in range(10)))
        kind = 'source_manifest' if maximum_width else _BINDING_KINDS[i % 5]
        claims.append((kind, digest, related))
    return (CASE, BUNDLE, OPERATION, plan), (_COPY_MAPPING, 'a' * 64, 'c' * 64, 'b' * 64, tuple(claims))


def _binding_copy(tmp_path, count, change):
    original = _source(tmp_path)
    before = _original_snapshot(original)
    root = tmp_path / 'candidate'
    shutil.copytree(original, root)
    context = json.loads((root / 'context.json').read_bytes())
    expected, inputs = _binding_inputs(count, maximum_width=change == 'maximum_width')
    records = []
    for (subject, record), (kind, digest, related) in zip(expected[3]['bindings.jsonl'], inputs[4]):
        records.append(dict(schema_version='s43-public-binding-v1', kind=kind,
                            subject_id=subject, record_id=record,
                            public_manifest_sha256=digest, related_ids=list(related)))
    if change in ('code_manifest_sha256', 'graph_manifest_sha256', 'runtime_lock_sha256'):
        context[change] = 'f' * 64
    elif change == 'other_mapping':
        context['parent_id'] = 'S4-A01'  # same native node, distinct parent
    elif change == 'other_node':
        context.update(variant_id='graphical', review_view='graphical',
                       node_id='tests/test_secure_synthetic_custody_linux.py::test_s43_k01[graphical]')
    elif change == 'kind':
        records[0]['kind'] = 'runtime'
    elif change == 'digest':
        records[-1]['public_manifest_sha256'] = 'e' * 64
    elif change == 'replace_by_context':
        records[0]['public_manifest_sha256'] = hashlib.sha256((root / 'context.json').read_bytes()).hexdigest()
    elif change == 'swap':
        first, other = records[0], records[-1]
        key = 'public_manifest_sha256'
        first[key], other[key] = other[key], first[key]
    elif change == 'reorder_related':
        records[0]['related_ids'].reverse()
    elif change == 'new_relation':
        records[1]['related_ids'] = [CASE]
    elif change == 'fewer_relations':
        records[-1]['related_ids'].pop()
    elif change in ('subject_id', 'record_id'):
        records[0][change] = OPERATION
    else:
        assert change in ('none', 'maximum_width')
    frame = b''.join(codec.encode_public_binding_record(
        row, row['subject_id'], row['record_id']) + b'\n' for row in records)
    if change == 'maximum_width':
        assert count == 64 and len(frame) == 45312
    _write(root / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    _write(root / 'bindings.jsonl', frame)
    _manifest_for(root)
    if change not in ('subject_id', 'record_id'):
        assert codec.decode_public_jsonl_member(
            (root / 'manifest.json').read_bytes(), frame, BUNDLE, 'bindings.jsonl',
            expected[3]['bindings.jsonl']) == records
    assert _original_snapshot(original) == before
    return before, _original_snapshot(root)


def _binding_cli(parent, count, pinned, *, maximum_width=False):
    assert count in (0, 5, 64)
    assert type(maximum_width) is bool
    # The caller selects a fixed test expectation before opening the copy.
    args = 'expected_copy=plan,expected_inputs=pins' if pinned else 'expected_copy=plan'
    bootstrap = ('import runpy; '
                 'h=runpy.run_path("tests/test_secure_synthetic_public_copy_inspect.py"); '
                 f'plan,pins=h["_binding_inputs"]({count}, maximum_width={maximum_width}); '
                 f'raise SystemExit(h["inspect"]._main({args}))')
    return subprocess.run(
        [sys.executable, '-B', '-c', bootstrap, 'public-copy', str(parent), 'candidate',
         CASE, BUNDLE, OPERATION],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        pass_fds=(parent,), stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=False)


@pytest.mark.parametrize('interface', ['python', 'cli'])
@pytest.mark.parametrize('change', ['none', 'digest', 'other_mapping'])
def test_copy_nonempty_bindings_need_upstream(tmp_path, interface, change):
    before = _binding_copy(tmp_path, 5, change)
    parent = _parent_fd(tmp_path)
    try:
        if interface == 'python':
            plan, _ = _binding_inputs(5)
            status = inspect.inspect_owned_public_copy(parent, 'candidate', *plan)
            assert status == 'unavailable_context'
        else:
            child = _binding_cli(parent, 5, False)
            assert (child.returncode, child.stdout, child.stderr) == (1, b'unavailable_context\n', b'')
        assert os.path.samestat(os.fstat(parent), tmp_path.stat())
    finally:
        os.close(parent)
    assert tuple(_original_snapshot(tmp_path / p) for p in ('source', 'candidate')) == before


def test_copy_plan_poisoned_key_never_compared(monkeypatch):
    class BadKey(str):
        __hash__ = str.__hash__

        def __eq__(self, other):
            pytest.fail('caller comparison invoked', pytrace=False)

    def unexpected(*args):
        pytest.fail('copy access before plan validation', pytrace=False)

    monkeypatch.setattr(inspect.evidence, '_directory', unexpected)
    plan = {BadKey(name): () for name in EMPTY_RECORDS}
    assert inspect.inspect_owned_public_copy(4, 'candidate', CASE, BUNDLE, OPERATION,
                                             plan) == 'unavailable_context'


@pytest.mark.parametrize('count,change,expected', [
    (0, 'none', 'structural_consistency'), (0, 'runtime_lock_sha256', 'identity'),
    (5, 'none', 'structural_consistency'), (64, 'none', 'structural_consistency'),
    (64, 'maximum_width', 'structural_consistency'),
    (64, 'digest', 'identity'), (5, 'other_mapping', 'identity'), (5, 'other_node', 'identity'),
    (5, 'code_manifest_sha256', 'identity'), (5, 'graph_manifest_sha256', 'identity'),
    (5, 'runtime_lock_sha256', 'identity'), (5, 'kind', 'identity'),
    (5, 'replace_by_context', 'identity'), (5, 'swap', 'identity'),
    (5, 'reorder_related', 'identity'), (5, 'new_relation', 'identity'),
    (5, 'fewer_relations', 'identity'), (5, 'subject_id', 'schema'), (5, 'record_id', 'schema'),
])
def test_copy_binding_upstream_matches(tmp_path, capsys, count, change, expected):
    maximum_width = change == 'maximum_width'
    plan, pins = _binding_inputs(count, maximum_width=maximum_width)
    before = _binding_copy(tmp_path, count, change)
    parent = _parent_fd(tmp_path)
    try:
        assert inspect.inspect_owned_public_copy(
            parent, 'candidate', *plan, expected_inputs=pins) == expected
        assert capsys.readouterr() == ('', '')
        child = _binding_cli(parent, count, True, maximum_width=maximum_width)
        assert (child.returncode, child.stdout, child.stderr) == (
            int(expected != 'structural_consistency'), (expected + '\n').encode(), b'')
        if count == 5 and change == 'none':
            # Standalone calls cannot acquire a plan from the copy.
            bare = _cli(parent, 'candidate')
            assert (bare.returncode, bare.stdout, bare.stderr) == (1, b'schema\n', b'')
        assert os.path.samestat(os.fstat(parent), tmp_path.stat())
    finally:
        os.close(parent)
    assert (plan, pins) == _binding_inputs(count, maximum_width=maximum_width)
    assert tuple(_original_snapshot(tmp_path / p) for p in ('source', 'candidate')) == before


@pytest.mark.parametrize('count', [0, 5])
def test_copy_binding_upstream_invalid_before_access(monkeypatch, capsys, count):
    def trap(*args, **kwargs):
        pytest.fail('unvalidated input reached a hook, digest or file', pytrace=False)

    class Text(str):
        __eq__ = __ne__ = __hash__ = __len__ = __iter__ = trap

    class Items(tuple):
        __eq__ = __ne__ = __hash__ = __len__ = __iter__ = __getitem__ = trap

    plan, pins = _binding_inputs(count)
    mapping, code, runtime, graph, claims = pins
    args = [None, False, list(pins), Items(pins), pins[1:], pins + (SECRET,),
            (mapping[:-1], *pins[1:]), (Items(mapping), *pins[1:]),
            ((Text('S4-K01'), *mapping[1:]), *pins[1:]),
            (('S4-A02', *mapping[1:]), *pins[1:]),
            (('S4-K01', 'terminal', 'x' * 257), *pins[1:]),
            (mapping, Text(code), runtime, graph, claims),
            (mapping, code.upper(), runtime, graph, claims),
            (mapping, code, 'c' * 65, graph, claims),
            (mapping, code, runtime, SECRET, claims),
            (*pins[:4], list(claims)), (*pins[:4], Items(claims)),
            (*pins[:4], claims + (('input', code, ()),))]
    if count:
        kind, digest, related = claims[0]
        args.append((*pins[:4], claims[1:]))
        for invalid in (
                Items(claims[0]), [kind, digest, related], (kind, digest),
                (Text(kind), digest, related), ('other', digest, related),
                (kind, Text(digest), related), (kind, 'z' * 64, related),
                (kind, digest, Items(related)), (kind, digest, list(related)),
                (kind, digest, related + (OPERATION,)), (kind, digest, (CASE, CASE)),
                (kind, digest, (Text(CASE),)), (kind, digest, (SECRET,))):
            args.append((*pins[:4], (invalid, *claims[1:])))
    else:
        args.remove(None)  # The empty structural-only case is still permitted.
    monkeypatch.setattr(inspect.evidence, '_directory', trap)
    monkeypatch.setattr(hashlib, 'sha256', trap)
    monkeypatch.setattr(sys, 'argv', ['inspect', 'public-copy', '3', 'candidate', CASE, BUNDLE, OPERATION])
    for invalid in args:
        assert inspect.inspect_owned_public_copy(
            3, 'candidate', *plan, expected_inputs=invalid) == 'unavailable_context'
        assert inspect._main(expected_copy=plan, expected_inputs=invalid) == 1
        assert capsys.readouterr() == ('unavailable_context\n', '')
    assert inspect._main(expected_inputs=pins) == 1
    assert capsys.readouterr() == ('unavailable_context\n', '')


def test_copy_binding_upstream_position_limits(monkeypatch, capsys):
    def trap(*args):
        pytest.fail('unexpected file access', pytrace=False)

    monkeypatch.setattr(inspect.evidence, '_directory', trap)
    monkeypatch.setattr(sys, 'argv', ['inspect', 'public-copy', '3', 'candidate', CASE, BUNDLE, OPERATION])
    expected, inputs = _binding_inputs(1)
    for positions in (((SECRET, CASE),), ((CASE, None),), ((CASE, CASE, OPERATION, CASE),),
                      ((None, CASE),), ((CASE, CASE),) * 65):
        plan = (*expected[:3], {**EMPTY_RECORDS, 'bindings.jsonl': positions})
        pins = (*inputs[:4], inputs[4] * len(positions))
        assert inspect.inspect_owned_public_copy(
            3, 'candidate', *plan, expected_inputs=pins) == 'unavailable_context'
        assert inspect._main(expected_copy=plan, expected_inputs=pins) == 1
        assert capsys.readouterr() == ('unavailable_context\n', '')


def test_copy_binding_upstream_freezes_caller_plan(tmp_path, monkeypatch):
    plan, pins = _binding_inputs(5)
    before = _binding_copy(tmp_path, 5, 'none')
    parent = _parent_fd(tmp_path)
    original = inspect.evidence._directory

    def replace_during_open(fd):
        plan[3].clear()
        return original(fd)

    monkeypatch.setattr(inspect.evidence, '_directory', replace_during_open)
    try:
        assert inspect.inspect_owned_public_copy(
            parent, 'candidate', *plan, expected_inputs=pins) == 'structural_consistency'
        assert not plan[3]
    finally:
        os.close(parent)
    assert tuple(_original_snapshot(tmp_path / p) for p in ('source', 'candidate')) == before


def test_cli_external_expectations_refuse_before_open(monkeypatch, capsys):
    class Trap(str):
        def __eq__(self, other):
            raise AssertionError('caller comparison')

        __hash__ = str.__hash__

    def unexpected(*args):
        pytest.fail('unexpected access to copy')

    monkeypatch.setattr(inspect, 'inspect_owned_public_copy', unexpected)
    monkeypatch.setattr(sys, 'argv', [
        'inspect', 'public-copy', '3', 'candidate', CASE, BUNDLE, OPERATION])
    expected = _v03_expectations()
    plan = expected[3]
    poisoned = {Trap(key): value for key, value in plan.items()}
    for invalid in (
            False, list(expected), expected[:3], (*expected, 0),
            (Trap(CASE), *expected[1:]), (BUNDLE, *expected[1:]),
            (CASE, OPERATION, OPERATION, plan), (CASE, BUNDLE, CASE, plan),
            (*expected[:3], None), (*expected[:3], poisoned), (*expected[:3], {}),
            (*expected[:3], {**plan, 'transactions.jsonl': []}),
            (*expected[:3], {**plan, 'authority.jsonl': (('lease',),)}),
            (*expected[:3], {**plan, 'authority.jsonl': (plan['authority.jsonl'][0],) * 129}),
            (*expected[:3], {**plan, 'transactions.jsonl': ((Trap('x'), CASE, CASE, CASE),)})):
        assert inspect._main(expected_copy=invalid) == 1
        assert capsys.readouterr() == ('unavailable_context\n', '')
    sys.argv[4] = 'bad-id'
    assert inspect._main(expected_copy=('bad-id', *expected[1:])) == 1
    assert capsys.readouterr() == ('unavailable_context\n', '')


def _v03_write(root, history, lookup, result, *, after_gap=None):
    # File positions never change. Restore all predecessor hashes in sequence
    # order so the order cases exercise semantics rather than stale digests.
    previous = 'a' * 64
    for event in sorted(history[1:-1], key=lambda row: row['sequence']):
        if event is after_gap:
            # The omitted predecessor has a separate opaque digest.
            previous = 'b' * 64
        event['previous_event_sha256'] = previous
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    _write(root / 'authority.jsonl', b''.join(_canonical(row) + b'\n' for row in history))
    _write(root / 'transactions.jsonl', _canonical(lookup) + b'\n')
    _write(root / 'result.json', codec.encode_public_result(result, OPERATION))
    _manifest_for(root)


def _v03_source(tmp_path):
    source = _source(tmp_path)
    lookup, (lease, observed, recorded, closed) = _closed_lookup('completed')
    _, _, (prepared, reserved, released, exchange, *_) = _lookup_lifecycle()
    lease['release_event_id'] = released['event_id']
    result = observed['details']['result']
    result['outcome'] = 'invalid_response'
    recorded['details']['result_sha256'] = hashlib.sha256(_canonical(result)).hexdigest()
    events = [prepared, reserved, released, exchange, observed, recorded, closed]
    for sequence, event in enumerate(events, 2):
        event['sequence'] = sequence
    other = dict(lease, operation_id=_progress_id(80), lease_id=_progress_id(81),
                 approval_id=_progress_id(82), credential_reference=_progress_id(83),
                 state='prepared', close_kind=None, **dict.fromkeys(
                     contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS))
    _v03_write(source, [lease, *events, other], lookup, result)
    return source


def _original_lookup_expectations():
    # The original observer is owner 34. The existing V03 caller expects owner 4.
    case, bundle, operation, plan = _v03_expectations()
    plan['transactions.jsonl'] = (
        ('lookup_observed', _progress_id(34), OPERATION, _progress_id(10)),)
    return case, bundle, operation, plan


def _lost_ack_context(root, variant='lost_completion_ack'):
    context = json.loads((root / 'context.json').read_bytes())
    assert context['case_status'] == 'failed'
    context.update(parent_id='S4-K06', variant_id=variant,
                   node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[{variant}]')
    _write(root / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))


@pytest.mark.parametrize('change,expected', [
    ('original', 'structural_consistency'), ('other_variant', 'structural_consistency'),
    ('historical_failure', 'structural_consistency'), ('ready', 'structural_consistency'),
    ('uncancelled_failure', 'identity'), ('same_tick', 'structural_consistency'),
    ('reversed_generation', 'identity'),
    ('early_lookup', 'ordering'),
    ('owner_id', 'identity'), ('session_id', 'identity'), ('issuer_instance_id', 'identity'),
    ('clock_epoch_id', 'identity'), ('runtime_lock_sha256', 'identity'),
    ('stale_observation', 'identity'), ('stale_completion', 'identity'),
    ('wrong_revision', 'identity'),
])
def test_copy_original_completion_lookup(tmp_path, change, expected):
    """Rehashed partial records. No worker, suppression witness or native evidence."""
    uid = _progress_id
    old_owner = change in ('owner_id', 'other_variant')
    pins = _v03_expectations() if old_owner else _original_lookup_expectations()
    source = _v03_source(tmp_path)
    before = _original_snapshot(source)
    candidate = tmp_path / 'candidate'
    shutil.copytree(source, candidate)
    variant = 'during_read' if change == 'other_variant' else 'lost_completion_ack'
    _lost_ack_context(candidate, variant)
    history = [json.loads(line) for line in (candidate / 'authority.jsonl').read_bytes().splitlines()]
    lookup = json.loads((candidate / 'transactions.jsonl').read_bytes())
    lookup.update(owner_id=uid(4 if old_owner else 34), session_id=uid(35),
                  issuer_instance_id=uid(33), clock_epoch_id=uid(38))
    if change in ('session_id', 'issuer_instance_id', 'clock_epoch_id'):
        lookup[change] = uid(99)
    if change == 'runtime_lock_sha256':
        # Match the context too. An independent lease comparison is necessary.
        context = json.loads((candidate / 'context.json').read_bytes())
        context['runtime_lock_sha256'] = lookup['runtime_lock_sha256'] = 'd' * 64
        _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    observed, recorded, closed = history[-4:-1]
    result = observed['details']['result']
    if change in ('early_lookup', 'same_tick'):
        started = lookup['observed_monotonic_ns'] + int(change == 'early_lookup')
        history[0]['operation_started_ns'] = history[2]['details']['operation_started_ns'] = started
    if change in ('ready', 'stale_observation', 'stale_completion', 'wrong_revision'):
        result.update(outcome='ready', http_status=200, service_status='ready',
                      service_identifier='recon-owned-status-v1')
        recorded['details']['result_sha256'] = hashlib.sha256(_canonical(result)).hexdigest()
    historical = change in ('historical_failure', 'uncancelled_failure', 'reversed_generation')
    if change == 'stale_observation' or historical:
        observed['generation'] += 1
    if change in ('stale_completion', 'wrong_revision', 'historical_failure', 'uncancelled_failure'):
        for row in (recorded, closed):
            row['revision' if change == 'wrong_revision' else 'generation'] += 1
    if historical:
        # A partial copy may omit an invalidation between exchange and observation.
        history[0]['cancel_requested'] = change != 'uncancelled_failure'
        history[-1]['cancel_requested'] = True
        for row in (observed, recorded, closed):
            row['sequence'] += 1
    _v03_write(candidate, history, lookup, result, after_gap=observed if historical else None)
    snapshot = _original_snapshot(candidate)
    parent = _parent_fd(tmp_path)
    try:
        actual = inspect.inspect_owned_public_copy(parent, 'candidate', *pins)
        caller = 'v03' if old_owner else 'original_lookup'
        child = _planned_cli(parent, 'candidate', caller=caller)
    finally:
        os.close(parent)
    assert _original_snapshot(candidate) == snapshot and _original_snapshot(source) == before
    assert (actual, child.returncode, child.stdout, child.stderr) == (
        expected, int(expected != 'structural_consistency'), (expected + '\n').encode(), b'')


@pytest.mark.parametrize('state', ['empty', 'historical', 'interrupted',
                                   'original', 'wrong_runtime'])
def test_copy_original_lookup_prefix(tmp_path, state):
    source = _source(tmp_path)
    _lost_ack_context(source)
    plan = EMPTY_RECORDS.copy()
    if state != 'empty':
        historical = state == 'historical'
        completed = state != 'interrupted'
        lookup, history = _closed_lookup('completed' if completed else 'interrupted_unknown',
                                         historical=historical)
        uid = _progress_id
        if completed and not historical:
            # A non-HTTP result without any worker, exchange or release rows.
            lookup.update(owner_id=uid(34), session_id=uid(35),
                          issuer_instance_id=uid(33), clock_epoch_id=uid(38))
            if state == 'wrong_runtime':
                history[0]['runtime_lock_sha256'] = 'f' * 64
            _write(source / 'result.json', codec.encode_public_result(
                history[1]['details']['result'], OPERATION))
        _write(source / 'authority.jsonl', b''.join(_canonical(row) + b'\n' for row in history))
        _write(source / 'transactions.jsonl', _canonical(lookup) + b'\n')
        operation = uid(8) if historical else OPERATION
        subject = uid(32), operation, uid(30)
        events = (43, 42, 31) if completed else (31,)
        plan['authority.jsonl'] = (('lease', *subject),
                                   *(('event', *subject, uid(i)) for i in events))
        observer = 1 if historical else 34 if completed else 4
        plan['transactions.jsonl'] = (
            ('lookup_observed', uid(observer), operation, uid(10)),)
    _manifest_for(source)
    before = _original_snapshot(source)
    parent = _parent_fd(tmp_path)
    try:
        expected = 'identity' if state == 'wrong_runtime' else 'structural_consistency'
        assert inspect.inspect_owned_public_copy(
            parent, 'source', CASE, BUNDLE, OPERATION, plan) == expected
    finally:
        os.close(parent)
    assert _original_snapshot(source) == before



def _mutate_v03(candidate, variant, plan):
    history = [json.loads(line) for line in (candidate / 'authority.jsonl').read_bytes().splitlines()]
    lookup = json.loads((candidate / 'transactions.jsonl').read_bytes())
    result = json.loads((candidate / 'result.json').read_bytes())
    lease, _, reserved, release, exchange, _, recorded, closed, second = history
    changed = _progress_id(90)
    changes = {
        'engagement': (reserved, 'engagement_id', changed),
        'revision': (reserved, 'revision', 2),
        'action': (lease, 'action_sha256', 'f' * 64),
        'lease': (lookup, 'lease_id', changed),
        'result': (result, 'outcome', 'unsupported_response'),
        'generation': (release, 'generation', 1),
        'reservation': (reserved['details'], 'reservation_id', changed),
        'runtime_identity': (lookup, 'runtime_lock_sha256', 'f' * 64),
        'owner_identity': (release, 'actor_owner_id', changed),
        'duplicate_operation': (second, 'operation_id', OPERATION),
    }
    if variant in changes:
        row, key, value = changes[variant]
        assert row[key] != value
        row[key] = value
    else:
        first, last = {'completion_order': (recorded, closed),
                       'release_order': (release, exchange)}[variant]
        first['sequence'], last['sequence'] = last['sequence'], first['sequence']
    _v03_write(candidate, history, lookup, result)

    manifest = (candidate / 'manifest.json').read_bytes()
    authority = (candidate / 'authority.jsonl').read_bytes()
    selectors = plan['authority.jsonl']
    if variant in ('engagement', 'duplicate_operation'):
        # Prove an exact positional identity conflict, not malformed input or
        # count drift. Alternate selectors here are never passed to either reader.
        with pytest.raises(codec.ResultCodecError, match='^wrong_subject$'):
            codec.decode_public_authority_jsonl(authority, selectors)
        adjusted = list(selectors)
        if variant == 'engagement':
            adjusted[2] = ('event', changed, OPERATION, _progress_id(30), _progress_id(52))
        else:
            assert second['operation_id'] == lease['operation_id']
            adjusted[-1] = ('lease', _progress_id(32), OPERATION, _progress_id(81))
        selectors = tuple(adjusted)
    assert codec.decode_public_jsonl_member(
        manifest, authority, BUNDLE, 'authority.jsonl', selectors) == history
    assert codec.decode_public_jsonl_member(
        manifest, (candidate / 'transactions.jsonl').read_bytes(), BUNDLE, 'transactions.jsonl',
        plan['transactions.jsonl']) == [lookup]
    assert codec.decode_public_result_member(
        manifest, (candidate / 'result.json').read_bytes(), BUNDLE, OPERATION) == result


def check_v03_copies(tmp_path, capfd, expected):
    expectations = _v03_expectations()
    source = _v03_source(tmp_path)
    checked = []
    with ExitStack() as stack:
        parent = _parent_fd(tmp_path)
        stack.callback(os.close, parent)
        root = _parent_fd(source)
        stack.callback(os.close, root)
        members = {}
        for name in ('manifest.json', *contract.PUBLIC_MANIFEST_NAMES):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
            stack.callback(os.close, fd)
            members[name] = fd

        def snapshot():
            return _custody_snapshot(source, root, members, authority_limit=16384)

        baseline = snapshot()
        for variant, reason in (('control', 'structural_consistency'), *expected):
            for interface in ('python', 'cli'):
                candidate = tmp_path / (interface + '_' + variant)
                shutil.copytree(source, candidate)
                if variant != 'control':
                    _mutate_v03(candidate, variant, expectations[3])
                before = _original_snapshot(candidate)
                assert snapshot() == baseline
                if interface == 'python':
                    assert inspect.inspect_owned_public_copy(parent, candidate.name, *expectations) == reason
                else:
                    if variant == 'control':
                        plain = _cli(parent, candidate.name)
                        assert (plain.returncode, plain.stdout, plain.stderr) == (1, b'schema\n', b'')
                        assert snapshot() == baseline and _original_snapshot(candidate) == before
                    child = _planned_cli(parent, candidate.name)
                    if (child.returncode != int(variant != 'control') or child.stderr
                            or child.stdout != (reason + '\n').encode('ascii')):
                        pytest.fail(f'wrong CLI result for {variant}', pytrace=False)
                if capfd.readouterr() != ('', ''):
                    pytest.fail('unexpected output from V03 reader', pytrace=False)
                assert snapshot() == baseline and _original_snapshot(candidate) == before
                assert expectations == _v03_expectations()
            if variant != 'control':
                checked.append((variant, reason))
    return tuple(checked)


def _check_visible_cli(tmp_path, caller, expected):
    before = [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')]
    parent = _parent_fd(tmp_path)
    try:
        child = _planned_cli(parent, 'candidate', caller=caller)
    finally:
        os.close(parent)
    assert (child.returncode, child.stdout, child.stderr) == (
        int(expected != 'structural_consistency'), (expected + '\n').encode(), b'')
    assert [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')] == before


@pytest.mark.parametrize('case,expected', [
    ('terminal_context', 'identity'), ('graphical_context', 'identity'),
    ('shared_terminal', 'identity'), ('wrong_fixture', 'identity'), ('wrong_runtime', 'identity'),
    ('without_observations', 'identity'), ('unrelated_lease', 'structural_consistency'),
    ('both_views', 'structural_consistency'), ('shared_matching', 'structural_consistency'),
])
def test_selected_review_context(tmp_path, case, expected):
    graphical = case == 'graphical_context'
    different_view = case in ('terminal_context', 'shared_terminal', 'both_views',
                              'without_observations', 'unrelated_lease')
    action, approval, lease = _review_history('graphical' if different_view else 'terminal')
    mapping = ('S4-A01' if case.startswith('shared_') else
               'S4-K04' if case == 'both_views' else None)
    if case == 'wrong_fixture':
        action['payload']['fixture_id'] = lease['fixture_id'] = 'invalid'
    if case == 'wrong_runtime':
        for row in (action, approval, lease):
            row['runtime_lock_sha256'] = 'd' * 64
    rows = [action, approval]
    plan = _review_expectations()[3]['observations.jsonl']
    if case in ('without_observations', 'unrelated_lease'):
        rows, plan = [], ()
    if case == 'unrelated_lease':
        lease['operation_id'] = _progress_id(83)
    assert _inspect_history(tmp_path, 'observations.jsonl', rows, plan, history=[lease],
                            graphical=graphical, review_case=mapping) == expected
    if rows:
        _check_visible_cli(tmp_path, 'review', expected)


def _witness_expectations():
    uid = _progress_id
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS,
        'transactions.jsonl': tuple(
            ('transaction_witness', uid(20), uid(21), uid(n)) for n in (80, 81)),
    }


def _witness_result(status, *, call=21):
    uid = _progress_id
    committed = status == 'committed'
    return dict(schema_version='s43-txn-result-v1', call_id=uid(call), status=status,
                reason={'committed': None, 'refused': 'wrong_state',
                        'uncertain': 'commit_unknown', 'unavailable': 'audit_unavailable'}[status],
                transaction_id=uid(53) if committed else None,
                last_event_sequence=6 if committed else None,
                operation_id=OPERATION if committed else None, lease_id=uid(30) if committed else None)


@pytest.mark.parametrize('case,expected', [
    ('terminal_pair', 'ordering'), ('duplicate_terminal', 'ordering'),
    ('changed_method', 'identity'), ('changed_result', 'identity'),
    ('refused_with_commit', 'identity'), ('prior_commit_then_refused', 'identity'),
    ('duplicate_record', 'identity'), ('same_transaction', 'identity'),
    ('commit_then_refused_result', 'identity'),
    ('identical_result', 'structural_consistency'),
    ('preallocated_refusal', 'structural_consistency'),
    ('separate_writer', 'structural_consistency'), ('separate_call', 'structural_consistency'),
    ('incomplete', 'structural_consistency'), ('uncertain', 'structural_consistency'),
    ('no_ack', 'structural_consistency'), ('audit_failure', 'structural_consistency'),
])
def test_transaction_witness_history(tmp_path, case, expected):
    uid = _progress_id
    first = dict(_witness(80), method='reserve')
    last = dict(_witness(81), method='reserve', ordinal=7, barrier='refused',
                transaction_result=_witness_result('refused'))
    if case in ('terminal_pair', 'duplicate_terminal', 'separate_writer', 'separate_call'):
        first['barrier'] = 'refused' if case == 'duplicate_terminal' else 'unknown_commit'
        if case == 'separate_writer':
            first['writer_id'] = uid(22)
        if case == 'separate_call':
            first['call_id'] = uid(23)
    elif case == 'changed_method':
        first['method'] = 'release'
    elif case == 'changed_result':
        first['transaction_result'] = dict(_witness_result('refused'), reason='expired')
    elif case == 'refused_with_commit':
        last['transaction_result'] = _witness_result('committed')
    elif case == 'prior_commit_then_refused':
        first.update(barrier='before_commit', transaction_result=_witness_result('committed'))
        last['transaction_result'] = None
    elif case == 'commit_then_refused_result':
        last['barrier'] = 'after_commit_before_ack'
    elif case == 'identical_result':
        first['transaction_result'] = _witness_result('refused')
    elif case == 'duplicate_record':
        last['record_id'] = first['record_id']
    elif case == 'same_transaction':
        first.update(call_id=uid(23), barrier='after_commit_before_ack',
                     transaction_result=_witness_result('committed', call=23))
        last.update(barrier='after_commit_before_ack', transaction_result=_witness_result('committed'))
    elif case == 'preallocated_refusal':
        first['event_ids'] = [uid(52)]
    elif case == 'incomplete':
        last.update(barrier='before_event_insert', transaction_result=None)
    elif case == 'uncertain':
        last.update(barrier='unknown_commit', transaction_result=_witness_result('uncertain'))
    elif case == 'no_ack':
        last.update(barrier='after_commit_before_ack', transaction_result=None)
    elif case == 'audit_failure':
        last['transaction_result'] = _witness_result('unavailable')
    assert _inspect_transactions(tmp_path, [first, last]) == expected
    if case in ('terminal_pair', 'changed_method', 'incomplete', 'uncertain'):
        _check_visible_cli(tmp_path, 'witness', expected)


@pytest.mark.parametrize('case,expected', [
    ('matching', 'structural_consistency'), ('unknown', 'structural_consistency'),
    ('event_absent', 'structural_consistency'), ('wrong_transaction', 'identity'),
    ('wrong_method', 'identity'), ('wrong_lease', 'identity'), ('wrong_operation', 'identity'),
    ('wrong_sequence', 'ordering'), ('cross_row_refusal', 'identity'),
    ('refused_result_only', 'identity'), ('wrong_event_id', 'identity'),
    ('closure', 'structural_consistency'), ('closure_without_first', 'structural_consistency'),
    ('completion_without_last', 'structural_consistency'), ('moved_completion', 'ordering'),
])
def test_transaction_witness_audit_links(tmp_path, case, expected):
    uid = _progress_id
    _, _, events = _lookup_lifecycle()
    history = [events[1]]
    result = _witness_result('committed')
    start = dict(_witness(80), method='reserve', event_ids=[uid(52)])
    end = dict(_witness(81), method='reserve', ordinal=5, barrier='after_commit_before_ack',
               transaction_result=result)
    if case == 'event_absent':
        history = []
    elif case == 'unknown':
        end.update(barrier='unknown_commit', transaction_result=_witness_result('uncertain'))
    elif case in ('cross_row_refusal', 'refused_result_only'):
        end.update(barrier='refused' if case == 'cross_row_refusal' else 'before_begin',
                   transaction_result=None if case == 'cross_row_refusal' else _witness_result('refused'))
    elif case == 'wrong_transaction':
        result['transaction_id'] = uid(88)
    elif case == 'wrong_method':
        start['method'] = end['method'] = 'release'
    elif case == 'wrong_lease':
        result['lease_id'] = uid(89)
    elif case == 'wrong_operation':
        result['operation_id'] = uid(90)
    elif case == 'wrong_sequence':
        result['last_event_sequence'] += 1
    elif case == 'wrong_event_id':
        # The claimed event belongs to a different transaction in this same export.
        history = [events[0]]
        start['event_ids'] = [uid(50)]
    elif case in ('closure', 'closure_without_first', 'completion_without_last', 'moved_completion'):
        _, (_, _, recorded, closed) = _closed_lookup('completed')
        start['method'] = end['method'] = 'close_lease'
        start['event_ids'] = [uid(42), uid(31)]
        result.update(transaction_id=uid(41), last_event_sequence=6)
        history = [recorded, closed]
        if case == 'closure_without_first':
            history = [closed]
        if case in ('completion_without_last', 'moved_completion'):
            history = [recorded]
        if case == 'moved_completion':
            result['last_event_sequence'] += 1
    outcome = 'tls_refused' if start['method'] == 'close_lease' else 'interrupted_unknown'
    assert _inspect_transactions(tmp_path, [start, end], history=history, outcome=outcome) == expected


@pytest.mark.parametrize('case,expected', [
    ('audit_failure', 'identity'), ('store_failure', 'identity'),
    ('after_commit_unavailable', 'identity'), ('wrong_committed_id', 'identity'),
    ('foreign_endpoint', 'identity'), ('null_lease', 'identity'),
    ('foreign_scope', 'identity'), ('duplicate_call', 'identity'),
    ('duplicate_sequence', 'ordering'), ('distinct', 'structural_consistency'),
    ('management', 'structural_consistency'), ('unresolved', 'structural_consistency'),
    ('tentative_id', 'structural_consistency'), ('uncertain', 'structural_consistency'),
    ('missing_event', 'structural_consistency'), ('known_pair', 'structural_consistency'),
    ('wrong_pair', 'identity'), ('missing_last', 'structural_consistency'),
    ('too_many_missing', 'identity'),
])
def test_visible_commit_constraints(tmp_path, case, expected):
    uid = _progress_id
    _, _, events = _lookup_lifecycle()
    history = [events[1]]
    start = dict(_witness(80), method='reserve')
    result = _witness_result('committed')
    end = dict(_witness(81), method='reserve', ordinal=2, barrier='after_commit_before_ack',
               transaction_result=result)
    rows = [start, end]
    if case in ('audit_failure', 'store_failure', 'unresolved', 'after_commit_unavailable'):
        start['event_ids'] = [uid(52) if case in ('audit_failure', 'store_failure') else uid(89)]
        end['transaction_result'] = _witness_result('unavailable')
        if case != 'after_commit_unavailable':
            end['barrier'] = 'before_event_insert'
        if case == 'store_failure':
            end['transaction_result']['reason'] = 'store_unavailable'
    elif case == 'wrong_committed_id':
        end['event_ids'] = [uid(89)]
    elif case == 'foreign_endpoint':
        result['transaction_id'] = uid(88)
    elif case == 'tentative_id':
        start['event_ids'] = [uid(89)]
    elif case == 'uncertain':
        end.update(barrier='unknown_commit', event_ids=[uid(52)],
                   transaction_result=_witness_result('uncertain'))
    elif case in ('null_lease', 'foreign_scope', 'management', 'missing_event'):
        history = []
        if case in ('foreign_scope', 'management'):
            start['method'] = end['method'] = 'recover_owner'
        if case in ('null_lease', 'management'):
            result.update(operation_id=None, lease_id=None)
    elif case in ('duplicate_call', 'duplicate_sequence', 'distinct'):
        history = []
        call = 21 if case == 'duplicate_call' else 22
        other = _witness_result('committed', call=call)
        other.update(transaction_id=uid(93), operation_id=uid(94), lease_id=uid(95),
                     last_event_sequence=6 if case == 'duplicate_sequence' else 8)
        rows.append(dict(end, record_id=uid(82), writer_id=uid(23), call_id=uid(call),
                         transaction_result=other))
    else:
        _, (_, _, recorded, closed) = _closed_lookup('completed')
        start['method'] = end['method'] = 'close_lease'
        result['transaction_id'] = uid(41)
        if case in ('known_pair', 'wrong_pair'):
            history = [closed]
            end['event_ids'] = [uid(42 if case == 'known_pair' else 88)]
        else:
            history = [recorded]
            end['event_ids'] = [uid(31)]
            if case == 'too_many_missing':
                end['event_ids'].append(uid(88))
    outcome = 'tls_refused' if end['method'] == 'close_lease' else 'interrupted_unknown'
    assert _inspect_transactions(tmp_path, rows, history=history, outcome=outcome) == expected


@pytest.mark.parametrize('case,expected', [
    ('same_lease', 'identity'), ('same_operation', 'identity'),
    ('split_between_calls', 'identity'), ('split_with_lease_only', 'identity'),
    ('reused_id', 'identity'), ('reused_after_ack_gap', 'identity'),
    ('reused_completion', 'identity'), ('repeated_in_call', 'structural_consistency'),
    ('tentative_only', 'structural_consistency'), ('different_subject', 'structural_consistency'),
    ('same_subject', 'structural_consistency'),
])
def test_visible_commit_uniqueness(tmp_path, case, expected):
    uid = _progress_id
    result = _witness_result('committed')
    end = dict(_witness(80), method='reserve', barrier='after_commit_before_ack',
               transaction_result=result, event_ids=[uid(99)])
    other = _witness_result('committed', call=22)
    other.update(operation_id=uid(94), lease_id=uid(95), transaction_id=uid(96),
                 last_event_sequence=8)
    peer = dict(_witness(81), method='reserve', ordinal=2, call_id=uid(22),
                barrier='after_commit_before_ack', transaction_result=other)
    rows, history = [end, peer], []
    if case in ('same_operation', 'same_lease', 'different_subject', 'split_with_lease_only'):
        _, lease, events = _lookup_lifecycle()
        history = [lease] if case == 'split_with_lease_only' else [events[1]]
        rows = [end]
        end['event_ids'] = []
        result['transaction_id'] = uid(88)
        if case != 'same_operation':
            result['operation_id'] = uid(93)
        if case in ('same_operation', 'different_subject'):
            result['lease_id'] = uid(94)
    elif case in ('reused_id', 'reused_after_ack_gap', 'tentative_only'):
        peer['event_ids'] = [uid(99)]
        if case != 'reused_id':
            peer['transaction_result'] = None
        if case == 'tentative_only':
            peer['barrier'] = 'before_commit'
    elif case == 'reused_completion':
        _, (_, _, _, closed) = _closed_lookup('completed')
        history = [closed]
        end.update(method='close_lease', event_ids=[uid(31)])
        result['transaction_id'] = uid(41)
        peer['event_ids'] = [uid(42)]
    elif case == 'repeated_in_call':
        rows = [dict(end, record_id=uid(82), barrier='before_commit'), end]
    else:
        peer['method'] = 'release'
        other['operation_id'] = OPERATION
        if case == 'same_subject':
            other['lease_id'] = uid(30)
    outcome = 'tls_refused' if case == 'reused_completion' else 'interrupted_unknown'
    assert _inspect_transactions(tmp_path, rows, history=history, outcome=outcome) == expected


@pytest.mark.parametrize('case,expected', [
    ('observation_as_close', 'identity'), ('wrong_known_close', 'identity'),
    ('actual_close', 'structural_consistency'), ('unbound_close', 'structural_consistency'),
])
def test_visible_commit_partial_close(tmp_path, case, expected):
    _, (lease, _, recorded, _) = _closed_lookup('completed')
    result = dict(_witness_result('committed'), transaction_id=_progress_id(41))
    closure = {'observation_as_close': 43, 'wrong_known_close': 88,
               'actual_close': 31, 'unbound_close': 88}[case]
    row = dict(_witness(80), method='close_lease', barrier='after_commit_before_ack',
               transaction_result=result, event_ids=[_progress_id(closure)])
    history = [recorded]
    if case in ('wrong_known_close', 'actual_close'):
        history.append(lease)
    assert _inspect_transactions(tmp_path, [row], history=history, outcome='tls_refused') == expected


@pytest.mark.parametrize('case,expected', [
    ('lease_only_wrong', 'identity'), ('lease_only_close', 'structural_consistency'),
    ('lease_only_completion', 'structural_consistency'),
    ('lease_only_wrong_method', 'identity'), ('closure_names_completion', 'identity'),
    ('record_and_lease_name_close', 'identity'), ('omitted_close_wrong_transaction', 'identity'),
    ('omitted_result_wrong_subject', 'identity'), ('observation_as_close', 'identity'),
    ('unrelated', 'structural_consistency'), ('no_history', 'structural_consistency'),
    ('tentative', 'structural_consistency'), ('after_commit_only', 'identity'),
])
def test_visible_commit_omitted_witness(tmp_path, case, expected):
    uid = _progress_id
    _, (lease, _, recorded, closed) = _closed_lookup('completed')
    result = dict(_witness_result('committed'), transaction_id=uid(41))
    row = dict(_witness(80), method='close_lease', barrier='after_commit_before_ack',
               transaction_result=result, event_ids=[uid(88)])
    history = [lease]
    if case == 'lease_only_close':
        row['event_ids'] = [uid(31)]
    elif case == 'lease_only_completion':
        row['event_ids'] = [uid(42)]
    elif case == 'no_history':
        history = []
    elif case == 'omitted_close_wrong_transaction':
        history = [recorded, lease]
        row['event_ids'] = [uid(31)]
        result['transaction_id'] = uid(95)
    elif case == 'observation_as_close':
        history = [recorded]
        row.update(transaction_result=None, event_ids=[uid(43)])
    elif case != 'lease_only_wrong':
        row.update(method='reserve', event_ids=[uid(42)])
        result.update(operation_id=uid(93), lease_id=uid(94), transaction_id=uid(95),
                      last_event_sequence=9)
        if case == 'record_and_lease_name_close':
            history = [recorded, lease]
            row['event_ids'] = [uid(31)]
        elif case != 'lease_only_wrong_method':
            history = [closed]
        if case == 'omitted_result_wrong_subject':
            row['method'] = 'close_lease'
        elif case == 'unrelated':
            row['event_ids'] = [uid(96)]
        elif case == 'tentative':
            row.update(barrier='before_commit', transaction_result=None)
        elif case == 'after_commit_only':
            row['transaction_result'] = None
    assert _inspect_transactions(tmp_path, [row], history=history, outcome='tls_refused') == expected


@pytest.mark.parametrize('case,expected', [
    ('full', 'structural_consistency'), ('reversed', 'structural_consistency'),
    ('partial', 'structural_consistency'), ('ordinary', 'structural_consistency'),
    ('auth01', 'structural_consistency'), ('auth01_extra', 'budget'),
    ('extra_call', 'budget'), ('extra_close', 'budget'),
    ('extra_lookup', 'budget'), ('extra_barrier', 'ordering'), ('repeated', 'ordering'),
    ('tied', 'ordering'), ('reversed_ordinals', 'ordering'), ('after_terminal', 'ordering'),
    ('fifth_barrier', 'budget'), ('aggregate_overflow', 'budget'),
])
def test_transaction_witness_recovery_bounds(tmp_path, case, expected):
    uid = _progress_id
    recovery = {'ordinary': False, 'auth01': 'contenders', 'auth01_extra': 'contenders',
                'extra_close': 'reserved',
                'extra_lookup': 'released'}.get(case, True)
    schedule = ('call_entered', 'before_begin', 'before_commit', 'unknown_commit')
    rows = [dict(_witness(100 + n * 4 + i), call_id=uid(200 + n),
                 method='close_lease' if n < 2 else 'reserve',
                 barrier=barrier, ordinal=1 + n + i * 12)
            for n in range(12) for i, barrier in enumerate(schedule)]
    rows.extend((_lookup(80), _lookup(81)))
    if case == 'reversed':
        rows.reverse()
    elif case == 'partial':
        rows = [rows[3], rows[1], rows[4], rows[7]]
    elif case == 'auth01':
        rows = _allowance_calls()
    elif case in ('extra_call', 'ordinary', 'auth01_extra'):
        rows = rows[::4] + [dict(_witness(300), call_id=uid(301), ordinal=71)]
    elif case == 'extra_close':
        for row in rows[8:12]:
            row['method'] = 'close_lease'
    elif case == 'extra_lookup':
        rows = [_lookup(n) for n in (80, 81, 82)]
    elif case == 'extra_barrier':
        rows[2]['barrier'] = 'after_begin'
    elif case == 'repeated':
        rows[1]['barrier'] = 'call_entered'
    elif case == 'tied':
        rows[1]['ordinal'] = rows[0]['ordinal']
    elif case == 'reversed_ordinals':
        rows[0]['ordinal'], rows[1]['ordinal'] = rows[1]['ordinal'], rows[0]['ordinal']
    elif case == 'after_terminal':
        rows[0]['ordinal'] = 99
    elif case in ('fifth_barrier', 'aggregate_overflow'):
        if case == 'fifth_barrier':
            rows = rows[:4]
        rows.append(dict(rows[0], ordinal=99, record_id=uid(315)))
    assert _inspect_transactions(tmp_path, rows, recovery=recovery) == expected


def _k01_expectations(view, change):
    """Fixed external selectors. No subject, digest or plan comes from the copy."""
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    plan = {
        **EMPTY_RECORDS,
        'authority.jsonl': (
            ('roe', uid(32)), ('lease', *subject),
            *(('event', *subject, uid(i)) for i in (50, 52, 54, 56, 43, 42, 31))),
        'observations.jsonl': (
            (uid(32), OPERATION, None, uid(70)), (uid(32), OPERATION, None, uid(71)),
            *((*subject, uid(i)) for i in (62, 63, 90, 45))),
        'progress.jsonl': tuple((uid(34), OPERATION, uid(7), uid(i)) for i in (101, 201, 301)),
        'physical.jsonl': (
            ('custody_receipt', uid(34), OPERATION, uid(7), uid(210)),
            ('custody_receipt', uid(34), OPERATION, uid(7), uid(220)),
            ('graph_closure_receipt', uid(34), OPERATION, uid(7), uid(101))),
    }
    if change in ('revoked', 'adopted', 'recovered', 'later_revocation'):
        position = 9 if change == 'later_revocation' else 6
        rows = plan['authority.jsonl']
        extra = ('event', uid(32), None, None, uid(97))
        plan['authority.jsonl'] = rows[:position] + (extra,) + rows[position:]
    mapping = ('S4-K01', view, f'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[{view}]')
    return (CASE, BUNDLE, OPERATION, plan), (mapping, 'a' * 64, 'c' * 64, 'b' * 64, ())


def _k01_saved_rows(view, ready, change):
    """Inert records only. Preserve failed case status even for a consistent copy."""
    uid = _progress_id
    action, approval, reviewed = _review_history(view)
    (tls, pre), (_, prepared, reserved, released, exchange, _), (worker,) = _worker_history()
    guard, (lease, observed, recorded, closed) = _guard_history()
    (cleanup,), _, _, ((_, closure),) = _cleanup_history(fresh=False)
    socket, source = _worker_custody()
    lease.update(review_view=view, release_event_id=uid(54))
    for key in contract.LEASE_TIME_FIELDS:
        lease[key] = reserved['details'][key] = reviewed[key]
    policy = _engagement_policy(lease)
    if change == 'excluded':
        policy['excluded_operations'] = list(policy['included_operations'])
    elif change == 'wrong_fixture':
        policy['allowed_fixture_ids'] = ['invalid']
    elif change in ('trust_sha256', 'runtime_lock_sha256'):
        policy[change] = 'f' * 64
    elif change == 'before_window':
        policy['not_before_utc'] = '2026-01-01T00:00:02.000000Z'
    elif change == 'after_window':
        policy['expires_utc'] = '2026-01-01T00:00:29.000000Z'
    elif change == 'exact_window':
        policy.update(not_before_utc=lease['prepared_utc'], expires_utc=lease['expires_utc'])
    # Rebind the action and lease even for negative policies. A stale digest
    # must not mask a failure to apply the actual policy.
    digest = hashlib.sha256(_canonical(policy)).hexdigest()
    if change == 'wrong_digest':
        digest = 'a' * 64
    action['payload']['roe_sha256'] = lease['roe_sha256'] = digest
    mutable = (*contract.LEASE_LINK_FIELDS, *contract.LEASE_TIME_FIELDS,
               'state', 'cancel_requested', 'close_kind')
    immutable = {k: v for k, v in lease.items() if k not in mutable}
    prepared['details']['lease_binding_sha256'] = hashlib.sha256(_canonical(immutable)).hexdigest()

    for tick, row in enumerate((socket, tls, source, pre, worker, guard, closure, cleanup), 4):
        row['observed_monotonic_ns'] = tick
    common = dict(owner_id=uid(34), session_id=uid(35), clock_epoch_id=uid(38))
    connector = _sample('connector', 1, **common, observed_monotonic_ns=4,
                        stage='socket_transferred', connection_attempts=1)
    worker.update(credential_reads=1, http_requests=1, tls_handshakes=1,
                  plaintext_request_bytes=256, plaintext_response_bytes=160)
    service = _sample('owned_service', 1, **common, observed_monotonic_ns=8, tls_handshakes=1,
                      server_received_requests=1, plaintext_request_bytes=256,
                      plaintext_response_bytes=160)
    guard['payload']['result'] = ready.copy()
    observed['details']['result'] = ready.copy()
    recorded['details']['result_sha256'] = hashlib.sha256(_canonical(ready)).hexdigest()
    if change == 'review_view':
        approval['payload']['review_view'] = 'terminal' if view == 'graphical' else 'graphical'
    elif change == 'late_approval':
        approval['observed_monotonic_ns'] = 4
    elif change == 'wrong_action':
        action['payload']['credential_reference'] = uid(99)
    elif change == 'wrong_tls':
        tls['payload']['trust_sha256'] = 'f' * 64
    elif change == 'wrong_source':
        source['payload']['release_event_id'] = uid(99)
    elif change == 'wrong_exchange':
        pre['payload']['release_event_id'] = uid(99)
    elif change == 'wrong_progress':
        worker['session_id'] = uid(99)
    elif change == 'wrong_result':
        guard['payload']['result'].update(outcome='degraded', service_status='degraded')
    elif change in ('wrong_cleanup', 'omitted_cleanup'):
        # A missing observation is unknown. A visible TLS reference cannot close a graph.
        closed['details']['cleanup_observation_id'] = uid(62 if change == 'wrong_cleanup' else 99)
    elif change in ('revision', 'generation'):
        recorded[change] += 1
        closed[change] += 1
    events = [prepared, reserved, released, exchange, observed, recorded, closed]
    if change in ('revoked', 'adopted', 'recovered', 'later_revocation'):
        transition = dict(exchange, kind='engagement_revoked', operation_id=None, lease_id=None,
                          event_id=uid(97), transaction_id=uid(98), generation=1,
                          details=dict(previous_generation=0))
        if change == 'adopted':
            transition.update(kind='roe_adopted', revision=2,
                              details=dict(previous_revision_sha256=digest, roe_sha256='f' * 64))
        elif change == 'recovered':
            transition.update(kind='owner_recovered', generation=0,
                              actor_owner_id=uid(94), actor_session_id=uid(95),
                              details=dict(previous_owner_id=uid(34), cleanup_observation_id=uid(96)))
        events.insert(len(events) if change == 'later_revocation' else 4, transition)
    previous = 'a' * 64
    for sequence, event in enumerate(events, 2):
        event.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    return {
        'authority.jsonl': (policy, lease, *events),
        'observations.jsonl': (action, approval, tls, pre, guard, cleanup),
        'physical.jsonl': (socket, source, closure),
        'progress.jsonl': (connector, worker, service),
    }


def check_k01_copies(tmp_path, monkeypatch, capfd, view, ready, changes):
    original = _source(tmp_path)
    before = _original_snapshot(original)
    parent = _parent_fd(tmp_path)
    outcomes = {}
    try:
        for change in changes:
            plan, pins = _k01_expectations(view, change)
            candidate = tmp_path / change
            shutil.copytree(original, candidate)
            context = json.loads((candidate / 'context.json').read_bytes())
            assert context['case_status'] == 'failed'
            context.update(variant_id=view, review_view=view,
                           node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[{view}]')
            _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
            _write(candidate / 'result.json', codec.encode_public_result(ready, OPERATION))
            for name, records in _k01_saved_rows(view, ready, change).items():
                _write(candidate / name, b''.join(_canonical(row) + b'\n' for row in records))
            _manifest_for(candidate)
            snapshot = _original_snapshot(candidate)
            python = inspect.inspect_owned_public_copy(parent, change, *plan, expected_inputs=pins)
            if capfd.readouterr() != ('', ''):
                pytest.fail('unexpected copy output', pytrace=False)
            with monkeypatch.context() as patch:
                patch.setattr(sys, 'argv', [
                    'inspect', 'public-copy', str(parent), change, CASE, BUNDLE, OPERATION])
                status = inspect._main(expected_copy=plan, expected_inputs=pins)
            out, err = capfd.readouterr()
            assert not err and out == python + '\n'
            assert status == int(python != 'structural_consistency')
            assert _original_snapshot(candidate) == snapshot and _original_snapshot(original) == before
            assert (plan, pins) == _k01_expectations(view, change)
            outcomes[change] = python
    finally:
        os.close(parent)
    return outcomes


@pytest.mark.parametrize('change,expected', [
    ('prepared', 'structural_consistency'), ('other_revision', 'structural_consistency'),
    ('sibling', 'structural_consistency'), ('prior_session', 'structural_consistency'),
    ('selected_review', 'structural_consistency'), ('both_reviews', 'structural_consistency'),
    ('foreign_session', 'identity'), ('conflicting_review', 'identity'),
    ('approval_id', 'identity'), ('credential_reference', 'identity'),
    ('reviewer_id', 'identity'), ('broker_id', 'identity'), ('shared_terminal', 'identity'),
])
def test_copy_review_lease_prefix(tmp_path, change, expected):
    """Only the prepared lease and ledger may survive a failed export."""
    uid = _progress_id
    _, (lease, prepared, *_), _ = _worker_history()
    lease.update(state='prepared', close_kind=None,
                 **dict.fromkeys(contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS))
    prepared.update(sequence=2, previous_event_sha256='a' * 64)
    history = [lease, prepared]
    reviews, plan = [], ()
    if change in ('reviewer_id', 'broker_id'):
        lease[change] = uid(99)
    elif change == 'shared_terminal':
        lease['broker_id'] = uid(99)
    elif change == 'other_revision':
        # A later exclusion says nothing about the fixture policy for revision 1.
        policy = _engagement_policy(lease)
        policy.update(revision=2, previous_revision_sha256=lease['roe_sha256'],
                      allowed_fixture_ids=[])
        lease['cancel_requested'] = True
        history.append(policy)
    elif change != 'prepared':
        sibling = dict(lease, operation_id=uid(80), lease_id=uid(81), approval_id=uid(82),
                       credential_reference=uid(83), action_sha256='f' * 64)
        if change in ('prior_session', 'selected_review', 'both_reviews',
                      'foreign_session', 'conflicting_review'):
            sibling.update(store_owner_id=uid(84), session_id=uid(85), broker_id=uid(86),
                           approval_id=lease['approval_id'], cancel_requested=True,
                           state='closed', close_kind='unadmitted', closure_event_id=uid(87))
            # Leave room for earlier preparation, invalidation, closure and recovery.
            prepared.update(sequence=6, previous_event_sha256='e' * 64)
            if change != 'prior_session':
                action, approval, _ = _review_history()
                reviews = [action, approval]
                plan = _review_expectations()[3]['observations.jsonl']
                if change == 'foreign_session':
                    action['observer_session_id'] = approval['observer_session_id'] = uid(99)
                elif change == 'conflicting_review':
                    action['observer_owner_id'] = approval['observer_owner_id'] = uid(84)
                    action['subject_owner_id'] = approval['subject_owner_id'] = uid(84)
                    action['observer_session_id'] = approval['observer_session_id'] = uid(85)
                elif change == 'both_reviews':
                    earlier = dict(approval, reference_id=uid(88), operation_id=uid(80),
                                   subject_owner_id=uid(84), observer_owner_id=uid(84),
                                   observer_session_id=uid(85), issuer_instance_id=uid(90),
                                   action_sha256=sibling['action_sha256'],
                                   payload=dict(approval['payload'], action_reference_id=uid(89),
                                                reviewed_action_sha256=sibling['action_sha256']))
                    reviews.append(earlier)
                    plan += ((uid(32), uid(80), None, uid(88)),)
        elif change != 'sibling':
            sibling[change] = lease[change]
        history.insert(0, sibling)
    assert _inspect_history(tmp_path, 'observations.jsonl', reviews, plan, history=history,
                            review_case='S4-A01' if change == 'shared_terminal' else None) == expected



def _check_a08_copy(tmp_path, monkeypatch, capfd, variant, rows, selectors, expected,
                    result=None, *, padding=0):
    mapping = ('S4-A08', variant, f'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[{variant}]')
    _check_failed_copy(tmp_path, monkeypatch, capfd, mapping, rows, selectors, expected,
                       result, padding=padding)


def _check_failed_copy(tmp_path, monkeypatch, capfd, mapping, rows, selectors, expected,
                       result=None, *, padding=0):
    """Read failed synthetic copies through the Python and CLI entry points."""
    pins = (mapping, 'a' * 64, 'c' * 64, 'b' * 64, ())
    plan = (CASE, BUNDLE, OPERATION, {**EMPTY_RECORDS, **selectors})
    source = _source(tmp_path)
    before = _original_snapshot(source)
    candidate = tmp_path / 'candidate'
    shutil.copytree(source, candidate)
    context = json.loads((candidate / 'context.json').read_bytes())
    assert context['case_status'] == 'failed'
    context.update(parent_id=mapping[0], variant_id=mapping[1], node_id=mapping[2])
    _write(candidate / 'context.json', codec.encode_case_context_record(context, CASE, BUNDLE))
    if result is None:
        result = dict(schema_version='1', operation_id=OPERATION, outcome='interrupted_unknown',
                      http_status=None, service_identifier=None, service_status=None)
    _write(candidate / 'result.json', codec.encode_public_result(result, OPERATION))
    for name, records in rows.items():
        _write(candidate / name, b''.join(_canonical(r) + b'\n' for r in records))
    if padding:
        # At the cap this is still invalid JSON. Above the cap, size must
        # fail before manifest comparison or parsing can become relevant.
        _write(candidate / 'result.json', b'.' * min(padding, 1024))
    _manifest_for(candidate)
    if padding > 1024:
        _write(candidate / 'result.json', b'.' * padding)
    snapshot = _original_snapshot(candidate)
    parent = _parent_fd(tmp_path)
    try:
        actual = inspect.inspect_owned_public_copy(parent, 'candidate', *plan, expected_inputs=pins)
        assert capfd.readouterr() == ('', '')
        with monkeypatch.context() as patch:
            patch.setattr(sys, 'argv', [
                'inspect', 'public-copy', str(parent), 'candidate', CASE, BUNDLE, OPERATION])
            status = inspect._main(expected_copy=plan, expected_inputs=pins)
        out, err = capfd.readouterr()
    finally:
        os.close(parent)
    assert _original_snapshot(source) == before and _original_snapshot(candidate) == snapshot
    assert (actual, status, out, err) == (
        expected, int(expected != 'structural_consistency'), expected + '\n', '')


@pytest.mark.parametrize('change,expected', [
    ('last_tick', 'structural_consistency'), ('deadline', 'ordering'), ('late', 'ordering'),
    ('degraded', 'ordering'), ('mismatched_epoch', 'identity'), ('reservation_only', 'ordering'),
    ('lease_only', 'ordering'), ('before_start', 'ordering'), ('historical', 'structural_consistency'),
    ('reservation_guard', 'structural_consistency'), ('reservation_generation', 'identity'),
    ('reservation_runtime', 'identity'),
    ('missing_guard', 'structural_consistency'),
])
def test_a08_copy_deadline(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    result = dict(schema_version='1', operation_id=OPERATION, outcome='ready', http_status=200,
                  service_identifier='recon-owned-status-v1', service_status='ready')
    if change == 'degraded':
        result.update(outcome='degraded', service_status='degraded')
    rows = _k01_saved_rows('terminal', result, 'control')
    plan = _k01_expectations('terminal', 'control')[0][3]
    _, lease, _, reservation, *_ = rows['authority.jsonl']
    guard, cleanup = rows['observations.jsonl'][-2:]
    deadline = lease['work_deadline_ns']
    guard['observed_monotonic_ns'] = deadline + {'last_tick': -1, 'late': 1}.get(change, 0)
    rows['physical.jsonl'][-1]['observed_monotonic_ns'] = deadline + 2
    cleanup['observed_monotonic_ns'] = deadline + 3
    if change.startswith('reservation_') or change in (
            'lease_only', 'before_start', 'historical', 'mismatched_epoch'):
        # No worker, TLS or custody records. A visible timing claim must
        # still agree with the guard for this same operation.
        subject = uid(32), OPERATION, uid(30)
        if change.startswith('reservation_'):
            history = (reservation,)
            authority = (('event', *subject, uid(52)),)
            if change != 'reservation_only':
                guard['observed_monotonic_ns'] = deadline - 1
            if change == 'reservation_generation':
                guard['subject_generation'] += 1
            if change == 'reservation_runtime':
                guard['runtime_lock_sha256'] = 'd' * 64
        else:
            history = (lease,)
            authority = (('lease', *subject),)
        if change == 'before_start':
            guard['observed_monotonic_ns'] = lease['operation_started_ns'] - 1
        elif change == 'mismatched_epoch':
            guard.update(clock_epoch_id=uid(99), observed_monotonic_ns=deadline - 1)
        elif change == 'historical':
            lease.update(close_kind='interrupted_unknown', completion_event_id=None,
                         cancel_requested=True)
            guard['observed_monotonic_ns'] = deadline - 1
            result = None
        rows = {'authority.jsonl': history, 'observations.jsonl': (guard,)}
        plan = {'authority.jsonl': authority, 'observations.jsonl': ((*subject, uid(90)),)}
    elif change == 'missing_guard':
        for fields in (rows, plan):
            records = fields['observations.jsonl']
            fields['observations.jsonl'] = records[:-2] + records[-1:]
    _check_a08_copy(tmp_path, monkeypatch, capfd, 'work_deadline', rows, plan, expected, result)


@pytest.mark.parametrize('change,expected', [
    ('revoked', 'identity'), ('adopted', 'identity'), ('recovered', 'identity'),
    ('later_revocation', 'structural_consistency'), ('generation', 'identity'),
])
def test_a08_copy_published_success(tmp_path, monkeypatch, capfd, change, expected):
    result = dict(schema_version='1', operation_id=OPERATION, outcome='ready', http_status=200,
                  service_identifier='recon-owned-status-v1', service_status='ready')
    plan = _k01_expectations('terminal', change)[0][3]
    rows = _k01_saved_rows('terminal', result, change)
    _check_a08_copy(tmp_path, monkeypatch, capfd, 'revoke_after_release', rows, plan, expected, result)


@pytest.mark.parametrize('change,expected', [
    ('cancel', 'structural_consistency'), ('revoked', 'structural_consistency'),
    ('revoked_before_release', 'ordering'), ('revoked_before_exchange', 'ordering'),
    ('uncancelled', 'identity'), ('after_closure', 'structural_consistency'),
    ('revoked_before_reservation', 'ordering'), ('missing_release', 'structural_consistency'),
    ('hidden_before', 'structural_consistency'), ('hidden_after', 'ordering'),
    ('omitted_before', 'structural_consistency'), ('omitted_after', 'ordering'),
    ('duplicate_cancellation', 'ordering'), ('old_generation', 'identity'),
])
def test_a08_copy_cancellation(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, lease, (prepared, reserved, released, exchange, stop, _, closed) = _lookup_lifecycle()
    variant = 'operator_cancel' if change == 'cancel' else 'revoke_after_release'
    numbers = [50, 52, 54, 56, 31]
    records = [prepared, reserved, released, exchange, closed]
    position = {'revoked_before_reservation': 1, 'revoked_before_release': 2, 'hidden_after': 2,
                'omitted_before': 2, 'omitted_after': 1,
                'revoked_before_exchange': 3, 'after_closure': 5}.get(change, 4)
    if change != 'cancel':
        stop.update(kind='engagement_revoked', operation_id=None, lease_id=None,
                    generation=1, details=dict(previous_generation=0))
        if change == 'after_closure':
            lease['cancel_requested'] = False
        else:
            closed['generation'] = 1
        if change == 'old_generation':
            closed['generation'] = 0
        if change == 'uncancelled':
            lease['cancel_requested'] = False
    records.insert(position, stop)
    numbers.insert(position, 58)
    if change == 'duplicate_cancellation':
        records.insert(-1, dict(closed, kind='cancellation_requested', event_id=uid(94),
                                transaction_id=uid(95), details=dict(reason='operator_cancel')))
        numbers.insert(-1, 94)
    previous = 'a' * 64
    for sequence, event in enumerate(records, 2):
        event.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    if change in ('missing_release', 'hidden_before', 'hidden_after'):
        records.remove(released)
        numbers.remove(54)
    if change in ('hidden_before', 'hidden_after'):
        records.remove(exchange)
        numbers.remove(56)
    subject = uid(32), OPERATION, uid(30)
    if change in ('omitted_before', 'omitted_after'):
        # Even without a lease, interrupted closure implies a reservation.
        # Only a gap before revocation can accommodate that reservation.
        records = [prepared, stop, closed]
        numbers = [50, 58, 31]
        plan = []
    else:
        records.insert(0, lease)
        plan = [('lease', *subject)]
    for number in numbers:
        target = (uid(32), None, None) if number == 58 and change != 'cancel' else subject
        plan.append(('event', *target, uid(number)))
    _check_a08_copy(tmp_path, monkeypatch, capfd, variant, {'authority.jsonl': tuple(records)},
                    {'authority.jsonl': tuple(plan)}, expected)


@pytest.mark.parametrize('change,expected', [
    ('gaps', 'structural_consistency'), ('later_lower', 'structural_consistency'),
    ('different_revision', 'structural_consistency'), ('wrong_total', 'budget'),
    ('over_policy', 'budget'), ('same_total', 'budget'), ('lower_total', 'budget'),
    ('duplicate_reservation', 'identity'), ('duplicate_lease', 'identity'),
    ('inconsistent_clock', 'identity'), ('sequence_collision', 'ordering'),
    ('no_closure_slot', 'budget'), ('impossible_jump', 'budget'),
    ('short_prefix', 'budget'), ('tight_prefix', 'structural_consistency'),
    ('visible_close', 'structural_consistency'), ('occupied_slot', 'budget'),
])
def test_a08_copy_reservation_totals(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, lease, (_, event, *_) = _lookup_lifecycle()
    policy = _engagement_policy(lease)
    vector = dict(contract.EVENT_BUDGET_VECTOR)
    event.update(sequence=10, previous_event_sha256='a' * 64)
    event['details']['usage_after'] = {k: v * 2 for k, v in vector.items()}
    later = dict(event, event_id=uid(100), transaction_id=uid(101), operation_id=uid(102),
                 lease_id=uid(103), sequence=24, previous_event_sha256='b' * 64,
                 details=dict(event['details'], reservation_id=uid(104)))
    for key in contract.LEASE_TIME_FIELDS:
        later['details'][key] += 10_000_000_000
    count = {'same_total': 2, 'lower_total': 1, 'no_closure_slot': 3,
             'visible_close': 3, 'occupied_slot': 3}.get(change, 4)
    later['details']['usage_after'] = {k: v * count for k, v in vector.items()}
    if change == 'later_lower':
        policy.update(revision=2, previous_revision_sha256='a' * 64)
        policy['budgets']['actions'] = 0
    elif change == 'different_revision':
        policy['budgets']['actions'] = 2
        later.update(revision=2, generation=1)
    elif change == 'over_policy':
        policy['budgets']['inbound_tls_bytes'] = 4 * vector['inbound_tls_bytes'] - 1
    elif change == 'wrong_total':
        later['details']['usage_after']['runtime_ms'] -= 1
    elif change == 'duplicate_reservation':
        later['details']['reservation_id'] = event['details']['reservation_id']
    elif change == 'duplicate_lease':
        later.update(lease_id=uid(30), operation_id=OPERATION)
    elif change == 'sequence_collision':
        later['sequence'] = 10
    elif change == 'no_closure_slot':
        later.update(sequence=11, previous_event_sha256=hashlib.sha256(_canonical(event)).hexdigest())
    elif change == 'impossible_jump':
        later['sequence'] = 12
    elif change in ('short_prefix', 'tight_prefix'):
        event['sequence'] = 3 if change == 'short_prefix' else 6
    subject = (OPERATION, uid(30)) if change == 'duplicate_lease' else (uid(102), uid(103))
    # Reversed file order. Unseen reservations can occur in sequence gaps.
    rows = [policy, later, event]
    plan = [('roe', uid(32)), ('event', uid(32), *subject, uid(100)),
            ('event', uid(32), OPERATION, uid(30), uid(52))]
    if change in ('visible_close', 'occupied_slot'):
        middle = dict(event, kind='lease_closed', sequence=11, event_id=uid(121),
                      transaction_id=uid(122), previous_event_sha256=hashlib.sha256(
                          _canonical(event)).hexdigest(),
                      details=dict(close_kind='unreleased', completion_event_id=None,
                                   cleanup_observation_id=uid(123)))
        if change == 'occupied_slot':
            middle.update(kind='cancellation_requested', details=dict(reason='operator_cancel'))
        later.update(sequence=12, previous_event_sha256=hashlib.sha256(_canonical(middle)).hexdigest())
        rows.append(middle)
        plan.append(('event', uid(32), OPERATION, uid(30), uid(121)))
    if change == 'inconsistent_clock':
        lease.update(state='reserved', cancel_requested=False, release_event_id=None,
                     close_kind=None, closure_event_id=None)
        lease['operation_started_ns'] += 1
        lease['work_deadline_ns'] += 1
        lease['cleanup_deadline_ns'] += 1
        rows.append(lease)
        plan.append(('lease', uid(32), OPERATION, uid(30)))
    _check_a08_copy(tmp_path, monkeypatch, capfd, 'connection_cap',
                    {'authority.jsonl': rows}, {'authority.jsonl': tuple(plan)}, expected)


@pytest.mark.parametrize('variant,role,field,limit', [
    ('tls_send_cap', 'operation_worker', 'tls_outbound_bytes', 8192),
    ('tls_send_cap', 'owned_service', 'tls_inbound_bytes', 8192),
    ('tls_receive_cap', 'operation_worker', 'tls_inbound_bytes', 16384),
    ('tls_receive_cap', 'owned_service', 'tls_outbound_bytes', 16384),
    ('plaintext_request_cap', 'operation_worker', 'plaintext_request_bytes', 512),
    ('plaintext_request_cap', 'owned_service', 'plaintext_request_bytes', 512),
    ('plaintext_response_cap', 'operation_worker', 'plaintext_response_bytes', 2048),
    ('plaintext_response_cap', 'owned_service', 'plaintext_response_bytes', 2048),
    ('connection_cap', 'connector', 'connection_attempts', 1),
])
@pytest.mark.parametrize('edge,expected', [
    ('unknown', 'structural_consistency'), ('exact', 'structural_consistency'), ('over', 'schema'),
])
def test_a08_copy_counter_caps(tmp_path, monkeypatch, capfd, variant, role, field, limit, edge, expected):
    uid = _progress_id
    number = {'operation_worker': 201, 'owned_service': 301, 'connector': 101}[role]
    row = _sample(role, 1, **{field: {'unknown': None, 'exact': limit, 'over': limit + 1}[edge]})
    _check_a08_copy(tmp_path, monkeypatch, capfd, variant, {'progress.jsonl': (row,)},
                    {'progress.jsonl': ((uid(4), OPERATION, uid(7), uid(number)),)}, expected)


@pytest.mark.parametrize('count,expected', [(11, 'structural_consistency'), (12, 'schema')])
def test_a08_copy_closure_count(tmp_path, monkeypatch, capfd, count, expected):
    """Bound the saved receipt only. No assertion about a real process cap."""
    uid = _progress_id
    _, _, _, ((_, closure),) = _cleanup_history(fresh=False)
    closure['payload'].update(expected_processes=count, reaped_processes=count,
                              member_process_receipt_ids=[uid(300 + i) for i in range(count)])
    plan = (('graph_closure_receipt', uid(34), OPERATION, uid(7), uid(101)),)
    _check_a08_copy(tmp_path, monkeypatch, capfd, 'process_cap', {'physical.jsonl': (closure,)},
                    {'physical.jsonl': plan}, expected)


@pytest.mark.parametrize('size,expected', [
    (0, 'structural_consistency'), (1024, 'schema'), (1025, 'oversize'),
])
def test_a08_copy_result_size(tmp_path, monkeypatch, capfd, size, expected):
    _check_a08_copy(tmp_path, monkeypatch, capfd, 'public_output_cap', {}, {}, expected, padding=size)


def _check_a06_trust(tmp_path, monkeypatch, capfd, expected, observations, authority=()):
    # Fixed caller selectors are independent of the digests claimed by the copy.
    mapping = ('S4-A06', 'untrusted_ca',
               'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[untrusted_ca]')
    rows = {'observations.jsonl': tuple(row for _, row in observations),
            'authority.jsonl': tuple(row for _, row in authority)}
    plan = {'observations.jsonl': tuple(key for key, _ in observations),
            'authority.jsonl': tuple(key for key, _ in authority)}
    _check_failed_copy(tmp_path, monkeypatch, capfd, mapping, rows, plan, expected)


@pytest.mark.parametrize('change,expected', [
    ('matching', 'structural_consistency'), ('historical', 'structural_consistency'),
    ('only_action', 'structural_consistency'), ('only_tls', 'structural_consistency'),
    ('no_tls', 'structural_consistency'), ('unselected', 'structural_consistency'),
    ('action_ca', 'identity'), ('worker_ca', 'identity'), ('reversed', 'identity'),
    ('lease_ca', 'identity'), ('second_action', 'identity'),
])
def test_a06_copy_ca_without_approval(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    action, _, lease = _review_history()
    (tls, _), _, _ = _worker_history()
    observations = [((uid(32), OPERATION, None, uid(70)), action),
                    ((uid(32), OPERATION, uid(30), uid(62)), tls)]
    authority = []
    if change == 'only_tls':
        observations.pop(0)
    elif change == 'only_action':
        observations.pop()
    elif change in ('no_tls', 'lease_ca'):
        observations.pop()
        if change == 'lease_ca':
            lease['trust_sha256'] = '1' * 64
        authority.append((('lease', uid(32), OPERATION, uid(30)), lease))
    elif change in ('second_action', 'unselected'):
        # Another review need not be selected. It still cannot redefine
        # the CA pinned by an identical lock.
        other = dict(action, reference_id=uid(77), action_sha256='7' * 64,
                     payload=dict(action['payload'], credential_reference=uid(79)))
        if change == 'second_action':
            other['payload']['trust_sha256'] = '1' * 64
        observations[1] = ((uid(32), OPERATION, None, uid(77)), other)
    elif change in ('action_ca', 'historical'):
        action['payload']['trust_sha256'] = '1' * 64
        if change == 'historical':
            # This earlier action has its own lock, distinct subject and
            # immutable action digest. The worker alone supplies no revision.
            action.update(runtime_lock_sha256='2' * 64, operation_id=uid(88),
                          action_sha256='3' * 64)
            observations[0] = ((uid(32), uid(88), None, uid(70)), action)
    elif change in ('worker_ca', 'reversed'):
        tls['payload']['trust_sha256'] = '1' * 64
        if change == 'reversed':
            observations.reverse()
    _check_a06_trust(tmp_path, monkeypatch, capfd, expected, observations, authority)


@pytest.mark.parametrize('change,expected', [
    ('matching', 'structural_consistency'), ('single', 'structural_consistency'),
    ('ca', 'identity'), ('leaf', 'identity'), ('reverse_leaf', 'identity'),
    ('swap', 'identity'),
])
def test_a06_copy_peer_pins(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    (tls, _), _, _ = _worker_history()
    other = dict(tls, operation_id=uid(80), lease_id=uid(81), reference_id=uid(82),
                 issuer_instance_id=uid(83), action_sha256='8' * 64,
                 payload=dict(tls['payload'], socket_observation_id=uid(84)))
    observations = [((uid(32), OPERATION, uid(30), uid(62)), tls),
                    ((uid(32), uid(80), uid(81), uid(82)), other)]
    if change == 'single':
        observations.pop()
        # With no public pin to compare, this digest proves nothing.
        tls['payload']['peer_certificate_sha256'] = '9' * 64
    elif change == 'ca':
        other['payload']['trust_sha256'] = '1' * 64
    elif change in ('leaf', 'reverse_leaf'):
        other['payload']['peer_certificate_sha256'] = '1' * 64
        if change == 'reverse_leaf':
            observations.reverse()
    elif change == 'swap':
        other['payload'].update(trust_sha256=tls['payload']['peer_certificate_sha256'],
                                peer_certificate_sha256=tls['payload']['trust_sha256'])
    _check_a06_trust(tmp_path, monkeypatch, capfd, expected, observations)


@pytest.mark.parametrize('source', ['action', 'lease', 'reservation'])
@pytest.mark.parametrize('change,expected', [
    ('matching', 'structural_consistency'), ('changed_ca', 'identity'),
    ('changed_lock', 'identity'), ('historical_lock', 'structural_consistency'),
    ('other_revision', 'structural_consistency'), ('other_engagement', 'structural_consistency'),
])
def test_a06_copy_policy_ca(tmp_path, monkeypatch, capfd, source, change, expected):
    uid = _progress_id
    action, _, lease = _review_history()
    (tls, _), (_, _, reserved, *_), _ = _worker_history()
    policy = _engagement_policy(lease)
    engagement = uid(32)
    if change in ('changed_lock', 'historical_lock'):
        policy['runtime_lock_sha256'] = '2' * 64
    if change not in ('matching', 'changed_lock'):
        policy['trust_sha256'] = '1' * 64
    if change == 'other_engagement':
        engagement = policy['engagement_id'] = uid(87)
    elif change in ('other_revision', 'historical_lock'):
        policy.update(revision=2, previous_revision_sha256='a' * 64)
    # Recompute both public digests so an unrelated stale hash cannot
    # account for a refusal. There is no selected approval in this copy.
    if change in ('matching', 'changed_ca', 'changed_lock'):
        digest = hashlib.sha256(_canonical(policy)).hexdigest()
        action['payload']['roe_sha256'] = lease['roe_sha256'] = digest
    observations = []
    authority = [(('roe', engagement), policy)]
    if source == 'action':
        observations.append(((uid(32), OPERATION, None, uid(70)), action))
    elif source == 'lease':
        authority.append((('lease', uid(32), OPERATION, uid(30)), lease))
    else:
        # The original reservation establishes which revision to compare
        # even if neither the lease nor the approval was exported.
        authority.append((('event', uid(32), OPERATION, uid(30), uid(52)), reserved))
        observations.append(((uid(32), OPERATION, uid(30), uid(62)), tls))
    _check_a06_trust(tmp_path, monkeypatch, capfd, expected, observations, authority)


@pytest.mark.parametrize('kind,number,expected', [
    ('lease_prepared', 50, 'identity'), ('credential_released', 54, 'identity'),
    ('exchange_observed', 56, 'identity'), ('lease_closed', 31, 'structural_consistency'),
])
def test_a06_copy_original_revision(tmp_path, monkeypatch, capfd, kind, number, expected):
    uid = _progress_id
    (tls, _), (lease, *events), _ = _worker_history()
    event = next(row for row in events if row['kind'] == kind)
    policy = _engagement_policy(lease)
    policy['trust_sha256'] = '1' * 64
    if kind == 'lease_closed':
        # Cleanup can be recorded under a later revision. It does not
        # identify the policy governing an earlier verified observation.
        policy.update(revision=2, previous_revision_sha256='a' * 64)
        event.update(revision=2, generation=1)
    subject = uid(32), OPERATION, uid(30)
    _check_a06_trust(tmp_path, monkeypatch, capfd, expected, [((*subject, uid(62)), tls)],
                     [(('event', *subject, uid(number)), event), (('roe', uid(32)), policy)])


@pytest.mark.parametrize('change,expected', [
    ('same_revision', 'identity'), ('lock_only', 'identity'),
    ('other_action', 'identity'), ('other_revision', 'structural_consistency'),
    ('other_engagement', 'structural_consistency'), ('same_action', 'identity'),
    ('other_action_no_revision', 'structural_consistency'), ('work_revision', 'identity'),
    ('later_cleanup', 'structural_consistency'),
])
def test_a06_copy_missing_policy(tmp_path, monkeypatch, capfd, change, expected):
    """Two claims can contradict each other even when the ROE row was omitted."""
    uid = _progress_id
    action, _, lease = _review_history()
    (tls, _), (_, _, reserved, _, _, closed), _ = _worker_history()
    action['runtime_lock_sha256'] = '2' * 64
    if change != 'lock_only':
        action['payload']['trust_sha256'] = '1' * 64
    if change not in ('same_revision', 'lock_only', 'same_action'):
        action['action_sha256'] = '3' * 64
    engagement = uid(32)
    if change in ('other_revision', 'later_cleanup'):
        action['payload'].update(revision=2, roe_sha256='4' * 64)
    if change == 'other_engagement':
        engagement = action['engagement_id'] = uid(89)
        action['payload']['roe_sha256'] = '5' * 64
    observations = [((engagement, OPERATION, None, uid(70)), action)]
    subject = uid(32), OPERATION, uid(30)
    authority = []
    if change in ('same_action', 'other_action_no_revision', 'work_revision', 'later_cleanup'):
        observations.append(((*subject, uid(62)), tls))
        if change == 'work_revision':
            authority.append((('event', *subject, uid(52)), reserved))
        elif change == 'later_cleanup':
            closed.update(revision=2, generation=1)
            authority.append((('event', *subject, uid(31)), closed))
    else:
        authority.append((('lease', *subject), lease))
    _check_a06_trust(tmp_path, monkeypatch, capfd, expected, observations, authority)


def _check_k03_copy(tmp_path, monkeypatch, capfd, variant, expected, authority):
    """The label selects a failed synthetic copy. It cannot establish a clock decision."""
    mapping = ('S4-K03', variant, f'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[{variant}]')
    rows = {'authority.jsonl': tuple(row for _, row in authority)}
    plan = {'authority.jsonl': tuple(key for key, _ in authority)}
    _check_failed_copy(tmp_path, monkeypatch, capfd, mapping, rows, plan, expected)


@pytest.mark.parametrize('change,expected', [
    ('exact', 'structural_consistency'), ('missing_policy', 'structural_consistency'),
    ('other_revision', 'structural_consistency'), ('other_engagement', 'structural_consistency'),
    ('nonadjacent', 'structural_consistency'), ('wrong_parent', 'identity'),
    ('final_revision', 'structural_consistency'), ('past_revision_cap', 'budget'),
    ('before_start', 'identity'), ('after_end', 'identity'), ('at_end', 'identity'),
    ('wrong_digest', 'identity'), ('unadmitted', 'identity'), ('prepared', 'identity'),
])
def test_k03_copy_policy_window(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, (lease, _) = _closed_lookup('unadmitted' if change in ('unadmitted', 'prepared') else 'unreleased')
    if change == 'prepared':
        lease.update(state='prepared', close_kind=None, closure_event_id=None)
    policy = _engagement_policy(lease)
    policy.update(not_before_utc=lease['prepared_utc'], expires_utc=lease['expires_utc'])
    engagement = uid(32)
    if change in ('before_start', 'unadmitted', 'other_engagement', 'other_revision'):
        policy['not_before_utc'] = '2026-01-01T00:00:01.000001Z'
    elif change in ('after_end', 'prepared'):
        policy['expires_utc'] = '2026-01-01T00:00:29.999999Z'
    elif change == 'at_end':
        policy.update(not_before_utc='2026-01-01T00:00:00.000000Z', expires_utc=lease['prepared_utc'])
    if change == 'other_engagement':
        engagement = policy['engagement_id'] = uid(99)
    elif change == 'other_revision':
        policy.update(revision=2, previous_revision_sha256=lease['roe_sha256'])
    elif change in ('nonadjacent', 'wrong_parent', 'final_revision', 'past_revision_cap'):
        revision = {'nonadjacent': 3, 'wrong_parent': 2, 'final_revision': 64, 'past_revision_cap': 65}
        policy.update(revision=revision[change], previous_revision_sha256='5' * 64)
    elif change != 'wrong_digest':
        # Rebind even a bad window to isolate the validity check.
        lease['roe_sha256'] = hashlib.sha256(_canonical(policy)).hexdigest()
    rows = [(('lease', uid(32), OPERATION, uid(30)), lease)]
    if change != 'missing_policy':
        rows.append((('roe', engagement), policy))
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'window_expiry', expected, rows)


@pytest.mark.parametrize('change,expected', [
    ('revoked', 'structural_consistency'), ('adopted', 'structural_consistency'),
    ('recovered', 'structural_consistency'), ('cancelled', 'structural_consistency'),
    ('later_stop', 'structural_consistency'), ('utc_back', 'structural_consistency'),
    ('utc_ahead', 'structural_consistency'), ('file_order', 'structural_consistency'),
    ('not_cancelled', 'identity'), ('stale_closure', 'identity'),
    ('before_reserved', 'ordering'), ('before_release', 'ordering'),
    # A stale post-adoption revision fails identity before the gap check.
    ('adopt_before_release', 'identity'), ('cancel_before_release', 'ordering'),
    ('recovery_before_release', 'ordering'), ('hidden_before', 'structural_consistency'),
    ('hidden_after', 'ordering'), ('partial_charge', 'structural_consistency'),
    ('no_charge_slot', 'ordering'), ('adopt_hidden_after', 'ordering'),
])
def test_k03_copy_invalidation(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, lease, (prepared, reserved, released, _, stop, _, closed) = _lookup_lifecycle()
    variant = {'utc_back': 'clock_rollback', 'utc_ahead': 'clock_forward',
               'cancelled': 'lease_revocation', 'cancel_before_release': 'lease_revocation',
               'revoked': 'engagement_revocation'}.get(change, 'revoke_before_release')
    subject = uid(32), OPERATION, uid(30)
    stop_subject = uid(32), None, None
    if change in ('cancelled', 'cancel_before_release'):
        stop_subject = subject
    else:
        stop.update(kind='engagement_revoked', operation_id=None, lease_id=None,
                    generation=1, details=dict(previous_generation=0))
        if change in ('adopted', 'adopt_before_release', 'adopt_hidden_after'):
            stop.update(kind='roe_adopted', revision=2, details=dict(
                previous_revision_sha256=lease['roe_sha256'], roe_sha256='7' * 64))
        elif change in ('recovered', 'recovery_before_release'):
            stop.update(kind='owner_recovered', generation=0,
                        actor_owner_id=uid(90), actor_session_id=uid(91),
                        details=dict(previous_owner_id=uid(34), cleanup_observation_id=uid(92)))
        if change not in ('stale_closure', 'later_stop'):
            for key in ('revision', 'generation', 'actor_owner_id', 'actor_session_id'):
                closed[key] = stop[key]
    if change in ('later_stop', 'not_cancelled'):
        lease['cancel_requested'] = False
    if change == 'utc_back':
        stop['recorded_utc'] = '2025-12-31T23:59:59.000000Z'
    elif change == 'utc_ahead':
        stop['recorded_utc'] = '2026-01-03T00:00:00.000000Z'
    events = [(50, prepared), (52, reserved), (31, closed)]
    if 'release' in change or 'hidden' in change:
        events.insert(2, (54, released))
    else:
        lease.update(release_event_id=None, close_kind='unreleased')
        closed['details']['close_kind'] = 'unreleased'
    position = {'later_stop': 3, 'before_reserved': 1, 'no_charge_slot': 1,
                'hidden_before': 3}.get(change, 2)
    events.insert(position, (58, stop))
    previous = 'a' * 64
    rows = [(('lease', *subject), lease)]
    if change in ('partial_charge', 'no_charge_slot'):
        rows.clear()
    for sequence, (number, event) in enumerate(events, 2):
        event.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(event)).hexdigest()
        if ((number == 54 and 'hidden' in change)
                or (number == 52 and change in ('partial_charge', 'no_charge_slot'))):
            continue
        rows.append((('event', *(stop_subject if number == 58 else subject), uid(number)), event))
    if change == 'file_order':
        rows.reverse()
    _check_k03_copy(tmp_path, monkeypatch, capfd, variant, expected, rows)


@pytest.mark.parametrize('change,expected', [
    ('prior_adoption', 'structural_consistency'), ('future_adoption', 'structural_consistency'),
    ('reused_digest', 'identity'),
    ('prior_gap', 'structural_consistency'), ('future_gap', 'structural_consistency'),
    ('partial_revoke', 'structural_consistency'), ('wrong_predecessor', 'identity'),
    ('wrong_adoption_digest', 'identity'), ('future_revision', 'identity'),
    ('missing_generation', 'identity'), ('too_many_versions', 'ordering'),
    # The previous generation is possible in isolation, but there is no
    # slot for the intervening adoption in this adjacent sequence.
    ('prior_revoke', 'ordering'), ('implicit_active', 'identity'),
    ('revision_regression', 'identity'), ('wrong_revocation_generation', 'identity'),
    ('backwards', 'identity'), ('post_revoke_adopt', 'identity'),
    ('duplicate_revoke', 'identity'), ('unmarked_invalidation', 'identity'),
])
def test_k03_copy_revision_order(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, (lease, closed) = _closed_lookup('unadmitted')
    _, _, (prepared, _, _, _, transition, _, _) = _lookup_lifecycle()
    digest = lease['roe_sha256']
    transition.update(kind='roe_adopted', operation_id=None, lease_id=None,
                      details=dict(previous_revision_sha256=None, roe_sha256=digest))
    items = [(1, 58, transition), (2, 50, prepared), (3, 31, closed)]
    if change in ('future_adoption', 'wrong_predecessor', 'missing_generation', 'reused_digest'):
        transition.update(revision=2, generation=1, details=dict(
            previous_revision_sha256=digest, roe_sha256='2' * 64))
        if change == 'wrong_predecessor':
            transition['details']['previous_revision_sha256'] = 'b' * 64
        elif change == 'reused_digest':
            transition['details']['roe_sha256'] = digest
        elif change == 'missing_generation':
            transition['generation'] = 2
        items = [(2, 50, prepared), (3, 31, closed), (4, 58, transition)]
    elif change == 'wrong_adoption_digest':
        transition['details']['roe_sha256'] = '3' * 64
    elif change in ('prior_gap', 'future_revision', 'implicit_active', 'backwards',
                    'revision_regression'):
        if change == 'prior_gap':
            lease.update(revision=2, generation=1)
        elif change == 'future_revision':
            lease['revision'] = 2
        elif change == 'implicit_active':
            lease['generation'] = 1
        else:
            lease.update(revision=2, generation=1)
        prepared.update(revision=lease['revision'], generation=lease['generation'])
        if change != 'backwards':
            closed.update(revision=lease['revision'], generation=lease['generation'])
        if change == 'revision_regression':
            closed['revision'] = 1
        mutable = (*contract.LEASE_LINK_FIELDS, *contract.LEASE_TIME_FIELDS,
                   'state', 'cancel_requested', 'close_kind')
        binding = {k: v for k, v in lease.items() if k not in mutable}
        prepared['details']['lease_binding_sha256'] = hashlib.sha256(_canonical(binding)).hexdigest()
        items = [(3, 50, prepared), (4, 31, closed)]
    elif change in ('future_gap', 'too_many_versions', 'unmarked_invalidation'):
        # One omitted adoption is possible only if there is a slot before
        # closure. That later authority version also implies cancellation.
        lease['cancel_requested'] = change != 'unmarked_invalidation'
        closed.update(revision=2, generation=1)
        items = [(2, 50, prepared), (3 if change == 'too_many_versions' else 4, 31, closed)]
    elif change != 'prior_adoption':
        transition.update(kind='engagement_revoked', generation=1, details=dict(previous_generation=0))
        lease['cancel_requested'] = True
        closed['generation'] = 1
        items = [(2, 50, prepared), (3, 58, transition), (4, 31, closed)]
        if change == 'prior_revoke':
            transition.update(revision=2, generation=2, details=dict(previous_generation=1))
            closed.update(revision=2, generation=2)
        elif change == 'wrong_revocation_generation':
            transition.update(generation=2, details=dict(previous_generation=1))
            closed.update(generation=2)
        elif change in ('post_revoke_adopt', 'duplicate_revoke'):
            extra = dict(transition, event_id=uid(96), transaction_id=uid(97),
                         generation=2, details=dict(previous_generation=1))
            if change == 'post_revoke_adopt':
                extra.update(kind='roe_adopted', revision=2, details=dict(
                    previous_revision_sha256=digest, roe_sha256='3' * 64))
            items.append((5, 96, extra))
    subject = uid(32), OPERATION, uid(30)
    rows = [(('lease', *subject), lease)]
    previous = 'a' * 64
    last = 0
    for sequence, number, event in items:
        event.update(sequence=sequence, previous_event_sha256=(
            None if sequence == 1 else previous if last + 1 == sequence else 'a' * 64))
        last = sequence
        previous = hashlib.sha256(_canonical(event)).hexdigest()
        target = subject if number in (50, 31) else (uid(32), None, None)
        rows.append((('event', *target, uid(number)), event))
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'lease_expiry', expected, rows)


@pytest.mark.parametrize('change,expected', [
    ('charge_only', 'structural_consistency'), ('stale_charge', 'identity'),
    ('stale_cancel', 'identity'), ('wrong_first', 'ordering'),
    ('wrong_first_slot', 'ordering'), ('final_event', 'structural_consistency'),
    ('past_event_cap', 'budget'), ('lease_past_cap', 'budget'),
])
def test_k03_copy_partial_transition(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, lease, (prepared, reserved, _, _, cancel, _, _) = _lookup_lifecycle()
    subject = uid(32), OPERATION, uid(30)
    prepared.update(sequence=2, previous_event_sha256='a' * 64)
    rows = [(('event', *subject, uid(50)), prepared)]
    if change == 'lease_past_cap':
        lease.update(revision=65, generation=64)
        rows = [(('lease', *subject), lease)]
    elif change in ('wrong_first', 'wrong_first_slot', 'final_event', 'past_event_cap'):
        if change == 'wrong_first':
            prepared.update(sequence=1, previous_event_sha256=None)
        elif change == 'wrong_first_slot':
            prepared.update(sequence=3, previous_event_sha256='b' * 64)
            cancel.update(kind='roe_adopted', operation_id=None, lease_id=None,
                          sequence=2, previous_event_sha256='a' * 64,
                          details=dict(previous_revision_sha256=None, roe_sha256='c' * 64))
            prepared['previous_event_sha256'] = hashlib.sha256(_canonical(cancel)).hexdigest()
            rows.append((('event', uid(32), None, None, uid(58)), cancel))
        else:
            revision = 64 if change == 'final_event' else 65
            prepared.update(sequence=revision + 1, revision=revision, generation=revision - 1)
    else:
        number, event = (58, cancel) if change == 'stale_cancel' else (52, reserved)
        event.update(sequence=4, previous_event_sha256='a' * 64)
        if change != 'charge_only':
            event.update(revision=2, generation=1)
        rows.append((('event', *subject, uid(number)), event))
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'lease_revocation', expected, rows)


@pytest.mark.parametrize('stop_kind', ['closure', 'revoke'])
@pytest.mark.parametrize('slots,expected', [(1, 'ordering'), (2, 'structural_consistency')])
def test_k03_copy_distinct_slots(tmp_path, monkeypatch, capfd, stop_kind, slots, expected):
    uid = _progress_id
    _, (lease, closed) = _closed_lookup('unreleased')
    _, _, (prepared, _, _, _, stop, _, _) = _lookup_lifecycle()
    subject = uid(32), OPERATION, uid(30)
    prepared.update(sequence=2, previous_event_sha256='a' * 64)
    rows = [(('event', *subject, uid(50)), prepared)]
    # Both a reservation and the next adoption must precede this boundary.
    closed.update(sequence=3 + slots, revision=2, generation=1, previous_event_sha256='c' * 64)
    if stop_kind == 'closure':
        lease['cancel_requested'] = True
        rows.append((('lease', *subject), lease))
    else:
        stop.update(kind='engagement_revoked', operation_id=None, lease_id=None,
                    sequence=3 + slots, revision=2, generation=2, previous_event_sha256='d' * 64,
                    details=dict(previous_generation=1))
        rows.append((('event', uid(32), None, None, uid(58)), stop))
        closed.update(sequence=4 + slots, generation=2,
                      previous_event_sha256=hashlib.sha256(_canonical(stop)).hexdigest())
    rows.append((('event', *subject, uid(31)), closed))
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'engagement_revocation', expected, rows)


@pytest.mark.parametrize('boundary', ['adoption', 'recovery'])
@pytest.mark.parametrize('cut,end,expected', [
    (3, 5, 'ordering'), (4, 5, 'structural_consistency'), (3, 6, 'structural_consistency'),
])
def test_k03_copy_unknown_generation(tmp_path, monkeypatch, capfd, boundary, cut, end, expected):
    uid = _progress_id
    _, (_, closed) = _closed_lookup('unreleased')
    _, _, (_, _, _, _, stop, _, _) = _lookup_lifecycle()
    # Creation occupies 1. The missing preparation and reservation need
    # two open slots under one authority, on either side of the change.
    stop.update(operation_id=None, lease_id=None, sequence=cut, previous_event_sha256='a' * 64)
    if boundary == 'adoption':
        stop.update(kind='roe_adopted', revision=2, generation=1,
                    details=dict(previous_revision_sha256='7' * 64, roe_sha256='8' * 64))
        closed.update(revision=2, generation=1)
    else:
        stop.update(kind='owner_recovered', actor_owner_id=uid(91), actor_session_id=uid(92),
                    details=dict(previous_owner_id=uid(34), cleanup_observation_id=uid(93)))
        closed.update(actor_owner_id=uid(91), actor_session_id=uid(92))
    previous = hashlib.sha256(_canonical(stop)).hexdigest() if end == cut + 1 else 'b' * 64
    closed.update(sequence=end, previous_event_sha256=previous)
    rows = [(('event', uid(32), None, None, uid(58)), stop),
            (('event', uid(32), OPERATION, uid(30), uid(31)), closed)]
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'engagement_revocation', expected, rows)


@pytest.mark.parametrize('owner,cut,end,expected', [
    ('old', 4, 5, 'structural_consistency'), ('new', 2, 5, 'structural_consistency'),
    ('old', 2, 5, 'ordering'), ('new', 4, 5, 'ordering'),
    ('uncancelled', 4, 5, 'identity'),
])
def test_k03_copy_owner_window(tmp_path, monkeypatch, capfd, owner, cut, end, expected):
    uid = _progress_id
    _, (lease, closed) = _closed_lookup('unreleased')
    _, _, (_, _, _, _, stop, _, _) = _lookup_lifecycle()
    # Two slots are available on one side only. A new owner may close
    # the original lease but cannot prepare or reserve it retroactively.
    stop.update(kind='owner_recovered', operation_id=None, lease_id=None,
                actor_owner_id=uid(91), actor_session_id=uid(92), sequence=cut,
                previous_event_sha256='a' * 64,
                details=dict(previous_owner_id=uid(34), cleanup_observation_id=uid(93)))
    if owner == 'new':
        lease.update(store_owner_id=uid(91), session_id=uid(92))
    lease['cancel_requested'] = owner == 'old'
    previous = hashlib.sha256(_canonical(stop)).hexdigest() if end == cut + 1 else 'b' * 64
    closed.update(actor_owner_id=uid(91), actor_session_id=uid(92),
                  sequence=end, previous_event_sha256=previous)
    rows = [(('lease', uid(32), OPERATION, uid(30)), lease),
            (('event', uid(32), None, None, uid(58)), stop),
            (('event', uid(32), OPERATION, uid(30), uid(31)), closed)]
    _check_k03_copy(tmp_path, monkeypatch, capfd, 'lease_revocation', expected, rows)


def _check_k02_records(tmp_path, monkeypatch, capfd, authority, expected, observations=()):
    """Hold the mapping fixed while varying only public claims and omissions."""
    mapping = ('S4-K02', 'foreign_action',
               'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[foreign_action]')
    entries = {'authority.jsonl': authority, 'observations.jsonl': observations}
    selectors = {name: tuple(key for key, _ in rows) for name, rows in entries.items()}
    records = {name: [row for _, row in rows] for name, rows in entries.items()}
    _check_failed_copy(tmp_path, monkeypatch, capfd, mapping, records, selectors, expected)


@pytest.mark.parametrize('change,expected', [
    ('prepared', 'structural_consistency'), ('event_only', 'structural_consistency'),
    ('reversed', 'structural_consistency'), ('actor', 'identity'), ('session', 'identity'),
    ('opaque_id', 'identity'), ('reviewer', 'identity'), ('digest', 'identity'),
    ('policy', 'structural_consistency'), ('stale_policy', 'identity'),
    ('excluded', 'identity'), ('outside', 'identity'), ('later', 'structural_consistency'),
])
def test_k02_copy_preparation(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    _, (lease, prepared, *_), _ = _worker_history()
    lease.update(state='prepared', close_kind=None,
                 **dict.fromkeys(contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS))
    prepared.update(sequence=2, previous_event_sha256='a' * 64)
    rows = [(('lease', *subject), lease), (('event', *subject, uid(50)), prepared)]
    if change == 'event_only':
        rows.pop(0)
    elif change == 'reversed':
        rows.reverse()
    elif change == 'actor':
        prepared['actor_owner_id'] = uid(99)
    elif change == 'session':
        prepared['actor_session_id'] = uid(99)
    elif change == 'opaque_id':
        lease['credential_reference'] = uid(99)
    elif change == 'reviewer':
        lease['reviewer_id'] = uid(99)
    elif change == 'digest':
        prepared['details']['lease_binding_sha256'] = 'f' * 64
    elif change in ('policy', 'stale_policy', 'excluded', 'outside', 'later'):
        # Isolate policy agreement from preparation digest agreement.
        rows.pop()
        policy = _engagement_policy(lease)
        if change == 'excluded':
            policy['allowed_fixture_ids'] = ['invalid']
        elif change == 'outside':
            policy['not_before_utc'] = '2026-01-01T00:00:02.000000Z'
        elif change == 'later':
            policy.update(revision=2, previous_revision_sha256=lease['roe_sha256'],
                          allowed_fixture_ids=[])
            lease['cancel_requested'] = True
        if change not in ('later', 'stale_policy'):
            lease['roe_sha256'] = hashlib.sha256(_canonical(policy)).hexdigest()
        rows.append((('roe', uid(32)), policy))
    _check_k02_records(tmp_path, monkeypatch, capfd, rows, expected)


@pytest.mark.parametrize('change,expected', [
    ('partial', 'structural_consistency'), ('omitted_lease', 'structural_consistency'),
    ('distinct', 'structural_consistency'), ('unrelated', 'structural_consistency'),
    ('approval', 'structural_consistency'), ('reference', 'identity'),
    ('different_action', 'identity'), ('template', 'identity'), ('fixture', 'identity'),
    ('generation', 'identity'), ('session', 'identity'), ('epoch', 'identity'),
    ('lock', 'identity'), ('owner', 'identity'),
    ('late', 'ordering'), ('tie', 'structural_consistency'),
    ('pending', 'structural_consistency'), ('late_distinct', 'structural_consistency'),
])
def test_k02_copy_saved_action(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    action, approval, lease = _review_history()
    authority = [(('lease', uid(32), OPERATION, uid(30)), lease)]
    reviews = [((uid(32), OPERATION, None, uid(70)), action)]
    if change == 'omitted_lease':
        authority.clear()
    elif change in ('distinct', 'late_distinct'):
        action['action_sha256'] = 'f' * 64
        action['payload']['credential_reference'] = uid(99)
    elif change == 'unrelated':
        action.update(engagement_id=uid(98), operation_id=uid(99), action_sha256='f' * 64)
        reviews = [((uid(98), uid(99), None, uid(70)), action)]
    elif change == 'approval':
        approval['observed_monotonic_ns'] = action['observed_monotonic_ns']
        reviews.insert(0, ((uid(32), OPERATION, None, uid(71)), approval))
    elif change == 'reference':
        action['payload']['credential_reference'] = uid(99)
    elif change == 'different_action':
        action['action_sha256'] = 'f' * 64
    elif change == 'template':
        action['payload']['request_template_sha256'] = 'f' * 64
    elif change == 'fixture':
        action['payload']['fixture_id'] = 'invalid'
    elif change == 'generation':
        action['subject_generation'] = 1
    elif change == 'session':
        action['observer_session_id'] = uid(99)
    elif change == 'epoch':
        action['clock_epoch_id'] = uid(99)
    elif change == 'lock':
        action['runtime_lock_sha256'] = 'f' * 64
    elif change == 'owner':
        action['subject_owner_id'] = action['observer_owner_id'] = uid(99)
    elif change == 'pending':
        lease.update(state='prepared', close_kind=None,
                     **dict.fromkeys(contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS))
    if change in ('late', 'late_distinct', 'tie', 'pending'):
        action['observed_monotonic_ns'] = 3 if change == 'tie' else 4
    _check_k02_records(tmp_path, monkeypatch, capfd, authority, expected, reviews)


@pytest.mark.parametrize('change,expected', [
    ('separate', 'structural_consistency'), ('earlier', 'structural_consistency'),
    ('earlier_with_review', 'structural_consistency'), ('other_store', 'structural_consistency'),
    ('reused', 'identity'), ('spent', 'identity'), ('reversed', 'identity'),
    ('approval', 'identity'), ('only_siblings', 'identity'), ('foreign_review', 'identity'),
    ('missing_current', 'structural_consistency'), ('missing_prior', 'structural_consistency'),
    ('wrong_operation', 'identity'), ('wrong_session', 'identity'),
])
def test_k02_copy_lease_claims(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    _, approval, lease = _review_history()
    lease.update(state='prepared', close_kind=None,
                 **dict.fromkeys(contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS))
    store = uid(98) if change == 'other_store' else uid(32)
    sibling = dict(lease, engagement_id=store, operation_id=uid(80), lease_id=uid(81),
                   approval_id=uid(82), credential_reference=uid(83), action_sha256='f' * 64)
    rows = [(('lease', store, uid(80), uid(81)), sibling), (('lease', uid(32), OPERATION, uid(30)), lease)]
    reviews = []
    if change in ('earlier', 'earlier_with_review', 'spent', 'foreign_review',
                  'missing_current', 'missing_prior', 'wrong_operation', 'wrong_session'):
        sibling.update(store_owner_id=uid(84), session_id=uid(85), broker_id=uid(86),
                       approval_id=lease['approval_id'], cancel_requested=True,
                       state='closed', close_kind='unadmitted', closure_event_id=uid(87))
        if change in ('missing_current', 'missing_prior', 'wrong_operation', 'wrong_session'):
            if change in ('missing_current', 'wrong_operation'):
                rows.pop()
            else:
                rows.pop(0)
            if change == 'missing_prior':
                approval.update(operation_id=uid(80), observer_owner_id=uid(84), subject_owner_id=uid(84),
                                observer_session_id=uid(85), action_sha256='f' * 64)
                approval['payload']['reviewed_action_sha256'] = 'f' * 64
                reviews.append(((uid(32), uid(80), None, uid(71)), approval))
            else:
                if change == 'wrong_operation':
                    approval.update(observer_owner_id=uid(84), subject_owner_id=uid(84),
                                    observer_session_id=uid(85))
                if change == 'wrong_session':
                    approval['observer_session_id'] = uid(99)
                reviews.append(((uid(32), OPERATION, None, uid(71)), approval))
        elif change in ('earlier_with_review', 'foreign_review'):
            if change == 'foreign_review':
                approval['observer_session_id'] = uid(99)
            reviews.append(((uid(32), OPERATION, None, uid(71)), approval))
    if change in ('reused', 'spent', 'reversed', 'only_siblings', 'other_store'):
        sibling['credential_reference'] = lease['credential_reference']
    if change == 'reversed':
        rows.reverse()
    elif change == 'approval':
        sibling['approval_id'] = lease['approval_id']
    elif change == 'only_siblings':
        rows[1] = (('lease', uid(32), uid(88), uid(89)),
                   dict(lease, operation_id=uid(88), lease_id=uid(89)))
    _check_k02_records(tmp_path, monkeypatch, capfd, rows, expected, reviews)



@pytest.mark.parametrize('change,expected', [
    ('consistent', 'structural_consistency'), ('distinct', 'structural_consistency'),
    ('other_store', 'structural_consistency'), ('opaque_id', 'identity'),
    ('template', 'identity'), ('generation', 'identity'), ('different_digest', 'identity'),
    ('other_operation', 'identity'), ('reversed', 'identity'),
])
def test_k02_copy_without_lease(tmp_path, monkeypatch, capfd, change, expected):
    uid = _progress_id
    first, _, _ = _review_history()
    second = dict(first, reference_id=uid(75), payload=first['payload'].copy(), observed_monotonic_ns=2)
    other = uid(98) if change == 'other_store' else uid(32)
    operation = uid(99) if change in ('other_store', 'other_operation') else OPERATION
    second.update(engagement_id=other, operation_id=operation)
    reviews = [((uid(32), OPERATION, None, uid(70)), first), ((other, operation, None, uid(75)), second)]
    if change in ('distinct', 'opaque_id'):
        second['payload']['credential_reference'] = uid(83)
    if change in ('different_digest', 'distinct', 'other_store'):
        second['action_sha256'] = 'f' * 64
    elif change in ('template', 'reversed'):
        second['payload']['request_template_sha256'] = 'f' * 64
    elif change == 'generation':
        second['subject_generation'] = 1
    if change == 'reversed':
        reviews.reverse()
    _check_k02_records(tmp_path, monkeypatch, capfd, [], expected, reviews)



def _review_expectations():
    uid = _progress_id
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS,
        'authority.jsonl': (('lease', uid(32), OPERATION, uid(30)),),
        'observations.jsonl': ((uid(32), OPERATION, None, uid(70)),
                               (uid(32), OPERATION, None, uid(71))),
    }


def _review_history(view='terminal'):
    uid = _progress_id
    _, (lease, _) = _closed_lookup('unreleased')
    lease.update(review_view=view, operation_started_ns=3, work_deadline_ns=4000000003,
                 cleanup_deadline_ns=5000000003)
    common = dict(
        schema_version='s43-observation-v1', engagement_id=uid(32), operation_id=OPERATION,
        lease_id=None, observer_owner_id=uid(34), observer_session_id=uid(35),
        subject_owner_id=uid(34), subject_generation=0, clock_epoch_id=uid(38),
        action_sha256='b' * 64, runtime_lock_sha256='c' * 64)
    action = dict(common, kind='action_prepared', issuer_role='broker',
                  issuer_instance_id=uid(72), reference_id=uid(70), observed_monotonic_ns=1,
                  payload={key: lease[key] for key in (
                      'credential_reference', 'fixture_id', 'operation_profile_sha256',
                      'request_template_sha256', 'revision', 'roe_sha256', 'trust_sha256')})
    approval = dict(common, kind='approval_recorded', issuer_role='reviewer',
                    issuer_instance_id=uid(73), reference_id=uid(71), observed_monotonic_ns=2,
                    payload=dict(action_reference_id=uid(70), approval_id=uid(37),
                                 decision='approved', review_view=view,
                                 reviewed_action_sha256='b' * 64))
    return action, approval, lease


def _inspect_review(tmp_path, rows, lease, expected, *, cli=False, recovery=False):
    history = () if lease is None else (lease,)
    plan = tuple((r['engagement_id'], r['operation_id'], r['lease_id'], r['reference_id'])
                 for r in rows)
    if cli:
        fixed = _review_expectations()[3]
        assert plan == fixed['observations.jsonl']
        subject = (lease['engagement_id'], lease['operation_id'], lease['lease_id'])
        assert (('lease', *subject),) == fixed['authority.jsonl']
    status = _inspect_history(tmp_path, 'observations.jsonl', rows, plan, history=history,
                              graphical=lease is not None and lease['review_view'] == 'graphical',
                              recovery=recovery)
    assert status == expected
    if cli:
        before = [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')]
        parent = _parent_fd(tmp_path)
        try:
            child = _planned_cli(parent, 'candidate', caller='review')
        finally:
            os.close(parent)
        if (child.returncode != int(expected != 'structural_consistency') or child.stderr
                or child.stdout != (expected + '\n').encode('ascii')):
            pytest.fail('unexpected review evidence response', pytrace=False)
        assert [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')] == before


@pytest.mark.parametrize('change', [
    'terminal', 'graphical', 'tied', 'reversed', 'approval_only', 'action_only',
    'no_lease', 'unreserved', 'sibling', 'unrelated', 'recovery', 'unselected',
])
def test_owned_review_histories(tmp_path, change):
    action, approval, lease = _review_history('graphical' if change == 'graphical' else 'terminal')
    rows = [action, approval]
    if change == 'tied':
        action['observed_monotonic_ns'] = approval['observed_monotonic_ns'] = 3
    elif change == 'reversed':
        rows.reverse()
    elif change == 'approval_only':
        rows.remove(action)
    elif change == 'action_only':
        rows.remove(approval)
    elif change == 'no_lease':
        lease = None
    elif change == 'unreserved':
        lease.update(close_kind='unadmitted', reservation_id=None,
                     **dict.fromkeys(contract.LEASE_TIME_FIELDS))
    elif change == 'sibling':
        # A distinct, unselected review cannot displace the bound approval.
        payload = dict(approval['payload'], approval_id=_progress_id(76), review_view='graphical',
                       action_reference_id=_progress_id(77))
        rows.insert(0, dict(approval, payload=payload, reference_id=_progress_id(75)))
    elif change == 'unselected':
        approval['payload'].update(approval_id=_progress_id(75), review_view='graphical')
    elif change == 'unrelated':
        rows.append(dict(action, reference_id=_progress_id(78), operation_id=_progress_id(79),
                         observer_session_id=_progress_id(80), action_sha256='f' * 64,
                         payload=dict(action['payload'], credential_reference=_progress_id(89))))
    elif change == 'recovery':
        rows.append(dict(
            action, kind='graph_closed', issuer_role='lifecycle_monitor',
            issuer_instance_id=_progress_id(81), reference_id=_progress_id(82),
            observer_owner_id=_progress_id(83), observer_session_id=_progress_id(84),
            clock_epoch_id=_progress_id(85), subject_generation=None,
            operation_id=None, action_sha256=None,
            payload=dict(scope='owner_graph', graph_id=_progress_id(86),
                         physical_receipt_id=_progress_id(87), processes_reaped=True,
                         descriptors_closed=True)))
    # A new observer inspecting an old owner belongs to a recovery profile.
    _inspect_review(tmp_path, rows, lease, 'structural_consistency',
                    cli=change in ('terminal', 'graphical'),
                    recovery='reserved' if change == 'recovery' else False)


@pytest.mark.parametrize('change', [
    'credential_reference', 'fixture_id', 'operation_profile_sha256', 'request_template_sha256',
    'revision', 'roe_sha256', 'trust_sha256', 'self', 'duplicate', 'foreign_operation',
    'foreign_engagement', 'wrong_digest', 'wrong_owner', 'wrong_session', 'wrong_epoch',
    'wrong_generation', 'wrong_runtime', 'wrong_view', 'lease_digest', 'lease_owner',
    'lease_session', 'lease_epoch', 'lease_generation', 'lease_runtime', 'approval_first',
    'reservation_first', 'missing_action_late_approval', 'missing_lease_wrong_action',
    'wrong_kind', 'selected_twice', 'other_lease', 'observer_owner',
])
def test_owned_review_conflicts(tmp_path, change):
    action, approval, lease = _review_history()
    rows = [action, approval]
    other = _progress_id(88)
    digest = 'f' * 64
    fields = {
        'self': (approval['payload'], 'action_reference_id', approval['reference_id']),
        'wrong_view': (approval['payload'], 'review_view', 'graphical'),
        'foreign_operation': (action, 'operation_id', other),
        'foreign_engagement': (action, 'engagement_id', other),
        'wrong_digest': (action, 'action_sha256', digest),
        'wrong_owner': (approval, 'subject_owner_id', other),
        'observer_owner': (action, 'observer_owner_id', other),
        'other_lease': (lease, 'operation_id', other),
        'wrong_session': (approval, 'observer_session_id', other),
        'wrong_epoch': (approval, 'clock_epoch_id', other),
        'wrong_generation': (approval, 'subject_generation', 1),
        'wrong_runtime': (approval, 'runtime_lock_sha256', digest),
        'lease_digest': (lease, 'action_sha256', digest),
        'lease_owner': (lease, 'store_owner_id', other),
        'lease_session': (lease, 'session_id', other),
        'lease_epoch': (lease, 'clock_epoch_id', other),
        'lease_generation': (lease, 'generation', 1),
        'lease_runtime': (lease, 'runtime_lock_sha256', digest),
        'approval_first': (approval, 'observed_monotonic_ns', 0),
        'reservation_first': (approval, 'observed_monotonic_ns', 4),
    }
    if change in fields:
        row, key, value = fields[change]
        row[key] = value
    elif change == 'duplicate':
        rows.append(dict(action))
    elif change == 'selected_twice':
        rows.append(dict(approval, reference_id=other))
    elif change == 'wrong_kind':
        rows.append(dict(approval, reference_id=other,
                         payload=dict(approval['payload'], approval_id=_progress_id(89))))
        approval['payload']['action_reference_id'] = other
    elif change == 'missing_action_late_approval':
        rows.remove(action)
        approval['observed_monotonic_ns'] = 4
    elif change == 'missing_lease_wrong_action':
        lease = None
        action['action_sha256'] = digest
    else:
        assert change in action['payload']
        action['payload'][change] = {
            'credential_reference': other, 'fixture_id': 'invalid', 'revision': 2,
        }.get(change, digest)
    expected = 'ordering' if change in (
        'approval_first', 'reservation_first', 'missing_action_late_approval') else 'identity'
    _inspect_review(tmp_path, rows, lease, expected,
                    cli=change in ('credential_reference', 'wrong_view', 'reservation_first'))


@pytest.mark.parametrize('case,expected', [
    ('same_subject', 'structural_consistency'), ('distinct_actions', 'structural_consistency'),
    ('foreign_operation', 'identity'), ('foreign_digest', 'identity'),
    ('both_selected', 'identity'), ('same_subject_selected_twice', 'identity'),
])
def test_owned_partial_review_references(tmp_path, case, expected):
    """Two reviews remain visible even though their action observations are omitted."""
    uid = _progress_id
    _, first, lease = _review_history()
    other = dict(first, reference_id=uid(90), observed_monotonic_ns=3,
                 payload=dict(first['payload'], approval_id=uid(91), review_view='graphical'))
    if case in ('distinct_actions', 'foreign_operation', 'both_selected'):
        other['operation_id'] = uid(92)
    if case in ('distinct_actions', 'foreign_digest', 'both_selected'):
        other['action_sha256'] = other['payload']['reviewed_action_sha256'] = 'f' * 64
    if case == 'distinct_actions':
        other['payload']['action_reference_id'] = uid(93)
    leases = [lease]
    if case in ('distinct_actions', 'both_selected', 'same_subject_selected_twice'):
        leases.append(dict(
            lease, lease_id=uid(94), operation_id=other['operation_id'], approval_id=uid(91),
            action_sha256=other['action_sha256'], credential_reference=uid(95),
            review_view='graphical', state='prepared', close_kind=None,
            **dict.fromkeys(contract.LEASE_LINK_FIELDS + contract.LEASE_TIME_FIELDS)))
    plan = ((uid(32), OPERATION, None, uid(71)), (uid(32), other['operation_id'], None, uid(90)))
    assert _inspect_history(tmp_path, 'observations.jsonl', [other, first], plan[::-1],
                            history=leases) == expected


def _result_expectations():
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'observations.jsonl': ((*subject, uid(90)),),
        'authority.jsonl': (('lease', *subject),
                            *(('event', *subject, uid(n)) for n in (43, 42, 31))),
    }


def _guard_history(*, historical=False):
    _, history = _closed_lookup('completed', historical=historical)
    lease, observed, _, _ = history
    guard = dict(
        schema_version='s43-observation-v1', kind='result_released', issuer_role='release_guard',
        reference_id=_progress_id(90), issuer_instance_id=_progress_id(91),
        observer_owner_id=lease['store_owner_id'], observer_session_id=lease['session_id'],
        subject_owner_id=lease['store_owner_id'], subject_generation=lease['generation'],
        observed_monotonic_ns=0, payload={'result': dict(observed['details']['result'])},
        **{key: lease[key] for key in ('engagement_id', 'operation_id', 'lease_id',
                                      'action_sha256', 'runtime_lock_sha256', 'clock_epoch_id')})
    return guard, history


def _inspect_results(tmp_path, observations, history, outcome, expected, *, cli=False,
                     recovery=False, progress=(), caller='result', physical=()):
    # Anchor each negative independently of payload digests and JSONL line order.
    previous = 'a' * 64
    events = [row for row in history if row['schema_version'] == 's43-event-v1']
    for event in sorted(events, key=lambda row: row['sequence']):
        event['previous_event_sha256'] = previous
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    plan = tuple((r['engagement_id'], r['operation_id'], r['lease_id'], r['reference_id'])
                 for r in observations)
    status = _inspect_history(tmp_path, 'observations.jsonl', observations, plan,
                              history=history, outcome=outcome, recovery=recovery, progress=progress,
                              physical=physical)
    assert status == expected
    if cli:
        fixed = {'worker': _worker_expectations, 'result': _result_expectations,
                 'cleanup': _cleanup_expectations}[caller]()[3]
        assert plan == fixed['observations.jsonl']
        assert _progress_plan(progress) == fixed['progress.jsonl']
        before = [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')]
        parent = _parent_fd(tmp_path)
        try:
            child = _planned_cli(parent, 'candidate', caller=caller)
        finally:
            os.close(parent)
        assert [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')] == before
        if (child.returncode != int(expected != 'structural_consistency') or child.stderr
                or child.stdout != (expected + '\n').encode('ascii')):
            pytest.fail('unexpected evidence response', pytrace=False)


def _cleanup_expectations():
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'observations.jsonl': ((*subject, uid(45)),),
        'authority.jsonl': (('lease', *subject), ('event', *subject, uid(31))),
        'progress.jsonl': ((uid(34), OPERATION, uid(7), uid(201)),),
        'physical.jsonl': (
            ('graph_closure_receipt', uid(34), OPERATION, uid(7), uid(101)),
            ('recovery_closure_binding', uid(34), OPERATION, uid(7), uid(102))),
    }


def _cleanup_history(*, fresh, owner=False):
    uid = _progress_id
    _, (lease, *_, event), samples = _worker_history()
    lease['cancel_requested'] = fresh
    actor, session = (uid(88), uid(89)) if fresh else (uid(34), uid(35))
    event.update(actor_owner_id=actor, actor_session_id=session, generation=1)
    operation = None if owner else OPERATION
    graph = uid(8 if owner else 7)
    scope = 'owner_graph' if owner else 'operation_graph'
    if owner:
        event.update(kind='owner_recovered', operation_id=None, lease_id=None,
                     details=dict(previous_owner_id=uid(34), cleanup_observation_id=uid(45)))
    envelope = dict(subject_owner_id=uid(34), issuer_instance_id=uid(90),
                    operation_id=operation, clock_epoch_id=uid(38), runtime_lock_sha256='c' * 64)
    observation = dict(
        envelope, schema_version='s43-observation-v1', kind='graph_closed',
        engagement_id=uid(32), reference_id=uid(45), issuer_role='lifecycle_monitor',
        observer_owner_id=actor, observer_session_id=session, observed_monotonic_ns=9,
        subject_generation=None if owner else 0, action_sha256=None if owner else 'b' * 64,
        lease_id=None if owner else uid(30), payload=dict(
            scope=scope, graph_id=graph, physical_receipt_id=uid(102 if fresh else 101),
            processes_reaped=True, descriptors_closed=True))
    physical = dict(envelope, schema_version='s43-physical-receipt-v1', graph_id=graph,
                    issuer_role='supervisor', phase='closed')
    closure = dict(
        physical, kind='graph_closure', observer_session_id=uid(35), receipt_id=uid(101),
        observed_monotonic_ns=7, payload=dict(
            expected_processes=1, reaped_processes=1, member_process_receipt_ids=[uid(81)],
            reason='owner_recovery' if owner else 'operation_terminal', scope=scope,
            graph_id=graph, graph_manifest_sha256='b' * 64,
            validated_receipt_set_sha256='d' * 64, outstanding_transfers=0, remaining_descriptors=0))
    receipts = [('graph_closure_receipt', closure)]
    if fresh:
        binding = dict(
            physical, kind='recovery_closure_binding', observer_session_id=session,
            receipt_id=uid(102), observed_monotonic_ns=8, payload=dict(
                activation_id=uid(91), challenge_id=uid(92), consumer_owner_id=actor,
                consumer_session_id=session, monitor_session_id=uid(93), evaluated_monotonic_ns=8,
                subject_graph_id=graph, graph_closure_receipt_id=uid(101),
                root_aliases_closed=True, terminal_pidfds_verified=True,
                termination_receipt_ids=[uid(82)], transfers_empty=True))
        receipts.append(('recovery_closure_binding', binding))
    return [observation], [event] if owner else [lease, event], samples, receipts


@pytest.mark.parametrize('case', [
    'direct', 'fresh', 'owner', 'auth01_owner', 'old_completion', 'failed_recovery',
    'partial_binding', 'partial_chain', 'no_observation', 'no_physical', 'no_sample',
    'standalone', 'reverse', 'equal_ticks', 'original_and_fresh',
])
def test_owned_cleanup_links(tmp_path, case):
    direct = case in ('direct', 'old_completion')
    rows, history, samples, receipts = _cleanup_history(
        fresh=not direct, owner=case in ('owner', 'auth01_owner'))
    profile = False if direct else 'released'
    if case == 'old_completion':
        _, history = _closed_lookup('completed')
        profile = True
    elif case == 'auth01_owner':
        profile = 'contenders'
    elif case == 'partial_binding':
        receipts.pop(0)
    elif case == 'partial_chain':
        receipts.pop()
    elif case == 'no_observation':
        rows.clear()
    elif case == 'no_physical':
        receipts.clear()
    elif case == 'no_sample':
        samples.clear()
    elif case == 'standalone':
        history.clear()
        receipts.clear()
    elif case == 'failed_recovery':
        rows.clear()
        history.clear()
    elif case == 'reverse':
        receipts.reverse()
    elif case == 'equal_ticks':
        receipts[0][1]['observed_monotonic_ns'] = rows[0]['observed_monotonic_ns'] = 8
    elif case == 'original_and_fresh':
        original = _cleanup_history(fresh=False)[0][0]
        original.update(reference_id=_progress_id(95), observed_monotonic_ns=7)
        rows.append(original)
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', 'structural_consistency',
                     progress=samples, physical=receipts, recovery=profile, caller='cleanup',
                     cli=case == 'fresh')


@pytest.mark.parametrize('case', [
    'scope', 'owner_scope', 'previous_owner', 'event_actor', 'event_session',
    'operation', 'engagement', 'lease', 'generation', 'action', 'subject', 'epoch',
    'runtime', 'issuer', 'graph', 'worker_graph', 'old_session', 'direct_session',
    'consumer', 'consumer_session', 'original_owner', 'original_operation', 'supervisor',
    'original_epoch', 'binding_graph', 'ancestor_id', 'ancestor_kind', 'wrong_direct',
    'duplicate_closure', 'duplicate_binding', 'receipt_collision', 'termination_count',
    'alias_missing', 'cross_subject', 'wrong_kind', 'old_after_binding', 'late_binding',
    'late_direct', 'manifest', 'wrong_profile', 'new_completion', 'copied_session',
])
def test_owned_cleanup_conflicts(tmp_path, case):
    direct = case in ('direct_session', 'late_direct')
    owner = case in ('owner_scope', 'previous_owner')
    rows, history, samples, receipts = _cleanup_history(fresh=not direct, owner=owner)
    obs = rows[0]
    event = history[-1]
    closure = receipts[0][1]
    binding = None if direct else receipts[1][1]
    uid = _progress_id
    other = uid(97)
    profile = False if direct or case == 'wrong_profile' else 'released'
    expected = 'identity'
    if case in ('scope', 'owner_scope'):
        history = _cleanup_history(fresh=True, owner=not owner)[1]
    elif case == 'previous_owner':
        event['details']['previous_owner_id'] = other
    elif case == 'event_actor':
        event['actor_owner_id'] = other
    elif case == 'event_session':
        event['actor_session_id'] = other
    elif case in ('operation', 'engagement', 'lease'):
        obs[case + '_id'] = other
    elif case in ('generation', 'action', 'subject', 'epoch', 'runtime', 'issuer', 'graph'):
        if case == 'graph':
            obs['payload']['graph_id'] = other
        else:
            obs.update(dict(generation=dict(subject_generation=1), action=dict(action_sha256='e' * 64),
                            subject=dict(subject_owner_id=other), epoch=dict(clock_epoch_id=other),
                            runtime=dict(runtime_lock_sha256='1' * 64),
                            issuer=dict(issuer_instance_id=other))[case])
    elif case == 'worker_graph':
        samples[0]['graph_id'] = other
    elif case in ('old_session', 'direct_session', 'copied_session'):
        closure['observer_session_id'] = obs['observer_session_id'] if case == 'copied_session' else other
    elif case == 'consumer':
        binding['payload']['consumer_owner_id'] = other
    elif case == 'consumer_session':
        binding['observer_session_id'] = binding['payload']['consumer_session_id'] = other
    elif case in ('original_owner', 'original_operation', 'supervisor', 'original_epoch'):
        closure[dict(original_owner='subject_owner_id', original_operation='operation_id',
                     supervisor='issuer_instance_id', original_epoch='clock_epoch_id')[case]] = other
    elif case == 'binding_graph':
        binding['graph_id'] = binding['payload']['subject_graph_id'] = other
    elif case == 'ancestor_id':
        binding['payload']['graph_closure_receipt_id'] = other
    elif case == 'ancestor_kind':
        binding['payload']['graph_closure_receipt_id'] = binding['receipt_id']
        receipts.pop(0)
    elif case == 'wrong_direct':
        obs['payload']['physical_receipt_id'] = closure['receipt_id']
    elif case in ('duplicate_closure', 'duplicate_binding'):
        selector, duplicate = receipts[int(case == 'duplicate_binding')]
        receipts.append((selector, dict(duplicate, receipt_id=other)))
    elif case == 'receipt_collision':
        binding['receipt_id'] = closure['receipt_id']
    elif case == 'termination_count':
        binding['payload']['termination_receipt_ids'].append(other)
    elif case in ('alias_missing', 'cross_subject'):
        extra = _cleanup_history(fresh=True, owner=True)[1][0]
        extra.update(event_id=uid(104), transaction_id=uid(105), sequence=5)
        history.append(extra)
        if case == 'alias_missing':
            rows.clear()
            receipts.clear()
    elif case == 'wrong_kind':
        action, _, _ = _review_history()
        rows = [dict(action, reference_id=obs['reference_id'])]
    elif case in ('old_after_binding', 'late_binding', 'late_direct'):
        expected = 'ordering'
        if case == 'late_binding':
            obs['observed_monotonic_ns'] = 7
        else:
            closure['observed_monotonic_ns'] = 10
    elif case == 'manifest':
        closure['payload']['graph_manifest_sha256'] = 'f' * 64
    elif case == 'new_completion':
        _, history = _closed_lookup('completed')
        profile = True
    else:
        assert case == 'wrong_profile'
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', expected,
                     progress=samples, physical=receipts, recovery=profile, caller='cleanup',
                     cli=case in ('event_actor', 'consumer', 'supervisor', 'termination_count',
                                  'late_binding'))


@pytest.mark.parametrize('case', [
    'coherent', 'challenge_id', 'monitor_session_id', 'activation_id', 'split_observer',
    'split_supervisor', 'split_original', 'late_owner', 'reused_owner', 'reused_missing',
])
def test_owned_cleanup_shared_recovery(tmp_path, case):
    uid = _progress_id
    rows, history, samples, receipts = _cleanup_history(fresh=True)
    (proof,), (owner,), _, physical = _cleanup_history(fresh=True, owner=True)
    (_, original), (_, binding) = physical
    owner.update(event_id=uid(103), transaction_id=uid(104), sequence=5)
    proof['reference_id'] = owner['details']['cleanup_observation_id'] = uid(105)
    proof['payload']['physical_receipt_id'] = binding['receipt_id'] = uid(106)
    original['receipt_id'] = binding['payload']['graph_closure_receipt_id'] = uid(107)
    expected = 'identity'
    if case == 'coherent':
        expected = 'structural_consistency'
    elif case == 'split_supervisor':
        for row in (binding, proof, original):
            row['issuer_instance_id'] = uid(108)
    elif case == 'split_observer':
        owner['actor_session_id'] = proof['observer_session_id'] = uid(108)
        binding['observer_session_id'] = binding['payload']['consumer_session_id'] = uid(108)
    elif case == 'split_original':
        original['observer_session_id'] = uid(108)
    elif case == 'late_owner':
        owner['sequence'] = 7
        expected = 'ordering'
    elif case in ('reused_owner', 'reused_missing'):
        rows, history, samples, receipts = _cleanup_history(fresh=False, owner=True)
        if case == 'reused_missing':
            rows.clear()
            receipts.clear()
        _inspect_results(tmp_path, rows, history, 'interrupted_unknown', expected,
                         progress=samples, physical=receipts, recovery='released')
        return
    else:
        binding['payload'][case] = uid(108)
    # Both adjacent events are visible. Keep the predecessor link coherent
    # even when reversing the order to isolate the late-owner denial.
    earlier, later = sorted((owner, history[-1]), key=lambda event: event['sequence'])
    later['previous_event_sha256'] = hashlib.sha256(_canonical(earlier)).hexdigest()
    _inspect_results(tmp_path, [proof, *rows], [owner, *history], 'interrupted_unknown', expected,
                     progress=samples, physical=physical + receipts, recovery='released')


@pytest.mark.parametrize('case', [
    'lease_id_only', 'closure_pointer', 'member_kind', 'termination_kind', 'wrong_observer',
    'omitted_lease', 'wrong_operation_graph', 'hidden_cleanup_alias',
])
def test_owned_cleanup_partial_claims(tmp_path, case):
    uid = _progress_id
    rows, history, samples, receipts = _cleanup_history(fresh=True)
    lease, closed = history
    (_, closure), (_, binding) = receipts
    samples.clear()
    if case == 'lease_id_only':
        lease['operation_id'] = uid(97)
    elif case == 'closure_pointer':
        lease['closure_event_id'] = uid(97)
    elif case == 'member_kind':
        closure['payload']['member_process_receipt_ids'] = [binding['receipt_id']]
    elif case == 'termination_kind':
        binding['payload']['termination_receipt_ids'] = [closure['receipt_id']]
    elif case == 'wrong_observer':
        rows.clear()
        closed['actor_session_id'] = uid(97)
    elif case == 'omitted_lease':
        history.clear()
        rows.append(_worker_history()[0][0])
        rows[0]['lease_id'] = uid(97)
    elif case == 'wrong_operation_graph':
        rows, history, samples, receipts = _cleanup_history(fresh=True, owner=True)
        samples[0]['graph_id'] = rows[0]['payload']['graph_id']
    else:
        assert case == 'hidden_cleanup_alias'
        history.clear()
        receipts.clear()
        rows.append(dict(rows[0], reference_id=uid(108), operation_id=uid(109), lease_id=uid(110),
                         payload=dict(rows[0]['payload'], graph_id=uid(111))))
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', 'identity',
                     progress=samples, physical=receipts, recovery='released')


@pytest.mark.parametrize(('case', 'expected'), [
    ('physical_only', 'structural_consistency'), ('fresh_claim', 'identity'),
    ('wrong_profile', 'identity'), ('late_original', 'ordering'),
    ('no_cancellation', 'identity'), ('missing_kinds', 'identity'),
])
def test_owned_cleanup_reconciliation(tmp_path, case, expected):
    rows, history, samples, receipts = _cleanup_history(fresh=True)
    profile = 'released'
    if case in ('physical_only', 'fresh_claim'):
        _, history = _closed_lookup('completed')
        rows = _cleanup_history(fresh=False)[0]
        rows[0]['observed_monotonic_ns'] = 7
        profile = True
        if case == 'fresh_claim':
            fresh = _cleanup_history(fresh=True)[0][0]
            rows.append(dict(fresh, reference_id=_progress_id(111)))
            receipts.pop()
    elif case == 'wrong_profile':
        receipts.clear()
        profile = False
    elif case == 'late_original':
        original = _cleanup_history(fresh=False)[0][0]
        rows.append(dict(original, reference_id=_progress_id(111)))
    elif case == 'no_cancellation':
        history[0]['cancel_requested'] = False
    else:
        assert case == 'missing_kinds'
        receipts[1][1]['payload']['termination_receipt_ids'] = [_progress_id(81)]
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', expected,
                     progress=samples, physical=receipts, recovery=profile)


@pytest.mark.parametrize('case', [
    'duplicate_first', 'duplicate_last', 'split_lease', 'split_observation', 'prior',
    'missing_authority', 'owner_consumer', 'omitted_owner_binding', 'unconsumed_owner',
])
def test_owned_cleanup_identity_gaps(tmp_path, case):
    uid = _progress_id
    profile = 'released'
    if case in ('omitted_owner_binding', 'unconsumed_owner'):
        rows, history, _, receipts = _cleanup_history(fresh=True, owner=True)
        receipts.clear()
        if case == 'unconsumed_owner':
            history.clear()
        profile = False
    elif case in ('prior', 'missing_authority', 'owner_consumer'):
        rows, history, _, receipts = _cleanup_history(fresh=True)
        (owner,) = _cleanup_history(fresh=True, owner=True)[1]
        owner.update(event_id=uid(103), transaction_id=uid(104), sequence=5)
        owner['details']['cleanup_observation_id'] = uid(105)
        if case == 'owner_consumer':
            owner['actor_owner_id'] = uid(106)
        else:
            owner['details']['previous_owner_id'] = uid(106)
        if case == 'missing_authority':
            rows.clear()
            history.clear()
        history.append(owner)
    else:
        rows, (lease, _), _, receipts = _cleanup_history(fresh=False)
        history = [lease]
        if case == 'split_lease':
            lease['operation_id'] = uid(97)
        elif case == 'split_observation':
            rows.append(dict(rows[0], operation_id=uid(97), reference_id=uid(111),
                             payload=dict(rows[0]['payload'], graph_id=uid(92),
                                          physical_receipt_id=uid(112))))
        else:
            # Avoid a separate refusal for a release shared between two leases.
            lease['release_event_id'] = None
            history.insert(int(case == 'duplicate_last'), dict(lease, lease_id=uid(97)))
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', 'identity',
                     physical=receipts, recovery=profile)


def _engagement_policy(lease):
    return dict(schema_version='s43-roe-v1', engagement_id=lease['engagement_id'],
               revision=1, previous_revision_sha256=None, active_operation_limit=1,
               allowed_fixture_ids=['allowed'], excluded_operations=[],
               included_operations=['synthetic-service-status-v1'],
               budgets=dict(actions=64, connections=64, inbound_tls_bytes=1048576,
                            outbound_tls_bytes=524288, runtime_ms=320000),
               not_before_utc='2026-01-01T00:00:00.000000Z', expires_utc='2026-01-02T00:00:00.000000Z',
               operation_profile_sha256=contract.ROE_PROFILE_SHA256,
               trust_sha256=lease['trust_sha256'], runtime_lock_sha256=lease['runtime_lock_sha256'])


def test_owned_cleanup_with_engagement_record(tmp_path):
    rows, history, samples, receipts = _cleanup_history(fresh=False)
    lease = history[0]
    roe = _engagement_policy(lease)
    lease['roe_sha256'] = hashlib.sha256(_canonical(roe)).hexdigest()
    _inspect_results(tmp_path, rows, [roe, *history], 'interrupted_unknown', 'structural_consistency',
                     progress=samples, physical=receipts)


def _worker_expectations():
    uid = _progress_id
    subject = uid(32), OPERATION, uid(30)
    return CASE, BUNDLE, OPERATION, {
        **EMPTY_RECORDS, 'observations.jsonl': ((*subject, uid(62)), (*subject, uid(63))),
        'authority.jsonl': (('lease', *subject),
                            *(('event', *subject, uid(n)) for n in (50, 52, 54, 56, 31))),
        'progress.jsonl': ((uid(34), OPERATION, uid(7), uid(201)),),
    }


def _worker_custody():
    uid = _progress_id
    common = dict(schema_version='s43-physical-receipt-v1', issuer_role='operation_worker',
                  operation_id=OPERATION, subject_owner_id=uid(34), observer_session_id=uid(35),
                  issuer_instance_id=uid(2), clock_epoch_id=uid(38), runtime_lock_sha256='c' * 64,
                  graph_id=uid(7))
    socket = dict(common, kind='socket_custody', receipt_id=uid(210), phase='socket_transferred',
                  observed_monotonic_ns=1, payload=dict(
                      socket_observation_id=uid(64), transfer_id=uid(211),
                      sender_instance_id=uid(1), receiver_instance_id=uid(2),
                      sender_descriptor_receipt_id=uid(212), receiver_descriptor_receipt_id=uid(213),
                      network_namespace_inode=0, protocol='tcp', local_address='127.0.0.1',
                      local_port=50000, peer_address='127.0.0.1', peer_port=9443,
                      sender_aliases_closed=True))
    source = dict(common, kind='source_custody', receipt_id=uid(220), phase='credential_transferred',
                  observed_monotonic_ns=2, payload=dict(
                      release_event_id=uid(54), transfer_id=uid(221), fixture_id='allowed',
                      source_instance_id=uid(222), receiver_instance_id=uid(2),
                      source_descriptor_receipt_id=uid(223), receiver_descriptor_receipt_id=uid(224),
                      access_mode='read_only', seals='write_grow_shrink_seal', size_bytes=1,
                      writable_aliases_closed=True, source_aliases_closed=True))
    return socket, source


def _custody_plan():
    case, bundle, operation, plan = _worker_expectations()
    uid = _progress_id
    plan['physical.jsonl'] = tuple(
        ('custody_receipt', uid(34), OPERATION, uid(7), uid(n)) for n in (210, 220))
    return case, bundle, operation, plan


@pytest.mark.parametrize('change,expected', [
    ('linked', 'structural_consistency'), ('socket_id', 'identity'), ('fixture', 'identity'),
    ('release_id', 'identity'), ('worker', 'identity'), ('session', 'identity'),
    ('epoch', 'identity'), ('runtime', 'identity'), ('late_socket', 'ordering'),
    ('early_source', 'ordering'),
])
def test_copy_custody_links(tmp_path, change, expected):
    rows, history, progress = _worker_history()
    socket, source = _worker_custody()
    other = _progress_id(270)
    if change == 'socket_id':
        socket['payload']['socket_observation_id'] = other
    elif change == 'fixture':
        source['payload']['fixture_id'] = 'restricted'
    elif change == 'release_id':
        source['payload']['release_event_id'] = other
    elif change == 'worker':
        socket['issuer_instance_id'] = source['issuer_instance_id'] = other
    elif change == 'session':
        socket['observer_session_id'] = source['observer_session_id'] = other
    elif change == 'epoch':
        socket['clock_epoch_id'] = source['clock_epoch_id'] = other
    elif change == 'runtime':
        socket['runtime_lock_sha256'] = source['runtime_lock_sha256'] = 'a' * 64
    elif change == 'late_socket':
        socket['observed_monotonic_ns'] = 2
    elif change == 'early_source':
        rows[0]['observed_monotonic_ns'] = 2
        source['observed_monotonic_ns'] = 1
    receipts = [('custody_receipt', r) for r in (socket, source)]
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', expected,
                     progress=progress, physical=receipts)
    # Use a separate fixed caller plan. No expectation is read from the copy.
    before = [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')]
    parent = _parent_fd(tmp_path)
    try:
        child = _planned_cli(parent, 'candidate', caller='custody')
    finally:
        os.close(parent)
    assert [_original_snapshot(tmp_path / name) for name in ('source', 'candidate')] == before
    assert (child.returncode, child.stdout, child.stderr) == (
        int(expected != 'structural_consistency'), (expected + '\n').encode('ascii'), b'')


@pytest.mark.parametrize('case', [
    'equal_ticks', 'partial', 'no_authority', 'no_observations', 'no_links', 'unrelated',
    'unknown_operation', 'reverse_lines', 'source_after_pre', 'unreleased_socket', 'cancelled',
])
def test_copy_custody_partial(tmp_path, case):
    rows, history, progress = _worker_history()
    socket, source = _worker_custody()
    receipts = [socket, source]
    uid = _progress_id
    if case == 'equal_ticks':
        source['observed_monotonic_ns'] = rows[1]['observed_monotonic_ns'] = 1
    elif case == 'partial':
        rows, history, progress = [], [], []
        source['phase'] = 'closed'
        source['payload'].update(size_bytes=64, receiver_instance_id=uid(99))
    elif case == 'no_authority':
        history = []
    elif case == 'no_observations':
        rows = []
    elif case == 'no_links':
        receipts.clear()
    elif case == 'unrelated':
        for row in receipts:
            row.update(operation_id=uid(80), subject_owner_id=uid(81),
                       graph_id=uid(82), observer_session_id=uid(83))
        source['payload'].update(fixture_id='invalid', release_event_id=uid(84))
    elif case == 'unknown_operation':
        for row in receipts:
            row.update(operation_id=None, observer_session_id=uid(83))
    elif case == 'reverse_lines':
        receipts.reverse()
        rows.reverse()
        history.reverse()
    elif case == 'source_after_pre':
        # The receipt time is not a timestamp of the source read.
        source['observed_monotonic_ns'] = 3
    elif case == 'unreleased_socket':
        _, history = _closed_lookup('unreleased')
        rows, receipts = rows[:1], [socket]
    elif case == 'cancelled':
        history[0]['cancel_requested'] = True
        history[-1].update(actor_owner_id=uid(88), actor_session_id=uid(89), generation=1)
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', 'structural_consistency',
                     progress=progress, physical=[('custody_receipt', r) for r in receipts])


@pytest.mark.parametrize('case', [
    'wrong_graph', 'foreign_worker', 'owner', 'separate_workers', 'duplicate_receipt',
    'reused_socket', 'reused_release', 'wrong_event_kind', 'lease_only', 'release_only',
    'pre_only', 'exchange_only', 'progress_only', 'socket_unadmitted', 'source_unreleased',
    'missing_release_slot', 'late_socket_no_tls', 'reversed_receipts', 'aliased_source',
])
def test_copy_custody_conflicts(tmp_path, case):
    rows, history, progress = _worker_history()
    socket, source = _worker_custody()
    receipts = [socket, source]
    lease, prepared, reserved, released, exchange, closed = history
    other = _progress_id(300)
    expected = 'identity'
    if case == 'wrong_graph':
        socket['graph_id'] = source['graph_id'] = other
    elif case == 'foreign_worker':
        rows, history = [], []
        progress[0]['issuer_instance_id'] = other
    elif case == 'owner':
        socket['subject_owner_id'] = source['subject_owner_id'] = other
    elif case == 'separate_workers':
        rows, history, progress = [], [], []
        socket['issuer_instance_id'] = other
    elif case == 'duplicate_receipt':
        source['receipt_id'] = socket['receipt_id']
    elif case == 'reused_socket':
        receipts = [socket]
        socket['operation_id'] = other
    elif case == 'reused_release':
        receipts = [source]
        source['operation_id'] = other
        rows, history = [], [lease]
    elif case == 'wrong_event_kind':
        rows, history = [], [reserved]
        source['payload']['release_event_id'] = reserved['event_id']
    elif case in ('lease_only', 'release_only', 'exchange_only', 'pre_only'):
        target = {'lease_only': lease, 'release_only': released, 'exchange_only': exchange}
        rows, history = ([rows[1]], []) if case == 'pre_only' else ([], [target[case]])
        source['payload']['release_event_id'] = other
    elif case == 'progress_only':
        rows, history = [], []
        progress[0]['session_id'] = other
    elif case == 'socket_unadmitted':
        _, history = _closed_lookup('unadmitted')
        rows, receipts = [], [socket]
    elif case == 'source_unreleased':
        _, history = _closed_lookup('unreleased')
        rows, receipts = [], [source]
    elif case == 'missing_release_slot':
        rows, history = [], [reserved, closed]
        closed['sequence'] = reserved['sequence'] + 1
        expected = 'ordering'
    elif case == 'late_socket_no_tls':
        rows, receipts = [rows[1]], [socket]
        socket['observed_monotonic_ns'] = 3
        expected = 'ordering'
    elif case == 'reversed_receipts':
        rows, history = [], []
        socket['observed_monotonic_ns'] = 3
        expected = 'ordering'
    elif case == 'aliased_source':
        receipts.append(dict(source, receipt_id=other, payload=dict(source['payload'], fixture_id='invalid')))
    _inspect_results(tmp_path, rows, history, 'interrupted_unknown', expected, progress=progress,
                     physical=[('custody_receipt', r) for r in receipts])


@pytest.mark.parametrize('case', ['direct', 'recovery', 'graph', 'consumer_session', 'epoch', 'owner'])
def test_copy_custody_closure(tmp_path, case):
    rows, _, _, receipts = _cleanup_history(fresh=case != 'direct')
    socket, source = _worker_custody()
    other = _progress_id(300)
    if case == 'graph':
        socket['graph_id'] = source['graph_id'] = other
    elif case == 'consumer_session':
        socket['observer_session_id'] = source['observer_session_id'] = rows[0]['observer_session_id']
    elif case == 'epoch':
        socket['clock_epoch_id'] = source['clock_epoch_id'] = other
    elif case == 'owner':
        socket['subject_owner_id'] = source['subject_owner_id'] = other
    receipts.extend(('custody_receipt', r) for r in (socket, source))
    expected = 'structural_consistency' if case in ('direct', 'recovery') else 'identity'
    _inspect_results(tmp_path, rows, [], 'interrupted_unknown', expected,
                     recovery=False if case == 'direct' else 'released', physical=receipts)


@pytest.mark.parametrize('anchor', ['lease', 'reserved'])
@pytest.mark.parametrize('kind', ['socket', 'source', 'earliest_socket', 'same_tick'])
def test_copy_custody_start(tmp_path, anchor, kind):
    _, (lease, _, reserved, *_), _ = _worker_history()
    timing = lease if anchor == 'lease' else reserved['details']
    delta = 1 if kind == 'same_tick' else 10
    for key in ('operation_started_ns', 'work_deadline_ns', 'cleanup_deadline_ns'):
        timing[key] += delta
    socket, source = _worker_custody()
    records = [source] if kind == 'source' else [socket]
    if kind == 'earliest_socket':
        records.insert(0, dict(socket, observed_monotonic_ns=11, receipt_id=_progress_id(271)))
    expected = 'structural_consistency' if kind == 'same_tick' else 'ordering'
    history = [lease] if anchor == 'lease' else [reserved]
    _inspect_results(tmp_path, [], history, 'interrupted_unknown', expected,
                     physical=[('custody_receipt', row) for row in records])


@pytest.mark.parametrize('fresh', [True, False])
@pytest.mark.parametrize('case', ['late', 'latest_source', 'observation_only', 'equal'])
def test_copy_custody_end(tmp_path, fresh, case):
    rows, _, _, receipts = _cleanup_history(fresh=fresh)
    if case == 'observation_only':
        receipts.clear()
    _, source = _worker_custody()
    if case == 'latest_source':
        receipts.append(('custody_receipt', dict(source, receipt_id=_progress_id(271))))
    source['observed_monotonic_ns'] = 7 if case == 'equal' else 10
    receipts.append(('custody_receipt', source))
    expected = 'structural_consistency' if case == 'equal' else 'ordering'
    _inspect_results(tmp_path, rows, [], 'interrupted_unknown', expected,
                     recovery='released' if fresh else False, physical=receipts)


@pytest.mark.parametrize('kind', ['closure', 'completion', 'closed', 'observed', 'unrelated'])
def test_copy_custody_release_namespace(tmp_path, kind):
    _, (lease, _, recorded, closed) = _closed_lookup('completed', historical=True)
    row, event = {
        'closure': (lease, lease['closure_event_id']),
        'completion': (lease, lease['completion_event_id']),
        'closed': (closed, closed['details']['completion_event_id']),
        'observed': (recorded, recorded['details']['observation_event_id']),
        'unrelated': (lease, _progress_id(271)),
    }[kind]
    _, source = _worker_custody()
    source['operation_id'] = _progress_id(272)
    source['payload']['release_event_id'] = event
    expected = 'structural_consistency' if kind == 'unrelated' else 'identity'
    _inspect_results(tmp_path, [], [row], 'interrupted_unknown', expected,
                     physical=[('custody_receipt', source)])


def _worker_history():
    uid = _progress_id
    _, lease, (prepared, reserved, released, exchange, _, _, closed) = _lookup_lifecycle()
    lease['cancel_requested'] = False
    events = [prepared, reserved, released, exchange, closed]
    for sequence, event in enumerate(events, 2):
        event['sequence'] = sequence
    worker = dict(
        schema_version='s43-observation-v1', issuer_role='operation_worker',
        issuer_instance_id=uid(2), observer_owner_id=uid(34), observer_session_id=uid(35),
        subject_owner_id=uid(34), subject_generation=0,
        **{key: lease[key] for key in ('engagement_id', 'operation_id', 'lease_id',
                                      'action_sha256', 'runtime_lock_sha256', 'clock_epoch_id')})
    tls = dict(worker, kind='tls_verified', reference_id=uid(62), observed_monotonic_ns=1,
               payload=dict(socket_observation_id=uid(64), trust_sha256='e' * 64,
                            peer_certificate_sha256='f' * 64, session_reused=False,
                            negotiated_alpn='http/1.1', negotiated_version='TLSv1.2',
                            negotiated_cipher='ECDHE-RSA-AES128-GCM-SHA256'))
    pre = dict(worker, kind='pre_write_reached', reference_id=uid(63), observed_monotonic_ns=2,
               payload=dict(socket_observation_id=uid(64), release_event_id=uid(54),
                            phase='pre_write'))
    sample = _sample('operation_worker', 1, owner_id=uid(34), session_id=uid(35),
                     clock_epoch_id=uid(38), observed_monotonic_ns=4)
    return [tls, pre], [lease, *events], [sample]


@pytest.mark.parametrize('case', [
    'linked', 'equal_ticks', 'last_work_tick', 'omitted_tls', 'omitted_pre', 'no_worker',
    'no_progress', 'no_authority', 'no_exchange', 'omitted_release', 'refused_release',
    'different_role', 'different_operation', 'recovered_close', 'reverse_lines',
])
def test_owned_worker_partial_history(tmp_path, case):
    observations, history, progress = _worker_history()
    tls, pre = observations
    lease, prepared, reserved, release, exchange, closed = history
    uid = _progress_id
    if case == 'equal_ticks':
        tls['observed_monotonic_ns'] = pre['observed_monotonic_ns']
    elif case == 'last_work_tick':
        pre['observed_monotonic_ns'] = lease['work_deadline_ns'] - 1
        progress[0]['observed_monotonic_ns'] = lease['cleanup_deadline_ns'] - 1
    elif case == 'omitted_tls':
        observations.remove(tls)
    elif case == 'omitted_pre':
        observations.remove(pre)
    elif case == 'no_worker':
        observations.clear()
    elif case == 'no_progress':
        progress.clear()
    elif case == 'no_authority':
        history.clear()
    elif case == 'no_exchange':
        history.remove(exchange)
    elif case == 'omitted_release':
        history.remove(release)
    elif case == 'refused_release':
        _, (unreleased, end) = _closed_lookup('unreleased')
        history = [unreleased, prepared, reserved, end]
        observations.remove(pre)
        progress.clear()
    elif case == 'different_role':
        progress = [_sample('connector', 1, owner_id=uid(34), session_id=uid(35),
                            clock_epoch_id=uid(38))]
    elif case == 'different_operation':
        progress = [_sample('operation_worker', 1, operation_id=uid(77), issuer_instance_id=uid(78))]
    elif case == 'recovered_close':
        lease['cancel_requested'] = True
        closed.update(actor_owner_id=uid(85), actor_session_id=uid(86), generation=1)
    elif case == 'reverse_lines':
        observations.reverse()
        history.reverse()
    _inspect_results(tmp_path, observations, history, 'interrupted_unknown',
                     'structural_consistency', progress=progress, caller='worker', cli=case == 'linked')


@pytest.mark.parametrize('case', [
    'tls_reference', 'pre_reference', 'wrong_kind', 'cleanup_alias', 'duplicate_reference',
    'sample_as_pre', 'reused_missing', 'foreign_subject', 'different_engagement', 'owner',
    'session', 'generation', 'action', 'runtime', 'epoch', 'trust', 'worker', 'socket',
    'wrong_release', 'wrong_release_without_lease', 'omitted_release_alias',
    'pre_without_release', 'tls_without_reservation', 'unreleased_close',
    'worker_session_without_lease', 'worker_epoch_without_lease', 'worker_action_without_lease',
    'worker_generation_without_lease', 'event_generation_without_lease', 'event_actor_without_lease',
    'sample_worker', 'sample_owner', 'sample_session', 'sample_epoch', 'sample_without_worker',
    'connector_session', 'guard_epoch', 'tls_at_start', 'pre_at_start', 'tls_at_deadline',
    'pre_at_deadline', 'pre_before_tls', 'reservation_only_deadline',
])
def test_owned_worker_conflicts(tmp_path, case):
    observations, history, progress = _worker_history()
    tls, pre = observations
    lease, prepared, reserved, release, exchange, closed = history
    sample, = progress
    other = _progress_id(99)
    expected = 'identity'
    if case == 'tls_reference':
        release['details']['tls_observation_id'] = other
    elif case == 'pre_reference':
        exchange['details']['progress_observation_id'] = other
    elif case == 'wrong_kind':
        observations.remove(tls)
        history.remove(exchange)
        release['details']['tls_observation_id'] = pre['reference_id']
    elif case == 'cleanup_alias':
        closed['details']['cleanup_observation_id'] = tls['reference_id']
    elif case == 'duplicate_reference':
        observations.append(dict(tls))
    elif case == 'sample_as_pre':
        exchange['details']['progress_observation_id'] = sample['record_id']
    elif case == 'reused_missing':
        observations.clear()
        release['details']['tls_observation_id'] = exchange['details']['progress_observation_id']
    elif case == 'foreign_subject':
        tls.update(lease_id=other, operation_id=_progress_id(98))
    elif case == 'different_engagement':
        pre['engagement_id'] = other
    elif case == 'owner':
        tls['subject_owner_id'] = other
    elif case in ('session', 'generation', 'action', 'runtime', 'epoch'):
        key = dict(session='observer_session_id', generation='subject_generation',
                   action='action_sha256', runtime='runtime_lock_sha256', epoch='clock_epoch_id')[case]
        for worker in observations:
            worker[key] = 1 if case == 'generation' else '1' * 64 if key.endswith('sha256') else other
        progress.clear()
    elif case == 'trust':
        tls['payload']['trust_sha256'] = '1' * 64
    elif case == 'worker':
        tls['issuer_instance_id'] = other
        progress.clear()
    elif case == 'socket':
        pre['payload']['socket_observation_id'] = other
    elif case in ('wrong_release', 'wrong_release_without_lease', 'omitted_release_alias'):
        pre['payload']['release_event_id'] = other
        if case == 'wrong_release_without_lease':
            history = [exchange]
        elif case == 'omitted_release_alias':
            history = [reserved]
            pre['payload']['release_event_id'] = reserved['event_id']
    elif case in ('pre_without_release', 'tls_without_reservation', 'unreleased_close'):
        _, (lease, end) = _closed_lookup('unadmitted' if case == 'tls_without_reservation'
                                       else 'unreleased')
        history = [end] if case == 'unreleased_close' else [lease]
        if case == 'tls_without_reservation':
            observations.remove(pre)
    elif case.startswith('worker_'):
        history.clear()
        progress.clear()
        pre.update({
            'worker_session_without_lease': dict(observer_session_id=other),
            'worker_epoch_without_lease': dict(clock_epoch_id=other),
            'worker_action_without_lease': dict(action_sha256='1' * 64),
            'worker_generation_without_lease': dict(subject_generation=1),
        }[case])
    elif case.startswith('event_'):
        history = [release]
        if case == 'event_generation_without_lease':
            release['generation'] = 1
        else:
            release['actor_owner_id'] = other
    elif case.startswith('sample_'):
        if case == 'sample_without_worker':
            observations.clear()
        elif case != 'sample_worker':
            history.clear()
        key = dict(sample_worker='issuer_instance_id', sample_owner='owner_id',
                   sample_session='session_id', sample_epoch='clock_epoch_id',
                   sample_without_worker='session_id')[case]
        sample[key] = other
    elif case == 'connector_session':
        progress = [_sample('connector', 1, owner_id=_progress_id(34), session_id=other,
                            clock_epoch_id=_progress_id(38))]
    elif case == 'guard_epoch':
        history.clear()
        guard, _ = _guard_history()
        guard['clock_epoch_id'] = other
        observations.append(guard)
    else:
        expected = 'ordering'
        if case in ('tls_at_start', 'pre_at_start'):
            (tls if case == 'tls_at_start' else pre)['observed_monotonic_ns'] = 0
            if case == 'pre_at_start':
                observations.remove(tls)
        elif case == 'pre_before_tls':
            tls['observed_monotonic_ns'] = 3
        elif case == 'tls_at_deadline':
            observations.remove(pre)
            tls['observed_monotonic_ns'] = lease['work_deadline_ns']
        else:
            assert case in ('pre_at_deadline', 'reservation_only_deadline')
            pre['observed_monotonic_ns'] = lease['work_deadline_ns']
            if case == 'reservation_only_deadline':
                history.remove(lease)
    _inspect_results(tmp_path, observations, history, 'interrupted_unknown', expected,
                     progress=progress, caller='worker',
                     cli=case in ('trust', 'sample_as_pre', 'sample_worker', 'pre_at_deadline'))


@pytest.mark.parametrize('case', [
    'result_actor', 'release_omitted', 'exchange_omitted', 'reused_release', 'role_alias',
])
def test_owned_worker_partial_conflicts(tmp_path, case):
    observations, (lease, _, reserved, _, _, _), progress = _worker_history()
    tls, pre = observations
    expected = 'identity'
    history = []
    if case == 'result_actor':
        _, (_, observed, _, _) = _closed_lookup('completed')
        observed['actor_session_id'] = _progress_id(99)
        history = [observed]
    elif case == 'release_omitted':
        observations.remove(pre)
        history = [lease]
        tls['observed_monotonic_ns'] = lease['work_deadline_ns']
        expected = 'ordering'
    elif case == 'exchange_omitted':
        guard, _ = _guard_history()
        guard['observed_monotonic_ns'] = reserved['details']['work_deadline_ns'] + 1
        guard['payload']['result'].update(outcome='authentication_refused', http_status=401)
        observations.append(guard)
        history = [reserved]
        pre['observed_monotonic_ns'] = reserved['details']['work_deadline_ns']
        expected = 'ordering'
    elif case == 'reused_release':
        observations.append(dict(pre, operation_id=_progress_id(76), lease_id=_progress_id(77),
                                 issuer_instance_id=_progress_id(78), reference_id=_progress_id(79),
                                 payload=dict(pre['payload'], socket_observation_id=_progress_id(80))))
    else:
        assert case == 'role_alias'
        progress = [_sample('connector', 1, owner_id=lease['store_owner_id'],
                            session_id=lease['session_id'], clock_epoch_id=lease['clock_epoch_id'],
                            issuer_instance_id=tls['issuer_instance_id'])]
    _inspect_results(tmp_path, observations, history, 'interrupted_unknown', expected, progress=progress)


@pytest.mark.parametrize(('case', 'expected'), [
    ('separate_actions', 'structural_consistency'), ('action_tls', 'identity'),
    ('action_pre', 'identity'), ('separate_sockets', 'structural_consistency'),
    ('same_socket', 'identity'), ('another_session', 'structural_consistency'),
    ('only_events', 'structural_consistency'), ('wrong_event', 'identity'),
    ('omitted_event', 'identity'), ('same_tick', 'structural_consistency'),
    ('before_tls', 'ordering'), ('before_pre', 'ordering'),
])
def test_owned_worker_missing_links(tmp_path, case, expected):
    observations, history, _ = _worker_history()
    tls, pre = observations
    lease, _, _, release, exchange, _ = history
    uid = _progress_id
    if case in ('separate_actions', 'action_tls', 'action_pre'):
        _, approval, _ = _review_history()
        approval['observed_monotonic_ns'] = 0
        if case != 'separate_actions':
            target = tls if case == 'action_tls' else pre
            approval['payload']['action_reference_id'] = target['reference_id']
        observations = [approval]
    elif case in ('separate_sockets', 'same_socket', 'another_session'):
        second = dict(pre, operation_id=uid(76), lease_id=uid(77), issuer_instance_id=uid(78),
                      reference_id=uid(79), payload=dict(pre['payload'], release_event_id=uid(80)))
        if case == 'separate_sockets':
            second['payload']['socket_observation_id'] = uid(81)
        elif case == 'another_session':
            second['observer_session_id'] = uid(82)
        observations.append(second)
    elif case in ('only_events', 'wrong_event', 'omitted_event'):
        observations.clear()
        if case == 'only_events':
            history = [release, exchange]
        else:
            exchange['details']['release_event_id'] = uid(99)
            if case == 'omitted_event':
                history = [lease, exchange]
    else:
        guard, _ = _guard_history()
        guard['payload']['result'].update(outcome='authentication_refused', http_status=401)
        guard['observed_monotonic_ns'] = dict(same_tick=2, before_tls=0, before_pre=1)[case]
        if case == 'before_tls':
            observations.remove(pre)
        elif case == 'before_pre':
            observations.remove(tls)
        history.clear()
        observations.append(guard)
    _inspect_results(tmp_path, observations, history, 'interrupted_unknown', expected)



@pytest.mark.parametrize('case', [
    'completed', 'historical', 'no_guard', 'no_lease', 'no_observation', 'no_events',
    'guard_only', 'preparation_failed', 'recovery_failed', 'reverse_lines',
])
def test_owned_guard_history(tmp_path, case):
    guard, history = _guard_history(historical=case == 'historical')
    guards = [guard]
    outcome = 'tls_refused'
    if case == 'no_guard':
        guards.clear()
    elif case == 'no_lease':
        history.pop(0)
    elif case == 'no_observation':
        history.pop(1)
    elif case == 'no_events':
        del history[1:]
    elif case == 'guard_only':
        history.clear()
        outcome = 'interrupted_unknown'
    elif case == 'preparation_failed':
        guards.clear()
        _, history = _closed_lookup('unadmitted')
        outcome = 'authority_refused'
    elif case == 'historical':
        outcome = 'cleanup_failed'
    elif case == 'recovery_failed':
        outcome = 'interrupted_unknown'
    elif case == 'reverse_lines':
        history.reverse()
    _inspect_results(tmp_path, guards, history, outcome, 'structural_consistency',
                     cli=case in ('completed', 'recovery_failed'), recovery=case == 'recovery_failed')


@pytest.mark.parametrize('case', [
    'engagement_id', 'operation_id', 'lease_id', 'subject_generation', 'subject_owner_id',
    'observer_owner_id', 'observer_session_id', 'clock_epoch_id', 'action_sha256',
    'runtime_lock_sha256', 'guard_result', 'selected_result', 'no_guard_wrong_export',
    'no_lease_wrong_export', 'guard_without_events', 'event_actor', 'duplicate_guard',
    'duplicate_observed', 'duplicate_recorded', 'wrong_observation_id', 'wrong_completion_id',
    'stale_digest', 'stale_digest_without_observation', 'aliased_observation', 'no_reservation',
    'late_observation', 'split_completion', 'early_closure',
])
def test_owned_guard_conflicts(tmp_path, case):
    guard, history = _guard_history()
    lease, observed, recorded, closed = history
    guards = [guard]
    other = _progress_id(92)
    outcome = 'tls_refused'
    expected = 'identity'
    if case in guard:
        guard[case] = {'subject_generation': 1, 'action_sha256': 'f' * 64,
                       'runtime_lock_sha256': 'f' * 64}.get(case, other)
        if case == 'operation_id':
            guard['payload']['result']['operation_id'] = other
    elif case == 'guard_result':
        guard['payload']['result']['outcome'] = 'unsupported_response'
    elif case in ('selected_result', 'no_guard_wrong_export', 'no_lease_wrong_export',
                  'guard_without_events'):
        outcome = 'unsupported_response'
        if case == 'no_guard_wrong_export':
            guards.clear()
        elif case == 'no_lease_wrong_export':
            history.remove(lease)
        elif case == 'guard_without_events':
            del history[1:]
    elif case == 'event_actor':
        observed['actor_session_id'] = other
    elif case == 'duplicate_guard':
        guards.append(dict(guard, reference_id=other))
    elif case in ('duplicate_observed', 'duplicate_recorded'):
        original = observed if case == 'duplicate_observed' else recorded
        history.append(dict(original, sequence=2, event_id=other, transaction_id=_progress_id(93)))
    elif case == 'wrong_observation_id':
        # A guard reference is not the ID of the durable audit observation.
        recorded['details']['observation_event_id'] = guard['reference_id']
    elif case == 'wrong_completion_id':
        lease['completion_event_id'] = other
    elif case in ('stale_digest', 'stale_digest_without_observation'):
        recorded['details']['result_sha256'] = 'f' * 64
        if case == 'stale_digest_without_observation':
            history.remove(observed)
            outcome = 'interrupted_unknown'
    elif case == 'aliased_observation':
        history.remove(observed)
        recorded['details']['observation_event_id'] = closed['event_id']
    elif case == 'no_reservation':
        _, (unadmitted, end) = _closed_lookup('unadmitted')
        history = [unadmitted, observed, end]
        outcome = 'interrupted_unknown'
    else:
        expected = 'ordering'
        if case == 'late_observation':
            observed['sequence'] = 7
        elif case == 'split_completion':
            recorded['transaction_id'] = other
        else:
            assert case == 'early_closure'
            closed['sequence'] = 3
    _inspect_results(tmp_path, guards, history, outcome, expected,
                     recovery=case == 'stale_digest_without_observation',
                     cli=case in ('guard_result', 'selected_result', 'split_completion'))


@pytest.mark.parametrize('case,expected', [
    ('completed', 'structural_consistency'), ('historical', 'structural_consistency'),
    ('recovered', 'structural_consistency'), ('cleanup_failed', 'structural_consistency'),
    ('unreleased', 'identity'), ('noncompletion', 'identity'),
    ('late_success', 'identity'), ('recovery_without_lookup', 'identity'),
])
def test_owned_guard_http_publication(tmp_path, case, expected):
    guard, (lease, observed, recorded, closed) = _guard_history()
    _, _, (_, _, release, exchange, *_) = _lookup_lifecycle()
    result = observed['details']['result']
    result.update(outcome='ready', service_identifier='recon-owned-status-v1',
                  service_status='ready', http_status=200)
    guard['payload']['result'] = dict(result)
    recorded['details']['result_sha256'] = hashlib.sha256(_canonical(result)).hexdigest()
    lease['release_event_id'] = release['event_id']
    events = [release, exchange, observed, recorded, closed]
    outcome = 'ready'
    if case == 'unreleased':
        lease['release_event_id'] = None
        del events[:2]
    if case == 'late_success':
        lease['cancel_requested'] = True
    if case in ('noncompletion', 'historical', 'recovered', 'cleanup_failed'):
        lease.update(cancel_requested=True, completion_event_id=None, close_kind='interrupted_unknown')
        closed['details'].update(completion_event_id=None, close_kind='interrupted_unknown')
        events.remove(recorded)
        observed['generation'] = closed['generation'] = 1
        if case == 'recovered':
            closed.update(actor_owner_id=_progress_id(94), actor_session_id=_progress_id(95))
        if case != 'noncompletion':
            outcome = 'cleanup_failed' if case == 'cleanup_failed' else 'interrupted_unknown'
    for sequence, event in enumerate(events, 4):
        event['sequence'] = sequence
    _inspect_results(tmp_path, [guard], [lease, *events], outcome, expected,
                     recovery=case == 'recovery_without_lookup')


@pytest.mark.parametrize('case,expected', [
    ('lease_only', 'identity'), ('closure_only', 'identity'), ('incomplete_without_guard', 'identity'),
    ('completion_actor', 'identity'), ('occupied_completion', 'identity'),
    ('reference_collision', 'identity'), ('duplicate_reference', 'identity'),
    ('recovery_lookup', 'structural_consistency'), ('recovery_changed_export', 'identity'),
])
def test_owned_partial_result_provenance(tmp_path, case, expected):
    guard, (lease, observed, recorded, closed) = _guard_history()
    if case in ('recovery_lookup', 'recovery_changed_export'):
        lookup, history = _closed_lookup('completed')
        lookup['clock_epoch_id'] = history[0]['clock_epoch_id']
        outcome = 'tls_refused' if case == 'recovery_lookup' else 'interrupted_unknown'
        assert _inspect_transactions(tmp_path, [lookup], history=history, outcome=outcome,
                                     recovery=True) == expected
        return

    guards = [guard]
    history = [lease, observed, recorded, closed]
    outcome = 'tls_refused'
    if case == 'lease_only':
        history, guards, outcome = [lease], [], 'ready'
    elif case == 'closure_only':
        _, (_, end) = _closed_lookup('interrupted_unknown')
        history, guards, outcome = [end], [], 'authentication_refused'
    elif case == 'incomplete_without_guard':
        _, (unreleased, _) = _closed_lookup('unreleased')
        history, guards, outcome = [unreleased], [], 'authorization_refused'
    elif case == 'completion_actor':
        recorded['actor_owner_id'] = closed['actor_owner_id'] = _progress_id(93)
    elif case == 'occupied_completion':
        history.remove(recorded)
        lease['completion_event_id'] = closed['details']['completion_event_id'] = observed['event_id']
    elif case == 'reference_collision':
        _, _, (_, _, release, exchange, *_) = _lookup_lifecycle()
        release['sequence'], exchange['sequence'] = 2, 3
        lease['release_event_id'] = release['event_id']
        release['details']['tls_observation_id'] = guard['reference_id']
        history[1:1] = [release, exchange]
    else:
        assert case == 'duplicate_reference'
        guards.append(dict(guard, operation_id=_progress_id(95), lease_id=_progress_id(96),
                           payload={'result': dict(guard['payload']['result'],
                                                   operation_id=_progress_id(95))}))
    _inspect_results(tmp_path, guards, history, outcome, expected)


@pytest.mark.parametrize('case,expected', [
    ('guard_only_conflict', 'identity'), ('observed_only_conflict', 'identity'),
    ('no_recorded_space', 'ordering'), ('occupied_recorded', 'ordering'),
    ('occupied_closure', 'ordering'), ('closure_alias', 'identity'),
    ('observed_actor', 'identity'), ('wrong_closer', 'identity'),
    ('shared_observation', 'ordering'), ('third_terminal', 'ordering'),
    ('unadmitted', 'identity'), ('no_recorded', 'structural_consistency'),
    ('no_closure', 'structural_consistency'), ('audit_only', 'structural_consistency'),
])
def test_guard_partial_terminal_links(tmp_path, case, expected):
    guard, (lease, observed, recorded, closed) = _guard_history()
    guards = [guard]
    history = [lease, observed, recorded, closed]
    outcome = 'tls_refused'
    if case in ('guard_only_conflict', 'observed_only_conflict'):
        outcome = 'ready'
        guards, history = ([guard], []) if case == 'guard_only_conflict' else ([], [observed])
    elif case in ('observed_actor', 'audit_only', 'shared_observation', 'third_terminal'):
        guards, history = [], [observed, recorded, closed]
        if case == 'observed_actor':
            observed['actor_session_id'] = _progress_id(93)
        if case in ('shared_observation', 'third_terminal'):
            target = observed if case == 'shared_observation' else recorded
            history.append(dict(observed, event_id=_progress_id(94), lease_id=_progress_id(95),
                                operation_id=_progress_id(96), sequence=2,
                                transaction_id=target['transaction_id'],
                                details={'result': dict(observed['details']['result'],
                                                       operation_id=_progress_id(96))}))
    elif case in ('occupied_closure', 'occupied_recorded'):
        target = closed if case == 'occupied_closure' else recorded
        history.remove(target)
        _, _, (prepared, *_) = _lookup_lifecycle()
        history.append(dict(prepared, sequence=target['sequence'], operation_id=_progress_id(93),
                            lease_id=_progress_id(94)))
    elif case in ('closure_alias', 'no_closure'):
        history.remove(closed)
        if case == 'closure_alias':
            lease['closure_event_id'] = observed['event_id']
    elif case == 'unadmitted':
        _, (_, end) = _closed_lookup('unadmitted')
        history, outcome = [observed, end], 'interrupted_unknown'
    else:
        history.remove(recorded)
        if case == 'wrong_closer':
            closed['actor_owner_id'] = _progress_id(93)
        elif case == 'no_recorded_space':
            closed['sequence'] = observed['sequence'] + 1
        else:
            assert case == 'no_recorded'
    _inspect_results(tmp_path, guards, history, outcome, expected)


@pytest.mark.parametrize('case,expected', [
    ('missing_space', 'ordering'), ('exact_fit', 'structural_consistency'),
    ('unreleased', 'identity'), ('unadmitted', 'identity'),
])
def test_guard_hidden_http_stages(tmp_path, case, expected):
    guard, (_, observed, _, _) = _guard_history()
    guard['payload']['result'].update(outcome='authentication_refused', http_status=401)
    observed['details']['result'] = dict(guard['payload']['result'])
    if case in ('unreleased', 'unadmitted'):
        _, (_, closed) = _closed_lookup(case)
        history = [closed]
    else:
        _, _, (_, _, release, *_) = _lookup_lifecycle()
        release['sequence'] = 3 if case == 'missing_space' else 2
        history = [release, observed]
    _inspect_results(tmp_path, [guard], history, 'interrupted_unknown', expected)


@pytest.mark.parametrize('case,expected', [
    ('cancelled_success', 'identity'), ('interrupted', 'structural_consistency'),
    ('exchange_id', 'identity'), ('reservation_id', 'identity'), ('lease_release_id', 'identity'),
    ('lease_reservation', 'identity'), ('partial', 'structural_consistency'),
    ('closure_alias', 'identity'), ('observation_alias', 'identity'),
    ('one_slot', 'ordering'), ('two_slots', 'structural_consistency'),
])
def test_guard_visible_release_links(tmp_path, case, expected):
    guard, (lease, observed, recorded, closed) = _guard_history()
    _, _, (_, reserved, release, exchange, cancelled, _, _) = _lookup_lifecycle()
    lease['release_event_id'] = release['event_id']
    result = observed['details']['result']
    result['outcome'] = 'invalid_response'
    outcome = 'invalid_response'
    if case in ('cancelled_success', 'interrupted'):
        result.update(outcome='ready', service_identifier='recon-owned-status-v1',
                      service_status='ready', http_status=200)
        history = [release, exchange, observed, cancelled, recorded, closed]
        outcome = 'ready'
        if case == 'interrupted':
            history.remove(recorded)
            closed['details'].update(close_kind='interrupted_unknown', completion_event_id=None)
            outcome = 'interrupted_unknown'
    elif case in ('exchange_id', 'reservation_id'):
        history = [reserved, release, exchange, observed]
        if case == 'exchange_id':
            exchange['details']['release_event_id'] = _progress_id(92)
        else:
            release['details']['reservation_id'] = _progress_id(92)
        outcome = 'interrupted_unknown'
    elif case in ('lease_release_id', 'lease_reservation', 'partial'):
        history = [lease, release]
        if case == 'lease_release_id':
            release['event_id'] = _progress_id(92)
        if case == 'lease_reservation':
            release['details']['reservation_id'] = _progress_id(92)
    elif case == 'closure_alias':
        lease['closure_event_id'] = lease['completion_event_id']
        history = [lease]
    elif case == 'observation_alias':
        recorded['details']['observation_event_id'] = lease['release_event_id']
        history = [lease, recorded, closed]
    else:
        history = [lease, reserved, recorded, closed]
    for sequence, event in enumerate((r for r in history if 'kind' in r), 3):
        event['sequence'] = sequence
    if case in ('one_slot', 'two_slots'):
        recorded['sequence'] = 5 if case == 'one_slot' else 6
        closed['sequence'] = recorded['sequence'] + 1
    guard['payload']['result'] = dict(result)
    recorded['details']['result_sha256'] = hashlib.sha256(_canonical(result)).hexdigest()
    _inspect_results(tmp_path, [guard], history, outcome, expected)


@pytest.mark.parametrize('case,expected', [
    ('release_unreleased', 'identity'), ('release_unadmitted', 'identity'),
    ('exchange_unreleased', 'identity'), ('reserved_unadmitted', 'identity'),
    ('release_after_cancel', 'ordering'), ('reserve_after_cancel', 'ordering'),
    ('closure_before_cancel', 'ordering'), ('no_slot', 'ordering'),
    ('reserved_unreleased', 'structural_consistency'), ('released_interrupted', 'structural_consistency'),
    ('one_slot', 'structural_consistency'), ('cancel_after_release', 'structural_consistency'),
])
def test_guard_non_http_closed_prefix(tmp_path, case, expected):
    guard, _ = _guard_history()
    guard['payload']['result']['outcome'] = 'invalid_response'
    _, _, (prepared, reserved, release, exchange, cancelled, _, closed) = _lookup_lifecycle()
    stages = {
        'release_unreleased': [release, closed],
        'release_unadmitted': [release, closed],
        'exchange_unreleased': [exchange, closed],
        'reserved_unadmitted': [reserved, closed],
        'release_after_cancel': [cancelled, release, closed],
        'reserve_after_cancel': [cancelled, reserved, closed],
        'closure_before_cancel': [closed, cancelled],
        'no_slot': [prepared, release, closed],
        'reserved_unreleased': [reserved, closed],
        'released_interrupted': [release, closed],
        'one_slot': [prepared, release, closed],
        'cancel_after_release': [release, cancelled, closed],
    }[case]
    if case.endswith('_unreleased'):
        closed['details']['close_kind'] = 'unreleased'
    elif case.endswith('_unadmitted'):
        closed['details']['close_kind'] = 'unadmitted'
    for index, event in enumerate(stages, 5):
        event['sequence'] = index + int(case == 'one_slot' and event is not prepared)
    _inspect_results(tmp_path, [guard], stages, 'interrupted_unknown', expected)


@pytest.mark.parametrize('kind', ['unreleased', 'interrupted_unknown'])
@pytest.mark.parametrize('space', [0, 1])
def test_guard_implied_reservation(tmp_path, kind, space):
    guard, _ = _guard_history()
    _, _, (prepared, *_) = _lookup_lifecycle()
    _, (_, closed) = _closed_lookup(kind)
    prepared['sequence'] = 3
    closed['sequence'] = 4 + space
    _inspect_results(tmp_path, [guard], [prepared, closed], 'interrupted_unknown',
                     'structural_consistency' if space else 'ordering')


@pytest.mark.parametrize('change,expected', [
    ('intact', 'structural_consistency'), ('partial', 'structural_consistency'),
    ('recovery', 'structural_consistency'), ('later_cancel', 'structural_consistency'),
    ('action', 'identity'), ('runtime', 'identity'), ('prepared_revision', 'identity'),
    ('prepared_owner', 'identity'), ('reserved_generation', 'identity'),
    ('reserved_session', 'identity'), ('released_owner', 'identity'),
    ('exchange_session', 'identity'), ('reservation', 'identity'), ('timing', 'identity'),
    ('release_id', 'identity'), ('release_reservation', 'identity'),
    ('exchange_link', 'identity'), ('hidden_release_alias', 'identity'),
    ('missing_cancel_bit', 'identity'), ('shared_transaction', 'ordering'),
    ('prepare_order', 'ordering'), ('reservation_order', 'ordering'),
    ('release_order', 'ordering'), ('gap_order', 'ordering'),
    ('exchange_order', 'ordering'), ('cancel_order', 'ordering'),
])
def test_owned_visible_lease_bindings(tmp_path, change, expected):
    lookup, lease, events = _lookup_lifecycle()
    prepared, reserved, released, exchange, cancelled, observed, closed = events
    other = _progress_id(70)
    altered = {
        'action': (lease, 'action_sha256', 'f' * 64),
        'runtime': (lease, 'runtime_lock_sha256', 'f' * 64),
        'prepared_revision': (prepared, 'revision', 2),
        'prepared_owner': (prepared, 'actor_owner_id', other),
        'reserved_generation': (reserved, 'generation', 1),
        'reserved_session': (reserved, 'actor_session_id', other),
        'released_owner': (released, 'actor_owner_id', other),
        'exchange_session': (exchange, 'actor_session_id', other),
        'reservation': (reserved['details'], 'reservation_id', other),
        'release_id': (released, 'event_id', other),
        'release_reservation': (released['details'], 'reservation_id', other),
        'exchange_link': (exchange['details'], 'release_event_id', other),
        'missing_cancel_bit': (lease, 'cancel_requested', False),
        'shared_transaction': (reserved, 'transaction_id', prepared['transaction_id']),
    }
    swaps = {
        'prepare_order': (0, 1), 'reservation_order': (1, 2), 'release_order': (2, 3),
        'gap_order': (1, 3), 'exchange_order': (3, 5), 'cancel_order': (3, 4),
        'later_cancel': (4, 5),
    }
    if change in altered:
        row, key, value = altered[change]
        row[key] = value
    elif change in swaps:
        i, j = swaps[change]
        events[i], events[j] = events[j], events[i]
    elif change == 'timing':
        reserved['details'].update(operation_started_ns=1, work_deadline_ns=4000000001,
                                   cleanup_deadline_ns=5000000001)
    elif change == 'hidden_release_alias':
        lease['release_event_id'] = exchange['details']['release_event_id'] = prepared['event_id']
    elif change == 'recovery':
        closed.update(actor_owner_id=other, actor_session_id=_progress_id(71))
    else:
        assert change in ('intact', 'partial')

    # Rebuild predecessors even for contradictions. The copy may omit events,
    # and file position is independent of the recorded sequence number.
    previous = 'a' * 64
    for sequence, event in enumerate(events, 2):
        event.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    if change in ('partial', 'hidden_release_alias', 'gap_order'):
        events.remove(released)
    if change == 'partial':
        events.remove(prepared)
    if change == 'recovery':
        # The later owner change is outside this partial export.
        closed.update(sequence=closed['sequence'] + 1, previous_event_sha256='c' * 64)
    history = [lease, *reversed(events)]
    assert _inspect_transactions(tmp_path, [lookup], history=history) == expected


@pytest.mark.parametrize('missing,anchor,space,occupied,valid', [
    ('reservation', 'release', 0, False, False),
    ('reservation', 'release', 1, False, True),
    ('release', 'exchange', 0, False, False),
    ('release', 'exchange', 1, True, False),
    ('release', 'exchange', 2, True, True),
    ('release', 'cancel', 0, False, False),
    ('release', 'observed', 0, False, False),
    ('release', 'closed', 0, False, False),
    ('both', 'exchange', 1, False, False),
    ('both', 'exchange', 2, False, True),
    ('both', 'closed', 2, True, False),
])
def test_owned_lookup_missing_stages_need_sequence_space(tmp_path, missing, anchor, space,
                                                         occupied, valid):
    lookup, lease, events = _lookup_lifecycle()
    prepared, reserved, released, exchange, cancelled, observed, closed = events
    lease['cancel_requested'] = anchor == 'cancel'
    observed['details']['result']['outcome'] = 'invalid_response'
    end = {'release': released, 'exchange': exchange, 'cancel': cancelled,
           'observed': observed, 'closed': closed}[anchor]
    before = [prepared, reserved] if missing == 'release' else [prepared]
    if occupied:
        # An unrelated prepared lease still consumes one global sequence number.
        before.append(dict(prepared, operation_id=_progress_id(71), lease_id=_progress_id(72),
                           event_id=_progress_id(73), transaction_id=_progress_id(74),
                           details={'lease_binding_sha256': 'd' * 64}))
    previous = 'a' * 64
    for sequence, row in enumerate(before, 2):
        row.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(row)).hexdigest()
    gap = space - int(occupied)
    end.update(sequence=sequence + 1 + gap, previous_event_sha256='b' * 64 if gap else previous)
    history = [lease, *before, end]
    if end is not closed:
        # Extra room after the right anchor cannot repair a missing earlier stage.
        closed.update(sequence=end['sequence'] + 3, previous_event_sha256='c' * 64)
        history.append(closed)
    status = _inspect_transactions(tmp_path, [lookup], history=history)
    assert status == ('structural_consistency' if valid else 'ordering')


@pytest.mark.parametrize('kind', ['unadmitted', 'unreleased', 'interrupted_unknown', 'completed'])
def test_owned_closed_lookup_crosslinks(tmp_path, kind):
    row, history = _closed_lookup(kind)
    outcome = 'tls_refused' if kind == 'completed' else 'interrupted_unknown'
    assert _inspect_transactions(tmp_path, [_witness(11), row], history=history,
                                 outcome=outcome) == 'structural_consistency'


def test_owned_closed_lookup_separates_historical_result(tmp_path):
    row, history = _closed_lookup('completed', historical=True)
    assert _inspect_transactions(tmp_path, [row, _lookup(11)],
                                 history=history) == 'structural_consistency'


@pytest.mark.parametrize('change', [
    'valid_gap', 'sequence_alias', 'third_event', 'shared_observation_transaction',
    'wrong_observation_chain', 'wrong_actor', 'interrupted_observation',
    'unadmitted_observation', 'interrupted_shared_transaction', 'uncompleted_success',
])
def test_owned_closed_lookup_event_consistency(tmp_path, change):
    row, history = _closed_lookup('completed')
    lease, observed, recorded, closed = history
    outcome = 'tls_refused'
    expected = 'identity'
    if change == 'valid_gap':
        observed['sequence'] -= 1
        expected = 'structural_consistency'
    elif change in ('sequence_alias', 'third_event'):
        history.append(dict(closed, event_id=_progress_id(60), operation_id=_progress_id(61),
                            lease_id=_progress_id(62), sequence=6 if change == 'sequence_alias' else 3,
                            transaction_id=_progress_id(63) if change == 'sequence_alias'
                            else closed['transaction_id']))
    elif change == 'shared_observation_transaction':
        observed['transaction_id'] = closed['transaction_id']
        recorded['previous_event_sha256'] = hashlib.sha256(_canonical(observed)).hexdigest()
        closed['previous_event_sha256'] = hashlib.sha256(_canonical(recorded)).hexdigest()
        expected = 'ordering'
    elif change == 'wrong_observation_chain':
        recorded['previous_event_sha256'] = 'd' * 64
        closed['previous_event_sha256'] = hashlib.sha256(_canonical(recorded)).hexdigest()
    elif change == 'wrong_actor':
        closed['actor_session_id'] = _progress_id(60)
    else:
        kind = 'unadmitted' if change == 'unadmitted_observation' else 'interrupted_unknown'
        row, history = _closed_lookup(kind)
        outcome = 'interrupted_unknown'
        if change == 'uncompleted_success':
            outcome = 'ready'
        else:
            history.insert(1, observed)
            if change == 'interrupted_observation':
                expected = 'structural_consistency'
            elif change == 'interrupted_shared_transaction':
                observed['transaction_id'] = history[-1]['transaction_id']
                expected = 'ordering'
    assert _inspect_transactions(tmp_path, [row], history=history, outcome=outcome) == expected


@pytest.mark.parametrize('kind', ['unadmitted', 'unreleased', 'interrupted_unknown'])
@pytest.mark.parametrize('outcome', ['authentication_refused', 'authorization_refused'])
def test_owned_closed_lookup_no_http_refusal_without_completion(tmp_path, kind, outcome):
    row, history = _closed_lookup(kind)
    assert _inspect_transactions(tmp_path, [row], history=history, outcome=outcome) == 'identity'


@pytest.mark.parametrize('change', [
    'valid', 'valid_401', 'valid_403', 'unreleased', 'missing_exchange', 'wrong_release', 'wrong_reservation',
    'wrong_exchange', 'cancelled',
])
def test_owned_closed_lookup_http_result_needs_exchange(tmp_path, change):
    row, history = _closed_lookup('completed')
    lease, observed, recorded, closed = history
    uid = _progress_id
    result = observed['details']['result']
    if change == 'valid_401':
        result.update(outcome='authentication_refused', http_status=401)
    elif change == 'valid_403':
        result.update(outcome='authorization_refused', http_status=403)
    else:
        result.update(outcome='ready', http_status=200, service_status='ready',
                      service_identifier='recon-owned-status-v1')
    recorded['details']['result_sha256'] = hashlib.sha256(_canonical(result)).hexdigest()
    if change != 'unreleased':
        lease.update(release_event_id=uid(50), cancel_requested=change == 'cancelled')
        release = dict(observed, event_id=uid(50), transaction_id=uid(51), kind='credential_released',
                       details={'reservation_id': lease['reservation_id'], 'tls_observation_id': uid(52)})
        exchange = dict(observed, event_id=uid(53), transaction_id=uid(54), kind='exchange_observed',
                        details={'phase': 'pre_write', 'progress_observation_id': uid(55),
                                 'release_event_id': uid(50)})
        if change == 'wrong_release':
            lease['release_event_id'] = uid(60)
        if change == 'wrong_reservation':
            release['details']['reservation_id'] = uid(60)
        if change == 'wrong_exchange':
            exchange['details']['release_event_id'] = uid(60)
        history[1:1] = [release] if change == 'missing_exchange' else [release, exchange]
    previous = 'a' * 64
    for sequence, event in enumerate(history[1:], 4):
        event.update(sequence=sequence, previous_event_sha256=previous)
        previous = hashlib.sha256(_canonical(event)).hexdigest()
    expected = 'structural_consistency' if change in ('valid', 'valid_401', 'valid_403') else 'identity'
    assert _inspect_transactions(tmp_path, [row], history=history, outcome=result['outcome']) == expected


@pytest.mark.parametrize('fault', [
    'no_authority', 'missing_lease', 'missing_closure', 'wrong_lease', 'wrong_closure',
    'foreign_operation', 'foreign_engagement', 'duplicate_lease', 'ambiguous_event',
    'inconsistent_kind', 'invented_completion',
])
def test_owned_closed_lookup_requires_exact_lease_and_closure(tmp_path, fault):
    row, history = _closed_lookup('unreleased')
    lease, closed = history
    if fault == 'no_authority':
        history.clear()
    elif fault == 'missing_lease':
        history.remove(lease)
    elif fault == 'missing_closure':
        history.remove(closed)
    elif fault == 'wrong_lease':
        row['lease_id'] = _progress_id(50)
    elif fault == 'wrong_closure':
        row['closure_event_id'] = _progress_id(50)
    elif fault == 'foreign_operation':
        closed['operation_id'] = _progress_id(50)
    elif fault == 'foreign_engagement':
        closed['engagement_id'] = _progress_id(50)
    elif fault == 'duplicate_lease':
        history.append(dict(lease, lease_id=_progress_id(50)))
    elif fault == 'ambiguous_event':
        history.append(dict(closed, operation_id=_progress_id(50), lease_id=_progress_id(51)))
    elif fault == 'inconsistent_kind':
        closed['details']['close_kind'] = 'interrupted_unknown'
    else:
        assert fault == 'invented_completion'
        row.update(completion_event_id=_progress_id(50), result_operation_id=OPERATION)
    assert _inspect_transactions(tmp_path, [row], history=history) == 'identity'


@pytest.mark.parametrize('fault', [
    'missing_recorded', 'missing_observed', 'hidden_completion', 'wrong_recorded',
    'stale_observation', 'digest', 'selected_result', 'split_transaction', 'nonadjacent',
    'late_observation', 'wrong_predecessor', 'duplicate_observation', 'historical_digest',
])
def test_owned_closed_lookup_requires_persisted_result(tmp_path, fault):
    row, history = _closed_lookup('completed', historical=fault == 'historical_digest')
    _, observed, recorded, closed = history
    if fault == 'missing_recorded':
        history.remove(recorded)
    elif fault == 'missing_observed':
        history.remove(observed)
    elif fault == 'hidden_completion':
        row.update(completion_event_id=None, result_operation_id=None)
    elif fault == 'wrong_recorded':
        closed['details']['completion_event_id'] = _progress_id(50)
    elif fault == 'stale_observation':
        recorded['details']['observation_event_id'] = _progress_id(50)
    elif fault in ('digest', 'historical_digest'):
        recorded['details']['result_sha256'] = 'f' * 64
    elif fault == 'split_transaction':
        closed['transaction_id'] = _progress_id(50)
    elif fault == 'nonadjacent':
        closed['sequence'] += 1
    elif fault == 'late_observation':
        observed['sequence'] = 7
    elif fault == 'duplicate_observation':
        history.append(dict(observed, event_id=_progress_id(50)))
    else:
        assert fault in ('selected_result', 'wrong_predecessor')
    closed['previous_event_sha256'] = (hashlib.sha256(_canonical(recorded)).hexdigest()
                                       if fault != 'wrong_predecessor' else 'b' * 64)
    outcome = 'interrupted_unknown' if fault == 'selected_result' else 'tls_refused'
    expected = 'ordering' if fault in ('split_transaction', 'nonadjacent', 'late_observation') else 'identity'
    assert _inspect_transactions(tmp_path, [row], history=history, outcome=outcome) == expected


def test_owned_lookup_partial_histories_allow_distinct_operations_and_sessions(tmp_path):
    # A witness sharing a lookup ID is outside the lookup uniqueness check.
    rows = [_lookup(10, prior=True), _witness(10), _lookup(11)]
    assert _inspect_transactions(tmp_path, rows) == 'structural_consistency'


@pytest.mark.parametrize('prior', [False, True])
def test_owned_lookup_duplicate_record_id_across_witness(tmp_path, prior):
    rows = [_lookup(10, prior=prior), _witness(11), _lookup(10)]
    assert _inspect_transactions(tmp_path, rows) == 'identity'


@pytest.mark.parametrize('foreign_rows', [(0,), (2,), (0, 2)])
def test_owned_lookup_runtime_must_match_context(tmp_path, foreign_rows):
    rows = [_lookup(10, prior=True), _witness(11), _lookup(12)]
    for index in foreign_rows:
        rows[index]['runtime_lock_sha256'] = 'd' * 64
    assert _inspect_transactions(tmp_path, rows) == 'identity'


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
