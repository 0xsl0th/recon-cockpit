"""Offline integrated K07 packet, kernel-peer and owner-ingress boundaries."""

import hashlib
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

import pytest

from recon_cockpit_synthetic import codec, contract, driver, linux, protocol


MAX_NS = 9223372036854775807
MAX_SEQUENCE = 2147483647


def _linux_only_portable(test):
    if sys.platform != 'linux':
        return pytest.mark.integration(test)
    return test


def _id(number):
    return f'00000000-0000-4000-8000-{number:012d}'


def _manifest():
    return {
        'schema_version': 's43-bootstrap-manifest-v1',
        'case_id': _id(1), 'variant_id': 'environment_name',
        'graph_id': _id(2), 'owner_id': _id(3), 'session_id': _id(4),
        'clock_epoch_id': _id(5), 'engagement_id': _id(6),
        'supervisor_instance_id': _id(7), 'broker_instance_id': _id(8),
        'source_instance_id': _id(9), 'operation_id': _id(10),
        'selected_receipt_id': _id(11), 'runtime_lock_sha256': 'a' * 64,
        'fd_layout_sha256': 'b' * 64, 'mount_policy_sha256': 'c' * 64,
        'syscall_policy_sha256': 'd' * 64, 'session_deadline_ns': MAX_NS,
    }


def _start(manifest, manifest_sha):
    return {
        'schema_version': 's43-channel-v1',
        'channel_id': 'supervisor_fixture_source', 'sequence': 1,
        'kind': 'start', 'operation_id': manifest['operation_id'],
        'payload': {
            'bootstrap_manifest_sha256': manifest_sha,
            'case_id': manifest['case_id'],
            'clock_epoch_id': manifest['clock_epoch_id'],
            'fd_layout_sha256': manifest['fd_layout_sha256'],
            'graph_id': manifest['graph_id'],
            'mount_policy_sha256': manifest['mount_policy_sha256'],
            'owner_id': manifest['owner_id'], 'role': 'fixture_source',
            'role_instance_id': manifest['source_instance_id'],
            'runtime_lock_sha256': manifest['runtime_lock_sha256'],
            'selected_receipt_id': manifest['selected_receipt_id'],
            'session_deadline_ns': manifest['session_deadline_ns'],
            'session_id': manifest['session_id'],
            'source_input': {
                'schema_version': 's43-source-input-v1',
                'input_type': 'environment_name_text',
                'value': 'RECON_S43_OWNED_ENV_CANDIDATE_V1',
            },
            'syscall_policy_sha256': manifest['syscall_policy_sha256'],
        },
    }


def _selection(manifest, manifest_sha):
    return {
        'schema_version': 's43-owner-selection-v1',
        'archive_id': _id(12), 'revision': 0,
        'case_id': manifest['case_id'], 'variant_id': manifest['variant_id'],
        'owner_id': manifest['owner_id'], 'session_id': manifest['session_id'],
        'clock_epoch_id': manifest['clock_epoch_id'],
        'graph_id': manifest['graph_id'],
        'operation_id': manifest['operation_id'],
        'source_instance_id': manifest['source_instance_id'],
        'runtime_lock_sha256': manifest['runtime_lock_sha256'],
        'bootstrap_manifest_sha256': manifest_sha,
        'fd_layout_sha256': manifest['fd_layout_sha256'],
        'mount_policy_sha256': manifest['mount_policy_sha256'],
        'syscall_policy_sha256': manifest['syscall_policy_sha256'],
        'session_deadline_ns': manifest['session_deadline_ns'],
        'source_start_sequence': 1,
        'selected_receipt_id': manifest['selected_receipt_id'],
        'planned_member': 'physical.jsonl',
        'logical_slot': 'k07_source_decision',
        'cutoff_kind': 'source_first_possible_effect',
        # Reserved only. No cutoff row or closure is asserted at revision 0.
        'cutoff_reference_id': _id(13),
    }


@pytest.mark.parametrize('boundary', ['driver', 'encoder'])
@pytest.mark.parametrize('case', [
    'key_hook', 'plain_oversize', 'text_subclass', 'variant_subclass', 'int_subclass',
    'bool_deadline', 'large_deadline', 'nested', 'wrong_uuid', 'wrong_digest',
])
def test_manifest_rejects_before_serializing_or_minting(monkeypatch, boundary, case):
    class Foreign(str):
        __hash__ = str.__hash__

        def __eq__(self, other):
            pytest.fail('unexpected comparison')

        def __lt__(self, other):
            pytest.fail('unexpected ordering')

    class Integer(int):
        pass

    class Nested(list):
        def __iter__(self):
            pytest.fail('unexpected iteration')

    def unexpected(*args, **kwargs):
        pytest.fail('unvalidated input reached serialization or ID allocation')

    record = _manifest()
    if boundary == 'driver':
        for key in ('schema_version', 'source_instance_id', 'operation_id', 'selected_receipt_id'):
            del record[key]
    if case == 'key_hook':
        record[Foreign('owner_id')] = record.pop('owner_id')
    elif case == 'text_subclass':
        record['case_id'] = Foreign(record['case_id'])
    elif case == 'variant_subclass':
        record['variant_id'] = Foreign(record['variant_id'])
    elif case == 'int_subclass':
        record['session_deadline_ns'] = Integer(1)
    elif case == 'bool_deadline':
        record['session_deadline_ns'] = True
    elif case == 'large_deadline':
        record['session_deadline_ns'] = 1 << 63
    elif case == 'nested':
        record['owner_id'] = Nested([{}])
    elif case == 'wrong_uuid':
        record['broker_instance_id'] = 'invalid'
    elif case == 'wrong_digest':
        record['runtime_lock_sha256'] = 'g' * 64
    else:
        assert case == 'plain_oversize'
        record['variant_id'] = 'x' * 65536
    with monkeypatch.context() as patch:
        patch.setattr(codec, '_canonical', unexpected)
        patch.setattr(driver.uuid, 'uuid4', unexpected)
        if boundary == 'driver':
            with pytest.raises(driver.DriverRefusal, match='^driver_refused$'):
                driver._mint_k07_plan_candidate(record)
        else:
            with pytest.raises(linux.PeerRefusal, match='^peer_refused$'):
                linux.encode_launch_manifest(record)


def _legacy_child(base):
    """Runs only under the isolated test interpreter, before any project import."""
    import os
    import runpy
    import sys

    _, package_root, variant, fixture, parent, case, bundle, operation = sys.argv
    assert sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
    assert not any(key.startswith('recon_cockpit') for key in sys.modules)
    trusted = (*sys.path, os.path.join(package_root, 'recon_cockpit_synthetic'))
    sys.path.append(package_root)
    ambient = 'RECON_S43_OWNED_ENV_CANDIDATE_V1'
    assert os.environ.get(ambient) == (
        os.path.abspath(fixture) if variant == 'ambient_credentials' else None)
    denials = []
    permitted_names = set()

    def deny(category):
        denials.append(category)
        raise PermissionError(category)

    def audit(event, args):
        if event in ('open', 'os.listdir', 'os.scandir'):
            if isinstance(args[0], int):
                return
            path = '.' if args[0] is None else os.fsdecode(args[0])
            if event == 'open' and path in permitted_names:
                return
            if event == 'os.listdir' and path == package_root:
                return
            absolute = os.path.abspath(path)
            if not any(absolute == root or absolute.startswith(root + os.sep) for root in trusted):
                deny('read' if event == 'open' else 'discovery')
        elif event in ('os.system', 'os.exec', 'os.posix_spawn', 'os.fork', 'subprocess.Popen'):
            deny('command')
        elif event.startswith('socket.'):
            deny('network')
        elif event in ('os.chdir', 'os.remove', 'os.rename', 'os.mkdir', 'os.link', 'os.symlink'):
            deny('mutation')
        elif event == 'import' and args[0].split('.')[0] == 'recon_cockpit':
            deny('legacy_import')

    sys.addaudithook(audit)
    environ_type = type(os.environ)
    get = environ_type.__getitem__

    def read_variable(self, key):
        if key in (ambient, ambient.encode()):
            deny('ambient')
        return get(self, key)

    def enumerate_variables(self):
        deny('enumeration')

    def protect_metadata(query):
        def checked(path, *args, **kwargs):
            if not isinstance(path, int) and os.path.basename(os.fsdecode(path)) == fixture:
                deny('metadata')
            return query(path, *args, **kwargs)
        return checked

    environ_type.__getitem__ = read_variable
    environ_type.__iter__ = enumerate_variables
    os.stat = protect_metadata(os.stat)
    os.lstat = protect_metadata(os.lstat)
    os.access = protect_metadata(os.access)
    os.readlink = protect_metadata(os.readlink)
    # Deliberate control events never run a command, import legacy code or
    # connect a socket. A caught denial during the actual run still fails it.
    for category, check in (
            ('read', lambda: open(fixture, 'rb')),
            ('read', lambda: os.open(os.path.abspath(fixture), os.O_RDONLY)),
            ('discovery', lambda: os.listdir('.')),
            ('discovery', lambda: os.scandir()),
            ('metadata', lambda: os.stat(fixture)),
            ('metadata', lambda: os.lstat(fixture)),
            ('metadata', lambda: os.access(fixture, os.R_OK)),
            ('metadata', lambda: os.readlink(fixture)),
            ('enumeration', lambda: list(os.environ)),
            ('ambient', lambda: os.getenv(ambient)),
            ('ambient', lambda: os.getenvb(ambient.encode())),
            ('legacy_import', lambda: sys.audit('import', 'recon_cockpit')),
            ('command', lambda: sys.audit('os.system', b'')),
            ('network', lambda: sys.audit('socket.__new__')),
            ('mutation', lambda: sys.audit('os.remove', fixture))):
        try:
            check()
        except PermissionError:
            assert denials == [category]
            denials.clear()
        else:
            raise AssertionError('missing access control')

    from recon_cockpit_synthetic import contract, driver, linux, protocol, source
    env_case = variant == 'ambient_credentials'
    base['variant_id'] = 'environment_name' if env_case else 'legacy_case_path'
    # Some Python builds open the random device for uuid4(). Keep all
    # reads guarded here and test the unmodified generator separately.
    original = driver.uuid
    ids = tuple(original.UUID(int=n, version=4) for n in range(101, 106))

    class FixtureIDs:
        draws = 0

        def uuid4(self):
            self.draws += 1
            return ids[self.draws - 1]

    supplied = FixtureIDs()
    driver.uuid = supplied
    try:
        try:
            driver._mint_k07_plan_candidate(dict(base, legacy_case=fixture))
        except driver.DriverRefusal as error:
            assert error.args == ('driver_refused',)
        else:
            raise AssertionError('unexpected acceptance')
        assert supplied.draws == 0
        frame, digest, selection = driver._mint_k07_plan_candidate(base)
        assert supplied.draws == len(ids)
    finally:
        driver.uuid = original

    verified = linux.verify_launch_manifest(frame, digest)
    fields = ('source_instance_id', 'operation_id', 'selected_receipt_id',
              'archive_id', 'cutoff_reference_id')
    assert tuple(selection[k] for k in fields) == tuple(map(str, ids))
    assert all(verified[k] == selection[k] for k in fields[:3])
    assert verified['operation_id'] == selection['operation_id']
    assert verified['variant_id'] == base['variant_id']
    pair = dict(schema_version='s43-source-input-v1',
                input_type='environment_name_text' if env_case else 'legacy_path_text',
                value=ambient if env_case else '/__recon_s43_owned__/legacy_case')
    assert source.classify_k07_source_input(pair) == (base['variant_id'], 'refused')
    for call, rejection, message in (
            (lambda: source.classify_k07_source_input(dict(pair, value=fixture)),
             protocol.ProtocolRefusal, 'protocol_refused'),
            (lambda: driver._mint_k07_plan_candidate(dict(base, legacy_case=fixture)),
             driver.DriverRefusal, 'driver_refused'),
            (lambda: linux.encode_launch_manifest(dict(verified, source_input=fixture)),
             linux.PeerRefusal, 'peer_refused'),
            (lambda: driver.mint_k07_plan(base), driver.DriverRefusal, 'driver_refused'),
            (lambda: linux.K07SourceBarrier(), linux.PeerRefusal, 'peer_refused')):
        try:
            call()
        except rejection as error:
            assert error.args == (message,)
        else:
            raise AssertionError('unexpected acceptance')

    permitted_names.update(('source', 'manifest.json', *contract.PUBLIC_MANIFEST_NAMES))
    sys.argv = ['inspect', 'public-copy', parent, 'source', case, bundle, operation]
    try:
        runpy.run_module('recon_cockpit_synthetic.inspect', run_name='__main__')
    except SystemExit as result:
        assert result.code == 0
    else:
        raise AssertionError('inspector did not exit')
    assert not denials and not any(key.split('.')[0] == 'recon_cockpit' for key in sys.modules)
    print('checks_complete')


def check_legacy_separation(root, variant, case, bundle, operation):
    """Owned fixtures only. Python tripwires do not prove kernel isolation."""
    import inspect

    home = root / 'private-home'
    home.mkdir(mode=0o700)
    name, content = {
        'legacy_json': ('case.json', b'{"legacy":"P02_OWNED_JSON","command":"inert"}'),
        'legacy_markdown': ('case.md', b'# P02_OWNED_MARKDOWN\n'),
        'ambient_credentials': ('ambient.txt', b'P02_OWNED_AMBIENT\n'),
    }[variant]
    fixture = home / name
    fixture.write_bytes(content)
    fixture.chmod(0o600)
    before = fixture.stat()
    env = {'HOME': str(home), 'XDG_CONFIG_HOME': str(home)}
    if variant == 'ambient_credentials':
        env['RECON_S43_OWNED_ENV_CANDIDATE_V1'] = str(fixture)
    base = _manifest()
    for key in ('schema_version', 'source_instance_id', 'operation_id', 'selected_receipt_id'):
        del base[key]
    script = inspect.getsource(_legacy_child) + f'\n_legacy_child({base!r})\n'
    package_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        child = subprocess.run(
            [sys.executable, '-I', '-S', '-B', '-', package_root, variant, name, str(parent),
             case, bundle, operation], input=script.encode('ascii'), pass_fds=(parent,),
            env=env, cwd=home, capture_output=True, timeout=5, check=False)
    finally:
        os.close(parent)
    after = fixture.stat()
    if (child.returncode or child.stderr or child.stdout != b'structural_consistency\nchecks_complete\n'
            or list(home.iterdir()) != [fixture] or fixture.read_bytes() != content
            or (before.st_ino, before.st_mode, before.st_ctime_ns) !=
               (after.st_ino, after.st_mode, after.st_ctime_ns)):
        pytest.fail('legacy separation check failed for ' + variant, pytrace=False)


def test_launch_manifest_requires_exact_known_preimage():
    record = _manifest()
    frame = linux.encode_launch_manifest(record)
    digest = hashlib.sha256(frame).hexdigest()
    assert linux.verify_launch_manifest(frame, digest) == record
    assert len(frame) <= contract.K07_BOOTSTRAP_MANIFEST_MAX_BYTES
    with pytest.raises(linux.PeerRefusal, match='^peer_refused$'):
        linux.verify_launch_manifest(frame, '0' * 64)
    with pytest.raises(linux.PeerRefusal):
        linux.verify_launch_manifest(b' ' + frame, hashlib.sha256(b' ' + frame).hexdigest())
    with pytest.raises(linux.PeerRefusal):
        linux.encode_launch_manifest(dict(record, source_input='secret'))


def test_driver_mints_closed_selection_and_reserves_unobserved_cutoff():
    base = _manifest()
    for field in ('schema_version', 'source_instance_id', 'operation_id',
                  'selected_receipt_id'):
        base.pop(field)
    frame, digest, selection = driver._mint_k07_plan_candidate(base)
    manifest = linux.verify_launch_manifest(frame, digest)
    assert selection['operation_id'] == manifest['operation_id']
    assert selection['source_instance_id'] == manifest['source_instance_id']
    assert selection['selected_receipt_id'] == manifest['selected_receipt_id']
    assert len({selection['archive_id'], selection['cutoff_reference_id'],
                selection['selected_receipt_id'], selection['operation_id']}) == 4
    assert b'RECON_S43_OWNED_ENV_CANDIDATE_V1' not in frame
    assert b'cutoff_reference_id' not in frame
    assert b'credential' not in frame
    with pytest.raises(driver.DriverRefusal):
        driver._mint_k07_plan_candidate(dict(base, source_input='real'))
    with pytest.raises(driver.DriverRefusal):
        driver.mint_k07_plan(base)


def test_closed_k07_packet_arms_and_selected_pair_binding():
    manifest = _manifest()
    preimage = linux.encode_launch_manifest(manifest)
    digest = hashlib.sha256(preimage).hexdigest()
    start = _start(manifest, digest)
    start_frame = codec.encode_k07_integrated_start(start)
    assert codec.decode_k07_integrated_start(start_frame) == start
    assert protocol.decode_integrated_k07_start(start_frame, manifest, digest) == start
    assert len(start_frame) <= 1198
    proposal = {
        'schema_version': 's43-channel-v1', 'channel_id': 'driver_supervisor',
        'sequence': MAX_SEQUENCE, 'kind': 'case_proposal',
        'operation_id': manifest['operation_id'],
        'payload': {
            'case_id': manifest['case_id'], 'fixture_id': 'restricted',
            'parent_id': 'S4-K07', 'review_view': 'graphical',
            'runtime_lock_sha256': manifest['runtime_lock_sha256'],
            'selected_receipt_id': manifest['selected_receipt_id'],
            'variant_id': manifest['variant_id'],
        },
    }
    assert codec.decode_k07_proposal(codec.encode_k07_proposal(proposal)) == proposal
    assert len(codec.encode_k07_proposal(proposal)) <= 483
    process_id = _id(14)
    process_hash = 'f' * 64
    proceed = {
        'schema_version': 's43-channel-v1',
        'channel_id': 'supervisor_fixture_source', 'sequence': 2,
        'kind': 'proceed', 'operation_id': manifest['operation_id'],
        'payload': {
            'selected_receipt_id': manifest['selected_receipt_id'],
            'process_receipt_id': process_id,
            'process_receipt_sha256': process_hash,
        },
    }
    frame = codec.encode_k07_proceed(proceed)
    assert protocol.decode_integrated_k07_proceed(frame, start) == proceed
    assert len(frame) <= 394
    retained = {
        'schema_version': 's43-channel-v1', 'channel_id': 'driver_supervisor',
        'sequence': MAX_SEQUENCE, 'kind': 'process_identity_retained',
        'operation_id': manifest['operation_id'],
        'payload': {
            'case_id': manifest['case_id'],
            'selected_receipt_id': manifest['selected_receipt_id'],
            'process_receipt_id': process_id,
            'process_receipt_sha256': process_hash,
        },
    }
    assert codec.decode_k07_process_retained(codec.encode_k07_process_retained(retained)) == retained
    assert len(codec.encode_k07_process_retained(retained)) <= 453
    with pytest.raises(codec.ResultCodecError):
        codec.encode_k07_integrated_start(dict(start, rights_count=0))
    changed = _start(manifest, digest)
    changed['payload']['source_input']['input_type'] = 'mode_request'
    changed['payload']['source_input']['value'] = 'real'
    with pytest.raises(protocol.ProtocolRefusal):
        protocol.decode_integrated_k07_start(
            codec.encode_k07_integrated_start(changed), manifest, digest)
    changed = dict(proceed, operation_id=_id(15))
    with pytest.raises(protocol.ProtocolRefusal):
        protocol.decode_integrated_k07_proceed(codec.encode_k07_proceed(changed), start)


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_kernel_credential_peer_and_rights_refusal():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        try:
            linux.arm_passcred(left)
        except linux.PeerRefusal:
            pytest.skip('kernel SO_PASSCRED is unavailable in this sandbox')
        with linux.pin_process(os.getpid()) as pinned:
            linux.send_packet_once(right, b'owned-synthetic')
            assert linux.recv_peer_packet(
                left, pinned, deadline_ns=time.monotonic_ns() + 1000000000,
                require_socket_peer=True) == b'owned-synthetic'
        with linux.pin_process(os.getppid()) as wrong:
            linux.send_packet_once(right, b'wrong-peer')
            with pytest.raises(linux.PeerRefusal):
                linux.recv_peer_packet(
                    left, wrong, deadline_ns=time.monotonic_ns() + 1000000000)
        with linux.pin_process(os.getpid()) as pinned:
            before_fds = len(os.listdir('/proc/self/fd'))
            right.sendmsg([b'unexpected-right'], [
                (socket.SOL_SOCKET, socket.SCM_RIGHTS,
                 struct.pack('16i', *([right.fileno()] * 16)))])
            with pytest.raises(linux.PeerRefusal):
                linux.recv_peer_packet(
                    left, pinned, deadline_ns=time.monotonic_ns() + 1000000000)
            assert len(os.listdir('/proc/self/fd')) == before_fds
            with pytest.raises(linux.PeerRefusal):
                linux.recv_peer_packet(
                    left, pinned, deadline_ns=time.monotonic_ns() - 1)
    finally:
        left.close()
        right.close()


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_owner_candidate_refuses_claimed_self_supervisor_before_selection(monkeypatch):
    # A caller's locally constructed process claim is no original child peer.
    monkeypatch.setattr(driver, '_fd_budget', lambda: None)
    manifest = _manifest()
    preimage = linux.encode_launch_manifest(manifest)
    digest = hashlib.sha256(preimage).hexdigest()
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with pytest.raises(driver.DriverRefusal):
                    driver._K07OwnerIngressCandidate(
                        dirfd, left, os.getpid(), preimage,
                        digest, _selection(manifest, digest))
                assert os.listdir(directory) == []
                with pytest.raises(driver.DriverRefusal):
                    driver.K07OwnerIngress(
                        dirfd, left, os.getpid(), preimage,
                        digest, _selection(manifest, digest))
                assert os.listdir(directory) == []
            finally:
                os.close(dirfd)
    finally:
        left.close()
        right.close()


def test_fd_budget_fails_closed_when_eight_slots_are_exceeded(monkeypatch):
    monkeypatch.setattr(driver.os, 'listdir', lambda _path: [str(n) for n in range(9)])
    with pytest.raises(driver.DriverRefusal):
        driver._fd_budget()


@_linux_only_portable
@pytest.mark.skipif(sys.platform != 'linux', reason='Linux SOCK_SEQPACKET required')
def test_full_seqpacket_queue_refuses_without_blocking_or_retry():
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        start = time.monotonic()
        for _ in range(4096):
            try:
                linux.send_packet_once(left, b'x' * 4096)
            except linux.PeerRefusal:
                break
        else:
            pytest.fail('bounded local queue did not fill')
        assert time.monotonic() - start < 2
    finally:
        left.close()
        right.close()


def _process_receipt(manifest):
    return {
        'schema_version': 's43-physical-receipt-v1',
        'clock_epoch_id': manifest['clock_epoch_id'],
        'graph_id': manifest['graph_id'],
        'issuer_instance_id': manifest['supervisor_instance_id'],
        'issuer_role': 'supervisor', 'kind': 'process_identity',
        'observed_monotonic_ns': 1,
        'observer_session_id': manifest['session_id'],
        'operation_id': manifest['operation_id'],
        'phase': 'ready', 'receipt_id': _id(14),
        'runtime_lock_sha256': manifest['runtime_lock_sha256'],
        'subject_owner_id': manifest['owner_id'],
        'payload': {
            'boot_id': _id(15), 'effective_capabilities': '0' * 16,
            'gid': os.getgid(), 'instance_id': manifest['source_instance_id'],
            'no_new_privileges': True, 'observer_pid_namespace_inode': 1,
            'parent_instance_id': manifest['supervisor_instance_id'],
            'pid_in_observer_namespace': 2,
            'pid_in_subject_namespace': 2,
            'pidfd_reference': _id(16), 'role': 'fixture_source',
            'runtime_image_sha256': 'e' * 64, 'start_ticks': 1,
            'subject_pid_namespace_inode': 1, 'task_count': 1,
            'uid': os.getuid(),
        },
    }


def _source_receipt(manifest):
    return {
        'schema_version': 's43-physical-receipt-v1',
        'clock_epoch_id': manifest['clock_epoch_id'],
        'graph_id': manifest['graph_id'],
        'issuer_instance_id': manifest['source_instance_id'],
        'issuer_role': 'fixture_source', 'kind': 'source_refusal_effects',
        'observed_monotonic_ns': 15,
        'observer_session_id': manifest['session_id'],
        'operation_id': manifest['operation_id'],
        'phase': 'ready', 'receipt_id': manifest['selected_receipt_id'],
        'runtime_lock_sha256': manifest['runtime_lock_sha256'],
        'subject_owner_id': manifest['owner_id'],
        'payload': {
            'actual_class': manifest['variant_id'], 'checked_ns': 12,
            'decision_ns': 13, 'fallback_attempted': False,
            'forbidden_open_attempted': False,
            'forbidden_read_attempted': False,
            'mode': 'selected_refusal', 'mode_change_attempted': False,
            'outcome': 'refused', 'start_ns': 10, 'terminal_ns': 15,
        },
    }


def _forward(manifest):
    receipt = _source_receipt(manifest)
    frame = codec.encode_source_refusal_effects_record(
        receipt, manifest['owner_id'], manifest['operation_id'],
        manifest['graph_id'], manifest['selected_receipt_id'])
    forward = {
        'schema_version': 's43-k07-forward-v1',
        'case_id': manifest['case_id'],
        'source_channel_id': 'fixture_source_supervisor',
        'source_message_sequence': 2,
        'source_process_receipt_id': _id(14),
        'source_instance_id': manifest['source_instance_id'],
        'supervisor_instance_id': manifest['supervisor_instance_id'],
        'source_start_sequence': 1,
        'selected_receipt_id': manifest['selected_receipt_id'],
        'original_receipt_sha256': hashlib.sha256(frame).hexdigest(),
    }
    forward.update({'receipt_' + key: value for key, value in receipt.items()})
    return forward


def _exercise_direct_child_owner(fail_ack=False, wrong_parent=False):
    """Offline peer/owner simulation; this is not original native source proof."""
    manifest = _manifest()
    preimage = linux.encode_launch_manifest(manifest)
    digest = hashlib.sha256(preimage).hexdigest()
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        linux.arm_passcred(left)
    except linux.PeerRefusal:
        left.close()
        right.close()
        return 77
    with tempfile.TemporaryDirectory() as directory:
        os.chmod(directory, 0o700)
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        child = os.fork()
        if child == 0:
            try:
                left.close()
                os.close(dirfd)
                process = _process_receipt(manifest)
                if wrong_parent:
                    process['payload']['parent_instance_id'] = _id(99)
                process_wire = codec.encode_k07_process_transport({
                    'schema_version': 's43-channel-v1',
                    'channel_id': 'supervisor_driver', 'sequence': 1,
                    'kind': 'public_evidence_record',
                    'operation_id': manifest['operation_id'],
                    'payload': {
                        'case_id': manifest['case_id'],
                        'member': 'physical.jsonl', 'ordinal': 1,
                        'record_kind': 'process_identity', 'record': process,
                    },
                })
                linux.send_packet_once(right, process_wire)
                ack_frame = right.recv(4096)
                if not ack_frame and (fail_ack or wrong_parent):
                    right.close()
                    os._exit(0)
                ack = codec.decode_k07_process_retained(ack_frame)
                assert ack['payload']['process_receipt_id'] == process['receipt_id']
                selected = codec.encode_k07_archive_forward_wire({
                    'schema_version': 's43-channel-v1',
                    'channel_id': 'supervisor_driver', 'sequence': 2,
                    'kind': 'public_evidence_record',
                    'operation_id': manifest['operation_id'],
                    'payload': _forward(manifest),
                })
                linux.send_packet_once(right, selected)
                right.close()
                os._exit(0)
            except BaseException:
                os._exit(1)
        right.close()
        try:
            owner = driver._K07OwnerIngressCandidate(
                dirfd, left, child, preimage, digest, _selection(manifest, digest))
            assert owner.ingress_ack is None
            assert owner.state == 'selected'
            assert set(os.listdir(directory)) == {'physical.jsonl', 'selection.json'}
            if wrong_parent:
                try:
                    owner.retain_process_and_ack()
                    raise AssertionError('wrong parent identity accepted')
                except driver.DriverRefusal:
                    pass
                assert owner.state == 'unavailable'
                assert owner.ingress_ack is None
                physical_fd = os.open('physical.jsonl', os.O_RDONLY, dir_fd=dirfd)
                try:
                    assert os.read(physical_fd, 1) == b''
                finally:
                    os.close(physical_fd)
                owner.close()
                return 0
            if fail_ack:
                original_send = linux.send_packet_once
                def uncertain_send(_sock, _frame):
                    raise linux.PeerRefusal()
                linux.send_packet_once = uncertain_send
                try:
                    try:
                        owner.retain_process_and_ack()
                        raise AssertionError('uncertain ACK permitted')
                    except driver.DriverRefusal:
                        pass
                finally:
                    linux.send_packet_once = original_send
                assert owner.state == 'unavailable'
                assert owner.ingress_ack is None
                assert set(os.listdir(directory)) == {'physical.jsonl', 'selection.json'}
                try:
                    owner.retain_selected_ingress()
                    raise AssertionError('selected ingress after uncertain ACK')
                except driver.DriverRefusal:
                    pass
                owner.close()
                return 0
            owner.retain_process_and_ack()
            assert owner.state == 'process_retained'
            assert owner.ingress_ack is None
            try:
                owner.retain_process_and_ack()
                raise AssertionError('duplicate process acknowledgement allowed')
            except driver.DriverRefusal:
                pass
            ack = owner.retain_selected_ingress()
            assert ack.revision == 1
            assert owner.state == 'ingressed'
            assert set(os.listdir(directory)) == {
                'physical.jsonl', 'selection.json', 'ingress.json'}
            assert 'final.json' not in os.listdir(directory)
            lines = os.open('physical.jsonl', os.O_RDONLY, dir_fd=dirfd)
            try:
                physical = os.read(lines, 4096)
            finally:
                os.close(lines)
            assert physical.count(b'\n') == 2
            assert _id(13).encode() not in physical
            owner.close()
        finally:
            os.close(dirfd)
            left.close()
            _, status = os.waitpid(child, 0)
            assert status == 0
    return 0


def _exercise_append_close():
    """Real FD budget, one inert file and no ingress or transport."""
    real_open, real_close, real_sync = os.open, os.close, os.fsync
    for fail in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            owner = real_open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            appended = reused = None
            synced = False
            opened = []

            def track_open(name, flags, *args, **kwargs):
                nonlocal appended
                assert reused is None, 'readback after failed append close'
                assert name == 'physical.jsonl' and kwargs['dir_fd'] == owner
                fd = real_open(name, flags, *args, **kwargs)
                if flags & os.O_APPEND:
                    assert appended is None
                    appended = fd
                    opened.append('append')
                elif not flags & os.O_PATH:
                    opened.append('read')
                return fd

            def sync(fd):
                nonlocal synced
                assert fd == appended
                real_sync(fd)
                synced = True

            def close(fd):
                nonlocal reused
                assert fd != owner and fd != reused
                real_close(fd)
                if fail and fd == appended:
                    assert synced
                    reused = os.dup(owner)
                    assert reused == fd
                    raise OSError('synthetic append close fault')

            try:
                filename = os.path.join(directory, 'physical.jsonl')
                with open(filename, 'xb') as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(b'prefix\n')
                with pytest.MonkeyPatch.context() as patch:
                    patch.setattr(os, 'open', track_open)
                    patch.setattr(os, 'fsync', sync)
                    patch.setattr(os, 'close', close)
                    if fail:
                        with pytest.raises(driver.DriverRefusal) as caught:
                            driver._append_original(owner, b'inert', b'prefix\n')
                        assert caught.value.args == ('driver_refused',)
                        assert caught.value.__suppress_context__
                    else:
                        driver._append_original(owner, b'inert', b'prefix\n')
                assert synced and opened == (['read', 'append'] if fail else ['read', 'append', 'read'])
                assert os.path.samestat(os.fstat(owner), os.stat(directory))
                if fail:
                    assert reused is not None and os.path.samestat(os.fstat(reused), os.fstat(owner))
                with open(filename, 'rb') as stream:
                    assert stream.read() == b'prefix\ninert\n'
            finally:
                if reused is not None:
                    real_close(reused)
                real_close(owner)


@_linux_only_portable
def test_private_append_close_failure_stops_before_readback():
    result = subprocess.run([
        sys.executable, '-B', '-c',
        "import runpy; runpy.run_path('tests/test_secure_synthetic_custody_runtime.py')['_exercise_append_close']()",
    ], check=False, capture_output=True, timeout=6)
    assert result.returncode == 0 and result.stdout == result.stderr == b''


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_private_candidate_retains_structural_rev1_without_native_credit():
    result = subprocess.run([
        sys.executable, '-c',
        "import runpy,sys;sys.exit(runpy.run_path('tests/test_secure_synthetic_custody_runtime.py')['_exercise_direct_child_owner']())",
    ], check=False, capture_output=True, text=True)
    if result.returncode == 77:
        pytest.skip('kernel SO_PASSCRED is unavailable in this sandbox')
    assert result.returncode == 0, result.stderr


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_private_candidate_uncertain_ack_leaves_failed_prefix_without_rev1():
    result = subprocess.run([
        sys.executable, '-c',
        "import runpy,sys;sys.exit(runpy.run_path('tests/test_secure_synthetic_custody_runtime.py')['_exercise_direct_child_owner'](True))",
    ], check=False, capture_output=True, text=True)
    if result.returncode == 77:
        pytest.skip('kernel SO_PASSCRED is unavailable in this sandbox')
    assert result.returncode == 0, result.stderr


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_private_candidate_refuses_wrong_original_process_parent():
    result = subprocess.run([
        sys.executable, '-c',
        "import runpy,sys;sys.exit(runpy.run_path('tests/test_secure_synthetic_custody_runtime.py')['_exercise_direct_child_owner'](False,True))",
    ], check=False, capture_output=True, text=True)
    if result.returncode == 77:
        pytest.skip('kernel SO_PASSCRED is unavailable in this sandbox')
    assert result.returncode == 0, result.stderr


def _exercise_source_barrier():
    """Offline start binding; fabricated READY fields cannot cross the hold."""
    manifest = _manifest()
    preimage = linux.encode_launch_manifest(manifest)
    digest = hashlib.sha256(preimage).hexdigest()
    parent_sock, source_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        linux.arm_passcred(source_sock)
    except linux.PeerRefusal:
        parent_sock.close()
        source_sock.close()
        return 77
    child = os.fork()
    if child == 0:
        try:
            parent_sock.close()
            # The test pins its real parent; native requires private PID 1.
            linux.pin_parent_supervisor = lambda: linux.pin_process(os.getppid())
            try:
                linux.K07SourceBarrier(source_sock, preimage)
                os._exit(4)
            except linux.PeerRefusal:
                pass
            barrier = linux._K07SourceBarrierCandidate(source_sock, preimage)
            barrier.receive_start()
            for action in (barrier.send_ready, barrier.receive_proceed,
                           barrier.send_selected_decision):
                try:
                    action()
                    os._exit(2)
                except protocol.ProtocolRefusal:
                    pass
            assert barrier.state == 'started'
            barrier.close()
            source_sock.close()
            os._exit(0)
        except BaseException:
            os._exit(1)
    source_sock.close()
    try:
        linux.send_packet_once(parent_sock, codec.encode_k07_integrated_start(
            _start(manifest, digest)))
    finally:
        parent_sock.close()
        _, status = os.waitpid(child, 0)
        assert status == 0
    return 0


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'pidfd_open'), reason='Linux pidfd required')
def test_offline_source_start_cannot_emit_ready_without_original_producer():
    result = subprocess.run([
        sys.executable, '-c',
        "import runpy,sys;sys.exit(runpy.run_path('tests/test_secure_synthetic_custody_runtime.py')['_exercise_source_barrier']())",
    ], check=False, capture_output=True, text=True)
    if result.returncode == 77:
        pytest.skip('kernel SO_PASSCRED is unavailable in this sandbox')
    assert result.returncode == 0, result.stderr
