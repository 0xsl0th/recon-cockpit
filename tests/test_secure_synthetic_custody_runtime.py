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
