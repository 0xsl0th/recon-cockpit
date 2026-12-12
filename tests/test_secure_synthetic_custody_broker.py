"""Offline broker management tests; these do not establish native launch."""

import hashlib
import json
import os
import select
import socket
import subprocess
import sys
import time
import traceback
import uuid
from pathlib import Path

import pytest

from recon_cockpit_synthetic import broker, contract, linux


def _linux_only_portable(test):
    if sys.platform != 'linux':
        return pytest.mark.integration(test)
    return test


def _id():
    return str(uuid.uuid4())


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(',', ':')).encode('ascii')


def _start_material():
    resources = {
        field: _canonical({'owned_resource': field})
        for field in broker._RESOURCE_FIELDS
    }
    manifest = {
        'schema_version': 's43-bootstrap-manifest-v1',
        'variant_id': contract.K07_SOURCE_INPUT_PAIRS[0][0],
        'session_deadline_ns': time.monotonic_ns() + 10_000_000_000,
    }
    for field in ('case_id', 'graph_id', 'owner_id', 'session_id',
                  'clock_epoch_id', 'engagement_id', 'supervisor_instance_id',
                  'broker_instance_id', 'source_instance_id', 'operation_id',
                  'selected_receipt_id'):
        manifest[field] = _id()
    for field, frame in resources.items():
        manifest[field] = hashlib.sha256(frame).hexdigest()
    frame = linux.encode_launch_manifest(manifest)
    payload = {key: manifest[key] for key in broker._MATCH_FIELDS}
    payload.update(
        bootstrap_manifest_sha256=hashlib.sha256(frame).hexdigest(),
        role='broker', role_instance_id=manifest['broker_instance_id'])
    start = _canonical({
        'schema_version': 's43-channel-v1', 'channel_id': 'supervisor_broker',
        'sequence': 1, 'kind': 'start', 'operation_id': None,
        'payload': payload,
    })
    return manifest, frame, resources, start


def test_closed_start_and_all_resource_preimages_are_required():
    manifest, frame, resources, start = _start_material()
    assert broker._start_payload(start)['owner_id'] == manifest['owner_id']
    assert linux.verify_launch_manifest(
        frame, hashlib.sha256(frame).hexdigest()) == manifest
    broker._resource_preimages(resources, manifest)
    with pytest.raises(broker.BrokerStartRefused):
        broker._start_payload(start.replace(b'"sequence":1', b'"sequence":2'))
    with pytest.raises(broker.BrokerStartRefused):
        broker._resource_preimages({k: v for k, v in resources.items()
                                    if k != 'fd_layout_sha256'}, manifest)
    altered = dict(resources, fd_layout_sha256=b'{"owned_resource":"other"}')
    with pytest.raises(broker.BrokerStartRefused):
        broker._resource_preimages(altered, manifest)


def test_production_broker_start_stays_locked_without_local_execution_lock(tmp_path):
    _manifest, frame, _resources, _start = _start_material()
    with pytest.raises(broker.BrokerStartRefused):
        broker.broker_main(frame, tmp_path)
    with pytest.raises(broker.BrokerStartRefused):
        broker._open_authenticated_broker(None, frame, tmp_path)


def _offline_direct_parent_case():
    """Child keeps the kernel peer check; only PID-1 namespace precondition is
    replaced because this offline test does not create a private namespace.
    """
    manifest, frame, resources, start = _start_material()
    # In a fresh subprocess the first socket has fd3. Keep that original
    # socket object; this sandbox disallows reconstructing one from an fd.
    child_sock, parent_sock = socket.socketpair(
        socket.AF_UNIX, socket.SOCK_SEQPACKET)
    assert child_sock.fileno() == 3
    read_fd, write_fd = os.pipe()
    child_pid = os.fork()
    if child_pid == 0:
        try:
            os.close(read_fd)
            parent_sock.close()
            linux.pin_parent_supervisor = lambda: linux.pin_process(os.getppid())
            original_arm = linux.arm_passcred

            def arm_and_ready(sock):
                original_arm(sock)
                os.write(write_fd, b'R')

            linux.arm_passcred = arm_and_ready
            observed = broker._offline_verify_authenticated_start(
                child_sock, frame, resources)
            assert observed == manifest
            child_sock.close()
            os.write(write_fd, b'K')
            os._exit(0)
        except BaseException:
            os.write(write_fd, ('E' + traceback.format_exc()).encode('ascii')[:4096])
            os._exit(1)
    os.close(write_fd)
    child_sock.close()
    try:
        assert select.select([read_fd], [], [], 5)[0]
        ready = os.read(read_fd, 512)
        assert ready == b'R', ready
        linux.send_packet_once(parent_sock, start)
        assert select.select([read_fd], [], [], 5)[0]
        result = os.read(read_fd, 512)
        assert result == b'K', result
    finally:
        parent_sock.close()
        os.close(read_fd)
        _, status = os.waitpid(child_pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


@_linux_only_portable
@pytest.mark.skipif(not hasattr(os, 'fork') or not hasattr(os, 'pidfd_open'),
                    reason='Linux fork and pidfd required')
def test_direct_parent_authenticated_synthetic_start_only():
    probe, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        try:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        except PermissionError:
            pytest.skip('sandbox denies SO_PASSCRED; native peer test unavailable')
    finally:
        probe.close()
        peer.close()
    script = (
        "import runpy,sys; runpy.run_path('tests/test_secure_synthetic_custody_broker.py')"
        "['_offline_direct_parent_case']()"
    )
    completed = subprocess.run(
        [sys.executable, '-c', script],
        cwd=Path(__file__).resolve().parents[1], capture_output=True,
        text=True, timeout=15, check=False)
    assert completed.returncode == 0, completed.stderr
