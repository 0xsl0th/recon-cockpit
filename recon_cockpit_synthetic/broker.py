"""Broker-private synthetic ROE management ingress.

The authenticated start can bootstrap or revoke a policy in the owned store.
This module has no lease, credential release, network, or native launch path.
"""

import datetime
import hashlib
import os
import select
import socket
import struct
import time

from recon_cockpit_synthetic import codec, contract, linux


_START_FIELDS = frozenset((
    'bootstrap_manifest_sha256', 'case_id', 'clock_epoch_id',
    'fd_layout_sha256', 'graph_id', 'mount_policy_sha256', 'owner_id',
    'role', 'role_instance_id', 'runtime_lock_sha256',
    'session_deadline_ns', 'session_id', 'syscall_policy_sha256',
))
_RESOURCE_FIELDS = frozenset((
    'runtime_lock_sha256', 'fd_layout_sha256',
    'mount_policy_sha256', 'syscall_policy_sha256',
))
_MATCH_FIELDS = (
    'case_id', 'graph_id', 'owner_id', 'session_id', 'clock_epoch_id',
    'runtime_lock_sha256', 'fd_layout_sha256', 'mount_policy_sha256',
    'syscall_policy_sha256', 'session_deadline_ns',
)
_MINT = object()


class BrokerStartRefused(ValueError):
    """Fixed refusal for a missing, altered, or unauthenticated start."""

    def __init__(self):
        super().__init__('broker_start_refused')


def _start_payload(frame):
    try:
        envelope = codec._parse_k07_frame(frame, 4096, 2)
        codec._event_closed(envelope, contract.K07_START_ENVELOPE_FIELDS)
        if (envelope['schema_version'] != 's43-channel-v1'
                or envelope['channel_id'] != 'supervisor_broker'
                or envelope['kind'] != 'start'
                or type(envelope['sequence']) is not int
                or envelope['sequence'] != 1
                or envelope['operation_id'] is not None):
            raise BrokerStartRefused()
        payload = envelope['payload']
        if type(payload) is not dict or frozenset(payload) != _START_FIELDS:
            raise BrokerStartRefused()
        if payload['role'] != 'broker':
            raise BrokerStartRefused()
        for field in ('case_id', 'clock_epoch_id', 'graph_id', 'owner_id',
                      'role_instance_id', 'session_id'):
            codec._event_scalar(payload[field], 'uuid4')
        for field in _RESOURCE_FIELDS | {'bootstrap_manifest_sha256'}:
            codec._event_scalar(payload[field], 'sha256')
        codec._event_scalar(payload['session_deadline_ns'], 'monotonic_ns')
        if codec._canonical(envelope) != frame:
            raise BrokerStartRefused()
        return payload
    except (codec.ResultCodecError, TypeError, KeyError, ValueError):
        raise BrokerStartRefused() from None


def _resource_preimages(preimages, manifest):
    # These bytes must come from the broker's locally pinned launch resources.
    # This offline slice verifies their canonical form and exact digests. Native
    # allocation/provenance of the underlying files remains a separate gate.
    if type(preimages) is not dict or frozenset(preimages) != _RESOURCE_FIELDS:
        raise BrokerStartRefused()
    for field in _RESOURCE_FIELDS:
        frame = preimages[field]
        try:
            value = codec._parse_k07_frame(frame, 65536, 8)
            if type(value) is not dict or not value:
                raise BrokerStartRefused()
            if (codec._canonical(value) != frame or
                    hashlib.sha256(frame).hexdigest() != manifest[field]):
                raise BrokerStartRefused()
        except (codec.ResultCodecError, TypeError, ValueError):
            raise BrokerStartRefused() from None


class _OwnerBinding:
    __slots__ = (
        'owner_id', 'session_id', 'broker_id', 'engagement_id',
        'clock_epoch_id', 'manifest_sha256', 'runtime_lock_sha256',
        'session_deadline_ns',
        '_pid', '_peer', '_socket', '_alive', '_last_mono', '_last_utc',
    )

    def __init__(self, mint, manifest, digest, peer, sock):
        if mint is not _MINT:
            raise BrokerStartRefused()
        self.owner_id = manifest['owner_id']
        self.session_id = manifest['session_id']
        self.broker_id = manifest['broker_instance_id']
        self.engagement_id = manifest['engagement_id']
        self.clock_epoch_id = manifest['clock_epoch_id']
        self.manifest_sha256 = digest
        self.runtime_lock_sha256 = manifest['runtime_lock_sha256']
        self.session_deadline_ns = manifest['session_deadline_ns']
        self._pid = os.getpid()
        self._peer = peer
        self._socket = sock
        self._alive = True
        self._last_mono = 0
        self._last_utc = None

    def __reduce__(self):
        raise BrokerStartRefused()

    def invalidate(self):
        self._alive = False

    def check(self):
        if (not self._alive or os.getpid() != self._pid
                or os.getppid() != self._peer.pid
                or self._socket.fileno() != 3
                or time.monotonic_ns() >= self.session_deadline_ns):
            self.invalidate()
            raise BrokerStartRefused()
        try:
            linux.check_process(self._peer)
            raw = self._socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack('3i', raw) != (
                    self._peer.pid, self._peer.uid, self._peer.gid):
                raise BrokerStartRefused()
            poller = select.poll()
            poller.register(self._socket.fileno(), select.POLLHUP | select.POLLERR)
            if poller.poll(0):
                raise BrokerStartRefused()
        except (OSError, linux.PeerRefusal, BrokerStartRefused):
            self.invalidate()
            raise BrokerStartRefused() from None

    def recorded_utc(self):
        self.check()
        before = time.monotonic_ns()
        observed = datetime.datetime.now(datetime.timezone.utc)
        after = time.monotonic_ns()
        if (not self._last_mono <= before <= after < self.session_deadline_ns
                or after - before > 50_000_000
                or (self._last_utc is not None and observed < self._last_utc)):
            self.invalidate()
            raise BrokerStartRefused()
        self._last_mono = after
        self._last_utc = observed
        return observed.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _offline_verify_authenticated_start(sock, launch_manifest_frame,
                                        resource_preimages):
    """Owned synthetic test seam. It never mints an owner or opens a store."""
    peer = None
    try:
        if type(sock) is not socket.socket or sock.fileno() != 3:
            raise BrokerStartRefused()
        # The pre-READY argv is not yet authenticated, but its own bounded
        # deadline may safely limit how long we wait for the trusted start.
        preimage_digest = hashlib.sha256(launch_manifest_frame).hexdigest()
        pending_manifest = linux.verify_launch_manifest(
            launch_manifest_frame, preimage_digest)
        remaining = pending_manifest['session_deadline_ns'] - time.monotonic_ns()
        if not 0 < remaining <= 30_000_000_000:
            raise BrokerStartRefused()
        peer = linux.pin_parent_supervisor()
        linux.arm_passcred(sock)
        start = _start_payload(linux.recv_peer_packet(
            sock, peer, deadline_ns=pending_manifest['session_deadline_ns'],
            require_socket_peer=True))
        manifest = linux.verify_launch_manifest(
            launch_manifest_frame, start['bootstrap_manifest_sha256'])
        if (any(start[field] != manifest[field] for field in _MATCH_FIELDS)
                or start['role_instance_id'] != manifest['broker_instance_id']):
            raise BrokerStartRefused()
        _resource_preimages(resource_preimages, manifest)
        remaining = manifest['session_deadline_ns'] - time.monotonic_ns()
        if not 0 < remaining <= 30_000_000_000:
            raise BrokerStartRefused()
        linux.check_process(peer)
        return manifest
    except (OSError, TypeError, ValueError, linux.PeerRefusal):
        raise BrokerStartRefused() from None
    finally:
        if peer is not None:
            peer.close()


def _open_authenticated_broker(_sock, _launch_manifest_frame,
                               _authority_directory):
    """Production context mint is held until a measured local lock exists."""
    raise BrokerStartRefused()


def broker_main(launch_manifest_frame, authority_directory):
    """Native role entry remains locked until local resource pins are measured.

    The execution lock is null and no production owner of exact runtime, FD,
    mount and syscall preimages exists yet. A caller cannot supply those bytes
    to mint an owner binding. The offline test seam verifies a synthetic peer
    start but cannot open the writer or establish launch authority.
    """
    raise BrokerStartRefused()
