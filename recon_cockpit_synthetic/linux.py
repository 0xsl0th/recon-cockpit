"""Linux-only, fail-closed primitives for the reviewed synthetic runtime.

These helpers bind kernel peers and exact launch bytes. They do not launch a
native case, establish isolation, or authorize a credential or network effect.
"""

import hashlib
import os
import select
import socket
import struct
import time

from recon_cockpit_synthetic import codec, contract, protocol, source


class PeerRefusal(ValueError):
    """Fixed peer/launch refusal without disclosing an offered packet."""

    def __init__(self):
        super().__init__('peer_refused')


class PinnedProcess:
    """An owned pidfd plus the kernel identity observed when it was opened."""

    __slots__ = ('pid', 'pidfd', 'start_ticks', 'parent_pid', 'uid', 'gid', 'namespaces',
                 '_closed')

    def __init__(self, pid, pidfd, start_ticks, parent_pid, uid, gid, namespaces):
        self.pid = pid
        self.pidfd = pidfd
        self.start_ticks = start_ticks
        self.parent_pid = parent_pid
        self.uid = uid
        self.gid = gid
        self.namespaces = namespaces
        self._closed = False

    def close(self):
        if not self._closed:
            self._closed = True
            os.close(self.pidfd)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def _kernel_identity(pid):
    if type(pid) is not int or pid < 1:
        raise PeerRefusal()
    try:
        with open(f'/proc/{pid}/stat', 'rb') as stream:
            stat_line = stream.read(4096)
        tail = stat_line.rsplit(b') ', 1)[1].split()
        start_ticks = int(tail[19])
        parent_pid = int(tail[1])
        with open(f'/proc/{pid}/status', 'rb') as stream:
            status = stream.read(16384).splitlines()
        uid_line = next(line for line in status if line.startswith(b'Uid:'))
        gid_line = next(line for line in status if line.startswith(b'Gid:'))
        uid = int(uid_line.split()[1])
        gid = int(gid_line.split()[1])
        namespaces = tuple(os.stat(f'/proc/{pid}/ns/{kind}').st_ino
                           for kind in ('pid', 'mnt', 'net', 'user'))
    except (OSError, ValueError, IndexError, StopIteration):
        raise PeerRefusal() from None
    if (start_ticks < 1 or parent_pid < 0 or uid < 0 or gid < 0
            or any(item < 1 for item in namespaces)):
        raise PeerRefusal()
    return start_ticks, parent_pid, uid, gid, namespaces


def pin_process(pid: int) -> PinnedProcess:
    """Pin one live process; caller owns and must close the returned pidfd."""
    if type(pid) is not int or pid < 1 or not hasattr(os, 'pidfd_open'):
        raise PeerRefusal()
    try:
        pidfd = os.pidfd_open(pid, 0)
    except OSError:
        raise PeerRefusal() from None
    try:
        identity = _kernel_identity(pid)
        pinned = PinnedProcess(pid, pidfd, *identity)
        check_process(pinned)
        return pinned
    except PeerRefusal:
        os.close(pidfd)
        raise


def pin_parent_supervisor() -> PinnedProcess:
    """Source/broker view of the direct PID-1 parent in the launch PID ns.

    The separate launcher must prove that the namespace itself is private.
    """
    if os.getppid() != 1:
        raise PeerRefusal()
    return pin_process(1)


def check_process(pinned: PinnedProcess) -> None:
    if type(pinned) is not PinnedProcess or pinned._closed:
        raise PeerRefusal()
    try:
        poller = select.poll()
        poller.register(pinned.pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        if poller.poll(0):
            raise PeerRefusal()
        if _kernel_identity(pinned.pid) != (
                pinned.start_ticks, pinned.parent_pid, pinned.uid, pinned.gid,
                pinned.namespaces):
            raise PeerRefusal()
    except OSError:
        raise PeerRefusal() from None


def arm_passcred(sock: socket.socket) -> None:
    if type(sock) is not socket.socket or sock.family != socket.AF_UNIX:
        raise PeerRefusal()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    except OSError:
        raise PeerRefusal() from None


def _close_received_rights(ancillary):
    """Never leave an unexpected transferred descriptor installed."""
    width = struct.calcsize('i')
    for level, kind, data in ancillary:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            for offset in range(0, len(data) - len(data) % width, width):
                fd = struct.unpack('i', data[offset:offset + width])[0]
                try:
                    os.close(fd)
                except OSError:
                    pass


def recv_peer_packet(sock: socket.socket, pinned: PinnedProcess,
                     max_bytes: int = 4096, *, deadline_ns: int,
                     require_socket_peer=False) -> bytes:
    """Consume one seqpacket from one live peer with exactly one ucred.

    SO_PASSCRED must have been armed before the peer could send. Source/broker
    use require_socket_peer=True for their parent-created endpoint. Supervisor
    receives a child on a socketpair it created itself, so it uses the ucred
    plus pidfd and does not mistake SO_PEERCRED's creator for the child.
    """
    if (type(sock) is not socket.socket or sock.family != socket.AF_UNIX
            or (sock.type & 0xf) != socket.SOCK_SEQPACKET
            or type(max_bytes) is not int or not 0 < max_bytes <= 4096
            or type(deadline_ns) is not int
            or not 0 < deadline_ns <= 9223372036854775807
            or type(require_socket_peer) is not bool
            or not hasattr(socket, 'MSG_CMSG_CLOEXEC')):
        raise PeerRefusal()
    check_process(pinned)
    try:
        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) != 1:
            raise PeerRefusal()
        if require_socket_peer:
            raw_peer = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            peer_pid, peer_uid, peer_gid = struct.unpack('3i', raw_peer)
            if (peer_pid, peer_uid, peer_gid) != (pinned.pid, pinned.uid, pinned.gid):
                raise PeerRefusal()
        poller = select.poll()
        poller.register(sock.fileno(), select.POLLIN | select.POLLERR | select.POLLHUP)
        poller.register(pinned.pidfd, select.POLLIN | select.POLLERR | select.POLLHUP)
        while True:
            remaining_ns = deadline_ns - time.monotonic_ns()
            if remaining_ns <= 0:
                raise PeerRefusal()
            timeout_ms = min(1000, max(1, (remaining_ns + 999999) // 1000000))
            ready = poller.poll(timeout_ms)
            if any(fd == pinned.pidfd for fd, _events in ready):
                raise PeerRefusal()
            if any(fd == sock.fileno() and events & select.POLLIN
                   for fd, events in ready):
                break
            if any(fd == sock.fileno() and events & (select.POLLERR | select.POLLHUP)
                   for fd, events in ready):
                raise PeerRefusal()
        if time.monotonic_ns() >= deadline_ns:
            raise PeerRefusal()
        # A kernel ucred needs 12 data bytes. This bounds an unexpected rights
        # delivery to at most four transient FDs before rejection/close.
        frame, ancillary, flags, _address = sock.recvmsg(
            max_bytes + 1, socket.CMSG_SPACE(struct.calcsize('3i')),
            socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC)
    except OSError:
        raise PeerRefusal() from None
    if any(level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS
           for level, kind, _data in ancillary):
        _close_received_rights(ancillary)
        raise PeerRefusal()
    if (not frame or len(frame) > max_bytes
            or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or len(ancillary) != 1):
        raise PeerRefusal()
    level, kind, data = ancillary[0]
    if (level != socket.SOL_SOCKET or kind != socket.SCM_CREDENTIALS
            or len(data) != struct.calcsize('3i')):
        raise PeerRefusal()
    pid, uid, gid = struct.unpack('3i', data)
    if (pid, uid, gid) != (pinned.pid, pinned.uid, pinned.gid):
        raise PeerRefusal()
    check_process(pinned)
    if time.monotonic_ns() >= deadline_ns:
        raise PeerRefusal()
    return frame


def send_packet_once(sock: socket.socket, frame: bytes) -> None:
    """Single nonblocking zero-rights send; queue pressure is terminal."""
    if (type(sock) is not socket.socket or (sock.type & 0xf) != socket.SOCK_SEQPACKET
            or type(frame) is not bytes or not 0 < len(frame) <= 4096
            or not hasattr(socket, 'MSG_NOSIGNAL')):
        raise PeerRefusal()
    try:
        sent = sock.sendmsg([frame], [], socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
    except OSError:
        raise PeerRefusal() from None
    if sent != len(frame):
        raise PeerRefusal()


def _validate_launch_fields(value: dict, *, before_selection: bool) -> None:
    """Check the closed scalar grammar before copying or encoding caller input."""
    generated = ('schema_version', 'source_instance_id', 'operation_id', 'selected_receipt_id')
    fields = contract.K07_BOOTSTRAP_MANIFEST_FIELDS
    if before_selection:
        fields = tuple(field for field in fields if field not in generated)
    codec._event_closed(value, fields)
    for field in fields:
        item = value[field]
        if field == 'schema_version':
            if type(item) is not str or item != 's43-bootstrap-manifest-v1':
                raise codec.ResultCodecError('invalid_value')
        elif field == 'variant_id':
            if (type(item) is not str or len(item) > 32
                    or item not in tuple(row[0] for row in contract.K07_SOURCE_INPUT_PAIRS)):
                raise codec.ResultCodecError('invalid_value')
        elif field in ('runtime_lock_sha256', 'fd_layout_sha256',
                       'mount_policy_sha256', 'syscall_policy_sha256'):
            codec._event_scalar(item, 'sha256')
        elif field == 'session_deadline_ns':
            codec._event_scalar(item, 'monotonic_ns')
        else:
            codec._event_scalar(item, 'uuid4')


def verify_launch_manifest(frame: bytes, expected_sha256: str) -> dict:
    """Verify exact canonical preimage against an independently pinned digest.

    This does not resolve runtime/FD/mount/syscall resource preimages. Callers
    must separately verify all four pinned resource bytes before context mint.
    """
    try:
        codec._event_scalar(expected_sha256, 'sha256')
        value = codec._parse_k07_frame(
            frame, contract.K07_BOOTSTRAP_MANIFEST_MAX_BYTES, 2)
        _validate_launch_fields(value, before_selection=False)
        if (codec._canonical(value) != frame
                or hashlib.sha256(frame).hexdigest() != expected_sha256):
            raise codec.ResultCodecError('invalid_encoding')
    except (codec.ResultCodecError, TypeError, KeyError):
        raise PeerRefusal() from None
    return value


def encode_launch_manifest(record: dict) -> bytes:
    """Canonical driver preimage, validated without an external digest."""
    try:
        _validate_launch_fields(record, before_selection=False)
        frame = codec._canonical(record)
    except (codec.ResultCodecError, TypeError, ValueError):
        raise PeerRefusal() from None
    verify_launch_manifest(frame, hashlib.sha256(frame).hexdigest())
    return frame


class K07SourceBarrier:
    """Public source runtime is locked until reviewed launch and READY proof."""

    def __init__(self, *_args, **_kwargs):
        raise PeerRefusal()


class _K07SourceBarrierCandidate:
    """Authenticated K07 source start with a locked READY boundary.

    This process role has no launcher or confinement producer. Its caller must
    implement original confinement receipt and descriptor-set producers before
    READY can be enabled. No offline packet or caller string can unlock it.
    """

    def __init__(self, sock: socket.socket, manifest_frame: bytes):
        self.state = 'unavailable'
        self._parent = None
        try:
            self._manifest_sha256 = hashlib.sha256(manifest_frame).hexdigest()
            self._manifest = verify_launch_manifest(
                manifest_frame, self._manifest_sha256)
            self._parent = pin_parent_supervisor()
            arm_passcred(sock)
            self._sock = sock
            self.state = 'await_start'
        except (TypeError, PeerRefusal):
            if self._parent is not None:
                self._parent.close()
            raise protocol.ProtocolRefusal() from None

    def close(self):
        if self._parent is not None:
            self._parent.close()
            self._parent = None
        if self.state != 'sent':
            self.state = 'unavailable'

    def receive_start(self) -> dict:
        if self.state != 'await_start':
            raise protocol.ProtocolRefusal()
        self.state = 'unavailable'
        try:
            frame = recv_peer_packet(
                self._sock, self._parent,
                deadline_ns=self._manifest['session_deadline_ns'],
                require_socket_peer=True)
            self._start = protocol.decode_integrated_k07_start(
                frame, self._manifest, self._manifest_sha256)
            if time.monotonic_ns() >= self._manifest['session_deadline_ns']:
                raise protocol.ProtocolRefusal()
            self.state = 'started'
            return self._start
        except (PeerRefusal, protocol.ProtocolRefusal):
            raise protocol.ProtocolRefusal() from None

    def send_ready(self) -> None:
        """Remain locked until a reviewed original confinement/FD producer exists.

        A caller-supplied receipt ID or descriptor digest cannot establish a
        native READY observation. No READY packet is emitted in this slice.
        """
        raise protocol.ProtocolRefusal()

    def receive_proceed(self) -> dict:
        if self.state != 'ready':
            raise protocol.ProtocolRefusal()
        self.state = 'unavailable'
        try:
            check_process(self._parent)
            frame = recv_peer_packet(
                self._sock, self._parent,
                deadline_ns=self._manifest['session_deadline_ns'],
                require_socket_peer=True)
            proceed = protocol.decode_integrated_k07_proceed(frame, self._start)
            if proceed['payload']['process_receipt_id'] != self._process_receipt_id:
                raise protocol.ProtocolRefusal()
            if time.monotonic_ns() >= self._manifest['session_deadline_ns']:
                raise protocol.ProtocolRefusal()
            self.state = 'proceeded'
            return proceed
        except (PeerRefusal, protocol.ProtocolRefusal):
            raise protocol.ProtocolRefusal() from None

    def send_selected_decision(self) -> bytes:
        if self.state != 'proceeded':
            raise protocol.ProtocolRefusal()
        self.state = 'unavailable'
        try:
            start_ns = time.monotonic_ns()
            actual_class, outcome = source.classify_k07_source_input(
                self._start['payload']['source_input'])
            checked_ns = time.monotonic_ns()
            decision_ns = time.monotonic_ns()
            terminal_ns = time.monotonic_ns()
            if terminal_ns >= self._manifest['session_deadline_ns']:
                raise protocol.ProtocolRefusal()
            receipt = {
                'schema_version': 's43-physical-receipt-v1',
                'clock_epoch_id': self._manifest['clock_epoch_id'],
                'graph_id': self._manifest['graph_id'],
                'issuer_instance_id': self._manifest['source_instance_id'],
                'issuer_role': 'fixture_source',
                'kind': 'source_refusal_effects',
                'observed_monotonic_ns': terminal_ns,
                'observer_session_id': self._manifest['session_id'],
                'operation_id': self._manifest['operation_id'],
                'phase': 'ready',
                'receipt_id': self._manifest['selected_receipt_id'],
                'runtime_lock_sha256': self._manifest['runtime_lock_sha256'],
                'subject_owner_id': self._manifest['owner_id'],
                'payload': {
                    'actual_class': actual_class, 'checked_ns': checked_ns,
                    'decision_ns': decision_ns, 'outcome': outcome,
                    'fallback_attempted': False,
                    'forbidden_open_attempted': False,
                    'forbidden_read_attempted': False,
                    'mode': 'selected_refusal',
                    'mode_change_attempted': False,
                    'start_ns': start_ns, 'terminal_ns': terminal_ns,
                },
            }
            frame = codec.encode_k07_source_metadata({
                'schema_version': 's43-channel-v1',
                'channel_id': 'fixture_source_supervisor',
                'sequence': 2, 'kind': 'physical_metadata',
                'operation_id': self._manifest['operation_id'],
                'payload': receipt,
            })
            send_packet_once(self._sock, frame)
            self.state = 'sent'
            return frame
        except (codec.ResultCodecError, protocol.ProtocolRefusal, PeerRefusal):
            raise protocol.ProtocolRefusal() from None
