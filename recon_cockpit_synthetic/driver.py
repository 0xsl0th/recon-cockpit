"""Owner-only K07 rev0 to rev1 ingress, with no final seal or export.

The caller is the already confined driver holding an exclusive supervisor
endpoint and owner-private directory. Native launch/confinement/FD proofs are
separate prerequisites; this module cannot manufacture original observations.
"""

import hashlib
import os
import socket
import stat
import uuid

from recon_cockpit_synthetic import codec, contract, evidence, linux


class DriverRefusal(ValueError):
    def __init__(self):
        super().__init__('driver_refused')


def mint_k07_plan(base: dict) -> tuple[bytes, str, dict]:
    """Public owner selection remains locked until original launch review."""
    if contract.K07_REVIEWED_EXECUTION_LOCK_SHA256 is None:
        raise DriverRefusal()
    # A nonnull digest alone is not an original launcher/confinement proof.
    raise DriverRefusal()


def _mint_k07_plan_candidate(base: dict) -> tuple[bytes, str, dict]:
    """Mint one closed owner selection; cutoff ID is reserved, not observed.

    The enclosing driver supplies already pinned owner/session/resource fields.
    No stand-in value, credential, source digest or execution grant is accepted.
    """
    fields = {
        'case_id', 'variant_id', 'graph_id', 'owner_id', 'session_id',
        'clock_epoch_id', 'engagement_id', 'supervisor_instance_id',
        'broker_instance_id', 'runtime_lock_sha256', 'fd_layout_sha256',
        'mount_policy_sha256', 'syscall_policy_sha256', 'session_deadline_ns',
    }
    if type(base) is not dict or set(base) != fields:
        raise DriverRefusal()
    manifest = dict(base)
    manifest.update({
        'schema_version': 's43-bootstrap-manifest-v1',
        'source_instance_id': str(uuid.uuid4()),
        'operation_id': str(uuid.uuid4()),
        'selected_receipt_id': str(uuid.uuid4()),
    })
    try:
        frame = linux.encode_launch_manifest(manifest)
        digest = hashlib.sha256(frame).hexdigest()
        selection = {
            'schema_version': 's43-owner-selection-v1',
            'archive_id': str(uuid.uuid4()), 'revision': 0,
            'case_id': manifest['case_id'], 'variant_id': manifest['variant_id'],
            'owner_id': manifest['owner_id'], 'session_id': manifest['session_id'],
            'clock_epoch_id': manifest['clock_epoch_id'],
            'graph_id': manifest['graph_id'],
            'operation_id': manifest['operation_id'],
            'source_instance_id': manifest['source_instance_id'],
            'runtime_lock_sha256': manifest['runtime_lock_sha256'],
            'bootstrap_manifest_sha256': digest,
            'fd_layout_sha256': manifest['fd_layout_sha256'],
            'mount_policy_sha256': manifest['mount_policy_sha256'],
            'syscall_policy_sha256': manifest['syscall_policy_sha256'],
            'session_deadline_ns': manifest['session_deadline_ns'],
            'source_start_sequence': 1,
            'selected_receipt_id': manifest['selected_receipt_id'],
            'planned_member': 'physical.jsonl',
            'logical_slot': 'k07_source_decision',
            'cutoff_kind': 'source_first_possible_effect',
            'cutoff_reference_id': str(uuid.uuid4()),
        }
        codec.encode_k07_archive_selection(selection)
    except (linux.PeerRefusal, codec.ResultCodecError):
        raise DriverRefusal() from None
    return frame, digest, selection


def _fd_budget():
    """Include the transient proc enumeration FD in the eight-slot ceiling."""
    try:
        if len(os.listdir('/proc/self/fd')) > 8:
            raise DriverRefusal()
    except OSError:
        raise DriverRefusal() from None


def _member_bytes(owner_dirfd):
    try:
        return evidence._read_regular(owner_dirfd, 'physical.jsonl',
                                      contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX)
    except evidence.ArchiveIntegrityError:
        raise DriverRefusal() from None


def _append_original(owner_dirfd, original_frame, expected_before):
    """Append exact screened bytes once, fsync, then compare the retained inode."""
    if (type(original_frame) is not bytes or not original_frame
            or len(original_frame) > 3072 or not original_frame.isascii()
            or b'\n' in original_frame or b'\r' in original_frame):
        raise DriverRefusal()
    if _member_bytes(owner_dirfd) != expected_before:
        raise DriverRefusal()
    _fd_budget()
    opened = None
    try:
        before = os.stat('physical.jsonl', dir_fd=owner_dirfd,
                         follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or before.st_size != len(expected_before)):
            raise DriverRefusal()
        opened = os.open('physical.jsonl', os.O_WRONLY | os.O_APPEND
                         | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=owner_dirfd)
        actual = os.fstat(opened)
        if (actual.st_dev, actual.st_ino, actual.st_size) != (
                before.st_dev, before.st_ino, before.st_size):
            raise DriverRefusal()
        line = original_frame + b'\n'
        if os.write(opened, line) != len(line):
            raise DriverRefusal()
        os.fsync(opened)
    except OSError:
        raise DriverRefusal() from None
    finally:
        if opened is not None:
            try:
                os.close(opened)
            except OSError:
                pass
    _fd_budget()
    if _member_bytes(owner_dirfd) != expected_before + original_frame + b'\n':
        raise DriverRefusal()


class K07OwnerIngress:
    """Public ingress is locked without an original reviewed supervisor."""

    def __init__(self, *_args, **_kwargs):
        if contract.K07_REVIEWED_EXECUTION_LOCK_SHA256 is None:
            raise DriverRefusal()
        # No original supervisor launch verifier exists in this code slice.
        raise DriverRefusal()


class _K07OwnerIngressCandidate:
    """Offline candidate only; a test child cannot establish original launch."""

    def __init__(self, owner_dirfd: int, supervisor_sock: socket.socket,
                 supervisor_pid: int, manifest_frame: bytes,
                 manifest_sha256: str, selection: dict):
        self.state = 'unavailable'
        self._supervisor = None
        self._process_frame = None
        self._process_record = None
        self._ingress_ack = None
        try:
            _fd_budget()
            self._manifest = linux.verify_launch_manifest(
                manifest_frame, manifest_sha256)
            if (type(selection) is not dict
                    or selection['bootstrap_manifest_sha256'] != manifest_sha256
                    or selection['case_id'] != self._manifest['case_id']
                    or selection['variant_id'] != self._manifest['variant_id']
                    or selection['owner_id'] != self._manifest['owner_id']
                    or selection['session_id'] != self._manifest['session_id']
                    or selection['clock_epoch_id'] != self._manifest['clock_epoch_id']
                    or selection['graph_id'] != self._manifest['graph_id']
                    or selection['operation_id'] != self._manifest['operation_id']
                    or selection['source_instance_id'] != self._manifest['source_instance_id']
                    or selection['selected_receipt_id'] != self._manifest['selected_receipt_id']
                    or selection['cutoff_reference_id'] == selection['selected_receipt_id']
                    or selection['source_start_sequence'] != 1):
                raise DriverRefusal()
            for field in ('runtime_lock_sha256', 'fd_layout_sha256',
                          'mount_policy_sha256', 'syscall_policy_sha256',
                          'session_deadline_ns'):
                if selection[field] != self._manifest[field]:
                    raise DriverRefusal()
            if type(supervisor_sock) is not socket.socket:
                raise DriverRefusal()
            self._supervisor = linux.pin_process(supervisor_pid)
            if (supervisor_pid == os.getpid()
                    or self._supervisor.parent_pid != os.getpid()):
                raise DriverRefusal()
            linux.arm_passcred(supervisor_sock)
            self._sock = supervisor_sock
            self._dirfd = owner_dirfd
            self._selection = dict(selection)
            self._selection_ack = evidence.create_k07_selection(
                owner_dirfd, selection)
            _fd_budget()
            self.state = 'selected'
        except (KeyError, TypeError, codec.ResultCodecError,
                evidence.ArchiveIntegrityError, linux.PeerRefusal, DriverRefusal):
            if self._supervisor is not None:
                self._supervisor.close()
                self._supervisor = None
            raise DriverRefusal() from None

    @property
    def selection_ack(self):
        return self._selection_ack

    @property
    def ingress_ack(self):
        return self._ingress_ack

    def close(self):
        if self._supervisor is not None:
            self._supervisor.close()
            self._supervisor = None
        if self.state != 'ingressed':
            self.state = 'unavailable'

    def retain_process_and_ack(self) -> bytes:
        """Receive original process row, durably append, then send one ACK."""
        if self.state != 'selected':
            raise DriverRefusal()
        self.state = 'unavailable'
        try:
            frame = linux.recv_peer_packet(
                self._sock, self._supervisor,
                deadline_ns=self._manifest['session_deadline_ns'])
            packet = codec.decode_k07_process_transport(frame)
            record = packet['payload']['record']
            if (packet['sequence'] != 1
                    or packet['operation_id'] != self._selection['operation_id']
                    or packet['payload']['case_id'] != self._selection['case_id']
                    or record['receipt_id'] == self._selection['selected_receipt_id']
                    or record['subject_owner_id'] != self._selection['owner_id']
                    or record['graph_id'] != self._selection['graph_id']
                    or record['observer_session_id'] != self._selection['session_id']
                    or record['clock_epoch_id'] != self._selection['clock_epoch_id']
                    or record['runtime_lock_sha256'] != self._selection['runtime_lock_sha256']
                    or record['issuer_instance_id'] !=
                    self._manifest['supervisor_instance_id']
                    or record['phase'] != 'ready'
                    or record['payload']['role'] != 'fixture_source'
                    or record['payload']['instance_id'] !=
                    self._selection['source_instance_id']
                    or record['payload']['parent_instance_id'] !=
                    self._manifest['supervisor_instance_id']):
                raise DriverRefusal()
            original = codec.encode_process_receipt_record(
                record, self._selection['owner_id'], self._selection['operation_id'],
                self._selection['graph_id'], record['receipt_id'])
            _append_original(self._dirfd, original, b'')
            ack = codec.encode_k07_process_retained({
                'schema_version': 's43-channel-v1', 'channel_id': 'driver_supervisor',
                'sequence': 2, 'kind': 'process_identity_retained',
                'operation_id': self._selection['operation_id'],
                'payload': {
                    'case_id': self._selection['case_id'],
                    'selected_receipt_id': self._selection['selected_receipt_id'],
                    'process_receipt_id': record['receipt_id'],
                    'process_receipt_sha256': hashlib.sha256(original).hexdigest(),
                },
            })
            linux.send_packet_once(self._sock, ack)
            self._process_frame = original
            self._process_record = record
            self.state = 'process_retained'
            return ack
        except (linux.PeerRefusal, codec.ResultCodecError, DriverRefusal,
                evidence.ArchiveIntegrityError, OSError):
            raise DriverRefusal() from None

    def retain_selected_ingress(self) -> evidence.OwnerRevisionAck:
        """Receive one selected forward, append original row, commit rev1 only."""
        if self.state != 'process_retained':
            raise DriverRefusal()
        self.state = 'unavailable'
        try:
            frame = linux.recv_peer_packet(
                self._sock, self._supervisor,
                deadline_ns=self._manifest['session_deadline_ns'])
            packet = codec.decode_k07_archive_forward_wire(frame)
            forward = packet['payload']
            selected = self._selection
            if (packet['sequence'] != 2
                    or packet['operation_id'] != selected['operation_id']
                    or forward['case_id'] != selected['case_id']
                    or forward['source_message_sequence'] != 2
                    or forward['source_start_sequence'] != 1
                    or forward['source_process_receipt_id'] !=
                    self._process_record['receipt_id']
                    or forward['source_instance_id'] != selected['source_instance_id']
                    or forward['supervisor_instance_id'] !=
                    self._manifest['supervisor_instance_id']
                    or forward['selected_receipt_id'] != selected['selected_receipt_id']
                    or forward['receipt_observer_session_id'] != selected['session_id']
                    or forward['receipt_clock_epoch_id'] != selected['clock_epoch_id']
                    or forward['receipt_runtime_lock_sha256'] != selected['runtime_lock_sha256']
                    or forward['receipt_graph_id'] != selected['graph_id']
                    or forward['receipt_subject_owner_id'] != selected['owner_id']
                    or forward['receipt_payload']['actual_class'] != selected['variant_id']
                    or self._process_record['observed_monotonic_ns'] >
                    forward['receipt_payload']['start_ns']):
                raise DriverRefusal()
            original = evidence._selected_receipt_frame(forward)
            _append_original(self._dirfd, original, self._process_frame + b'\n')
            ingress = {
                'schema_version': 's43-owner-ingress-v1',
                'archive_id': selected['archive_id'], 'revision': 1,
                'previous_sha256': self._selection_ack.sha256,
                'source_forward_payload': forward, 'forward_channel_sequence': 2,
                'physical_index': {
                    'member': 'physical.jsonl', 'ordinal': 2,
                    'kind': 'source_refusal_effects',
                    'expected_ids': [selected['owner_id'], selected['operation_id'],
                                     selected['graph_id'], selected['selected_receipt_id']],
                    'producer_instance_id': selected['source_instance_id'],
                },
            }
            self._ingress_ack = evidence.record_k07_ingress(
                self._dirfd, ingress, self._selection_ack)
            self.state = 'ingressed'
            return self._ingress_ack
        except (linux.PeerRefusal, codec.ResultCodecError, DriverRefusal,
                evidence.ArchiveIntegrityError, OSError):
            raise DriverRefusal() from None
