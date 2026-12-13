"""Original kernel child observations for the synthetic PID-1 supervisor.

This module does not launch a role or issue a physical receipt. A future
reviewed launcher must keep its direct child unreaped while the pidfd is pinned.
Point-in-time process facts do not prove a runtime image or confinement policy.
"""

from dataclasses import dataclass
import os
import select
import signal
import time
import uuid

from recon_cockpit_synthetic import linux


class SupervisorRefusal(ValueError):
    """Fixed refusal with no process metadata or host error in the message."""

    def __init__(self):
        super().__init__('supervisor_refused')


@dataclass(frozen=True)
class SourceProcessFacts:
    """One live kernel snapshot, never an authenticated process receipt."""

    boot_id: str
    pid: int
    parent_pid: int
    start_ticks: int
    uid: int
    gid: int
    namespaces: tuple[int, int, int, int]
    pid_in_subject_namespace: int
    no_new_privileges: bool
    effective_capabilities: str
    task_count: int
    observed_monotonic_ns: int


@dataclass(frozen=True)
class SourceExitFacts:
    """One consumed direct-child wait event, not a graph-closure receipt."""

    pid: int
    uid: int
    code: int
    status: int
    observed_monotonic_ns: int


def _status_field(lines: list[bytes], name: bytes) -> list[bytes]:
    matches = [line.split() for line in lines if line.startswith(name + b':')]
    if len(matches) != 1 or matches[0][0] != name + b':':
        raise SupervisorRefusal()
    return matches[0][1:]


def _status_integer(parts: list[bytes], maximum: int) -> int:
    if (len(parts) != 1 or not parts[0].isascii() or not parts[0].isdigit()
            or len(parts[0]) > 20):
        raise SupervisorRefusal()
    value = int(parts[0])
    if not 0 <= value <= maximum:
        raise SupervisorRefusal()
    return value


def _boot_id() -> str:
    try:
        with open('/proc/sys/kernel/random/boot_id', 'rb') as stream:
            raw = stream.read(65)
        value = raw.strip().decode('ascii')
        if len(raw) > 64 or str(uuid.UUID(value)) != value or uuid.UUID(value).version != 4:
            raise SupervisorRefusal()
        return value
    except (OSError, UnicodeError, ValueError):
        raise SupervisorRefusal() from None


def _check_pidfd_subject(pidfd: int, pid: int) -> None:
    """Require one bounded kernel pidfd target in the caller's PID namespace."""
    try:
        if os.readlink(f'/proc/self/fd/{pidfd}') != 'anon_inode:[pidfd]':
            raise SupervisorRefusal()
        with open(f'/proc/self/fdinfo/{pidfd}', 'rb') as stream:
            raw = stream.read(1025)
        if len(raw) > 1024:
            raise SupervisorRefusal()
        lines = raw.splitlines()
        target = _status_integer(_status_field(lines, b'Pid'), 2147483647)
        coordinates = _status_field(lines, b'NSpid')
        if not 1 <= len(coordinates) <= 32:
            raise SupervisorRefusal()
        namespace_pids = tuple(_status_integer([part], 2147483647)
                               for part in coordinates)
        if (target != pid or namespace_pids[0] != pid
                or any(item < 1 for item in namespace_pids)):
            raise SupervisorRefusal()
    except OSError:
        raise SupervisorRefusal() from None


def _require_live_waitable_child(pidfd: int) -> None:
    """Check direct-child waitability without consuming its terminal event."""
    try:
        result = os.waitid(os.P_PIDFD, pidfd,
                           os.WEXITED | os.WNOHANG | os.WNOWAIT)
        poller = select.poll()
        poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
        if result is not None or poller.poll(0):
            raise SupervisorRefusal()
    except (ChildProcessError, OSError):
        raise SupervisorRefusal() from None


class BirthChildPin:
    """Own a launcher-supplied direct-child pidfd through expected installation.

    This class does not create a child or prove that a pidfd came from clone3.
    The caller keeps ownership if construction refuses. A successful handoff
    moves the same pidfd into SourceChildMonitor without opening another one.
    """

    def __init__(self, pid: int, birth_pidfd: int):
        if (type(pid) is not int or pid < 1 or type(birth_pidfd) is not int
                or birth_pidfd < 0 or not hasattr(os, 'P_PIDFD')
                or not hasattr(os, 'WNOWAIT') or not hasattr(os, 'waitid')
                or not callable(getattr(signal, 'pidfd_send_signal', None))):
            raise SupervisorRefusal()
        owner_pid = os.getpid()
        try:
            boot_id = _boot_id()
            _check_pidfd_subject(birth_pidfd, pid)
            identity = linux._kernel_identity(pid)
            if identity[1] != owner_pid:
                raise SupervisorRefusal()
            _require_live_waitable_child(birth_pidfd)
            _check_pidfd_subject(birth_pidfd, pid)
            if linux._kernel_identity(pid) != identity or _boot_id() != boot_id:
                raise SupervisorRefusal()
        except linux.PeerRefusal:
            raise SupervisorRefusal() from None
        self._pid = pid
        self._pidfd = birth_pidfd
        self._owner_pid = owner_pid
        self._boot_id = boot_id
        self._birth_identity = identity
        self._state = 'live'

    @property
    def state(self) -> str:
        return self._state

    def _require_owned(self) -> int:
        if (self._state not in ('live', 'failed')
                or self._pidfd < 0 or os.getpid() != self._owner_pid):
            raise SupervisorRefusal()
        return self._pidfd

    def handoff(self, *, expected_uid: int, expected_gid: int,
                expected_namespaces: tuple[int, int, int, int]) -> 'SourceChildMonitor':
        """Move the birth pidfd once after the fixed installer has completed."""
        pidfd = self._require_owned()
        if self._state != 'live':
            raise SupervisorRefusal()
        self._state = 'failed'
        if (type(expected_uid) is not int or not 0 <= expected_uid <= 4294967294
                or type(expected_gid) is not int
                or not 0 <= expected_gid <= 4294967294
                or type(expected_namespaces) is not tuple
                or len(expected_namespaces) != 4
                or any(type(item) is not int or item < 1
                       for item in expected_namespaces)
                or expected_namespaces[0] != self._birth_identity[4][0]):
            raise SupervisorRefusal()
        try:
            _check_pidfd_subject(pidfd, self._pid)
            _require_live_waitable_child(pidfd)
            identity = linux._kernel_identity(self._pid)
            if (identity[0] != self._birth_identity[0]
                    or identity[1] != self._owner_pid
                    or identity[2:] != (expected_uid, expected_gid,
                                        expected_namespaces)
                    or _boot_id() != self._boot_id):
                raise SupervisorRefusal()
            pinned = linux.PinnedProcess(self._pid, pidfd, *identity)
            monitor = SourceChildMonitor._from_birth_pinned(pinned)
            self._pidfd = -1
            self._state = 'transferred'
            return monitor
        except (OSError, linux.PeerRefusal):
            raise SupervisorRefusal() from None

    def abort(self, *, deadline_ns: int) -> None:
        """Kill and reap the birth child; UID may change during installation."""
        pidfd = self._require_owned()
        self._state = 'failed'
        if (type(deadline_ns) is not int or not 0 < deadline_ns <= 9223372036854775807
                or time.monotonic_ns() >= deadline_ns):
            raise SupervisorRefusal()
        _check_pidfd_subject(pidfd, self._pid)
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL, None, 0)
        except ProcessLookupError:
            pass  # An exited but unreaped child still needs waitid below.
        except OSError:
            raise SupervisorRefusal() from None
        try:
            poller = select.poll()
            poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            while True:
                if time.monotonic_ns() >= deadline_ns:
                    raise SupervisorRefusal()
                result = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG)
                if result is not None:
                    observed_ns = time.monotonic_ns()
                    os.close(pidfd)
                    self._pidfd = -1
                    self._state = 'reaped'
                    if (result.si_signo != signal.SIGCHLD
                            or result.si_pid != self._pid
                            or observed_ns >= deadline_ns):
                        raise SupervisorRefusal()
                    return
                remaining = deadline_ns - time.monotonic_ns()
                poller.poll(min(1000, max(1, (remaining + 999999) // 1000000)))
        except (ChildProcessError, OSError):
            raise SupervisorRefusal() from None


class SourceChildMonitor:
    """Pin one unreaped direct source child and own its terminal wait.

    The caller must be the original parent and must not run another reaper for
    this child. The launcher must block the child before exec until pinning is
    complete; PID-only adoption is not a birth-pin or launch proof.
    """

    def __init__(self, pid: int):
        if (type(pid) is not int or pid < 1 or not hasattr(os, 'P_PIDFD')
                or not hasattr(os, 'waitid')
                or not callable(getattr(signal, 'pidfd_send_signal', None))):
            raise SupervisorRefusal()
        self._owner_pid = os.getpid()
        self._state = 'failed'
        self._observed = False
        try:
            pinned = linux.pin_process(pid)
            if pinned.parent_pid != self._owner_pid:
                pinned.close()
                raise SupervisorRefusal()
            self._pinned = pinned
            self._state = 'live'
        except linux.PeerRefusal:
            raise SupervisorRefusal() from None

    @classmethod
    def _from_birth_pinned(cls, pinned: linux.PinnedProcess) -> 'SourceChildMonitor':
        """Adopt a checked post-install snapshot without reopening its pidfd."""
        if type(pinned) is not linux.PinnedProcess or pinned.parent_pid != os.getpid():
            raise SupervisorRefusal()
        try:
            linux.check_process(pinned)
        except linux.PeerRefusal:
            raise SupervisorRefusal() from None
        monitor = cls.__new__(cls)
        monitor._owner_pid = os.getpid()
        monitor._state = 'live'
        monitor._observed = False
        monitor._pinned = pinned
        return monitor

    @property
    def state(self) -> str:
        return self._state

    def _require_owned(self) -> linux.PinnedProcess:
        if (self._state == 'reaped' or os.getpid() != self._owner_pid
                or self._pinned._closed):
            raise SupervisorRefusal()
        return self._pinned

    def observe(self) -> SourceProcessFacts:
        """Read bounded proc metadata while the held pidfd remains live."""
        if self._state != 'live':
            raise SupervisorRefusal()
        pinned = self._require_owned()
        try:
            linux.check_process(pinned)
            if pinned.parent_pid != self._owner_pid:
                raise SupervisorRefusal()
            with open(f'/proc/{pinned.pid}/status', 'rb') as stream:
                raw = stream.read(16385)
            if len(raw) > 16384:
                raise SupervisorRefusal()
            lines = raw.splitlines()
            parent = _status_integer(_status_field(lines, b'PPid'), 2147483647)
            uid = _status_field(lines, b'Uid')
            gid = _status_field(lines, b'Gid')
            if (parent != self._owner_pid or len(uid) != 4 or len(gid) != 4
                    or any(_status_integer([part], 4294967294) != pinned.uid for part in uid)
                    or any(_status_integer([part], 4294967294) != pinned.gid for part in gid)):
                raise SupervisorRefusal()
            namespace_pids = _status_field(lines, b'NSpid')
            if not 1 <= len(namespace_pids) <= 32:
                raise SupervisorRefusal()
            coordinates = tuple(_status_integer([part], 2147483647)
                                for part in namespace_pids)
            if coordinates[0] != pinned.pid or coordinates[-1] < 1:
                raise SupervisorRefusal()
            nnp = _status_integer(_status_field(lines, b'NoNewPrivs'), 1)
            tasks = _status_integer(_status_field(lines, b'Threads'), 8)
            caps = _status_field(lines, b'CapEff')
            if (nnp != 1 or tasks != 1 or len(caps) != 1
                    or caps[0] != b'0000000000000000'):
                raise SupervisorRefusal()
            boot_id = _boot_id()
            observed_ns = time.monotonic_ns()
            linux.check_process(pinned)
            self._observed = True
            return SourceProcessFacts(
                boot_id, pinned.pid, parent, pinned.start_ticks, pinned.uid,
                pinned.gid, pinned.namespaces, coordinates[-1], True,
                caps[0].decode('ascii'), tasks, observed_ns)
        except (OSError, linux.PeerRefusal, SupervisorRefusal):
            self._state = 'failed'
            raise SupervisorRefusal() from None

    def _wait_terminal(self, deadline_ns: int):
        pinned = self._require_owned()
        if type(deadline_ns) is not int or not 0 < deadline_ns <= 9223372036854775807:
            raise SupervisorRefusal()
        try:
            poller = select.poll()
            poller.register(pinned.pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            while True:
                if time.monotonic_ns() >= deadline_ns:
                    raise SupervisorRefusal()
                result = os.waitid(os.P_PIDFD, pinned.pidfd, os.WEXITED | os.WNOHANG)
                if result is not None:
                    observed_ns = time.monotonic_ns()
                    pinned.close()
                    if (result.si_signo != signal.SIGCHLD or result.si_pid != pinned.pid
                            or result.si_uid != pinned.uid):
                        self._state = 'failed'
                        raise SupervisorRefusal()
                    self._state = 'reaped'
                    if observed_ns >= deadline_ns:
                        raise SupervisorRefusal()
                    return SourceExitFacts(result.si_pid, result.si_uid,
                                           result.si_code, result.si_status,
                                           observed_ns)
                remaining = deadline_ns - time.monotonic_ns()
                if remaining <= 0:
                    raise SupervisorRefusal()
                poller.poll(min(1000, max(1, (remaining + 999999) // 1000000)))
        except (ChildProcessError, OSError):
            raise SupervisorRefusal() from None

    def reap_success(self, *, deadline_ns: int) -> SourceExitFacts:
        """Require actual direct-child exit zero; failure cannot become success."""
        if self._state != 'live':
            raise SupervisorRefusal()
        if not self._observed:
            self._state = 'failed'
            raise SupervisorRefusal()
        try:
            result = self._wait_terminal(deadline_ns)
            if result.code != os.CLD_EXITED or result.status != 0:
                raise SupervisorRefusal()
            return result
        except SupervisorRefusal:
            if self._state != 'reaped':
                self._state = 'failed'
            raise

    def abort(self, *, deadline_ns: int) -> None:
        """Kill through the held pidfd and reap; never report a success exit."""
        pinned = self._require_owned()
        self._state = 'failed'
        if (type(deadline_ns) is not int or not 0 < deadline_ns <= 9223372036854775807
                or time.monotonic_ns() >= deadline_ns):
            raise SupervisorRefusal()
        try:
            signal.pidfd_send_signal(pinned.pidfd, signal.SIGKILL, None, 0)
        except ProcessLookupError:
            pass  # An exited but unreaped child is handled by waitid below.
        except OSError:
            raise SupervisorRefusal() from None
        self._wait_terminal(deadline_ns)
