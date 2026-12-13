"""Intrinsic K07 inert-bootstrap frame grammar; no runtime authority.

The caller must establish endpoint exclusivity, peer credentials, live pidfd
identity, nonce freshness, installed confinement, durable evidence and deadlines.
This module performs none of those observations or effects.
"""

MAGIC = b'S43BOOT1'
FRAME_BYTES = 73
PHASES = (1, 2, 3, 4)


class BootstrapFrameError(ValueError):
    """Fixed rejection code; never includes supplied frame contents."""


def _context(plan_sha256: bytes, role_instance: bytes, nonce: bytes) -> None:
    if type(plan_sha256) is not bytes or len(plan_sha256) != 32:
        raise BootstrapFrameError('invalid_context')
    if type(role_instance) is not bytes or len(role_instance) != 16:
        raise BootstrapFrameError('invalid_context')
    if role_instance[6] >> 4 != 4 or role_instance[8] & 0xc0 != 0x80:
        raise BootstrapFrameError('invalid_context')
    if type(nonce) is not bytes or len(nonce) != 16:
        raise BootstrapFrameError('invalid_context')


def encode_frame(phase: int, plan_sha256: bytes, role_instance: bytes,
                 nonce: bytes) -> bytes:
    """Encode one fixed frame from externally verified context bytes."""
    _context(plan_sha256, role_instance, nonce)
    if type(phase) is not int or phase not in PHASES:
        raise BootstrapFrameError('invalid_phase')
    return MAGIC + bytes((phase,)) + plan_sha256 + role_instance + nonce


def decode_frame(frame: bytes, plan_sha256: bytes, role_instance: bytes,
                 nonce: bytes) -> int:
    """Validate shape and exact context equality; return phase only."""
    _context(plan_sha256, role_instance, nonce)
    if type(frame) is not bytes or len(frame) != FRAME_BYTES:
        raise BootstrapFrameError('invalid_frame')
    if frame[:8] != MAGIC or frame[9:41] != plan_sha256:
        raise BootstrapFrameError('invalid_frame')
    if frame[41:57] != role_instance or frame[57:73] != nonce:
        raise BootstrapFrameError('invalid_frame')
    phase = frame[8]
    if phase not in PHASES:
        raise BootstrapFrameError('invalid_frame')
    return phase


class BootstrapExchange:
    """One local, non-resettable four-phase ordering check for one child."""

    __slots__ = ('_side', '_plan_sha256', '_role_instance', '_nonce', '_next')

    def __init__(self, side: str, plan_sha256: bytes, role_instance: bytes,
                 nonce: bytes) -> None:
        if type(side) is not str or side not in ('pid1', 'child'):
            raise BootstrapFrameError('invalid_context')
        _context(plan_sha256, role_instance, nonce)
        self._side = side
        self._plan_sha256 = plan_sha256
        self._role_instance = role_instance
        self._nonce = nonce
        self._next = 1

    @property
    def done(self) -> bool:
        return self._next == 5

    def emit(self) -> bytes:
        """Emit the next local frame once; a failed send must abort externally."""
        phase = self._next
        if phase > 4 or (phase & 1) != (self._side == 'child'):
            raise BootstrapFrameError('invalid_sequence')
        frame = encode_frame(phase, self._plan_sha256,
                             self._role_instance, self._nonce)
        self._next += 1
        return frame

    def accept(self, frame: bytes) -> None:
        """Consume the next remote frame only if its exact context matches."""
        phase = self._next
        if phase > 4 or (phase & 1) == (self._side == 'child'):
            raise BootstrapFrameError('invalid_sequence')
        if decode_frame(frame, self._plan_sha256,
                        self._role_instance, self._nonce) != phase:
            raise BootstrapFrameError('invalid_sequence')
        self._next += 1
