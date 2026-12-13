"""Build one owned public synthetic fixture memfd before source READY.

This local bootstrap helper does not establish authority, a release, transfer,
worker provenance, source-wide alias closure, or a physical acceptance receipt.
The confined source role must prevent calls and proc reopens after READY.
"""

import fcntl
import os
import stat


_MEMFD_NAME = 'recon-owned-synthetic-fixture'
try:
    _REQUIRED_SEALS = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                       fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
except AttributeError:
    _REQUIRED_SEALS = None
_REFUSAL = 'fixture_unavailable'


class FixtureRefusal(ValueError):
    """Fixed failure without a fixture value, path, or OS diagnostic."""


class OwnedFixture:
    """Source-owned read-only descriptor; the caller must close it."""

    __slots__ = ('_fd',)

    def __init__(self, fd: int) -> None:
        self._fd = fd

    def fileno(self) -> int:
        if self._fd < 0:
            raise FixtureRefusal(_REFUSAL)
        return self._fd

    def close(self) -> None:
        fd, self._fd = self._fd, -1
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                raise FixtureRefusal(_REFUSAL) from None

    def __enter__(self):
        self.fileno()
        return self

    def __exit__(self, _type, _value, _traceback) -> None:
        self.close()

    def __repr__(self) -> str:
        return '<OwnedFixture>'


def _close_quietly(fd: int) -> None:
    if fd >= 0:
        try:
            os.close(fd)
        except OSError:
            pass


def _selected_bytes(fixture_id: str) -> bytes:
    if type(fixture_id) is not str:
        raise FixtureRefusal(_REFUSAL)
    if fixture_id == 'allowed':
        return b'RECON_PUBLIC_SYNTHETIC_ALLOWED_V1'
    if fixture_id == 'invalid':
        return b'RECON_PUBLIC_SYNTHETIC_INVALID_V1'
    if fixture_id == 'restricted':
        return b'RECON_PUBLIC_SYNTHETIC_RESTRICTED_V1'
    raise FixtureRefusal(_REFUSAL)


def build_owned_fixture(fixture_id: str) -> OwnedFixture:
    """Build one sealed source-owned descriptor during reviewed bootstrap only.

    The return value is not a credential-release decision. Any invalid input or
    local kernel/proc failure closes owned descriptors and yields one fixed code.
    """
    value = _selected_bytes(fixture_id)
    if not 1 <= len(value) <= 64 or not value.isascii():
        raise FixtureRefusal(_REFUSAL)

    writable = -1
    readonly = -1
    try:
        if _REQUIRED_SEALS is None:
            raise FixtureRefusal(_REFUSAL)
        writable = os.memfd_create(
            _MEMFD_NAME, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        if os.write(writable, value) != len(value):
            raise FixtureRefusal(_REFUSAL)
        fcntl.fcntl(writable, fcntl.F_ADD_SEALS, _REQUIRED_SEALS)
        original = os.fstat(writable)
        if (not stat.S_ISREG(original.st_mode) or original.st_size != len(value)
                or fcntl.fcntl(writable, fcntl.F_GET_SEALS) != _REQUIRED_SEALS):
            raise FixtureRefusal(_REFUSAL)

        # The original number remains live through this sole proc reopen.
        readonly = os.open(f'/proc/self/fd/{writable}',
                           os.O_RDONLY | os.O_CLOEXEC)
        reopened = os.fstat(readonly)
        if (readonly == writable or not stat.S_ISREG(reopened.st_mode)
                or (reopened.st_dev, reopened.st_ino, reopened.st_size) !=
                (original.st_dev, original.st_ino, len(value))
                or fcntl.fcntl(readonly, fcntl.F_GET_SEALS) != _REQUIRED_SEALS
                or fcntl.fcntl(readonly, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                or not fcntl.fcntl(readonly, fcntl.F_GETFD) & fcntl.FD_CLOEXEC):
            raise FixtureRefusal(_REFUSAL)

        os.close(writable)
        writable = -1
        result = OwnedFixture(readonly)
        readonly = -1
        return result
    except Exception:
        raise FixtureRefusal(_REFUSAL) from None
    finally:
        _close_quietly(readonly)
        _close_quietly(writable)
