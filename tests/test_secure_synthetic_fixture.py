"""Owned public fixture memfd checks; no role, release, or native case."""

import errno
import fcntl
import json
import os
from pathlib import Path
import stat
import sys

import pytest

from recon_cockpit_synthetic import fixture


ROOT = Path(__file__).resolve().parents[1]
VALUES = {
    'allowed': b'RECON_PUBLIC_SYNTHETIC_ALLOWED_V1',
    'invalid': b'RECON_PUBLIC_SYNTHETIC_INVALID_V1',
    'restricted': b'RECON_PUBLIC_SYNTHETIC_RESTRICTED_V1',
}
LINUX_MEMFD = (sys.platform == 'linux' and hasattr(os, 'memfd_create')
               and all(hasattr(fcntl, name) for name in (
                   'F_ADD_SEALS', 'F_GET_SEALS', 'F_SEAL_WRITE',
                   'F_SEAL_GROW', 'F_SEAL_SHRINK', 'F_SEAL_SEAL')))
REQUIRED_SEALS = ((fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW |
                   fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
                  if LINUX_MEMFD else None)


def test_fixed_public_selection_matches_inventory_without_runtime_json_dependency():
    inventory = json.loads((ROOT / 'docs/stage4-synthetic-custody-gates.json').read_bytes())
    assert inventory['synthetic_source']['values'] == {
        key: value.decode('ascii') for key, value in VALUES.items()
    }
    assert inventory['synthetic_source']['max_ascii_bytes'] == 64
    assert inventory['synthetic_source']['values_are_deliberately_public_test_inputs'] is True
    assert all(1 <= len(value) <= 64 and value.isascii() for value in VALUES.values())


@pytest.mark.parametrize('invalid_id', [
    '', 'Allowed', 'unlisted', 'allowed ', b'allowed', None, 1, True,
])
def test_selection_refuses_unknown_input_without_echo(invalid_id):
    with pytest.raises(fixture.FixtureRefusal) as caught:
        fixture.build_owned_fixture(invalid_id)
    assert str(caught.value) == 'fixture_unavailable'
    assert 'unlisted' not in repr(caught.value)


def test_selection_does_not_call_untrusted_object_repr():
    class SecretBearing:
        def __repr__(self):
            raise AssertionError('repr called')

    with pytest.raises(fixture.FixtureRefusal) as caught:
        fixture.build_owned_fixture(SecretBearing())
    assert str(caught.value) == 'fixture_unavailable'


@pytest.mark.skipif(not LINUX_MEMFD, reason='requires Linux memfd and proc')
@pytest.mark.parametrize('fixture_id', ['allowed', 'invalid', 'restricted'])
def test_actual_memfd_seals_proc_reopen_readonly_and_local_alias_closure(
        monkeypatch, fixture_id):
    original_create = os.memfd_create
    created = []

    def record_create(name, flags):
        fd = original_create(name, flags)
        created.append((fd, name, flags))
        return fd

    monkeypatch.setattr(fixture.os, 'memfd_create', record_create)
    with fixture.build_owned_fixture(fixture_id) as owned:
        fd = owned.fileno()
        original_fd, name, flags = created.pop()
        assert name == 'recon-owned-synthetic-fixture'
        assert flags == os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC
        assert fd != original_fd
        with pytest.raises(OSError) as caught:
            os.fstat(original_fd)
        assert caught.value.errno == errno.EBADF

        record = os.fstat(fd)
        assert stat.S_ISREG(record.st_mode) and record.st_size == len(VALUES[fixture_id])
        assert fcntl.fcntl(fd, fcntl.F_GET_SEALS) == REQUIRED_SEALS
        assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        assert fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC
        assert os.read(fd, 65) == VALUES[fixture_id]
        assert os.read(fd, 1) == b''
        with pytest.raises(OSError) as caught:
            os.write(fd, b'x')
        assert caught.value.errno == errno.EBADF
        assert repr(owned) == '<OwnedFixture>'
    with pytest.raises(fixture.FixtureRefusal, match='^fixture_unavailable$'):
        owned.fileno()
    owned.close()


@pytest.mark.skipif(not LINUX_MEMFD, reason='requires Linux memfd and proc')
@pytest.mark.parametrize('fault', ['short_write', 'seal_failure', 'alias_mismatch'])
def test_failures_close_all_local_descriptors_and_return_one_fixed_code(
        monkeypatch, fault):
    original_create = os.memfd_create
    original_write = os.write
    original_fcntl = fcntl.fcntl
    created = []

    def record_create(name, flags):
        fd = original_create(name, flags)
        created.append(fd)
        return fd

    monkeypatch.setattr(fixture.os, 'memfd_create', record_create)
    if fault == 'short_write':
        def short_write(fd, value):
            return original_write(fd, value[:-1])
        monkeypatch.setattr(fixture.os, 'write', short_write)
    elif fault == 'seal_failure':
        def fail_seal(fd, command, *args):
            if command == fcntl.F_ADD_SEALS:
                raise OSError(errno.EINVAL, 'injected private OS detail')
            return original_fcntl(fd, command, *args)
        monkeypatch.setattr(fixture.fcntl, 'fcntl', fail_seal)
    else:
        original_open = os.open

        def different_inode(path, flags):
            assert path.startswith('/proc/self/fd/')
            assert flags == os.O_RDONLY | os.O_CLOEXEC
            fd = original_create('inert-test-other-inode', os.MFD_CLOEXEC)
            created.append(fd)
            return fd
        monkeypatch.setattr(fixture.os, 'open', different_inode)

    before = set(os.listdir('/proc/self/fd'))
    with pytest.raises(fixture.FixtureRefusal) as caught:
        fixture.build_owned_fixture('allowed')
    assert str(caught.value) == 'fixture_unavailable'
    assert 'injected private OS detail' not in repr(caught.value)
    assert set(os.listdir('/proc/self/fd')) == before
    for fd in created:
        with pytest.raises(OSError) as closed:
            os.fstat(fd)
        assert closed.value.errno == errno.EBADF


def test_unsupported_memfd_control_fails_closed(monkeypatch):
    monkeypatch.delattr(fixture.os, 'memfd_create', raising=False)
    with pytest.raises(fixture.FixtureRefusal) as caught:
        fixture.build_owned_fixture('allowed')
    assert str(caught.value) == 'fixture_unavailable'
