"""Portable checks for the uninitialized S4.3 disk-store foundation."""

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from recon_cockpit_synthetic import authority, broker, codec, contract

# The disk/FD boundary uses Linux O_PATH and /proc/self/fd. Unsupported hosts
# deselect these tests from portable CI instead of reporting false skipped evidence.
if sys.platform != 'linux':
    pytestmark = pytest.mark.integration


def _private_directory(tmp_path):
    directory = tmp_path / 'owned'
    directory.mkdir(mode=0o700)
    return directory


def _created(tmp_path):
    directory = _private_directory(tmp_path)
    assert authority.create_empty_store(directory) == 'uninitialized'
    return directory


def _refused(action):
    with pytest.raises(authority.AuthorityStoreUnavailable) as caught:
        action()
    assert str(caught.value) == 'authority_store_unavailable'


def _invalid_existing_store(directory):
    _refused(lambda: authority.verify_empty_store(directory))


def _id():
    return str(uuid.uuid4())


def _hash(frame):
    return hashlib.sha256(frame).hexdigest()


def _management_binding(monkeypatch, identifiers=None):
    # Only the internal writer SQL is under test here. Peer/deadline behavior
    # has a separate kernel-credential broker test.
    monkeypatch.setattr(broker._OwnerBinding, 'check', lambda self: None)
    monkeypatch.setattr(
        broker._OwnerBinding, 'recorded_utc',
        lambda self: '2026-01-01T00:00:01.000000Z')
    identifiers = identifiers or {}
    manifest = {
        'owner_id': identifiers.get('owner_id', _id()),
        'session_id': identifiers.get('session_id', _id()),
        'broker_instance_id': identifiers.get('broker_id', _id()),
        'engagement_id': identifiers.get('engagement_id', _id()),
        'clock_epoch_id': identifiers.get('clock_epoch_id', _id()),
        'runtime_lock_sha256': 'b' * 64,
        'session_deadline_ns': 9223372036854775807,
    }
    return broker._OwnerBinding(broker._MINT, manifest, 'a' * 64, None, None)


def _management_roe(binding):
    return codec.encode_public_roe({
        'schema_version': 's43-roe-v1', 'engagement_id': binding.engagement_id,
        'revision': 1, 'previous_revision_sha256': None,
        'included_operations': ['synthetic-service-status-v1'],
        'excluded_operations': [], 'allowed_fixture_ids': ['allowed'],
        'not_before_utc': '2026-01-01T00:00:00.000000Z',
        'expires_utc': '2026-01-02T00:00:00.000000Z',
        'active_operation_limit': 1,
        'budgets': dict(contract.ROE_BUDGET_MAXIMA),
        'operation_profile_sha256': contract.ROE_PROFILE_SHA256,
        'runtime_lock_sha256': 'b' * 64, 'trust_sha256': 'c' * 64,
    }, binding.engagement_id)


def test_private_management_bootstrap_revoke_and_cold_reopen(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    try:
        assert writer.state == 'uninitialized'
        first = writer.bootstrap_roe(_management_roe(binding))
        assert first['event_sequence'] == 1
        assert writer.state == 'ready'
        with pytest.raises(authority._ManagementRefused):
            writer.revoke_engagement(1)
        assert writer.state == 'ready'
        second = writer.revoke_engagement(0)
        assert second['event_sequence'] == 2
        assert writer.state == 'revoked'
        with pytest.raises(authority._ManagementRefused):
            writer.revoke_engagement(1)
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        assert connection.execute('SELECT revoked,generation,last_event_sequence,management_events_used '
                                  'FROM store_state;').fetchone() == (1, 1, 2, 2)
        assert connection.execute('SELECT kind FROM events ORDER BY sequence;').fetchall() == [
            ('roe_adopted',), ('engagement_revoked',)]
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}


def test_private_writer_rejects_caller_made_context(tmp_path):
    directory = _created(tmp_path)
    _refused(lambda: authority._ManagementStore(directory, object()))


def test_management_rollback_and_unknown_commit_are_fail_closed(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    try:
        with pytest.raises(authority._ManagementRefused):
            writer.bootstrap_roe(b'noncanonical')
        assert writer.state == 'uninitialized'
        assert authority.verify_empty_store(directory) == 'uninitialized'

        def committed_then_failed():
            writer._connection.execute(authority._MANAGEMENT_COMMIT)
            raise sqlite3.OperationalError('simulated lost commit acknowledgement')

        monkeypatch.setattr(writer, '_commit', committed_then_failed)
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'commit_unknown'
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


def test_revoke_cancels_existing_nonclosed_lease_atomically(tmp_path, monkeypatch):
    directory, identifiers = _populated(tmp_path)
    binding = _management_binding(monkeypatch, identifiers)
    writer = authority._ManagementStore(directory, binding)
    try:
        assert writer.state == 'ready'
        assert writer.revoke_engagement(0)['event_sequence'] == 4
        assert writer.state == 'revoked'
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        row = connection.execute(
            'SELECT cancel_requested,canonical_record FROM leases;').fetchone()
        assert row[0] == 1
        assert codec.decode_public_lease(
            row[1], identifiers['engagement_id'], identifiers['operation_id'],
            identifiers['lease_id'])['cancel_requested'] is True
        assert connection.execute(
            'SELECT revoked,generation,last_event_sequence FROM store_state;'
        ).fetchone() == (1, 1, 4)


def test_management_event_insert_fault_rolls_back_without_audit(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    try:
        def failed_event(**_kwargs):
            raise sqlite3.OperationalError('injected event insert fault')

        monkeypatch.setattr(writer, '_append_management_event', failed_event)
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'unavailable'
    finally:
        writer.close()
    assert authority.verify_empty_store(directory) == 'uninitialized'


def test_management_lock_and_changed_path_fail_closed(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    locker = sqlite3.connect(directory / authority.DATABASE_NAME,
                             isolation_level=None, timeout=0)
    try:
        locker.execute('BEGIN IMMEDIATE;')
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'unavailable'
    finally:
        locker.execute('ROLLBACK;')
        locker.close()
        writer.close()
    assert authority.verify_empty_store(directory) == 'uninitialized'

    writer = authority._ManagementStore(directory, binding)
    moved = tmp_path / 'moved'
    directory.rename(moved)
    directory.mkdir(mode=0o700)
    try:
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'unavailable'
    finally:
        writer.close()
    assert authority.verify_empty_store(moved) == 'uninitialized'


def test_management_postcommit_readback_error_is_sticky_unknown(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    try:
        def failed_readback():
            raise sqlite3.OperationalError('injected readback fault')

        monkeypatch.setattr(writer, '_readback', failed_readback)
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'commit_unknown'
        _refused(lambda: writer.revoke_engagement(0))
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


@pytest.mark.parametrize('project, flags, expected', [
    (0, 0x200, 'project_inheritance_missing'),
    (8, 0x100, 'project_inheritance_missing'),
    (8, 0x200, 'project_quota_unverified'),
])
def test_storage_project_hints_never_authorize(tmp_path, monkeypatch, project, flags, expected):
    directory = _private_directory(tmp_path)
    before = directory.stat()
    calls = []
    monkeypatch.setattr(os, 'uname', lambda: os.uname_result(('Linux', '', '', '', 'x86_64')))

    def get_attributes(fd, request, buf):
        assert request == 0x801C581F and buf == bytes(28)
        calls.append(os.fstat(fd).st_ino)
        return (flags.to_bytes(4, 'little') + bytes(8)
                + project.to_bytes(4, 'little') + bytes(12))

    monkeypatch.setattr('fcntl.ioctl', get_attributes)
    assert authority.inspect_storage_project(directory) == expected
    assert calls == [before.st_ino, before.st_ino]
    assert os.listdir(directory) == []
    assert directory.stat().st_ctime_ns == before.st_ctime_ns


@pytest.mark.parametrize('fault', [
    'unsupported', 'ioctl', 'truncated', 'drift', 'replace', 'nonempty', 'symlink', 'mode',
])
def test_storage_project_uncertainty_refuses(tmp_path, monkeypatch, fault):
    directory = _private_directory(tmp_path)
    probe = directory
    machine = 'unknown' if fault == 'unsupported' else 'x86_64'
    monkeypatch.setattr(os, 'uname', lambda: os.uname_result(('Linux', '', '', '', machine)))
    if fault == 'symlink':
        probe = tmp_path / 'linked'
        probe.symlink_to(directory)
    if fault == 'mode':
        directory.chmod(0o755)
    calls = []

    def get_attributes(fd, request, buf):
        calls.append(fd)
        if fault == 'ioctl':
            raise OSError('unavailable')
        if fault == 'truncated':
            return bytes(27)
        if fault == 'replace' and len(calls) == 1:
            directory.rename(tmp_path / 'old')
            directory.mkdir(mode=0o700)
        if fault == 'nonempty' and len(calls) == 2:
            (directory / 'unexpected').touch()
        project = len(calls) if fault == 'drift' else 7
        return (0x200).to_bytes(4, 'little') + bytes(8) + project.to_bytes(4, 'little') + bytes(12)

    monkeypatch.setattr('fcntl.ioctl', get_attributes)
    _refused(lambda: authority.inspect_storage_project(probe))
    if fault in ('unsupported', 'mode', 'symlink'):
        assert not calls
    else:
        with pytest.raises(OSError):
            os.fstat(calls[0])


@pytest.mark.parametrize('missing', ['uname', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC'])
def test_storage_project_missing_platform_features(tmp_path, monkeypatch, missing):
    directory = _private_directory(tmp_path)
    with monkeypatch.context() as patch:
        patch.delattr(os, missing)
        _refused(lambda: authority.inspect_storage_project(directory))


def test_storage_directory_replaced_during_final_audit(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    old = tmp_path / 'original'
    scan = authority._store_names
    calls = 0

    def replace_after_scan(fd, **kwargs):
        nonlocal calls
        names = scan(fd, **kwargs)
        calls += 1
        if calls == 3:  # preliminary scan, pre-open audit, final audit
            directory.rename(old)
            directory.mkdir(mode=0o700)
        return names

    monkeypatch.setattr(authority, '_store_names', replace_after_scan)
    _invalid_existing_store(directory)
    assert calls == 3 and not os.listdir(directory)
    assert authority.verify_empty_store(old) == 'uninitialized'


def test_storage_contract_matches_actual_files_and_limits():
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    policy = inventory['runtime_policy_contract']['storage_enforcement']
    assert policy['members'] == [authority.DATABASE_NAME, authority.DATABASE_NAME + '-journal']
    assert policy['database_logical_max_bytes'] == authority.DATABASE_MAX_BYTES == 32 << 20
    assert policy['broker_RLIMIT_FSIZE'] == policy['journal_logical_max_bytes']
    assert policy['broker_RLIMIT_FSIZE'] == authority.JOURNAL_MAX_BYTES == 40 << 20
    assert policy['project_hard_bytes'] == authority.DIRECTORY_MAX_BYTES == 80 << 20
    assert policy['project_inode_hard_limit'] == 3
    assert policy['project_filesystems'] == ['ext4', 'xfs']


def _replace_metadata(monkeypatch, member, *, blocks=None, foreign=False):
    original = os.stat

    def changed(path, *args, **kwargs):
        item = original(path, *args, **kwargs)
        if path != member or kwargs.get('dir_fd') is None:
            return item
        fields = list(item)
        if foreign:
            fields[stat.ST_DEV] += 1
        return os.stat_result(fields, {'st_blocks': blocks})

    monkeypatch.setattr(os, 'stat', changed)


@pytest.mark.parametrize('extra', [0, 1])
def test_storage_counts_directory_allocation_even_on_cold_reopen(tmp_path, monkeypatch, extra):
    directory = _created(tmp_path)
    remaining = authority.DIRECTORY_MAX_BYTES // 512 - directory.stat().st_blocks
    _replace_metadata(monkeypatch, authority.DATABASE_NAME, blocks=remaining + extra)
    if extra:
        _invalid_existing_store(directory)
    else:
        assert authority.verify_empty_store(directory) == 'uninitialized'


@pytest.mark.parametrize('fault', ['missing', 'negative', 'allocated', 'foreign'])
def test_storage_journal_allocation_and_device_fail_closed(tmp_path, monkeypatch, fault):
    directory = _created(tmp_path)
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch))
    journal = directory / (authority.DATABASE_NAME + '-journal')
    try:
        journal.touch(mode=0o600)
        blocks = {'missing': None, 'negative': -1, 'allocated': 80 * 2048, 'foreign': 0}
        _replace_metadata(monkeypatch, journal.name, blocks=blocks[fault],
                          foreign=fault == 'foreign')
        _refused(lambda: authority._audit_writer_files(
            directory, writer._directory_fd, writer._file_fd, mutating=True))
    finally:
        journal.unlink()
        writer.close()


def test_storage_fourth_inode_refused_during_mutation(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch))
    try:
        (directory / (authority.DATABASE_NAME + '-journal')).touch(mode=0o600)
        (directory / 'extra').touch(mode=0o600)
        _refused(lambda: authority._audit_writer_files(
            directory, writer._directory_fd, writer._file_fd, mutating=True))
    finally:
        writer.close()


def test_storage_directory_sync_failure_after_schema_commit(tmp_path, monkeypatch):
    directory = _private_directory(tmp_path)
    calls = []

    def fault(fd):
        calls.append(os.fstat(fd).st_ino)
        raise OSError('synthetic sync failure')

    monkeypatch.setattr(os, 'fsync', fault)
    _refused(lambda: authority.create_empty_store(directory))
    _refused(lambda: authority.create_empty_store(directory))
    assert authority.verify_empty_store(directory) == 'uninitialized'
    assert calls == [directory.stat().st_ino]


def test_storage_directory_sync_failure_after_management_commit(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    calls = []

    def fault(fd):
        calls.append(fd)
        raise OSError('synthetic sync failure')

    monkeypatch.setattr(os, 'fsync', fault)
    try:
        _refused(lambda: writer.bootstrap_roe(_management_roe(binding)))
        assert writer.state == 'commit_unknown'
        _refused(lambda: writer.revoke_engagement(0))
        assert calls == [writer._directory_fd]
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert len(calls) == 1


def test_storage_real_sqlite_page_denial_preserves_store(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    before = database.read_bytes()
    connection = sqlite3.connect(database, isolation_level=None)
    try:
        authority._settings(connection, reopening=True)
        assert connection.execute('PRAGMA max_page_count').fetchone() == (8192,)
        assert connection.execute('PRAGMA synchronous').fetchone() == (3,)
        assert connection.execute('PRAGMA journal_mode').fetchone() == ('delete',)
        connection.execute('BEGIN IMMEDIATE')
        connection.execute('CREATE TABLE scratch (payload BLOB)')
        with pytest.raises(sqlite3.OperationalError) as exc:
            connection.execute('INSERT INTO scratch VALUES (zeroblob(?))',
                               (authority.DATABASE_MAX_BYTES,))
        assert exc.value.sqlite_errorcode == sqlite3.SQLITE_FULL
        assert not connection.in_transaction
    finally:
        connection.close()
    assert database.read_bytes() == before
    assert authority.verify_empty_store(directory) == 'uninitialized'


def test_storage_real_fsize_denial_is_child_local(tmp_path):
    # This isolated interpreter owns only a disposable sparse file. The
    # parent and SQLite are never subjected to the child's file size limit.
    path = _private_directory(tmp_path) / 'size-test'
    child = """
import errno, os, resource, signal, sys
limit = int(sys.argv[2])
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
fd = os.open(sys.argv[1], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
try:
    os.pwrite(fd, b'x', limit - 1)
    try:
        os.pwrite(fd, b'x', limit)
    except OSError as exc:
        if exc.errno != errno.EFBIG:
            raise
    else:
        sys.exit(1)
finally:
    os.close(fd)
"""
    subprocess.run([sys.executable, '-I', '-c', child, str(path),
                    str(authority.JOURNAL_MAX_BYTES)], check=True, timeout=10)
    assert path.stat().st_size == 40 << 20


def test_management_journal_quota_is_checked_without_opening_it(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    journal = directory / (authority.DATABASE_NAME + '-journal')
    try:
        with journal.open('wb') as stream:
            stream.truncate(authority.JOURNAL_MAX_BYTES + 1)
        os.chmod(journal, 0o600)
        _refused(lambda: authority._audit_writer_files(
            directory, writer._directory_fd, writer._file_fd,
            mutating=True))
    finally:
        journal.unlink()
        writer.close()
    assert authority.verify_empty_store(directory) == 'uninitialized'


def _insert(connection, table, values):
    fields = tuple(values)
    placeholders = ','.join('?' for _ in fields)
    connection.execute(
        f'INSERT INTO {table} ({",".join(fields)}) VALUES ({placeholders})',
        tuple(values[field] for field in fields))


def _event(kind, details, identifiers, sequence, predecessor, *, lease=False,
           revision=1, generation=0, transaction_id=None):
    record = {
        'schema_version': 's43-event-v1', 'event_id': _id(),
        'transaction_id': transaction_id or _id(), 'sequence': sequence,
        'previous_event_sha256': predecessor,
        'engagement_id': identifiers['engagement_id'], 'revision': revision,
        'generation': generation, 'actor_owner_id': identifiers['owner_id'],
        'actor_session_id': identifiers['session_id'],
        'operation_id': identifiers['operation_id'] if lease else None,
        'lease_id': identifiers['lease_id'] if lease else None,
        'recorded_utc': '2026-01-01T00:00:01.000000Z',
        'kind': kind, 'details': details,
    }
    frame = codec.encode_public_event(
        record, identifiers['engagement_id'], record['operation_id'],
        record['lease_id'], record['event_id'])
    row = {key: record[key] for key in (
        'sequence', 'event_id', 'previous_event_sha256', 'transaction_id',
        'engagement_id', 'revision', 'generation', 'actor_owner_id',
        'actor_session_id', 'operation_id', 'lease_id', 'recorded_utc', 'kind')}
    row['event_sha256'] = _hash(frame)
    row['canonical_record'] = frame
    return row


def _populated(tmp_path, *, first_budget=None):
    """Construct test-owned history; it does not represent broker observations."""
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    identifiers = {name: _id() for name in (
        'store_id', 'engagement_id', 'owner_id', 'session_id', 'broker_id',
        'operation_id', 'lease_id', 'approval_id', 'reviewer_id',
        'clock_epoch_id', 'credential_reference', 'reservation_id')}
    engagement = identifiers['engagement_id']
    roe = {
        'schema_version': 's43-roe-v1', 'engagement_id': engagement,
        'revision': 1, 'previous_revision_sha256': None,
        'included_operations': ['synthetic-service-status-v1'],
        'excluded_operations': [], 'allowed_fixture_ids': ['allowed'],
        'not_before_utc': '2026-01-01T00:00:00.000000Z',
        'expires_utc': '2026-01-02T00:00:00.000000Z',
        'active_operation_limit': 1,
        'budgets': {'actions': 64, 'connections': 64,
                    'inbound_tls_bytes': 1048576, 'outbound_tls_bytes': 524288,
                    'runtime_ms': 320000},
        'operation_profile_sha256': contract.ROE_PROFILE_SHA256,
        'runtime_lock_sha256': 'b' * 64, 'trust_sha256': 'c' * 64,
    }
    if first_budget is not None:
        roe['budgets'].update(first_budget)
    roe_frame = codec.encode_public_roe(roe, engagement)
    roe_digest = _hash(roe_frame)
    immutable = {
        'schema_version': 's43-lease-v1', 'engagement_id': engagement,
        'revision': 1, 'generation': 0, 'roe_sha256': roe_digest,
        'lease_id': identifiers['lease_id'], 'operation_id': identifiers['operation_id'],
        'broker_id': identifiers['broker_id'], 'store_owner_id': identifiers['owner_id'],
        'session_id': identifiers['session_id'], 'reviewer_id': identifiers['reviewer_id'],
        'approval_id': identifiers['approval_id'], 'clock_epoch_id': identifiers['clock_epoch_id'],
        'credential_reference': identifiers['credential_reference'],
        'fixture_id': 'allowed', 'review_view': 'terminal',
        'prepared_utc': '2026-01-01T00:00:01.000000Z',
        'expires_utc': '2026-01-01T00:00:30.000000Z',
        'action_sha256': 'a' * 64, 'request_template_sha256': 'd' * 64,
        'operation_profile_sha256': contract.ROE_PROFILE_SHA256,
        'runtime_lock_sha256': 'b' * 64, 'trust_sha256': 'c' * 64,
    }
    mutable = {key: None for key in authority._MUTABLE_LEASE_FIELDS}
    mutable.update(state='prepared', cancel_requested=False)
    lease = dict(immutable, **mutable)
    lease_frame = codec.encode_public_lease(
        lease, engagement, identifiers['operation_id'], identifiers['lease_id'])
    immutable_digest = _hash(json.dumps(
        immutable, ensure_ascii=True, sort_keys=True,
        separators=(',', ':')).encode('ascii'))
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        connection.execute('BEGIN IMMEDIATE;')
        _insert(connection, 'owners', {
            'owner_id': identifiers['owner_id'], 'session_id': identifiers['session_id'],
            'broker_id': identifiers['broker_id'], 'previous_owner_id': None,
            'cleanup_observation_id': None,
        })
        _insert(connection, 'roe_revisions', {
            'revision': 1, 'engagement_id': engagement, 'roe_sha256': roe_digest,
            'previous_revision': None, 'previous_revision_sha256': None,
            'not_before_utc': roe['not_before_utc'], 'expires_utc': roe['expires_utc'],
            **roe['budgets'], 'canonical_record': roe_frame,
        })
        first = _event('roe_adopted', {
            'previous_revision_sha256': None, 'roe_sha256': roe_digest,
        }, identifiers, 1, None)
        _insert(connection, 'transactions', {
            'transaction_id': first['transaction_id'], 'call_id': _id(),
            'first_sequence': 1, 'last_sequence': 1,
        })
        _insert(connection, 'events', first)
        _insert(connection, 'store_state', {
            'singleton': 1, 'schema_version': 1,
            'store_id': identifiers['store_id'], 'engagement_id': engagement,
            'current_revision': 1, 'generation': 0,
            'current_owner_id': identifiers['owner_id'], 'revoked': 0,
            'recovery_status': 'ready', 'last_event_sequence': 1,
            'last_event_sha256': first['event_sha256'], 'leases_allocated': 0,
            'lease_slots_allocated': 0, 'management_events_used': 1,
        })
        connection.execute('COMMIT;')
        connection.execute('BEGIN IMMEDIATE;')
        _insert(connection, 'leases', {
            **{key: int(value) if key == 'cancel_requested' else value
               for key, value in lease.items()},
            'immutable_sha256': immutable_digest, 'canonical_record': lease_frame,
        })
        second = _event('lease_prepared', {
            'lease_binding_sha256': immutable_digest,
        }, identifiers, 2, first['event_sha256'], lease=True)
        _insert(connection, 'transactions', {
            'transaction_id': second['transaction_id'], 'call_id': _id(),
            'first_sequence': 2, 'last_sequence': 2,
        })
        _insert(connection, 'events', second)
        connection.execute(
            'UPDATE store_state SET last_event_sequence=2, last_event_sha256=?, '
            'leases_allocated=1, lease_slots_allocated=8 WHERE singleton=1',
            (second['event_sha256'],))
        connection.execute('COMMIT;')
        lease.update(state='reserved', reservation_id=identifiers['reservation_id'],
                     operation_started_ns=0, work_deadline_ns=4000000000,
                     cleanup_deadline_ns=5000000000)
        reserved_frame = codec.encode_public_lease(
            lease, engagement, identifiers['operation_id'], identifiers['lease_id'])
        vector = {'actions': 1, 'connections': 1, 'inbound_tls_bytes': 16384,
                  'outbound_tls_bytes': 8192, 'runtime_ms': 5000}
        third = _event('allowance_reserved', {
            'reservation_id': identifiers['reservation_id'],
            'operation_started_ns': 0, 'work_deadline_ns': 4000000000,
            'cleanup_deadline_ns': 5000000000,
            'reserved': vector, 'usage_after': vector,
        }, identifiers, 3, second['event_sha256'], lease=True)
        connection.execute('BEGIN IMMEDIATE;')
        _insert(connection, 'reservations', {
            'reservation_id': identifiers['reservation_id'],
            'lease_id': identifiers['lease_id'],
            'operation_id': identifiers['operation_id'],
            'event_id': third['event_id'], **vector,
        })
        connection.execute(
            'UPDATE leases SET state=?, reservation_id=?, operation_started_ns=?, '
            'work_deadline_ns=?, cleanup_deadline_ns=?, canonical_record=? '
            'WHERE lease_id=?',
            ('reserved', identifiers['reservation_id'], 0, 4000000000,
             5000000000, reserved_frame, identifiers['lease_id']))
        _insert(connection, 'transactions', {
            'transaction_id': third['transaction_id'], 'call_id': _id(),
            'first_sequence': 3, 'last_sequence': 3,
        })
        _insert(connection, 'events', third)
        connection.execute(
            'UPDATE store_state SET last_event_sequence=3, last_event_sha256=? '
            'WHERE singleton=1', (third['event_sha256'],))
        connection.execute('COMMIT;')
    return directory, identifiers


def _completed(tmp_path, *, outcome='tls_refused', recover_before_completion=False,
               release_after_result=False):
    """Extend the test-owned reservation with an observed pre-release refusal."""
    directory, identifiers = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    relation = {
        'ready': ('recon-owned-status-v1', 'ready', 200),
        'degraded': ('recon-owned-status-v1', 'degraded', 200),
        'authentication_refused': (None, None, 401),
        'authorization_refused': (None, None, 403),
        'tls_refused': (None, None, None),
    }[outcome]
    result = {
        'schema_version': '1', 'operation_id': identifiers['operation_id'],
        'outcome': outcome, 'service_identifier': relation[0],
        'service_status': relation[1], 'http_status': relation[2],
    }
    result_frame = codec.encode_public_result(result, identifiers['operation_id'])
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        head = connection.execute(
            'SELECT last_event_sha256 FROM store_state WHERE singleton=1').fetchone()[0]
        observed = _event('result_observed', {'result': result}, identifiers,
                          4, head, lease=True)
        connection.execute('BEGIN IMMEDIATE;')
        _insert(connection, 'transactions', {
            'transaction_id': observed['transaction_id'], 'call_id': _id(),
            'first_sequence': 4, 'last_sequence': 4,
        })
        _insert(connection, 'events', observed)
        connection.execute(
            'UPDATE store_state SET last_event_sequence=4, last_event_sha256=? '
            'WHERE singleton=1', (observed['event_sha256'],))
        connection.execute('COMMIT;')
        next_sequence = 5
        predecessor = observed['event_sha256']
        if recover_before_completion:
            old_owner_id = identifiers['owner_id']
            recovered_ids = dict(identifiers, owner_id=_id(), session_id=_id(),
                                 broker_id=_id())
            cleanup_observation_id = _id()
            recovered = _event('owner_recovered', {
                'previous_owner_id': old_owner_id,
                'cleanup_observation_id': cleanup_observation_id,
            }, recovered_ids, 5, predecessor)
            lease = json.loads(connection.execute(
                'SELECT canonical_record FROM leases WHERE lease_id=?',
                (identifiers['lease_id'],)).fetchone()[0])
            lease['cancel_requested'] = True
            cancelled_frame = codec.encode_public_lease(
                lease, identifiers['engagement_id'], identifiers['operation_id'],
                identifiers['lease_id'])
            connection.execute('BEGIN IMMEDIATE;')
            _insert(connection, 'owners', {
                'owner_id': recovered_ids['owner_id'],
                'session_id': recovered_ids['session_id'],
                'broker_id': recovered_ids['broker_id'],
                'previous_owner_id': old_owner_id,
                'cleanup_observation_id': cleanup_observation_id,
            })
            connection.execute(
                'UPDATE leases SET cancel_requested=1, canonical_record=? '
                'WHERE lease_id=?', (cancelled_frame, identifiers['lease_id']))
            _insert(connection, 'transactions', {
                'transaction_id': recovered['transaction_id'], 'call_id': _id(),
                'first_sequence': 5, 'last_sequence': 5,
            })
            _insert(connection, 'events', recovered)
            connection.execute(
                'UPDATE store_state SET current_owner_id=?, recovery_status="recovering", '
                'last_event_sequence=5, last_event_sha256=?, management_events_used=2 '
                'WHERE singleton=1',
                (recovered_ids['owner_id'], recovered['event_sha256']))
            connection.execute('COMMIT;')
            identifiers = recovered_ids
            predecessor = recovered['event_sha256']
            next_sequence = 6
        if release_after_result:
            lease = json.loads(connection.execute(
                'SELECT canonical_record FROM leases WHERE lease_id=?',
                (identifiers['lease_id'],)).fetchone()[0])
            released = _event('credential_released', {
                'reservation_id': identifiers['reservation_id'],
                'tls_observation_id': _id(),
            }, identifiers, next_sequence, predecessor, lease=True)
            lease.update(state='released', release_event_id=released['event_id'])
            released_frame = codec.encode_public_lease(
                lease, identifiers['engagement_id'], identifiers['operation_id'],
                identifiers['lease_id'])
            connection.execute('BEGIN IMMEDIATE;')
            connection.execute(
                'UPDATE leases SET state="released", release_event_id=?, '
                'canonical_record=? WHERE lease_id=?',
                (released['event_id'], released_frame, identifiers['lease_id']))
            _insert(connection, 'transactions', {
                'transaction_id': released['transaction_id'], 'call_id': _id(),
                'first_sequence': next_sequence, 'last_sequence': next_sequence,
            })
            _insert(connection, 'events', released)
            connection.execute(
                'UPDATE store_state SET last_event_sequence=?, last_event_sha256=? '
                'WHERE singleton=1', (next_sequence, released['event_sha256']))
            connection.execute('COMMIT;')
            predecessor = released['event_sha256']
            next_sequence += 1
        recorded = _event('result_recorded', {
            'observation_event_id': observed['event_id'],
            'result_sha256': _hash(result_frame),
        }, identifiers, next_sequence, predecessor, lease=True)
        closed = _event('lease_closed', {
            'cleanup_observation_id': _id(), 'close_kind': 'completed',
            'completion_event_id': recorded['event_id'],
        }, identifiers, next_sequence + 1, recorded['event_sha256'], lease=True,
            transaction_id=recorded['transaction_id'])
        lease = json.loads(connection.execute(
            'SELECT canonical_record FROM leases WHERE lease_id=?',
            (identifiers['lease_id'],)).fetchone()[0])
        lease.update(state='closed', close_kind='completed',
                     completion_event_id=recorded['event_id'],
                     closure_event_id=closed['event_id'])
        lease_frame = codec.encode_public_lease(
            lease, identifiers['engagement_id'], identifiers['operation_id'],
            identifiers['lease_id'])
        connection.execute('BEGIN IMMEDIATE;')
        connection.execute(
            'UPDATE leases SET state="closed", close_kind="completed", '
            'completion_event_id=?, closure_event_id=?, canonical_record=? '
            'WHERE lease_id=?',
            (recorded['event_id'], closed['event_id'], lease_frame,
             identifiers['lease_id']))
        _insert(connection, 'transactions', {
            'transaction_id': recorded['transaction_id'], 'call_id': _id(),
            'first_sequence': next_sequence, 'last_sequence': next_sequence + 1,
        })
        _insert(connection, 'events', recorded)
        _insert(connection, 'events', closed)
        status_update = ', recovery_status="ready"' if recover_before_completion else ''
        connection.execute(
            'UPDATE store_state SET last_event_sequence=?, last_event_sha256=? '
            f'{status_update} WHERE singleton=1',
            (next_sequence + 1, closed['event_sha256']))
        connection.execute('COMMIT;')
    return directory, identifiers


def _released_completion(tmp_path, *, cancel_before_completion=False):
    """Test-owned event chain with a release, exchange and ready observation."""
    directory, identifiers = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    operation_id = identifiers['operation_id']
    lease_id = identifiers['lease_id']
    engagement_id = identifiers['engagement_id']
    result = {
        'schema_version': '1', 'operation_id': operation_id,
        'outcome': 'ready', 'service_identifier': 'recon-owned-status-v1',
        'service_status': 'ready', 'http_status': 200,
    }
    result_frame = codec.encode_public_result(result, operation_id)
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        lease = json.loads(connection.execute(
            'SELECT canonical_record FROM leases WHERE lease_id=?',
            (lease_id,)).fetchone()[0])
        sequence = 3
        predecessor = connection.execute(
            'SELECT last_event_sha256 FROM store_state WHERE singleton=1').fetchone()[0]

        def next_event(kind, details):
            nonlocal sequence, predecessor
            sequence += 1
            event = _event(kind, details, identifiers, sequence, predecessor, lease=True)
            predecessor = event['event_sha256']
            return event

        def append_one(event, lease_update=None):
            connection.execute('BEGIN IMMEDIATE;')
            if lease_update is not None:
                lease_update()
            _insert(connection, 'transactions', {
                'transaction_id': event['transaction_id'], 'call_id': _id(),
                'first_sequence': event['sequence'], 'last_sequence': event['sequence'],
            })
            _insert(connection, 'events', event)
            connection.execute(
                'UPDATE store_state SET last_event_sequence=?, last_event_sha256=? '
                'WHERE singleton=1', (event['sequence'], event['event_sha256']))
            connection.execute('COMMIT;')

        released = next_event('credential_released', {
            'reservation_id': identifiers['reservation_id'],
            'tls_observation_id': _id(),
        })
        lease.update(state='released', release_event_id=released['event_id'])
        release_frame = codec.encode_public_lease(
            lease, engagement_id, operation_id, lease_id)
        append_one(released, lambda: connection.execute(
            'UPDATE leases SET state="released", release_event_id=?, '
            'canonical_record=? WHERE lease_id=?',
            (released['event_id'], release_frame, lease_id)))
        exchange = next_event('exchange_observed', {
            'phase': 'pre_write', 'progress_observation_id': _id(),
            'release_event_id': released['event_id'],
        })
        append_one(exchange)
        observed = next_event('result_observed', {'result': result})
        append_one(observed)
        if cancel_before_completion:
            cancelled = next_event('cancellation_requested', {
                'reason': 'operator_cancel',
            })
            lease['cancel_requested'] = True
            cancelled_frame = codec.encode_public_lease(
                lease, engagement_id, operation_id, lease_id)
            append_one(cancelled, lambda: connection.execute(
                'UPDATE leases SET cancel_requested=1, canonical_record=? '
                'WHERE lease_id=?', (cancelled_frame, lease_id)))
        recorded = next_event('result_recorded', {
            'observation_event_id': observed['event_id'],
            'result_sha256': _hash(result_frame),
        })
        sequence += 1
        closed = _event('lease_closed', {
            'cleanup_observation_id': _id(), 'close_kind': 'completed',
            'completion_event_id': recorded['event_id'],
        }, identifiers, sequence, recorded['event_sha256'], lease=True,
            transaction_id=recorded['transaction_id'])
        lease.update(state='closed', close_kind='completed',
                     completion_event_id=recorded['event_id'],
                     closure_event_id=closed['event_id'])
        close_frame = codec.encode_public_lease(
            lease, engagement_id, operation_id, lease_id)
        connection.execute('BEGIN IMMEDIATE;')
        connection.execute(
            'UPDATE leases SET state="closed", close_kind="completed", '
            'completion_event_id=?, closure_event_id=?, canonical_record=? '
            'WHERE lease_id=?',
            (recorded['event_id'], closed['event_id'], close_frame, lease_id))
        _insert(connection, 'transactions', {
            'transaction_id': recorded['transaction_id'], 'call_id': _id(),
            'first_sequence': recorded['sequence'], 'last_sequence': closed['sequence'],
        })
        _insert(connection, 'events', recorded)
        _insert(connection, 'events', closed)
        connection.execute(
            'UPDATE store_state SET last_event_sequence=?, last_event_sha256=? '
            'WHERE singleton=1', (closed['sequence'], closed['event_sha256']))
        connection.execute('COMMIT;')
    return directory


def test_exact_ddl_is_embedded_without_runtime_inventory_lookup():
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    assert list(authority.DDL) == inventory['authority_sql_contract']['ddl_statements']
    assert len(authority.DDL) == 42
    assert set(authority._CONSISTENCY_SQL) == set(
        inventory['authority_sql_contract']['transaction_sql']['precommit_checks'].values())
    assert authority._ROW_CAPS == {
        table: details['row_cap']
        for table, details in inventory['authority_storage_contract']['tables'].items()
    }


def test_create_and_reopen_private_empty_store(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}
    before = (database.read_bytes(), database.stat().st_mtime_ns)
    assert authority.verify_empty_store(directory) == 'uninitialized'
    assert (database.read_bytes(), database.stat().st_mtime_ns) == before
    with sqlite3.connect(database) as connection:
        assert connection.execute('SELECT count(*) FROM store_state').fetchone() == (0,)
        assert connection.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert connection.execute('PRAGMA page_size').fetchone() == (4096,)
        assert connection.execute('PRAGMA journal_mode').fetchone() == ('delete',)


def test_missing_or_preexisting_database_is_unavailable(tmp_path):
    directory = _private_directory(tmp_path)
    _invalid_existing_store(directory)
    assert authority.create_empty_store(directory) == 'uninitialized'
    _refused(lambda: authority.create_empty_store(directory))
    assert authority.verify_empty_store(directory) == 'uninitialized'


@pytest.mark.parametrize('variation', ['relative', 'directory_mode', 'directory_link',
                                      'database_mode', 'database_link', 'database_hardlink'])
def test_path_mode_and_link_refusals(tmp_path, variation):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    candidate = directory
    if variation == 'relative':
        candidate = Path('owned')
    elif variation == 'directory_mode':
        directory.chmod(0o755)
    elif variation == 'directory_link':
        candidate = tmp_path / 'alias'
        candidate.symlink_to(directory, target_is_directory=True)
    elif variation == 'database_mode':
        database.chmod(0o644)
    elif variation == 'database_link':
        moved = tmp_path / 'database-copy.sqlite3'
        database.rename(moved)
        database.symlink_to(moved)
    elif variation == 'database_hardlink':
        os.link(database, tmp_path / 'database-hardlink.sqlite3')
    _invalid_existing_store(candidate)


@pytest.mark.parametrize('extra_name', ['authority.sqlite3-journal', 'authority.sqlite3-wal',
                                       'unexpected'])
def test_unexpected_or_orphan_sidecar_is_unavailable(tmp_path, extra_name):
    directory = _created(tmp_path)
    (directory / extra_name).write_bytes(b'orphan')
    _invalid_existing_store(directory)


def test_fifo_database_name_refuses_without_blocking(tmp_path):
    directory = _private_directory(tmp_path)
    os.mkfifo(directory / authority.DATABASE_NAME, 0o600)
    script = (
        'import sys\n'
        'from recon_cockpit_synthetic.authority import '
        'AuthorityStoreUnavailable, verify_empty_store\n'
        'try:\n'
        '    verify_empty_store(sys.argv[1])\n'
        'except AuthorityStoreUnavailable as error:\n'
        '    assert str(error) == "authority_store_unavailable"\n'
        'else:\n'
        '    raise AssertionError("FIFO admitted")\n'
    )
    result = subprocess.run([sys.executable, '-c', script, str(directory)],
                            capture_output=True, text=True, timeout=3)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('mutation', ['extra_table', 'dropped_trigger', 'damaged_header'])
def test_schema_mutation_and_corruption_fail_closed(tmp_path, mutation):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    if mutation == 'damaged_header':
        with database.open('r+b') as output:
            output.write(b'corrupt SQLite db')
    else:
        with sqlite3.connect(database) as connection:
            if mutation == 'extra_table':
                connection.execute('CREATE TABLE injected(value TEXT)')
            else:
                connection.execute('DROP TRIGGER events_no_delete')
    _invalid_existing_store(directory)


def test_persistent_page_size_mismatch_is_unavailable(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA page_size=8192')
        connection.execute('VACUUM')
        assert connection.execute('PRAGMA page_size').fetchone() == (8192,)
    _invalid_existing_store(directory)


def test_persistent_journal_mode_mismatch_is_unavailable(tmp_path):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        assert connection.execute('PRAGMA journal_mode=WAL').fetchone() == ('wal',)
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}
    _invalid_existing_store(directory)
    with sqlite3.connect(database) as connection:
        assert connection.execute('PRAGMA journal_mode').fetchone() == ('wal',)


def test_same_byte_inode_replacement_during_connect_is_unavailable(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    replacement = tmp_path / 'replacement.sqlite3'
    shutil.copy2(database, replacement)
    original_connect = sqlite3.connect
    replaced = False

    def replace_before_sqlite_open(path, *args, **kwargs):
        nonlocal replaced
        if not replaced and str(path).startswith('file:/proc/self/fd/'):
            os.replace(replacement, database)
            replaced = True
        return original_connect(path, *args, **kwargs)

    monkeypatch.setattr(authority.sqlite3, 'connect', replace_before_sqlite_open)
    _invalid_existing_store(directory)
    assert replaced


def test_populated_cold_inspection_is_read_only_and_not_empty_authority(tmp_path):
    directory, _ = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    before = (database.read_bytes(), database.stat().st_mtime_ns)
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert (database.read_bytes(), database.stat().st_mtime_ns) == before
    _invalid_existing_store(directory)


def test_cold_inspection_refuses_empty_or_sidecar_store(tmp_path):
    directory = _created(tmp_path)
    _refused(lambda: authority.inspect_populated_store(directory))
    (directory / 'authority.sqlite3-journal').write_bytes(b'orphan')
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_retains_prior_usage_when_new_roe_lowers_ceiling(tmp_path):
    directory, identifiers = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        previous = connection.execute(
            'SELECT roe_sha256, canonical_record FROM roe_revisions WHERE revision=1').fetchone()
        head = connection.execute(
            'SELECT last_event_sha256 FROM store_state WHERE singleton=1').fetchone()[0]
        new_roe = json.loads(previous[1])
        new_roe['revision'] = 2
        new_roe['previous_revision_sha256'] = previous[0]
        new_roe['budgets'] = dict.fromkeys(new_roe['budgets'], 0)
        frame = codec.encode_public_roe(new_roe, identifiers['engagement_id'])
        digest = _hash(frame)
        adopted = _event('roe_adopted', {
            'previous_revision_sha256': previous[0], 'roe_sha256': digest,
        }, identifiers, 4, head, revision=2, generation=1)
        lease_id = identifiers['lease_id']
        lease = json.loads(connection.execute(
            'SELECT canonical_record FROM leases WHERE lease_id=?',
            (lease_id,)).fetchone()[0])
        lease['cancel_requested'] = True
        canceled_frame = codec.encode_public_lease(
            lease, identifiers['engagement_id'], identifiers['operation_id'], lease_id)
        connection.execute('BEGIN IMMEDIATE;')
        _insert(connection, 'roe_revisions', {
            'revision': 2, 'engagement_id': identifiers['engagement_id'],
            'roe_sha256': digest, 'previous_revision': 1,
            'previous_revision_sha256': previous[0],
            'not_before_utc': new_roe['not_before_utc'],
            'expires_utc': new_roe['expires_utc'], **new_roe['budgets'],
            'canonical_record': frame,
        })
        connection.execute(
            'UPDATE leases SET cancel_requested=1, canonical_record=? '
            'WHERE lease_id=?', (canceled_frame, lease_id))
        _insert(connection, 'transactions', {
            'transaction_id': adopted['transaction_id'], 'call_id': _id(),
            'first_sequence': 4, 'last_sequence': 4,
        })
        _insert(connection, 'events', adopted)
        connection.execute(
            'UPDATE store_state SET current_revision=2, generation=1, '
            'last_event_sequence=4, last_event_sha256=?, management_events_used=2 '
            'WHERE singleton=1', (adopted['event_sha256'],))
        connection.execute('COMMIT;')
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


def test_cold_inspection_refuses_reservation_over_original_roe_budget(tmp_path):
    directory, _ = _populated(tmp_path, first_budget={'actions': 0})
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_accepts_structural_pre_release_completion(tmp_path):
    directory, _ = _completed(tmp_path)
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


@pytest.mark.parametrize('outcome', [
    'ready', 'degraded', 'authentication_refused', 'authorization_refused',
])
def test_cold_inspection_refuses_useful_result_without_release_exchange(tmp_path, outcome):
    directory, _ = _completed(tmp_path, outcome=outcome)
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_accepts_completed_released_result_structure(tmp_path):
    directory = _released_completion(tmp_path)
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


def test_cold_inspection_refuses_useful_completion_after_cancellation(tmp_path):
    directory = _released_completion(tmp_path, cancel_before_completion=True)
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_refuses_old_owner_completion_after_recovery(tmp_path):
    directory, _ = _completed(tmp_path, recover_before_completion=True)
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_refuses_release_after_pre_release_result(tmp_path):
    directory, _ = _completed(tmp_path, release_after_result=True)
    _refused(lambda: authority.inspect_populated_store(directory))


def _rewrite_event(connection, sequence, changes):
    original = connection.execute(
        'SELECT canonical_record FROM events WHERE sequence=?', (sequence,)).fetchone()[0]
    record = json.loads(original)
    changes(record)
    frame = codec.encode_public_event(
        record, record['engagement_id'], record['operation_id'], record['lease_id'],
        record['event_id'])
    digest = _hash(frame)
    _alter_protected(connection, 'events_no_update',
                     'UPDATE events SET canonical_record=?, event_sha256=?, '
                     'previous_event_sha256=?, transaction_id=? WHERE sequence=?',
                     (frame, digest, record['previous_event_sha256'],
                      record['transaction_id'], sequence))
    return digest


def test_cold_inspection_refuses_wrong_recorded_result_digest(tmp_path):
    directory, _ = _completed(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        new_fifth = _rewrite_event(
            connection, 5,
            lambda record: record['details'].__setitem__('result_sha256', 'f' * 64))
        new_sixth = _rewrite_event(
            connection, 6,
            lambda record: record.__setitem__('previous_event_sha256', new_fifth))
        connection.execute('UPDATE store_state SET last_event_sha256=? WHERE singleton=1',
                           (new_sixth,))
    _refused(lambda: authority.inspect_populated_store(directory))


def test_cold_inspection_refuses_split_completion_transaction(tmp_path):
    directory, _ = _completed(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        original_tx = connection.execute(
            'SELECT transaction_id FROM events WHERE sequence=5').fetchone()[0]
        new_tx = _id()
        _insert(connection, 'transactions', {
            'transaction_id': new_tx, 'call_id': _id(),
            'first_sequence': 6, 'last_sequence': 6,
        })
        _alter_protected(connection, 'transactions_no_update',
                         'UPDATE transactions SET last_sequence=5 '
                         'WHERE transaction_id=?', (original_tx,))
        new_head = _rewrite_event(
            connection, 6, lambda record: record.__setitem__('transaction_id', new_tx))
        connection.execute('UPDATE store_state SET last_event_sha256=? WHERE singleton=1',
                           (new_head,))
    _refused(lambda: authority.inspect_populated_store(directory))


@pytest.mark.parametrize('damage', ['duplicate_kind', 'reversed_lifecycle'])
def test_lease_semantic_verifier_rejects_event_order_without_sql_help(tmp_path, damage):
    directory, _ = _populated(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        state = authority._bounded_rows(connection, 'store_state')[0]
        revisions = authority._verify_revisions(
            authority._bounded_rows(connection, 'roe_revisions'), state)
        owners = {row['owner_id']: row for row in authority._bounded_rows(connection, 'owners')}
        _, events = authority._verify_events(
            authority._bounded_rows(connection, 'events'), state, revisions, owners)
        lease_rows = authority._bounded_rows(connection, 'leases')
    if damage == 'duplicate_kind':
        prepared = next(event for event in events.values() if event['kind'] == 'lease_prepared')
        duplicate = dict(prepared, event_id=_id(), sequence=4)
        events[duplicate['event_id']] = duplicate
    else:
        reserved = next(event for event in events.values() if event['kind'] == 'allowance_reserved')
        reserved['sequence'] = 1
    _refused(lambda: authority._verify_leases(lease_rows, state, revisions, events))


def test_lease_semantic_verifier_refuses_old_lease_event_after_recovery(tmp_path):
    directory, identifiers = _populated(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        state = authority._bounded_rows(connection, 'store_state')[0]
        revisions = authority._verify_revisions(
            authority._bounded_rows(connection, 'roe_revisions'), state)
        owners = {row['owner_id']: row for row in authority._bounded_rows(connection, 'owners')}
        _, events = authority._verify_events(
            authority._bounded_rows(connection, 'events'), state, revisions, owners)
        lease_rows = authority._bounded_rows(connection, 'leases')
    prepared = next(event for event in events.values() if event['kind'] == 'lease_prepared')
    recovered = dict(prepared, event_id=_id(), sequence=4, kind='owner_recovered',
                     lease_id=None, operation_id=None)
    events[recovered['event_id']] = recovered
    assert authority._verify_leases(lease_rows, state, revisions, events)
    lease = json.loads(lease_rows[0]['canonical_record'])
    lease['cancel_requested'] = True
    lease_rows[0]['cancel_requested'] = 1
    lease_rows[0]['canonical_record'] = codec.encode_public_lease(
        lease, identifiers['engagement_id'], identifiers['operation_id'],
        identifiers['lease_id'])
    cancelled = dict(prepared, event_id=_id(), sequence=5,
                     kind='cancellation_requested', details={'reason': 'operator_cancel'})
    events[cancelled['event_id']] = cancelled
    _refused(lambda: authority._verify_leases(lease_rows, state, revisions, events))


def _alter_protected(connection, trigger_names, sql, parameters=()):
    if isinstance(trigger_names, str):
        trigger_names = (trigger_names,)
    originals = [connection.execute(
        'SELECT sql FROM sqlite_schema WHERE type="trigger" AND name=?',
        (name,)).fetchone()[0] for name in trigger_names]
    for name in trigger_names:
        connection.execute(f'DROP TRIGGER {name}')
    connection.execute(sql, parameters)
    for original in originals:
        connection.execute(original)


@pytest.mark.parametrize('damage', [
    'roe_projection', 'event_bytes', 'event_chain', 'transaction_range',
    'lease_binding', 'reservation_link', 'usage_after', 'head',
])
def test_populated_cold_inspection_refuses_inconsistent_history(tmp_path, damage):
    directory, identifiers = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database) as connection:
        if damage == 'roe_projection':
            _alter_protected(connection, 'roe_revisions_no_update',
                             'UPDATE roe_revisions SET actions=63 WHERE revision=1')
        elif damage == 'event_bytes':
            _alter_protected(connection, 'events_no_update',
                             'UPDATE events SET canonical_record=? WHERE sequence=2',
                             (b'invalid',))
        elif damage == 'event_chain':
            _alter_protected(connection, 'events_no_update',
                             'UPDATE events SET previous_event_sha256=? WHERE sequence=3',
                             ('f' * 64,))
        elif damage == 'transaction_range':
            _alter_protected(connection, 'transactions_no_update',
                             'UPDATE transactions SET first_sequence=1 WHERE first_sequence=2')
        elif damage == 'lease_binding':
            _alter_protected(connection, ('lease_immutable', 'lease_transition'),
                             'UPDATE leases SET immutable_sha256=? WHERE lease_id=?',
                             ('f' * 64, identifiers['lease_id']))
        elif damage == 'reservation_link':
            _alter_protected(connection, 'reservations_no_update',
                             'UPDATE reservations SET reservation_id=?', (_id(),))
        elif damage == 'usage_after':
            row = connection.execute(
                'SELECT canonical_record FROM events WHERE sequence=3').fetchone()
            event = json.loads(row[0])
            event['details']['usage_after']['actions'] = 2
            frame = json.dumps(event, ensure_ascii=True, sort_keys=True,
                               separators=(',', ':')).encode('ascii')
            digest = _hash(frame)
            _alter_protected(connection, 'events_no_update',
                             'UPDATE events SET canonical_record=?, event_sha256=? '
                             'WHERE sequence=3', (frame, digest))
            connection.execute('UPDATE store_state SET last_event_sha256=? '
                               'WHERE singleton=1', (digest,))
        else:
            connection.execute('UPDATE store_state SET last_event_sequence=4 '
                               'WHERE singleton=1')
    _refused(lambda: authority.inspect_populated_store(directory))
