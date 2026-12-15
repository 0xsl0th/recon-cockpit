"""Portable checks for the uninitialized S4.3 disk-store foundation."""

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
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

    def identifier(key):
        return identifiers[key] if key in identifiers else _id()

    manifest = {
        'owner_id': identifier('owner_id'),
        'session_id': identifier('session_id'),
        'broker_instance_id': identifier('broker_id'),
        'engagement_id': identifier('engagement_id'),
        'clock_epoch_id': identifier('clock_epoch_id'),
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


def _next_policy(connection, **changes):
    frame, = connection.execute(
        'SELECT canonical_record FROM roe_revisions ORDER BY revision DESC LIMIT 1').fetchone()
    record = json.loads(frame)
    record.update(revision=record['revision'] + 1, previous_revision_sha256=_hash(frame))
    record.update(changes)
    return codec.encode_public_roe(record, record['engagement_id'])


def _generation_snapshot(connection):
    return {name: connection.execute(f'SELECT * FROM {name} ORDER BY rowid').fetchall()
            for name in authority._TABLES}


def _generation_store(tmp_path):
    # The current reservation and the other prepared lease must both be
    # invalidated. Reducing the policy ceiling cannot refund the reservation.
    directory, ids = _populated(tmp_path)
    db = sqlite3.connect(directory / authority.DATABASE_NAME, isolation_level=None)
    try:
        db.execute('PRAGMA foreign_keys=ON;')
        digest, = db.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()
        sibling = dict(ids, lease_id=_id(), operation_id=_id(), reservation_id=_id(),
                       approval_id=_id(), credential_reference=_id())
        _append_reservation(db, sibling, digest, prepared_only=True)
        policy = _next_policy(db, budgets={key: 0 for key, _ in contract.EVENT_BUDGET_VECTOR})
    finally:
        db.close()
    return directory, ids, policy


def check_generation_race(tmp_path, monkeypatch, winner):
    """Two real SQLite transactions. Only the owner origin and clock are simulated."""
    assert winner in ('adopt_roe', 'revoke_engagement')
    loser = 'revoke_engagement' if winner == 'adopt_roe' else 'adopt_roe'
    directory, ids, policy = _generation_store(tmp_path)
    binding = _management_binding(monkeypatch, ids)
    barrier = threading.Barrier(2, timeout=10)
    confirmed = threading.Event()
    trace = []
    outcome = []
    gates = (authority._ADOPT_GENERATION_GATE, authority._REVOKE_GENERATION_GATE)

    class Instrumented:
        def __init__(self, connection, method):
            self.db = connection
            self.method = method

        def execute(self, sql, params=()):
            method = self.method
            if sql == 'BEGIN IMMEDIATE;':
                trace.append((method, 'waiting'))
                barrier.wait()
                if method == loser:
                    assert confirmed.wait(10)
            cursor = self.db.execute(sql, params)
            if sql in ('BEGIN IMMEDIATE;', 'BEGIN;', 'COMMIT;', 'ROLLBACK;'):
                trace.append((method, sql))
            if sql in gates:
                assert sql == gates[int(method == 'revoke_engagement')]
                assert params['expected_generation'] == 0
                if method == 'adopt_roe':
                    assert params['expected_revision'] == 1

                class Predicate:
                    def fetchall(self):
                        rows = cursor.fetchall()
                        trace.append((method, len(rows)))
                        return rows

                return Predicate()
            return cursor

    def contend(store, method):
        assert store.state == 'ready'
        db = store._connection
        assert db.execute('PRAGMA busy_timeout').fetchone() == (0,)
        assert db.execute('PRAGMA foreign_keys').fetchone() == (1,)
        store._connection = Instrumented(db, method)
        try:
            if method == 'adopt_roe':
                return store.adopt_roe(policy, 1, 0)
            return store.revoke_engagement(0)
        finally:
            store._connection = db

    primary = authority._ManagementStore(directory, binding)

    def stale_call():
        try:
            secondary = authority._ManagementStore(directory, binding)
            try:
                assert secondary._connection is not primary_connection
                with pytest.raises(authority._ManagementRefused):
                    contend(secondary, loser)
                assert not secondary._connection.in_transaction
                assert secondary._connection.total_changes == 0
                outcome.append(_generation_snapshot(secondary._connection))
            finally:
                secondary.close()
        except BaseException as error:
            barrier.abort()
            outcome.append(error)

    try:
        primary_connection = primary._connection
        before = _generation_snapshot(primary_connection)
        contender = threading.Thread(target=stale_call)
        contender.start()
        try:
            result = contend(primary, winner)
            assert not primary_connection.in_transaction
            committed = _generation_snapshot(primary_connection)
            trace.append((winner, 'confirmed'))
            confirmed.set()
        finally:
            if not confirmed.is_set():
                barrier.abort()
            contender.join(timeout=12)
            assert not contender.is_alive()
        assert len(outcome) == 1
        if isinstance(outcome[0], BaseException):
            raise outcome[0]
        assert outcome[0] == committed == _generation_snapshot(primary_connection)
    finally:
        primary.close()

    assert sorted(trace[:2]) == [('adopt_roe', 'waiting'), ('revoke_engagement', 'waiting')]
    assert trace[2:] == [
        (winner, 'BEGIN IMMEDIATE;'), (winner, 1), (winner, 'COMMIT;'),
        (winner, 'BEGIN;'), (winner, 'ROLLBACK;'), (winner, 'confirmed'),
        (loser, 'BEGIN IMMEDIATE;'), (loser, 0), (loser, 'ROLLBACK;')]
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}
    db = sqlite3.connect((directory / authority.DATABASE_NAME).as_uri() + '?mode=ro', uri=True)
    try:
        assert _generation_snapshot(db) == committed
        assert committed['reservations'] == before['reservations'] and len(before['reservations']) == 1
        assert committed['owners'] == before['owners']
        for table in ('transactions', 'events'):
            assert len(committed[table]) == 5 and committed[table][:-1] == before[table]
        assert db.execute('SELECT state, cancel_requested, generation, revision, release_event_id '
                          'FROM leases ORDER BY state').fetchall() == [
                              ('prepared', 1, 0, 1, None), ('reserved', 1, 0, 1, None)]
        revoked = int(winner == 'revoke_engagement')
        revision = 2 - revoked
        assert db.execute(
            'SELECT current_revision, generation, revoked, management_events_used, '
            'last_event_sequence, last_event_sha256 FROM store_state').fetchall() == [
                (revision, 1, revoked, 2, 5, result['event_sha256'])]
        assert result['event_sequence'] == 5
        events = db.execute('SELECT canonical_record FROM events ORDER BY sequence').fetchall()
        event = json.loads(events[-1][0])
        assert _hash(events[-1][0]) == result['event_sha256']
        assert event['transaction_id'] == result['transaction_id']
        assert event['previous_event_sha256'] == _hash(events[-2][0])
        assert (event['revision'], event['generation']) == (revision, 1)
        policies = db.execute('SELECT canonical_record FROM roe_revisions ORDER BY revision').fetchall()
        assert len(policies) == revision
        if revoked:
            assert event['kind'] == 'engagement_revoked'
            assert event['details'] == {'previous_generation': 0}
            assert committed['roe_revisions'] == before['roe_revisions']
        else:
            assert event['kind'] == 'roe_adopted'
            assert policies[-1] == (policy,)
            assert event['details'] == {'previous_revision_sha256': _hash(policies[0][0]),
                                        'roe_sha256': _hash(policy)}
        return winner, loser, event['kind'], revision
    finally:
        db.close()


def test_policy_revision_keeps_completed_history(tmp_path, monkeypatch):
    directory, ids = _completed(tmp_path)
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    try:
        db = writer._connection
        before = _generation_snapshot(db)
        policy = _next_policy(db, allowed_fixture_ids=[])
        writer.adopt_roe(policy, 1, 0)
        first = _generation_snapshot(db)
        with pytest.raises(authority._ManagementRefused):
            writer.adopt_roe(policy, 1, 0)
        assert _generation_snapshot(db) == first
        writer.adopt_roe(_next_policy(db), 2, 1)
        assert db.execute('SELECT current_revision,generation FROM store_state').fetchone() == (3, 2)
        writer.revoke_engagement(2)
        with pytest.raises(authority._ManagementRefused):
            writer.adopt_roe(_next_policy(db), 3, 3)
        after = _generation_snapshot(db)
        assert writer.state == 'revoked'
        for table in ('leases', 'reservations', 'owners'):
            assert after[table] == before[table]
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


@pytest.mark.parametrize('fault', [
    'copy', 'skip', 'predecessor', 'engagement', 'runtime', 'trust', 'noncanonical',
    'revision_bool', 'generation_bool', 'revision_overflow', 'generation_overflow',
    'stale_revision', 'stale_generation', 'owner_session', 'broker', 'early', 'expired',
])
def test_policy_revision_refuses_without_mutation(tmp_path, monkeypatch, fault):
    directory, ids, policy = _generation_store(tmp_path)
    binding = _management_binding(monkeypatch, ids)
    writer = authority._ManagementStore(directory, binding)
    try:
        db = writer._connection
        revision, generation = 1, 0
        before = _generation_snapshot(db)
        if fault == 'copy':
            policy, = db.execute('SELECT canonical_record FROM roe_revisions').fetchone()
        elif fault == 'skip':
            policy = _next_policy(db, revision=3)
        elif fault == 'predecessor':
            policy = _next_policy(db, previous_revision_sha256='e' * 64)
        elif fault == 'engagement':
            policy = _next_policy(db, engagement_id=_id())
        elif fault == 'runtime':
            policy = _next_policy(db, runtime_lock_sha256='e' * 64)
        elif fault == 'trust':
            policy = _next_policy(db, trust_sha256='e' * 64)
        elif fault == 'noncanonical':
            policy += b'\n'
        elif fault.endswith('bool'):
            if fault == 'revision_bool':
                revision = True
            else:
                generation = False
        elif fault.endswith('overflow'):
            if fault == 'revision_overflow':
                revision = 1 << 80
            else:
                generation = 1 << 80
        elif fault == 'stale_revision':
            revision = 2
            policy = _next_policy(db, revision=3)
        elif fault == 'stale_generation':
            generation = 1
        elif fault == 'owner_session':
            binding.session_id = _id()
        elif fault == 'broker':
            binding.broker_id = _id()
        else:
            now = {'early': '2025-12-31T23:59:59.999999Z',
                   'expired': '2026-01-02T00:00:00.000000Z'}[fault]
            monkeypatch.setattr(broker._OwnerBinding, 'recorded_utc', lambda self: now)
        with pytest.raises(authority._ManagementRefused):
            writer.adopt_roe(policy, revision, generation)
        assert not db.in_transaction and writer.state == 'ready'
        assert db.total_changes == 0 and _generation_snapshot(db) == before
    finally:
        writer.close()


@pytest.mark.parametrize('now', ['2026-01-01T00:00:00.000000Z', '2026-01-01T23:59:59.999999Z'])
def test_policy_revision_current_window(tmp_path, monkeypatch, now):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    monkeypatch.setattr(broker._OwnerBinding, 'recorded_utc', lambda self: now)
    writer = authority._ManagementStore(directory, binding)
    try:
        writer.bootstrap_roe(_management_roe(binding))
        db = writer._connection
        writer.adopt_roe(_next_policy(db), 1, 0)
        assert db.execute('SELECT recorded_utc FROM events WHERE sequence=2').fetchone() == (now,)
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


@pytest.mark.parametrize('fault', ['backwards', 'clock_error', 'event_insert', 'commit_ack', 'readback'])
def test_policy_revision_failure_is_sticky(tmp_path, monkeypatch, fault):
    real_clock = broker._OwnerBinding.recorded_utc
    directory, ids, policy = _generation_store(tmp_path)
    binding = _management_binding(monkeypatch, ids)
    writer = authority._ManagementStore(directory, binding)
    committed = fault in ('commit_ack', 'readback')
    observed = []
    try:
        db = writer._connection
        before = _generation_snapshot(db)
        commit = writer._commit

        def stop(**kwargs):
            if fault == 'commit_ack':
                commit()
            if fault == 'event_insert':
                assert db.in_transaction
                assert db.execute('SELECT count(*) FROM leases WHERE cancel_requested=1').fetchone() == (2,)
                assert db.execute('SELECT current_revision,generation FROM store_state').fetchone() == (2, 1)
            observed.append(fault)
            raise sqlite3.OperationalError('synthetic failure')

        def clock(self):
            assert db.in_transaction
            observed.append(fault)
            if fault == 'backwards':
                self._last_mono = self.session_deadline_ns
                return real_clock(self)
            raise OSError('synthetic clock unavailable')

        if fault in ('backwards', 'clock_error'):
            monkeypatch.setattr(broker._OwnerBinding, 'recorded_utc', clock)
        else:
            monkeypatch.setattr(writer, {'event_insert': '_append_management_event',
                                         'commit_ack': '_commit', 'readback': '_readback'}[fault], stop)
        _refused(lambda: writer.adopt_roe(policy, 1, 0))
        assert writer.state == ('commit_unknown' if committed else 'unavailable')
        assert not db.in_transaction
        _refused(lambda: writer.revoke_engagement(0))
        assert observed == [fault]
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    db = sqlite3.connect((directory / authority.DATABASE_NAME).as_uri() + '?mode=ro', uri=True)
    try:
        if committed:
            assert db.execute('SELECT current_revision,generation,revoked FROM store_state').fetchall() == [(2, 1, 0)]
            assert db.execute('SELECT count(*) FROM events WHERE kind=?', ('roe_adopted',)).fetchone() == (2,)
            assert _generation_snapshot(db)['reservations'] == before['reservations']
        else:
            assert _generation_snapshot(db) == before
    finally:
        db.close()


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


@pytest.mark.parametrize('change', ['owner_id', 'session_id', 'broker_id', 'engagement_id', 'unavailable'])
def test_offline_recovery_reopen_checks_verified_context(tmp_path, monkeypatch, change):
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    db = sqlite3.connect(database, isolation_level=None)
    try:
        fresh, _ = _append_recovery(
            db, ids, status='unavailable' if change == 'unavailable' else 'recovering')
    finally:
        db.close()
    before = database.read_bytes(), database.stat().st_mtime_ns
    # Cold consistency inspects the saved prefix without giving it authority.
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    if change != 'unavailable':
        fresh[change] = ids[change] if change != 'engagement_id' else _id()
    binding = _management_binding(monkeypatch, fresh)
    _refused(lambda: authority._ManagementStore(directory, binding).close())
    assert (database.read_bytes(), database.stat().st_mtime_ns) == before


@pytest.mark.parametrize('changed', ['owner_id', 'session_id', 'broker_id', 'engagement_id'])
def test_offline_recovery_readback_checks_binding_after_commit(tmp_path, monkeypatch, changed):
    directory, ids = _populated(tmp_path)
    binding = _management_binding(monkeypatch, ids)
    writer = authority._ManagementStore(directory, binding)
    committed = writer._commit
    commits = []

    def changed_binding():
        committed()
        commits.append(True)
        setattr(binding, changed, _id())

    try:
        monkeypatch.setattr(writer, '_commit', changed_binding)
        _refused(lambda: writer.revoke_engagement(0))
        assert writer.state == 'commit_unknown'
        _refused(lambda: writer.revoke_engagement(0))
        assert commits == [True]
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    reopened = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    try:
        assert reopened.state == 'revoked'
        assert reopened._connection.execute(
            "SELECT count(*) FROM events WHERE kind='engagement_revoked'").fetchone() == (1,)
    finally:
        reopened.close()


def test_offline_recovery_snapshot_cannot_mix_owners(tmp_path, monkeypatch):
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    db = writer._connection
    other = sqlite3.connect(database, isolation_level=None, timeout=0)
    transitions = []

    class Interleaved:
        def execute(self, sql, args=()):
            cursor = db.execute(sql, args)
            if sql == 'ROLLBACK;':
                # Immediately after the verifier releases its read transaction,
                # a separate synthetic writer advances the head and owner.
                assert not db.in_transaction and not transitions
                transitions.append(_append_recovery(other, ids)[0])
            return cursor

    try:
        other.execute('PRAGMA foreign_keys=ON;')
        expected = writer._readback()
        with monkeypatch.context() as patch:
            patch.setattr(writer, '_connection', Interleaved())
            actual = writer._readback()
        assert len(transitions) == 1 and actual == expected
        assert actual['last_event_sequence'] == 3 and actual['current_owner_id'] == ids['owner_id']
        assert other.execute('SELECT last_event_sequence,current_owner_id FROM store_state').fetchone() == (
            4, transitions[0]['owner_id'])
        _refused(writer._readback)
        before = _generation_snapshot(other)
        with pytest.raises(authority._ManagementRefused):
            writer.revoke_engagement(0)
        assert _generation_snapshot(other) == before
    finally:
        other.close()
        writer.close()


@pytest.mark.parametrize('released', [False, True])
def test_offline_recovery_manager_allows_only_matched_revocation(tmp_path, monkeypatch, released):
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    db = sqlite3.connect(database, isolation_level=None)
    try:
        db.execute('PRAGMA foreign_keys=ON;')
        if released:
            _stored_lease_step(db, ids, 'credential_released')
        fresh, _ = _append_recovery(db, ids)
        policy = _next_policy(db)
        before = _generation_snapshot(db)
    finally:
        db.close()
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, fresh))
    try:
        # The management writer can process a revocation while the recovered
        # store is still reconciling.
        assert writer.state == 'ready'
        trace = []
        writer._connection.set_trace_callback(trace.append)
        with pytest.raises(authority._ManagementRefused):
            writer.adopt_roe(policy, 1, 0)
        assert trace == []
        assert writer._recovery_status == 'recovering'
        with pytest.raises(authority._ManagementRefused):
            writer.revoke_engagement(1)
        assert writer._recovery_status == 'recovering'
        assert _generation_snapshot(writer._connection) == before
        writer.revoke_engagement(0)
        assert writer.state == 'revoked' and writer._recovery_status == 'recovering'
        assert writer._connection.execute(
            'SELECT revoked, generation, recovery_status FROM store_state').fetchone() == (
                1, 1, 'recovering')
        after = _generation_snapshot(writer._connection)
        assert after['events'][:-1] == before['events']
        for name in ('reservations', 'leases', 'roe_revisions', 'owners'):
            assert after[name] == before[name]
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'

@pytest.mark.parametrize('pending', [0, 1, 2])
def test_offline_recovery_policy_needs_reconciled_history(tmp_path, pending):
    directory, first, policy = _generation_store(tmp_path)
    db = sqlite3.connect(directory / authority.DATABASE_NAME, isolation_level=None)
    try:
        db.execute('PRAGMA foreign_keys=ON;')
        fresh, _ = _append_recovery(db, first)
        old = db.execute('SELECT lease_id, operation_id, state FROM leases ORDER BY lease_id').fetchall()

        def close(item):
            key, operation, state = item
            actor = dict(fresh, lease_id=key, operation_id=operation)
            kind = 'unreleased' if state == 'reserved' else 'unadmitted'
            _stored_lease_step(db, actor, 'lease_closed', kind, reconcile=True)

        for item in old[:2 - pending]:
            close(item)
        # A valid final projection must not hide a revision accepted while
        # either inherited lease was still being reconciled.
        sequence, head = db.execute(
            'SELECT last_event_sequence+1, last_event_sha256 FROM store_state').fetchone()
        record = json.loads(policy)
        digest = _hash(policy)
        event = _event('roe_adopted', {
            'previous_revision_sha256': record['previous_revision_sha256'], 'roe_sha256': digest,
        }, fresh, sequence, head, revision=2, generation=1)

        def revision(connection):
            _insert(connection, 'roe_revisions', {
                'revision': 2, 'engagement_id': fresh['engagement_id'], 'roe_sha256': digest,
                'previous_revision': 1, 'previous_revision_sha256': record['previous_revision_sha256'],
                'not_before_utc': record['not_before_utc'], 'expires_utc': record['expires_utc'],
                **record['budgets'], 'canonical_record': policy})
            connection.execute('UPDATE store_state SET current_revision=2, generation=1, '
                               'management_events_used=management_events_used+1')

        _fixture_transaction(db, (event,), revision)
        for item in old[2 - pending:]:
            close(item)
        assert db.execute('SELECT recovery_status, current_revision FROM store_state').fetchone() == (
            'ready', 2)
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
    finally:
        db.close()
    if pending:
        _refused(lambda: authority.inspect_populated_store(directory))
    else:
        assert authority.inspect_populated_store(directory) == 'offline_consistent'


@pytest.mark.parametrize('when', ['before_commit', 'after_commit'])
@pytest.mark.parametrize('field', ['store_id', 'recovery_status'])
@pytest.mark.parametrize('origin', ['bootstrap', 'reopen'])
def test_offline_recovery_projection_drift(tmp_path, monkeypatch, when, field, origin):
    if origin == 'bootstrap':
        directory = _created(tmp_path)
        binding = _management_binding(monkeypatch)
        writer = authority._ManagementStore(directory, binding)
        writer.bootstrap_roe(_management_roe(binding))
    else:
        directory, ids = _populated(tmp_path)
        writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    database = directory / authority.DATABASE_NAME
    other = sqlite3.connect(database, isolation_level=None, timeout=0)
    original = writer._commit
    calls = []
    observations = []
    bounded = authority._bounded_rows

    def changed_read(db, table):
        rows = bounded(db, table)
        # The real store_identity trigger must stay intact. Simulate a
        # divergent storage read at exactly one verification boundary.
        if (field == 'store_id' and table == 'store_state'
                and bool(calls) == (when == 'after_commit')):
            observations.append(table)
            rows[0]['store_id'] = _id()
        return rows

    def change_projection():
        if field == 'recovery_status':
            other.execute("UPDATE store_state SET recovery_status='recovering'")
            assert other.total_changes == 1
            observations.append(field)

    def commit():
        original()
        calls.append('commit')
        if when == 'after_commit':
            change_projection()

    try:
        monkeypatch.setattr(writer, '_commit', commit)
        monkeypatch.setattr(authority, '_bounded_rows', changed_read)
        if when == 'before_commit':
            change_projection()
        before = _generation_snapshot(other)
        _refused(lambda: writer.revoke_engagement(0))
        assert writer.state == ('unavailable' if when == 'before_commit' else 'commit_unknown')
        _refused(lambda: writer.revoke_engagement(0))
        assert len(observations) == 1
        assert not writer._connection.in_transaction
        if when == 'before_commit':
            assert calls == [] and _generation_snapshot(other) == before
        else:
            assert calls == ['commit']
            assert other.execute('SELECT revoked, generation FROM store_state').fetchone() == (1, 1)
            assert other.execute(
                "SELECT count(*) FROM events WHERE kind='engagement_revoked'").fetchone() == (1,)
    finally:
        other.close()
        writer.close()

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


@pytest.mark.parametrize('stage', [
    'begin', 'mutation', 'commit_enter', 'commit_return', 'readback',
    'rollback', 'rollback_custody', 'mutation_and_rollback',
])
@pytest.mark.parametrize('failure', [KeyboardInterrupt, RuntimeError])
def test_writer_interrupted_transaction(tmp_path, monkeypatch, stage, failure):
    """Raise a synthetic exception in process. No signal is delivered."""
    directory, ids = _populated(tmp_path)
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    db = writer._connection
    before = _generation_snapshot(db)
    original = failure('private test detail')
    stale = stage in ('rollback', 'rollback_custody')
    uncertain = stage in ('commit_enter', 'commit_return', 'readback')
    persisted = stage in ('commit_return', 'readback')
    transitions = []
    custody = writer._custody

    class InterruptedConnection:
        @property
        def in_transaction(self):
            return db.in_transaction

        def execute(self, sql, params=()):
            if sql in (authority._MANAGEMENT_BEGIN, authority._MANAGEMENT_COMMIT,
                       authority._MANAGEMENT_ROLLBACK):
                transitions.append(sql)
            if stage == 'commit_enter' and sql == authority._MANAGEMENT_COMMIT:
                raise original
            cursor = db.execute(sql, params)
            if ((stage == 'begin' and sql == authority._MANAGEMENT_BEGIN)
                    or (stage in ('mutation', 'mutation_and_rollback') and sql == authority._INSERT_EVENT)
                    or (stage == 'commit_return' and sql == authority._MANAGEMENT_COMMIT)
                    or (stage == 'rollback' and sql == authority._MANAGEMENT_ROLLBACK)):
                raise original
            if stage == 'mutation_and_rollback' and sql == authority._MANAGEMENT_ROLLBACK:
                raise OSError('secondary cleanup failure')
            return cursor

    def interrupt_readback():
        assert not db.in_transaction
        raise original

    def interrupt_custody(*, mutating):
        custody(mutating=mutating)
        if transitions and transitions[-1] == authority._MANAGEMENT_ROLLBACK:
            raise original

    try:
        with monkeypatch.context() as patch:
            patch.setattr(writer, '_connection', InterruptedConnection())
            if stage == 'readback':
                patch.setattr(writer, '_readback', interrupt_readback)
            if stage == 'rollback_custody':
                patch.setattr(writer, '_custody', interrupt_custody)
            if failure is KeyboardInterrupt:
                with pytest.raises(KeyboardInterrupt) as caught:
                    writer.revoke_engagement(int(stale))
                assert caught.value is original
            else:
                _refused(lambda: writer.revoke_engagement(int(stale)))
            assert writer.state == ('commit_unknown' if uncertain else 'unavailable')
            _refused(lambda: writer.revoke_engagement(0))
            assert db.in_transaction == (stage == 'commit_enter')
            assert transitions == [authority._MANAGEMENT_BEGIN, (
                authority._MANAGEMENT_COMMIT if uncertain else authority._MANAGEMENT_ROLLBACK)]
    finally:
        writer.close()

    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    reader = sqlite3.connect((directory / authority.DATABASE_NAME).as_uri() + '?mode=ro', uri=True)
    try:
        after = _generation_snapshot(reader)
        if persisted:
            assert reader.execute('SELECT revoked, generation FROM store_state').fetchall() == [(1, 1)]
            assert after['events'][:-1] == before['events']
            assert after['reservations'] == before['reservations']
        else:
            assert after == before
    finally:
        reader.close()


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


@pytest.mark.parametrize('fault', ['event_constraint', 'stale_head'])
def test_management_late_revocation_fault_rolls_back_every_table(tmp_path, monkeypatch, fault):
    directory, identifiers = _populated(tmp_path)
    binding = _management_binding(monkeypatch, identifiers)
    writer = authority._ManagementStore(directory, binding)
    connection = writer._connection
    observed = []

    def snapshot(db):
        return {name: db.execute(f'SELECT * FROM {name} ORDER BY rowid').fetchall()
                for name in authority._TABLES}

    class FaultAtWrite:
        # Change one bound value, leaving the real SQL, constraints and
        # transaction machinery responsible for detecting the failure.
        def execute(self, sql, params=()):
            target = (authority._INSERT_EVENT if fault == 'event_constraint'
                      else authority._UPDATE_HEAD)
            if sql != target:
                return connection.execute(sql, params)
            assert connection.in_transaction
            assert connection.execute(
                'SELECT generation, revoked, last_event_sequence FROM store_state'
            ).fetchall() == [(1, 1, 3)]
            assert connection.execute('SELECT cancel_requested FROM leases').fetchall() == [(1,)]
            assert connection.execute('SELECT count(*) FROM transactions').fetchone() == (4,)
            if fault == 'event_constraint':
                try:
                    return connection.execute(sql, dict(params, event_event_id=None))
                except sqlite3.IntegrityError:
                    observed.append('event_constraint')
                    raise
            assert connection.execute(
                'SELECT kind FROM events WHERE sequence=4'
            ).fetchone() == ('engagement_revoked',)
            assert params['old_head_sequence'] == 3
            result = connection.execute(sql, dict(params, old_head_sequence=2))
            assert result.rowcount == 0
            observed.append('stale_head')
            return result

    try:
        before = snapshot(connection)
        assert len(before) == 7
        with monkeypatch.context() as patch:
            patch.setattr(writer, '_connection', FaultAtWrite())
            if fault == 'event_constraint':
                _refused(lambda: writer.revoke_engagement(0))
                assert writer.state == 'unavailable'
            else:
                with pytest.raises(authority._ManagementRefused):
                    writer.revoke_engagement(0)
                assert writer.state == 'ready'
        assert observed == [fault]
        assert not connection.in_transaction
        assert snapshot(connection) == before
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    reopened = sqlite3.connect((directory / authority.DATABASE_NAME).as_uri() + '?mode=ro', uri=True)
    try:
        assert snapshot(reopened) == before
    finally:
        reopened.close()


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


def _populated(tmp_path, *, first_budget=None, first_usage=None, prepared_only=False):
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
        _append_reservation(connection, identifiers, roe_digest, usage=first_usage,
                            prepared_only=prepared_only)
    return directory, identifiers


def _fixture_changes(connection, events, change):
    """Write one synthetic history step inside the caller's SQLite transaction."""
    assert connection.in_transaction
    if change is not None:
        change(connection)
    first, last = events[0], events[-1]
    _insert(connection, 'transactions', {
        'transaction_id': first['transaction_id'], 'call_id': _id(),
        'first_sequence': first['sequence'], 'last_sequence': last['sequence'],
    })
    for event in events:
        _insert(connection, 'events', event)
    head = connection.execute(
        'UPDATE store_state SET last_event_sequence=?, last_event_sha256=? '
        'WHERE singleton=1', (last['sequence'], last['event_sha256']))
    assert head.rowcount == 1


def _fixture_transaction(connection, events, change=None):
    connection.execute('BEGIN IMMEDIATE;')
    _fixture_changes(connection, events, change)
    connection.execute('COMMIT;')


def _append_reservation(connection, identifiers, roe_digest, *, usage=None, start=0,
                        prepared_only=False, action_sha256='a' * 64):
    engagement = identifiers['engagement_id']
    sequence, previous = connection.execute(
        'SELECT last_event_sequence+1, last_event_sha256 FROM store_state').fetchone()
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
        'action_sha256': action_sha256, 'request_template_sha256': 'd' * 64,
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
    connection.execute('BEGIN IMMEDIATE;')
    _insert(connection, 'leases', {
        **{key: int(value) if key == 'cancel_requested' else value
           for key, value in lease.items()},
        'immutable_sha256': immutable_digest, 'canonical_record': lease_frame,
    })
    prepared = _event('lease_prepared', {
        'lease_binding_sha256': immutable_digest,
    }, identifiers, sequence, previous, lease=True)
    _insert(connection, 'transactions', {
        'transaction_id': prepared['transaction_id'], 'call_id': _id(),
        'first_sequence': sequence, 'last_sequence': sequence,
    })
    _insert(connection, 'events', prepared)
    connection.execute(
        'UPDATE store_state SET last_event_sequence=?, last_event_sha256=?, '
        'leases_allocated=leases_allocated+1, lease_slots_allocated=lease_slots_allocated+8 '
        'WHERE singleton=1',
        (sequence, prepared['event_sha256']))
    connection.execute('COMMIT;')
    if prepared_only:
        return
    reserved, reserve = _reservation_fixture(
        identifiers, lease, sequence, prepared['event_sha256'], start, usage)
    _fixture_transaction(connection, (reserved,), reserve)


def _reservation_records(identifiers, lease, sequence, previous, start, usage):
    lease.update(state='reserved', reservation_id=identifiers['reservation_id'],
                 operation_started_ns=start, work_deadline_ns=start + 4000000000,
                 cleanup_deadline_ns=start + 5000000000)
    reserved_frame = codec.encode_public_lease(
        lease, identifiers['engagement_id'], identifiers['operation_id'], identifiers['lease_id'])
    vector = {'actions': 1, 'connections': 1, 'inbound_tls_bytes': 16384,
              'outbound_tls_bytes': 8192, 'runtime_ms': 5000}
    reserved = _event('allowance_reserved', {
        'reservation_id': identifiers['reservation_id'],
        'operation_started_ns': start, 'work_deadline_ns': start + 4000000000,
        'cleanup_deadline_ns': start + 5000000000,
        'reserved': vector, 'usage_after': vector if usage is None else usage,
    }, identifiers, sequence + 1, previous, lease=True)
    return reserved, reserved_frame, vector


def _reservation_fixture(identifiers, lease, sequence, previous, start, usage):
    reserved, reserved_frame, vector = _reservation_records(
        identifiers, lease, sequence, previous, start, usage)

    def reserve(db):
        _insert(db, 'reservations', {
            'reservation_id': identifiers['reservation_id'],
            'lease_id': identifiers['lease_id'],
            'operation_id': identifiers['operation_id'],
            'event_id': reserved['event_id'], **vector,
        })
        db.execute(
            'UPDATE leases SET state=?, reservation_id=?, operation_started_ns=?, '
            'work_deadline_ns=?, cleanup_deadline_ns=?, canonical_record=? '
            'WHERE lease_id=?',
            ('reserved', identifiers['reservation_id'], start, start + 4000000000,
             start + 5000000000, reserved_frame, identifiers['lease_id']))

    return reserved, reserve


def _append_recovery(connection, identifiers, *, cancel=True, status='recovering', proof_id=None):
    """Append a synthetic owner change, optionally omitting required cancellation."""
    connection.execute('BEGIN IMMEDIATE;')
    sequence, predecessor = connection.execute(
        'SELECT last_event_sequence+1, last_event_sha256 '
        'FROM store_state WHERE singleton=1').fetchone()
    recovered_ids = dict(identifiers, owner_id=_id(), session_id=_id(), broker_id=_id())
    details = {'previous_owner_id': identifiers['owner_id'],
               'cleanup_observation_id': _id() if proof_id is None else proof_id}
    recovered = _event('owner_recovered', details, recovered_ids, sequence, predecessor)
    _insert(connection, 'owners', {
        'owner_id': recovered_ids['owner_id'], 'session_id': recovered_ids['session_id'],
        'broker_id': recovered_ids['broker_id'], **details,
    })
    if cancel:
        for lease_id, frame in connection.execute(
                "SELECT lease_id, canonical_record FROM leases "
                "WHERE state<>'closed' AND cancel_requested=0").fetchall():
            lease = json.loads(frame)
            lease['cancel_requested'] = True
            cancelled_frame = codec.encode_public_lease(
                lease, lease['engagement_id'], lease['operation_id'], lease_id)
            connection.execute(
                'UPDATE leases SET cancel_requested=1, canonical_record=? '
                'WHERE lease_id=?', (cancelled_frame, lease_id))
    _insert(connection, 'transactions', {
        'transaction_id': recovered['transaction_id'], 'call_id': _id(),
        'first_sequence': sequence, 'last_sequence': sequence,
    })
    _insert(connection, 'events', recovered)
    connection.execute(
        'UPDATE store_state SET current_owner_id=?, recovery_status=?, '
        'last_event_sequence=?, last_event_sha256=?, '
        'management_events_used=management_events_used+1 WHERE singleton=1',
        (recovered_ids['owner_id'], status, sequence, recovered['event_sha256']))
    connection.execute('COMMIT;')
    return recovered_ids, recovered


def _completed(tmp_path, *, outcome='tls_refused', recover_before_completion=False,
               release_after_result=False, first_budget=None, first_usage=None):
    """Extend the test-owned reservation with an observed pre-release refusal."""
    directory, identifiers = _populated(
        tmp_path, first_budget=first_budget, first_usage=first_usage)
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
            identifiers, recovered = _append_recovery(connection, identifiers)
            predecessor = recovered['event_sha256']
            next_sequence = recovered['sequence'] + 1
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


def _released_completion(tmp_path, *, cancel_before_completion=False, before_return=None,
                         close_snapshot=None):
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
        if close_snapshot is None:
            connection.execute('PRAGMA foreign_keys=ON;')
        else:
            connection.enable_load_extension(False)
            authority._settings(connection, reopening=True)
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

        released = next_event('credential_released', {
            'reservation_id': identifiers['reservation_id'],
            'tls_observation_id': _id(),
        })
        lease.update(state='released', release_event_id=released['event_id'])
        release_frame = codec.encode_public_lease(
            lease, engagement_id, operation_id, lease_id)
        _fixture_transaction(connection, (released,), lambda db: db.execute(
            'UPDATE leases SET state="released", release_event_id=?, '
            'canonical_record=? WHERE lease_id=?',
            (released['event_id'], release_frame, lease_id)))
        exchange = next_event('exchange_observed', {
            'phase': 'pre_write', 'progress_observation_id': _id(),
            'release_event_id': released['event_id'],
        })
        _fixture_transaction(connection, (exchange,))
        observed = next_event('result_observed', {'result': result})
        _fixture_transaction(connection, (observed,))
        if cancel_before_completion:
            cancelled = next_event('cancellation_requested', {
                'reason': 'operator_cancel',
            })
            lease['cancel_requested'] = True
            cancelled_frame = codec.encode_public_lease(
                lease, engagement_id, operation_id, lease_id)
            _fixture_transaction(connection, (cancelled,), lambda db: db.execute(
                'UPDATE leases SET cancel_requested=1, canonical_record=? '
                'WHERE lease_id=?', (cancelled_frame, lease_id)))
        if close_snapshot is not None:
            assert not cancel_before_completion and not close_snapshot
            _auth04_check_close(connection, identifiers, observed, release_frame)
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
        if close_snapshot is None:
            _fixture_transaction(connection, (recorded, closed), lambda db: db.execute(
                'UPDATE leases SET state="closed", close_kind="completed", '
                'completion_event_id=?, closure_event_id=?, canonical_record=? '
                'WHERE lease_id=?',
                (recorded['event_id'], closed['event_id'], close_frame, lease_id)))
        else:
            call_id = _id()
            assert connection.execute(_AUTH04_CLOSE, dict(
                close_kind='completed', completion_event_id=recorded['event_id'],
                closure_event_id=closed['event_id'], closed_record=close_frame,
                lease_id=lease_id, expected_state='released')).rowcount == 1
            assert connection.execute(_RECONCILE_CLOSED).rowcount == 1
            _commit_fixture_events(connection, call_id, (recorded, closed))
            _assert_fixture_history(connection, 8)
            close_snapshot.update(_generation_snapshot(connection))
    if before_return is not None:
        try:
            assert not connection.in_transaction
        finally:
            connection.close()
        before_return(connection, identifiers, close_frame, closed['canonical_record'],
                      recorded['canonical_record'], observed['canonical_record'], result_frame)
    return directory


_HISTORY_ORDER = ('roe_adopted', 'lease_prepared', 'allowance_reserved', 'credential_released',
                  'exchange_observed', 'result_observed', 'result_recorded', 'lease_closed')


def _assert_fixture_history(db, length):
    """Check the exact irreversible prefix, separating observation from completion."""
    kinds = [kind for kind, in db.execute('SELECT kind FROM events ORDER BY sequence')]
    assert tuple(kinds) == _HISTORY_ORDER[:length]
    assert db.execute('SELECT last_event_sequence FROM store_state').fetchall() == [(length,)]
    assert db.execute('SELECT count(*) FROM transactions').fetchone() == (min(length, 7),)
    state = {2: 'prepared', 3: 'reserved', 4: 'released', 5: 'released', 6: 'released', 8: 'closed'}
    assert db.execute(
        'SELECT state, reservation_id IS NOT NULL, release_event_id IS NOT NULL, '
        'completion_event_id IS NOT NULL, close_kind FROM leases').fetchall() == [
            (state[length], length >= 3, length >= 4, length == 8, 'completed' if length == 8 else None)]
    usage = db.execute(
        'SELECT actions, connections, inbound_tls_bytes, outbound_tls_bytes, runtime_ms '
        'FROM reservations').fetchall()
    assert usage == ([(1, 1, 16384, 8192, 5000)] if length >= 3 else [])


_EXCHANGE_GATE = (
    "SELECT l.* FROM leases l JOIN store_state s ON s.singleton=1 WHERE l.lease_id=:lease_id "
    "AND l.state='released' AND l.cancel_requested=0 AND l.store_owner_id=s.current_owner_id "
    "AND l.session_id=:ctx_session_id AND l.broker_id=:ctx_broker_id AND l.generation=s.generation "
    "AND :now_ns<l.work_deadline_ns AND :now_utc<l.expires_utc;"
)


def _fault_fixture_change(db, lease, events):
    """Apply the gated synthetic projection once, in the transaction under test."""
    first, last = events[0], events[-1]
    state = authority._verify_populated_rows(db)
    assert state['last_event_sequence'] == first['sequence'] - 1
    assert state['last_event_sha256'] == first['previous_event_sha256']
    args = dict(ctx_owner_id=lease['store_owner_id'], ctx_session_id=lease['session_id'],
                ctx_broker_id=lease['broker_id'], lease_id=lease['lease_id'], expected_generation=0,
                now_utc='2026-01-01T00:00:01.000000Z', now_ns=1)
    subjects = lease['engagement_id'], lease['operation_id'], lease['lease_id']
    if last['kind'] == 'allowance_reserved':
        charge = json.loads(first['canonical_record'])['details']
        ids = dict(lease, owner_id=lease['store_owner_id'], reservation_id=charge['reservation_id'])
        prepared, fits = _assert_prepared_candidate(db, ids)
        assert prepared == lease and fits == [(1,)] and not db.execute(
            "SELECT 1 FROM leases WHERE state IN ('reserved','released')").fetchall()
        assert charge['usage_after'] == charge['reserved'] == dict(contract.EVENT_BUDGET_VECTOR)
        prepared.update(state='reserved', reservation_id=charge['reservation_id'],
                        operation_started_ns=0, work_deadline_ns=4000000000,
                        cleanup_deadline_ns=5000000000)
        frame = codec.encode_public_lease(prepared, *subjects)
        _store_fixture_reservation(db, ids, first, frame, charge['reserved'])
        return
    closing = last['kind'] == 'lease_closed'
    if closing:
        owner, gate = authority._REVOKE_OWNER_GATE, _AUTH04_LEASE_GATE
        args.update(expected_state='released')
    else:
        owner = authority._ADOPT_OWNER_GATE
        gate = _EXCHANGE_GATE if last['kind'] == 'exchange_observed' else _RELEASED_GATE
    assert len(db.execute(owner, args).fetchall()) == 1
    cursor = db.execute(gate, args)
    row, = cursor.fetchall()
    checked = dict(zip((c[0] for c in cursor.description), row, strict=True))
    assert checked['canonical_record'] == _lookup_bytes(lease) and not checked['cancel_requested']
    if closing:
        completed = dict(lease, state='closed', close_kind='completed',
                         completion_event_id=first['event_id'], closure_event_id=last['event_id'])
        frame = codec.encode_public_lease(completed, *subjects)
        assert db.execute(_AUTH04_CLOSE, dict(
            args, close_kind='completed', completion_event_id=first['event_id'],
            closure_event_id=last['event_id'], closed_record=frame)).rowcount == 1
        assert db.execute(_RECONCILE_CLOSED).rowcount == 1
    elif last['kind'] == 'credential_released':
        released = dict(lease, state='released', release_event_id=last['event_id'])
        frame = codec.encode_public_lease(released, *subjects)
        assert db.execute(_MARK_RELEASED, dict(
            args, release_event_id=last['event_id'], released_record=frame)).rowcount == 1
    else:
        assert last['kind'] == 'exchange_observed' and lease['state'] == 'released'


def _check_fault_at_writer(writer, lease, events, fault, before, patch):
    """Apply only test-owned rows through the real transaction and precommit checks."""
    db = writer._connection
    commit = writer._commit
    calls = []
    attempts = []
    failures = []
    call_id = _id()
    transaction = (events[0]['transaction_id'], call_id, events[0]['sequence'], events[-1]['sequence'])
    length = events[-1]['sequence']
    staged = None

    def deny_event(action, table, column, schema, trigger):
        if action == sqlite3.SQLITE_INSERT and table == 'events':
            failures.append((schema, table, trigger))
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def audit(connection, values):
        assert connection is db and db.in_transaction
        assert len(attempts) < len(events) and values == events[len(attempts)]
        attempts.append(values['event_id'])
        if fault != 'audit':
            return _insert_fixture_event(db, values)
        # Deny preparation of precisely this INSERT. The authorizer identifies
        # the table, while the call above binds the attempted event itself.
        assert values['kind'] in ('credential_released', 'exchange_observed')
        partial = _generation_snapshot(db)
        assert partial['events'] == before['events']
        assert partial['transactions'] == before['transactions'] + [transaction]
        assert partial['store_state'] == before['store_state']
        assert partial['reservations'] == before['reservations']
        assert (partial['leases'] != before['leases']) == (values['kind'] == 'credential_released')
        assert db.execute('SELECT state FROM leases').fetchall() == [('released',)]
        db.set_authorizer(deny_event)
        try:
            _insert_fixture_event(db, values)
        except sqlite3.DatabaseError as exc:
            assert exc.sqlite_errorcode == sqlite3.SQLITE_AUTH and db.in_transaction
            failures.append('insert_denied')
            raise
        finally:
            db.set_authorizer(None)
        pytest.fail('audit insert was not denied', pytrace=False)

    def write():
        calls.append('write')
        _fault_fixture_change(db, lease, events)
        _append_fixture_events(db, call_id, events, audit)
        return {'last_event_sequence': length}, None

    def observe_commit():
        nonlocal staged
        calls.append('commit')
        assert fault != 'audit' and db.in_transaction
        _assert_fixture_history(db, length)
        staged = _generation_snapshot(db)
        assert staged['transactions'] == before['transactions'] + [transaction]
        assert staged['events'][:-len(events)] == before['events']
        assert db.execute('SELECT canonical_record FROM events WHERE transaction_id=? '
                          'ORDER BY sequence', (transaction[0],)).fetchall() == [
            (row['canonical_record'],) for row in events]
        assert db.execute('SELECT last_event_sha256 FROM store_state').fetchall() == [
            (events[-1]['event_sha256'],)]
        try:
            commit()
        except sqlite3.OperationalError as exc:
            assert fault == 'busy' and exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
            assert db.in_transaction
            failures.append('commit_busy')
            raise
        assert fault == 'lost_return' and not db.in_transaction
        failures.append('committed_without_return')
        raise sqlite3.OperationalError('injected after COMMIT')

    patch.setattr(writer, '_commit', observe_commit)
    _refused(lambda: writer._transaction('ready', write))
    state = 'unavailable' if fault == 'audit' else 'commit_unknown'
    assert writer.state == state and db.in_transaction == (fault == 'busy')
    _refused(lambda: writer._transaction('ready', lambda: pytest.fail('new mutation admitted')))
    assert writer.state == state
    assert calls == (['write'] if fault == 'audit' else ['write', 'commit'])
    assert attempts == [row['event_id'] for row in events]
    if fault == 'audit':
        assert failures == [('main', 'events', None), 'insert_denied']
        assert _generation_snapshot(db) == before
    else:
        assert failures == ['commit_busy' if fault == 'busy' else 'committed_without_return']
    return staged, call_id, tuple(attempts)


@pytest.mark.parametrize('stage,fault', [
    pytest.param('allowance_reserved', 'busy', id='reservation-busy'),
    pytest.param('allowance_reserved', 'lost_return', id='reservation-lost-return'),
    pytest.param('credential_released', 'busy', id='release-busy'),
    pytest.param('credential_released', 'lost_return', id='release-lost-return'),
    pytest.param('lease_closed', 'busy', id='completion-busy'),
    pytest.param('lease_closed', 'lost_return', id='completion-lost-return'),
    pytest.param('credential_released', 'audit', id='release-audit-denied'),
    pytest.param('exchange_observed', 'audit', id='exchange-audit-denied'),
])
def test_offline_sqlite_transaction_fault(tmp_path, monkeypatch, stage, fault):
    """AUTH05–09 storage component only. No live operation, grant or physical witness."""
    _fault_fixture(tmp_path, monkeypatch, stage, fault)


def check_fault_boundary(tmp_path, patch, stage, fault, identifiers):
    """Expose only the verified public history and the IDs of the attempted fixture rows."""
    with patch.context() as fixture:
        fixture.setattr(sys.modules[__name__], '_id', lambda: next(identifiers))
        return _fault_fixture(tmp_path, fixture, stage, fault)


def _fault_fixture(tmp_path, monkeypatch, stage, fault):
    methods = _interruption_sql()
    assert methods['observe_exchange']['gate_queries'] == [authority._ADOPT_OWNER_GATE, _EXCHANGE_GATE]
    assert methods['observe_exchange']['mutation_statements'] == []
    assert (fault == 'audit' and stage in ('credential_released', 'exchange_observed')
            or fault in ('busy', 'lost_return') and stage in (
                'allowance_reserved', 'credential_released', 'lease_closed'))
    original = _fixture_transaction
    directory = tmp_path / 'owned'
    database = directory / authority.DATABASE_NAME
    before_length = {'allowance_reserved': 2, 'credential_released': 3,
                     'exchange_observed': 4, 'lease_closed': 6}[stage]
    after_length = 8 if stage == 'lease_closed' else before_length + 1
    receipts = []
    handles = []

    class StopFixture(Exception):
        pass

    def intercept(connection, events, change=None):
        if events[-1]['kind'] != stage:
            return original(connection, events, change)
        assert not handles and not connection.in_transaction
        handles.append(connection)
        assert [event['kind'] for event in events] == list(_HISTORY_ORDER[before_length:after_length])
        lease, = connection.execute('SELECT canonical_record FROM leases').fetchone()
        ids = json.loads(lease)
        binding = _management_binding(monkeypatch, dict(ids, owner_id=ids['store_owner_id']))
        writer = authority._ManagementStore(directory, binding)
        try:
            # A separate SELECT pins a shared lock until the writer closes.
            # The writer must still reach its single DELETE-mode COMMIT.
            if fault == 'busy':
                connection.execute('BEGIN;')
            _assert_fixture_history(connection, before_length)
            before = _generation_snapshot(connection)
            assert connection.in_transaction == (fault == 'busy')
            with monkeypatch.context() as patch:
                staged, call_id, attempted = _check_fault_at_writer(
                    writer, ids, events, fault, before, patch)
            receipts.append((before, staged, call_id, attempted))
        finally:
            writer.close()
            if connection.in_transaction:
                connection.execute('ROLLBACK;')
        raise StopFixture

    monkeypatch.setattr(sys.modules[__name__], '_fixture_transaction', intercept)
    try:
        with pytest.raises(StopFixture):
            _released_completion(tmp_path)
    finally:
        for connection in handles:
            connection.close()

    # Resolve only after discarding both handles. No retry, implicit refund or
    # inference of rollback from the identical public COMMIT failure response.
    (before, staged, call_id, attempted), = receipts
    unchanged = database.read_bytes(), database.stat().st_mtime_ns, set(directory.iterdir())
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    reader = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, isolation_level=None)
    try:
        reader.enable_load_extension(False)
        authority._settings(reader, reopening=True)
        reader.execute('PRAGMA query_only=ON;')
        reader.execute('BEGIN;')
        authority._verify_populated_rows(reader)
        committed = fault == 'lost_return'
        _assert_fixture_history(reader, after_length if committed else before_length)
        actual = _generation_snapshot(reader)
        assert actual == (staged if committed else before)
        if before_length >= 3:
            assert actual['reservations'] == before['reservations']
        (roe,), = reader.execute('SELECT canonical_record FROM roe_revisions').fetchall()
        (lease,), = reader.execute('SELECT canonical_record FROM leases').fetchall()
        frames = reader.execute('SELECT canonical_record FROM events ORDER BY sequence').fetchall()
        history = [json.loads(roe), json.loads(lease), *(json.loads(frame) for frame, in frames)]
        persisted = tuple(row['event_id'] for row in history[2:] if row['event_id'] in attempted)
        assert persisted == (attempted if committed else ())
        assert reader.execute('SELECT count(*) FROM transactions WHERE call_id=?',
                              (call_id,)).fetchone() == (int(committed),)
        assert reader.total_changes == 0
        reader.execute('ROLLBACK;')
    finally:
        reader.close()
    assert unchanged == (database.read_bytes(), database.stat().st_mtime_ns, set(directory.iterdir()))
    return history, call_id, attempted


# SQL here is fixed test code. Inventory data is compared, never executed.
_LOOKUP_SELECT = {
    'lookup_operation': (
        'SELECT l.canonical_record AS lease_record, e.canonical_record AS completion_event '
        'FROM leases l LEFT JOIN events e ON e.event_id=l.completion_event_id '
        "WHERE l.operation_id=:operation_id AND l.state='closed';"),
    'lookup_nonclosed': (
        "SELECT lease_id FROM leases WHERE operation_id=:operation_id AND state<>'closed';"),
    'lookup_result_observation': (
        "SELECT canonical_record FROM events WHERE event_id=:observation_event_id "
        "AND kind='result_observed' AND operation_id=:operation_id AND lease_id=:lease_id;"),
}


def _lookup_bytes(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':')).encode('ascii')


def _lookup_claim(operation, status, lease=None, result=None):
    return _lookup_bytes(dict(schema_version='s43-lookup-v1', operation_id=operation,
                              status=status, lease=lease, result=result))


def _lookup_snapshot(database, ids, reader, *, absent=None, check_snapshot=None):
    """Select only inside this test's verified read transaction on its own new store."""
    operation = ids['operation_id'] if absent is None else absent
    assert str(uuid.UUID(operation)) == operation and uuid.UUID(operation).version == 4
    before = database.read_bytes(), database.stat().st_mtime_ns, set(database.parent.iterdir())
    connection = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, isolation_level=None)
    try:
        connection.enable_load_extension(False)
        if check_snapshot is not None:
            authority._settings(connection, reopening=True)
        connection.execute('PRAGMA query_only=ON')
        connection.execute('BEGIN;')
        state = authority._verify_populated_rows(connection)
        assert (state['store_id'], state['engagement_id'], state['current_owner_id']) == (
            ids['store_id'], ids['engagement_id'], reader['owner_id'])
        assert connection.execute('SELECT session_id,broker_id FROM owners WHERE owner_id=?',
                                  (reader['owner_id'],)).fetchall() == [
            (reader['session_id'], reader['broker_id'])]
        args = {'operation_id': operation}
        closed = connection.execute(_LOOKUP_SELECT['lookup_operation'], args).fetchall()
        pending = connection.execute(_LOOKUP_SELECT['lookup_nonclosed'], args).fetchall()
        assert len(closed) + len(pending) <= 1
        selected = dict(operation_id=operation, engagement_id=ids['engagement_id'])
        if closed:
            lease, completion = closed[0]
            key = ids['lease_id']
            closure, = connection.execute(
                "SELECT canonical_record FROM events WHERE operation_id=? AND lease_id=? "
                "AND kind='lease_closed'", (operation, key)).fetchall()
            observed = None
            if completion is not None:
                args.update(lease_id=key,
                            observation_event_id=json.loads(completion)['details']['observation_event_id'])
                (observed,), = connection.execute(_LOOKUP_SELECT['lookup_result_observation'],
                                                  args).fetchall()
            selected.update(status='closed', lease_id=key, lease_record=lease,
                            closure_event=closure[0], completion_event=completion, observation_event=observed)
        else:
            if pending:
                assert pending == [(ids['lease_id'],)]
            selected.update(status='not_closed' if pending else 'absent')
        if check_snapshot is not None:
            check_snapshot(connection)
        assert connection.total_changes == 0
        connection.execute('ROLLBACK;')
    finally:
        connection.close()
    assert before == (database.read_bytes(), database.stat().st_mtime_ns, set(database.parent.iterdir()))
    return selected


@pytest.mark.parametrize('prefix,boundary', [
    (3, 'owner'), (4, 'owner'), (8, 'owner'),
    (3, 'closure'), (4, 'closure'),
    (3, 'confirmed'), (4, 'confirmed'), (8, 'confirmed'),
])
def test_offline_recovery_atomic_reconciliation(tmp_path, prefix, boundary):
    """Exercise real SQLite rollback and reopen on inert, synthetic history only."""
    ids = {}
    if prefix == 8:
        def capture(_writer, original, *_frames):
            ids.update(original)

        directory = _released_completion(tmp_path, before_return=capture)
    else:
        directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    db = sqlite3.connect(database, isolation_level=None, timeout=0)
    denied = []

    def deny_commit(action, operation, _column, _schema, _trigger):
        if action == sqlite3.SQLITE_TRANSACTION and operation == 'COMMIT':
            denied.append(operation)
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    try:
        db.enable_load_extension(False)
        authority._settings(db, reopening=True)
        if prefix == 4:
            _stored_lease_step(db, ids, 'credential_released')
        _assert_fixture_history(db, prefix)
        original = _generation_snapshot(db)
        status = 'ready' if prefix == 8 else 'recovering'
        kind = 'unreleased' if prefix == 3 else 'interrupted_unknown'
        current = ids
        if boundary != 'owner':
            current, _ = _append_recovery(db, ids, status=status)
        if boundary == 'confirmed' and prefix != 8:
            _stored_lease_step(db, current, 'lease_closed', kind, reconcile=True)
        expected = _generation_snapshot(db)
        if boundary != 'confirmed':
            db.set_authorizer(deny_commit)
            with pytest.raises(sqlite3.DatabaseError) as error:
                if boundary == 'owner':
                    _append_recovery(db, ids, status=status)
                else:
                    _stored_lease_step(db, current, 'lease_closed', kind, reconcile=True)
            assert error.value.sqlite_errorcode == sqlite3.SQLITE_AUTH
            assert denied == ['COMMIT'] and db.in_transaction
            staged = authority._verify_populated_rows(db)
            assert staged['last_event_sequence'] == len(expected['events']) + 1
            assert staged['recovery_status'] == (status if boundary == 'owner' else 'ready')
    finally:
        # Closing an uncommitted connection lets SQLite roll it back. No retry
        # or manual journal handling, even on the synthetic denial path.
        db.close()

    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    reader = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, isolation_level=None)
    try:
        reader.enable_load_extension(False)
        reader.execute('PRAGMA query_only=ON')
        reader.execute('BEGIN;')
        state = authority._verify_populated_rows(reader)
        actual = _generation_snapshot(reader)
        assert actual == expected
        assert actual['reservations'] == original['reservations'] and len(actual['reservations']) == 1
        assert actual['events'][:prefix] == original['events']
        assert state['current_owner_id'] == current['owner_id']
        assert state['recovery_status'] == ('recovering' if boundary == 'closure' else 'ready')
        if prefix == 8:
            assert actual['leases'] == original['leases']
            assert len(actual['events']) == prefix + int(boundary == 'confirmed')
        elif boundary == 'confirmed':
            assert len(actual['events']) == prefix + 2
            assert reader.execute(
                'SELECT state,close_kind,cancel_requested,release_event_id IS NOT NULL,'
                'completion_event_id FROM leases').fetchall() == [
                    ('closed', kind, 1, prefix == 4, None)]
        else:
            assert reader.execute('SELECT state,cancel_requested FROM leases').fetchall() == [
                ('reserved' if prefix == 3 else 'released', int(boundary == 'closure'))]
        reader.execute('ROLLBACK;')
    finally:
        reader.close()
    lookup = _lookup_snapshot(database, ids, current)
    if prefix == 8:
        assert lookup['status'] == 'closed'
        assert json.loads(lookup['observation_event'])['details']['result']['outcome'] == 'ready'
        assert json.loads(lookup['completion_event'])['event_id'] == json.loads(
            lookup['lease_record'])['completion_event_id']
    elif boundary == 'confirmed':
        assert lookup['status'] == 'closed' and lookup['completion_event'] is None
    else:
        assert lookup['status'] == 'not_closed'


# Literal recovery SQL shared by the three offline cuts. No SQL from inventory.
_AUTH04_LEASE_GATE = (
    "SELECT * FROM leases WHERE lease_id=:lease_id AND state=:expected_state AND state<>'closed';"
)
_AUTH04_CLOSE = (
    "UPDATE leases SET state='closed', close_kind=:close_kind, "
    "completion_event_id=:completion_event_id, closure_event_id=:closure_event_id, "
    "canonical_record=:closed_record WHERE lease_id=:lease_id AND state=:expected_state "
    "AND state<>'closed';"
)
_AUTH04_OWNER_GATE = (
    'SELECT * FROM store_state WHERE singleton=1 AND current_owner_id=:previous_owner_id '
    'AND last_event_sequence=:expected_head_sequence AND last_event_sha256 IS :expected_head_sha256;'
)
_AUTH04_RECOVER = (
    'UPDATE store_state SET current_owner_id=:owner_owner_id, recovery_status=CASE WHEN EXISTS('
    "SELECT 1 FROM leases WHERE state<>'closed') THEN 'recovering' ELSE 'ready' END "
    'WHERE singleton=1 AND current_owner_id=:previous_owner_id '
    'AND last_event_sequence=:expected_head_sequence AND last_event_sha256 IS :expected_head_sha256;'
)


def _recovery_sql(sql):
    transaction = sql['transaction_sql']
    assert transaction['shared'] == dict(
        begin=authority._MANAGEMENT_BEGIN, abort=authority._MANAGEMENT_ROLLBACK,
        commit=authority._MANAGEMENT_COMMIT, insert_event=authority._INSERT_EVENT,
        insert_transaction=authority._INSERT_TRANSACTION, update_head=authority._UPDATE_HEAD)
    assert len(authority._CONSISTENCY_SQL) == 9
    assert set(transaction['precommit_checks'].values()) == set(authority._CONSISTENCY_SQL)
    close = transaction['methods']['close_lease']
    assert close['gate_queries'] == [authority._REVOKE_OWNER_GATE, _AUTH04_LEASE_GATE]
    assert close['mutation_statements'] == [_AUTH04_CLOSE, _RECONCILE_CLOSED]
    recover = transaction['methods']['recover_owner']
    assert recover['gate_queries'] == [_AUTH04_OWNER_GATE]
    assert recover['mutation_statements'] == [authority._INSERT_OWNER, _AUTH04_RECOVER]
    assert transaction['cancel_nonclosed']['select'] == authority._SELECT_CANCELLATIONS
    assert transaction['cancel_nonclosed']['update'] == authority._UPDATE_CANCELLATION
    assert transaction['cancel_nonclosed']['max_iterations'] == 2


def _auth04_check_close(db, ids, observed, release_frame):
    args = dict(ctx_owner_id=ids['owner_id'], ctx_session_id=ids['session_id'],
                ctx_broker_id=ids['broker_id'], lease_id=ids['lease_id'], expected_state='released')
    before = _generation_snapshot(db)
    changes = db.total_changes
    for field in ('ctx_owner_id', 'ctx_session_id', 'ctx_broker_id', 'expected_state'):
        stale = dict(args, **{field: 'reserved' if field == 'expected_state' else ids['store_id']})
        db.execute(authority._MANAGEMENT_BEGIN)
        owner = db.execute(authority._REVOKE_OWNER_GATE, stale).fetchall()
        if field == 'expected_state':
            assert len(owner) == 1 and not db.execute(_AUTH04_LEASE_GATE, stale).fetchall()
        else:
            assert owner == []
        db.execute(authority._MANAGEMENT_ROLLBACK)
        assert db.total_changes == changes and _generation_snapshot(db) == before

    db.execute(authority._MANAGEMENT_BEGIN)
    assert len(db.execute(authority._REVOKE_OWNER_GATE, args).fetchall()) == 1
    cursor = db.execute(_AUTH04_LEASE_GATE, args)
    row, = cursor.fetchall()
    lease = dict(zip((c[0] for c in cursor.description), row, strict=True))
    assert lease['canonical_record'] == release_frame and not lease['cancel_requested']
    state = authority._verify_populated_rows(db)
    assert state['last_event_sequence'] == 6 and state['last_event_sha256'] == observed['event_sha256']
    _assert_fixture_history(db, 6)


def _insert_fixture_event(db, event):
    values = {'event_' + key: value for key, value in event.items()}
    assert db.execute(authority._INSERT_EVENT, values).rowcount == 1


def _append_fixture_events(db, call_id, events, insert_event):
    first, last = events[0], events[-1]
    assert db.in_transaction
    assert db.execute(authority._INSERT_TRANSACTION, dict(
        tx_call_id=call_id, tx_transaction_id=first['transaction_id'],
        tx_first_sequence=first['sequence'], tx_last_sequence=last['sequence'])).rowcount == 1
    for event in events:
        assert event['transaction_id'] == first['transaction_id']
        insert_event(db, event)
    assert db.execute(authority._UPDATE_HEAD, dict(
        old_head_sequence=first['sequence'] - 1, old_head_sha256=first['previous_event_sha256'],
        new_head_sequence=last['sequence'], new_head_sha256=last['event_sha256'],
        management_event_count=int(last['kind'] == 'owner_recovered'))).rowcount == 1


def _commit_fixture_events(db, call_id, events, *, status='ready', snapshot=None):
    _append_fixture_events(db, call_id, events, _insert_fixture_event)
    last = events[-1]
    state = authority._verify_populated_rows(db)
    assert state['last_event_sha256'] == last['event_sha256'] and state['recovery_status'] == status
    if snapshot is not None:
        assert not snapshot
        snapshot.update(_generation_snapshot(db))
    db.execute(authority._MANAGEMENT_COMMIT)
    assert not db.in_transaction


def _recover_fixture(db, ids, head, predecessor_sha256, *, interrupted=None):
    # Expected head comes from the original fixture, never from a new owner's report.
    sequence = json.loads(head)['sequence']
    assert sequence == (8 if interrupted is None else 3 + int(interrupted['state'] == 'released'))
    args = dict(previous_owner_id=ids['owner_id'], expected_head_sequence=sequence,
                expected_head_sha256=_hash(head))
    before = _generation_snapshot(db)
    for key, value in (('previous_owner_id', ids['store_id']), ('expected_head_sequence', sequence - 1),
                       ('expected_head_sha256', predecessor_sha256)):
        db.execute(authority._MANAGEMENT_BEGIN)
        assert not db.execute(_AUTH04_OWNER_GATE, dict(args, **{key: value})).fetchall()
        db.execute(authority._MANAGEMENT_ROLLBACK)
        assert db.total_changes == 0 and _generation_snapshot(db) == before

    db.execute(authority._MANAGEMENT_BEGIN)
    assert len(db.execute(_AUTH04_OWNER_GATE, args).fetchall()) == 1
    reader = dict(ids, owner_id=_id(), session_id=_id(), broker_id=_id())
    details = dict(previous_owner_id=ids['owner_id'], cleanup_observation_id=_id())
    event = _event('owner_recovered', details, reader, sequence + 1, _hash(head))
    call_id = _id()
    assert db.execute(authority._INSERT_OWNER, dict(
        owner_owner_id=reader['owner_id'], owner_session_id=reader['session_id'],
        owner_broker_id=reader['broker_id'], owner_previous_owner_id=ids['owner_id'],
        owner_cleanup_observation_id=details['cleanup_observation_id'])).rowcount == 1
    assert db.execute(_AUTH04_RECOVER, dict(args, owner_owner_id=reader['owner_id'])).rowcount == 1
    if interrupted is None:
        assert db.execute("SELECT lease_id FROM leases WHERE state<>'closed'").fetchall() == []
    else:
        assert not interrupted['cancel_requested']
        selected = db.execute(authority._SELECT_CANCELLATIONS).fetchall()
        assert selected == [(ids['lease_id'], _lookup_bytes(interrupted))]
        cancelled = codec.encode_public_lease(
            dict(interrupted, cancel_requested=True), ids['engagement_id'],
            ids['operation_id'], ids['lease_id'])
        assert db.execute(authority._UPDATE_CANCELLATION, dict(
            cancelled_record=cancelled, cancelled_lease_id=ids['lease_id'])).rowcount == 1
    assert db.execute(authority._SELECT_CANCELLATIONS).fetchall() == []
    _commit_fixture_events(db, call_id, (event,),
                           status='ready' if interrupted is None else 'recovering')
    return reader, event


def test_offline_lookup_after_interrupted_return(tmp_path):
    check_auth04_interrupted_return(tmp_path)


def check_auth04_pinned_return(tmp_path, patch, identifiers):
    """Only the fixture ID source is deterministic. Store checks remain intact."""
    patch.setattr(sys.modules[__name__], '_id', lambda: next(identifiers))
    return check_auth04_interrupted_return(tmp_path)


def _interrupted_completion(tmp_path):
    """Real SQLite commit, then a fixture return error. No caller ACK channel."""
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    _recovery_sql(inventory['authority_sql_contract'])
    sql = inventory['authority_sql_contract']['read_sql']
    assert {key: sql[key] for key in _LOOKUP_SELECT} == _LOOKUP_SELECT
    original = {}
    committed = {}

    class InterruptedReturn(Exception):
        pass

    def stop(writer, identifiers, lease, closure, recorded, observed, result):
        assert not original
        with pytest.raises(sqlite3.ProgrammingError, match='closed database'):
            writer.execute('SELECT 1')
        original.update(ids=dict(identifiers), lease=lease, closure=closure,
                        recorded=recorded, observed=observed, result=result)
        raise InterruptedReturn

    with pytest.raises(InterruptedReturn):
        _released_completion(tmp_path, before_return=stop, close_snapshot=committed)
    return original, committed


def test_offline_original_lookup_after_interrupted_return(tmp_path):
    original, committed = _interrupted_completion(tmp_path)
    directory = tmp_path / 'owned'
    ids = original['ids']

    def verify_rows(connection):
        assert _generation_snapshot(connection) == committed
        assert len(committed['reservations']) == len(committed['leases']) == 1
        assert len(committed['owners']) == 1 and len(committed['events']) == 8

    selected = _lookup_snapshot(directory / authority.DATABASE_NAME, ids, ids,
                                check_snapshot=verify_rows)
    assert selected == dict(engagement_id=ids['engagement_id'], operation_id=ids['operation_id'],
                            lease_id=ids['lease_id'], status='closed', lease_record=original['lease'],
                            closure_event=original['closure'], completion_event=original['recorded'],
                            observation_event=original['observed'])
    frame = _lookup_claim(ids['operation_id'], 'closed', json.loads(original['lease']),
                          json.loads(original['result']))
    assert authority._lookup_result_matches(frame, **selected) is True
    assert authority.inspect_populated_store(directory) == 'offline_consistent'


def check_auth04_interrupted_return(tmp_path):
    """Real SQLite commit and cold comparison. No broker, live recovery or ACK channel."""
    original, committed = _interrupted_completion(tmp_path)
    directory = tmp_path / 'owned'
    database = directory / authority.DATABASE_NAME
    ids = original['ids']
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    connection = sqlite3.connect(database, isolation_level=None, timeout=0)
    try:
        connection.enable_load_extension(False)
        authority._settings(connection, reopening=True)
        before = _generation_snapshot(connection)
        assert before == committed
        assert len(before['reservations']) == len(before['leases']) == 1
        reader, event = _recover_fixture(connection, ids, original['closure'], _hash(original['recorded']))
        assert all(reader[name] != ids[name] for name in ('owner_id', 'session_id', 'broker_id'))
        assert reader['clock_epoch_id'] == ids['clock_epoch_id']
        after = _generation_snapshot(connection)
        for table in ('roe_revisions', 'reservations', 'leases'):
            assert after[table] == before[table]
        for table in ('events', 'transactions', 'owners'):
            assert after[table][:-1] == before[table]
        assert connection.execute('SELECT kind FROM events ORDER BY sequence').fetchall() == [
            (k,) for k in ('roe_adopted', 'lease_prepared', 'allowance_reserved',
                           'credential_released', 'exchange_observed', 'result_observed',
                           'result_recorded', 'lease_closed', 'owner_recovered')]
        columns = [col[1] for col in connection.execute('PRAGMA table_info(store_state)')]
        expected = dict(zip(columns, before['store_state'][0], strict=True))
        expected.update(current_owner_id=reader['owner_id'], last_event_sequence=9,
                        last_event_sha256=event['event_sha256'],
                        management_events_used=expected['management_events_used'] + 1)
        assert after['store_state'] == [tuple(expected.values())]
    finally:
        connection.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    history = []

    def read_history(db):
        assert not history
        history.extend(_read_recovery_history(db, after, original['lease'], event))
        assert len(history) == 11

    selected = _lookup_snapshot(database, ids, reader, check_snapshot=read_history)
    assert selected == dict(engagement_id=ids['engagement_id'], operation_id=ids['operation_id'],
                            lease_id=ids['lease_id'], status='closed', lease_record=original['lease'],
                            closure_event=original['closure'], completion_event=original['recorded'],
                            observation_event=original['observed'])
    frame = _lookup_claim(ids['operation_id'], 'closed', json.loads(original['lease']),
                          json.loads(original['result']))
    assert authority._lookup_result_matches(frame, **selected) is True
    wrong = json.loads(frame)
    wrong['result'].update(outcome='degraded', service_status='degraded')
    assert authority._lookup_result_matches(_lookup_bytes(wrong), **selected) is False
    result = json.loads(selected['observation_event'])['details']['result']
    assert codec.encode_public_result(result, ids['operation_id']) == original['result']
    return history, reader, result


def _read_recovery_history(db, expected, lease_frame, last):
    assert db.in_transaction and _generation_snapshot(db) == expected
    (roe,), = db.execute('SELECT canonical_record FROM roe_revisions').fetchall()
    (lease,), = db.execute('SELECT canonical_record FROM leases').fetchall()
    events = db.execute('SELECT canonical_record FROM events ORDER BY sequence').fetchall()
    assert len(events) == last['sequence'] and lease == lease_frame
    assert events[-1] == (last['canonical_record'],)
    return [json.loads(roe), json.loads(lease), *(json.loads(frame) for frame, in events)]


# AUTH02 and AUTH03 use inert SQLite metadata only. No credential or grant exists.
_INSERT_RESERVATION = (
    'INSERT INTO reservations (reservation_id, lease_id, operation_id, event_id, actions, '
    'connections, inbound_tls_bytes, outbound_tls_bytes, runtime_ms) VALUES '
    '(:reservation_reservation_id, :reservation_lease_id, :reservation_operation_id, '
    ':reservation_event_id, :reservation_actions, :reservation_connections, '
    ':reservation_inbound_tls_bytes, :reservation_outbound_tls_bytes, :reservation_runtime_ms);'
)
_MARK_RESERVED = (
    "UPDATE leases SET state='reserved', reservation_id=:reservation_reservation_id, "
    'operation_started_ns=:started_ns, work_deadline_ns=:work_deadline_ns, '
    'cleanup_deadline_ns=:cleanup_deadline_ns, canonical_record=:reserved_record '
    "WHERE lease_id=:lease_id AND state='prepared' AND cancel_requested=0 "
    'AND generation=:expected_generation;'
)
_RELEASED_GATE = (
    'SELECT l.* FROM leases l JOIN store_state s ON s.singleton=1 WHERE l.lease_id=:lease_id '
    "AND l.state='reserved' AND l.cancel_requested=0 AND l.store_owner_id=s.current_owner_id "
    'AND l.session_id=:ctx_session_id AND l.broker_id=:ctx_broker_id '
    'AND l.revision=s.current_revision AND l.generation=s.generation '
    'AND l.generation=:expected_generation AND :now_utc<l.expires_utc AND :now_ns<l.work_deadline_ns;'
)
_MARK_RELEASED = (
    "UPDATE leases SET state='released', release_event_id=:release_event_id, "
    "canonical_record=:released_record WHERE lease_id=:lease_id AND state='reserved' "
    'AND cancel_requested=0 AND generation=:expected_generation AND :now_ns<work_deadline_ns;'
)


def _store_fixture_reservation(db, ids, reserved, frame, vector):
    values = {key: ids[key] for key in ('reservation_id', 'lease_id', 'operation_id')}
    values.update(event_id=reserved['event_id'], **vector)
    params = {'reservation_' + key: value for key, value in values.items()}
    assert db.execute(_INSERT_RESERVATION, params).rowcount == 1
    params.update(lease_id=ids['lease_id'], expected_generation=0, reserved_record=frame,
                  started_ns=0, work_deadline_ns=4000000000, cleanup_deadline_ns=5000000000)
    assert db.execute(_MARK_RESERVED, params).rowcount == 1


def _interrupted_owner_cut(db, ids, released, original):
    db.execute(authority._MANAGEMENT_BEGIN)
    lease, fits = _assert_prepared_candidate(db, ids)
    assert fits == [(1,)] and not db.execute(
        "SELECT 1 FROM leases WHERE state IN ('reserved','released')").fetchall()
    state = authority._verify_populated_rows(db)
    assert state['last_event_sequence'] == 2
    reserved, frame, vector = _reservation_records(ids, lease, 2, state['last_event_sha256'], 0, None)
    call = _id()
    _store_fixture_reservation(db, ids, reserved, frame, vector)
    _commit_fixture_events(db, call, (reserved,), snapshot=None if released else original)
    if not released:
        return lease, reserved

    db.execute(authority._MANAGEMENT_BEGIN)
    args = dict(ctx_owner_id=ids['owner_id'], ctx_session_id=ids['session_id'],
                ctx_broker_id=ids['broker_id'], lease_id=ids['lease_id'], expected_generation=0,
                now_utc='2026-01-01T00:00:01.000000Z', now_ns=1)
    assert len(db.execute(authority._ADOPT_OWNER_GATE, args).fetchall()) == 1
    cursor = db.execute(_RELEASED_GATE, args)
    row, = cursor.fetchall()
    assert dict(zip((c[0] for c in cursor.description), row, strict=True))['canonical_record'] == frame
    marker = _event('credential_released', dict(
        reservation_id=ids['reservation_id'], tls_observation_id=_id()),
        ids, 4, reserved['event_sha256'], lease=True)
    call = _id()
    lease.update(state='released', release_event_id=marker['event_id'])
    encoded = codec.encode_public_lease(
        lease, ids['engagement_id'], ids['operation_id'], ids['lease_id'])
    assert db.execute(_MARK_RELEASED, dict(
        args, release_event_id=marker['event_id'], released_record=encoded)).rowcount == 1
    _commit_fixture_events(db, call, (marker,), snapshot=original)
    return lease, marker


def _close_interrupted_lease(db, ids, reader, recovery, lease):
    # The stale owner fails even the management gate. Its original lease cannot be reused.
    args = dict(ctx_owner_id=ids['owner_id'], ctx_session_id=ids['session_id'],
                ctx_broker_id=ids['broker_id'], lease_id=ids['lease_id'], expected_generation=0,
                now_utc='2026-01-01T00:00:01.000000Z', now_ns=1, expected_state=lease['state'])
    changes = db.total_changes
    db.execute(authority._MANAGEMENT_BEGIN)
    assert db.execute(authority._REVOKE_OWNER_GATE, args).fetchall() == []
    assert db.execute(authority._ADOPT_OWNER_GATE, args).fetchall() == []
    assert db.execute(_RELEASED_GATE, args).fetchall() == []
    db.execute(authority._MANAGEMENT_ROLLBACK)
    assert db.total_changes == changes

    db.execute(authority._MANAGEMENT_BEGIN)
    args.update(ctx_owner_id=reader['owner_id'], ctx_session_id=reader['session_id'],
                ctx_broker_id=reader['broker_id'])
    assert len(db.execute(authority._REVOKE_OWNER_GATE, args).fetchall()) == 1
    cursor = db.execute(_AUTH04_LEASE_GATE, args)
    row, = cursor.fetchall()
    cancelled = dict(lease, cancel_requested=True)
    assert dict(zip((c[0] for c in cursor.description), row, strict=True))['canonical_record'] == (
        _lookup_bytes(cancelled))
    kind = 'unreleased' if lease['state'] == 'reserved' else 'interrupted_unknown'
    closure = _event('lease_closed', dict(
        close_kind=kind, completion_event_id=None, cleanup_observation_id=_id()),
        reader, recovery['sequence'] + 1, recovery['event_sha256'], lease=True)
    call = _id()
    cancelled.update(state='closed', close_kind=kind, closure_event_id=closure['event_id'])
    frame = codec.encode_public_lease(
        cancelled, ids['engagement_id'], ids['operation_id'], ids['lease_id'])
    assert db.execute(_AUTH04_CLOSE, dict(
        args, close_kind=kind, completion_event_id=None, closure_event_id=closure['event_id'],
        closed_record=frame)).rowcount == 1
    assert db.execute(_RECONCILE_CLOSED).rowcount == 1
    _commit_fixture_events(db, call, (closure,))
    return closure, frame


def _interruption_sql():
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    sql = inventory['authority_sql_contract']
    _recovery_sql(sql)
    assert {key: sql['read_sql'][key] for key in _LOOKUP_SELECT} == _LOOKUP_SELECT
    methods = sql['transaction_sql']['methods']
    assert methods['reserve']['gate_queries'] == _RESERVATION_GATES
    assert methods['reserve']['mutation_statements'] == [_INSERT_RESERVATION, _MARK_RESERVED]
    assert methods['release']['gate_queries'] == [authority._ADOPT_OWNER_GATE, _RELEASED_GATE]
    assert methods['release']['mutation_statements'] == [_MARK_RELEASED]
    return methods


def check_interrupted_owner(tmp_path, patch, released, identifiers):
    """Check the two offline restart cuts. The connection boundary cannot prove broker death."""
    patch.setattr(sys.modules[__name__], '_id', lambda: next(identifiers))
    _interruption_sql()

    directory, ids = _populated(tmp_path, prepared_only=True)
    database = directory / authority.DATABASE_NAME
    original = {}
    writer = sqlite3.connect(database, isolation_level=None, timeout=0)
    try:
        writer.enable_load_extension(False)
        authority._settings(writer, reopening=True)
        lease, head = _interrupted_owner_cut(writer, ids, released, original)
    finally:
        writer.close()
    with pytest.raises(sqlite3.ProgrammingError, match='closed database'):
        writer.execute('SELECT 1')

    db = sqlite3.connect(database, isolation_level=None, timeout=0)
    try:
        db.enable_load_extension(False)
        authority._settings(db, reopening=True)
        db.execute('BEGIN;')
        state = authority._verify_populated_rows(db)
        _assert_fixture_history(db, 4 if released else 3)
        assert state['current_owner_id'] == ids['owner_id']
        assert state['last_event_sha256'] == head['event_sha256']
        assert _generation_snapshot(db) == original
        db.execute('ROLLBACK;')
        reader, recovery = _recover_fixture(
            db, ids, head['canonical_record'], head['previous_event_sha256'], interrupted=lease)
        assert all(reader[key] != ids[key] for key in ('owner_id', 'session_id', 'broker_id'))
        assert reader['clock_epoch_id'] == ids['clock_epoch_id']
        assert db.execute('SELECT current_owner_id,recovery_status FROM store_state').fetchall() == [
            (reader['owner_id'], 'recovering')]
        closure, frame = _close_interrupted_lease(db, ids, reader, recovery, lease)
        final = _generation_snapshot(db)
        for name in ('roe_revisions', 'reservations'):
            assert final[name] == original[name]
        for name in ('events', 'transactions'):
            assert final[name][:-2] == original[name]
        assert final['owners'][:-1] == original['owners']
        assert db.execute('SELECT current_owner_id,recovery_status FROM store_state').fetchall() == [
            (reader['owner_id'], 'ready')]
    finally:
        db.close()

    history = []

    def read_history(db):
        assert not history
        history.extend(_read_recovery_history(db, final, frame, closure))

    selected = _lookup_snapshot(database, ids, reader, check_snapshot=read_history)
    assert selected['status'] == 'closed' and selected['lease_record'] == frame
    assert selected['closure_event'] == closure['canonical_record']
    assert selected['completion_event'] is selected['observation_event'] is None
    claim = _lookup_claim(ids['operation_id'], 'closed', history[1])
    assert authority._lookup_result_matches(claim, **selected)
    return history, reader


@pytest.mark.parametrize('kind', ['unadmitted', 'unreleased', 'interrupted_unknown'])
def test_offline_lookup_closed_without_result(tmp_path, kind):
    directory, ids = _populated(tmp_path, prepared_only=kind == 'unadmitted')
    db = directory / authority.DATABASE_NAME
    connection = sqlite3.connect(db, isolation_level=None)
    try:
        connection.execute('PRAGMA foreign_keys=ON;')
        if kind == 'interrupted_unknown':
            _stored_lease_step(connection, ids, 'credential_released')
        reader, _ = _append_recovery(connection, ids)
        _stored_lease_step(connection, reader, 'lease_closed', kind)
    finally:
        connection.close()
    selected = _lookup_snapshot(db, ids, reader)
    operation = ids['operation_id']
    lease = json.loads(selected['lease_record'])
    assert lease['store_owner_id'] == ids['owner_id'] != reader['owner_id']
    assert lease['close_kind'] == kind
    assert selected['completion_event'] is selected['observation_event'] is None
    reply = _lookup_claim(operation, 'closed', lease)
    assert authority._lookup_result_matches(reply, **selected)
    for key in ('completion_event', 'observation_event'):
        assert not authority._lookup_result_matches(reply, **dict(selected, **{key: b''}))
    forged = dict(schema_version='1', operation_id=operation, outcome='interrupted_unknown',
                  service_identifier=None, service_status=None, http_status=None)
    assert not authority._lookup_result_matches(_lookup_claim(operation, 'closed', lease, forged),
                                                 **selected)


def test_offline_lookup_null_statuses(tmp_path):
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    absent = _id()
    selected = {
        'not_closed': _lookup_snapshot(database, ids, ids),
        'absent': _lookup_snapshot(database, ids, ids, absent=absent),
        'unavailable': dict(engagement_id=ids['engagement_id'], operation_id=ids['operation_id'],
                            status='unavailable'),
    }
    for status, expected in selected.items():
        assert status == expected['status']
        operation = expected['operation_id']
        reply = _lookup_claim(operation, status)
        assert authority._lookup_result_matches(reply, **expected) is True
        for other in ('absent', 'not_closed', 'unavailable', 'closed', 'unknown'):
            if other != status:
                assert not authority._lookup_result_matches(_lookup_claim(operation, other), **expected)
        for field in ('lease', 'result'):
            changed = json.loads(reply)
            changed[field] = {}
            assert not authority._lookup_result_matches(_lookup_bytes(changed), **expected)
        for extra in ('lease_record', 'closure_event', 'completion_event', 'observation_event', 'lease_id'):
            assert not authority._lookup_result_matches(reply, **dict(expected, **{extra: b''}))


def test_offline_lookup_reply_rejections(tmp_path, capfd):
    directory, ids = _completed(tmp_path)
    selected = _lookup_snapshot(directory / authority.DATABASE_NAME, ids, ids)
    operation = ids['operation_id']
    lease = json.loads(selected['lease_record'])
    result = json.loads(selected['observation_event'])['details']['result']
    assert result['outcome'] == 'tls_refused' and lease['release_event_id'] is None
    frame = _lookup_claim(operation, 'closed', lease, result)
    assert authority._lookup_result_matches(frame, **selected)
    for invalid in (
            b'', None, bytearray(frame), frame + b'\n', frame + b'\x00', b'[' * 4096,
            frame.ljust(4097), b'\xff', b'{"status":"closed",' + frame[1:],
            b'{"extra":"DO_NOT_LOG",' + frame[1:], frame.replace(b'false', b'0', 1),
            _lookup_claim(_id(), 'closed', lease, result), _lookup_claim(operation, 'closed', lease),
            _lookup_claim(operation, 'closed', None, result),
            _lookup_claim(operation, 'closed', dict(lease, action_sha256='e' * 64), result),
            _lookup_claim(operation, 'closed', lease, dict(result, outcome='cancelled'))):
        assert type(invalid) is not bytes or invalid != frame
        assert authority._lookup_result_matches(invalid, **selected) is False
    for field in ('lease_id', 'operation_id', 'engagement_id'):
        for value in (_id(), 'DO_NOT_LOG', False, None):
            assert not authority._lookup_result_matches(frame, **dict(selected, **{field: value}))
    for field in ('lease_record', 'closure_event', 'completion_event', 'observation_event'):
        for value in (None, b'', b'{', selected[field] + b'\n', b'1' * 4097):
            assert not authority._lookup_result_matches(frame, **dict(selected, **{field: value}))
    assert capfd.readouterr() == ('', '')


def test_offline_lookup_wrong_links(tmp_path):
    directory, ids = _completed(tmp_path)
    selected = _lookup_snapshot(directory / authority.DATABASE_NAME, ids, ids)
    lease = json.loads(selected['lease_record'])
    observed = json.loads(selected['observation_event'])
    recorded = json.loads(selected['completion_event'])
    closed = json.loads(selected['closure_event'])
    frame = _lookup_claim(ids['operation_id'], 'closed', lease, observed['details']['result'])
    assert authority._lookup_result_matches(frame, **selected)

    # Rehash downstream events so a broken link is not hidden by stale hashes.
    def refuses(obs=observed, rec=recorded, end=closed):
        obs_frame = _lookup_bytes(obs)
        rec_frame = _lookup_bytes(dict(rec, previous_event_sha256=_hash(obs_frame)))
        end_frame = _lookup_bytes(dict(end, previous_event_sha256=_hash(rec_frame)))
        claim = dict(selected, observation_event=obs_frame, completion_event=rec_frame,
                     closure_event=end_frame)
        assert not authority._lookup_result_matches(frame, **claim)

    for field in ('actor_owner_id', 'actor_session_id', 'event_id', 'operation_id',
                  'engagement_id', 'lease_id'):
        refuses(obs=dict(observed, **{field: _id()}))
        refuses(rec=dict(recorded, **{field: _id()}))
        refuses(end=dict(closed, **{field: _id()}))
    refuses(obs=dict(observed, sequence=recorded['sequence']))
    refuses(obs=dict(observed, transaction_id=recorded['transaction_id']))
    refuses(obs=dict(observed, kind='cancellation_requested', details={'reason': 'operator_cancel'}))
    refuses(rec=dict(recorded, details=dict(recorded['details'], observation_event_id=_id())))
    refuses(rec=dict(recorded, details=dict(recorded['details'], result_sha256='0' * 64)))
    refuses(rec=dict(recorded, generation=recorded['generation'] + 1))
    refuses(end=dict(closed, sequence=closed['sequence'] + 1))
    refuses(end=dict(closed, transaction_id=_id()))
    refuses(end=dict(closed, details=dict(closed['details'], completion_event_id=_id())))
    for key, event in (('closure_event', closed), ('completion_event', recorded)):
        changed = _lookup_bytes(dict(event, previous_event_sha256='0' * 64))
        assert not authority._lookup_result_matches(frame, **dict(selected, **{key: changed}))


def test_offline_lookup_untrusted_types():
    class Poison(str):
        def __eq__(self, other):
            pytest.fail('caller comparison invoked', pytrace=False)

    class Payload(bytes):
        def __eq__(self, other):
            pytest.fail('caller comparison invoked', pytrace=False)

    subject = dict(operation_id=_id(), engagement_id=_id(), status='absent')
    frame = _lookup_claim(subject['operation_id'], 'absent')
    assert not authority._lookup_result_matches(Payload(frame), **subject)
    for key, value in subject.items():
        assert not authority._lookup_result_matches(frame, **dict(subject, **{key: Poison(value)}))


def test_exact_ddl_is_embedded_without_runtime_inventory_lookup():
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    assert list(authority.DDL) == inventory['authority_sql_contract']['ddl_statements']
    assert len(authority.DDL) == 42
    sql = inventory['authority_sql_contract']['transaction_sql']
    adopt = sql['methods']['adopt_roe']
    assert adopt['gate_queries'] == [authority._ADOPT_OWNER_GATE, authority._ADOPT_GENERATION_GATE]
    assert adopt['mutation_statements'] == [authority._INSERT_ROE, authority._ADOPT_STATE]
    assert sql['cancel_nonclosed']['select'] == authority._SELECT_CANCELLATIONS
    assert sql['cancel_nonclosed']['update'] == authority._UPDATE_CANCELLATION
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


@pytest.mark.parametrize('populated', [False, True], ids=['empty', 'populated'])
@pytest.mark.parametrize('tail', ['none', 'zero_page', 'duplicate_page'])
def test_cold_inspection_requires_exact_page_span(tmp_path, populated, tail):
    if populated:
        directory, _ = _populated(tmp_path)
        inspect = authority.inspect_populated_store
        expected = 'offline_consistent'
    else:
        directory = _created(tmp_path)
        inspect = authority.verify_empty_store
        expected = 'uninitialized'
    database = directory / authority.DATABASE_NAME
    original = database.read_bytes()
    page_size = authority.PAGE_SIZE
    if tail != 'none':
        extra = bytes(page_size) if tail == 'zero_page' else original[:page_size]
        with database.open('ab') as stream:
            assert stream.write(extra) == page_size
    before = database.stat()
    contents = database.read_bytes()
    assert len(contents) % page_size == 0 and len(contents) < authority.DATABASE_MAX_BYTES
    if tail == 'none':
        assert inspect(directory) == expected
    else:
        _refused(lambda: inspect(directory))
    after = database.stat()
    assert os.path.samestat(before, after)
    assert before.st_mtime_ns == after.st_mtime_ns
    assert database.read_bytes() == contents
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}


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


def test_cold_readers_leave_hot_journal_for_sqlite(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    database = directory / authority.DATABASE_NAME
    journal = directory / (database.name + '-journal')
    pristine = database.read_bytes()
    uri = database.as_uri() + '?mode=rw'
    # Only this isolated fixture writer exits without closing. A small cache
    # forces dirty pages onto disk before COMMIT, even on a roomy filesystem.
    child = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], uri=True, timeout=0, isolation_level=None)
sql = db.execute
assert sql('PRAGMA page_size').fetchone() == (4096,)
assert sql('PRAGMA journal_mode').fetchone() == ('delete',)
assert sql('PRAGMA max_page_count=8192').fetchone() == (8192,)
sql('PRAGMA synchronous=EXTRA')
assert sql('PRAGMA synchronous').fetchone() == (3,)
sql('PRAGMA foreign_keys=ON')
sql('PRAGMA recursive_triggers=ON')
sql('PRAGMA mmap_size=0')
sql('PRAGMA temp_store=MEMORY')
sql('PRAGMA cache_size=8')
sql('PRAGMA cache_spill=ON')
sql('BEGIN IMMEDIATE')
sql('CREATE TABLE scratch(payload BLOB)')
sql('INSERT INTO scratch VALUES (zeroblob(262144))')
assert db.in_transaction
os._exit(73)
"""
    result = subprocess.run([sys.executable, '-ISB', '-c', child, uri],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
    assert result.returncode == 73, result.stderr

    def snapshot():
        assert set(directory.iterdir()) == {database, journal}
        files = {}
        for path, limit in ((database, authority.DATABASE_MAX_BYTES),
                            (journal, authority.JOURNAL_MAX_BYTES)):
            info = path.lstat()
            assert info.st_mode == 0o100600 and info.st_nlink == 1
            assert 0 < info.st_size <= limit
            files[path] = (info.st_dev, info.st_ino, info.st_mtime_ns, path.read_bytes())
        return files

    interrupted = snapshot()
    assert interrupted[database][-1] != pristine
    data = interrupted[journal][-1]
    assert len(data) > 512 and data[:8] == bytes.fromhex('d9d505f920a163d7')
    assert int.from_bytes(data[8:12], 'big') > 0
    assert int.from_bytes(data[16:20], 'big') * authority.PAGE_SIZE == len(pristine)
    assert int.from_bytes(data[24:28], 'big') == authority.PAGE_SIZE

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, 'connect', lambda *a, **kw: pytest.fail('cold reader opened SQLite'))
        for inspect in (authority.verify_empty_store, authority.inspect_populated_store):
            _refused(lambda: inspect(directory))
            assert snapshot() == interrupted

    # Only SQLite may resolve this single-database fixture's journal.
    db = sqlite3.connect(uri, uri=True, timeout=0, isolation_level=None)
    try:
        assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert db.execute('PRAGMA foreign_key_check').fetchall() == []
    finally:
        db.close()
    assert set(directory.iterdir()) == {database}
    assert database.read_bytes() == pristine
    assert authority.verify_empty_store(directory) == 'uninitialized'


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


def _split_history(tmp_path, *, recovery, damage=None, field=None):
    """Two owned offline actions. A later recovery never creates a reservation."""
    single = dict(contract.EVENT_BUDGET_VECTOR)
    double = {key: 2 * value for key, value in single.items()}
    budget = double.copy()
    first, second = single, double.copy()
    if damage == 'over_limit':
        budget[field] -= 1
    elif damage == 'reset':
        second[field] = single[field]
    elif damage == 'inverted':
        first, second = double, single
    directory, original = _completed(tmp_path, first_budget=budget, first_usage=first)
    database = directory / authority.DATABASE_NAME
    connection = sqlite3.connect(database, isolation_level=None)
    try:
        connection.execute('PRAGMA foreign_keys=ON;')
        digest, = connection.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()
        next_ids = dict(original, lease_id=_id(), operation_id=_id(), reservation_id=_id(),
                        approval_id=_id(), credential_reference=_id())
        _append_reservation(connection, next_ids, digest, usage=second, start=5000000000)
        if recovery:
            _append_recovery(connection, next_ids)
        assert connection.execute(
            'SELECT count(DISTINCT lease_id), count(DISTINCT operation_id) FROM reservations'
        ).fetchone() == (2, 2)
    finally:
        connection.close()
    return directory


@pytest.mark.parametrize('recovery', [False, True])
@pytest.mark.parametrize('damage', [None, 'inverted'])
@pytest.mark.parametrize('reverse', [False, True])
def test_split_allowance_follows_verified_sequence(tmp_path, monkeypatch, recovery, damage, reverse):
    directory = _split_history(tmp_path, recovery=recovery, damage=damage)
    database = directory / authority.DATABASE_NAME
    before = database.read_bytes()
    bounded_rows = authority._bounded_rows

    def scan(connection, table):
        rows = bounded_rows(connection, table)
        if table == 'events':
            # SELECT without ORDER BY may yield either order.
            rows.sort(key=lambda row: row['sequence'], reverse=reverse)
        return rows

    monkeypatch.setattr(authority, '_bounded_rows', scan)
    if damage is None:
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    else:
        _refused(lambda: authority.inspect_populated_store(directory))
    assert database.read_bytes() == before


@pytest.mark.parametrize('field', [
    'actions', 'connections', 'inbound_tls_bytes', 'outbound_tls_bytes', 'runtime_ms'])
@pytest.mark.parametrize('damage', ['over_limit', 'reset'])
def test_split_allowance_survives_recovery(tmp_path, field, damage):
    directory = _split_history(tmp_path, recovery=True, damage=damage, field=field)
    _refused(lambda: authority.inspect_populated_store(directory))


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


@pytest.mark.parametrize('recoveries', [1, 2])
@pytest.mark.parametrize('history, status, cancelled, consistent', [
    (_populated, 'recovering', False, False),
    (_populated, 'recovering', True, True),
    (_populated, 'ready', False, False),
    (_populated, 'ready', True, False),
    (_completed, 'ready', False, True),
])
def test_cold_inspection_old_owner_cancellation(
        tmp_path, history, status, cancelled, consistent, recoveries):
    directory, original = history(tmp_path)
    database = directory / authority.DATABASE_NAME
    connection = sqlite3.connect(database, isolation_level=None)
    try:
        connection.execute('PRAGMA foreign_keys=ON;')
        lease = json.loads(connection.execute('SELECT canonical_record FROM leases').fetchone()[0])
        current = original
        for _ in range(recoveries):
            current, _ = _append_recovery(connection, current, cancel=cancelled, status=status)
        assert current['owner_id'] != original['owner_id']
        assert connection.execute(
            'SELECT current_owner_id, recovery_status, current_revision, generation, revoked '
            'FROM store_state').fetchone() == (current['owner_id'], status, 1, 0, 0)
        # Only the cancellation bit can change, even across repeated owner changes.
        lease['cancel_requested'] = cancelled
        expected = codec.encode_public_lease(
            lease, original['engagement_id'], original['operation_id'], original['lease_id'])
        assert connection.execute(
            'SELECT cancel_requested, canonical_record FROM leases').fetchall() == [
                (int(cancelled), expected)]
    finally:
        connection.close()
    before = (database.read_bytes(), database.stat().st_mtime_ns)
    if consistent:
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    else:
        _refused(lambda: authority.inspect_populated_store(directory))
    assert (database.read_bytes(), database.stat().st_mtime_ns) == before
    assert set(os.listdir(directory)) == {authority.DATABASE_NAME}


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


def _stored_lease_step(connection, ids, kind, close_kind=None, *, orphan_cancel=False,
                       reconcile=False, proof_id=None):
    """Append one synthetic ledger event without exercising a live operation."""
    sequence, previous, revision, generation = connection.execute(
        'SELECT last_event_sequence+1,last_event_sha256,current_revision,generation FROM store_state'
    ).fetchone()
    prior = connection.execute('SELECT canonical_record FROM leases WHERE lease_id=?',
                               (ids['lease_id'],)).fetchone()[0]
    lease = json.loads(prior)
    if kind == 'cancellation_requested':
        assert proof_id is None
        details = {'reason': 'operator_cancel'}
        lease['cancel_requested'] = True
    elif kind == 'credential_released':
        details = {'reservation_id': lease['reservation_id'],
                   'tls_observation_id': _id() if proof_id is None else proof_id}
    elif kind == 'exchange_observed':
        details = {'phase': 'pre_write',
                   'progress_observation_id': _id() if proof_id is None else proof_id,
                   'release_event_id': lease['release_event_id']}
    else:
        assert kind == 'lease_closed'
        details = {'close_kind': close_kind, 'completion_event_id': None,
                   'cleanup_observation_id': _id() if proof_id is None else proof_id}
    event = _event(kind, details, ids, sequence, previous, lease=True,
                   revision=revision, generation=generation)
    if kind == 'lease_closed':
        lease.update(state='closed', close_kind=close_kind, closure_event_id=event['event_id'])
        if orphan_cancel:
            lease['cancel_requested'] = True
    elif kind == 'credential_released':
        lease.update(state='released', release_event_id=event['event_id'])
    frame = codec.encode_public_lease(
        lease, ids['engagement_id'], ids['operation_id'], ids['lease_id'])
    connection.execute('BEGIN IMMEDIATE;')
    _insert(connection, 'transactions', {
        'transaction_id': event['transaction_id'], 'call_id': _id(),
        'first_sequence': sequence, 'last_sequence': sequence,
    })
    _insert(connection, 'events', event)
    # A duplicate cancellation is a spurious event with no legal state change.
    if frame != prior:
        connection.execute(
            'UPDATE leases SET state=?,cancel_requested=?,release_event_id=?,closure_event_id=?,'
            'close_kind=?,canonical_record=? WHERE lease_id=?',
            (lease['state'], int(lease['cancel_requested']), lease['release_event_id'],
             lease['closure_event_id'], lease['close_kind'], frame, ids['lease_id']))
    connection.execute('UPDATE store_state SET last_event_sequence=?,last_event_sha256=?',
                       (sequence, event['event_sha256']))
    if reconcile:
        assert kind == 'lease_closed'
        connection.execute(_RECONCILE_CLOSED)
    connection.execute('COMMIT;')
    return event


@pytest.mark.parametrize('replay', [False, True], ids=['distinct', 'replayed'])
@pytest.mark.parametrize('first,second', [
    ('tls', 'close'), ('progress', 'close'), ('other_close', 'tls'),
    ('other_close', 'progress'), ('other_close', 'close'),
    ('recover', 'close'), ('close', 'recover'), ('recover', 'recover'),
])
def test_offline_recovery_reference_ownership(tmp_path, first, second, replay):
    """Only the proof ID changes. Each ledger and its event chain are built from scratch."""
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    first_id = _id()
    second_id = first_id if replay else _id()
    db = sqlite3.connect(database, isolation_level=None)
    try:
        db.execute('PRAGMA foreign_keys=ON;')
        close_kind = 'unreleased'
        for role, proof in ((first, first_id), (second, second_id)):
            if role == 'other_close':
                digest, = db.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()
                other = dict(ids, lease_id=_id(), operation_id=_id(), approval_id=_id(),
                             credential_reference=_id(), reservation_id=_id())
                _append_reservation(db, other, digest, prepared_only=True, action_sha256='e' * 64)
                _stored_lease_step(db, other, 'lease_closed', 'unadmitted', proof_id=proof)
            elif role in ('tls', 'progress'):
                _stored_lease_step(db, ids, 'credential_released',
                                   proof_id=proof if role == 'tls' else _id())
                if role == 'progress':
                    _stored_lease_step(db, ids, 'exchange_observed', proof_id=proof)
                close_kind = 'interrupted_unknown'
            elif role == 'close':
                _stored_lease_step(db, ids, 'lease_closed', close_kind, proof_id=proof,
                                   reconcile=first == 'recover')
            else:
                assert role == 'recover'
                status = 'ready' if first == 'close' else 'recovering'
                ids, _ = _append_recovery(db, ids, status=status, proof_id=proof)
        if 'close' not in (first, second):
            _stored_lease_step(db, ids, 'lease_closed', close_kind, reconcile=second == 'recover')
        assert all(db.execute(sql).fetchone() is None for sql in authority._CONSISTENCY_SQL)
        keys = ('tls_observation_id', 'progress_observation_id', 'cleanup_observation_id')
        proofs = [value for (frame,) in db.execute('SELECT canonical_record FROM events')
                  for key, value in json.loads(frame)['details'].items() if key in keys]
        assert proofs.count(first_id) == (2 if replay else 1) and second_id in proofs
        assert len(proofs) - len(set(proofs)) == int(replay)
    finally:
        db.close()
    before = database.read_bytes()
    if replay:
        _refused(lambda: authority.inspect_populated_store(directory))
    else:
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert database.read_bytes() == before


# Test-only SQL pinned to the inventory. The owner check is shared with adoption.
_RESERVATION_GATES = [
    authority._ADOPT_OWNER_GATE,
    "SELECT l.* FROM leases l JOIN store_state s ON s.singleton=1 WHERE l.lease_id=:lease_id "
    "AND l.state='prepared' AND l.cancel_requested=0 AND l.store_owner_id=s.current_owner_id "
    "AND l.session_id=:ctx_session_id AND l.broker_id=:ctx_broker_id "
    "AND l.revision=s.current_revision AND l.generation=s.generation "
    "AND l.generation=:expected_generation AND :now_utc<l.expires_utc;",
    "SELECT r.revision FROM roe_revisions r JOIN store_state s ON s.current_revision=r.revision "
    "WHERE s.singleton=1 AND (SELECT count(*)+1 FROM reservations)<=r.actions "
    "AND (SELECT count(*)+1 FROM reservations)<=r.connections "
    "AND (SELECT count(*)+1 FROM reservations)*8192<=r.outbound_tls_bytes "
    "AND (SELECT count(*)+1 FROM reservations)*16384<=r.inbound_tls_bytes "
    "AND (SELECT count(*)+1 FROM reservations)*5000<=r.runtime_ms;",
]
_RECONCILE_CLOSED = (
    "UPDATE store_state SET recovery_status=CASE WHEN NOT EXISTS(SELECT 1 FROM leases "
    "WHERE state<>'closed') THEN 'ready' ELSE recovery_status END WHERE singleton=1;"
)


def _assert_prepared_candidate(db, ids):
    args = dict(ctx_owner_id=ids['owner_id'], ctx_session_id=ids['session_id'],
                ctx_broker_id=ids['broker_id'], lease_id=ids['lease_id'],
                expected_generation=0, now_utc='2026-01-01T00:00:01.000000Z')
    owner, prepared, allowance = _RESERVATION_GATES
    assert len(db.execute(owner, args).fetchall()) == 1
    cursor = db.execute(prepared, args)
    row, = cursor.fetchall()
    lease = dict(zip((column[0] for column in cursor.description), row, strict=True))
    assert all(lease[key] == ids[key] for key in ('lease_id', 'operation_id', 'approval_id'))
    return json.loads(lease['canonical_record']), db.execute(allowance).fetchall()


def _contend_for_last_action(directory, binding, candidates, first_index):
    """Schedule two identical fixture transactions at the actual SQLite BEGIN."""
    barrier = threading.Barrier(2, timeout=10)
    confirmed = threading.Event()
    outcomes = {}
    errors = []
    trace = []

    def contend(index):
        ids = candidates[index]
        store = authority._ManagementStore(directory, binding)
        db = store._connection

        class Instrumented:
            @property
            def in_transaction(self):
                return db.in_transaction

            def execute(self, sql, params=()):
                if sql == 'BEGIN IMMEDIATE;':
                    assert not db.in_transaction
                    trace.append((index, 'waiting'))
                    barrier.wait()
                    if index != first_index:
                        assert confirmed.wait(10) and first_index in outcomes
                cursor = db.execute(sql, params)
                if sql in ('BEGIN IMMEDIATE;', 'BEGIN;', 'COMMIT;', 'ROLLBACK;'):
                    trace.append((index, sql))
                return cursor

        def write_fixture():
            assert db.in_transaction
            # Owner and prepared-state queries must still succeed in the
            # losing transaction. Only the final budget query may deny it.
            lease, fits = _assert_prepared_candidate(db, ids)
            trace.append((index, 'budget', len(fits)))
            if not fits:
                raise authority._ManagementRefused()
            assert fits == [(1,)]
            assert not db.execute(
                "SELECT 1 FROM leases WHERE state IN ('reserved','released')").fetchall()
            sequence, head = db.execute(
                'SELECT last_event_sequence,last_event_sha256 FROM store_state').fetchone()
            assert sequence == 3
            event, change = _reservation_fixture(ids, lease, sequence, head, 0, None)
            _fixture_changes(db, (event,), change)
            return {'last_event_sequence': 4, 'last_event_sha256': event['event_sha256']}, event

        try:
            assert store.state == 'ready' and db.total_changes == 0
            assert _assert_prepared_candidate(db, ids)[1] == [(1,)]
            store._connection = Instrumented()
            try:
                event = store._transaction('ready', write_fixture)
            except authority._ManagementRefused:
                assert db.total_changes == 0
                event = None
            assert store.state == 'ready' and not db.in_transaction
            outcomes[index] = (event, _generation_snapshot(db), db, threading.get_ident())
            if index == first_index:
                trace.append((index, 'confirmed'))
                confirmed.set()
        finally:
            store._connection = db
            store.close()

    def secondary():
        try:
            contend(1)
        except BaseException as error:
            errors.append(error)
            barrier.abort()
            confirmed.set()

    worker = threading.Thread(target=secondary)
    worker.start()
    try:
        contend(0)
    except BaseException:
        barrier.abort()
        confirmed.set()
        raise
    finally:
        worker.join(timeout=12)
        assert not worker.is_alive()
    if errors:
        raise errors[0]
    event, committed, first_db, first_thread = outcomes[first_index]
    denied, unchanged, other_db, other_thread = outcomes[1 - first_index]
    assert first_db is not other_db and first_thread != other_thread
    assert event is not None and denied is None
    assert unchanged == committed and len(committed['reservations']) == 1
    assert sorted(trace[:2]) == [(0, 'waiting'), (1, 'waiting')]
    return event, committed, trace[2:]


def _check_retained_allowance(database, winner, loser, fresh, reserved, original, final):
    before = database.read_bytes(), database.stat().st_mtime_ns, set(database.parent.iterdir())
    db = sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, isolation_level=None)
    try:
        db.enable_load_extension(False)
        db.execute('PRAGMA query_only=ON;')
        db.execute('BEGIN;')
        state = authority._verify_populated_rows(db)
        assert state['recovery_status'] == 'ready'
        assert db.execute('SELECT * FROM reservations').fetchall() == original
        assert db.execute('SELECT canonical_record FROM events WHERE sequence=4').fetchall() == [
            (reserved['canonical_record'],)]
        assert db.execute(
            'SELECT lease_id,operation_id,store_owner_id,session_id,state,close_kind,'
            'reservation_id,release_event_id,cancel_requested FROM leases ORDER BY close_kind'
        ).fetchall() == [
            (loser['lease_id'], loser['operation_id'], loser['owner_id'], loser['session_id'],
             'closed', 'unadmitted', None, None, 1),
            (winner['lease_id'], winner['operation_id'], winner['owner_id'], winner['session_id'],
             'closed', 'unreleased', winner['reservation_id'], None, 0)]
        # Evaluate the budget predicate in this same read snapshot, before projection.
        fits = db.execute(_RESERVATION_GATES[2]).fetchall()
        assert fits == [] and db.total_changes == 0
        row, = db.execute(
            'SELECT s.store_id,s.engagement_id,s.current_owner_id,o.session_id,o.broker_id,'
            's.current_revision,s.generation,s.last_event_sequence,s.last_event_sha256,'
            'r.actions,r.connections,r.inbound_tls_bytes,r.outbound_tls_bytes,r.runtime_ms,'
            '(SELECT count(*) FROM reservations) FROM store_state s JOIN owners o '
            'ON o.owner_id=s.current_owner_id JOIN roe_revisions r '
            'ON r.revision=s.current_revision '
            "WHERE s.singleton=1 AND s.recovery_status='ready'").fetchall()
        assert row[:9] == (winner['store_id'], winner['engagement_id'], fresh['owner_id'],
                           fresh['session_id'], fresh['broker_id'], 1, 0, 7,
                           _hash(final['canonical_record']))
        budgets = dict(zip(('actions', 'connections', 'inbound_tls_bytes', 'outbound_tls_bytes',
                            'runtime_ms'), row[9:14], strict=True))
        assert budgets == dict(contract.ROE_BUDGET_MAXIMA, actions=1) and row[14] == 1
        usage = json.loads(reserved['canonical_record'])['details']['usage_after']
        assert usage == {key: amount * row[14] for key, amount in contract.EVENT_BUDGET_VECTOR}
        db.execute('ROLLBACK;')
    finally:
        db.close()
    assert before == (database.read_bytes(), database.stat().st_mtime_ns,
                      set(database.parent.iterdir()))
    writer, record = _id(), _id()
    observation = dict(
        schema_version='s43-allowance-observed-v1', writer_id=writer, record_id=record,
        store_id=row[0], engagement_id=row[1], owner_id=row[2], session_id=row[3],
        revision=row[5], generation=row[6], last_event_sequence=row[7], last_event_sha256=row[8],
        clock_epoch_id=winner['clock_epoch_id'], runtime_lock_sha256='b' * 64,
        observed_monotonic_ns=5000000001, budgets=budgets, reservation_count=row[14],
        next_reservation_fits=bool(fits))
    plan = ('allowance_observed', fresh['owner_id'], fresh['session_id'], writer,
            winner['engagement_id'], winner['store_id'], winner['clock_epoch_id'], record)
    decoded, = codec.decode_public_transactions_jsonl(
        _lookup_bytes(observation) + b'\n', (plan,))
    assert decoded == observation
    return decoded


def check_last_action(tmp_path, monkeypatch, winner_index):
    """Synthetic storage history only. No release, actual owner change or acceptance claim."""
    inventory = json.loads((Path(__file__).resolve().parents[1]
                            / 'docs/stage4-synthetic-custody-gates.json').read_text())
    methods = inventory['authority_sql_contract']['transaction_sql']['methods']
    assert _RESERVATION_GATES == methods['reserve']['gate_queries']
    assert _RECONCILE_CLOSED == methods['close_lease']['mutation_statements'][-1]
    directory, first = _populated(tmp_path, first_budget={'actions': 1}, prepared_only=True)
    second = dict(first, lease_id=_id(), operation_id=_id(), approval_id=_id(),
                  credential_reference=_id(), reservation_id=_id())
    database = directory / authority.DATABASE_NAME
    db = sqlite3.connect(database, isolation_level=None)
    try:
        db.execute('PRAGMA foreign_keys=ON;')
        digest, = db.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()
        _append_reservation(db, second, digest, prepared_only=True, action_sha256='e' * 64)
        assert db.execute('SELECT count(DISTINCT action_sha256),count(DISTINCT approval_id),'
                          'count(DISTINCT operation_id) FROM leases').fetchone() == (2, 2, 2)
    finally:
        db.close()
    winner, loser = ((first, second), (second, first))[winner_index]
    reserved, committed, trace = _contend_for_last_action(
        directory, _management_binding(monkeypatch, first), (first, second), winner_index)
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    db = sqlite3.connect(database, isolation_level=None)
    try:
        assert _generation_snapshot(db) == committed
        db.execute('PRAGMA foreign_keys=ON;')
        _stored_lease_step(db, winner, 'lease_closed', 'unreleased')
        fresh, _ = _append_recovery(db, loser)
        assert all(fresh[key] != loser[key] for key in ('owner_id', 'session_id', 'broker_id'))
        final = _stored_lease_step(db, fresh, 'lease_closed', 'unadmitted', reconcile=True)
    finally:
        db.close()
    observed = _check_retained_allowance(
        database, winner, loser, fresh, reserved, committed['reservations'], final)
    return trace, observed


@pytest.mark.parametrize('winner_index', [0, 1])
def test_offline_last_action_retained_after_fixture_recovery(tmp_path, monkeypatch, winner_index):
    _, observed = check_last_action(tmp_path, monkeypatch, winner_index)
    assert observed['reservation_count'] == 1
    assert observed['next_reservation_fits'] is False


def _stored_handoff(connection, first, second, close_kind, overlap):
    """Build the same legal final projection with two different historical orders."""
    sequence, previous = connection.execute(
        'SELECT last_event_sequence+1,last_event_sha256 FROM store_state').fetchone()
    vector = dict(contract.EVENT_BUDGET_VECTOR)
    timing = dict(operation_started_ns=5000000000, work_deadline_ns=9000000000,
                  cleanup_deadline_ns=10000000000)
    closing = ('lease_closed', {
        'close_kind': close_kind, 'completion_event_id': None, 'cleanup_observation_id': _id(),
    }, first)
    reserving = ('allowance_reserved', {
        'reservation_id': second['reservation_id'], **timing, 'reserved': vector,
        'usage_after': {key: value * 2 for key, value in vector.items()},
    }, second)
    order = (reserving, closing) if overlap else (closing, reserving)
    events = {}
    for kind, details, ids in order:
        event = _event(kind, details, ids, sequence, previous, lease=True)
        events[kind] = event
        sequence, previous = sequence + 1, event['event_sha256']

    def frame(ids, **changes):
        stored, = connection.execute('SELECT canonical_record FROM leases WHERE lease_id=?',
                                     (ids['lease_id'],)).fetchone()
        return codec.encode_public_lease(
            dict(json.loads(stored), **changes), ids['engagement_id'], ids['operation_id'],
            ids['lease_id'])

    # Deferred references let us project the final rows first. Keep the unique
    # index, triggers and foreign keys enabled even for the inconsistent history.
    connection.execute('BEGIN IMMEDIATE;')
    close_id = events['lease_closed']['event_id']
    closed = frame(first, state='closed', closure_event_id=close_id, close_kind=close_kind)
    connection.execute(
        "UPDATE leases SET state='closed',closure_event_id=?,close_kind=?,canonical_record=? "
        "WHERE lease_id=?", (close_id, close_kind, closed, first['lease_id']))
    _insert(connection, 'reservations', {
        'reservation_id': second['reservation_id'], 'lease_id': second['lease_id'],
        'operation_id': second['operation_id'], 'event_id': events['allowance_reserved']['event_id'],
        **vector,
    })
    reserved = frame(second, state='reserved', reservation_id=second['reservation_id'], **timing)
    connection.execute(
        "UPDATE leases SET state='reserved',reservation_id=:reservation_id,"
        "operation_started_ns=:operation_started_ns,work_deadline_ns=:work_deadline_ns,"
        "cleanup_deadline_ns=:cleanup_deadline_ns,canonical_record=:frame WHERE lease_id=:lease_id",
        dict(timing, reservation_id=second['reservation_id'], lease_id=second['lease_id'],
             frame=reserved))
    for event in events.values():
        _insert(connection, 'transactions', {
            'transaction_id': event['transaction_id'], 'call_id': _id(),
            'first_sequence': event['sequence'], 'last_sequence': event['sequence'],
        })
        _insert(connection, 'events', event)
    connection.execute('UPDATE store_state SET last_event_sequence=?,last_event_sha256=?',
                       (sequence - 1, previous))
    connection.execute('COMMIT;')


@pytest.mark.parametrize('overlap', [False, True], ids=['sequential', 'overlap'])
@pytest.mark.parametrize('scenario', [
    'reserved', 'released', 'cancelled', 'released_cancelled', 'other_closed',
    'both_closed', 'recovered_close',
])
def test_stored_active_slot_until_matching_closure(tmp_path, scenario, overlap):
    directory, first = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    connection = sqlite3.connect(database, isolation_level=None)
    try:
        connection.execute('PRAGMA foreign_keys=ON;')
        digest, = connection.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()

        def prepare():
            ids = dict(first, lease_id=_id(), operation_id=_id(), reservation_id=_id(),
                       approval_id=_id(), credential_reference=_id())
            _append_reservation(connection, ids, digest, prepared_only=True)
            return ids

        close_kind = 'unreleased'
        if scenario in ('released', 'released_cancelled'):
            _stored_lease_step(connection, first, 'credential_released')
            close_kind = 'interrupted_unknown'
        if scenario in ('cancelled', 'released_cancelled'):
            _stored_lease_step(connection, first, 'cancellation_requested')
        if scenario == 'other_closed':
            _stored_lease_step(connection, prepare(), 'lease_closed', 'unadmitted')
        second = prepare()
        _stored_handoff(connection, first, second, close_kind, overlap)
        if scenario == 'recovered_close':
            second, _ = _append_recovery(connection, second)
        both_closed = scenario in ('both_closed', 'recovered_close')
        if both_closed:
            _stored_lease_step(connection, second, 'lease_closed', 'unreleased')
        assert connection.execute(
            "SELECT count(*) FROM leases WHERE state IN ('reserved','released')"
        ).fetchone() == (0 if both_closed else 1,)
        assert all(connection.execute(sql).fetchone() is None for sql in authority._CONSISTENCY_SQL)
    finally:
        connection.close()
    before = database.read_bytes(), database.stat().st_mtime_ns, set(directory.iterdir())
    if overlap:
        _refused(lambda: authority.inspect_populated_store(directory))
    else:
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert before == (database.read_bytes(), database.stat().st_mtime_ns, set(directory.iterdir()))


@pytest.mark.parametrize('close_kind,released', [
    ('unadmitted', False), ('unreleased', False),
    ('interrupted_unknown', False), ('interrupted_unknown', True),
])
@pytest.mark.parametrize('recovery', ['none', 'before', 'after'])
def test_stored_closure_without_completion(tmp_path, close_kind, released, recovery):
    directory, ids = _populated(tmp_path, prepared_only=close_kind == 'unadmitted')
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        if released:
            _stored_lease_step(connection, ids, 'credential_released')
        if recovery == 'before':
            ids, _ = _append_recovery(connection, ids)
        _stored_lease_step(connection, ids, 'lease_closed', close_kind)
        if recovery == 'after':
            _append_recovery(connection, ids, status='ready')
        assert connection.execute(
            'SELECT close_kind,cancel_requested,completion_event_id FROM leases').fetchall() == [
                (close_kind, int(recovery == 'before'), None)]
        assert not connection.execute("SELECT 1 FROM events WHERE kind='result_recorded'").fetchall()
    before = database.read_bytes()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    assert database.read_bytes() == before


def test_stored_closure_cannot_hide_missing_recovery_cancellation(tmp_path):
    directory, ids = _populated(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        fresh, _ = _append_recovery(connection, ids, cancel=False)
        _stored_lease_step(connection, fresh, 'lease_closed', 'unreleased')
    _refused(lambda: authority.inspect_populated_store(directory))


def test_stored_close_cannot_introduce_cancellation(tmp_path):
    directory, ids = _populated(tmp_path, prepared_only=True)
    with sqlite3.connect(directory / authority.DATABASE_NAME, isolation_level=None) as connection:
        _stored_lease_step(connection, ids, 'lease_closed', 'unadmitted', orphan_cancel=True)
    _refused(lambda: authority.inspect_populated_store(directory))


@pytest.mark.parametrize('cancel', ['before', 'after'])
def test_stored_prewrite_requires_uncancelled_lease(tmp_path, cancel):
    directory, ids = _populated(tmp_path)
    with sqlite3.connect(directory / authority.DATABASE_NAME, isolation_level=None) as connection:
        _stored_lease_step(connection, ids, 'credential_released')
        if cancel == 'before':
            _stored_lease_step(connection, ids, 'cancellation_requested')
        _stored_lease_step(connection, ids, 'exchange_observed')
        if cancel == 'after':
            _stored_lease_step(connection, ids, 'cancellation_requested')
        _stored_lease_step(connection, ids, 'lease_closed', 'interrupted_unknown')
    if cancel == 'after':
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    else:
        _refused(lambda: authority.inspect_populated_store(directory))


@pytest.mark.parametrize('order', ['ordered', 'reversed', 'new_preparation'])
def test_stored_recovery_closes_old_leases_first_in_id_order(tmp_path, order):
    directory, first = _populated(tmp_path, prepared_only=True)
    database = directory / authority.DATABASE_NAME
    with sqlite3.connect(database, isolation_level=None) as connection:
        connection.execute('PRAGMA foreign_keys=ON;')
        digest = connection.execute('SELECT roe_sha256 FROM roe_revisions').fetchone()[0]
        second = dict(first, lease_id=_id(), operation_id=_id(), approval_id=_id(),
                      credential_reference=_id())
        _append_reservation(connection, second, digest, prepared_only=True)
        fresh, _ = _append_recovery(connection, first)
        old = sorted((first, second), key=lambda item: item['lease_id'], reverse=order == 'reversed')
        for item in old:
            actor = dict(fresh, lease_id=item['lease_id'], operation_id=item['operation_id'])
            _stored_lease_step(connection, actor, 'lease_closed', 'unadmitted')
            if order == 'new_preparation':
                _append_reservation(connection, dict(fresh, lease_id=_id(), operation_id=_id(),
                                    approval_id=_id(), credential_reference=_id()), digest,
                                    prepared_only=True)
                break
    if order == 'ordered':
        assert authority.inspect_populated_store(directory) == 'offline_consistent'
    else:
        _refused(lambda: authority.inspect_populated_store(directory))


@pytest.mark.parametrize('when', ['before', 'after'])
def test_stored_cancellation_respects_revocation_order(tmp_path, monkeypatch, when):
    directory, ids = _populated(tmp_path)
    database = directory / authority.DATABASE_NAME
    if when == 'before':
        with sqlite3.connect(database, isolation_level=None) as connection:
            _stored_lease_step(connection, ids, 'cancellation_requested')
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    try:
        writer.revoke_engagement(0)
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    if when == 'after':
        with sqlite3.connect(database, isolation_level=None) as connection:
            _stored_lease_step(connection, ids, 'cancellation_requested')
        _refused(lambda: authority.inspect_populated_store(directory))


def test_stored_management_events_need_separate_transactions(tmp_path, monkeypatch):
    directory = _created(tmp_path)
    binding = _management_binding(monkeypatch)
    writer = authority._ManagementStore(directory, binding)
    try:
        writer.bootstrap_roe(_management_roe(binding))
        writer.revoke_engagement(0)
    finally:
        writer.close()
    assert authority.inspect_populated_store(directory) == 'offline_consistent'
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        first, second = connection.execute(
            'SELECT transaction_id FROM events ORDER BY sequence').fetchall()
        head = _rewrite_event(connection, 2, lambda row: row.update(transaction_id=first[0]))
        _alter_protected(connection, 'transactions_no_delete',
                         'DELETE FROM transactions WHERE transaction_id=?', second)
        _alter_protected(connection, 'transactions_no_update',
                         'UPDATE transactions SET last_sequence=2 WHERE transaction_id=?', first)
        connection.execute('UPDATE store_state SET last_event_sha256=?', (head,))
        assert all(connection.execute(q).fetchone() is None for q in authority._CONSISTENCY_SQL)
    _refused(lambda: authority.inspect_populated_store(directory))


def test_stored_preparation_forbidden_after_revocation(tmp_path, monkeypatch):
    directory, ids = _populated(tmp_path)
    writer = authority._ManagementStore(directory, _management_binding(monkeypatch, ids))
    try:
        writer.revoke_engagement(0)
    finally:
        writer.close()
    with sqlite3.connect(directory / authority.DATABASE_NAME) as connection:
        state = authority._bounded_rows(connection, 'store_state')[0]
        owners = {r['owner_id']: r for r in authority._bounded_rows(connection, 'owners')}
        revisions = authority._verify_revisions(authority._bounded_rows(connection, 'roe_revisions'), state)
        history = authority._bounded_rows(connection, 'events')
    authority._verify_events(history, state, revisions, owners)
    late = _event('lease_prepared', {'lease_binding_sha256': 'a' * 64},
                  dict(ids, operation_id=_id(), lease_id=_id()), 5,
                  state['last_event_sha256'], lease=True, generation=1)
    state.update(last_event_sequence=5, last_event_sha256=late['event_sha256'])
    _refused(lambda: authority._verify_events([*history, late], state, revisions, owners))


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
