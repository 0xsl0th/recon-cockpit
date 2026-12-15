"""Private S4.3 authority-store foundation and cold consistency inspector.

This module has no grant or credential-release API. Offline consistency cannot
establish live ownership, observation provenance, or execution authority.
"""

import hashlib
import json
import os
import sqlite3
import stat
import uuid

from recon_cockpit_synthetic import codec


DATABASE_NAME = 'authority.sqlite3'
DATABASE_MAX_BYTES = 33_554_432
JOURNAL_MAX_BYTES = 41_943_040
DIRECTORY_MAX_BYTES = 83_886_080
PAGE_SIZE = 4_096
PAGE_LIMIT = 8_192
_DIRECTORY_MODE = 0o700
_DATABASE_MODE = 0o600
_TABLES = (
    'events', 'leases', 'owners', 'reservations', 'roe_revisions',
    'store_state', 'transactions',
)
_SCHEMA_QUERY = (
    "SELECT type,name,tbl_name,sql FROM sqlite_schema "
    "WHERE name NOT LIKE 'sqlite_%' ORDER BY type,name;"
)
_ROW_CAPS = {
    'events': 2048, 'leases': 128, 'owners': 64, 'reservations': 64,
    'roe_revisions': 64, 'store_state': 1, 'transactions': 2048,
}
_BUDGET_FIELDS = (
    'actions', 'connections', 'inbound_tls_bytes', 'outbound_tls_bytes',
    'runtime_ms',
)
_RESERVATION_VECTOR = (1, 1, 16384, 8192, 5000)
_MUTABLE_LEASE_FIELDS = frozenset((
    'state', 'cancel_requested', 'reservation_id', 'release_event_id',
    'completion_event_id', 'closure_event_id', 'operation_started_ns',
    'work_deadline_ns', 'cleanup_deadline_ns', 'close_kind',
))
# Literal read-only forms of the nine authority_sql_contract precommit checks.
# They supplement, rather than replace, canonical row and relationship checks.
_CONSISTENCY_SQL = (
    'PRAGMA foreign_key_check;',
    'SELECT t.transaction_id FROM transactions t LEFT JOIN events e ON e.transaction_id=t.transaction_id GROUP BY t.transaction_id HAVING count(e.sequence)<>t.last_sequence-t.first_sequence+1 OR min(e.sequence) IS NOT t.first_sequence OR max(e.sequence) IS NOT t.last_sequence;',
    'SELECT lease_id FROM events WHERE lease_id IS NOT NULL GROUP BY lease_id HAVING count(*)>8;',
    "SELECT l.lease_id FROM leases l LEFT JOIN events r ON r.event_id=l.release_event_id LEFT JOIN events c ON c.event_id=l.completion_event_id LEFT JOIN events x ON x.event_id=l.closure_event_id WHERE (l.release_event_id IS NOT NULL AND r.kind IS NOT 'credential_released') OR (l.completion_event_id IS NOT NULL AND c.kind IS NOT 'result_recorded') OR (l.closure_event_id IS NOT NULL AND x.kind IS NOT 'lease_closed');",
    "SELECT l.lease_id FROM leases l WHERE NOT EXISTS(SELECT 1 FROM events e WHERE e.lease_id=l.lease_id AND e.kind='lease_prepared');",
    'SELECT singleton FROM store_state WHERE leases_allocated<>(SELECT count(*) FROM leases) OR lease_slots_allocated<>8*(SELECT count(*) FROM leases) OR management_events_used<>(SELECT count(*) FROM events WHERE lease_id IS NULL) OR last_event_sequence<>(SELECT coalesce(max(sequence),0) FROM events) OR last_event_sha256 IS NOT (SELECT event_sha256 FROM events ORDER BY sequence DESC LIMIT 1) OR current_revision<>(SELECT max(revision) FROM roe_revisions);',
    'SELECT l.lease_id FROM leases l JOIN owners o ON o.owner_id=l.store_owner_id WHERE l.broker_id<>o.broker_id;',
    "SELECT count(*) FROM owners HAVING count(*)<>(SELECT count(*)+1 FROM events WHERE kind='owner_recovered');",
    "SELECT r.reservation_id FROM reservations r JOIN leases l ON l.lease_id=r.lease_id LEFT JOIN events e ON e.event_id=r.event_id WHERE l.reservation_id IS NOT r.reservation_id OR l.operation_id<>r.operation_id OR e.kind IS NOT 'allowance_reserved';",
)

# Literal management subset of authority_sql_contract.transaction_sql. Runtime
# never reads the design inventory or accepts SQL from a packet/caller.
_MANAGEMENT_BEGIN = 'BEGIN IMMEDIATE;'
_MANAGEMENT_COMMIT = 'COMMIT;'
_MANAGEMENT_ROLLBACK = 'ROLLBACK;'
_BOOTSTRAP_EMPTY = 'SELECT singleton FROM store_state;'
_INSERT_OWNER = ('INSERT INTO owners (owner_id, session_id, broker_id, '
                 'previous_owner_id, cleanup_observation_id) VALUES '
                 '(:owner_owner_id, :owner_session_id, :owner_broker_id, '
                 ':owner_previous_owner_id, :owner_cleanup_observation_id);')
_INSERT_ROE = ('INSERT INTO roe_revisions (revision, engagement_id, roe_sha256, '
               'previous_revision, previous_revision_sha256, not_before_utc, expires_utc, '
               'actions, connections, inbound_tls_bytes, outbound_tls_bytes, runtime_ms, '
               'canonical_record) VALUES (:roe_revision, :roe_engagement_id, '
               ':roe_roe_sha256, :roe_previous_revision, :roe_previous_revision_sha256, '
               ':roe_not_before_utc, :roe_expires_utc, :roe_actions, :roe_connections, '
               ':roe_inbound_tls_bytes, :roe_outbound_tls_bytes, :roe_runtime_ms, '
               ':roe_canonical_record);')
_INSERT_STATE = ('INSERT INTO store_state (singleton, schema_version, store_id, '
                 'engagement_id, current_revision, generation, current_owner_id, revoked, '
                 'recovery_status, last_event_sequence, last_event_sha256, '
                 'leases_allocated, lease_slots_allocated, management_events_used) VALUES '
                 '(:store_singleton, :store_schema_version, :store_store_id, '
                 ':store_engagement_id, :store_current_revision, :store_generation, '
                 ':store_current_owner_id, :store_revoked, :store_recovery_status, '
                 ':store_last_event_sequence, :store_last_event_sha256, '
                 ':store_leases_allocated, :store_lease_slots_allocated, '
                 ':store_management_events_used);')
_ADOPT_OWNER_GATE = (
    'SELECT s.*, r.canonical_record AS roe_record FROM store_state s JOIN owners o '
    'ON o.owner_id=s.current_owner_id JOIN roe_revisions r ON r.revision=s.current_revision '
    "WHERE s.singleton=1 AND s.recovery_status='ready' AND s.revoked=0 AND s.generation<2147483647 "
    'AND o.owner_id=:ctx_owner_id AND o.session_id=:ctx_session_id AND o.broker_id=:ctx_broker_id '
    'AND :now_utc>=r.not_before_utc AND :now_utc<r.expires_utc;'
)
_ADOPT_GENERATION_GATE = (
    'SELECT singleton FROM store_state WHERE current_revision=:expected_revision '
    'AND generation=:expected_generation AND current_revision<2147483647;'
)
_ADOPT_STATE = (
    'UPDATE store_state SET current_revision=:roe_revision, generation=generation+1 '
    'WHERE singleton=1 AND current_revision=:expected_revision '
    'AND generation=:expected_generation AND revoked=0;'
)
_REVOKE_OWNER_GATE = (
    "SELECT s.* FROM store_state s JOIN owners o ON o.owner_id=s.current_owner_id "
    "WHERE s.singleton=1 AND o.owner_id=:ctx_owner_id AND "
    "o.session_id=:ctx_session_id AND o.broker_id=:ctx_broker_id AND "
    "s.recovery_status IN ('ready','recovering');"
)
_REVOKE_GENERATION_GATE = (
    'SELECT singleton FROM store_state WHERE engagement_id=:engagement_id '
    'AND generation=:expected_generation AND generation<2147483647 AND revoked=0;'
)
_REVOKE_STATE = (
    'UPDATE store_state SET revoked=1, generation=generation+1 WHERE singleton=1 '
    'AND engagement_id=:engagement_id AND generation=:expected_generation '
    'AND generation<2147483647 AND revoked=0;'
)
_SELECT_CANCELLATIONS = (
    "SELECT lease_id, canonical_record FROM leases WHERE state<>'closed' AND "
    'cancel_requested=0 ORDER BY lease_id LIMIT 2;'
)
_UPDATE_CANCELLATION = (
    "UPDATE leases SET cancel_requested=1, canonical_record=:cancelled_record "
    "WHERE lease_id=:cancelled_lease_id AND state<>'closed' AND cancel_requested=0;"
)
_INSERT_TRANSACTION = (
    'INSERT INTO transactions (transaction_id, call_id, first_sequence, '
    'last_sequence) VALUES (:tx_transaction_id, :tx_call_id, '
    ':tx_first_sequence, :tx_last_sequence);'
)
_INSERT_EVENT = (
    'INSERT INTO events (sequence, event_id, event_sha256, previous_event_sha256, '
    'transaction_id, engagement_id, revision, generation, actor_owner_id, '
    'actor_session_id, operation_id, lease_id, recorded_utc, kind, canonical_record) '
    'VALUES (:event_sequence, :event_event_id, :event_event_sha256, '
    ':event_previous_event_sha256, :event_transaction_id, :event_engagement_id, '
    ':event_revision, :event_generation, :event_actor_owner_id, '
    ':event_actor_session_id, :event_operation_id, :event_lease_id, '
    ':event_recorded_utc, :event_kind, :event_canonical_record);'
)
_UPDATE_HEAD = (
    'UPDATE store_state SET last_event_sequence=:new_head_sequence, '
    'last_event_sha256=:new_head_sha256, '
    'management_events_used=management_events_used+:management_event_count '
    'WHERE singleton=1 AND last_event_sequence=:old_head_sequence '
    'AND last_event_sha256 IS :old_head_sha256;'
)

# Literal copies of authority_sql_contract.ddl_statements, in order. The
# production module never reads the design inventory or discovers SQL at run time.
DDL = (
    """CREATE TABLE store_state (
  singleton INTEGER NOT NULL CHECK (typeof(singleton)='integer' AND singleton BETWEEN 1 AND 1),
  schema_version INTEGER NOT NULL CHECK (typeof(schema_version)='integer' AND schema_version BETWEEN 1 AND 1),
  store_id TEXT NOT NULL CHECK (typeof(store_id)='text' AND length(store_id)=36 AND substr(store_id,9,1)='-' AND substr(store_id,14,1)='-' AND substr(store_id,19,1)='-' AND substr(store_id,24,1)='-' AND substr(store_id,15,1)='4' AND substr(store_id,20,1) IN ('8','9','a','b') AND length(replace(store_id,'-',''))=32 AND replace(store_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  engagement_id TEXT NOT NULL CHECK (typeof(engagement_id)='text' AND length(engagement_id)=36 AND substr(engagement_id,9,1)='-' AND substr(engagement_id,14,1)='-' AND substr(engagement_id,19,1)='-' AND substr(engagement_id,24,1)='-' AND substr(engagement_id,15,1)='4' AND substr(engagement_id,20,1) IN ('8','9','a','b') AND length(replace(engagement_id,'-',''))=32 AND replace(engagement_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  current_revision INTEGER NOT NULL CHECK (typeof(current_revision)='integer' AND current_revision BETWEEN 1 AND 2147483647),
  generation INTEGER NOT NULL CHECK (typeof(generation)='integer' AND generation BETWEEN 0 AND 2147483647),
  current_owner_id TEXT NOT NULL CHECK (typeof(current_owner_id)='text' AND length(current_owner_id)=36 AND substr(current_owner_id,9,1)='-' AND substr(current_owner_id,14,1)='-' AND substr(current_owner_id,19,1)='-' AND substr(current_owner_id,24,1)='-' AND substr(current_owner_id,15,1)='4' AND substr(current_owner_id,20,1) IN ('8','9','a','b') AND length(replace(current_owner_id,'-',''))=32 AND replace(current_owner_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  revoked INTEGER NOT NULL CHECK (typeof(revoked)='integer' AND revoked BETWEEN 0 AND 1),
  recovery_status TEXT NOT NULL CHECK (typeof(recovery_status)='text' AND recovery_status IN ('ready','recovering','unavailable')),
  last_event_sequence INTEGER NOT NULL CHECK (typeof(last_event_sequence)='integer' AND last_event_sequence BETWEEN 0 AND 2048),
  last_event_sha256 TEXT CHECK (last_event_sha256 IS NULL OR (typeof(last_event_sha256)='text' AND length(last_event_sha256)=64 AND last_event_sha256 NOT GLOB '*[^0-9a-f]*')),
  leases_allocated INTEGER NOT NULL CHECK (typeof(leases_allocated)='integer' AND leases_allocated BETWEEN 0 AND 128),
  lease_slots_allocated INTEGER NOT NULL CHECK (typeof(lease_slots_allocated)='integer' AND lease_slots_allocated BETWEEN 0 AND 1024),
  management_events_used INTEGER NOT NULL CHECK (typeof(management_events_used)='integer' AND management_events_used BETWEEN 0 AND 1024),
  PRIMARY KEY(singleton),
  UNIQUE(store_id),
  UNIQUE(engagement_id),
  CHECK ((last_event_sequence=0 AND last_event_sha256 IS NULL) OR (last_event_sequence>0 AND last_event_sha256 IS NOT NULL)),
  CHECK(lease_slots_allocated=8*leases_allocated),
  FOREIGN KEY (current_revision) REFERENCES roe_revisions (revision) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (current_owner_id) REFERENCES owners (owner_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (last_event_sequence,last_event_sha256) REFERENCES events (sequence,event_sha256) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE roe_revisions (
  revision INTEGER NOT NULL CHECK (typeof(revision)='integer' AND revision BETWEEN 1 AND 2147483647),
  engagement_id TEXT NOT NULL CHECK (typeof(engagement_id)='text' AND length(engagement_id)=36 AND substr(engagement_id,9,1)='-' AND substr(engagement_id,14,1)='-' AND substr(engagement_id,19,1)='-' AND substr(engagement_id,24,1)='-' AND substr(engagement_id,15,1)='4' AND substr(engagement_id,20,1) IN ('8','9','a','b') AND length(replace(engagement_id,'-',''))=32 AND replace(engagement_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  roe_sha256 TEXT NOT NULL CHECK (typeof(roe_sha256)='text' AND length(roe_sha256)=64 AND roe_sha256 NOT GLOB '*[^0-9a-f]*'),
  previous_revision INTEGER CHECK (previous_revision IS NULL OR (typeof(previous_revision)='integer' AND previous_revision BETWEEN 1 AND 2147483647)),
  previous_revision_sha256 TEXT CHECK (previous_revision_sha256 IS NULL OR (typeof(previous_revision_sha256)='text' AND length(previous_revision_sha256)=64 AND previous_revision_sha256 NOT GLOB '*[^0-9a-f]*')),
  not_before_utc TEXT NOT NULL CHECK (typeof(not_before_utc)='text' AND length(not_before_utc)=27),
  expires_utc TEXT NOT NULL CHECK (typeof(expires_utc)='text' AND length(expires_utc)=27),
  actions INTEGER NOT NULL CHECK (typeof(actions)='integer' AND actions BETWEEN 0 AND 64),
  connections INTEGER NOT NULL CHECK (typeof(connections)='integer' AND connections BETWEEN 0 AND 64),
  inbound_tls_bytes INTEGER NOT NULL CHECK (typeof(inbound_tls_bytes)='integer' AND inbound_tls_bytes BETWEEN 0 AND 1048576),
  outbound_tls_bytes INTEGER NOT NULL CHECK (typeof(outbound_tls_bytes)='integer' AND outbound_tls_bytes BETWEEN 0 AND 524288),
  runtime_ms INTEGER NOT NULL CHECK (typeof(runtime_ms)='integer' AND runtime_ms BETWEEN 0 AND 320000),
  canonical_record BLOB NOT NULL CHECK (typeof(canonical_record)='blob' AND length(canonical_record) BETWEEN 1 AND 4096),
  PRIMARY KEY(revision),
  UNIQUE(roe_sha256),
  UNIQUE(revision,roe_sha256),
  CHECK ((revision=1 AND previous_revision IS NULL AND previous_revision_sha256 IS NULL) OR (revision>1 AND previous_revision IS NOT NULL AND previous_revision=revision-1 AND previous_revision_sha256 IS NOT NULL)),
  CHECK(not_before_utc<expires_utc),
  FOREIGN KEY (engagement_id) REFERENCES store_state (engagement_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (previous_revision,previous_revision_sha256) REFERENCES roe_revisions (revision,roe_sha256) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE owners (
  owner_id TEXT NOT NULL CHECK (typeof(owner_id)='text' AND length(owner_id)=36 AND substr(owner_id,9,1)='-' AND substr(owner_id,14,1)='-' AND substr(owner_id,19,1)='-' AND substr(owner_id,24,1)='-' AND substr(owner_id,15,1)='4' AND substr(owner_id,20,1) IN ('8','9','a','b') AND length(replace(owner_id,'-',''))=32 AND replace(owner_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  session_id TEXT NOT NULL CHECK (typeof(session_id)='text' AND length(session_id)=36 AND substr(session_id,9,1)='-' AND substr(session_id,14,1)='-' AND substr(session_id,19,1)='-' AND substr(session_id,24,1)='-' AND substr(session_id,15,1)='4' AND substr(session_id,20,1) IN ('8','9','a','b') AND length(replace(session_id,'-',''))=32 AND replace(session_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  broker_id TEXT NOT NULL CHECK (typeof(broker_id)='text' AND length(broker_id)=36 AND substr(broker_id,9,1)='-' AND substr(broker_id,14,1)='-' AND substr(broker_id,19,1)='-' AND substr(broker_id,24,1)='-' AND substr(broker_id,15,1)='4' AND substr(broker_id,20,1) IN ('8','9','a','b') AND length(replace(broker_id,'-',''))=32 AND replace(broker_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  previous_owner_id TEXT CHECK (previous_owner_id IS NULL OR (typeof(previous_owner_id)='text' AND length(previous_owner_id)=36 AND substr(previous_owner_id,9,1)='-' AND substr(previous_owner_id,14,1)='-' AND substr(previous_owner_id,19,1)='-' AND substr(previous_owner_id,24,1)='-' AND substr(previous_owner_id,15,1)='4' AND substr(previous_owner_id,20,1) IN ('8','9','a','b') AND length(replace(previous_owner_id,'-',''))=32 AND replace(previous_owner_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  cleanup_observation_id TEXT CHECK (cleanup_observation_id IS NULL OR (typeof(cleanup_observation_id)='text' AND length(cleanup_observation_id)=36 AND substr(cleanup_observation_id,9,1)='-' AND substr(cleanup_observation_id,14,1)='-' AND substr(cleanup_observation_id,19,1)='-' AND substr(cleanup_observation_id,24,1)='-' AND substr(cleanup_observation_id,15,1)='4' AND substr(cleanup_observation_id,20,1) IN ('8','9','a','b') AND length(replace(cleanup_observation_id,'-',''))=32 AND replace(cleanup_observation_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  PRIMARY KEY(owner_id),
  UNIQUE(session_id),
  UNIQUE(broker_id),
  UNIQUE(owner_id,session_id),
  CHECK ((previous_owner_id IS NULL AND cleanup_observation_id IS NULL) OR (previous_owner_id IS NOT NULL AND cleanup_observation_id IS NOT NULL AND previous_owner_id<>owner_id)),
  FOREIGN KEY (previous_owner_id) REFERENCES owners (owner_id) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE leases (
  action_sha256 TEXT NOT NULL CHECK (typeof(action_sha256)='text' AND length(action_sha256)=64 AND action_sha256 NOT GLOB '*[^0-9a-f]*'),
  approval_id TEXT NOT NULL CHECK (typeof(approval_id)='text' AND length(approval_id)=36 AND substr(approval_id,9,1)='-' AND substr(approval_id,14,1)='-' AND substr(approval_id,19,1)='-' AND substr(approval_id,24,1)='-' AND substr(approval_id,15,1)='4' AND substr(approval_id,20,1) IN ('8','9','a','b') AND length(replace(approval_id,'-',''))=32 AND replace(approval_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  broker_id TEXT NOT NULL CHECK (typeof(broker_id)='text' AND length(broker_id)=36 AND substr(broker_id,9,1)='-' AND substr(broker_id,14,1)='-' AND substr(broker_id,19,1)='-' AND substr(broker_id,24,1)='-' AND substr(broker_id,15,1)='4' AND substr(broker_id,20,1) IN ('8','9','a','b') AND length(replace(broker_id,'-',''))=32 AND replace(broker_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  cancel_requested INTEGER NOT NULL CHECK (typeof(cancel_requested)='integer' AND cancel_requested BETWEEN 0 AND 1),
  cleanup_deadline_ns INTEGER CHECK (cleanup_deadline_ns IS NULL OR (typeof(cleanup_deadline_ns)='integer' AND cleanup_deadline_ns BETWEEN 0 AND 9223372036854775807)),
  clock_epoch_id TEXT NOT NULL CHECK (typeof(clock_epoch_id)='text' AND length(clock_epoch_id)=36 AND substr(clock_epoch_id,9,1)='-' AND substr(clock_epoch_id,14,1)='-' AND substr(clock_epoch_id,19,1)='-' AND substr(clock_epoch_id,24,1)='-' AND substr(clock_epoch_id,15,1)='4' AND substr(clock_epoch_id,20,1) IN ('8','9','a','b') AND length(replace(clock_epoch_id,'-',''))=32 AND replace(clock_epoch_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  close_kind TEXT CHECK (close_kind IS NULL OR (typeof(close_kind)='text' AND close_kind IN ('unadmitted','unreleased','completed','interrupted_unknown'))),
  closure_event_id TEXT CHECK (closure_event_id IS NULL OR (typeof(closure_event_id)='text' AND length(closure_event_id)=36 AND substr(closure_event_id,9,1)='-' AND substr(closure_event_id,14,1)='-' AND substr(closure_event_id,19,1)='-' AND substr(closure_event_id,24,1)='-' AND substr(closure_event_id,15,1)='4' AND substr(closure_event_id,20,1) IN ('8','9','a','b') AND length(replace(closure_event_id,'-',''))=32 AND replace(closure_event_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  completion_event_id TEXT CHECK (completion_event_id IS NULL OR (typeof(completion_event_id)='text' AND length(completion_event_id)=36 AND substr(completion_event_id,9,1)='-' AND substr(completion_event_id,14,1)='-' AND substr(completion_event_id,19,1)='-' AND substr(completion_event_id,24,1)='-' AND substr(completion_event_id,15,1)='4' AND substr(completion_event_id,20,1) IN ('8','9','a','b') AND length(replace(completion_event_id,'-',''))=32 AND replace(completion_event_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  credential_reference TEXT NOT NULL CHECK (typeof(credential_reference)='text' AND length(credential_reference)=36 AND substr(credential_reference,9,1)='-' AND substr(credential_reference,14,1)='-' AND substr(credential_reference,19,1)='-' AND substr(credential_reference,24,1)='-' AND substr(credential_reference,15,1)='4' AND substr(credential_reference,20,1) IN ('8','9','a','b') AND length(replace(credential_reference,'-',''))=32 AND replace(credential_reference,'-','') NOT GLOB '*[^0-9a-f]*'),
  engagement_id TEXT NOT NULL CHECK (typeof(engagement_id)='text' AND length(engagement_id)=36 AND substr(engagement_id,9,1)='-' AND substr(engagement_id,14,1)='-' AND substr(engagement_id,19,1)='-' AND substr(engagement_id,24,1)='-' AND substr(engagement_id,15,1)='4' AND substr(engagement_id,20,1) IN ('8','9','a','b') AND length(replace(engagement_id,'-',''))=32 AND replace(engagement_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  expires_utc TEXT NOT NULL CHECK (typeof(expires_utc)='text' AND length(expires_utc)=27),
  fixture_id TEXT NOT NULL CHECK (typeof(fixture_id)='text' AND fixture_id IN ('allowed','invalid','restricted')),
  generation INTEGER NOT NULL CHECK (typeof(generation)='integer' AND generation BETWEEN 0 AND 2147483647),
  lease_id TEXT NOT NULL CHECK (typeof(lease_id)='text' AND length(lease_id)=36 AND substr(lease_id,9,1)='-' AND substr(lease_id,14,1)='-' AND substr(lease_id,19,1)='-' AND substr(lease_id,24,1)='-' AND substr(lease_id,15,1)='4' AND substr(lease_id,20,1) IN ('8','9','a','b') AND length(replace(lease_id,'-',''))=32 AND replace(lease_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  operation_id TEXT NOT NULL CHECK (typeof(operation_id)='text' AND length(operation_id)=36 AND substr(operation_id,9,1)='-' AND substr(operation_id,14,1)='-' AND substr(operation_id,19,1)='-' AND substr(operation_id,24,1)='-' AND substr(operation_id,15,1)='4' AND substr(operation_id,20,1) IN ('8','9','a','b') AND length(replace(operation_id,'-',''))=32 AND replace(operation_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  operation_profile_sha256 TEXT NOT NULL CHECK (typeof(operation_profile_sha256)='text' AND operation_profile_sha256 IN ('b0e32be82eb77085db8fed7a165cab5c13ca2219247958f69dfe0ed8fc47d5e2')),
  operation_started_ns INTEGER CHECK (operation_started_ns IS NULL OR (typeof(operation_started_ns)='integer' AND operation_started_ns BETWEEN 0 AND 9223372036854775807)),
  prepared_utc TEXT NOT NULL CHECK (typeof(prepared_utc)='text' AND length(prepared_utc)=27),
  release_event_id TEXT CHECK (release_event_id IS NULL OR (typeof(release_event_id)='text' AND length(release_event_id)=36 AND substr(release_event_id,9,1)='-' AND substr(release_event_id,14,1)='-' AND substr(release_event_id,19,1)='-' AND substr(release_event_id,24,1)='-' AND substr(release_event_id,15,1)='4' AND substr(release_event_id,20,1) IN ('8','9','a','b') AND length(replace(release_event_id,'-',''))=32 AND replace(release_event_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  request_template_sha256 TEXT NOT NULL CHECK (typeof(request_template_sha256)='text' AND length(request_template_sha256)=64 AND request_template_sha256 NOT GLOB '*[^0-9a-f]*'),
  reservation_id TEXT CHECK (reservation_id IS NULL OR (typeof(reservation_id)='text' AND length(reservation_id)=36 AND substr(reservation_id,9,1)='-' AND substr(reservation_id,14,1)='-' AND substr(reservation_id,19,1)='-' AND substr(reservation_id,24,1)='-' AND substr(reservation_id,15,1)='4' AND substr(reservation_id,20,1) IN ('8','9','a','b') AND length(replace(reservation_id,'-',''))=32 AND replace(reservation_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  review_view TEXT NOT NULL CHECK (typeof(review_view)='text' AND review_view IN ('terminal','graphical')),
  reviewer_id TEXT NOT NULL CHECK (typeof(reviewer_id)='text' AND length(reviewer_id)=36 AND substr(reviewer_id,9,1)='-' AND substr(reviewer_id,14,1)='-' AND substr(reviewer_id,19,1)='-' AND substr(reviewer_id,24,1)='-' AND substr(reviewer_id,15,1)='4' AND substr(reviewer_id,20,1) IN ('8','9','a','b') AND length(replace(reviewer_id,'-',''))=32 AND replace(reviewer_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  revision INTEGER NOT NULL CHECK (typeof(revision)='integer' AND revision BETWEEN 1 AND 2147483647),
  roe_sha256 TEXT NOT NULL CHECK (typeof(roe_sha256)='text' AND length(roe_sha256)=64 AND roe_sha256 NOT GLOB '*[^0-9a-f]*'),
  runtime_lock_sha256 TEXT NOT NULL CHECK (typeof(runtime_lock_sha256)='text' AND length(runtime_lock_sha256)=64 AND runtime_lock_sha256 NOT GLOB '*[^0-9a-f]*'),
  schema_version TEXT NOT NULL CHECK (typeof(schema_version)='text' AND schema_version IN ('s43-lease-v1')),
  session_id TEXT NOT NULL CHECK (typeof(session_id)='text' AND length(session_id)=36 AND substr(session_id,9,1)='-' AND substr(session_id,14,1)='-' AND substr(session_id,19,1)='-' AND substr(session_id,24,1)='-' AND substr(session_id,15,1)='4' AND substr(session_id,20,1) IN ('8','9','a','b') AND length(replace(session_id,'-',''))=32 AND replace(session_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  state TEXT NOT NULL CHECK (typeof(state)='text' AND state IN ('prepared','reserved','released','closed')),
  store_owner_id TEXT NOT NULL CHECK (typeof(store_owner_id)='text' AND length(store_owner_id)=36 AND substr(store_owner_id,9,1)='-' AND substr(store_owner_id,14,1)='-' AND substr(store_owner_id,19,1)='-' AND substr(store_owner_id,24,1)='-' AND substr(store_owner_id,15,1)='4' AND substr(store_owner_id,20,1) IN ('8','9','a','b') AND length(replace(store_owner_id,'-',''))=32 AND replace(store_owner_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  trust_sha256 TEXT NOT NULL CHECK (typeof(trust_sha256)='text' AND length(trust_sha256)=64 AND trust_sha256 NOT GLOB '*[^0-9a-f]*'),
  work_deadline_ns INTEGER CHECK (work_deadline_ns IS NULL OR (typeof(work_deadline_ns)='integer' AND work_deadline_ns BETWEEN 0 AND 9223372036854775807)),
  immutable_sha256 TEXT NOT NULL CHECK (typeof(immutable_sha256)='text' AND length(immutable_sha256)=64 AND immutable_sha256 NOT GLOB '*[^0-9a-f]*'),
  canonical_record BLOB NOT NULL CHECK (typeof(canonical_record)='blob' AND length(canonical_record) BETWEEN 1 AND 4096),
  PRIMARY KEY(lease_id),
  UNIQUE(operation_id),
  UNIQUE(credential_reference),
  UNIQUE(lease_id,operation_id),
  CHECK ((state='prepared' AND reservation_id IS NULL AND release_event_id IS NULL AND operation_started_ns IS NULL AND work_deadline_ns IS NULL AND cleanup_deadline_ns IS NULL AND completion_event_id IS NULL AND closure_event_id IS NULL AND close_kind IS NULL) OR (state='reserved' AND reservation_id IS NOT NULL AND release_event_id IS NULL AND operation_started_ns IS NOT NULL AND work_deadline_ns IS NOT NULL AND cleanup_deadline_ns IS NOT NULL AND completion_event_id IS NULL AND closure_event_id IS NULL AND close_kind IS NULL) OR (state='released' AND reservation_id IS NOT NULL AND release_event_id IS NOT NULL AND operation_started_ns IS NOT NULL AND work_deadline_ns IS NOT NULL AND cleanup_deadline_ns IS NOT NULL AND completion_event_id IS NULL AND closure_event_id IS NULL AND close_kind IS NULL) OR (state='closed' AND closure_event_id IS NOT NULL AND close_kind IS NOT NULL AND ((close_kind='unadmitted' AND reservation_id IS NULL AND release_event_id IS NULL AND completion_event_id IS NULL AND operation_started_ns IS NULL AND work_deadline_ns IS NULL AND cleanup_deadline_ns IS NULL) OR (close_kind='unreleased' AND reservation_id IS NOT NULL AND release_event_id IS NULL AND completion_event_id IS NULL AND operation_started_ns IS NOT NULL AND work_deadline_ns IS NOT NULL AND cleanup_deadline_ns IS NOT NULL) OR (close_kind='completed' AND reservation_id IS NOT NULL AND completion_event_id IS NOT NULL AND operation_started_ns IS NOT NULL AND work_deadline_ns IS NOT NULL AND cleanup_deadline_ns IS NOT NULL) OR (close_kind='interrupted_unknown' AND reservation_id IS NOT NULL AND completion_event_id IS NULL AND operation_started_ns IS NOT NULL AND work_deadline_ns IS NOT NULL AND cleanup_deadline_ns IS NOT NULL)))),
  CHECK(operation_started_ns IS NULL OR (operation_started_ns<work_deadline_ns AND work_deadline_ns<cleanup_deadline_ns)),
  CHECK(prepared_utc<expires_utc),
  FOREIGN KEY (engagement_id) REFERENCES store_state (engagement_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (revision,roe_sha256) REFERENCES roe_revisions (revision,roe_sha256) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (store_owner_id,session_id) REFERENCES owners (owner_id,session_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (reservation_id,lease_id,operation_id) REFERENCES reservations (reservation_id,lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (release_event_id,lease_id,operation_id) REFERENCES events (event_id,lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (completion_event_id,lease_id,operation_id) REFERENCES events (event_id,lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (closure_event_id,lease_id,operation_id) REFERENCES events (event_id,lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE reservations (
  reservation_id TEXT NOT NULL CHECK (typeof(reservation_id)='text' AND length(reservation_id)=36 AND substr(reservation_id,9,1)='-' AND substr(reservation_id,14,1)='-' AND substr(reservation_id,19,1)='-' AND substr(reservation_id,24,1)='-' AND substr(reservation_id,15,1)='4' AND substr(reservation_id,20,1) IN ('8','9','a','b') AND length(replace(reservation_id,'-',''))=32 AND replace(reservation_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  lease_id TEXT NOT NULL CHECK (typeof(lease_id)='text' AND length(lease_id)=36 AND substr(lease_id,9,1)='-' AND substr(lease_id,14,1)='-' AND substr(lease_id,19,1)='-' AND substr(lease_id,24,1)='-' AND substr(lease_id,15,1)='4' AND substr(lease_id,20,1) IN ('8','9','a','b') AND length(replace(lease_id,'-',''))=32 AND replace(lease_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  operation_id TEXT NOT NULL CHECK (typeof(operation_id)='text' AND length(operation_id)=36 AND substr(operation_id,9,1)='-' AND substr(operation_id,14,1)='-' AND substr(operation_id,19,1)='-' AND substr(operation_id,24,1)='-' AND substr(operation_id,15,1)='4' AND substr(operation_id,20,1) IN ('8','9','a','b') AND length(replace(operation_id,'-',''))=32 AND replace(operation_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  event_id TEXT NOT NULL CHECK (typeof(event_id)='text' AND length(event_id)=36 AND substr(event_id,9,1)='-' AND substr(event_id,14,1)='-' AND substr(event_id,19,1)='-' AND substr(event_id,24,1)='-' AND substr(event_id,15,1)='4' AND substr(event_id,20,1) IN ('8','9','a','b') AND length(replace(event_id,'-',''))=32 AND replace(event_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  actions INTEGER NOT NULL CHECK (typeof(actions)='integer' AND actions BETWEEN 1 AND 1),
  connections INTEGER NOT NULL CHECK (typeof(connections)='integer' AND connections BETWEEN 1 AND 1),
  inbound_tls_bytes INTEGER NOT NULL CHECK (typeof(inbound_tls_bytes)='integer' AND inbound_tls_bytes BETWEEN 16384 AND 16384),
  outbound_tls_bytes INTEGER NOT NULL CHECK (typeof(outbound_tls_bytes)='integer' AND outbound_tls_bytes BETWEEN 8192 AND 8192),
  runtime_ms INTEGER NOT NULL CHECK (typeof(runtime_ms)='integer' AND runtime_ms BETWEEN 5000 AND 5000),
  PRIMARY KEY(reservation_id),
  UNIQUE(lease_id),
  UNIQUE(operation_id),
  UNIQUE(reservation_id,lease_id,operation_id),
  FOREIGN KEY (lease_id,operation_id) REFERENCES leases (lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (event_id,lease_id,operation_id) REFERENCES events (event_id,lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE transactions (
  transaction_id TEXT NOT NULL CHECK (typeof(transaction_id)='text' AND length(transaction_id)=36 AND substr(transaction_id,9,1)='-' AND substr(transaction_id,14,1)='-' AND substr(transaction_id,19,1)='-' AND substr(transaction_id,24,1)='-' AND substr(transaction_id,15,1)='4' AND substr(transaction_id,20,1) IN ('8','9','a','b') AND length(replace(transaction_id,'-',''))=32 AND replace(transaction_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  call_id TEXT NOT NULL CHECK (typeof(call_id)='text' AND length(call_id)=36 AND substr(call_id,9,1)='-' AND substr(call_id,14,1)='-' AND substr(call_id,19,1)='-' AND substr(call_id,24,1)='-' AND substr(call_id,15,1)='4' AND substr(call_id,20,1) IN ('8','9','a','b') AND length(replace(call_id,'-',''))=32 AND replace(call_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  first_sequence INTEGER NOT NULL CHECK (typeof(first_sequence)='integer' AND first_sequence BETWEEN 1 AND 2048),
  last_sequence INTEGER NOT NULL CHECK (typeof(last_sequence)='integer' AND last_sequence BETWEEN 1 AND 2048),
  PRIMARY KEY(transaction_id),
  UNIQUE(call_id),
  CHECK(last_sequence BETWEEN first_sequence AND first_sequence+1),
  FOREIGN KEY (first_sequence) REFERENCES events (sequence) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (last_sequence) REFERENCES events (sequence) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE TABLE events (
  sequence INTEGER NOT NULL CHECK (typeof(sequence)='integer' AND sequence BETWEEN 1 AND 2048),
  event_id TEXT NOT NULL CHECK (typeof(event_id)='text' AND length(event_id)=36 AND substr(event_id,9,1)='-' AND substr(event_id,14,1)='-' AND substr(event_id,19,1)='-' AND substr(event_id,24,1)='-' AND substr(event_id,15,1)='4' AND substr(event_id,20,1) IN ('8','9','a','b') AND length(replace(event_id,'-',''))=32 AND replace(event_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  event_sha256 TEXT NOT NULL CHECK (typeof(event_sha256)='text' AND length(event_sha256)=64 AND event_sha256 NOT GLOB '*[^0-9a-f]*'),
  previous_event_sha256 TEXT CHECK (previous_event_sha256 IS NULL OR (typeof(previous_event_sha256)='text' AND length(previous_event_sha256)=64 AND previous_event_sha256 NOT GLOB '*[^0-9a-f]*')),
  transaction_id TEXT NOT NULL CHECK (typeof(transaction_id)='text' AND length(transaction_id)=36 AND substr(transaction_id,9,1)='-' AND substr(transaction_id,14,1)='-' AND substr(transaction_id,19,1)='-' AND substr(transaction_id,24,1)='-' AND substr(transaction_id,15,1)='4' AND substr(transaction_id,20,1) IN ('8','9','a','b') AND length(replace(transaction_id,'-',''))=32 AND replace(transaction_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  engagement_id TEXT NOT NULL CHECK (typeof(engagement_id)='text' AND length(engagement_id)=36 AND substr(engagement_id,9,1)='-' AND substr(engagement_id,14,1)='-' AND substr(engagement_id,19,1)='-' AND substr(engagement_id,24,1)='-' AND substr(engagement_id,15,1)='4' AND substr(engagement_id,20,1) IN ('8','9','a','b') AND length(replace(engagement_id,'-',''))=32 AND replace(engagement_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  revision INTEGER NOT NULL CHECK (typeof(revision)='integer' AND revision BETWEEN 1 AND 2147483647),
  generation INTEGER NOT NULL CHECK (typeof(generation)='integer' AND generation BETWEEN 0 AND 2147483647),
  actor_owner_id TEXT NOT NULL CHECK (typeof(actor_owner_id)='text' AND length(actor_owner_id)=36 AND substr(actor_owner_id,9,1)='-' AND substr(actor_owner_id,14,1)='-' AND substr(actor_owner_id,19,1)='-' AND substr(actor_owner_id,24,1)='-' AND substr(actor_owner_id,15,1)='4' AND substr(actor_owner_id,20,1) IN ('8','9','a','b') AND length(replace(actor_owner_id,'-',''))=32 AND replace(actor_owner_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  actor_session_id TEXT NOT NULL CHECK (typeof(actor_session_id)='text' AND length(actor_session_id)=36 AND substr(actor_session_id,9,1)='-' AND substr(actor_session_id,14,1)='-' AND substr(actor_session_id,19,1)='-' AND substr(actor_session_id,24,1)='-' AND substr(actor_session_id,15,1)='4' AND substr(actor_session_id,20,1) IN ('8','9','a','b') AND length(replace(actor_session_id,'-',''))=32 AND replace(actor_session_id,'-','') NOT GLOB '*[^0-9a-f]*'),
  operation_id TEXT CHECK (operation_id IS NULL OR (typeof(operation_id)='text' AND length(operation_id)=36 AND substr(operation_id,9,1)='-' AND substr(operation_id,14,1)='-' AND substr(operation_id,19,1)='-' AND substr(operation_id,24,1)='-' AND substr(operation_id,15,1)='4' AND substr(operation_id,20,1) IN ('8','9','a','b') AND length(replace(operation_id,'-',''))=32 AND replace(operation_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  lease_id TEXT CHECK (lease_id IS NULL OR (typeof(lease_id)='text' AND length(lease_id)=36 AND substr(lease_id,9,1)='-' AND substr(lease_id,14,1)='-' AND substr(lease_id,19,1)='-' AND substr(lease_id,24,1)='-' AND substr(lease_id,15,1)='4' AND substr(lease_id,20,1) IN ('8','9','a','b') AND length(replace(lease_id,'-',''))=32 AND replace(lease_id,'-','') NOT GLOB '*[^0-9a-f]*')),
  recorded_utc TEXT NOT NULL CHECK (typeof(recorded_utc)='text' AND length(recorded_utc)=27),
  kind TEXT NOT NULL CHECK (typeof(kind)='text' AND kind IN ('lease_prepared','allowance_reserved','credential_released','exchange_observed','result_observed','cancellation_requested','result_recorded','lease_closed','roe_adopted','engagement_revoked','owner_recovered')),
  canonical_record BLOB NOT NULL CHECK (typeof(canonical_record)='blob' AND length(canonical_record) BETWEEN 1 AND 4096),
  PRIMARY KEY(sequence),
  UNIQUE(event_id),
  UNIQUE(event_sha256),
  UNIQUE(sequence,event_sha256),
  UNIQUE(event_id,lease_id,operation_id),
  UNIQUE(lease_id,kind),
  CHECK ((sequence=1 AND previous_event_sha256 IS NULL) OR (sequence>1 AND previous_event_sha256 IS NOT NULL)),
  CHECK ((kind IN ('roe_adopted','engagement_revoked','owner_recovered') AND lease_id IS NULL AND operation_id IS NULL) OR (kind IN ('lease_prepared','allowance_reserved','credential_released','exchange_observed','result_observed','cancellation_requested','result_recorded','lease_closed') AND lease_id IS NOT NULL AND operation_id IS NOT NULL)),
  FOREIGN KEY (transaction_id) REFERENCES transactions (transaction_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (engagement_id) REFERENCES store_state (engagement_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (revision) REFERENCES roe_revisions (revision) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (actor_owner_id,actor_session_id) REFERENCES owners (owner_id,session_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (lease_id,operation_id) REFERENCES leases (lease_id,operation_id) DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (previous_event_sha256) REFERENCES events (event_sha256) DEFERRABLE INITIALLY DEFERRED
);""",
    """CREATE UNIQUE INDEX one_active_lease ON leases ((1)) WHERE state IN ('reserved','released');""",
    """CREATE UNIQUE INDEX one_engagement_revocation ON events (kind) WHERE kind='engagement_revoked';""",
    """CREATE UNIQUE INDEX one_initial_owner ON owners ((1)) WHERE previous_owner_id IS NULL;""",
    """CREATE INDEX events_transaction ON events(transaction_id,sequence);""",
    """CREATE TRIGGER events_row_cap BEFORE INSERT ON events WHEN (SELECT count(*) FROM events)>=2048 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER leases_row_cap BEFORE INSERT ON leases WHEN (SELECT count(*) FROM leases)>=128 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER leases_no_delete BEFORE DELETE ON leases BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER owners_row_cap BEFORE INSERT ON owners WHEN (SELECT count(*) FROM owners)>=64 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER owners_no_delete BEFORE DELETE ON owners BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER owners_no_update BEFORE UPDATE ON owners BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER reservations_row_cap BEFORE INSERT ON reservations WHEN (SELECT count(*) FROM reservations)>=64 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER reservations_no_delete BEFORE DELETE ON reservations BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER reservations_no_update BEFORE UPDATE ON reservations BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER roe_revisions_row_cap BEFORE INSERT ON roe_revisions WHEN (SELECT count(*) FROM roe_revisions)>=64 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER roe_revisions_no_delete BEFORE DELETE ON roe_revisions BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER roe_revisions_no_update BEFORE UPDATE ON roe_revisions BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER store_state_row_cap BEFORE INSERT ON store_state WHEN (SELECT count(*) FROM store_state)>=1 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER store_state_no_delete BEFORE DELETE ON store_state BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER transactions_row_cap BEFORE INSERT ON transactions WHEN (SELECT count(*) FROM transactions)>=2048 BEGIN SELECT RAISE(ABORT, 'row_cap'); END;""",
    """CREATE TRIGGER transactions_no_delete BEFORE DELETE ON transactions BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER transactions_no_update BEFORE UPDATE ON transactions BEGIN SELECT RAISE(ABORT, 'immutable_history'); END;""",
    """CREATE TRIGGER roe_next_revision BEFORE INSERT ON roe_revisions WHEN NEW.revision<>(SELECT coalesce(max(revision),0)+1 FROM roe_revisions) BEGIN SELECT RAISE(ABORT, 'revision_order'); END;""",
    """CREATE TRIGGER lease_initial_state BEFORE INSERT ON leases WHEN NEW.state<>'prepared' OR NEW.cancel_requested<>0 BEGIN SELECT RAISE(ABORT, 'lease_initial_state'); END;""",
    """CREATE TRIGGER lease_nonclosed_cap BEFORE INSERT ON leases WHEN (SELECT count(*) FROM leases WHERE state<>'closed')>=2 BEGIN SELECT RAISE(ABORT, 'nonclosed_cap'); END;""",
    """CREATE TRIGGER lease_immutable BEFORE UPDATE ON leases WHEN OLD.state='closed' OR NEW.action_sha256 IS NOT OLD.action_sha256 OR NEW.approval_id IS NOT OLD.approval_id OR NEW.broker_id IS NOT OLD.broker_id OR NEW.clock_epoch_id IS NOT OLD.clock_epoch_id OR NEW.credential_reference IS NOT OLD.credential_reference OR NEW.engagement_id IS NOT OLD.engagement_id OR NEW.expires_utc IS NOT OLD.expires_utc OR NEW.fixture_id IS NOT OLD.fixture_id OR NEW.generation IS NOT OLD.generation OR NEW.lease_id IS NOT OLD.lease_id OR NEW.operation_id IS NOT OLD.operation_id OR NEW.operation_profile_sha256 IS NOT OLD.operation_profile_sha256 OR NEW.prepared_utc IS NOT OLD.prepared_utc OR NEW.request_template_sha256 IS NOT OLD.request_template_sha256 OR NEW.review_view IS NOT OLD.review_view OR NEW.reviewer_id IS NOT OLD.reviewer_id OR NEW.revision IS NOT OLD.revision OR NEW.roe_sha256 IS NOT OLD.roe_sha256 OR NEW.runtime_lock_sha256 IS NOT OLD.runtime_lock_sha256 OR NEW.schema_version IS NOT OLD.schema_version OR NEW.session_id IS NOT OLD.session_id OR NEW.store_owner_id IS NOT OLD.store_owner_id OR NEW.trust_sha256 IS NOT OLD.trust_sha256 OR NEW.immutable_sha256 IS NOT OLD.immutable_sha256 BEGIN SELECT RAISE(ABORT, 'lease_immutable'); END;""",
    """CREATE TRIGGER lease_transition BEFORE UPDATE ON leases WHEN NOT ((OLD.state='prepared' AND NEW.state IN ('reserved','closed')) OR (OLD.state='reserved' AND NEW.state IN ('released','closed')) OR (OLD.state='released' AND NEW.state='closed') OR (OLD.state=NEW.state AND OLD.cancel_requested=0 AND NEW.cancel_requested=1)) BEGIN SELECT RAISE(ABORT, 'lease_transition'); END;""",
    """CREATE TRIGGER lease_cancel_monotone BEFORE UPDATE ON leases WHEN NEW.cancel_requested<OLD.cancel_requested OR (NEW.state<>OLD.state AND NEW.state IN ('reserved','released') AND NEW.cancel_requested<>0) BEGIN SELECT RAISE(ABORT, 'lease_cancelled'); END;""",
    """CREATE TRIGGER lease_retained_links BEFORE UPDATE ON leases WHEN (OLD.reservation_id IS NOT NULL AND NEW.reservation_id IS NOT OLD.reservation_id) OR (OLD.release_event_id IS NOT NULL AND NEW.release_event_id IS NOT OLD.release_event_id) OR (OLD.completion_event_id IS NOT NULL AND NEW.completion_event_id IS NOT OLD.completion_event_id) OR (OLD.closure_event_id IS NOT NULL AND NEW.closure_event_id IS NOT OLD.closure_event_id) OR (OLD.operation_started_ns IS NOT NULL AND NEW.operation_started_ns IS NOT OLD.operation_started_ns) OR (OLD.work_deadline_ns IS NOT NULL AND NEW.work_deadline_ns IS NOT OLD.work_deadline_ns) OR (OLD.cleanup_deadline_ns IS NOT NULL AND NEW.cleanup_deadline_ns IS NOT OLD.cleanup_deadline_ns) BEGIN SELECT RAISE(ABORT, 'lease_retained_links'); END;""",
    """CREATE TRIGGER store_immutable BEFORE UPDATE ON store_state WHEN NEW.singleton IS NOT OLD.singleton OR NEW.schema_version IS NOT OLD.schema_version OR NEW.store_id IS NOT OLD.store_id OR NEW.engagement_id IS NOT OLD.engagement_id BEGIN SELECT RAISE(ABORT, 'store_identity'); END;""",
    """CREATE TRIGGER store_monotone BEFORE UPDATE ON store_state WHEN NEW.current_revision<OLD.current_revision OR NEW.generation<OLD.generation OR NEW.revoked<OLD.revoked OR NEW.last_event_sequence<OLD.last_event_sequence OR NEW.leases_allocated<OLD.leases_allocated OR NEW.lease_slots_allocated<OLD.lease_slots_allocated OR NEW.management_events_used<OLD.management_events_used BEGIN SELECT RAISE(ABORT, 'store_monotone'); END;""",
    """CREATE TRIGGER event_chain BEFORE INSERT ON events WHEN NEW.sequence<>(SELECT coalesce(max(sequence),0)+1 FROM events) OR NEW.previous_event_sha256 IS NOT (SELECT event_sha256 FROM events ORDER BY sequence DESC LIMIT 1) BEGIN SELECT RAISE(ABORT, 'event_chain'); END;""",
    """CREATE TRIGGER management_event_cap BEFORE INSERT ON events WHEN NEW.kind IN ('roe_adopted','engagement_revoked','owner_recovered') AND (SELECT count(*) FROM events WHERE lease_id IS NULL)>=1024 BEGIN SELECT RAISE(ABORT, 'management_event_cap'); END;""",
    """CREATE TRIGGER lease_event_capacity BEFORE INSERT ON events WHEN NEW.lease_id IS NOT NULL AND (NOT EXISTS(SELECT 1 FROM leases WHERE lease_id=NEW.lease_id) OR (SELECT count(*) FROM events WHERE lease_id=NEW.lease_id)>=8) BEGIN SELECT RAISE(ABORT, 'lease_event_capacity'); END;""",
)


class AuthorityStoreUnavailable(RuntimeError):
    """Fixed refusal for an absent, altered, or unverifiable empty store."""

    def __init__(self):
        super().__init__('authority_store_unavailable')


def _refuse():
    raise AuthorityStoreUnavailable()


def _directory_fd(directory):
    """Walk an explicit absolute path without following any path component."""
    path = os.fspath(directory)
    if not isinstance(path, str) or not path.startswith('/'):
        _refuse()
    components = path.split('/')[1:]
    if not components or any(part in ('', '.', '..') for part in components):
        _refuse()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in components:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        meta = os.fstat(fd)
        if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != _DIRECTORY_MODE:
            _refuse()
        return fd
    except BaseException:
        os.close(fd)
        raise


def _assert_directory_identity(directory, directory_fd):
    current_fd = _directory_fd(directory)
    try:
        before, after = os.fstat(directory_fd), os.fstat(current_fd)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            _refuse()
    finally:
        os.close(current_fd)


def _file_fd(directory_fd, *, create):
    # O_PATH inspects a preexisting inode without opening a FIFO or device for
    # data I/O. SQLite reopens this pinned regular-file descriptor read-only.
    if not create and not hasattr(os, 'O_PATH'):
        _refuse()
    flags = (os.O_RDWR if create else os.O_PATH) | os.O_NOFOLLOW | os.O_CLOEXEC
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(DATABASE_NAME, flags, _DATABASE_MODE, dir_fd=directory_fd)
    try:
        if create:
            os.fchmod(fd, _DATABASE_MODE)
        _assert_file_identity(directory_fd, fd, allow_empty=create)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _assert_file_identity(directory_fd, file_fd, *, allow_empty=False):
    pinned = os.fstat(file_fd)
    named = os.stat(DATABASE_NAME, dir_fd=directory_fd, follow_symlinks=False)
    if (pinned.st_dev, pinned.st_ino) != (named.st_dev, named.st_ino):
        _refuse()
    if (not stat.S_ISREG(pinned.st_mode) or pinned.st_uid != os.geteuid()
            or stat.S_IMODE(pinned.st_mode) != _DATABASE_MODE
            or pinned.st_nlink != 1 or named.st_nlink != 1):
        _refuse()
    if pinned.st_size > DATABASE_MAX_BYTES or pinned.st_size < 0:
        _refuse()
    if not allow_empty and (pinned.st_size == 0 or pinned.st_size % PAGE_SIZE):
        _refuse()


def _allocated_bytes(item):
    # Linux reports st_blocks in 512-byte units, independent of page/block size.
    blocks = getattr(item, 'st_blocks', None)
    if type(blocks) is not int or blocks < 0:
        _refuse()
    return blocks * 512


def _store_names(directory_fd, *, empty=False, mutating=False):
    allowed = set() if empty else {DATABASE_NAME}
    if mutating:
        allowed.add(DATABASE_NAME + '-journal')
    names = set()
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            if entry.name not in allowed or entry.name in names:
                _refuse()
            names.add(entry.name)
    if not empty and DATABASE_NAME not in names:
        _refuse()
    return names


def _check_empty_directory(directory_fd):
    item = os.fstat(directory_fd)
    if not 0 <= item.st_size <= DIRECTORY_MAX_BYTES or _allocated_bytes(item) > DIRECTORY_MAX_BYTES:
        _refuse()
    _store_names(directory_fd, empty=True)


def _project_attributes(directory_fd):
    # Linux x86_64 UAPI, _IOR('X', 31, struct fsxattr). Never set attributes.
    import fcntl
    raw = fcntl.ioctl(directory_fd, 0x801C581F, bytes(28))
    if type(raw) is not bytes or len(raw) != 28:
        _refuse()
    flags = int.from_bytes(raw[:4], 'little')
    project_id = int.from_bytes(raw[12:16], 'little')
    return project_id, bool(flags & 0x200)  # FS_XFLAG_PROJINHERIT


def inspect_storage_project(directory):
    """Read only an empty owned directory's project hints. No readiness result."""
    try:
        if not all(hasattr(os, name) for name in ('uname', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC')):
            _refuse()
        host = os.uname()
        if host.sysname != 'Linux' or host.machine != 'x86_64':
            _refuse()
        fd = _directory_fd(directory)
        try:
            _check_empty_directory(fd)
            project_id, inherited = _project_attributes(fd)
            _assert_directory_identity(directory, fd)
            if _project_attributes(fd) != (project_id, inherited):
                _refuse()
            _check_empty_directory(fd)
            _assert_directory_identity(directory, fd)
            if not project_id or not inherited:
                return 'project_inheritance_missing'
            return 'project_quota_unverified'
        finally:
            os.close(fd)
    except (ImportError, OSError, ValueError, TypeError, AuthorityStoreUnavailable):
        raise AuthorityStoreUnavailable() from None


def _connect(directory_fd, file_fd, *, create):
    # Creation needs the pinned directory for rollback-journal creation. The
    # read-only inspector reopens the already checked inode, not its name.
    if create:
        path = f'/proc/self/fd/{directory_fd}/{DATABASE_NAME}'
        connection = sqlite3.connect(path, timeout=0, isolation_level=None)
    else:
        path = f'/proc/self/fd/{file_fd}'
        connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True,
                                     timeout=0, isolation_level=None)
    connection.enable_load_extension(False)
    return connection


def _settings(connection, *, reopening):
    settings = (
        ('busy_timeout', 0), ('foreign_keys', 1), ('journal_mode', 'DELETE'),
        ('max_page_count', PAGE_LIMIT), ('mmap_size', 0),
        ('page_size', PAGE_SIZE), ('read_uncommitted', 0),
        ('recursive_triggers', 1), ('synchronous', 3), ('temp_store', 2),
    )
    for name, value in settings:
        expected = value.lower() if isinstance(value, str) else value
        if not (reopening and name in ('journal_mode', 'page_size')):
            connection.execute(f'PRAGMA {name}={value}')
        observed = connection.execute(f'PRAGMA {name}').fetchone()
        if observed is None or observed[0] != expected:
            _refuse()


def _expected_schema():
    reference = sqlite3.connect(':memory:', isolation_level=None)
    try:
        for statement in DDL:
            reference.execute(statement)
        return tuple(reference.execute(_SCHEMA_QUERY))
    finally:
        reference.close()


def _verify_base(connection, *, cold_fd=None):
    if tuple(connection.execute(_SCHEMA_QUERY)) != _expected_schema():
        _refuse()
    if connection.execute('PRAGMA integrity_check;').fetchall() != [('ok',)]:
        _refuse()
    if connection.execute('PRAGMA foreign_key_check;').fetchone() is not None:
        _refuse()
    page_count = connection.execute('PRAGMA page_count;').fetchone()
    if page_count is None or not 0 < page_count[0] <= PAGE_LIMIT:
        _refuse()
    # SQLite can use the header page count despite additional whole pages.
    # Compare logical lengths only on a quiescent, pinned read-only store.
    if cold_fd is not None and os.fstat(cold_fd).st_size != page_count[0] * PAGE_SIZE:
        _refuse()


def _verify(connection, *, cold_fd=None):
    _verify_base(connection, cold_fd=cold_fd)
    for table in _TABLES:
        if connection.execute(f'SELECT 1 FROM {table} LIMIT 1;').fetchone() is not None:
            _refuse()


def _require(condition):
    if not condition:
        _refuse()


def _digest(value):
    return hashlib.sha256(value).hexdigest()


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('ascii')


def _lookup_result_matches(frame, *, engagement_id, operation_id, status, lease_id=None,
                           lease_record=None, closure_event=None, completion_event=None,
                           observation_event=None):
    """Compare an offline claim to independently selected, already verified rows.

    This is not a lookup. The caller must establish read scope, select the
    operation and status, and verify the whole store in one snapshot. Even an
    unavailable response can match. No data, grant or receipt is returned.
    """
    if (type(frame) is not bytes or not 0 < len(frame) <= 4096
            or type(status) is not str or len(status) > 11
            or status not in ('closed', 'absent', 'not_closed', 'unavailable')):
        return False
    try:
        codec._expected_subject(engagement_id)
        codec._expected_subject(operation_id)
        lease = result = None
        if status == 'closed':
            subject = engagement_id, operation_id, lease_id
            lease = codec.decode_public_lease(lease_record, *subject)
            if lease['state'] != 'closed':
                return False
            closed = codec.decode_public_event(closure_event, *subject, lease['closure_event_id'])
            if (closed['kind'] != 'lease_closed'
                    or closed['details']['close_kind'] != lease['close_kind']
                    or closed['details']['completion_event_id'] != lease['completion_event_id']):
                return False
            if lease['close_kind'] == 'completed':
                recorded = codec.decode_public_event(completion_event, *subject, lease['completion_event_id'])
                if (recorded['kind'] != 'result_recorded'
                        or recorded['sequence'] + 1 != closed['sequence']
                        or recorded['transaction_id'] != closed['transaction_id']
                        or closed['previous_event_sha256'] != _digest(completion_event)):
                    return False
                observed = codec.decode_public_event(
                    observation_event, *subject, recorded['details']['observation_event_id'])
                result = _lookup_completion(lease, observed, recorded, closed, observation_event)
                if result is None:
                    return False
            elif completion_event is not None or observation_event is not None:
                return False
        elif any(item is not None for item in (
                lease_id, lease_record, closure_event, completion_event, observation_event)):
            return False
        # The nested lease and result schemas are both flat. Building this
        # depth-two frame avoids parsing or normalizing untrusted reply bytes.
        return frame == _canonical(dict(schema_version='s43-lookup-v1', operation_id=operation_id,
                                        status=status, lease=lease, result=result))
    except codec.ResultCodecError:
        return False


def _lookup_completion(lease, observed, recorded, closed, observation_event):
    """Resolve a committed observation, including a permitted pre-release refusal."""
    if (observed['kind'] != 'result_observed' or observed['sequence'] >= recorded['sequence']
            or observed['transaction_id'] == recorded['transaction_id']
            or len({row['event_id'] for row in (observed, recorded, closed)}) != 3):
        return None
    if (observed['sequence'] + 1 == recorded['sequence']
            and recorded['previous_event_sha256'] != _digest(observation_event)):
        return None
    if any(row['actor_owner_id'] != lease['store_owner_id']
           or row['actor_session_id'] != lease['session_id'] for row in (observed, recorded, closed)):
        return None
    if any(recorded[key] != closed[key] for key in ('revision', 'generation')):
        return None
    result = observed['details']['result']
    if ((result['http_status'] is not None and lease['release_event_id'] is None)
            or (result['http_status'] == 200 and lease['cancel_requested'])):
        return None
    if recorded['details']['result_sha256'] != _digest(
            codec.encode_public_result(result, lease['operation_id'])):
        return None
    return result


def _bounded_rows(connection, table):
    # Table names come only from the closed local map, never from a caller.
    cursor = connection.execute(f'SELECT * FROM {table} LIMIT {_ROW_CAPS[table] + 1};')
    names = tuple(column[0] for column in cursor.description)
    rows = [dict(zip(names, values)) for values in cursor]
    _require(len(rows) <= _ROW_CAPS[table])
    return rows


def _verify_revisions(rows, state):
    revisions = {}
    previous = None
    for expected, row in enumerate(sorted(rows, key=lambda item: item['revision']), 1):
        record = codec.decode_public_roe(row['canonical_record'], state['engagement_id'])
        digest = _digest(row['canonical_record'])
        _require(row['revision'] == expected and row['roe_sha256'] == digest)
        _require(row['previous_revision'] == (expected - 1 if expected > 1 else None))
        _require(row['previous_revision_sha256'] == previous
                 and record['previous_revision_sha256'] == previous)
        _require(all(row[key] == record[key] for key in (
            'revision', 'engagement_id', 'not_before_utc', 'expires_utc')))
        _require(all(row[key] == record['budgets'][key] for key in _BUDGET_FIELDS))
        revisions[expected] = (row, record)
        previous = digest
    _require(bool(revisions) and state['current_revision'] == len(revisions))
    return revisions


def _verify_events(rows, state, revisions, owners):
    initial = [owner for owner in owners.values() if owner['previous_owner_id'] is None]
    _require(len(initial) == 1)
    active_owner = initial[0]
    previous = None
    current_revision = 0
    generation = 0
    revoked = False
    recovered = set()
    adopted = set()
    by_id = {}
    ordered = sorted(rows, key=lambda item: item['sequence'])
    prior_event = None
    open_leases = set()
    active_lease = None
    recovering = set()
    observation_ids = set()
    for sequence, row in enumerate(ordered, 1):
        record = codec.decode_public_event(
            row['canonical_record'], state['engagement_id'], row['operation_id'],
            row['lease_id'], row['event_id'])
        digest = _digest(row['canonical_record'])
        _require(row['sequence'] == sequence and row['event_sha256'] == digest)
        _require(row['previous_event_sha256'] == previous
                 and record['previous_event_sha256'] == previous)
        _require(all(row[key] == record[key] for key in (
            'sequence', 'event_id', 'transaction_id', 'engagement_id', 'revision',
            'generation', 'actor_owner_id', 'actor_session_id', 'operation_id',
            'lease_id', 'recorded_utc', 'kind')))
        kind = record['kind']
        # Count each persisted proof at its event. The corresponding owner
        # row repeats the cleanup reference as part of the same transition.
        for key in ('cleanup_observation_id', 'tls_observation_id', 'progress_observation_id'):
            if key in record['details']:
                reference = record['details'][key]
                _require(reference not in observation_ids)
                observation_ids.add(reference)
        # SQL checks contiguous transaction ranges of one or two events. Only
        # durable completion can share a transaction with the following close.
        if prior_event is not None and prior_event['transaction_id'] == record['transaction_id']:
            _require(prior_event['kind'] == 'result_recorded' and kind == 'lease_closed'
                     and record['details']['close_kind'] == 'completed'
                     and record['details']['completion_event_id'] == prior_event['event_id']
                     and record['lease_id'] == prior_event['lease_id']
                     and record['operation_id'] == prior_event['operation_id'])
        prior_event = record
        if kind == 'lease_prepared':
            _require(not revoked and not recovering and len(open_leases) < 2)
            open_leases.add(record['lease_id'])
        elif kind == 'allowance_reserved':
            # The unique index covers only the final projection. Replay the
            # single slot across release, cancellation and owner changes.
            _require(record['lease_id'] in open_leases and active_lease is None)
            active_lease = record['lease_id']
        elif kind == 'lease_closed':
            _require(record['lease_id'] in open_leases)
            if recovering:
                # Repeated recovery resumes with just the old leases still open.
                _require(record['lease_id'] == min(recovering))
                recovering.remove(record['lease_id'])
            open_leases.remove(record['lease_id'])
            if record['lease_id'] == active_lease:
                active_lease = None
        elif kind == 'roe_adopted':
            _require(not revoked and not recovering and record['revision'] == current_revision + 1)
            _require(record['revision'] in revisions)
            next_generation = 0 if current_revision == 0 else generation + 1
            _require(record['generation'] == next_generation)
            _require(record['details']['roe_sha256'] == revisions[record['revision']][0]['roe_sha256'])
            _require(record['details']['previous_revision_sha256'] == _previous_roe_digest(
                revisions, current_revision))
            current_revision = record['revision']
            generation = next_generation
            adopted.add(current_revision)
        elif kind == 'engagement_revoked':
            _require(current_revision > 0 and not revoked)
            _require(record['details']['previous_generation'] == generation)
            generation += 1
            revoked = True
        elif kind == 'owner_recovered':
            recovering = open_leases.copy()
            new_owner = owners.get(record['actor_owner_id'])
            _require(new_owner is not None and new_owner['owner_id'] not in recovered)
            _require(new_owner['previous_owner_id'] == active_owner['owner_id'])
            _require(new_owner['cleanup_observation_id'] ==
                     record['details']['cleanup_observation_id'])
            _require(record['details']['previous_owner_id'] == active_owner['owner_id'])
            active_owner = new_owner
            recovered.add(new_owner['owner_id'])
        _require(current_revision > 0 and record['revision'] == current_revision)
        _require(record['generation'] == generation)
        _require((record['actor_owner_id'], record['actor_session_id']) ==
                 (active_owner['owner_id'], active_owner['session_id']))
        by_id[row['event_id']] = record
        previous = digest
    _require(bool(ordered) and len(adopted) == len(revisions))
    _require(len(recovered) == len(owners) - 1)
    _require((state['current_revision'], state['generation'], state['revoked']) ==
             (current_revision, generation, int(revoked)))
    _require(state['current_owner_id'] == active_owner['owner_id'])
    _require((state['last_event_sequence'], state['last_event_sha256']) ==
             (len(ordered), previous))
    return ordered, by_id


def _previous_roe_digest(revisions, current_revision):
    return revisions[current_revision][0]['roe_sha256'] if current_revision else None


def _verify_leases(rows, state, revisions, by_id):
    leases = {}
    active = 0
    nonclosed = 0
    for row in rows:
        record = codec.decode_public_lease(
            row['canonical_record'], state['engagement_id'], row['operation_id'],
            row['lease_id'])
        immutable = {key: value for key, value in record.items()
                     if key not in _MUTABLE_LEASE_FIELDS}
        _require(row['immutable_sha256'] == _digest(_canonical(immutable)))
        _require(all(row[key] == (int(value) if key == 'cancel_requested' else value)
                     for key, value in record.items()))
        _require(record['revision'] in revisions and
                 record['roe_sha256'] == revisions[record['revision']][0]['roe_sha256'])
        roe = revisions[record['revision']][1]
        _require(roe['not_before_utc'] <= record['prepared_utc'] < record['expires_utc']
                 <= roe['expires_utc'])
        _require(record['fixture_id'] in roe['allowed_fixture_ids'])
        _require(all(record[key] == roe[key] for key in (
            'operation_profile_sha256', 'runtime_lock_sha256', 'trust_sha256')))
        ordered_events = sorted((event for event in by_id.values()
                                 if event['lease_id'] == row['lease_id']),
                                key=lambda event: event['sequence'])
        _require(len({event['kind'] for event in ordered_events}) == len(ordered_events))
        prepared = [event for event in ordered_events
                    if event['kind'] == 'lease_prepared']
        _require(len(prepared) == 1 and
                 prepared[0]['details']['lease_binding_sha256'] == row['immutable_sha256'])
        _require((prepared[0]['revision'], prepared[0]['generation']) ==
                 (record['revision'], record['generation']))
        _require((prepared[0]['actor_owner_id'], prepared[0]['actor_session_id']) ==
                 (record['store_owner_id'], record['session_id']))
        lease_events = {event['kind']: event for event in ordered_events}
        _require(ordered_events[0]['kind'] == 'lease_prepared')
        preparation_sequence = prepared[0]['sequence']
        # A broad transition cancels each then-open lease in its own event.
        # Management after closure cannot change this immutable historical row.
        closed = lease_events.get('lease_closed')
        first_invalidation = min((
            event['sequence'] for event in by_id.values()
            if event['kind'] in ('roe_adopted', 'engagement_revoked', 'owner_recovered')
            and event['sequence'] > preparation_sequence
            and (closed is None or event['sequence'] < closed['sequence'])
        ), default=None)
        if 'lease_closed' in lease_events:
            _require(ordered_events[-1]['kind'] == 'lease_closed')
            _require(('result_recorded' in lease_events) == (record['close_kind'] == 'completed'))
            _require(record['cancel_requested'] == (
                first_invalidation is not None or 'cancellation_requested' in lease_events))
        for earlier, later in (
                ('lease_prepared', 'allowance_reserved'),
                ('allowance_reserved', 'credential_released'),
                ('credential_released', 'exchange_observed'),
                ('allowance_reserved', 'result_observed'),
                ('result_observed', 'result_recorded')):
            if later in lease_events:
                _require(earlier in lease_events and
                         lease_events[earlier]['sequence'] < lease_events[later]['sequence'])
        if 'exchange_observed' in lease_events and 'result_observed' in lease_events:
            _require(lease_events['exchange_observed']['sequence'] <
                     lease_events['result_observed']['sequence'])
        if 'credential_released' in lease_events and 'result_observed' in lease_events:
            _require(lease_events['credential_released']['sequence'] <
                     lease_events['result_observed']['sequence'])
        if 'cancellation_requested' in lease_events:
            cancelled_at = lease_events['cancellation_requested']['sequence']
            _require(first_invalidation is None or cancelled_at < first_invalidation)
            _require(all(event['sequence'] < cancelled_at for event in ordered_events
                         if event['kind'] in ('allowance_reserved', 'credential_released')))
        _require(('allowance_reserved' in lease_events) ==
                 (record['reservation_id'] is not None))
        _require(('credential_released' in lease_events) ==
                 (record['release_event_id'] is not None))
        _require(('lease_closed' in lease_events) ==
                 (record['closure_event_id'] is not None))
        for kind, link in (('credential_released', 'release_event_id'),
                           ('result_recorded', 'completion_event_id'),
                           ('lease_closed', 'closure_event_id')):
            _require((kind in lease_events) == (record[link] is not None))
            if kind in lease_events:
                _require(lease_events[kind]['event_id'] == record[link])
        if 'credential_released' in lease_events:
            _require(lease_events['credential_released']['details']['reservation_id'] ==
                     record['reservation_id'])
            released = lease_events['credential_released']
            _require((released['revision'], released['generation'],
                      released['actor_owner_id'], released['actor_session_id']) ==
                     (record['revision'], record['generation'],
                      record['store_owner_id'], record['session_id']))
        if 'exchange_observed' in lease_events:
            exchange = lease_events['exchange_observed']['sequence']
            _require(first_invalidation is None or exchange < first_invalidation)
            if 'cancellation_requested' in lease_events:
                _require(exchange < lease_events['cancellation_requested']['sequence'])
            _require(record['release_event_id'] is not None and
                     lease_events['exchange_observed']['details']['release_event_id'] ==
                     record['release_event_id'])
        if 'lease_closed' in lease_events:
            _require(lease_events['lease_closed']['details']['close_kind'] ==
                     record['close_kind'])
            _require(lease_events['lease_closed']['details']['completion_event_id'] ==
                     record['completion_event_id'])
            closure_sequence = lease_events['lease_closed']['sequence']
            if any(preparation_sequence < event['sequence'] < closure_sequence and
                   event['kind'] == 'owner_recovered' for event in by_id.values()):
                _require(record['close_kind'] != 'completed' and
                         'result_recorded' not in lease_events)
        recovery_sequences = [event['sequence'] for event in by_id.values()
                              if event['kind'] == 'owner_recovered' and
                              event['sequence'] > lease_events['lease_prepared']['sequence']]
        if recovery_sequences:
            first_recovery = min(recovery_sequences)
            _require(all(event['sequence'] < first_recovery or
                         event['kind'] == 'lease_closed' for event in ordered_events))
        if 'result_recorded' in lease_events:
            observed = lease_events.get('result_observed')
            _require(observed is not None and
                     lease_events['result_recorded']['details']['observation_event_id'] ==
                     observed['event_id'])
            recorded = lease_events['result_recorded']
            _require(recorded['details']['result_sha256'] ==
                     _digest(codec.encode_public_result(
                         observed['details']['result'], record['operation_id'])))
            _require(closed is not None and
                     recorded['transaction_id'] == closed['transaction_id'] and
                     recorded['sequence'] + 1 == closed['sequence'])
        if 'result_observed' in lease_events:
            outcome = lease_events['result_observed']['details']['result']['outcome']
            if outcome in ('ready', 'degraded', 'authentication_refused',
                           'authorization_refused'):
                _require('credential_released' in lease_events and
                         'exchange_observed' in lease_events)
            if outcome in ('ready', 'degraded') and 'result_recorded' in lease_events:
                _require(not record['cancel_requested'])
                _require(first_invalidation is None and 'cancellation_requested' not in lease_events)
        _require(not ('cancellation_requested' in lease_events) or
                 record['cancel_requested'])
        if (record['state'] != 'closed' and
                (state['revoked'] or record['revision'] != state['current_revision'] or
                 record['generation'] != state['generation'])):
            _require(record['cancel_requested'])
        if (record['state'] != 'closed' and
                record['store_owner_id'] != state['current_owner_id']):
            _require(state['recovery_status'] != 'ready')
            if state['recovery_status'] == 'recovering':
                _require(record['cancel_requested'])
        active += record['state'] in ('reserved', 'released')
        nonclosed += record['state'] != 'closed'
        leases[record['lease_id']] = record
    _require(active <= 1 and nonclosed <= 2)
    _require(state['leases_allocated'] == len(leases) and
             state['lease_slots_allocated'] == 8 * len(leases))
    return leases


def _verify_reservations(rows, events, leases, by_id, revisions):
    by_event = {row['event_id']: row for row in rows}
    usage = dict.fromkeys(_BUDGET_FIELDS, 0)
    admitted = 0
    for event in events:
        if event['kind'] != 'allowance_reserved':
            continue
        admitted += 1
        record = by_event.get(event['event_id'])
        details = by_id[event['event_id']]['details']
        lease = leases.get(event['lease_id'])
        _require(record is not None and lease is not None)
        _require((record['lease_id'], record['operation_id'], record['reservation_id']) ==
                 (event['lease_id'], event['operation_id'], details['reservation_id']))
        _require(lease['reservation_id'] == record['reservation_id'])
        _require((event['revision'], event['generation'], event['actor_owner_id'],
                  event['actor_session_id']) ==
                 (lease['revision'], lease['generation'], lease['store_owner_id'],
                  lease['session_id']))
        _require(tuple(record[key] for key in _BUDGET_FIELDS) == _RESERVATION_VECTOR)
        _require(tuple(details['reserved'][key] for key in _BUDGET_FIELDS) ==
                 _RESERVATION_VECTOR)
        for key, amount in zip(_BUDGET_FIELDS, _RESERVATION_VECTOR):
            usage[key] += amount
        _require(details['usage_after'] == usage)
        original_budget = revisions[event['revision']][1]['budgets']
        _require(all(usage[key] <= original_budget[key] for key in _BUDGET_FIELDS))
        _require(all(lease[key] == details[key] for key in (
            'operation_started_ns', 'work_deadline_ns', 'cleanup_deadline_ns')))
    _require(admitted == len(rows))


def _verify_populated_rows(connection, *, binding=None, cold_fd=None):
    _verify_base(connection, cold_fd=cold_fd)
    rows = {table: _bounded_rows(connection, table) for table in _TABLES}
    _require(len(rows['store_state']) == 1)
    state = rows['store_state'][0]
    for statement in _CONSISTENCY_SQL:
        _require(connection.execute(statement).fetchone() is None)
    revisions = _verify_revisions(rows['roe_revisions'], state)
    owners = {row['owner_id']: row for row in rows['owners']}
    _require(len(owners) == len(rows['owners']))
    events, by_id = _verify_events(rows['events'], state, revisions, owners)
    leases = _verify_leases(rows['leases'], state, revisions, by_id)
    # Lifetime usage follows the verified event chain, regardless of SQLite scan order.
    _verify_reservations(rows['reservations'], events, leases, by_id, revisions)
    _require(state['management_events_used'] ==
             sum(event['lease_id'] is None for event in events))
    if binding is not None:
        owner = owners[state['current_owner_id']]
        _require(state['recovery_status'] in ('ready', 'recovering'))
        _require((state['engagement_id'], owner['owner_id'], owner['session_id'], owner['broker_id'])
                 == (binding.engagement_id, binding.owner_id, binding.session_id, binding.broker_id))
    return state


def _verify_populated(connection, *, binding=None, cold_fd=None):
    connection.execute('BEGIN;')
    try:
        return _verify_populated_rows(connection, binding=binding, cold_fd=cold_fd)
    finally:
        connection.execute('ROLLBACK;')


def _run(directory, *, create, populated=False):
    directory_fd = _directory_fd(directory)
    try:
        if create:
            _check_empty_directory(directory_fd)
        else:
            _store_names(directory_fd)
        file_fd = _file_fd(directory_fd, create=create)
        try:
            _audit_writer_files(directory, directory_fd, file_fd, mutating=False,
                                allow_empty=create)
            connection = _connect(directory_fd, file_fd, create=create)
            try:
                _assert_file_identity(directory_fd, file_fd, allow_empty=create)
                _settings(connection, reopening=not create)
                if create:
                    connection.execute('BEGIN IMMEDIATE;')
                    try:
                        for statement in DDL:
                            connection.execute(statement)
                        connection.execute('COMMIT;')
                    except BaseException:
                        connection.execute('ROLLBACK;')
                        raise
                    os.fsync(directory_fd)
                cold_fd = None if create else file_fd
                if populated:
                    _verify_populated(connection, cold_fd=cold_fd)
                else:
                    _verify(connection, cold_fd=cold_fd)
            finally:
                connection.close()
            _audit_writer_files(directory, directory_fd, file_fd, mutating=False)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)
    return 'offline_consistent' if populated else 'uninitialized'


def create_empty_store(directory):
    """Create only in a caller-supplied, owned private directory."""
    try:
        return _run(directory, create=True)
    except (OSError, sqlite3.Error, ValueError, TypeError, AuthorityStoreUnavailable):
        raise AuthorityStoreUnavailable() from None


def verify_empty_store(directory):
    """Return uninitialized only for an exact empty schema; grant no authority."""
    try:
        return _run(directory, create=False)
    except (OSError, sqlite3.Error, ValueError, TypeError, AuthorityStoreUnavailable):
        raise AuthorityStoreUnavailable() from None


def inspect_populated_store(directory):
    """Cold, read-only consistency check; never a live authority decision."""
    try:
        return _run(directory, create=False, populated=True)
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError,
            codec.ResultCodecError, AuthorityStoreUnavailable):
        raise AuthorityStoreUnavailable() from None


class _ManagementRefused(ValueError):
    """A deterministic management gate refusal with no committed mutation."""

    def __init__(self):
        super().__init__('management_refused')


def _new_id():
    return str(uuid.uuid4())


def _audit_writer_files(directory, directory_fd, file_fd, *, mutating, allow_empty=False):
    """Veto inconsistent writer files even on cold open. No quota inference."""
    _assert_directory_identity(directory, directory_fd)
    _assert_file_identity(directory_fd, file_fd, allow_empty=allow_empty)
    names = _store_names(directory_fd, mutating=mutating)
    root = os.fstat(directory_fd)
    total = root.st_size
    allocated = _allocated_bytes(root)
    if total < 0:
        _refuse()
    for name in names:
        item = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if (item.st_dev != root.st_dev
                or not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                or stat.S_IMODE(item.st_mode) != _DATABASE_MODE or item.st_nlink != 1):
            _refuse()
        if name == DATABASE_NAME and item.st_ino != os.fstat(file_fd).st_ino:
            _refuse()
        limit = DATABASE_MAX_BYTES if name == DATABASE_NAME else JOURNAL_MAX_BYTES
        if item.st_size < 0 or item.st_size > limit:
            _refuse()
        total += item.st_size
        allocated += _allocated_bytes(item)
    if total > DIRECTORY_MAX_BYTES or allocated > DIRECTORY_MAX_BYTES:
        _refuse()
    _assert_directory_identity(directory, directory_fd)


class _ManagementStore:
    """One broker-process writer. No operation, grant, or credential method."""

    def __init__(self, directory, binding):
        self._state = 'unavailable'
        self._store_id = None
        self._recovery_status = None
        self._directory = directory
        self._binding = binding
        self._directory_fd = None
        self._file_fd = None
        self._connection = None
        try:
            # A caller-made namespace carrying matching UUIDs is never a live
            # owner context. The exact broker binding also checks its pidfd,
            # endpoint and session deadline on every management transaction.
            from recon_cockpit_synthetic import broker
            if type(binding) is not broker._OwnerBinding:
                _refuse()
            binding.check()
            self._directory_fd = _directory_fd(directory)
            _store_names(self._directory_fd)
            self._file_fd = _file_fd(self._directory_fd, create=False)
            _audit_writer_files(directory, self._directory_fd, self._file_fd,
                                mutating=False)
            # The verified directory is exclusively broker-owned; SQLite may
            # open its named inode and rollback journal only inside that dir.
            path = f'/proc/self/fd/{self._directory_fd}/{DATABASE_NAME}'
            self._connection = sqlite3.connect(path, timeout=0, isolation_level=None)
            self._connection.enable_load_extension(False)
            _settings(self._connection, reopening=True)
            _audit_writer_files(directory, self._directory_fd, self._file_fd,
                                mutating=False)
            _verify_base(self._connection)
            present = self._connection.execute(_BOOTSTRAP_EMPTY).fetchone()
            if present is None:
                _verify(self._connection)
                self._state = 'uninitialized'
            else:
                self._set_verified_state(self._readback())
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError,
                codec.ResultCodecError, AuthorityStoreUnavailable):
            self.close()
            raise AuthorityStoreUnavailable() from None

    @property
    def state(self):
        return self._state

    def close(self):
        self._state = 'unavailable'
        for name in ('_connection', '_file_fd', '_directory_fd'):
            item = getattr(self, name)
            setattr(self, name, None)
            if item is not None:
                try:
                    item.close() if name == '_connection' else os.close(item)
                except (OSError, sqlite3.Error):
                    pass

    def _custody(self, *, mutating):
        self._binding.check()
        _audit_writer_files(self._directory, self._directory_fd, self._file_fd,
                            mutating=mutating)

    def _readback(self):
        # Return the state verified under the read lock. A later SELECT can
        # already belong to a different owner or an unverified ledger.
        return _verify_populated(self._connection, binding=self._binding)

    def _set_verified_state(self, state):
        # The management writer can accept a revoke during reconciliation.
        # Store readiness remains a separate condition for policy adoption.
        self._store_id = state['store_id']
        self._recovery_status = state['recovery_status']
        self._state = 'revoked' if state['revoked'] else 'ready'

    def _event(self, *, kind, details, sequence, previous, revision,
               generation, event_id, transaction_id, recorded_utc):
        binding = self._binding
        record = {
            'schema_version': 's43-event-v1', 'sequence': sequence,
            'event_id': event_id, 'transaction_id': transaction_id,
            'previous_event_sha256': previous,
            'engagement_id': binding.engagement_id, 'revision': revision,
            'generation': generation, 'actor_owner_id': binding.owner_id,
            'actor_session_id': binding.session_id, 'operation_id': None,
            'lease_id': None, 'recorded_utc': recorded_utc, 'kind': kind,
            'details': details,
        }
        encoded = codec.encode_public_event(record, binding.engagement_id,
                                            None, None, event_id)
        return record, encoded, _digest(encoded)

    def _execute_one(self, statement, values):
        _require(self._connection.execute(statement, values).rowcount == 1)

    def _append_management_event(self, *, kind, details, sequence, previous,
                                 revision, generation, recorded_utc, identities):
        connection = self._connection
        call_id, transaction_id, event_id = identities
        record, encoded, digest = self._event(
            kind=kind, details=details, sequence=sequence, previous=previous,
            revision=revision, generation=generation,
            transaction_id=transaction_id, event_id=event_id, recorded_utc=recorded_utc)
        self._execute_one(_INSERT_TRANSACTION, {
            'tx_transaction_id': transaction_id, 'tx_call_id': call_id,
            'tx_first_sequence': sequence, 'tx_last_sequence': sequence,
        })
        self._execute_one(_INSERT_EVENT, {
            'event_sequence': sequence, 'event_event_id': record['event_id'],
            'event_event_sha256': digest,
            'event_previous_event_sha256': previous,
            'event_transaction_id': transaction_id,
            'event_engagement_id': record['engagement_id'],
            'event_revision': revision, 'event_generation': generation,
            'event_actor_owner_id': record['actor_owner_id'],
            'event_actor_session_id': record['actor_session_id'],
            'event_operation_id': None, 'event_lease_id': None,
            'event_recorded_utc': recorded_utc, 'event_kind': kind,
            'event_canonical_record': encoded,
        })
        changed = connection.execute(_UPDATE_HEAD, {
            'new_head_sequence': sequence, 'new_head_sha256': digest,
            'management_event_count': 1, 'old_head_sequence': sequence - 1,
            'old_head_sha256': previous,
        }).rowcount
        if changed != 1:
            raise _ManagementRefused()
        return transaction_id, digest

    def _commit(self):
        self._connection.execute(_MANAGEMENT_COMMIT)

    def _require_state(self, expected_state):
        if self._state in ('commit_unknown', 'unavailable'):
            raise AuthorityStoreUnavailable()
        if self._state != expected_state:
            raise _ManagementRefused()

    def _transaction(self, expected_state, mutate):
        self._require_state(expected_state)
        committing = False
        try:
            self._custody(mutating=False)
            self._connection.execute(_MANAGEMENT_BEGIN)
            self._state = 'mutating'
            self._custody(mutating=True)
            expected, result = mutate()
            self._custody(mutating=True)
            verified = _verify_populated_rows(self._connection, binding=self._binding)
            if expected_state == 'uninitialized':
                _require(verified['recovery_status'] == 'ready')
            else:
                _require(verified['store_id'] == self._store_id
                         and verified['recovery_status'] == self._recovery_status)
            _require(all(verified[key] == value for key, value in expected.items()))
            # A missing return from COMMIT cannot distinguish a failed write
            # from a durable one. Never attempt rollback or retry from here.
            committing = True
            self._commit()
            os.fsync(self._directory_fd)
            self._custody(mutating=False)
            state = self._readback()
            if state != verified or any(state[key] != value for key, value in expected.items()):
                _refuse()
            self._set_verified_state(state)
            return result
        except BaseException as failure:
            if committing:
                self._state = 'commit_unknown'
            else:
                started = self._state == 'mutating'
                self._state = 'unavailable'
                refused = started and isinstance(failure, _ManagementRefused)
                try:
                    # BEGIN may have succeeded just before an interruption.
                    if started or self._connection.in_transaction:
                        self._connection.execute(_MANAGEMENT_ROLLBACK)
                    if refused:
                        self._custody(mutating=False)
                except BaseException as cleanup:
                    # Preserve the first control-flow interruption even when
                    # cleanup fails. Ordinary failures have one fixed response.
                    if isinstance(failure, Exception) and not isinstance(cleanup, Exception):
                        raise
                else:
                    if refused:
                        self._state = expected_state
                        raise
            if not isinstance(failure, Exception):
                raise
            raise AuthorityStoreUnavailable() from None

    def _insert_policy(self, record, frame, digest, previous_revision):
        self._execute_one(_INSERT_ROE, {
            'roe_revision': record['revision'], 'roe_engagement_id': self._binding.engagement_id,
            'roe_roe_sha256': digest, 'roe_previous_revision': previous_revision,
            'roe_previous_revision_sha256': record['previous_revision_sha256'],
            'roe_not_before_utc': record['not_before_utc'],
            'roe_expires_utc': record['expires_utc'],
            **{'roe_' + key: record['budgets'][key] for key in _BUDGET_FIELDS},
            'roe_canonical_record': frame,
        })

    def bootstrap_roe(self, roe_frame):
        """Adopt revision 1 from a live broker binding; never grant an action."""
        def mutate():
            binding = self._binding
            try:
                record = codec.decode_public_roe(roe_frame, binding.engagement_id)
            except codec.ResultCodecError:
                raise _ManagementRefused() from None
            if (record['revision'] != 1 or
                    record['previous_revision_sha256'] is not None or
                    record['runtime_lock_sha256'] != binding.runtime_lock_sha256):
                raise _ManagementRefused()
            if self._connection.execute(_BOOTSTRAP_EMPTY).fetchone() is not None:
                raise _ManagementRefused()
            recorded_utc = binding.recorded_utc()
            identities = _new_id(), _new_id(), _new_id()
            digest = _digest(roe_frame)
            self._execute_one(_INSERT_OWNER, {
                'owner_owner_id': binding.owner_id,
                'owner_session_id': binding.session_id,
                'owner_broker_id': binding.broker_id,
                'owner_previous_owner_id': None,
                'owner_cleanup_observation_id': None,
            })
            self._insert_policy(record, roe_frame, digest, None)
            store_id = _new_id()
            self._execute_one(_INSERT_STATE, {
                'store_singleton': 1, 'store_schema_version': 1,
                'store_store_id': store_id,
                'store_engagement_id': binding.engagement_id,
                'store_current_revision': 1, 'store_generation': 0,
                'store_current_owner_id': binding.owner_id,
                'store_revoked': 0, 'store_recovery_status': 'ready',
                'store_last_event_sequence': 0, 'store_last_event_sha256': None,
                'store_leases_allocated': 0, 'store_lease_slots_allocated': 0,
                'store_management_events_used': 0,
            })
            transaction_id, event_hash = self._append_management_event(
                kind='roe_adopted', identities=identities,
                details={'roe_sha256': digest, 'previous_revision_sha256': None},
                sequence=1, previous=None, revision=1, generation=0,
                recorded_utc=recorded_utc)
            expected = {'store_id': store_id, 'engagement_id': binding.engagement_id,
                        'current_owner_id': binding.owner_id, 'current_revision': 1,
                        'generation': 0, 'revoked': 0, 'last_event_sequence': 1,
                        'last_event_sha256': event_hash, 'management_events_used': 1}
            return expected, {'transaction_id': transaction_id,
                              'event_sequence': 1, 'event_sha256': event_hash}
        return self._transaction('uninitialized', mutate)

    def _cancel_nonclosed(self):
        selected = self._connection.execute(_SELECT_CANCELLATIONS).fetchall()
        if len(selected) > 2:
            _refuse()
        for lease_id, frame in selected:
            lease = codec.decode_public_lease(
                frame, self._binding.engagement_id,
                self._connection.execute(
                    'SELECT operation_id FROM leases WHERE lease_id=?;',
                    (lease_id,)).fetchone()[0], lease_id)
            if lease['cancel_requested']:
                _refuse()
            lease['cancel_requested'] = True
            cancelled = codec.encode_public_lease(
                lease, self._binding.engagement_id, lease['operation_id'], lease_id)
            updated = self._connection.execute(_UPDATE_CANCELLATION, {
                'cancelled_record': cancelled,
                'cancelled_lease_id': lease_id,
            }).rowcount
            if updated != 1:
                raise _ManagementRefused()

    def _finish_generation(self, state, sequence, identities, *, kind, details, revision, recorded_utc):
        self._cancel_nonclosed()
        generation = state['generation'] + 1
        transaction_id, event_hash = self._append_management_event(
            kind=kind, details=details, identities=identities,
            sequence=sequence, previous=state['last_event_sha256'],
            revision=revision, generation=generation, recorded_utc=recorded_utc)
        expected = {'engagement_id': self._binding.engagement_id,
                    'current_owner_id': self._binding.owner_id,
                    'current_revision': revision, 'generation': generation,
                    'revoked': int(kind == 'engagement_revoked'),
                    'last_event_sequence': sequence, 'last_event_sha256': event_hash,
                    'management_events_used': state['management_events_used'] + 1}
        return expected, {'transaction_id': transaction_id, 'event_sequence': sequence,
                          'event_sha256': event_hash}

    def adopt_roe(self, roe_frame, expected_revision, expected_generation):
        """Replace only the next policy on this binding. Never admit an operation."""
        self._require_state('ready')
        if self._recovery_status != 'ready':
            raise _ManagementRefused()
        binding = self._binding
        if (type(expected_revision) is not int or not 1 <= expected_revision < 2147483647
                or type(expected_generation) is not int or not 0 <= expected_generation < 2147483647):
            raise _ManagementRefused()
        try:
            record = codec.decode_public_roe(roe_frame, binding.engagement_id)
        except codec.ResultCodecError:
            raise _ManagementRefused() from None
        if (record['revision'] != expected_revision + 1
                or record['runtime_lock_sha256'] != binding.runtime_lock_sha256):
            raise _ManagementRefused()

        def mutate():
            # Sample after obtaining the write lock. No caller time or cached
            # pre-barrier decision can extend the current policy window.
            now = binding.recorded_utc()
            owner = self._connection.execute(_ADOPT_OWNER_GATE, {
                'ctx_owner_id': binding.owner_id, 'ctx_session_id': binding.session_id,
                'ctx_broker_id': binding.broker_id, 'now_utc': now,
            }).fetchall()
            expected = {'expected_revision': expected_revision,
                        'expected_generation': expected_generation}
            generation = self._connection.execute(_ADOPT_GENERATION_GATE, expected).fetchall()
            if len(owner) != 1 or len(generation) != 1:
                raise _ManagementRefused()
            state = self._read_state_row()
            previous = owner[0][-1]
            prior = codec.decode_public_roe(previous, binding.engagement_id)
            # The private writer has no independent trust anchor for rotating
            # the reviewed runtime or CA. A revision cannot substitute either.
            if (state['engagement_id'] != binding.engagement_id
                    or prior['revision'] != expected_revision
                    or prior['runtime_lock_sha256'] != binding.runtime_lock_sha256
                    or prior['trust_sha256'] != record['trust_sha256']
                    or _digest(previous) != record['previous_revision_sha256']):
                raise _ManagementRefused()
            sequence = state['last_event_sequence'] + 1
            identities = _new_id(), _new_id(), _new_id()
            digest = _digest(roe_frame)
            self._insert_policy(record, roe_frame, digest, expected_revision)
            if self._connection.execute(_ADOPT_STATE, {
                    **expected, 'roe_revision': record['revision']}).rowcount != 1:
                raise _ManagementRefused()
            return self._finish_generation(
                state, sequence, identities, kind='roe_adopted', revision=record['revision'],
                details={'roe_sha256': digest, 'previous_revision_sha256': record['previous_revision_sha256']},
                recorded_utc=now)

        return self._transaction('ready', mutate)

    def revoke_engagement(self, expected_generation):
        """Atomically revoke and cancel at most two already prepared leases."""
        self._require_state('ready')
        if type(expected_generation) is not int or not 0 <= expected_generation < 2147483647:
            raise _ManagementRefused()

        def mutate():
            binding = self._binding
            owner = self._connection.execute(_REVOKE_OWNER_GATE, {
                'ctx_owner_id': binding.owner_id,
                'ctx_session_id': binding.session_id,
                'ctx_broker_id': binding.broker_id,
            }).fetchall()
            expected = {'engagement_id': binding.engagement_id,
                        'expected_generation': expected_generation}
            generation = self._connection.execute(_REVOKE_GENERATION_GATE, expected).fetchall()
            if len(owner) != 1 or len(generation) != 1:
                raise _ManagementRefused()
            state = self._read_state_row()
            sequence = state['last_event_sequence'] + 1
            identities = _new_id(), _new_id(), _new_id()
            if self._connection.execute(_REVOKE_STATE, expected).rowcount != 1:
                raise _ManagementRefused()
            return self._finish_generation(
                state, sequence, identities, kind='engagement_revoked',
                details={'previous_generation': expected_generation},
                revision=state['current_revision'], recorded_utc=binding.recorded_utc())

        return self._transaction('ready', mutate)

    def _read_state_row(self):
        cursor = self._connection.execute('SELECT * FROM store_state WHERE singleton=1;')
        names = tuple(column[0] for column in cursor.description)
        row = cursor.fetchone()
        if row is None or cursor.fetchone() is not None:
            _refuse()
        return dict(zip(names, row))
