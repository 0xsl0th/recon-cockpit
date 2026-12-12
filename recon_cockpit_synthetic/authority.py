"""Private, uninitialized S4.3 authority-store foundation.

This module has no grant or credential-release API. A valid empty store is
uninitialized; a later broker must establish live authority before use.
"""

import os
import sqlite3
import stat


DATABASE_NAME = 'authority.sqlite3'
DATABASE_MAX_BYTES = 33_554_432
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


def _assert_only_database(directory_fd):
    # An empty foundation has no legitimate recovery journal or sidecar.
    if os.listdir(directory_fd) != [DATABASE_NAME]:
        _refuse()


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


def _verify(connection):
    if tuple(connection.execute(_SCHEMA_QUERY)) != _expected_schema():
        _refuse()
    if connection.execute('PRAGMA integrity_check;').fetchall() != [('ok',)]:
        _refuse()
    if connection.execute('PRAGMA foreign_key_check;').fetchone() is not None:
        _refuse()
    page_count = connection.execute('PRAGMA page_count;').fetchone()
    if page_count is None or not 0 < page_count[0] <= PAGE_LIMIT:
        _refuse()
    for table in _TABLES:
        if connection.execute(f'SELECT 1 FROM {table} LIMIT 1;').fetchone() is not None:
            _refuse()


def _run(directory, *, create):
    directory_fd = _directory_fd(directory)
    try:
        if create and os.listdir(directory_fd):
            _refuse()
        if not create:
            _assert_only_database(directory_fd)
        file_fd = _file_fd(directory_fd, create=create)
        try:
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
                _verify(connection)
            finally:
                connection.close()
            _assert_file_identity(directory_fd, file_fd)
            _assert_only_database(directory_fd)
            _assert_directory_identity(directory, directory_fd)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)
    return 'uninitialized'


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
