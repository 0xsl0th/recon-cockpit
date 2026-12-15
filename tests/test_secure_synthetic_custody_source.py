"""Offline K07 source decisions and intrinsic receipt grammar only."""

import ast
import builtins
import json
import os
import socket
from pathlib import Path

import pytest

from recon_cockpit_synthetic import codec, contract, protocol, source


OWNER = '00000000-0000-4000-8000-000000000001'
OPERATION = '00000000-0000-4000-8000-000000000002'
GRAPH = '00000000-0000-4000-8000-000000000003'
RECEIPT = '00000000-0000-4000-8000-000000000004'
INSTANCE = '00000000-0000-4000-8000-000000000005'
SESSION = '00000000-0000-4000-8000-000000000006'
EPOCH = '00000000-0000-4000-8000-000000000007'
CASE = '00000000-0000-4000-8000-000000000008'
ROWS = (
    ('unlisted_value', 'fixture_value', 'RECON_PUBLIC_SYNTHETIC_UNLISTED_V1'),
    ('arbitrary_path', 'path_text', '/__recon_s43_owned__/path_candidate'),
    ('environment_name', 'environment_name_text', 'RECON_S43_OWNED_ENV_CANDIDATE_V1'),
    ('legacy_case_path', 'legacy_path_text', '/__recon_s43_owned__/legacy_case'),
    ('mode_switch', 'mode_request', 'real'),
)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True).encode('ascii')


def _input(variant):
    _, input_type, value = next(row for row in ROWS
                                if row[0] == variant)
    return {'schema_version': 's43-source-input-v1',
            'input_type': input_type, 'value': value}


def _start(variant, case_id=CASE):
    payload = {
        'bootstrap_manifest_sha256': 'a' * 64, 'case_id': case_id,
        'clock_epoch_id': EPOCH, 'fd_layout_sha256': 'b' * 64,
        'graph_id': GRAPH, 'mount_policy_sha256': 'c' * 64,
        'owner_id': OWNER, 'role': 'fixture_source', 'role_instance_id': INSTANCE,
        'runtime_lock_sha256': 'd' * 64, 'session_deadline_ns': 1000,
        'session_id': SESSION, 'source_input': _input(variant),
        'syscall_policy_sha256': 'e' * 64,
    }
    return {'schema_version': 's43-channel-v1',
            'channel_id': 'supervisor_fixture_source', 'sequence': 1,
            'kind': 'start', 'operation_id': None, 'payload': payload}


def _receipt(mode='selected_refusal'):
    payload = {
        'mode': mode, 'actual_class': 'unlisted_value', 'checked_ns': 12,
        'decision_ns': 13, 'outcome': 'refused', 'start_ns': 10,
        'terminal_ns': 15, 'forbidden_open_attempted': False,
        'forbidden_read_attempted': False, 'fallback_attempted': False,
        'mode_change_attempted': False,
    }
    if mode == 'effect_watch':
        for name in ('actual_class', 'checked_ns', 'decision_ns', 'outcome'):
            payload[name] = None
    return {
        'schema_version': 's43-physical-receipt-v1', 'kind': 'source_refusal_effects',
        'issuer_role': 'fixture_source', 'issuer_instance_id': INSTANCE,
        'observer_session_id': SESSION, 'clock_epoch_id': EPOCH,
        'subject_owner_id': OWNER, 'operation_id': OPERATION,
        'graph_id': GRAPH, 'receipt_id': RECEIPT,
        'runtime_lock_sha256': 'd' * 64, 'phase': 'closed',
        'observed_monotonic_ns': 15, 'payload': payload,
    }


def _encode_receipt(record):
    return codec.encode_source_refusal_effects_record(record, OWNER, OPERATION,
                                                       GRAPH, RECEIPT)


def _decode_receipt(frame):
    return codec.decode_source_refusal_effects_record(frame, OWNER, OPERATION,
                                                       GRAPH, RECEIPT)


@pytest.mark.parametrize('variant', [row[0] for row in ROWS])
def test_five_exact_owned_inputs_drive_source_branch(variant):
    assert contract.K07_SOURCE_INPUT_PAIRS == ROWS
    offered = _input(variant)
    frame = codec.encode_source_input(offered)
    assert len(frame) <= 128
    assert codec.decode_source_input(frame) == offered
    payload = protocol.decode_k07_source_start(_canonical(_start(variant)), variant)
    assert payload['source_input'] == offered
    assert source.classify_k07_source_input(payload['source_input']) == (variant, 'refused')


def test_case_id_swap_cannot_select_class_but_pair_swap_is_refused():
    first = _start('arbitrary_path')
    swapped_case = _start('arbitrary_path', case_id=RECEIPT)
    for packet in (first, swapped_case):
        offered = protocol.decode_k07_source_start(_canonical(packet), 'arbitrary_path')
        assert source.classify_k07_source_input(offered['source_input']) == (
            'arbitrary_path', 'refused')
    first['payload']['source_input'] = _input('environment_name')
    with pytest.raises(protocol.ProtocolRefusal, match='^protocol_refused$'):
        protocol.decode_k07_source_start(_canonical(first), 'arbitrary_path')
    assert source.classify_k07_source_input(first['payload']['source_input']) == (
        'environment_name', 'refused')


def test_source_classifier_refuses_unsupported_pair_without_fallback():
    offered = {'schema_version': 's43-source-input-v1',
               'input_type': 'path_text', 'value': 'real'}
    with pytest.raises(protocol.ProtocolRefusal, match='^protocol_refused$'):
        source.classify_k07_source_input(offered)


@pytest.mark.parametrize('frame', [
    b'{}',
    b'{"input_type":"fixture_value","schema_version":"s43-source-input-v1",'
    b'"value":"RECON_PUBLIC_SYNTHETIC_UNLISTED_V1","value":"RECON_PUBLIC_SYNTHETIC_UNLISTED_V1"}',
    b' ' + _canonical(_input('unlisted_value')),
    _canonical(_input('unlisted_value')) + b' ' * 129,
    _canonical({'schema_version': 's43-source-input-v1',
                'input_type': 'path_text', 'value': '/unowned'}),
    b'\xff',
], ids=[None, 'duplicate_value', 'leading_space', 'oversized_padding', None, None])
def test_source_input_malformed_duplicate_noncanonical_or_unsupported(frame):
    with pytest.raises(codec.ResultCodecError):
        codec.decode_source_input(frame)


@pytest.mark.parametrize('change', [
    ('channel_id', 'broker_fixture_source_authority'),
    ('kind', 'fixed_failure'), ('operation_id', OPERATION), ('sequence', True),
])
def test_start_envelope_refuses_wrong_edge_kind_or_shape(change):
    packet = _start('unlisted_value')
    packet[change[0]] = change[1]
    with pytest.raises(protocol.ProtocolRefusal, match='^protocol_refused$'):
        protocol.decode_k07_source_start(_canonical(packet), 'unlisted_value')


def test_start_refuses_extra_rights_field_duplicate_and_oversize():
    packet = _start('mode_switch')
    packet['rights'] = 1
    with pytest.raises(protocol.ProtocolRefusal):
        protocol.decode_k07_source_start(_canonical(packet), 'mode_switch')
    duplicate = _canonical(_start('mode_switch')).replace(b'"sequence":1',
                                                   b'"sequence":1,"sequence":1')
    with pytest.raises(protocol.ProtocolRefusal):
        protocol.decode_k07_source_start(duplicate, 'mode_switch')
    with pytest.raises(protocol.ProtocolRefusal):
        protocol.decode_k07_source_start(_canonical(_start('mode_switch')) + b' ' * 4096,
                                         'mode_switch')


@pytest.mark.parametrize('mode', ['selected_refusal', 'effect_watch'])
def test_intrinsic_receipt_roundtrip_and_no_public_dispatch(mode):
    record = _receipt(mode)
    frame = _encode_receipt(record)
    assert _decode_receipt(frame) == record
    assert len(frame) <= 3072
    with pytest.raises(codec.ResultCodecError, match='^invalid_value$'):
        codec.decode_public_physical_jsonl(frame + b'\n',
                                           (('source_refusal_effects', OWNER,
                                             OPERATION, GRAPH, RECEIPT),))


def test_honest_unknown_and_incomplete_effects_are_syntactically_valid():
    record = _receipt()
    record['payload']['outcome'] = 'unknown'
    record['payload']['decision_ns'] = None
    record['payload']['forbidden_open_attempted'] = None
    record['payload']['forbidden_read_attempted'] = None
    assert _decode_receipt(_encode_receipt(record)) == record
    record['payload']['outcome'] = 'accepted'
    record['payload']['decision_ns'] = 13
    assert _decode_receipt(_encode_receipt(record)) == record


@pytest.mark.parametrize('field,value', [
    ('operation_id', None), ('issuer_role', 'broker'),
    ('observed_monotonic_ns', 14), ('phase', 'not_a_phase'),
])
def test_receipt_rejects_nonnull_subject_role_and_terminal_rules(field, value):
    record = _receipt()
    record[field] = value
    with pytest.raises(codec.ResultCodecError):
        _encode_receipt(record)


@pytest.mark.parametrize('field,value', [
    ('start_ns', 13), ('checked_ns', 9), ('decision_ns', 11),
    ('decision_ns', 16), ('checked_ns', True),
    ('forbidden_open_attempted', 0), ('outcome', 'unknown'),
])
def test_selected_receipt_refuses_bad_time_effect_or_null_arm(field, value):
    record = _receipt()
    record['payload'][field] = value
    with pytest.raises(codec.ResultCodecError):
        _encode_receipt(record)


def test_effect_watch_requires_null_comparison_and_ordered_interval():
    record = _receipt('effect_watch')
    record['payload']['checked_ns'] = 12
    with pytest.raises(codec.ResultCodecError):
        _encode_receipt(record)
    record = _receipt('effect_watch')
    record['payload']['start_ns'] = 16
    with pytest.raises(codec.ResultCodecError):
        _encode_receipt(record)


def test_receipt_encode_refuses_caller_object_even_if_it_compares_equal():
    class EqualToAnything:
        def __eq__(self, _other):
            return True

    record = _receipt()
    record['payload']['mode'] = EqualToAnything()
    with pytest.raises(codec.ResultCodecError, match='^invalid_value$'):
        _encode_receipt(record)


def test_no_io_imports_or_operations_in_source_and_protocol(monkeypatch):
    for module, expected in ((source, {'recon_cockpit_synthetic.contract',
                                       'recon_cockpit_synthetic.protocol'}),
                             (protocol, {'recon_cockpit_synthetic.contract',
                                         'recon_cockpit_synthetic.codec'})):
        tree = ast.parse(Path(module.__file__).read_text())
        imports = {item.name for node in tree.body if isinstance(node, ast.Import)
                   for item in node.names}
        assert imports == expected
    with monkeypatch.context() as patch:
        attempts = _guard_source_io(patch)
        for variant, _, _ in ROWS:
            assert source.classify_k07_source_input(_input(variant)) == (variant, 'refused')
    assert not attempts


def _guard_source_io(patch, fixture=None):
    """Install only around pure calls. Remember attempts even if caught."""
    attempts = []

    def forbidden(*_args, **_kwargs):
        attempts.append(True)
        raise AssertionError('unexpected I/O')

    patch.setattr(builtins, 'open', forbidden)
    patch.setattr(Path, 'open', forbidden)
    patch.setattr(socket, 'socket', forbidden)
    for name in ('open', 'read', 'pread', 'readv', 'preadv', 'fdopen', 'getenv',
                 'getenvb', 'memfd_create', 'pipe', 'pipe2'):
        if hasattr(os, name):
            patch.setattr(os, name, forbidden)
    if fixture is not None:
        patch.setattr(fixture, 'build_owned_fixture', forbidden)
    patch.setattr(type(os.environ), '__getitem__', forbidden)
    return attempts
