"""Codec, result guard and offline G2 checks. No native or acceptance evidence."""

import base64
import hashlib
import json
import sys

import pytest

import recon_cockpit_synthetic.codec as codec
import recon_cockpit_synthetic.guard as guard
import recon_cockpit_synthetic.http as http
import recon_cockpit_synthetic.inspect as inspector
import test_secure_synthetic_public_copy_inspect as copies


SUBJECT = '12345678-1234-4234-9234-123456789abc'
OTHER = '22345678-1234-4234-9234-123456789abc'
# Independent expectations: do not import the production contract tables.
RELATIONS = (
    ('ready', 'recon-owned-status-v1', 'ready', 200),
    ('degraded', 'recon-owned-status-v1', 'degraded', 200),
    ('authentication_refused', None, None, 401),
    ('authorization_refused', None, None, 403),
    ('authority_refused', None, None, None),
    ('tls_refused', None, None, None),
    ('invalid_response', None, None, None),
    ('unsupported_response', None, None, None),
    ('limit_exceeded', None, None, None),
    ('cancelled', None, None, None),
    ('interrupted_unknown', None, None, None),
    ('cleanup_failed', None, None, None),
)
READY_BYTES = (
    b'{"http_status":200,"operation_id":"12345678-1234-4234-9234-123456789abc",'
    b'"outcome":"ready","schema_version":"1",'
    b'"service_identifier":"recon-owned-status-v1","service_status":"ready"}'
)


def _record(row=RELATIONS[0]):
    outcome, identifier, status, http = row
    return dict(schema_version='1', operation_id=SUBJECT, outcome=outcome,
                service_identifier=identifier, service_status=status, http_status=http)


def _wire(record):
    return json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')


def _reject(call, code):
    with pytest.raises(codec.ResultCodecError) as caught:
        call()
    assert str(caught.value) == code
    assert caught.value.args == (code,)
    assert 'RAW_SENTINEL' not in str(caught.value)
    return caught.value


def _reject_record(record, code):
    _reject(lambda: codec.encode_public_result(record, SUBJECT), code)
    _reject(lambda: codec.decode_public_result(_wire(record), SUBJECT), code)


def test_public_result_canonical_examples():
    assert codec.encode_public_result(_record(), SUBJECT) == READY_BYTES
    assert codec.decode_public_result(READY_BYTES, SUBJECT) == _record()
    for row in RELATIONS:
        record = _record(row)
        wire = _wire(record)
        assert codec.encode_public_result(record, SUBJECT) == wire
        first = codec.decode_public_result(wire, SUBJECT)
        second = codec.decode_public_result(wire, SUBJECT)
        assert first == second == record and first is not second
        first['outcome'] = 'mutated'
        assert second == record
    # Insertion order is immaterial to encode, but bytes from decode are exact.
    assert codec.encode_public_result(dict(reversed(list(_record().items()))), SUBJECT) == READY_BYTES


def test_public_result_shape_and_scalar_rejections():
    for value in (None, True, 1, 'RAW_SENTINEL', [], [1]):
        _reject_record(value, 'invalid_shape')
    _reject(lambda: codec.encode_public_result(1.5, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_public_result(b'1.5', SUBJECT), 'invalid_value')
    for field in _record():
        record = _record()
        del record[field]
        _reject_record(record, 'invalid_shape')
        record = _record()
        record['RAW_SENTINEL'] = record.pop(field)
        _reject_record(record, 'invalid_shape')
    _reject_record(dict(_record(), extra='RAW_SENTINEL'), 'invalid_shape')
    oversized = {'X' * 1025: 0}
    _reject(lambda: codec.encode_public_result(oversized, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_public_result(_wire(oversized), SUBJECT), 'invalid_encoding')
    invalid = {
        'schema_version': [None, 1, True, '2', '', [], {}],
        'operation_id': [None, 1, True, '', SUBJECT.upper(), 'not-a-uuid', [], {}],
        'outcome': [None, True, 1, '', 'RAW_SENTINEL', [], {}],
        'service_identifier': [True, 1, '', 'RAW_SENTINEL', [], {}],
        'service_status': [True, 1, '', 'RAW_SENTINEL', [], {}],
        'http_status': [True, False, 200.0, '200', 0, 201, [], {}],
    }
    for field, values in invalid.items():
        for value in values:
            _reject_record(dict(_record(), **{field: value}), 'invalid_value')
    for field in _record():
        _reject(lambda: codec.encode_public_result(dict(_record(), **{field: 'x' * 2048}), SUBJECT),
                'invalid_value')
    for field in _record():
        wire = _wire(_record())
        duplicate = b'{' + json.dumps(field).encode() + b':null,' + wire[1:]
        _reject(lambda: codec.decode_public_result(duplicate, SUBJECT), 'invalid_shape')
    duplicate_escaped = b'{"outcom\\u0065":"ready",' + READY_BYTES[1:]
    _reject(lambda: codec.decode_public_result(duplicate_escaped, SUBJECT), 'invalid_shape')


def test_public_result_relation_rejections():
    # Exhaustive finite combinations of allowed enums/nulls, separately from types.
    for row in RELATIONS:
        for identifier in (None, 'recon-owned-status-v1'):
            for status in (None, 'ready', 'degraded'):
                for http in (None, 200, 401, 403):
                    candidate = (row[0], identifier, status, http)
                    if candidate != row:
                        _reject_record(_record(candidate), 'invalid_result')


def test_public_result_encoding_and_bounds():
    malformed = (
        b'', b' ', b'RAW_SENTINEL', b'{', b'}', b'[]]',
        b'{"outcome":"RAW_SENTINEL', b'{"outcome":"\\q"}',
        b'\xef\xbb\xbf' + READY_BYTES, b'\xff',
        READY_BYTES + b'\n', b' ' + READY_BYTES, READY_BYTES + b'{}',
        READY_BYTES.replace(b':200', b': 200'),
        READY_BYTES.replace(b'"ready"', b'"re\\u0061dy"'),
        json.dumps(_record(), sort_keys=False, separators=(',', ':')).encode(),
    )
    for frame in malformed:
        err = _reject(lambda: codec.decode_public_result(frame, SUBJECT), 'invalid_encoding')
        assert err.__context__ is None
    for number in (b'200.0', b'2e2', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_public_result(READY_BYTES.replace(b'200', number), SUBJECT),
                'invalid_value')
    huge = READY_BYTES.replace(b'200', b'9' * 800)
    assert len(huge) <= 1024
    _reject(lambda: codec.decode_public_result(huge, SUBJECT), 'invalid_value')

    original_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(sys.int_info.str_digits_check_threshold)
        digits = b'9' * 800
        for frame, code in (
            (huge, 'invalid_value'),
            (READY_BYTES.replace(b':200', b':-' + digits), 'invalid_value'),
            (digits, 'invalid_shape'),
            (b'{"other":' + digits + b'}', 'invalid_shape'),
            (b'{"n":' + digits + b',"n":0}', 'invalid_shape'),
            (b'{"n":' + digits + b',}', 'invalid_encoding'),
            (READY_BYTES.replace(b':200', b':0200'), 'invalid_encoding'),
            (READY_BYTES.replace(b':200', b':-0'), 'invalid_value'),
            (READY_BYTES.replace(b':200', b':200.0'), 'invalid_value'),
        ):
            error = _reject(lambda: codec.decode_public_result(frame, SUBJECT), code)
            assert error.__cause__ is None and error.__context__ is None

        record = _custody('socket_custody')
        record['observed_monotonic_ns'] = 9223372036854775807
        record['payload']['network_namespace_inode'] = 18446744073709551615
        _custody_accept(record)
        assert sys.get_int_max_str_digits() == sys.int_info.str_digits_check_threshold
    finally:
        sys.set_int_max_str_digits(original_limit)
    for frame in (bytearray(READY_BYTES), memoryview(READY_BYTES), READY_BYTES.decode(), None):
        _reject(lambda: codec.decode_public_result(frame, SUBJECT), 'invalid_shape')
    original_loads = json.loads
    calls = []

    def observed_loads(*args, **kwargs):
        calls.append(1)
        return original_loads(*args, **kwargs)

    json.loads = observed_loads
    try:
        for frame in (b'x' * 1025, b'[' * 13 + b']' * 13,
                      b'{"x":' + b'[' * 12 + b'0' + b']' * 12 + b'}'):
            _reject(lambda: codec.decode_public_result(frame, SUBJECT), 'invalid_encoding')
            assert not calls
        # At the depth/byte boundaries the parser may run; shape still fails.
        _reject(lambda: codec.decode_public_result(b'[' * 12 + b'0' + b']' * 12, SUBJECT),
                'invalid_shape')
        assert len(calls) == 1
        _reject(lambda: codec.decode_public_result(b' ' * 1024, SUBJECT), 'invalid_encoding')
        assert len(calls) == 2
        for value in ('[' * 40, '\\"' + '[' * 40, '\\\\' + ']' * 40):
            frame = _wire(dict(_record(), outcome=value))
            _reject(lambda: codec.decode_public_result(frame, SUBJECT), 'invalid_value')
        assert len(calls) == 5
    finally:
        json.loads = original_loads


def test_public_result_subject_binding():
    _reject(lambda: codec.decode_public_result(READY_BYTES, OTHER), 'wrong_subject')
    _reject(lambda: codec.encode_public_result(_record(), OTHER), 'wrong_subject')
    _reject(lambda: codec.decode_public_result(READY_BYTES + b' ', OTHER), 'invalid_encoding')
    invalid_subjects = ('', 'x' * 2048, SUBJECT.upper(), SUBJECT.replace('-4234-', '-1234-'),
                        SUBJECT.replace('-9234-', '-7234-'), '{' + SUBJECT + '}', SUBJECT + '\n')
    for value in invalid_subjects:
        _reject(lambda: codec.decode_public_result(READY_BYTES, value), 'invalid_value')
        _reject(lambda: codec.encode_public_result(_record(), value), 'invalid_value')
        if len(value) < 100:
            _reject_record(dict(_record(), operation_id=value), 'invalid_value')
    for value in (None, True, 1, [], {}):
        _reject(lambda: codec.decode_public_result(READY_BYTES, value), 'invalid_shape')
        _reject(lambda: codec.encode_public_result(_record(), value), 'invalid_shape')


def test_public_result_type_hooks():
    def forbidden(*args, **kwargs):
        raise AssertionError('Untrusted object hook executed')

    class HostileString(str):
        __len__ = __eq__ = __str__ = forbidden
        __hash__ = str.__hash__

    class HostileInt(int):
        __eq__ = __str__ = forbidden

    class HostileDict(dict):
        __len__ = __iter__ = __getitem__ = forbidden

    class HostileBytes(bytes):
        __len__ = isascii = decode = forbidden

    class HostileObject:
        __eq__ = __str__ = __repr__ = forbidden

    for obj in (HostileDict(_record()), HostileObject()):
        _reject(lambda: codec.encode_public_result(obj, SUBJECT), 'invalid_shape')
    for field in _record():
        for obj in (HostileString('ready'), HostileInt(200), HostileObject()):
            _reject(lambda: codec.encode_public_result(dict(_record(), **{field: obj}), SUBJECT),
                    'invalid_value')
    for obj in (HostileString(SUBJECT), HostileObject()):
        _reject(lambda: codec.encode_public_result(_record(), obj), 'invalid_shape')
        _reject(lambda: codec.decode_public_result(READY_BYTES, obj), 'invalid_shape')
    _reject(lambda: codec.decode_public_result(HostileBytes(READY_BYTES), SUBJECT), 'invalid_shape')
    record = _record()
    value = record.pop('outcome')
    record[HostileString('outcome')] = value
    _reject(lambda: codec.encode_public_result(record, SUBJECT), 'invalid_shape')


def _roe():
    return {
        'active_operation_limit': 1, 'allowed_fixture_ids': ['allowed'],
        'budgets': {'actions': 64, 'connections': 64, 'inbound_tls_bytes': 1048576,
                    'outbound_tls_bytes': 524288, 'runtime_ms': 320000},
        'engagement_id': SUBJECT, 'excluded_operations': [],
        'expires_utc': '2026-11-19T00:00:00.000000Z',
        'included_operations': ['synthetic-service-status-v1'],
        'not_before_utc': '2026-11-18T00:00:00.000000Z',
        'operation_profile_sha256': 'b0e32be82eb77085db8fed7a165cab5c13ca2219247958f69dfe0ed8fc47d5e2',
        'previous_revision_sha256': None, 'revision': 1,
        'runtime_lock_sha256': 'b' * 64, 'schema_version': 's43-roe-v1',
        'trust_sha256': 'c' * 64,
    }


def _roe_roundtrip(record):
    expected = _wire(record)
    assert codec.encode_public_roe(record, SUBJECT) == expected
    assert codec.decode_public_roe(expected, SUBJECT) == record


def _roe_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_public_roe(record, SUBJECT), code)
    _reject(lambda: codec.decode_public_roe(_wire(record), SUBJECT), decode_code or code)


def test_public_roe_canonical_examples():
    literal = (
        b'{"active_operation_limit":1,"allowed_fixture_ids":["allowed"],'
        b'"budgets":{"actions":64,"connections":64,"inbound_tls_bytes":1048576,'
        b'"outbound_tls_bytes":524288,"runtime_ms":320000},'
        b'"engagement_id":"12345678-1234-4234-9234-123456789abc",'
        b'"excluded_operations":[],"expires_utc":"2026-11-19T00:00:00.000000Z",'
        b'"included_operations":["synthetic-service-status-v1"],'
        b'"not_before_utc":"2026-11-18T00:00:00.000000Z",'
        b'"operation_profile_sha256":"b0e32be82eb77085db8fed7a165cab5c13ca2219247958f69dfe0ed8fc47d5e2",'
        b'"previous_revision_sha256":null,"revision":1,"runtime_lock_sha256":"'
        + b'b' * 64 + b'","schema_version":"s43-roe-v1","trust_sha256":"'
        + b'c' * 64 + b'"}'
    )
    assert codec.encode_public_roe(_roe(), SUBJECT) == literal
    assert codec.decode_public_roe(literal, SUBJECT) == _roe()
    first = codec.decode_public_roe(literal, SUBJECT)
    second = codec.decode_public_roe(literal, SUBJECT)
    first['budgets']['actions'] = 0
    first['allowed_fixture_ids'].clear()
    first['included_operations'].clear()
    first['excluded_operations'].append('synthetic-service-status-v1')
    assert second == _roe()
    for fixtures in ([], ['allowed'], ['invalid'], ['restricted'], ['allowed', 'invalid'],
                     ['allowed', 'restricted'], ['invalid', 'restricted'],
                     ['allowed', 'invalid', 'restricted']):
        for excluded in ([], ['synthetic-service-status-v1']):
            record = _roe()
            record['allowed_fixture_ids'] = fixtures
            record['excluded_operations'] = excluded
            record['budgets'] = {key: 0 for key in record['budgets']}
            _roe_roundtrip(record)  # Empty/excluded/unfunded policies are still valid records.
    record = _roe()
    record.update(revision=2147483647, previous_revision_sha256='d' * 64,
                  not_before_utc='0001-01-01T00:00:00.000000Z',
                  expires_utc='9999-12-31T23:59:59.999999Z')
    _roe_roundtrip(record)


def test_public_roe_shape_and_type_rejections():
    for value in (None, True, 1, [], 'RAW_SENTINEL'):
        _roe_reject(value, 'invalid_shape')
    for field in _roe():
        value = _roe()
        del value[field]
        _roe_reject(value, 'invalid_shape')
        value['RAW_SENTINEL'] = None
        _roe_reject(value, 'invalid_shape')
    _roe_reject(dict(_roe(), extra='RAW_SENTINEL'), 'invalid_shape')
    for field in ('schema_version', 'engagement_id', 'operation_profile_sha256',
                  'runtime_lock_sha256', 'trust_sha256', 'not_before_utc', 'expires_utc'):
        for value in (None, True, 1, '', [], {}, 'RAW_SENTINEL'):
            _roe_reject(dict(_roe(), **{field: value}), 'invalid_value')
    for field in ('revision', 'active_operation_limit'):
        for value in (None, True, False, 1.0, '1', [], {}):
            _roe_reject(dict(_roe(), **{field: value}), 'invalid_value')
    for field in ('allowed_fixture_ids', 'included_operations', 'excluded_operations'):
        for value in (None, 'allowed', 1, True, {}, [1], [True], ['RAW_SENTINEL']):
            _roe_reject(dict(_roe(), **{field: value}), 'invalid_value')
    for value in (None, True, 1, [], {}, dict(_roe()['budgets'], extra=1)):
        _roe_reject(dict(_roe(), budgets=value), 'invalid_shape')
    for field in _roe()['budgets']:
        record = _roe()
        record['budgets']['RAW_SENTINEL'] = record['budgets'].pop(field)
        _roe_reject(record, 'invalid_shape')
    # Reject hostile subclasses before any user-defined hooks, also when nested.
    def forbidden(*args, **kwargs):
        raise AssertionError('Untrusted ROE hook executed')

    class HostileDict(dict):
        __len__ = __iter__ = __getitem__ = forbidden

    class HostileList(list):
        __len__ = __iter__ = __eq__ = forbidden

    class HostileString(str):
        __len__ = __eq__ = __str__ = forbidden
        __hash__ = str.__hash__

    class HostileInt(int):
        __eq__ = __lt__ = __le__ = forbidden

    _reject(lambda: codec.encode_public_roe(HostileDict(_roe()), SUBJECT), 'invalid_shape')
    _reject(lambda: codec.encode_public_roe(dict(_roe(), budgets=HostileDict()), SUBJECT), 'invalid_shape')
    for field in ('included_operations', 'excluded_operations', 'allowed_fixture_ids'):
        _reject(lambda: codec.encode_public_roe(dict(_roe(), **{field: HostileList()}), SUBJECT), 'invalid_value')
        _reject(lambda: codec.encode_public_roe(dict(_roe(), **{field: [HostileString('allowed')]}), SUBJECT), 'invalid_value')
    for field in ('schema_version', 'engagement_id', 'previous_revision_sha256'):
        _reject(lambda: codec.encode_public_roe(dict(_roe(), **{field: HostileString('x')}), SUBJECT), 'invalid_value')
    record = _roe()
    record['budgets']['actions'] = HostileInt(1)
    _reject(lambda: codec.encode_public_roe(record, SUBJECT), 'invalid_value')
    record = _roe()
    value = record.pop('revision')
    record[HostileString('revision')] = value
    _reject(lambda: codec.encode_public_roe(record, SUBJECT), 'invalid_shape')


def test_public_roe_bounds_and_fixture_order():
    for field, maximum in (('actions', 64), ('connections', 64), ('inbound_tls_bytes', 1048576),
                           ('outbound_tls_bytes', 524288), ('runtime_ms', 320000)):
        for value in (0, maximum):
            record = _roe()
            record['budgets'][field] = value
            _roe_roundtrip(record)
        for value in (-1, maximum + 1, True, float(maximum), str(maximum)):
            record = _roe()
            record['budgets'][field] = value
            _roe_reject(record, 'invalid_value')
    for value in (0, -1, 2147483648):
        _roe_reject(dict(_roe(), revision=value), 'invalid_value')
    for value in (0, 2, -1):
        _roe_reject(dict(_roe(), active_operation_limit=value), 'invalid_value')
    for fixtures in (['allowed', 'allowed'], ['invalid', 'allowed'], ['restricted', 'invalid'],
                     ['allowed', 'restricted', 'invalid']):
        _roe_reject(dict(_roe(), allowed_fixture_ids=fixtures), 'invalid_result')
    _roe_reject(dict(_roe(), allowed_fixture_ids=['allowed'] * 4), 'invalid_value')
    _roe_reject(dict(_roe(), included_operations=[]), 'invalid_value')
    for field in ('included_operations', 'excluded_operations'):
        _roe_reject(dict(_roe(), **{field: ['synthetic-service-status-v1'] * 2}), 'invalid_value')
    for field in ('trust_sha256', 'runtime_lock_sha256', 'operation_profile_sha256'):
        for value in ('a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 63 + '\n'):
            _roe_reject(dict(_roe(), **{field: value}), 'invalid_value')
    _roe_reject(dict(_roe(), operation_profile_sha256='a' * 64), 'invalid_value')
    for field in ('engagement_id', 'runtime_lock_sha256', 'not_before_utc'):
        _reject(lambda: codec.encode_public_roe(dict(_roe(), **{field: 'x' * 4097}), SUBJECT), 'invalid_value')
    _reject(lambda: codec.encode_public_roe(dict(_roe(), allowed_fixture_ids=['allowed'] * 4097), SUBJECT), 'invalid_value')


def test_public_roe_calendar_and_revision_relations():
    invalid_dates = (
        '0000-01-01T00:00:00.000000Z', '1900-02-29T00:00:00.000000Z',
        '2100-02-29T00:00:00.000000Z', '2025-02-29T00:00:00.000000Z',
        '2026-04-31T00:00:00.000000Z', '2026-00-01T00:00:00.000000Z',
        '2026-13-01T00:00:00.000000Z', '2026-01-00T00:00:00.000000Z',
        '2026-01-01T24:00:00.000000Z', '2026-01-01T00:60:00.000000Z',
        '2026-01-01T00:00:60.000000Z', '2026-01-01T00:00:00.00000Z',
        '2026-01-01T00:00:00.0000000Z', '2026-01-01T00:00:00.000000+00:00',
        '2026-1-01T00:00:00.000000Z', '2026-01-01 00:00:00.000000Z',
        '2026-01-01T00:00:00.000000z', '10000-01-01T00:00:00.000000Z',
    )
    for field in ('not_before_utc', 'expires_utc'):
        for value in invalid_dates:
            record = dict(_roe(), **{field: value})
            err = _reject(lambda: codec.encode_public_roe(record, SUBJECT), 'invalid_value')
            assert err.__context__ is None
            _reject(lambda: codec.decode_public_roe(_wire(record), SUBJECT), 'invalid_value')
    for start in ('2000-02-29T00:00:00.000000Z', '2024-02-29T00:00:00.000000Z'):
        _roe_roundtrip(dict(_roe(), not_before_utc=start))
    record = _roe()
    _roe_reject(dict(record, expires_utc=record['not_before_utc']), 'invalid_result')
    _roe_reject(dict(record, not_before_utc=record['expires_utc'], expires_utc=record['not_before_utc']), 'invalid_result')
    _roe_roundtrip(dict(record, expires_utc='2026-11-18T00:00:00.000001Z'))
    _roe_reject(dict(record, previous_revision_sha256='a' * 64), 'invalid_result')
    _roe_reject(dict(record, revision=2), 'invalid_result')
    _roe_roundtrip(dict(record, revision=2, previous_revision_sha256='a' * 64))
    for value in (True, 1, [], {}, '', 'a' * 63, 'A' * 64):
        _roe_reject(dict(record, revision=2, previous_revision_sha256=value), 'invalid_value')


def test_public_roe_encoding_and_depth():
    wire = _wire(_roe())
    for frame in (wire + b'\n', b' ' + wire, wire + b'{}', wire.replace(b':1,', b': 1,'),
                  wire.replace(b's43-roe-v1', b's43-roe-v\\u0031'), b'\xef\xbb\xbf' + wire,
                  b'\xff', b'{"RAW_SENTINEL":', b'{"x":"\\q"}'):
        err = _reject(lambda: codec.decode_public_roe(frame, SUBJECT), 'invalid_encoding')
        assert err.__context__ is None
    for field in _roe():
        duplicate = b'{' + json.dumps(field).encode() + b':null,' + wire[1:]
        _reject(lambda: codec.decode_public_roe(duplicate, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_public_roe(wire.replace(b'"actions":64', b'"actions":64,"actions":64'), SUBJECT), 'invalid_shape')
    for number in (b'1.0', b'1e0', b'NaN', b'Infinity'):
        _reject(lambda: codec.decode_public_roe(wire.replace(b'"revision":1', b'"revision":' + number), SUBJECT), 'invalid_value')
    for frame in (None, bytearray(wire), memoryview(wire), wire.decode()):
        _reject(lambda: codec.decode_public_roe(frame, SUBJECT), 'invalid_shape')
    original_loads = json.loads
    calls = []

    def observed_loads(*args, **kwargs):
        calls.append(1)
        return original_loads(*args, **kwargs)

    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'[[[]]]', b'{"x":{"y":{}}}'):
            _reject(lambda: codec.decode_public_roe(frame, SUBJECT), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_public_roe(b' ' * 4096, SUBJECT), 'invalid_encoding')
        assert len(calls) == 1
        for value in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _reject(lambda: codec.decode_public_roe(_wire(dict(_roe(), schema_version=value)), SUBJECT), 'invalid_value')
        assert len(calls) == 4
        assert codec.decode_public_roe(wire, SUBJECT) == _roe()
    finally:
        json.loads = original_loads


def test_public_roe_subject_binding():
    wire = _wire(_roe())
    _reject(lambda: codec.decode_public_roe(wire, OTHER), 'wrong_subject')
    _reject(lambda: codec.encode_public_roe(_roe(), OTHER), 'wrong_subject')
    _reject(lambda: codec.decode_public_roe(wire + b' ', OTHER), 'invalid_encoding')
    for value in ('', SUBJECT.upper(), SUBJECT.replace('-4234-', '-1234-'),
                  SUBJECT.replace('-9234-', '-7234-'), SUBJECT + '\n'):
        _reject(lambda: codec.decode_public_roe(wire, value), 'invalid_value')
        _reject(lambda: codec.encode_public_roe(_roe(), value), 'invalid_value')
        _roe_reject(dict(_roe(), engagement_id=value), 'invalid_value')
    for value in (None, True, 1, [], {}):
        _reject(lambda: codec.decode_public_roe(wire, value), 'invalid_shape')
        _reject(lambda: codec.encode_public_roe(_roe(), value), 'invalid_shape')


LEASE_ID = '32345678-1234-4234-9234-123456789abc'
LEASE_UUID_KEYS = (
    'approval_id', 'broker_id', 'clock_epoch_id', 'credential_reference',
    'engagement_id', 'lease_id', 'operation_id', 'reviewer_id', 'session_id', 'store_owner_id',
)
LEASE_LINK_KEYS = ('closure_event_id', 'completion_event_id', 'release_event_id', 'reservation_id')
LEASE_HASH_KEYS = ('action_sha256', 'operation_profile_sha256', 'request_template_sha256',
                   'roe_sha256', 'runtime_lock_sha256', 'trust_sha256')
LEASE_TIME_KEYS = ('operation_started_ns', 'work_deadline_ns', 'cleanup_deadline_ns')
LEASE_STATES = (
    ('prepared', None, False), ('reserved', None, False), ('released', None, True),
    ('closed', 'unadmitted', False), ('closed', 'unreleased', False),
    ('closed', 'completed', False), ('closed', 'completed', True),
    ('closed', 'interrupted_unknown', False), ('closed', 'interrupted_unknown', True),
)


def _lease(state='prepared', kind=None, released=False):
    record = {
        'action_sha256': 'a' * 64,
        'approval_id': SUBJECT, 'broker_id': SUBJECT, 'cancel_requested': False,
        'cleanup_deadline_ns': None, 'clock_epoch_id': SUBJECT, 'close_kind': kind,
        'closure_event_id': None, 'completion_event_id': None,
        'credential_reference': SUBJECT, 'engagement_id': SUBJECT,
        'expires_utc': '2024-02-29T23:59:59.123456Z', 'fixture_id': 'allowed',
        'generation': 0, 'lease_id': LEASE_ID, 'operation_id': OTHER,
        'operation_profile_sha256': 'b0e32be82eb77085db8fed7a165cab5c13ca2219247958f69dfe0ed8fc47d5e2',
        'operation_started_ns': None, 'prepared_utc': '2024-02-29T23:59:29.123456Z',
        'release_event_id': None, 'request_template_sha256': 'b' * 64,
        'reservation_id': None, 'review_view': 'terminal', 'reviewer_id': SUBJECT,
        'revision': 1, 'roe_sha256': 'c' * 64, 'runtime_lock_sha256': 'd' * 64,
        'schema_version': 's43-lease-v1', 'session_id': SUBJECT, 'state': state,
        'store_owner_id': SUBJECT, 'trust_sha256': 'e' * 64, 'work_deadline_ns': None,
    }
    if state in ('reserved', 'released') or (state == 'closed' and kind != 'unadmitted'):
        record.update(reservation_id=SUBJECT, operation_started_ns=0,
                      work_deadline_ns=4000000000, cleanup_deadline_ns=5000000000)
    if state == 'released' or released:
        record['release_event_id'] = SUBJECT
    if state == 'closed':
        record['closure_event_id'] = SUBJECT
        if kind == 'completed':
            record['completion_event_id'] = SUBJECT
    return record


def _lease_accept(record):
    wire = _wire(record)
    assert codec.encode_public_lease(record, SUBJECT, OTHER, LEASE_ID) == wire
    decoded = codec.decode_public_lease(wire, SUBJECT, OTHER, LEASE_ID)
    assert decoded == record and type(decoded) is dict and decoded is not record
    return decoded


def _lease_reject(record, code):
    _reject(lambda: codec.encode_public_lease(record, SUBJECT, OTHER, LEASE_ID), code)
    return _reject(lambda: codec.decode_public_lease(_wire(record), SUBJECT, OTHER, LEASE_ID), code)


def test_public_operation_profile_matches_inventory(pytestconfig):
    inventory = pytestconfig.rootpath / 'docs/stage4-synthetic-custody-gates.json'
    operation = json.loads(inventory.read_bytes())['operation']
    digest = hashlib.sha256(_wire(operation)).hexdigest()
    roe, lease = _roe(), _lease()
    assert digest == roe['operation_profile_sha256'] == lease['operation_profile_sha256']
    _roe_roundtrip(roe)
    _lease_accept(lease)

    # Only the digest reaches these codecs. Actual endpoint checks require the runtime.
    for field, value in (
        ('numeric_address', '127.0.0.2'),
        ('port', 9444),
        ('host', 'other.owned.invalid:9443'),
        ('sni', 'other.owned.invalid'),
    ):
        assert operation[field] != value
        changed = hashlib.sha256(_wire({**operation, field: value})).hexdigest()
        assert changed != digest
        _roe_reject(dict(roe, operation_profile_sha256=changed), 'invalid_value')
        _lease_reject(dict(lease, operation_profile_sha256=changed), 'invalid_value')


def test_public_lease_canonical_examples():
    for state, kind, released in LEASE_STATES:
        for cancel in (False, True):
            for fixture in ('allowed', 'invalid', 'restricted'):
                for view in ('terminal', 'graphical'):
                    record = dict(_lease(state, kind, released), cancel_requested=cancel,
                                  fixture_id=fixture, review_view=view)
                    decoded = _lease_accept(record)
                    decoded['revision'] = 99
                    assert record['revision'] == 1
                    assert _lease_accept(record)['revision'] == 1
    # Identical syntactic IDs in unrelated reference fields are not a new ban.
    assert _lease_accept(_lease())['approval_id'] == SUBJECT


def test_public_lease_shape_and_type_rejections():
    for value in (None, True, 1, 'RAW_SENTINEL', [], {}):
        _lease_reject(value, 'invalid_shape')
    record = _lease()
    for key in record:
        missing = dict(record)
        del missing[key]
        _lease_reject(missing, 'invalid_shape')
        wrong = (0, 1, 'false', None) if key == 'cancel_requested' else (True, 1.0)
        for bad in wrong:
            _lease_reject(dict(record, **{key: bad}), 'invalid_value')
        if key not in LEASE_LINK_KEYS + LEASE_TIME_KEYS + ('close_kind',):
            _lease_reject(dict(record, **{key: None}), 'invalid_value')
        for bad in ([], {}, object()):
            _reject(lambda: codec.encode_public_lease(dict(record, **{key: bad}), SUBJECT, OTHER, LEASE_ID), 'invalid_value')
    _lease_reject(dict(record, extra='RAW_SENTINEL'), 'invalid_shape')
    renamed = dict(record)
    renamed['RAW_SENTINEL'] = renamed.pop('revision')
    _lease_reject(renamed, 'invalid_shape')
    for key in (1, 'x' * 10000):
        bad = dict(record)
        del bad['revision']
        bad[key] = 1
        _reject(lambda: codec.encode_public_lease(bad, SUBJECT, OTHER, LEASE_ID), 'invalid_shape')

    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')

    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')

    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')

    _reject(lambda: codec.encode_public_lease(DictHook(record), SUBJECT, OTHER, LEASE_ID), 'invalid_shape')
    for key in record:
        bad = IntHook(1) if key in LEASE_TIME_KEYS + ('revision', 'generation') else StringHook('x')
        _reject(lambda: codec.encode_public_lease(dict(record, **{key: bad}), SUBJECT, OTHER, LEASE_ID), 'invalid_value')
    keys = dict(record)
    keys[StringHook('revision')] = keys.pop('revision')
    _reject(lambda: codec.encode_public_lease(keys, SUBJECT, OTHER, LEASE_ID), 'invalid_shape')


def test_public_lease_scalar_bounds():
    for key, minimum in (('revision', 1), ('generation', 0)):
        for good in (minimum, 2147483647):
            _lease_accept(dict(_lease(), **{key: good}))
        for bad in (minimum - 1, 2147483648, 10 ** 200, '1', True, 1.0):
            _lease_reject(dict(_lease(), **{key: bad}), 'invalid_value')
    for key in LEASE_TIME_KEYS:
        for bad in (-1, 9223372036854775808, 10 ** 200, '1', True, 1.0):
            _lease_reject(dict(_lease('reserved'), **{key: bad}), 'invalid_value')
    for key in LEASE_UUID_KEYS + LEASE_LINK_KEYS:
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT[:-1],
                    SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-')):
            _lease_reject(dict(_lease('closed', 'completed', True), **{key: bad}), 'invalid_value')
    for key in LEASE_HASH_KEYS:
        for bad in ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 64 + '\n'):
            _lease_reject(dict(_lease(), **{key: bad}), 'invalid_value')
    _lease_reject(dict(_lease(), operation_profile_sha256='a' * 64), 'invalid_value')
    for key in ('schema_version', 'fixture_id', 'review_view', 'state', 'close_kind'):
        for bad in ('RAW_SENTINEL', 'x' * 65, '', 'prepared\n'):
            _lease_reject(dict(_lease(), **{key: bad}), 'invalid_value')


def test_public_lease_calendar_and_deadlines():
    for start, end in (
        ('0001-01-01T00:00:00.000000Z', '0001-01-01T00:00:00.000001Z'),
        ('2000-02-28T23:59:59.999999Z', '2000-02-29T00:00:00.000000Z'),
        ('2024-12-31T23:59:45.000000Z', '2025-01-01T00:00:15.000000Z'),
        ('9999-12-31T23:59:29.999999Z', '9999-12-31T23:59:59.999999Z'),
    ):
        _lease_accept(dict(_lease(), prepared_utc=start, expires_utc=end))
    invalid = ('0000-01-01T00:00:00.000000Z', '10000-01-01T00:00:00.000000Z',
               '1900-02-29T00:00:00.000000Z', '2100-02-29T00:00:00.000000Z',
               '2023-02-29T00:00:00.000000Z', '2024-04-31T00:00:00.000000Z',
               '2024-00-01T00:00:00.000000Z', '2024-13-01T00:00:00.000000Z',
               '2024-01-00T00:00:00.000000Z', '2024-01-01T24:00:00.000000Z',
               '2024-01-01T00:60:00.000000Z', '2024-01-01T00:00:60.000000Z',
               '2024-01-01T00:00:00.00000Z', '2024-01-01T00:00:00.0000000Z',
               '2024-01-01T00:00:00.000000+00:00', '2024-01-01T00:00:00.000000Z\n')
    for key in ('prepared_utc', 'expires_utc'):
        for bad in invalid:
            error = _lease_reject(dict(_lease(), **{key: bad}), 'invalid_value')
            assert error.__context__ is None
    for end in ('2024-02-29T23:59:29.123456Z', '2024-02-29T23:59:29.123455Z',
                '2024-02-29T23:59:59.123457Z', '2025-02-28T23:59:59.123456Z'):
        _lease_reject(dict(_lease(), expires_utc=end), 'invalid_result')
    for start, work, cleanup in (
        (0, 4000000000, 5000000000), (0, 1, 1000000001),
        (7, 2000000007, 3000000007),
        (9223372031854775807, 9223372035854775807, 9223372036854775807),
        (9223372035854775806, 9223372035854775807, 9223372036854775807),
    ):
        _lease_accept(dict(_lease('reserved'), operation_started_ns=start,
                           work_deadline_ns=work, cleanup_deadline_ns=cleanup))
    for start, work, cleanup in (
        (0, 0, 1000000000), (0, 1, 1000000000), (0, 5000000000, 5000000000),
        (0, 4000000001, 5000000001), (0, 3999999999, 5000000000),
        (0, 1, 5000000000), (5, 4, 3), (1, 2, 2),
    ):
        _lease_reject(dict(_lease('reserved'), operation_started_ns=start,
                           work_deadline_ns=work, cleanup_deadline_ns=cleanup), 'invalid_result')


def test_public_lease_state_relations():
    # Independent state truth table: nullable links, times and terminal kind.
    for state, kind, released in LEASE_STATES:
        record = _lease(state, kind, released)
        _lease_accept(record)
        for key in LEASE_LINK_KEYS + LEASE_TIME_KEYS + ('close_kind',):
            # Release is optional in completed/unknown snapshots; all other
            # null/non-null flips violate a required presence/absence relation.
            if state == 'closed' and kind in ('completed', 'interrupted_unknown') and key == 'release_event_id':
                _lease_accept(dict(record, release_event_id=None if released else SUBJECT))
                continue
            value = None if record[key] is not None else (
                'completed' if key == 'close_kind' else (1 if key in LEASE_TIME_KEYS else SUBJECT))
            _lease_reject(dict(record, **{key: value}), 'invalid_result')
        _lease_accept(dict(record, cancel_requested=True))
    for state in ('prepared', 'reserved', 'released'):
        for kind in ('unadmitted', 'unreleased', 'completed', 'interrupted_unknown'):
            _lease_reject(dict(_lease(state), close_kind=kind), 'invalid_result')
    for mask in range(1, 8):
        record = _lease('reserved')
        for index, key in enumerate(LEASE_TIME_KEYS):
            if mask & (1 << index):
                record[key] = None
        _lease_reject(record, 'invalid_result')


def test_public_lease_encoding_and_depth():
    wire = _wire(_lease())
    unsorted = json.dumps(dict(reversed(tuple(_lease().items()))), separators=(',', ':')).encode('ascii')
    for frame in (unsorted, wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"s43-lease-v1"', b'"\\u007343-lease-v1"'),
                  wire.replace(b'"revision":1', b'"revision":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\x80', b'', b'{}x', b'{',
                  b'x' * 4097, b'{"x":{}}', b'[[0]]'):
        # -0 is outside revision bounds and fails scalar validation first.
        code = 'invalid_value' if b'"revision":-0' in frame else 'invalid_encoding'
        error = _reject(lambda: codec.decode_public_lease(frame, SUBJECT, OTHER, LEASE_ID), code)
        assert error.__context__ is None
    _reject(lambda: codec.decode_public_lease(b'{"revision":1,' + wire[1:], SUBJECT, OTHER, LEASE_ID), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        frame = wire.replace(b'"revision":1', b'"revision":' + scalar)
        _reject(lambda: codec.decode_public_lease(frame, SUBJECT, OTHER, LEASE_ID), 'invalid_value')
    _reject(lambda: codec.decode_public_lease(wire.replace(b'"generation":0', b'"generation":-0'), SUBJECT, OTHER, LEASE_ID), 'invalid_encoding')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None):
        _reject(lambda: codec.decode_public_lease(frame, SUBJECT, OTHER, LEASE_ID), 'invalid_shape')
    calls = []
    original_loads = json.loads

    def observed_loads(*args, **kwargs):
        calls.append(1)
        return original_loads(*args, **kwargs)

    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"x":{}}', b'[[0]]'):
            _reject(lambda: codec.decode_public_lease(frame, SUBJECT, OTHER, LEASE_ID), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_public_lease(b' ' * 4096, SUBJECT, OTHER, LEASE_ID), 'invalid_encoding')
        assert len(calls) == 1
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _lease_reject(dict(_lease(), schema_version=text), 'invalid_value')
        assert len(calls) == 4
    finally:
        json.loads = original_loads


def test_public_lease_subject_binding():
    record = _lease()
    wire = _wire(record)
    for index, key in enumerate(('engagement_id', 'operation_id', 'lease_id')):
        args = [SUBJECT, OTHER, LEASE_ID]
        args[index] = '42345678-1234-4234-9234-123456789abc'
        _reject(lambda: codec.decode_public_lease(wire, *args), 'wrong_subject')
        _reject(lambda: codec.encode_public_lease(record, *args), 'wrong_subject')
        _reject(lambda: codec.decode_public_lease(wire + b' ', *args), 'invalid_encoding')
        _lease_reject(dict(record, **{key: args[index]}), 'wrong_subject')
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), None, True, 1, [], {}):
            args[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            _reject(lambda: codec.decode_public_lease(wire, *args), code)
            _reject(lambda: codec.encode_public_lease(record, *args), code)


EVENT_ID = '42345678-1234-4234-9234-123456789abc'
EVENT_ENVELOPE_KEYS = (
    'actor_owner_id', 'actor_session_id', 'details', 'engagement_id', 'event_id',
    'generation', 'kind', 'lease_id', 'operation_id', 'previous_event_sha256',
    'recorded_utc', 'revision', 'schema_version', 'sequence', 'transaction_id',
)
EVENT_DETAIL_TYPES = {
    'allowance_reserved': (('cleanup_deadline_ns', 'integer'), ('operation_started_ns', 'integer'),
                           ('reservation_id', 'uuid'), ('reserved', 'vector'),
                           ('usage_after', 'totals'), ('work_deadline_ns', 'integer')),
    'cancellation_requested': (('reason', 'enum'),),
    'credential_released': (('reservation_id', 'uuid'), ('tls_observation_id', 'uuid')),
    'engagement_revoked': (('previous_generation', 'integer'),),
    'exchange_observed': (('phase', 'enum'), ('progress_observation_id', 'uuid'), ('release_event_id', 'uuid')),
    'lease_closed': (('cleanup_observation_id', 'uuid'), ('close_kind', 'enum'), ('completion_event_id', 'uuid?')),
    'lease_prepared': (('lease_binding_sha256', 'hash'),),
    'owner_recovered': (('cleanup_observation_id', 'uuid'), ('previous_owner_id', 'uuid')),
    'result_observed': (('result', 'result'),),
    'result_recorded': (('observation_event_id', 'uuid'), ('result_sha256', 'hash')),
    'roe_adopted': (('previous_revision_sha256', 'hash?'), ('roe_sha256', 'hash')),
}


def _event(kind='lease_prepared'):
    bodies = {
        'allowance_reserved': {
            'cleanup_deadline_ns': 5000000000, 'operation_started_ns': 0,
            'reservation_id': SUBJECT,
            'reserved': {'actions': 1, 'connections': 1, 'inbound_tls_bytes': 16384,
                         'outbound_tls_bytes': 8192, 'runtime_ms': 5000},
            'usage_after': {'actions': 1, 'connections': 1, 'inbound_tls_bytes': 16384,
                            'outbound_tls_bytes': 8192, 'runtime_ms': 5000},
            'work_deadline_ns': 4000000000,
        },
        'cancellation_requested': {'reason': 'operator_cancel'},
        'credential_released': {'reservation_id': SUBJECT, 'tls_observation_id': SUBJECT},
        'engagement_revoked': {'previous_generation': 0},
        'exchange_observed': {'phase': 'pre_write', 'progress_observation_id': SUBJECT, 'release_event_id': SUBJECT},
        'lease_closed': {'cleanup_observation_id': SUBJECT, 'close_kind': 'unadmitted', 'completion_event_id': None},
        'lease_prepared': {'lease_binding_sha256': 'a' * 64},
        'owner_recovered': {'cleanup_observation_id': SUBJECT, 'previous_owner_id': SUBJECT},
        'result_observed': {'result': dict(_record(), operation_id=OTHER)},
        'result_recorded': {'observation_event_id': SUBJECT, 'result_sha256': 'a' * 64},
        'roe_adopted': {'previous_revision_sha256': None, 'roe_sha256': 'b' * 64},
    }
    engagement = kind in ('engagement_revoked', 'owner_recovered', 'roe_adopted')
    return {
        'actor_owner_id': SUBJECT, 'actor_session_id': SUBJECT, 'details': bodies[kind],
        'engagement_id': SUBJECT, 'event_id': EVENT_ID,
        'generation': 1 if kind == 'engagement_revoked' else 0, 'kind': kind,
        'lease_id': None if engagement else LEASE_ID, 'operation_id': None if engagement else OTHER,
        'previous_event_sha256': None, 'recorded_utc': '2024-02-29T23:59:59.123456Z',
        'revision': 1, 'schema_version': 's43-event-v1', 'sequence': 1, 'transaction_id': SUBJECT,
    }


def _event_args(kind):
    if kind in ('engagement_revoked', 'owner_recovered', 'roe_adopted'):
        return SUBJECT, None, None, EVENT_ID
    return SUBJECT, OTHER, LEASE_ID, EVENT_ID


def _event_accept(record):
    args = _event_args(record['kind'])
    wire = _wire(record)
    assert codec.encode_public_event(record, *args) == wire
    decoded = codec.decode_public_event(wire, *args)
    assert decoded == record and decoded is not record
    assert decoded['details'] is not record['details']
    return decoded


def _event_reject(record, code, kind='lease_prepared'):
    args = _event_args(kind)
    _reject(lambda: codec.encode_public_event(record, *args), code)
    return _reject(lambda: codec.decode_public_event(_wire(record), *args), code)


def test_public_event_canonical_examples():
    for kind in EVENT_DETAIL_TYPES:
        record = _event(kind)
        assert tuple(sorted(record)) == EVENT_ENVELOPE_KEYS
        decoded = _event_accept(record)
        decoded['details']['RAW_SENTINEL'] = 1
        assert 'RAW_SENTINEL' not in record['details']
        assert 'RAW_SENTINEL' not in _event_accept(record)['details']
    for row in RELATIONS:
        record = _event('result_observed')
        record['details']['result'] = dict(_record(row), operation_id=OTHER)
        decoded = _event_accept(record)
        decoded['details']['result']['outcome'] = 'RAW_SENTINEL'
        assert record['details']['result']['outcome'] == row[0]
        assert _event_accept(record)['details']['result']['outcome'] == row[0]
    record = _event('allowance_reserved')
    decoded = _event_accept(record)
    for key in ('reserved', 'usage_after'):
        decoded['details'][key]['actions'] = 99
        assert record['details'][key]['actions'] == 1
        assert _event_accept(record)['details'][key]['actions'] == 1


def test_public_event_shape_and_type_rejections():
    for value in (None, True, 1, 'RAW_SENTINEL', [], {}):
        _event_reject(value, 'invalid_shape')
    for key in EVENT_ENVELOPE_KEYS:
        record = _event()
        del record[key]
        _event_reject(record, 'invalid_shape')
        for bad in (True, 'RAW_SENTINEL' if key in ('generation', 'revision', 'sequence') else 1):
            _event_reject(dict(_event(), **{key: bad}), 'invalid_shape' if key == 'details' else 'invalid_value')
        if key not in ('lease_id', 'operation_id', 'previous_event_sha256'):
            _event_reject(dict(_event(), **{key: None}), 'invalid_shape' if key == 'details' else 'invalid_value')
        if key != 'details':
            _event_reject(dict(_event(), **{key: 1.0}), 'invalid_value')
    _event_reject(dict(_event(), RAW_SENTINEL=1), 'invalid_shape')
    for key in (1, 'x' * 10000):
        record = _event()
        del record['revision']
        record[key] = 1
        _reject(lambda: codec.encode_public_event(record, *_event_args('lease_prepared')), 'invalid_shape')

    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')

    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')

    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')

    _reject(lambda: codec.encode_public_event(DictHook(_event()), *_event_args('lease_prepared')), 'invalid_shape')
    for key in EVENT_ENVELOPE_KEYS:
        bad = DictHook() if key == 'details' else (IntHook(1) if key in ('revision', 'generation', 'sequence') else StringHook('x'))
        _reject(lambda: codec.encode_public_event(dict(_event(), **{key: bad}), *_event_args('lease_prepared')), 'invalid_shape' if key == 'details' else 'invalid_value')
    for kind, schema in EVENT_DETAIL_TYPES.items():
        for key, value_type in schema:
            record = _event(kind)
            container = value_type in ('vector', 'totals', 'result')
            for bad in (None, True, 'RAW_SENTINEL'):
                if bad is None and value_type.endswith('?'):
                    continue
                record['details'][key] = bad
                _event_reject(record, 'invalid_shape' if container else 'invalid_value', kind)
            record['details'][key] = DictHook() if container else (IntHook(1) if value_type == 'integer' else StringHook('x'))
            _reject(lambda: codec.encode_public_event(record, *_event_args(kind)), 'invalid_shape' if container else 'invalid_value')
        record = _event(kind)
        record['details'] = DictHook(record['details'])
        _reject(lambda: codec.encode_public_event(record, *_event_args(kind)), 'invalid_shape')
    for level in ('envelope', 'details', 'reserved'):
        record = _event('allowance_reserved')
        target = record if level == 'envelope' else (record['details'] if level == 'details' else record['details']['reserved'])
        key = next(iter(target))
        value = target.pop(key)
        target[StringHook(key)] = value
        _reject(lambda: codec.encode_public_event(record, *_event_args('allowance_reserved')), 'invalid_shape')


def test_public_event_variant_schemas():
    for kind, schema in EVENT_DETAIL_TYPES.items():
        record = _event(kind)
        assert set(record['details']) == {key for key, _ in schema}
        for key, _ in schema:
            bad = _event(kind)
            del bad['details'][key]
            _event_reject(bad, 'invalid_shape', kind)
        bad = _event(kind)
        bad['details']['RAW_SENTINEL'] = 1
        _event_reject(bad, 'invalid_shape', kind)
        for other in EVENT_DETAIL_TYPES:
            if other != kind:
                _event_reject(dict(record, details=_event(other)['details']), 'invalid_shape', kind)
    for key in ('reserved', 'usage_after', 'result'):
        kind = 'result_observed' if key == 'result' else 'allowance_reserved'
        record = _event(kind)
        for field in record['details'][key]:
            bad = _event(kind)
            del bad['details'][key][field]
            _event_reject(bad, 'invalid_shape', kind)
        record['details'][key]['RAW_SENTINEL'] = 1
        _event_reject(record, 'invalid_shape', kind)
    for reason in ('operator_cancel', 'lease_revoked', 'expired', 'runtime_failure'):
        _event_accept(dict(_event('cancellation_requested'), details={'reason': reason}))
    for key, bad in (('kind', 'unknown'), ('schema_version', 's43-event-v2')):
        _event_reject(dict(_event(), **{key: bad}), 'invalid_value')


def test_public_event_scalar_and_calendar_bounds():
    for key, minimum in (('revision', 1), ('generation', 0), ('sequence', 1)):
        for value in (minimum, 2147483647):
            record = dict(_event(), **{key: value})
            if key == 'sequence' and value != 1:
                record['previous_event_sha256'] = 'a' * 64
            _event_accept(record)
        for bad in (minimum - 1, 2147483648, 10 ** 200, True, 1.0, '1'):
            _event_reject(dict(_event(), **{key: bad}), 'invalid_value')
    bad_uuids = ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT[:-1],
                 SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
    bad_hashes = ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 64 + '\n')
    for key in ('actor_owner_id', 'actor_session_id', 'engagement_id', 'event_id', 'lease_id', 'operation_id', 'transaction_id'):
        for bad in bad_uuids:
            _event_reject(dict(_event(), **{key: bad}), 'invalid_value')
    for bad in bad_hashes:
        _event_reject(dict(_event(), previous_event_sha256=bad), 'invalid_value')
    for kind, schema in EVENT_DETAIL_TYPES.items():
        for key, typ in schema:
            if typ in ('uuid', 'uuid?', 'hash', 'hash?'):
                for bad in bad_uuids if typ.startswith('uuid') else bad_hashes:
                    record = _event(kind)
                    record['details'][key] = bad
                    _event_reject(record, 'invalid_value', kind)
            if typ == 'enum':
                for bad in ('', 'RAW_SENTINEL', 'pre_write\n', 'x' * 65):
                    record = _event(kind)
                    record['details'][key] = bad
                    _event_reject(record, 'invalid_value', kind)
    for good in ('0001-01-01T00:00:00.000000Z', '2000-02-29T23:59:59.999999Z', '9999-12-31T23:59:59.999999Z'):
        _event_accept(dict(_event(), recorded_utc=good))
    for bad in ('0000-01-01T00:00:00.000000Z', '10000-01-01T00:00:00.000000Z',
                '1900-02-29T00:00:00.000000Z', '2100-02-29T00:00:00.000000Z',
                '2023-02-29T00:00:00.000000Z', '2024-04-31T00:00:00.000000Z',
                '2024-00-01T00:00:00.000000Z', '2024-13-01T00:00:00.000000Z',
                '2024-01-00T00:00:00.000000Z', '2024-01-01T24:00:00.000000Z',
                '2024-01-01T00:60:00.000000Z', '2024-01-01T00:00:60.000000Z',
                '2024-01-01T00:00:00.00000Z', '2024-01-01T00:00:00.0000000Z',
                '2024-01-01T00:00:00.000000+00:00', '2024-01-01T00:00:00.000000Z\n'):
        error = _event_reject(dict(_event(), recorded_utc=bad), 'invalid_value')
        assert error.__context__ is None


def test_public_event_sequence_and_subject_binding():
    for sequence, previous in ((1, None), (2, 'a' * 64), (2147483647, 'b' * 64)):
        _event_accept(dict(_event(), sequence=sequence, previous_event_sha256=previous))
    for sequence, previous in ((1, 'a' * 64), (2, None), (2147483647, None)):
        _event_reject(dict(_event(), sequence=sequence, previous_event_sha256=previous), 'invalid_result')
    for kind in EVENT_DETAIL_TYPES:
        record = _event(kind)
        args = _event_args(kind)
        wire = _wire(record)
        for key in ('operation_id', 'lease_id'):
            _event_reject(dict(record, **{key: SUBJECT if record[key] is None else None}), 'invalid_result', kind)
        for index, key in enumerate(('engagement_id', 'operation_id', 'lease_id', 'event_id')):
            changed = list(args)
            changed[index] = '52345678-1234-4234-9234-123456789abc'
            code = 'invalid_shape' if index in (1, 2) and args[index] is None else 'wrong_subject'
            _reject(lambda: codec.decode_public_event(wire, *changed), code)
            _reject(lambda: codec.encode_public_event(record, *changed), code)
            if code == 'wrong_subject':
                _reject(lambda: codec.decode_public_event(wire + b' ', *changed), 'invalid_encoding')
        changed = list(args)
        changed[1:3] = (None, None) if args[1] is not None else (OTHER, LEASE_ID)
        _reject(lambda: codec.decode_public_event(wire, *changed), 'wrong_subject')
        _reject(lambda: codec.encode_public_event(record, *changed), 'wrong_subject')
    record = _event()
    wire = _wire(record)
    for index in range(4):
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), None, True, 1, [], {}):
            args = list(_event_args('lease_prepared'))
            args[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            _reject(lambda: codec.decode_public_event(wire, *args), code)
            _reject(lambda: codec.encode_public_event(record, *args), code)


def test_public_event_budget_and_deadline_relations():
    dimensions = (('actions', 1, 64), ('connections', 1, 64),
                  ('inbound_tls_bytes', 16384, 1048576), ('outbound_tls_bytes', 8192, 524288),
                  ('runtime_ms', 5000, 320000))
    for key, minimum, maximum in dimensions:
        for good in (minimum, maximum):
            record = _event('allowance_reserved')
            record['details']['usage_after'][key] = good
            _event_accept(record)
        for container in ('reserved', 'usage_after'):
            for bad in (-1, maximum + 1, True, 1.0, '1', None):
                record = _event('allowance_reserved')
                record['details'][container][key] = bad
                _event_reject(record, 'invalid_value', 'allowance_reserved')
        for container, bad in (('reserved', 0), ('reserved', minimum + 1), ('usage_after', minimum - 1)):
            record = _event('allowance_reserved')
            record['details'][container][key] = bad
            _event_reject(record, 'invalid_result', 'allowance_reserved')
    for good, cases in ((True, (
        (0, 4000000000, 5000000000), (0, 1, 1000000001), (7, 2000000007, 3000000007),
        (9223372031854775807, 9223372035854775807, 9223372036854775807),
        (9223372035854775806, 9223372035854775807, 9223372036854775807),
    )), (False, (
        (0, 0, 1000000000), (0, 1, 1000000000), (0, 5000000000, 5000000000),
        (0, 4000000001, 5000000001), (0, 3999999999, 5000000000), (0, 1, 5000000000),
        (5, 4, 3), (1, 2, 2),
    ))):
        for start, work, cleanup in cases:
            record = _event('allowance_reserved')
            record['details'].update(operation_started_ns=start, work_deadline_ns=work, cleanup_deadline_ns=cleanup)
            if good:
                _event_accept(record)
            else:
                _event_reject(record, 'invalid_result', 'allowance_reserved')
    for key in ('operation_started_ns', 'work_deadline_ns', 'cleanup_deadline_ns'):
        for bad in (-1, 9223372036854775808, 10 ** 200, None, True, 1.0, '1'):
            record = _event('allowance_reserved')
            record['details'][key] = bad
            _event_reject(record, 'invalid_value', 'allowance_reserved')


def test_public_event_intrinsic_relations():
    for previous, generation in ((0, 1), (2147483646, 2147483647)):
        record = _event('engagement_revoked')
        record['generation'] = generation
        record['details']['previous_generation'] = previous
        _event_accept(record)
    for previous, generation in ((0, 0), (0, 2), (1, 0), (2147483647, 2147483647), (2147483647, 0)):
        record = _event('engagement_revoked')
        record['generation'] = generation
        record['details']['previous_generation'] = previous
        _event_reject(record, 'invalid_result', 'engagement_revoked')
    for bad in (-1, 2147483648, True, 1.0, '1'):
        record = _event('engagement_revoked')
        record['details']['previous_generation'] = bad
        _event_reject(record, 'invalid_value', 'engagement_revoked')
    for good, cases in ((True, ((1, None, 0), (2, 'a' * 64, 1), (2147483647, 'b' * 64, 2147483647))),
                        (False, ((1, 'a' * 64, 0), (1, None, 1), (2, None, 1), (2, 'a' * 64, 0)))):
        for revision, previous, generation in cases:
            record = _event('roe_adopted')
            record.update(revision=revision, generation=generation)
            record['details']['previous_revision_sha256'] = previous
            if good:
                _event_accept(record)
            else:
                _event_reject(record, 'invalid_result', 'roe_adopted')
    for kind in ('unadmitted', 'unreleased', 'completed', 'interrupted_unknown'):
        record = _event('lease_closed')
        record['details'].update(close_kind=kind, completion_event_id=SUBJECT if kind == 'completed' else None)
        _event_accept(record)
        record['details']['completion_event_id'] = None if kind == 'completed' else SUBJECT
        _event_reject(record, 'invalid_result', 'lease_closed')
    record = _event('result_observed')
    record['details']['result']['operation_id'] = SUBJECT
    _event_reject(record, 'invalid_result', 'result_observed')
    record = _event('result_observed')
    record['details']['result']['http_status'] = 401
    _event_reject(record, 'invalid_result', 'result_observed')
    record['details']['result']['http_status'] = True
    _event_reject(record, 'invalid_value', 'result_observed')


def test_public_event_encoding_and_depth():
    record = _event('allowance_reserved')
    wire = _wire(record)
    args = _event_args('allowance_reserved')
    reversed_root = json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii')
    budget = record['details']['reserved']
    reversed_budget = json.dumps(dict(reversed(tuple(budget.items()))), separators=(',', ':')).encode('ascii')
    for frame in (reversed_root, wire.replace(_wire(budget), reversed_budget, 1),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"s43-event-v1"', b'"\\u007343-event-v1"'),
                  wire.replace(b'"generation":0', b'"generation":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\x80', b'', b'{', b'{}x', b'x' * 4097,
                  b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_public_event(frame, *args), 'invalid_encoding')
        assert error.__context__ is None
    for frame in (b'{"sequence":1,' + wire[1:],
                  wire.replace(b'"details":{', b'"details":{"work_deadline_ns":4000000000,'),
                  wire.replace(b'"reserved":{', b'"reserved":{"actions":1,')):
        _reject(lambda: codec.decode_public_event(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_public_event(wire.replace(b'"revision":1', b'"revision":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None):
        _reject(lambda: codec.decode_public_event(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads

    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)

    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_public_event(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_public_event(b' ' * 4096, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_public_event(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        assert codec.decode_public_event(wire, *args) == record
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _event_reject(dict(_event(), schema_version=text), 'invalid_value')
        assert len(calls) == 6
    finally:
        json.loads = original_loads


# Independent observation expectations; never derive them from codec tables.
OBS_ENGAGEMENT = '32345678-1234-4234-9234-123456789abc'
OBS_LEASE = '42345678-1234-4234-9234-123456789abc'
OBS_REFERENCE = '52345678-1234-4234-9234-123456789abc'
OBS_ENVELOPE_TYPES = (
    ('action_sha256', 'hash?'), ('clock_epoch_id', 'uuid'), ('engagement_id', 'uuid'),
    ('issuer_instance_id', 'uuid'), ('issuer_role', 'enum'), ('kind', 'enum'),
    ('lease_id', 'uuid?'), ('observed_monotonic_ns', 'time'), ('observer_owner_id', 'uuid'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('reference_id', 'uuid'), ('runtime_lock_sha256', 'hash'), ('schema_version', 'enum'),
    ('subject_generation', 'generation?'), ('subject_owner_id', 'uuid'),
)
OBS_PAYLOAD_TYPES = {
    'action_prepared': (
        ('credential_reference', 'uuid'), ('fixture_id', 'enum'), ('operation_profile_sha256', 'hash'),
        ('request_template_sha256', 'hash'), ('revision', 'revision'), ('roe_sha256', 'hash'), ('trust_sha256', 'hash'),
    ),
    'approval_recorded': (
        ('action_reference_id', 'uuid'), ('approval_id', 'uuid'), ('decision', 'enum'),
        ('review_view', 'enum'), ('reviewed_action_sha256', 'hash'),
    ),
    'graph_closed': (
        ('descriptors_closed', 'true'), ('graph_id', 'uuid'), ('physical_receipt_id', 'uuid'),
        ('processes_reaped', 'true'), ('scope', 'enum'),
    ),
    'pre_write_reached': (('phase', 'enum'), ('release_event_id', 'uuid'), ('socket_observation_id', 'uuid')),
    'result_released': (('result', 'result'),),
    'tls_verified': (
        ('negotiated_alpn', 'enum'), ('negotiated_cipher', 'enum'), ('negotiated_version', 'enum'),
        ('peer_certificate_sha256', 'hash'), ('session_reused', 'false'),
        ('socket_observation_id', 'uuid'), ('trust_sha256', 'hash'),
    ),
}
OBS_ROLES = {
    'action_prepared': 'broker', 'approval_recorded': 'reviewer',
    'graph_closed': 'lifecycle_monitor', 'pre_write_reached': 'operation_worker',
    'result_released': 'release_guard', 'tls_verified': 'operation_worker',
}


def _observation(kind='tls_verified', owner=False):
    payloads = {
        'action_prepared': dict(credential_reference=OTHER, fixture_id='allowed',
            operation_profile_sha256='a' * 64, request_template_sha256='b' * 64,
            revision=1, roe_sha256='c' * 64, trust_sha256='d' * 64),
        'approval_recorded': dict(action_reference_id=OTHER, approval_id=OBS_REFERENCE,
            decision='approved', review_view='terminal', reviewed_action_sha256='a' * 64),
        'graph_closed': dict(descriptors_closed=True, graph_id=OTHER,
            physical_receipt_id=OBS_REFERENCE, processes_reaped=True,
            scope='owner_graph' if owner else 'operation_graph'),
        'pre_write_reached': dict(phase='pre_write', release_event_id=OTHER, socket_observation_id=OBS_REFERENCE),
        'result_released': dict(result=_record()),
        'tls_verified': dict(negotiated_alpn='http/1.1', negotiated_cipher='ECDHE-RSA-AES128-GCM-SHA256',
            negotiated_version='TLSv1.2', peer_certificate_sha256='b' * 64,
            session_reused=False, socket_observation_id=OTHER, trust_sha256='c' * 64),
    }
    return dict(action_sha256=None if owner else 'a' * 64, clock_epoch_id=OTHER,
        engagement_id=OBS_ENGAGEMENT, issuer_instance_id=OTHER, issuer_role=OBS_ROLES[kind],
        kind=kind, lease_id=None if owner or kind in ('action_prepared', 'approval_recorded') else OBS_LEASE,
        observed_monotonic_ns=0, observer_owner_id=SUBJECT, observer_session_id=OTHER,
        operation_id=None if owner else SUBJECT, payload=payloads[kind], reference_id=OBS_REFERENCE,
        runtime_lock_sha256='d' * 64, schema_version='s43-observation-v1',
        subject_generation=None if owner else 0, subject_owner_id=OTHER)


def _observation_args(kind='tls_verified', owner=False):
    return (OBS_ENGAGEMENT, None if owner else SUBJECT,
            None if owner or kind in ('action_prepared', 'approval_recorded') else OBS_LEASE, OBS_REFERENCE)


def _observation_accept(record):
    args = tuple(record[key] for key in ('engagement_id', 'operation_id', 'lease_id', 'reference_id'))
    wire = _wire(record)
    assert codec.encode_observation_record(record, *args) == wire
    decoded = codec.decode_observation_record(wire, *args)
    assert decoded == record and decoded is not record
    assert decoded['payload'] is not record['payload']
    return decoded


def _observation_reject(record, code, kind='tls_verified', owner=False, decode_code=None):
    args = _observation_args(kind, owner)
    _reject(lambda: codec.encode_observation_record(record, *args), code)
    return _reject(lambda: codec.decode_observation_record(_wire(record), *args), decode_code or code)


def test_observation_record_canonical_examples():
    assert len(OBS_ENVELOPE_TYPES) == 17 and len(OBS_PAYLOAD_TYPES) == 6
    assert len(set(OBS_ROLES.values())) == 5
    for kind in OBS_PAYLOAD_TYPES:
        record = _observation(kind)
        assert set(record) == {key for key, _ in OBS_ENVELOPE_TYPES}
        assert record['issuer_role'] == OBS_ROLES[kind]
        first = _observation_accept(record)
        second = _observation_accept(record)
        first['payload'].clear()
        first['issuer_role'] = 'mutated'
        assert second == record
        assert codec.encode_observation_record(dict(reversed(tuple(record.items()))), *_observation_args(kind)) == _wire(record)
    for row in RELATIONS:
        record = _observation('result_released')
        record['payload']['result'] = _record(row)
        first = _observation_accept(record)
        second = _observation_accept(record)
        assert first['payload']['result'] is not record['payload']['result']
        first['payload']['result']['outcome'] = 'mutated'
        assert second == record
    # Fresh observer may name an old subject owner, for either graph scope.
    for owner in (False, True):
        record = _observation('graph_closed', owner)
        assert record['subject_owner_id'] != record['observer_owner_id']
        _observation_accept(record)


def test_observation_record_shape_and_type_rejections():
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _observation_reject(value, 'invalid_shape')
    for key, typ in OBS_ENVELOPE_TYPES:
        record = _observation()
        del record[key]
        _observation_reject(record, 'invalid_shape')
        record = _observation()
        record['RAW_SENTINEL'] = record.pop(key)
        _observation_reject(record, 'invalid_shape')
        for bad in (None, True, [], {}, 'RAW_SENTINEL'):
            if bad is None and typ.endswith('?'):
                continue
            _observation_reject(dict(_observation(), **{key: bad}), 'invalid_shape' if typ == 'object' else 'invalid_value')
    _observation_reject(dict(_observation(), extra='RAW_SENTINEL'), 'invalid_shape')
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    _reject(lambda: codec.encode_observation_record(DictHook(_observation()), *_observation_args()), 'invalid_shape')
    for key, typ in OBS_ENVELOPE_TYPES:
        bad = DictHook() if typ == 'object' else (IntHook(1) if typ in ('time', 'generation?') else StringHook('x'))
        _reject(lambda: codec.encode_observation_record(dict(_observation(), **{key: bad}), *_observation_args()), 'invalid_shape' if typ == 'object' else 'invalid_value')
    for kind, schema in OBS_PAYLOAD_TYPES.items():
        for key, typ in schema:
            bad_values = (None, True, [], {}, 'RAW_SENTINEL', 0, 1, 1.0)
            for bad in bad_values:
                if typ == 'true' and bad is True or typ == 'revision' and type(bad) is int and bad == 1:
                    continue
                record = _observation(kind)
                record['payload'][key] = bad
                _observation_reject(record, 'invalid_shape' if typ == 'result' else 'invalid_value', kind,
                                    decode_code='invalid_value' if type(bad) is float else None)
            record = _observation(kind)
            record['payload'][key] = (DictHook() if typ == 'result' else BoolHook() if typ in ('true', 'false')
                                      else IntHook(1) if typ == 'revision' else StringHook('x'))
            _reject(lambda: codec.encode_observation_record(record, *_observation_args(kind)), 'invalid_shape' if typ == 'result' else 'invalid_value')
        record = _observation(kind)
        record['payload'] = DictHook(record['payload'])
        _reject(lambda: codec.encode_observation_record(record, *_observation_args(kind)), 'invalid_shape')
    for level in ('envelope', 'payload', 'result'):
        record = _observation('result_released')
        target = record if level == 'envelope' else record['payload'] if level == 'payload' else record['payload']['result']
        key = next(iter(target))
        target[StringHook(key)] = target.pop(key)
        _reject(lambda: codec.encode_observation_record(record, *_observation_args('result_released')), 'invalid_shape')
    huge = dict(_observation())
    huge['X' * 10000] = 'RAW_SENTINEL'
    _reject(lambda: codec.encode_observation_record(huge, *_observation_args()), 'invalid_shape')


def test_observation_record_variant_schemas():
    for kind, schema in OBS_PAYLOAD_TYPES.items():
        record = _observation(kind)
        assert set(record['payload']) == {key for key, _ in schema}
        for key, _ in schema:
            bad = _observation(kind)
            del bad['payload'][key]
            _observation_reject(bad, 'invalid_shape', kind)
        record['payload']['RAW_SENTINEL'] = 1
        _observation_reject(record, 'invalid_shape', kind)
        for other in OBS_PAYLOAD_TYPES:
            if other != kind:
                _observation_reject(dict(_observation(kind), payload=_observation(other)['payload']), 'invalid_shape', kind)
        for role in ('broker', 'reviewer', 'lifecycle_monitor', 'operation_worker', 'release_guard'):
            record = dict(_observation(kind), issuer_role=role)
            if role == OBS_ROLES[kind]:
                _observation_accept(record)
            else:
                _observation_reject(record, 'invalid_result', kind)
    for field in _record():
        record = _observation('result_released')
        del record['payload']['result'][field]
        _observation_reject(record, 'invalid_shape', 'result_released')
    record = _observation('result_released')
    record['payload']['result']['RAW_SENTINEL'] = 1
    _observation_reject(record, 'invalid_shape', 'result_released')
    for kind, field, values in (
            ('action_prepared', 'fixture_id', ('allowed', 'invalid', 'restricted')),
            ('approval_recorded', 'review_view', ('terminal', 'graphical'))):
        for value in values:
            record = _observation(kind)
            record['payload'][field] = value
            _observation_accept(record)
    for key in ('kind', 'issuer_role', 'schema_version'):
        for bad in ('', 'RAW_SENTINEL', 's43-observation-v2', 'x' * 65):
            _observation_reject(dict(_observation(), **{key: bad}), 'invalid_value')
    for key, bad in (('negotiated_alpn', 'h2'), ('negotiated_cipher', 'TLS_AES_128_GCM_SHA256'),
                     ('negotiated_version', 'TLSv1.3'), ('session_reused', True)):
        record = _observation()
        record['payload'][key] = bad
        _observation_reject(record, 'invalid_value')
    for key in ('processes_reaped', 'descriptors_closed'):
        record = _observation('graph_closed')
        record['payload'][key] = False
        _observation_reject(record, 'invalid_value', 'graph_closed')


def test_observation_record_scalar_bounds():
    for key, minimum, maximum, kind, in_payload in (
            ('observed_monotonic_ns', 0, 9223372036854775807, 'tls_verified', False),
            ('subject_generation', 0, 2147483647, 'tls_verified', False),
            ('revision', 1, 2147483647, 'action_prepared', True)):
        for value in (minimum, maximum):
            record = _observation(kind)
            (record['payload'] if in_payload else record)[key] = value
            _observation_accept(record)
        for bad in (minimum - 1, maximum + 1, 10 ** 200, True, False, 1.0, '1'):
            record = _observation(kind)
            (record['payload'] if in_payload else record)[key] = bad
            _observation_reject(record, 'invalid_value', kind)
    bad_uuids = ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT[:-1],
                 SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
    bad_hashes = ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 64 + '\n')
    for key, typ in OBS_ENVELOPE_TYPES:
        if typ.startswith(('uuid', 'hash')):
            for bad in bad_uuids if typ.startswith('uuid') else bad_hashes:
                _observation_reject(dict(_observation(), **{key: bad}), 'invalid_value')
    for kind, schema in OBS_PAYLOAD_TYPES.items():
        for key, typ in schema:
            for bad in bad_uuids if typ == 'uuid' else bad_hashes if typ == 'hash' else ('', 'RAW_SENTINEL', 'x' * 65) if typ == 'enum' else ():
                record = _observation(kind)
                record['payload'][key] = bad
                _observation_reject(record, 'invalid_value', kind)
    # Profile hash is syntax-only here; no unimplemented external binding is inferred.
    record = _observation('action_prepared')
    record['payload']['operation_profile_sha256'] = 'f' * 64
    _observation_accept(record)


def test_observation_record_subject_and_intrinsic_relations():
    fields = ('operation_id', 'lease_id', 'action_sha256', 'subject_generation')
    nonnull = (SUBJECT, OBS_LEASE, 'a' * 64, 0)
    for kind in OBS_PAYLOAD_TYPES:
        for owner in ((False, True) if kind == 'graph_closed' else (False,)):
            expected = tuple(_observation(kind, owner)[key] is not None for key in fields)
            for mask in range(16):
                present = tuple(bool(mask & (1 << i)) for i in range(4))
                record = _observation(kind, owner)
                for key, value, enabled in zip(fields, nonnull, present):
                    record[key] = value if enabled else None
                if present == expected:
                    _observation_accept(record)
                else:
                    _observation_reject(record, 'invalid_result', kind, owner)
    record = _observation('approval_recorded')
    record['payload']['reviewed_action_sha256'] = 'b' * 64
    _observation_reject(record, 'invalid_result', 'approval_recorded')
    record = _observation('result_released')
    record['payload']['result']['operation_id'] = OTHER
    _observation_reject(record, 'invalid_result', 'result_released')
    record = _observation('result_released')
    record['payload']['result']['http_status'] = None
    _observation_reject(record, 'invalid_result', 'result_released')


def test_observation_record_encoding_and_depth():
    record = _observation('result_released')
    wire = _wire(record)
    args = _observation_args('result_released')
    nested = record['payload']['result']
    reversed_nested = json.dumps(dict(reversed(tuple(nested.items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(nested), reversed_nested), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-observation-v1"', b'"\\u007343-observation-v1"'),
                  wire.replace(b'"subject_generation":0', b'"subject_generation":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x',
                  b'{"x":"\\q"}', b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_observation_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None
    for frame in (b'{"reference_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"result":null,'),
                  wire.replace(b'"result":{', b'"result":{"outcome":null,'),
                  b'{"referenc\\u0065_id":null,' + wire[1:]):
        _reject(lambda: codec.decode_observation_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_observation_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None):
        _reject(lambda: codec.decode_observation_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_observation_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_observation_record(b' ' * 4096, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_observation_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        assert codec.decode_observation_record(wire, *args) == record
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _observation_reject(dict(_observation(), schema_version=text), 'invalid_value')
        assert len(calls) == 6
    finally:
        json.loads = original_loads


def test_observation_record_expected_subject_binding():
    for kind in OBS_PAYLOAD_TYPES:
        for owner in ((False, True) if kind == 'graph_closed' else (False,)):
            record = _observation(kind, owner)
            wire = _wire(record)
            args = _observation_args(kind, owner)
            for index in range(4):
                changed = list(args)
                changed[index] = '62345678-1234-4234-9234-123456789abc'
                code = 'invalid_shape' if changed[1] is None and changed[2] is not None else 'wrong_subject'
                _reject(lambda: codec.decode_observation_record(wire, *changed), code)
                _reject(lambda: codec.encode_observation_record(record, *changed), code)
                for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n'):
                    changed = list(args)
                    changed[index] = bad
                    code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                    if index == 2 and changed[1] is None:
                        code = 'invalid_shape'
                    _reject(lambda: codec.decode_observation_record(wire, *changed), code)
                    _reject(lambda: codec.encode_observation_record(record, *changed), code)
            for operation, lease in ((None, None), (SUBJECT, None), (SUBJECT, OBS_LEASE), (None, OBS_LEASE)):
                changed = (OBS_ENGAGEMENT, operation, lease, OBS_REFERENCE)
                if changed == args:
                    assert codec.decode_observation_record(wire, *changed) == record
                else:
                    code = 'invalid_shape' if operation is None and lease is not None else 'wrong_subject'
                    _reject(lambda: codec.decode_observation_record(wire, *changed), code)
                    _reject(lambda: codec.encode_observation_record(record, *changed), code)
            for index in (0, 3):
                changed = list(args)
                changed[index] = None
                _reject(lambda: codec.decode_observation_record(wire, *changed), 'invalid_shape')
                _reject(lambda: codec.encode_observation_record(record, *changed), 'invalid_shape')
    # Intrinsic and canonical failures precede trusted-ID mismatch.
    record = _observation()
    wrong = (OTHER, SUBJECT, OBS_LEASE, OBS_REFERENCE)
    _reject(lambda: codec.decode_observation_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
    record['issuer_role'] = 'reviewer'
    _reject(lambda: codec.encode_observation_record(record, *wrong), 'invalid_result')
    _reject(lambda: codec.decode_observation_record(_wire(record), *wrong), 'invalid_result')


# Independent custody receipt expectations, separate from production schemas.
CUST_OWNER = '62345678-1234-4234-9234-123456789abc'
CUST_GRAPH = '72345678-1234-4234-9234-123456789abc'
CUST_RECEIPT = '82345678-1234-4234-9234-123456789abc'
CUST_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
CUST_PAYLOAD_TYPES = {
    'socket_custody': (
        ('local_address', 'enum'), ('local_port', 'integer'), ('network_namespace_inode', 'integer'),
        ('peer_address', 'enum'), ('peer_port', 'integer'), ('protocol', 'enum'),
        ('receiver_descriptor_receipt_id', 'uuid'), ('receiver_instance_id', 'uuid'),
        ('sender_aliases_closed', 'true'), ('sender_descriptor_receipt_id', 'uuid'),
        ('sender_instance_id', 'uuid'), ('socket_observation_id', 'uuid'), ('transfer_id', 'uuid'),
    ),
    'source_custody': (
        ('access_mode', 'enum'), ('fixture_id', 'enum'), ('receiver_descriptor_receipt_id', 'uuid'),
        ('receiver_instance_id', 'uuid'), ('release_event_id', 'uuid'), ('seals', 'enum'),
        ('size_bytes', 'integer'), ('source_aliases_closed', 'true'),
        ('source_descriptor_receipt_id', 'uuid'), ('source_instance_id', 'uuid'),
        ('transfer_id', 'uuid'), ('writable_aliases_closed', 'true'),
    ),
}
CUST_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')
CUST_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
              'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')


def _custody(kind='socket_custody', operation=SUBJECT):
    payloads = {
        'socket_custody': dict(local_address='127.0.0.1', local_port=1, network_namespace_inode=0,
            peer_address='127.0.0.1', peer_port=9443, protocol='tcp', receiver_descriptor_receipt_id=OTHER,
            receiver_instance_id=OTHER, sender_aliases_closed=True, sender_descriptor_receipt_id=SUBJECT,
            sender_instance_id=SUBJECT, socket_observation_id=OTHER, transfer_id=SUBJECT),
        'source_custody': dict(access_mode='read_only', fixture_id='allowed',
            receiver_descriptor_receipt_id=OTHER, receiver_instance_id=OTHER, release_event_id=SUBJECT,
            seals='write_grow_shrink_seal', size_bytes=1, source_aliases_closed=True,
            source_descriptor_receipt_id=SUBJECT, source_instance_id=SUBJECT,
            transfer_id=OTHER, writable_aliases_closed=True),
    }
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='operation_worker', kind=kind, observed_monotonic_ns=0, observer_session_id=OTHER,
        operation_id=operation, payload=payloads[kind], phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER)


def _custody_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _custody_accept(record):
    args = tuple(record[key] for key in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_custody_receipt_record(record, *args) == wire
    decoded = codec.decode_custody_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _custody_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _custody_args(operation)
    _reject(lambda: codec.encode_custody_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_custody_receipt_record(_wire(record), *args), decode_code or code)


def test_custody_receipt_record_canonical_examples():
    assert len(CUST_ENVELOPE_TYPES) == 14
    assert [len(v) for v in CUST_PAYLOAD_TYPES.values()] == [13, 12]
    assert len(CUST_ROLES) == 11
    for kind in CUST_PAYLOAD_TYPES:
        for operation in (None, SUBJECT):
            for phase in CUST_PHASES:
                record = dict(_custody(kind, operation), phase=phase)
                assert set(record) == {k for k, _ in CUST_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in CUST_PAYLOAD_TYPES[kind]}
                first, second = _custody_accept(record), _custody_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_custody_receipt_record(reversed_record, *_custody_args(operation)) == _wire(record)
        record = _custody(kind)
        assert record['issuer_instance_id'] != record['payload']['receiver_instance_id']
        _custody_accept(record)
        record['issuer_instance_id'] = record['payload']['receiver_instance_id']
        _custody_accept(record)
        # Repeated UUIDs are representable; this parser does not prove live bindings.
        for key, typ in CUST_PAYLOAD_TYPES[kind]:
            if typ == 'uuid':
                record['payload'][key] = SUBJECT
        _custody_accept(record)
    for fixture in ('allowed', 'invalid', 'restricted'):
        record = _custody('source_custody', None)
        record['payload']['fixture_id'] = fixture
        _custody_accept(record)


def test_custody_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _custody_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_custody_receipt_record(DictHook(_custody()), *_custody_args()), 'invalid_shape')
    for kind, schema in CUST_PAYLOAD_TYPES.items():
        for nested, fields in ((False, CUST_ENVELOPE_TYPES), (True, schema)):
            record = _custody(kind)
            target = record['payload'] if nested else record
            target['RAW_SENTINEL'] = 'extra'
            _custody_reject(record, 'invalid_shape')
            for key, typ in fields:
                for mutation in ('missing', 'unknown'):
                    record = _custody(kind)
                    target = record['payload'] if nested else record
                    value = target.pop(key)
                    if mutation == 'unknown':
                        target['RAW_SENTINEL'] = value
                    _custody_reject(record, 'invalid_shape')
                bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
                if typ == 'true':
                    bad_values += (0, 1)
                for bad in bad_values:
                    if bad is None and typ.endswith('?') or bad is True and typ == 'true':
                        continue
                    record = _custody(kind)
                    target = record['payload'] if nested else record
                    target[key] = bad
                    # Float parsing precedes object-shape validation on decode.
                    _custody_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                    decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
                record = _custody(kind)
                target = record['payload'] if nested else record
                target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                               else BoolHook() if typ == 'true' else StringHook('RAW_SENTINEL'))
                _reject(lambda: codec.encode_custody_receipt_record(record, *_custody_args()),
                        'invalid_shape' if typ == 'object' else 'invalid_value')
            for bad_key in (StringHook('x'), 'x' * 100000, 1):
                record = _custody(kind)
                target = record['payload'] if nested else record
                target[bad_key] = target.pop(fields[0][0])
                _reject(lambda: codec.encode_custody_receipt_record(record, *_custody_args()), 'invalid_shape')


def test_custody_receipt_record_variant_schemas():
    for kind in CUST_PAYLOAD_TYPES:
        for role in CUST_ROLES:
            record = dict(_custody(kind), issuer_role=role)
            if role == 'operation_worker':
                _custody_accept(record)
            else:
                _custody_reject(record, 'invalid_result')
        for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                         ('schema_version', 's43-observation-v1')):
            _custody_reject(dict(_custody(kind), **{key: bad}), 'invalid_value')
        for bad in ('descriptor_identity', 'graph_closure', 'recovery_lifecycle', 'RAW_SENTINEL', ''):
            _custody_reject(dict(_custody(kind), kind=bad), 'invalid_value')
        other = 'source_custody' if kind == 'socket_custody' else 'socket_custody'
        _custody_reject(dict(_custody(kind), payload=_custody(other)['payload']), 'invalid_shape')
    mutations = {
        'socket_custody': {'protocol': ('udp', 'TCP'), 'local_address': ('localhost', '127.0.0.2'),
            'peer_address': ('::1', '127.0.0.2'), 'peer_port': (9442, 9444, True, 9443.0),
            'sender_aliases_closed': (False, 1, 'true')},
        'source_custody': {'fixture_id': ('unknown', 'Allowed'), 'access_mode': ('write_only', 'read_write'),
            'seals': ('none', 'write_grow_shrink'), 'source_aliases_closed': (False, 1, 'true'),
            'writable_aliases_closed': (False, 1, 'true')},
    }
    for kind, fields in mutations.items():
        for key, values in fields.items():
            for bad in values:
                record = _custody(kind)
                record['payload'][key] = bad
                _custody_reject(record, 'invalid_value')


def test_custody_receipt_record_scalar_bounds():
    for kind in CUST_PAYLOAD_TYPES:
        for value in (0, 9223372036854775807):
            _custody_accept(dict(_custody(kind), observed_monotonic_ns=value))
        for value in (-1, 9223372036854775808, True, 0.0):
            _custody_reject(dict(_custody(kind), observed_monotonic_ns=value), 'invalid_value')
        for nested, fields in ((False, CUST_ENVELOPE_TYPES), (True, CUST_PAYLOAD_TYPES[kind])):
            for key, typ in fields:
                if typ not in ('uuid', 'uuid?', 'hash'):
                    continue
                valid = 'f' * 64 if typ == 'hash' else SUBJECT
                malformed = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
                if typ != 'hash':
                    malformed += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
                for bad in malformed:
                    record = _custody(kind)
                    target = record['payload'] if nested else record
                    target[key] = bad
                    _custody_reject(record, 'invalid_value')
        _custody_accept(dict(_custody(kind), runtime_lock_sha256='0' * 64))
        _custody_accept(dict(_custody(kind), runtime_lock_sha256='f' * 64))
    for kind, key, lo, hi in (('socket_custody', 'local_port', 1, 65535),
                             ('socket_custody', 'network_namespace_inode', 0, 18446744073709551615),
                             ('socket_custody', 'peer_port', 9443, 9443),
                             ('source_custody', 'size_bytes', 1, 64)):
        for value in (lo, hi):
            record = _custody(kind)
            record['payload'][key] = value
            _custody_accept(record)
        for value in (lo - 1, hi + 1, True, False, float(lo)):
            record = _custody(kind)
            record['payload'][key] = value
            _custody_reject(record, 'invalid_value')


def test_custody_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for kind in CUST_PAYLOAD_TYPES:
        for operation in (None, SUBJECT):
            record = _custody(kind, operation)
            args = _custody_args(operation)
            for index in range(4):
                changed = list(args)
                changed[index] = OTHER
                _reject(lambda: codec.encode_custody_receipt_record(record, *changed), 'wrong_subject')
                _reject(lambda: codec.decode_custody_receipt_record(_wire(record), *changed), 'wrong_subject')
                for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                    changed = list(args)
                    changed[index] = bad
                    code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                    _reject(lambda: codec.encode_custody_receipt_record(record, *changed), code)
                    _reject(lambda: codec.decode_custody_receipt_record(_wire(record), *changed), code)
                    # Trusted-expectation validation precedes even bad frame/record shape.
                    _reject(lambda: codec.encode_custody_receipt_record(None, *changed), code)
                    _reject(lambda: codec.decode_custody_receipt_record(b'', *changed), code)
                changed = list(args)
                changed[index] = None
                if index != 1 or operation is not None:
                    code = 'wrong_subject' if index == 1 else 'invalid_shape'
                    _reject(lambda: codec.encode_custody_receipt_record(record, *changed), code)
                    _reject(lambda: codec.decode_custody_receipt_record(_wire(record), *changed), code)
            wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
            _reject(lambda: codec.decode_custody_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
            record['issuer_role'] = 'driver'
            _reject(lambda: codec.encode_custody_receipt_record(record, *wrong), 'invalid_result')
            _reject(lambda: codec.decode_custody_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_custody_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    for kind in CUST_PAYLOAD_TYPES:
        record = _custody(kind)
        wire = _wire(record)
        args = _custody_args()
        reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
        for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                      wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                      wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                      wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                      b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                      b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            error = _reject(lambda: codec.decode_custody_receipt_record(frame, *args), 'invalid_encoding')
            assert error.__context__ is None and error.__cause__ is None
        for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                      wire.replace(b'"payload":{', b'"payload":{"transfer_id":null,')):
            _reject(lambda: codec.decode_custody_receipt_record(frame, *args), 'invalid_shape')
        for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
            _reject(lambda: codec.decode_custody_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
        for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
            _reject(lambda: codec.decode_custody_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*args, **kwargs):
        calls.append(1)
        return original_loads(*args, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_custody_receipt_record(frame, *_custody_args()), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_custody_receipt_record(b' ' * 4096, *_custody_args()), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_custody_receipt_record(b'{"a":{"b":{}}}', *_custody_args()), 'invalid_shape')
        assert len(calls) == 2
        _custody_accept(_custody())
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _custody_reject(dict(_custody(), schema_version=text), 'invalid_value')
        oversized = dict(_custody(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_custody_receipt_record(oversized, *_custody_args()), 'invalid_value')
        _reject(lambda: codec.decode_custody_receipt_record(_wire(oversized), *_custody_args()), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent descriptor expectations; do not import production schema tables.
DESC_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
DESC_PAYLOAD_TYPES = (
    ('access_mode', 'enum'), ('close_on_exec', 'true'), ('device', 'integer'), ('fd_number', 'integer'),
    ('holder_instance_id', 'uuid'), ('inode', 'integer'), ('object_kind', 'enum'),
    ('peer_instance_id', 'uuid?'), ('process_receipt_id', 'uuid'), ('seals', 'enum'), ('transfer_id', 'uuid?'),
)
DESC_OBJECTS = ('credential_memfd', 'connected_socket', 'seqpacket', 'pipe', 'null_sink',
                'authority_file', 'display_socket', 'other_pinned_bootstrap_object')
DESC_ALLOWED_ROLES = ('supervisor', 'driver', 'fixture_source', 'connector', 'operation_worker')
DESC_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                    'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
DESC_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _descriptor(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='descriptor_identity', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(access_mode='read_only', close_on_exec=True, device=0, fd_number=0,
            holder_instance_id=OTHER, inode=0, object_kind='pipe', peer_instance_id=None,
            process_receipt_id=SUBJECT, seals='none', transfer_id=None))


def _descriptor_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _descriptor_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_descriptor_receipt_record(record, *args) == wire
    decoded = codec.decode_descriptor_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _descriptor_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _descriptor_args(operation)
    _reject(lambda: codec.encode_descriptor_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record), *args), decode_code or code)


def test_descriptor_receipt_record_canonical_examples():
    assert len(DESC_ENVELOPE_TYPES) == 14 and len(DESC_PAYLOAD_TYPES) == 11
    assert len(DESC_KNOWN_ROLES) == 11 and len(DESC_ALLOWED_ROLES) == 5
    for operation in (None, SUBJECT):
        for phase in DESC_PHASES:
            record = dict(_descriptor(operation), phase=phase)
            assert set(record) == {k for k, _ in DESC_ENVELOPE_TYPES}
            assert set(record['payload']) == {k for k, _ in DESC_PAYLOAD_TYPES}
            first, second = _descriptor_accept(record), _descriptor_accept(record)
            first['payload'].clear()
            first['receipt_id'] = 'changed'
            assert second == record
            reversed_record = dict(reversed(tuple(record.items())))
            reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
            assert codec.encode_descriptor_receipt_record(reversed_record, *_descriptor_args(operation)) == _wire(record)
    record = _descriptor()
    assert record['issuer_instance_id'] != record['payload']['holder_instance_id']
    _descriptor_accept(record)
    record['issuer_instance_id'] = record['payload']['holder_instance_id']
    _descriptor_accept(record)
    for key, typ in DESC_PAYLOAD_TYPES:
        if typ.startswith('uuid'):
            record['payload'][key] = SUBJECT
    _descriptor_accept(record)


def test_descriptor_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _descriptor_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_descriptor_receipt_record(DictHook(_descriptor()), *_descriptor_args()), 'invalid_shape')
    for nested, fields in ((False, DESC_ENVELOPE_TYPES), (True, DESC_PAYLOAD_TYPES)):
        record = _descriptor()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _descriptor_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _descriptor()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _descriptor_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?') or bad is True and typ == 'true':
                    continue
                record = _descriptor()
                target = record['payload'] if nested else record
                target[key] = bad
                _descriptor_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _descriptor()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else BoolHook() if typ == 'true' else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_descriptor_receipt_record(record, *_descriptor_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _descriptor()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_descriptor_receipt_record(record, *_descriptor_args()), 'invalid_shape')


def test_descriptor_receipt_record_variant_and_nullability():
    for role in DESC_KNOWN_ROLES:
        record = dict(_descriptor(), issuer_role=role)
        if role in DESC_ALLOWED_ROLES:
            _descriptor_accept(record)
        else:
            _descriptor_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _descriptor_reject(dict(_descriptor(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'socket_custody', 'source_custody', 'graph_closure', 'RAW_SENTINEL', ''):
        _descriptor_reject(dict(_descriptor(), kind=kind), 'invalid_value')
    for kind in DESC_OBJECTS:
        for access in ('read_only', 'write_only', 'read_write'):
            for seals in ('none', 'write_grow_shrink_seal'):
                record = _descriptor()
                record['payload'].update(object_kind=kind, access_mode=access, seals=seals)
                _descriptor_accept(record)
        # Syntax acceptance does not prove the required manifest/slot eligibility.
        for peer in (None, SUBJECT):
            for transfer in (None, OTHER):
                record = _descriptor()
                record['payload'].update(object_kind=kind, peer_instance_id=peer, transfer_id=transfer)
                _descriptor_accept(record)
    for key, values in {'object_kind': ('socket', 'RAW_SENTINEL'), 'access_mode': ('readonly', 'READ_ONLY'),
                        'seals': ('write_grow_shrink', ''), 'close_on_exec': (False, 0, 1, 'true')}.items():
        for bad in values:
            record = _descriptor()
            record['payload'][key] = bad
            _descriptor_reject(record, 'invalid_value')


def test_descriptor_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _descriptor_accept(dict(_descriptor(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _descriptor_reject(dict(_descriptor(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, DESC_ENVELOPE_TYPES), (True, DESC_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _descriptor()
                target = record['payload'] if nested else record
                target[key] = bad
                _descriptor_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _descriptor_accept(dict(_descriptor(), runtime_lock_sha256=value))
    for key, maximum in (('fd_number', 2147483647), ('device', 18446744073709551615),
                         ('inode', 18446744073709551615)):
        for value in (0, 204, 205, maximum):
            record = _descriptor()
            record['payload'][key] = value
            _descriptor_accept(record)
        for value in (-1, maximum + 1, True, False, 0.0):
            record = _descriptor()
            record['payload'][key] = value
            _descriptor_reject(record, 'invalid_value')


def test_descriptor_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _descriptor(operation)
        args = _descriptor_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_descriptor_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_descriptor_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_descriptor_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_descriptor_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_descriptor_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'broker'
        _reject(lambda: codec.encode_descriptor_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_descriptor_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_descriptor_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _descriptor()
    wire = _wire(record)
    args = _descriptor_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_descriptor_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"transfer_id":null,')):
        _reject(lambda: codec.decode_descriptor_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_descriptor_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_descriptor_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_descriptor_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_descriptor_receipt_record(b' ' * 4096, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_descriptor_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _descriptor_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _descriptor_reject(dict(_descriptor(), schema_version=text), 'invalid_value')
        oversized = dict(_descriptor(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_descriptor_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_descriptor_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent process expectations; no production schema-derived expected values.
PROC_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
PROC_PAYLOAD_TYPES = (
    ('boot_id', 'uuid'), ('effective_capabilities', 'mask'), ('gid', 'integer'),
    ('instance_id', 'uuid'), ('no_new_privileges', 'true'),
    ('observer_pid_namespace_inode', 'integer'), ('parent_instance_id', 'uuid?'),
    ('pid_in_observer_namespace', 'integer'), ('pid_in_subject_namespace', 'integer'),
    ('pidfd_reference', 'uuid'), ('role', 'enum'), ('runtime_image_sha256', 'hash'),
    ('start_ticks', 'integer'), ('subject_pid_namespace_inode', 'integer'),
    ('task_count', 'integer'), ('uid', 'integer'),
)
PROC_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                    'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
PROC_CHILD_ROLES = ('broker', 'reviewer', 'fixture_source', 'connector', 'operation_worker',
                    'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
PROC_TASK_MAXIMA = {'supervisor': 1, 'broker': 2, 'reviewer': 2, 'fixture_source': 1,
                   'connector': 1, 'operation_worker': 1, 'release_guard': 1,
                   'owned_service': 1, 'graphical_display': 8, 'fixture_probe': 1}
PROC_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _process(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='process_identity', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(boot_id=OTHER, effective_capabilities='0000000000000000', gid=0,
            instance_id=OTHER, no_new_privileges=True, observer_pid_namespace_inode=0,
            parent_instance_id=None, pid_in_observer_namespace=1, pid_in_subject_namespace=1,
            pidfd_reference=SUBJECT, role='broker', runtime_image_sha256='f' * 64,
            start_ticks=0, subject_pid_namespace_inode=0, task_count=1, uid=0))


PROC_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-1234567'
    b'89abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor","kind"'
    b':"process_identity","observed_monotonic_ns":0,"observer_session_id":"22345678-1234-4234-9234-1234567'
    b'89abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"boot_id":"22345678-1234-423'
    b'4-9234-123456789abc","effective_capabilities":"0000000000000000","gid":0,"instance_id":"22345678-123'
    b'4-4234-9234-123456789abc","no_new_privileges":true,"observer_pid_namespace_inode":0,"parent_instance'
    b'_id":null,"pid_in_observer_namespace":1,"pid_in_subject_namespace":1,"pidfd_reference":"12345678-123'
    b'4-4234-9234-123456789abc","role":"broker","runtime_image_sha256":"ffffffffffffffffffffffffffffffffff'
    b'ffffffffffffffffffffffffffffff","start_ticks":0,"subject_pid_namespace_inode":0,"task_count":1,"uid"'
    b':0},"phase":"ready","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt-'
    b'v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _process_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _process_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_process_receipt_record(record, *args) == wire
    decoded = codec.decode_process_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _process_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _process_args(operation)
    _reject(lambda: codec.encode_process_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_process_receipt_record(_wire(record), *args), decode_code or code)


def test_process_receipt_record_canonical_examples():
    assert len(PROC_ENVELOPE_TYPES) == 14 and len(PROC_PAYLOAD_TYPES) == 16
    assert len(PROC_KNOWN_ROLES) == 11 and len(PROC_CHILD_ROLES) == 9
    assert codec.encode_process_receipt_record(_process(), *_process_args()) == PROC_CANONICAL_BYTES
    assert codec.decode_process_receipt_record(PROC_CANONICAL_BYTES, *_process_args()) == _process()
    for operation in (None, SUBJECT):
        for parent in (None, SUBJECT):
            for phase in PROC_PHASES:
                record = dict(_process(operation), phase=phase)
                record['payload']['parent_instance_id'] = parent
                assert set(record) == {k for k, _ in PROC_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in PROC_PAYLOAD_TYPES}
                first, second = _process_accept(record), _process_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_process_receipt_record(reversed_record, *_process_args(operation)) == _wire(record)
    record = _process()
    for key, typ in PROC_PAYLOAD_TYPES:
        if typ.startswith('uuid'):
            record['payload'][key] = SUBJECT
    # Equal/repeated IDs and nullable parents are syntax, not proved live parentage.
    _process_accept(record)
    record['payload']['parent_instance_id'] = OTHER
    _process_accept(record)


def test_process_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _process_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_process_receipt_record(DictHook(_process()), *_process_args()), 'invalid_shape')
    for nested, fields in ((False, PROC_ENVELOPE_TYPES), (True, PROC_PAYLOAD_TYPES)):
        record = _process()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _process_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _process()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _process_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?') or bad is True and typ == 'true':
                    continue
                record = _process()
                target = record['payload'] if nested else record
                target[key] = bad
                _process_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _process()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else BoolHook() if typ == 'true' else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_process_receipt_record(record, *_process_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _process()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_process_receipt_record(record, *_process_args()), 'invalid_shape')


def test_process_receipt_record_role_capability_and_task_relations():
    accepted = []
    for issuer in PROC_KNOWN_ROLES:
        for role in PROC_KNOWN_ROLES:
            record = dict(_process(), issuer_role=issuer)
            record['payload']['role'] = role
            permitted = (issuer == 'driver' and role == 'supervisor'
                         or issuer == 'supervisor' and role in PROC_CHILD_ROLES)
            if permitted:
                _process_accept(record)
                accepted.append((issuer, role))
            else:
                _process_reject(record, 'invalid_result')
    assert len(accepted) == 10
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _process_reject(dict(_process(), **{key: bad}), 'invalid_value')
    for issuer in PROC_KNOWN_ROLES:
        record = dict(_process(), issuer_role=issuer)
        record['payload']['role'] = 'unknown'
        _process_reject(record, 'invalid_value')
    for kind in ('descriptor_identity', 'socket_custody', 'source_custody', 'graph_closure', 'RAW_SENTINEL', ''):
        _process_reject(dict(_process(), kind=kind), 'invalid_value')
    for role, maximum in PROC_TASK_MAXIMA.items():
        record = dict(_process(), issuer_role='driver' if role == 'supervisor' else 'supervisor')
        record['payload']['role'] = role
        for count in (1, maximum):
            record['payload']['task_count'] = count
            _process_accept(record)
        record['payload']['task_count'] = maximum + 1
        _process_reject(record, 'invalid_value' if maximum == 8 else 'invalid_result')
        record['payload']['task_count'] = 1
        for mask in ('0000000000000000', '0000000000000001', '0123456789abcdef', 'ffffffffffffffff'):
            record['payload']['effective_capabilities'] = mask
            if role == 'supervisor' or mask == '0000000000000000':
                _process_accept(record)
            else:
                _process_reject(record, 'invalid_result')
        for mask in ('', '0' * 15, '0' * 17, 'F' * 16, 'g' * 16, '0' * 16 + '\n',
                     '0x' + '0' * 14, '0' * 16 + 'x', 'x' + '0' * 16, '0' * 100000):
            record['payload']['effective_capabilities'] = mask
            _reject(lambda: codec.encode_process_receipt_record(record, *_process_args()), 'invalid_value')
            _reject(lambda: codec.decode_process_receipt_record(_wire(record), *_process_args()),
                    'invalid_encoding' if len(mask) > 4096 else 'invalid_value')
    record = _process()
    record['payload']['task_count'] = 2
    _process_accept(record)  # Broker2 does not grant concurrent/recovery eligibility.
    record['payload']['role'] = 'graphical_display'
    for count in (1, 8):
        record['payload']['task_count'] = count
        _process_accept(record)
    for count in (0, 9, True, False, 1.0):
        record['payload']['task_count'] = count
        _process_reject(record, 'invalid_value')


def test_process_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _process_accept(dict(_process(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _process_reject(dict(_process(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, PROC_ENVELOPE_TYPES), (True, PROC_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _process()
                target = record['payload'] if nested else record
                target[key] = bad
                _process_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _process_accept(dict(_process(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('pid_in_observer_namespace', 1, 2147483647), ('pid_in_subject_namespace', 1, 2147483647),
            ('observer_pid_namespace_inode', 0, 18446744073709551615),
            ('subject_pid_namespace_inode', 0, 18446744073709551615), ('start_ticks', 0, 18446744073709551615),
            ('uid', 0, 4294967294), ('gid', 0, 4294967294)):
        for value in (minimum, 11, 12, maximum):
            record = _process()
            record['payload'][key] = value
            _process_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _process()
            record['payload'][key] = value
            _process_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        record = _process()
        record['payload']['runtime_image_sha256'] = value
        _process_accept(record)
    # Runtime PID1/namespace binding is not inferred from a claimed supervisor role.
    record = dict(_process(), issuer_role='driver')
    record['payload'].update(role='supervisor', pid_in_subject_namespace=2147483647)
    _process_accept(record)


def test_process_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _process(operation)
        args = _process_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_process_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_process_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_process_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_process_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_process_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_process_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_process_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_process_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_process_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'broker'
        _reject(lambda: codec.encode_process_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_process_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_process_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _process()
    wire = _wire(record)
    args = _process_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_process_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"parent_instance_id":null,')):
        _reject(lambda: codec.decode_process_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_process_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_process_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_process_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_process_receipt_record(b' ' * 4096, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_process_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _process_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _process_reject(dict(_process(), schema_version=text), 'invalid_value')
        oversized = dict(_process(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_process_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_process_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent termination expectations; do not import production schema tables.
TERM_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
TERM_PAYLOAD_TYPES = (
    ('birth_process_receipt_id', 'uuid'), ('exit_code', 'enum'), ('exit_status', 'integer'),
    ('instance_id', 'uuid'), ('monitor_session_id', 'uuid'), ('pidfd_reference', 'uuid'),
    ('reaped_monotonic_ns', 'integer'), ('si_pid', 'integer'), ('si_signo', 'enum'), ('si_uid', 'integer'),
)
TERM_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                   'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
TERM_ALLOWED_ROLES = ('driver', 'supervisor')
TERM_EXIT_CODES = ('CLD_EXITED', 'CLD_KILLED', 'CLD_DUMPED')
TERM_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _termination(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='monitor_termination', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(birth_process_receipt_id=OTHER, exit_code='CLD_EXITED', exit_status=0,
            instance_id=OTHER, monitor_session_id=SUBJECT, pidfd_reference=SUBJECT,
            reaped_monotonic_ns=0, si_pid=1, si_signo='SIGCHLD', si_uid=0))


TERM_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-1234567'
    b'89abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor","kind"'
    b':"monitor_termination","observed_monotonic_ns":0,"observer_session_id":"22345678-1234-4234-9234-1234'
    b'56789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"birth_process_receipt_id'
    b'":"22345678-1234-4234-9234-123456789abc","exit_code":"CLD_EXITED","exit_status":0,"instance_id":"223'
    b'45678-1234-4234-9234-123456789abc","monitor_session_id":"12345678-1234-4234-9234-123456789abc","pidf'
    b'd_reference":"12345678-1234-4234-9234-123456789abc","reaped_monotonic_ns":0,"si_pid":1,"si_signo":"S'
    b'IGCHLD","si_uid":0},"phase":"ready","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_loc'
    b'k_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-p'
    b'hysical-receipt-v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _termination_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _termination_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_termination_receipt_record(record, *args) == wire
    decoded = codec.decode_termination_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _termination_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _termination_args(operation)
    _reject(lambda: codec.encode_termination_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_termination_receipt_record(_wire(record), *args), decode_code or code)


def test_termination_receipt_record_canonical_examples():
    assert len(TERM_ENVELOPE_TYPES) == 14 and len(TERM_PAYLOAD_TYPES) == 10
    assert len(TERM_KNOWN_ROLES) == 11 and len(TERM_ALLOWED_ROLES) == 2
    assert codec.encode_termination_receipt_record(_termination(), *_termination_args()) == TERM_CANONICAL_BYTES
    assert codec.decode_termination_receipt_record(TERM_CANONICAL_BYTES, *_termination_args()) == _termination()
    for operation in (None, SUBJECT):
        for phase in TERM_PHASES:
            record = dict(_termination(operation), phase=phase)
            assert set(record) == {k for k, _ in TERM_ENVELOPE_TYPES}
            assert set(record['payload']) == {k for k, _ in TERM_PAYLOAD_TYPES}
            first, second = _termination_accept(record), _termination_accept(record)
            first['payload'].clear()
            first['receipt_id'] = 'changed'
            assert second == record
            reversed_record = dict(reversed(tuple(record.items())))
            reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
            assert codec.encode_termination_receipt_record(reversed_record, *_termination_args(operation)) == _wire(record)
    record = _termination()
    assert record['payload']['monitor_session_id'] != record['observer_session_id']
    _termination_accept(record)
    record['payload']['monitor_session_id'] = record['observer_session_id']
    _termination_accept(record)
    for key, typ in TERM_PAYLOAD_TYPES:
        if typ == 'uuid':
            record['payload'][key] = SUBJECT
    # Repeated/equal IDs are representable claims, not live ancestry evidence.
    _termination_accept(record)
    for observed, reaped in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                             (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_termination(), observed_monotonic_ns=observed)
        record['payload']['reaped_monotonic_ns'] = reaped
        _termination_accept(record)


def test_termination_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _termination_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_termination_receipt_record(DictHook(_termination()), *_termination_args()), 'invalid_shape')
    for nested, fields in ((False, TERM_ENVELOPE_TYPES), (True, TERM_PAYLOAD_TYPES)):
        record = _termination()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _termination_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _termination()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _termination_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?') or bad is True and typ == 'true':
                    continue
                record = _termination()
                target = record['payload'] if nested else record
                target[key] = bad
                _termination_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _termination()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else BoolHook() if typ == 'true' else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_termination_receipt_record(record, *_termination_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _termination()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_termination_receipt_record(record, *_termination_args()), 'invalid_shape')


def test_termination_receipt_record_issuer_and_exit_codes():
    for issuer in TERM_KNOWN_ROLES:
        record = dict(_termination(), issuer_role=issuer)
        if issuer in TERM_ALLOWED_ROLES:
            _termination_accept(record)
        else:
            _termination_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _termination_reject(dict(_termination(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'graph_closure', 'recovery_lifecycle', 'RAW_SENTINEL', ''):
        _termination_reject(dict(_termination(), kind=kind), 'invalid_value')
    for issuer in TERM_ALLOWED_ROLES:
        for code in TERM_EXIT_CODES:
            for status in (0, 1, 127, 255):
                record = dict(_termination(), issuer_role=issuer)
                record['payload'].update(exit_code=code, exit_status=status)
                _termination_accept(record)
    # These claims never establish successful source/connector closure.
    for key, values in {
            'exit_code': ('CLD_STOPPED', 'CLD_CONTINUED', 'CLD_TRAPPED', 'cld_exited', 'RAW_SENTINEL', ''),
            'si_signo': ('SIGTERM', 'SIGKILL', 'sigchld', '17', 17, 0, '', 'SIGCHLD\n')}.items():
        for bad in values:
            record = _termination()
            record['payload'][key] = bad
            _termination_reject(record, 'invalid_value')
    record = dict(_termination(), issuer_role='broker')
    record['payload']['exit_code'] = 'unknown'
    _termination_reject(record, 'invalid_value')


def test_termination_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _termination_accept(dict(_termination(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _termination_reject(dict(_termination(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, TERM_ENVELOPE_TYPES), (True, TERM_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _termination()
                target = record['payload'] if nested else record
                target[key] = bad
                _termination_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _termination_accept(dict(_termination(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('exit_status', 0, 255), ('reaped_monotonic_ns', 0, 9223372036854775807),
            ('si_pid', 1, 2147483647), ('si_uid', 0, 4294967294)):
        for value in (minimum, 10, 11, maximum):
            record = _termination()
            record['payload'][key] = value
            _termination_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _termination()
            record['payload'][key] = value
            _termination_reject(record, 'invalid_value')


def test_termination_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _termination(operation)
        args = _termination_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_termination_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_termination_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_termination_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_termination_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_termination_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_termination_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_termination_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_termination_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_termination_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'broker'
        _reject(lambda: codec.encode_termination_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_termination_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_termination_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _termination()
    wire = _wire(record)
    args = _termination_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_termination_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"birth_process_receipt_id":null,')):
        _reject(lambda: codec.decode_termination_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_termination_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_termination_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_termination_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_termination_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_termination_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _termination_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _termination_reject(dict(_termination(), schema_version=text), 'invalid_value')
        oversized = dict(_termination(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_termination_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_termination_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent literal graph-closure expectations; no production-table imports.
GC_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
GC_PAYLOAD_TYPES = (
    ('expected_processes', 'integer'), ('graph_id', 'uuid'), ('graph_manifest_sha256', 'hash'),
    ('member_process_receipt_ids', 'list'), ('outstanding_transfers', 'integer'),
    ('reaped_processes', 'integer'), ('reason', 'enum'), ('remaining_descriptors', 'integer'),
    ('scope', 'enum'), ('validated_receipt_set_sha256', 'hash'),
)
GC_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
            'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
GC_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')
GC_REASONS = ('operation_terminal', 'owner_recovery')


def _graph_closure(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='graph_closure', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(expected_processes=2, graph_id=CUST_GRAPH, graph_manifest_sha256='b' * 64,
            member_process_receipt_ids=[OTHER, SUBJECT], outstanding_transfers=0, reaped_processes=2,
            reason='operation_terminal', remaining_descriptors=0,
            scope='owner_graph' if operation is None else 'operation_graph',
            validated_receipt_set_sha256='c' * 64))


GC_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"graph_closure","observed_monotonic_ns":0,"observer_session_id":"22345678-1234-4234-923'
    b'4-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"expected_proce'
    b'sses":2,"graph_id":"72345678-1234-4234-9234-123456789abc","graph_manifest_sha256":"bbbbbbbbbbbbb'
    b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","member_process_receipt_ids":["22345678-123'
    b'4-4234-9234-123456789abc","12345678-1234-4234-9234-123456789abc"],"outstanding_transfers":0,"rea'
    b'ped_processes":2,"reason":"operation_terminal","remaining_descriptors":0,"scope":"operation_grap'
    b'h","validated_receipt_set_sha256":"ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
    b'ccc"},"phase":"ready","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":'
    b'"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physica'
    b'l-receipt-v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _graph_closure_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _graph_closure_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_graph_closure_receipt_record(record, *args) == wire
    decoded = codec.decode_graph_closure_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert type(decoded['payload']['member_process_receipt_ids']) is list
    assert decoded['payload'] is not record['payload']
    assert decoded['payload']['member_process_receipt_ids'] is not record['payload']['member_process_receipt_ids']
    return decoded


def _graph_closure_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _graph_closure_args(operation)
    _reject(lambda: codec.encode_graph_closure_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record), *args), decode_code or code)


def test_graph_closure_receipt_record_canonical_examples():
    assert len(GC_ENVELOPE_TYPES) == 14 and len(GC_PAYLOAD_TYPES) == 10 and len(GC_ROLES) == 11
    assert codec.encode_graph_closure_receipt_record(_graph_closure(), *_graph_closure_args()) == GC_CANONICAL_BYTES
    assert codec.decode_graph_closure_receipt_record(GC_CANONICAL_BYTES, *_graph_closure_args()) == _graph_closure()
    for operation in (None, SUBJECT):
        for reason in GC_REASONS:
            for phase in GC_PHASES:
                record = dict(_graph_closure(operation), phase=phase)
                record['payload']['reason'] = reason
                assert set(record) == {k for k, _ in GC_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in GC_PAYLOAD_TYPES}
                first, second = _graph_closure_accept(record), _graph_closure_accept(record)
                first['payload']['member_process_receipt_ids'].clear()
                first['receipt_id'] = 'changed'
                assert second == record and record['payload']['member_process_receipt_ids'] == [OTHER, SUBJECT]
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_graph_closure_receipt_record(reversed_record, *_graph_closure_args(operation)) == _wire(record)
    record = _graph_closure()
    record['payload']['graph_manifest_sha256'] = record['payload']['validated_receipt_set_sha256']
    # Equal digests and IDs across unlike domains are representable, not live proof.
    _graph_closure_accept(record)
    record['payload']['member_process_receipt_ids'] = [SUBJECT, OTHER]
    assert _wire(record) != GC_CANONICAL_BYTES
    assert _graph_closure_accept(record)['payload']['member_process_receipt_ids'] == [SUBJECT, OTHER]


def test_graph_closure_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class ListHook(list):
        def __len__(self):
            raise AssertionError('hook reached')
        def __iter__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class ElementHook(str):
        def __hash__(self):
            raise AssertionError('hash hook reached')
        def __eq__(self, other):
            raise AssertionError('equality hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _graph_closure_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_graph_closure_receipt_record(DictHook(_graph_closure()), *_graph_closure_args()), 'invalid_shape')
    for nested, fields in ((False, GC_ENVELOPE_TYPES), (True, GC_PAYLOAD_TYPES)):
        record = _graph_closure()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _graph_closure_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _graph_closure()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _graph_closure_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?') or typ == 'list' and bad == []:
                    continue
                record = _graph_closure()
                target = record['payload'] if nested else record
                target[key] = bad
                code = 'invalid_shape' if typ in ('object', 'list') else 'invalid_value'
                _graph_closure_reject(record, code,
                    decode_code='invalid_value' if typ in ('object', 'list') and type(bad) is float else None)
            record = _graph_closure()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else ListHook() if typ == 'list'
                           else IntHook(1) if typ == 'integer' else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_graph_closure_receipt_record(record, *_graph_closure_args()),
                    'invalid_shape' if typ in ('object', 'list') else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _graph_closure()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_graph_closure_receipt_record(record, *_graph_closure_args()), 'invalid_shape')
    record = _graph_closure()
    record['payload']['member_process_receipt_ids'] = (OTHER, SUBJECT)
    _reject(lambda: codec.encode_graph_closure_receipt_record(record, *_graph_closure_args()), 'invalid_shape')
    for item in (None, True, 1, 1.0, [], {}, 'RAW_SENTINEL'):
        record = _graph_closure()
        record['payload']['member_process_receipt_ids'][0] = item
        _graph_closure_reject(record, 'invalid_value',
            decode_code='invalid_encoding' if type(item) in (list, dict) else None)
    for item in (StringHook(SUBJECT), ElementHook(SUBJECT), IntHook(1)):
        record = _graph_closure()
        record['payload']['member_process_receipt_ids'] = [item, item]
        _reject(lambda: codec.encode_graph_closure_receipt_record(record, *_graph_closure_args()), 'invalid_value')


def test_graph_closure_receipt_record_membership_and_scope_relations():
    for role in GC_ROLES:
        record = dict(_graph_closure(), issuer_role=role)
        if role == 'supervisor':
            _graph_closure_accept(record)
        else:
            _graph_closure_reject(record, 'invalid_result')
    for operation in (None, SUBJECT):
        record = _graph_closure(operation)
        record['payload']['scope'] = 'operation_graph' if operation is None else 'owner_graph'
        _graph_closure_reject(record, 'invalid_result', operation)
        for expected, reaped in ((1, 2), (2, 1), (1, 1), (0, 2), (2, 0), (11, 11)):
            record = _graph_closure(operation)
            record['payload'].update(expected_processes=expected, reaped_processes=reaped)
            _graph_closure_reject(record, 'invalid_result', operation)
    record = _graph_closure()
    record['payload']['graph_id'] = OTHER
    _graph_closure_reject(record, 'invalid_result')
    for members in ([SUBJECT, SUBJECT], [SUBJECT, OTHER, SUBJECT]):
        record = _graph_closure()
        record['payload'].update(member_process_receipt_ids=members,
            expected_processes=len(members), reaped_processes=len(members))
        _graph_closure_reject(record, 'invalid_value')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _graph_closure_reject(dict(_graph_closure(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'recovery_closure_binding', 'RAW_SENTINEL', ''):
        _graph_closure_reject(dict(_graph_closure(), kind=kind), 'invalid_value')
    for key, bad in (('scope', 'execution_graph'), ('scope', 'OWNER_GRAPH'),
                     ('reason', 'completed'), ('reason', 'OWNER_RECOVERY')):
        record = _graph_closure()
        record['payload'][key] = bad
        _graph_closure_reject(record, 'invalid_value')
    record = dict(_graph_closure(), issuer_role='broker')
    record['payload']['reason'] = 'unknown'
    _graph_closure_reject(record, 'invalid_value')


def test_graph_closure_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _graph_closure_accept(dict(_graph_closure(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _graph_closure_reject(dict(_graph_closure(), observed_monotonic_ns=value), 'invalid_value')
    for count in range(12):
        for operation in (None, SUBJECT):
            record = _graph_closure(operation)
            members = [f'{index:08x}-1234-4234-9234-123456789abc' for index in reversed(range(count))]
            record['payload'].update(expected_processes=count, reaped_processes=count, member_process_receipt_ids=members)
            assert _graph_closure_accept(record)['payload']['member_process_receipt_ids'] == members
    for key, maximum in (('expected_processes', 11), ('reaped_processes', 11),
                         ('remaining_descriptors', 0), ('outstanding_transfers', 0)):
        for bad in (-1, maximum + 1, True, False, 0.0):
            record = _graph_closure()
            record['payload'][key] = bad
            _graph_closure_reject(record, 'invalid_value')
    for count in (12, 100000):
        record = _graph_closure()
        record['payload']['member_process_receipt_ids'] = [None] * count
        _reject(lambda: codec.encode_graph_closure_receipt_record(record, *_graph_closure_args()), 'invalid_value')
        if count == 12:
            _graph_closure_reject(record, 'invalid_value')
    for nested, fields in ((False, GC_ENVELOPE_TYPES), (True, GC_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash', 'list'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _graph_closure()
                target = record['payload'] if nested else record
                target[key] = [bad, OTHER] if typ == 'list' else bad
                _graph_closure_reject(record, 'invalid_value')
            if typ == 'hash':
                for value in ('0' * 64, 'f' * 64):
                    record = _graph_closure()
                    target = record['payload'] if nested else record
                    target[key] = value
                    _graph_closure_accept(record)


def test_graph_closure_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _graph_closure(operation)
        args = _graph_closure_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_graph_closure_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_graph_closure_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_graph_closure_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_graph_closure_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_graph_closure_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['payload']['graph_id'] = OTHER
        _reject(lambda: codec.encode_graph_closure_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_graph_closure_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _graph_closure()
    wire = _wire(record)
    args = _graph_closure_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]', wire.replace(_wire(record['payload']['member_process_receipt_ids']), b'[[]]')):
        error = _reject(lambda: codec.decode_graph_closure_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"expected_processes":null,')):
        _reject(lambda: codec.decode_graph_closure_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_graph_closure_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_graph_closure_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 4097, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]', wire.replace(_wire(record['payload']['member_process_receipt_ids']), b'[[]]')):
            _reject(lambda: codec.decode_graph_closure_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_graph_closure_receipt_record(b' ' * 4096, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_graph_closure_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _graph_closure_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _graph_closure_reject(dict(_graph_closure(), schema_version=text), 'invalid_value')
        oversized = dict(_graph_closure(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_graph_closure_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_graph_closure_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent recovery-binding expectations; no production-table imports.
RB_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RB_PAYLOAD_TYPES = (
    ('activation_id', 'uuid'), ('challenge_id', 'uuid'), ('consumer_owner_id', 'uuid'),
    ('consumer_session_id', 'uuid'), ('evaluated_monotonic_ns', 'integer'),
    ('graph_closure_receipt_id', 'uuid'), ('monitor_session_id', 'uuid'),
    ('root_aliases_closed', 'true'), ('subject_graph_id', 'uuid'),
    ('terminal_pidfds_verified', 'true'), ('termination_receipt_ids', 'list'),
    ('transfers_empty', 'true'),
)
RB_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
            'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RB_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_binding(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_closure_binding', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='closed', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(activation_id=SUBJECT, challenge_id=OTHER, consumer_owner_id=SUBJECT,
            consumer_session_id=OTHER, evaluated_monotonic_ns=0, graph_closure_receipt_id=OTHER,
            monitor_session_id=SUBJECT, root_aliases_closed=True, subject_graph_id=CUST_GRAPH,
            terminal_pidfds_verified=True, termination_receipt_ids=[SUBJECT, OTHER], transfers_empty=True))


RB_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_closure_binding","observed_monotonic_ns":0,"observer_session_id":"22345678-12'
    b'34-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"act'
    b'ivation_id":"12345678-1234-4234-9234-123456789abc","challenge_id":"22345678-1234-4234-9234-12345'
    b'6789abc","consumer_owner_id":"12345678-1234-4234-9234-123456789abc","consumer_session_id":"22345'
    b'678-1234-4234-9234-123456789abc","evaluated_monotonic_ns":0,"graph_closure_receipt_id":"22345678'
    b'-1234-4234-9234-123456789abc","monitor_session_id":"12345678-1234-4234-9234-123456789abc","root_'
    b'aliases_closed":true,"subject_graph_id":"72345678-1234-4234-9234-123456789abc","terminal_pidfds_'
    b'verified":true,"termination_receipt_ids":["12345678-1234-4234-9234-123456789abc","22345678-1234-'
    b'4234-9234-123456789abc"],"transfers_empty":true},"phase":"closed","receipt_id":"82345678-1234-42'
    b'34-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaa","schema_version":"s43-physical-receipt-v1","subject_owner_id":"62345678-1234-4234'
    b'-9234-123456789abc"}'
)


def _recovery_binding_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_binding_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_closure_binding_record(record, *args) == wire
    decoded = codec.decode_recovery_closure_binding_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert type(decoded['payload']['termination_receipt_ids']) is list
    assert decoded['payload'] is not record['payload']
    assert decoded['payload']['termination_receipt_ids'] is not record['payload']['termination_receipt_ids']
    return decoded


def _recovery_binding_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_binding_args(operation)
    _reject(lambda: codec.encode_recovery_closure_binding_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record), *args), decode_code or code)


def test_recovery_closure_binding_record_canonical_examples():
    assert len(RB_ENVELOPE_TYPES) == 14 and len(RB_PAYLOAD_TYPES) == 12 and len(RB_ROLES) == 11
    assert codec.encode_recovery_closure_binding_record(_recovery_binding(), *_recovery_binding_args()) == RB_CANONICAL_BYTES
    assert codec.decode_recovery_closure_binding_record(RB_CANONICAL_BYTES, *_recovery_binding_args()) == _recovery_binding()
    for operation in (None, SUBJECT):
        for value in (0, 1, 9223372036854775807):
            record = dict(_recovery_binding(operation), observed_monotonic_ns=value)
            record['payload']['evaluated_monotonic_ns'] = value
            assert set(record) == {k for k, _ in RB_ENVELOPE_TYPES}
            assert set(record['payload']) == {k for k, _ in RB_PAYLOAD_TYPES}
            first, second = _recovery_binding_accept(record), _recovery_binding_accept(record)
            first['payload']['termination_receipt_ids'].clear()
            first['receipt_id'] = 'changed'
            assert second == record and record['payload']['termination_receipt_ids'] == [SUBJECT, OTHER]
            reversed_record = dict(reversed(tuple(record.items())))
            reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
            assert codec.encode_recovery_closure_binding_record(reversed_record, *_recovery_binding_args(operation)) == _wire(record)
    # These representable equal/distinct claims are not live recovery eligibility.
    for owner in (SUBJECT, CUST_OWNER):
        for monitor in (SUBJECT, OTHER):
            record = _recovery_binding()
            record['payload'].update(consumer_owner_id=owner, monitor_session_id=monitor,
                activation_id=SUBJECT, challenge_id=SUBJECT, graph_closure_receipt_id=SUBJECT)
            _recovery_binding_accept(record)


def test_recovery_closure_binding_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class ListHook(list):
        def __len__(self):
            raise AssertionError('hook reached')
        def __iter__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('bool hook reached')
    class ElementHook(str):
        def __hash__(self):
            raise AssertionError('hash hook reached')
        def __eq__(self, other):
            raise AssertionError('equality hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_binding_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_closure_binding_record(DictHook(_recovery_binding()), *_recovery_binding_args()), 'invalid_shape')
    for nested, fields in ((False, RB_ENVELOPE_TYPES), (True, RB_PAYLOAD_TYPES)):
        record = _recovery_binding()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_binding_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_binding()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_binding_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if (bad is None and typ.endswith('?') or typ == 'list' and bad == []
                        or typ == 'true' and bad is True):
                    continue
                record = _recovery_binding()
                target = record['payload'] if nested else record
                target[key] = bad
                code = 'invalid_shape' if typ in ('object', 'list') else 'invalid_value'
                _recovery_binding_reject(record, code,
                    decode_code='invalid_value' if typ in ('object', 'list') and type(bad) is float else None)
            record = _recovery_binding()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else ListHook() if typ == 'list'
                           else IntHook(1) if typ == 'integer' else BoolHook() if typ == 'true'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_closure_binding_record(record, *_recovery_binding_args()),
                    'invalid_shape' if typ in ('object', 'list') else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_binding()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_closure_binding_record(record, *_recovery_binding_args()), 'invalid_shape')
    record = _recovery_binding()
    record['payload']['termination_receipt_ids'] = (OTHER, SUBJECT)
    _reject(lambda: codec.encode_recovery_closure_binding_record(record, *_recovery_binding_args()), 'invalid_shape')
    for item in (None, True, 1, 1.0, [], {}, 'RAW_SENTINEL'):
        record = _recovery_binding()
        record['payload']['termination_receipt_ids'][0] = item
        _recovery_binding_reject(record, 'invalid_value',
            decode_code='invalid_encoding' if type(item) in (list, dict) else None)
    for item in (StringHook(SUBJECT), ElementHook(SUBJECT), IntHook(1)):
        record = _recovery_binding()
        record['payload']['termination_receipt_ids'] = [item, item]
        _reject(lambda: codec.encode_recovery_closure_binding_record(record, *_recovery_binding_args()), 'invalid_value')


def test_recovery_closure_binding_record_relations_and_order():
    for role in RB_ROLES:
        record = dict(_recovery_binding(), issuer_role=role)
        if role == 'supervisor':
            _recovery_binding_accept(record)
        else:
            _recovery_binding_reject(record, 'invalid_result')
    for phase in RB_PHASES:
        record = dict(_recovery_binding(), phase=phase)
        if phase == 'closed':
            _recovery_binding_accept(record)
        else:
            _recovery_binding_reject(record, 'invalid_result')
    for operation in (None, SUBJECT):
        for key, value in (('consumer_session_id', SUBJECT), ('subject_graph_id', OTHER),
                           ('evaluated_monotonic_ns', 1)):
            record = _recovery_binding(operation)
            record['payload'][key] = value
            _recovery_binding_reject(record, 'invalid_result', operation)
        for key, value in (('observer_session_id', SUBJECT), ('graph_id', OTHER), ('observed_monotonic_ns', 1)):
            _recovery_binding_reject(dict(_recovery_binding(operation), **{key: value}), 'invalid_result', operation)
    for members in ([SUBJECT, SUBJECT], [SUBJECT, OTHER, SUBJECT], [OTHER, SUBJECT],
                    [OTHER, SUBJECT, CUST_OWNER], [SUBJECT, CUST_OWNER, OTHER]):
        record = _recovery_binding()
        record['payload']['termination_receipt_ids'] = members
        _recovery_binding_reject(record, 'invalid_value')
        assert record['payload']['termination_receipt_ids'] == members
    for key in ('root_aliases_closed', 'terminal_pidfds_verified', 'transfers_empty'):
        for bad in (False, 0, 1, 'true', 'True', None, 1.0):
            record = _recovery_binding()
            record['payload'][key] = bad
            _recovery_binding_reject(record, 'invalid_value')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_binding_reject(dict(_recovery_binding(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'RAW_SENTINEL', ''):
        _recovery_binding_reject(dict(_recovery_binding(), kind=kind), 'invalid_value')
    record = dict(_recovery_binding(), issuer_role='broker', phase='ready')
    record['payload']['root_aliases_closed'] = False
    _recovery_binding_reject(record, 'invalid_value')


def test_recovery_closure_binding_record_scalar_bounds():
    for key, nested in (('observed_monotonic_ns', False), ('evaluated_monotonic_ns', True)):
        for bad in (-1, 9223372036854775808, True, False, 0.0):
            record = _recovery_binding()
            target = record['payload'] if nested else record
            target[key] = bad
            _recovery_binding_reject(record, 'invalid_value')
    for count in range(1, 11):
        for operation in (None, SUBJECT):
            record = _recovery_binding(operation)
            members = [f'{index:08x}-1234-4234-9234-123456789abc' for index in range(count)]
            record['payload']['termination_receipt_ids'] = members
            assert _recovery_binding_accept(record)['payload']['termination_receipt_ids'] == members
    for count in (0, 11, 100000):
        record = _recovery_binding()
        record['payload']['termination_receipt_ids'] = [None] * count
        _reject(lambda: codec.encode_recovery_closure_binding_record(record, *_recovery_binding_args()), 'invalid_value')
        if count != 100000:
            _recovery_binding_reject(record, 'invalid_value')
    for nested, fields in ((False, RB_ENVELOPE_TYPES), (True, RB_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash', 'list'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_binding()
                target = record['payload'] if nested else record
                target[key] = [bad, OTHER] if typ == 'list' else bad
                _recovery_binding_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_binding_accept(dict(_recovery_binding(), runtime_lock_sha256=value))


def test_recovery_closure_binding_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_binding(operation)
        args = _recovery_binding_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_closure_binding_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_closure_binding_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_closure_binding_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_closure_binding_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_closure_binding_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['payload']['subject_graph_id'] = OTHER
        _reject(lambda: codec.encode_recovery_closure_binding_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_closure_binding_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_binding()
    wire = _wire(record)
    args = _recovery_binding_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]', wire.replace(_wire(record['payload']['termination_receipt_ids']), b'[[]]')):
        error = _reject(lambda: codec.decode_recovery_closure_binding_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"activation_id":null,')):
        _reject(lambda: codec.decode_recovery_closure_binding_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_closure_binding_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_closure_binding_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]', wire.replace(_wire(record['payload']['termination_receipt_ids']), b'[[]]')):
            _reject(lambda: codec.decode_recovery_closure_binding_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_closure_binding_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_closure_binding_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_binding_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_binding_reject(dict(_recovery_binding(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_binding(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_closure_binding_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_closure_binding_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent lifecycle expectations; no production-table imports.
RL_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RL_PAYLOAD_TYPES = (
    ('bootstrap_manifest_sha256', 'hash'), ('fd_layout_sha256', 'hash'),
    ('filter_sha256', 'hash'), ('monitor_session_id', 'uuid'),
    ('observed_monotonic_ns', 'integer'), ('pidfd_reference', 'uuid'),
    ('recovery_instance_id', 'uuid'), ('si_pid', 'integer'), ('si_signo', 'enum'),
    ('si_uid', 'integer'), ('signal', 'enum'), ('state', 'enum'), ('wait_code', 'enum'),
)
RL_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RL_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')
RL_VALID_TUPLES = (('stopped', 'CLD_STOPPED', 'SIGSTOP'),
                   ('precontinue', 'CLD_STOPPED', 'SIGSTOP'), ('continued', 'CLD_CONTINUED', 'SIGCONT'))


def _recovery_lifecycle(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_lifecycle', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(bootstrap_manifest_sha256='b' * 64, fd_layout_sha256='c' * 64,
            filter_sha256='d' * 64, monitor_session_id=SUBJECT, observed_monotonic_ns=0,
            pidfd_reference=OTHER, recovery_instance_id=SUBJECT, si_pid=1, si_signo='SIGCHLD',
            si_uid=0, signal='SIGSTOP', state='stopped', wait_code='CLD_STOPPED'))


RL_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_lifecycle","observed_monotonic_ns":0,"observer_session_id":"22345678-1234-423'
    b'4-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"bootstrap'
    b'_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","fd_layout_'
    b'sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","filter_sha256":"dddd'
    b'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","monitor_session_id":"12345678-123'
    b'4-4234-9234-123456789abc","observed_monotonic_ns":0,"pidfd_reference":"22345678-1234-4234-9234-1'
    b'23456789abc","recovery_instance_id":"12345678-1234-4234-9234-123456789abc","si_pid":1,"si_signo"'
    b':"SIGCHLD","si_uid":0,"signal":"SIGSTOP","state":"stopped","wait_code":"CLD_STOPPED"},"phase":"r'
    b'eady","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt-v1","s'
    b'ubject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _recovery_lifecycle_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_lifecycle_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_lifecycle_record(record, *args) == wire
    decoded = codec.decode_recovery_lifecycle_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_lifecycle_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_lifecycle_args(operation)
    _reject(lambda: codec.encode_recovery_lifecycle_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record), *args), decode_code or code)


def test_recovery_lifecycle_record_canonical_examples():
    assert len(RL_ENVELOPE_TYPES) == 14 and len(RL_PAYLOAD_TYPES) == 13 and len(RL_KNOWN_ROLES) == 11
    assert codec.encode_recovery_lifecycle_record(_recovery_lifecycle(), *_recovery_lifecycle_args()) == RL_CANONICAL_BYTES
    assert codec.decode_recovery_lifecycle_record(RL_CANONICAL_BYTES, *_recovery_lifecycle_args()) == _recovery_lifecycle()
    for operation in (None, SUBJECT):
        for phase in RL_PHASES:
            for state, wait_code, signal in RL_VALID_TUPLES:
                record = dict(_recovery_lifecycle(operation), phase=phase)
                record['payload'].update(state=state, wait_code=wait_code, signal=signal)
                assert set(record) == {k for k, _ in RL_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RL_PAYLOAD_TYPES}
                first, second = _recovery_lifecycle_accept(record), _recovery_lifecycle_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_lifecycle_record(reversed_record, *_recovery_lifecycle_args(operation)) == _wire(record)
    for monitor in (SUBJECT, OTHER):
        record = _recovery_lifecycle()
        record['payload']['monitor_session_id'] = monitor
        _recovery_lifecycle_accept(record)
    record = _recovery_lifecycle()
    for nested, fields in ((False, RL_ENVELOPE_TYPES), (True, RL_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    # Shared/distinct identifiers and digests are claims, not custody/filter proof.
    _recovery_lifecycle_accept(record)


def test_recovery_lifecycle_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_lifecycle_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_lifecycle_record(DictHook(_recovery_lifecycle()), *_recovery_lifecycle_args()), 'invalid_shape')
    for nested, fields in ((False, RL_ENVELOPE_TYPES), (True, RL_PAYLOAD_TYPES)):
        record = _recovery_lifecycle()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_lifecycle_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_lifecycle()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_lifecycle_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_lifecycle()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_lifecycle_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_lifecycle()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_lifecycle_record(record, *_recovery_lifecycle_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_lifecycle()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_lifecycle_record(record, *_recovery_lifecycle_args()), 'invalid_shape')


def test_recovery_lifecycle_record_state_and_time_relations():
    for role in RL_KNOWN_ROLES:
        record = dict(_recovery_lifecycle(), issuer_role=role)
        if role == 'supervisor':
            _recovery_lifecycle_accept(record)
        else:
            _recovery_lifecycle_reject(record, 'invalid_result')
    accepted, rejected = [], []
    for state in ('stopped', 'precontinue', 'continued'):
        for wait in ('CLD_STOPPED', 'CLD_CONTINUED'):
            for signal in ('SIGSTOP', 'SIGCONT'):
                record = _recovery_lifecycle()
                record['payload'].update(state=state, wait_code=wait, signal=signal)
                item = (state, wait, signal)
                if item in RL_VALID_TUPLES:
                    _recovery_lifecycle_accept(record)
                    accepted.append(item)
                else:
                    _recovery_lifecycle_reject(record, 'invalid_result')
                    rejected.append(item)
    assert tuple(accepted) == RL_VALID_TUPLES and len(rejected) == 9
    for key, values in {
            'state': ('ready', 'STOPPED', 'RAW_SENTINEL', ''),
            'wait_code': ('CLD_EXITED', 'CLD_TRAPPED', 'cld_stopped', ''),
            'signal': ('SIGCHLD', 'SIGTERM', 'sigstop', '19', 19, ''),
            'si_signo': ('SIGTERM', 'SIGKILL', 'sigchld', '17', 17, 0, '', 'SIGCHLD\n')}.items():
        for bad in values:
            record = _recovery_lifecycle()
            record['payload'][key] = bad
            _recovery_lifecycle_reject(record, 'invalid_value')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_lifecycle_reject(dict(_recovery_lifecycle(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_closure_binding', 'RAW_SENTINEL', ''):
        _recovery_lifecycle_reject(dict(_recovery_lifecycle(), kind=kind), 'invalid_value')
    for operation in (None, SUBJECT):
        for observed, payload_time in ((0, 0), (1, 1), (9223372036854775807, 9223372036854775807),
                (0, 1), (1, 0), (0, 9223372036854775807), (9223372036854775807, 0)):
            record = dict(_recovery_lifecycle(operation), observed_monotonic_ns=observed)
            record['payload']['observed_monotonic_ns'] = payload_time
            if observed == payload_time:
                _recovery_lifecycle_accept(record)
            else:
                _recovery_lifecycle_reject(record, 'invalid_result', operation)
    record = dict(_recovery_lifecycle(), issuer_role='broker')
    record['payload'].update(state='continued', signal='unknown')
    _recovery_lifecycle_reject(record, 'invalid_value')


def test_recovery_lifecycle_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        record = dict(_recovery_lifecycle(), observed_monotonic_ns=value)
        record['payload']['observed_monotonic_ns'] = value
        _recovery_lifecycle_accept(record)
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_lifecycle_reject(dict(_recovery_lifecycle(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RL_ENVELOPE_TYPES), (True, RL_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_lifecycle()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_lifecycle_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_lifecycle_accept(dict(_recovery_lifecycle(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('observed_monotonic_ns', 0, 9223372036854775807),
            ('si_pid', 1, 2147483647), ('si_uid', 0, 4294967294)):
        for value in (minimum, 10, 11, maximum):
            record = _recovery_lifecycle()
            record['payload'][key] = value
            if key == 'observed_monotonic_ns':
                record[key] = value
            _recovery_lifecycle_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_lifecycle()
            record['payload'][key] = value
            _recovery_lifecycle_reject(record, 'invalid_value')


    for key in ('bootstrap_manifest_sha256', 'fd_layout_sha256', 'filter_sha256'):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_lifecycle()
            record['payload'][key] = value
            _recovery_lifecycle_accept(record)


def test_recovery_lifecycle_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_lifecycle(operation)
        args = _recovery_lifecycle_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_lifecycle_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_lifecycle_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_lifecycle_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_lifecycle_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_lifecycle_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'broker'
        _reject(lambda: codec.encode_recovery_lifecycle_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_lifecycle_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_lifecycle()
    wire = _wire(record)
    args = _recovery_lifecycle_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_lifecycle_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"bootstrap_manifest_sha256":null,')):
        _reject(lambda: codec.decode_recovery_lifecycle_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_lifecycle_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_lifecycle_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_lifecycle_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_lifecycle_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_lifecycle_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_lifecycle_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_lifecycle_reject(dict(_recovery_lifecycle(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_lifecycle(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_lifecycle_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_lifecycle_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent prepared-receipt expectations; no production-table imports.
RP_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RP_PAYLOAD_TYPES = (
    ('bootstrap_manifest_sha256', 'hash'), ('case_id', 'uuid'),
    ('channel_sequence', 'integer'), ('clock_epoch_id', 'uuid'), ('database_open', 'false'),
    ('engagement_id', 'uuid'), ('fd_layout_sha256', 'hash'), ('filter_sha256', 'hash'),
    ('image_sha256', 'hash'), ('message_kind', 'enum'), ('monitor_session_id', 'uuid'),
    ('old_owner_graph_id', 'uuid'), ('old_owner_id', 'uuid'), ('original_deadline_ns', 'integer'),
    ('recovery_instance_id', 'uuid'), ('recovery_owner_id', 'uuid'),
    ('recovery_session_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
)
RP_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RP_ALLOWED_ROLES = ('supervisor', 'broker')
RP_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_prepared(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_prepared', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(bootstrap_manifest_sha256='b' * 64, case_id=SUBJECT, channel_sequence=0,
            clock_epoch_id=SUBJECT, database_open=False, engagement_id=OTHER, fd_layout_sha256='c' * 64,
            filter_sha256='d' * 64, image_sha256='e' * 64, message_kind='recovery_prepared',
            monitor_session_id=SUBJECT, old_owner_graph_id=CUST_GRAPH, old_owner_id=CUST_OWNER,
            original_deadline_ns=0, recovery_instance_id=OTHER, recovery_owner_id=SUBJECT,
            recovery_session_id=OTHER, runtime_lock_sha256='f' * 64))


RP_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_control_prepared","observed_monotonic_ns":0,"observer_session_id":"22345678-1'
    b'234-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"bo'
    b'otstrap_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","cas'
    b'e_id":"12345678-1234-4234-9234-123456789abc","channel_sequence":0,"clock_epoch_id":"12345678-123'
    b'4-4234-9234-123456789abc","database_open":false,"engagement_id":"22345678-1234-4234-9234-1234567'
    b'89abc","fd_layout_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","fi'
    b'lter_sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","image_sha256":"'
    b'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","message_kind":"recovery_prepa'
    b'red","monitor_session_id":"12345678-1234-4234-9234-123456789abc","old_owner_graph_id":"72345678-'
    b'1234-4234-9234-123456789abc","old_owner_id":"62345678-1234-4234-9234-123456789abc","original_dea'
    b'dline_ns":0,"recovery_instance_id":"22345678-1234-4234-9234-123456789abc","recovery_owner_id":"1'
    b'2345678-1234-4234-9234-123456789abc","recovery_session_id":"22345678-1234-4234-9234-123456789abc'
    b'","runtime_lock_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},"pha'
    b'se":"ready","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt-'
    b'v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _recovery_prepared_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_prepared_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_prepared_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_prepared_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_prepared_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_prepared_args(operation)
    _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_prepared_receipt_record_canonical_examples():
    assert len(RP_ENVELOPE_TYPES) == 14 and len(RP_PAYLOAD_TYPES) == 18 and len(RP_KNOWN_ROLES) == 11
    assert codec.encode_recovery_prepared_receipt_record(_recovery_prepared(), *_recovery_prepared_args()) == RP_CANONICAL_BYTES
    assert codec.decode_recovery_prepared_receipt_record(RP_CANONICAL_BYTES, *_recovery_prepared_args()) == _recovery_prepared()
    for operation in (None, SUBJECT):
        for phase in RP_PHASES:
            for issuer in RP_ALLOWED_ROLES:
                record = dict(_recovery_prepared(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RP_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RP_PAYLOAD_TYPES}
                first, second = _recovery_prepared_accept(record), _recovery_prepared_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_prepared_receipt_record(reversed_record, *_recovery_prepared_args(operation)) == _wire(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for monitor in (SUBJECT, OTHER):
        record = _recovery_prepared()
        record['payload']['monitor_session_id'] = monitor
        _recovery_prepared_accept(record)
    record = _recovery_prepared()
    for nested, fields in ((False, RP_ENVELOPE_TYPES), (True, RP_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_prepared_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_prepared(), observed_monotonic_ns=observed)
        record['payload']['original_deadline_ns'] = deadline
        _recovery_prepared_accept(record)
    record = dict(_recovery_prepared(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, original_deadline_ns=9223372036854775807)
    assert len(_wire(record)) == 1766
    _recovery_prepared_accept(record)


def test_recovery_prepared_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    class BoolHook:
        def __bool__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_prepared_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_prepared_receipt_record(DictHook(_recovery_prepared()), *_recovery_prepared_args()), 'invalid_shape')
    for nested, fields in ((False, RP_ENVELOPE_TYPES), (True, RP_PAYLOAD_TYPES)):
        record = _recovery_prepared()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_prepared_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_prepared()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_prepared_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?') or bad is False and typ == 'false':
                    continue
                record = _recovery_prepared()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_prepared_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_prepared()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else BoolHook() if typ == 'false' else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *_recovery_prepared_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_prepared()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *_recovery_prepared_args()), 'invalid_shape')


    record = _recovery_prepared()
    for wrapper in ('payload', 'packet'):
        _recovery_prepared_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape')
    for nested in (False, True):
        record = _recovery_prepared()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *_recovery_prepared_args()), 'invalid_shape')


def test_recovery_prepared_receipt_record_issuer_and_literals():
    for role in RP_KNOWN_ROLES:
        record = dict(_recovery_prepared(), issuer_role=role)
        if role in RP_ALLOWED_ROLES:
            _recovery_prepared_accept(record)
        else:
            _recovery_prepared_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_prepared_reject(dict(_recovery_prepared(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_activate', 'recovery_control_challenge', 'recovery_control_response',
                 'recovery_control_refused', 'recovery_control_fixed_failure', 'RAW_SENTINEL', ''):
        _recovery_prepared_reject(dict(_recovery_prepared(), kind=kind), 'invalid_value')
    for key, values in {
            'message_kind': ('recovery_activate', 'recovery_challenge', 'recovery_response', 'recovery_refused',
                             'fixed_failure', 'RECOVERY_PREPARED', 'recovery_prepared\n', '1', 1, ''),
            'database_open': (True, 0, 1, 0.0, 1.0, 'false', 'False', None)}.items():
        for bad in values:
            record = _recovery_prepared()
            record['payload'][key] = bad
            _recovery_prepared_reject(record, 'invalid_value')
    record = dict(_recovery_prepared(), issuer_role='driver')
    record['payload']['database_open'] = 0
    _recovery_prepared_reject(record, 'invalid_value')


def test_recovery_prepared_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_prepared_accept(dict(_recovery_prepared(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_prepared_reject(dict(_recovery_prepared(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RP_ENVELOPE_TYPES), (True, RP_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_prepared()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_prepared_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_prepared_accept(dict(_recovery_prepared(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('original_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_prepared()
            record['payload'][key] = value
            _recovery_prepared_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_prepared()
            record['payload'][key] = value
            _recovery_prepared_reject(record, 'invalid_value')


    for key in ('bootstrap_manifest_sha256', 'fd_layout_sha256', 'filter_sha256', 'image_sha256', 'runtime_lock_sha256'):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_prepared()
            record['payload'][key] = value
            _recovery_prepared_accept(record)


def test_recovery_prepared_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_prepared(operation)
        args = _recovery_prepared_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_prepared_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_prepared_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_prepared_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_prepared_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_prepared()
    wire = _wire(record)
    args = _recovery_prepared_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_prepared_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"bootstrap_manifest_sha256":null,')):
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_prepared_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_prepared_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_prepared_reject(dict(_recovery_prepared(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_prepared(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_prepared_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_prepared_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent activation-receipt expectations; no production-table imports.
RA_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RA_PAYLOAD_TYPES = (
    ('activation_id', 'uuid'), ('case_id', 'uuid'), ('channel_sequence', 'integer'),
    ('clock_epoch_id', 'uuid'), ('continued_receipt_id', 'uuid'), ('cut_transaction_id', 'uuid'),
    ('engagement_id', 'uuid'), ('message_kind', 'enum'), ('monitor_session_id', 'uuid'),
    ('old_owner_graph_id', 'uuid'), ('old_owner_id', 'uuid'), ('original_deadline_ns', 'integer'),
    ('owner_closure_receipt_id', 'uuid'), ('recovery_instance_id', 'uuid'),
    ('recovery_owner_id', 'uuid'), ('recovery_session_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
)
RA_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RA_ALLOWED_ROLES = ('supervisor', 'broker')
RA_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_activate(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_activate', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(activation_id=SUBJECT, case_id=OTHER, channel_sequence=0, clock_epoch_id=SUBJECT,
            continued_receipt_id=SUBJECT, cut_transaction_id=OTHER, engagement_id=SUBJECT,
            message_kind='recovery_activate', monitor_session_id=SUBJECT, old_owner_graph_id=CUST_GRAPH,
            old_owner_id=CUST_OWNER, original_deadline_ns=0, owner_closure_receipt_id=OTHER,
            recovery_instance_id=OTHER, recovery_owner_id=SUBJECT, recovery_session_id=OTHER,
            runtime_lock_sha256='f' * 64))


RA_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_control_activate","observed_monotonic_ns":0,"observer_session_id":"22345678-1'
    b'234-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"ac'
    b'tivation_id":"12345678-1234-4234-9234-123456789abc","case_id":"22345678-1234-4234-9234-123456789'
    b'abc","channel_sequence":0,"clock_epoch_id":"12345678-1234-4234-9234-123456789abc","continued_rec'
    b'eipt_id":"12345678-1234-4234-9234-123456789abc","cut_transaction_id":"22345678-1234-4234-9234-12'
    b'3456789abc","engagement_id":"12345678-1234-4234-9234-123456789abc","message_kind":"recovery_acti'
    b'vate","monitor_session_id":"12345678-1234-4234-9234-123456789abc","old_owner_graph_id":"72345678'
    b'-1234-4234-9234-123456789abc","old_owner_id":"62345678-1234-4234-9234-123456789abc","original_de'
    b'adline_ns":0,"owner_closure_receipt_id":"22345678-1234-4234-9234-123456789abc","recovery_instanc'
    b'e_id":"22345678-1234-4234-9234-123456789abc","recovery_owner_id":"12345678-1234-4234-9234-123456'
    b'789abc","recovery_session_id":"22345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"ffff'
    b'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},"phase":"ready","receipt_id":"823'
    b'45678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt-v1","subject_owner_id":"62345'
    b'678-1234-4234-9234-123456789abc"}'
)


def _recovery_activate_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_activate_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_activate_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_activate_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_activate_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_activate_args(operation)
    _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_activate_receipt_record_canonical_examples():
    assert len(RA_ENVELOPE_TYPES) == 14 and len(RA_PAYLOAD_TYPES) == 17 and len(RA_KNOWN_ROLES) == 11
    assert codec.encode_recovery_activate_receipt_record(_recovery_activate(), *_recovery_activate_args()) == RA_CANONICAL_BYTES
    assert codec.decode_recovery_activate_receipt_record(RA_CANONICAL_BYTES, *_recovery_activate_args()) == _recovery_activate()
    for operation in (None, SUBJECT):
        for phase in RA_PHASES:
            for issuer in RA_ALLOWED_ROLES:
                record = dict(_recovery_activate(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RA_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RA_PAYLOAD_TYPES}
                first, second = _recovery_activate_accept(record), _recovery_activate_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_activate_receipt_record(reversed_record, *_recovery_activate_args(operation)) == _wire(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for monitor in (SUBJECT, OTHER):
        record = _recovery_activate()
        record['payload']['monitor_session_id'] = monitor
        _recovery_activate_accept(record)
    record = _recovery_activate()
    for nested, fields in ((False, RA_ENVELOPE_TYPES), (True, RA_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_activate_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_activate(), observed_monotonic_ns=observed)
        record['payload']['original_deadline_ns'] = deadline
        _recovery_activate_accept(record)
    record = dict(_recovery_activate(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, original_deadline_ns=9223372036854775807)
    assert len(_wire(record)) == 1641
    _recovery_activate_accept(record)


def test_recovery_activate_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_activate_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_activate_receipt_record(DictHook(_recovery_activate()), *_recovery_activate_args()), 'invalid_shape')
    for nested, fields in ((False, RA_ENVELOPE_TYPES), (True, RA_PAYLOAD_TYPES)):
        record = _recovery_activate()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_activate_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_activate()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_activate_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_activate()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_activate_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_activate()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *_recovery_activate_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_activate()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *_recovery_activate_args()), 'invalid_shape')


    record = _recovery_activate()
    for wrapper in ('payload', 'packet'):
        _recovery_activate_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape')
    for nested in (False, True):
        record = _recovery_activate()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *_recovery_activate_args()), 'invalid_shape')


def test_recovery_activate_receipt_record_issuer_and_literals():
    for role in RA_KNOWN_ROLES:
        record = dict(_recovery_activate(), issuer_role=role)
        if role in RA_ALLOWED_ROLES:
            _recovery_activate_accept(record)
        else:
            _recovery_activate_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_activate_reject(dict(_recovery_activate(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_prepared', 'recovery_control_challenge', 'recovery_control_response',
                 'recovery_control_refused', 'recovery_control_fixed_failure', 'RAW_SENTINEL', ''):
        _recovery_activate_reject(dict(_recovery_activate(), kind=kind), 'invalid_value')
    for bad in ('recovery_prepared', 'recovery_challenge', 'recovery_response', 'recovery_refused',
                'fixed_failure', 'RECOVERY_ACTIVATE', 'recovery_activate\n', '1', 1, '', None):
        record = _recovery_activate()
        record['payload']['message_kind'] = bad
        _recovery_activate_reject(record, 'invalid_value')
    record = _recovery_activate()
    record['payload']['database_open'] = False
    _recovery_activate_reject(record, 'invalid_shape')
    record = dict(_recovery_activate(), issuer_role='driver')
    record['payload']['message_kind'] = 'unknown'
    _recovery_activate_reject(record, 'invalid_value')


def test_recovery_activate_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_activate_accept(dict(_recovery_activate(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_activate_reject(dict(_recovery_activate(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RA_ENVELOPE_TYPES), (True, RA_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_activate()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_activate_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_activate_accept(dict(_recovery_activate(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('original_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_activate()
            record['payload'][key] = value
            _recovery_activate_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_activate()
            record['payload'][key] = value
            _recovery_activate_reject(record, 'invalid_value')


    for key in ('runtime_lock_sha256',):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_activate()
            record['payload'][key] = value
            _recovery_activate_accept(record)


def test_recovery_activate_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_activate(operation)
        args = _recovery_activate_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_activate_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_activate_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_activate_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_activate_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_activate()
    wire = _wire(record)
    args = _recovery_activate_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_activate_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"activation_id":null,')):
        _reject(lambda: codec.decode_recovery_activate_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_activate_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_activate_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_activate_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_activate_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_activate_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_activate_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_activate_reject(dict(_recovery_activate(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_activate(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_activate_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_activate_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent challenge-receipt expectations; no production-table imports.
RCH_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RCH_PAYLOAD_TYPES = (
    ('activation_id', 'uuid'), ('case_id', 'uuid'), ('challenge_id', 'uuid'),
    ('channel_sequence', 'integer'), ('clock_epoch_id', 'uuid'),
    ('engagement_id', 'uuid'), ('message_kind', 'enum'), ('monitor_session_id', 'uuid'),
    ('old_owner_graph_id', 'uuid'), ('old_owner_id', 'uuid'), ('original_deadline_ns', 'integer'),
    ('owner_closure_receipt_id', 'uuid'), ('recovery_instance_id', 'uuid'),
    ('recovery_owner_id', 'uuid'), ('recovery_session_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
)
RCH_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RCH_ALLOWED_ROLES = ('supervisor', 'broker')
RCH_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_challenge(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_challenge', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(activation_id=SUBJECT, case_id=OTHER, challenge_id=OTHER, channel_sequence=0,
            clock_epoch_id=SUBJECT, engagement_id=SUBJECT,
            message_kind='recovery_challenge', monitor_session_id=SUBJECT, old_owner_graph_id=CUST_GRAPH,
            old_owner_id=CUST_OWNER, original_deadline_ns=0, owner_closure_receipt_id=OTHER,
            recovery_instance_id=OTHER, recovery_owner_id=SUBJECT, recovery_session_id=OTHER,
            runtime_lock_sha256='f' * 64))


RCH_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_control_challenge","observed_monotonic_ns":0,"observer_session_id":"22345678-'
    b'1234-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"a'
    b'ctivation_id":"12345678-1234-4234-9234-123456789abc","case_id":"22345678-1234-4234-9234-12345678'
    b'9abc","challenge_id":"22345678-1234-4234-9234-123456789abc","channel_sequence":0,"clock_epoch_id'
    b'":"12345678-1234-4234-9234-123456789abc","engagement_id":"12345678-1234-4234-9234-123456789abc",'
    b'"message_kind":"recovery_challenge","monitor_session_id":"12345678-1234-4234-9234-123456789abc",'
    b'"old_owner_graph_id":"72345678-1234-4234-9234-123456789abc","old_owner_id":"62345678-1234-4234-9'
    b'234-123456789abc","original_deadline_ns":0,"owner_closure_receipt_id":"22345678-1234-4234-9234-1'
    b'23456789abc","recovery_instance_id":"22345678-1234-4234-9234-123456789abc","recovery_owner_id":"'
    b'12345678-1234-4234-9234-123456789abc","recovery_session_id":"22345678-1234-4234-9234-123456789ab'
    b'c","runtime_lock_sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},"ph'
    b'ase":"ready","receipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt'
    b'-v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _recovery_challenge_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_challenge_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_challenge_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_challenge_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_challenge_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_challenge_args(operation)
    _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_challenge_receipt_record_canonical_examples():
    assert len(RCH_ENVELOPE_TYPES) == 14 and len(RCH_PAYLOAD_TYPES) == 16 and len(RCH_KNOWN_ROLES) == 11
    assert codec.encode_recovery_challenge_receipt_record(_recovery_challenge(), *_recovery_challenge_args()) == RCH_CANONICAL_BYTES
    assert codec.decode_recovery_challenge_receipt_record(RCH_CANONICAL_BYTES, *_recovery_challenge_args()) == _recovery_challenge()
    for operation in (None, SUBJECT):
        for phase in RCH_PHASES:
            for issuer in RCH_ALLOWED_ROLES:
                record = dict(_recovery_challenge(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RCH_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RCH_PAYLOAD_TYPES}
                first, second = _recovery_challenge_accept(record), _recovery_challenge_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_challenge_receipt_record(reversed_record, *_recovery_challenge_args(operation)) == _wire(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for monitor in (SUBJECT, OTHER):
        record = _recovery_challenge()
        record['payload']['monitor_session_id'] = monitor
        _recovery_challenge_accept(record)
    record = _recovery_challenge()
    for nested, fields in ((False, RCH_ENVELOPE_TYPES), (True, RCH_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_challenge_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_challenge(), observed_monotonic_ns=observed)
        record['payload']['original_deadline_ns'] = deadline
        _recovery_challenge_accept(record)
    record = dict(_recovery_challenge(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, original_deadline_ns=9223372036854775807)
    assert len(_wire(record)) == 1575
    _recovery_challenge_accept(record)


def test_recovery_challenge_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_challenge_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_challenge_receipt_record(DictHook(_recovery_challenge()), *_recovery_challenge_args()), 'invalid_shape')
    for nested, fields in ((False, RCH_ENVELOPE_TYPES), (True, RCH_PAYLOAD_TYPES)):
        record = _recovery_challenge()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_challenge_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_challenge()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_challenge_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_challenge()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_challenge_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_challenge()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *_recovery_challenge_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_challenge()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *_recovery_challenge_args()), 'invalid_shape')

    record = _recovery_challenge()
    for wrapper in ('payload', 'packet'):
        _recovery_challenge_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape')
    for nested in (False, True):
        record = _recovery_challenge()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *_recovery_challenge_args()), 'invalid_shape')


def test_recovery_challenge_receipt_record_issuer_and_literals():
    for role in RCH_KNOWN_ROLES:
        record = dict(_recovery_challenge(), issuer_role=role)
        if role in RCH_ALLOWED_ROLES:
            _recovery_challenge_accept(record)
        else:
            _recovery_challenge_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_challenge_reject(dict(_recovery_challenge(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_prepared', 'recovery_control_activate', 'recovery_control_response',
                 'recovery_control_refused', 'recovery_control_fixed_failure', 'RAW_SENTINEL', ''):
        _recovery_challenge_reject(dict(_recovery_challenge(), kind=kind), 'invalid_value')
    for bad in ('recovery_prepared', 'recovery_activate', 'recovery_response', 'recovery_refused',
                'fixed_failure', 'RECOVERY_CHALLENGE', 'recovery_challenge\n', '1', 1, '', None):
        record = _recovery_challenge()
        record['payload']['message_kind'] = bad
        _recovery_challenge_reject(record, 'invalid_value')
    for key, value in (('database_open', False), ('continued_receipt_id', SUBJECT),
                       ('cut_transaction_id', OTHER), ('requested_graph_ids', [CUST_GRAPH])):
        record = _recovery_challenge()
        record['payload'][key] = value
        _recovery_challenge_reject(record, 'invalid_shape')
    record = dict(_recovery_challenge(), issuer_role='driver')
    record['payload']['message_kind'] = 'unknown'
    _recovery_challenge_reject(record, 'invalid_value')


def test_recovery_challenge_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_challenge_accept(dict(_recovery_challenge(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_challenge_reject(dict(_recovery_challenge(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RCH_ENVELOPE_TYPES), (True, RCH_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_challenge()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_challenge_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_challenge_accept(dict(_recovery_challenge(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('original_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_challenge()
            record['payload'][key] = value
            _recovery_challenge_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_challenge()
            record['payload'][key] = value
            _recovery_challenge_reject(record, 'invalid_value')

    for key in ('runtime_lock_sha256',):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_challenge()
            record['payload'][key] = value
            _recovery_challenge_accept(record)


def test_recovery_challenge_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_challenge(operation)
        args = _recovery_challenge_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_challenge_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_challenge_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_challenge_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_challenge_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_challenge()
    wire = _wire(record)
    args = _recovery_challenge_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_challenge_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"activation_id":null,')):
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_challenge_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_challenge_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_challenge_reject(dict(_recovery_challenge(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_challenge(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_challenge_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_challenge_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent response-receipt expectations; no production-table imports.
RR_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RR_PAYLOAD_TYPES = (
    ('activation_id', 'uuid'), ('binding_receipt_ids', 'list'), ('case_id', 'uuid'), ('challenge_id', 'uuid'),
    ('channel_sequence', 'integer'), ('clock_epoch_id', 'uuid'),
    ('engagement_id', 'uuid'), ('message_kind', 'enum'), ('monitor_session_id', 'uuid'),
    ('old_owner_graph_id', 'uuid'), ('old_owner_id', 'uuid'), ('original_deadline_ns', 'integer'),
    ('recovery_instance_id', 'uuid'),
    ('recovery_owner_id', 'uuid'), ('recovery_session_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
)
RR_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RR_ALLOWED_ROLES = ('supervisor', 'broker')
RR_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_response(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_response', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(activation_id=SUBJECT, binding_receipt_ids=[SUBJECT, OTHER], case_id=OTHER, challenge_id=OTHER, channel_sequence=0,
            clock_epoch_id=SUBJECT, engagement_id=SUBJECT,
            message_kind='recovery_response', monitor_session_id=SUBJECT, old_owner_graph_id=CUST_GRAPH,
            old_owner_id=CUST_OWNER, original_deadline_ns=0,
            recovery_instance_id=OTHER, recovery_owner_id=SUBJECT, recovery_session_id=OTHER,
            runtime_lock_sha256='f' * 64))


RR_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_control_response","observed_monotonic_ns":0,"observer_session_id":"22345678-1'
    b'234-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"ac'
    b'tivation_id":"12345678-1234-4234-9234-123456789abc","binding_receipt_ids":["12345678-1234-4234-9'
    b'234-123456789abc","22345678-1234-4234-9234-123456789abc"],"case_id":"22345678-1234-4234-9234-123'
    b'456789abc","challenge_id":"22345678-1234-4234-9234-123456789abc","channel_sequence":0,"clock_epo'
    b'ch_id":"12345678-1234-4234-9234-123456789abc","engagement_id":"12345678-1234-4234-9234-123456789'
    b'abc","message_kind":"recovery_response","monitor_session_id":"12345678-1234-4234-9234-123456789a'
    b'bc","old_owner_graph_id":"72345678-1234-4234-9234-123456789abc","old_owner_id":"62345678-1234-42'
    b'34-9234-123456789abc","original_deadline_ns":0,"recovery_instance_id":"22345678-1234-4234-9234-1'
    b'23456789abc","recovery_owner_id":"12345678-1234-4234-9234-123456789abc","recovery_session_id":"2'
    b'2345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"ffffffffffffffffffffffffffffffffffff'
    b'ffffffffffffffffffffffffffff"},"phase":"ready","receipt_id":"82345678-1234-4234-9234-123456789ab'
    b'c","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sch'
    b'ema_version":"s43-physical-receipt-v1","subject_owner_id":"62345678-1234-4234-9234-123456789abc"'
    b'}'
)


def _recovery_response_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_response_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_response_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_response_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    assert type(decoded['payload']['binding_receipt_ids']) is list
    assert decoded['payload']['binding_receipt_ids'] is not record['payload']['binding_receipt_ids']
    return decoded


def _recovery_response_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_response_args(operation)
    _reject(lambda: codec.encode_recovery_response_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_response_receipt_record_canonical_examples():
    assert len(RR_ENVELOPE_TYPES) == 14 and len(RR_PAYLOAD_TYPES) == 16 and len(RR_KNOWN_ROLES) == 11
    assert codec.encode_recovery_response_receipt_record(_recovery_response(), *_recovery_response_args()) == RR_CANONICAL_BYTES
    assert codec.decode_recovery_response_receipt_record(RR_CANONICAL_BYTES, *_recovery_response_args()) == _recovery_response()
    for operation in (None, SUBJECT):
        for phase in RR_PHASES:
            for issuer in RR_ALLOWED_ROLES:
                record = dict(_recovery_response(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RR_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RR_PAYLOAD_TYPES}
                first, second = _recovery_response_accept(record), _recovery_response_accept(record)
                first['payload']['binding_receipt_ids'].append(CUST_RECEIPT)
                assert second == record
                record['payload']['binding_receipt_ids'].append(CUST_GRAPH)
                assert len(second['payload']['binding_receipt_ids']) == 2
                record['payload']['binding_receipt_ids'].pop()
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_response_receipt_record(reversed_record, *_recovery_response_args(operation)) == _wire(record)
    # All four list cardinalities are intrinsic claims, not successful live responses.
    for bindings in ([], [SUBJECT], [SUBJECT, OTHER], [SUBJECT, OTHER, CUST_GRAPH],
                     ['00000000-0000-4000-8000-000000000000', 'ffffffff-ffff-4fff-bfff-ffffffffffff']):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = bindings
        _recovery_response_accept(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for monitor in (SUBJECT, OTHER):
        record = _recovery_response()
        record['payload']['monitor_session_id'] = monitor
        _recovery_response_accept(record)
    record = _recovery_response()
    for nested, fields in ((False, RR_ENVELOPE_TYPES), (True, RR_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ in ('uuid', 'uuid?'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_response_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_response(), observed_monotonic_ns=observed)
        record['payload']['original_deadline_ns'] = deadline
        _recovery_response_accept(record)
    record = dict(_recovery_response(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, original_deadline_ns=9223372036854775807)
    record['payload']['binding_receipt_ids'] = [SUBJECT, OTHER, CUST_GRAPH]
    assert len(_wire(record)) == 1648
    _recovery_response_accept(record)


def test_recovery_response_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class ListHook(list):
        def __len__(self):
            raise AssertionError('hook reached')
        def __iter__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_response_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_response_receipt_record(DictHook(_recovery_response()), *_recovery_response_args()), 'invalid_shape')
    for nested, fields in ((False, RR_ENVELOPE_TYPES), (True, RR_PAYLOAD_TYPES)):
        record = _recovery_response()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_response_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_response()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_response_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, {}, 'RAW_SENTINEL')
            if typ != 'list':
                bad_values += ([],)
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_response()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_response_reject(record, 'invalid_shape' if typ in ('object', 'list') else 'invalid_value',
                                   decode_code='invalid_value' if typ in ('object', 'list') and type(bad) is float else None)
            record = _recovery_response()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else ListHook() if typ == 'list' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()),
                    'invalid_shape' if typ in ('object', 'list') else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_response()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()), 'invalid_shape')

    record = _recovery_response()
    for wrapper in ('payload', 'packet'):
        _recovery_response_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape',
                                 decode_code='invalid_encoding')
    for nested in (False, True):
        record = _recovery_response()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()), 'invalid_shape')


    for value in ((SUBJECT,), {SUBJECT}, DictHook(), ListHook([SUBJECT])):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = value
        _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()), 'invalid_shape')
    for value in ([StringHook(SUBJECT)], [object()] * 4, [object()] * 100000):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = value
        _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()), 'invalid_value')
    record = dict(_recovery_response(), issuer_role='driver')
    record['payload']['binding_receipt_ids'] = None
    _recovery_response_reject(record, 'invalid_shape')


def test_recovery_response_receipt_record_issuer_and_literals():
    for role in RR_KNOWN_ROLES:
        record = dict(_recovery_response(), issuer_role=role)
        if role in RR_ALLOWED_ROLES:
            _recovery_response_accept(record)
        else:
            _recovery_response_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_response_reject(dict(_recovery_response(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_prepared', 'recovery_control_activate', 'recovery_control_challenge',
                 'recovery_control_refused', 'recovery_control_fixed_failure', 'RAW_SENTINEL', ''):
        _recovery_response_reject(dict(_recovery_response(), kind=kind), 'invalid_value')
    for bad in ('recovery_prepared', 'recovery_activate', 'recovery_challenge', 'recovery_refused',
                'fixed_failure', 'RECOVERY_RESPONSE', 'recovery_response\n', '1', 1, '', None):
        record = _recovery_response()
        record['payload']['message_kind'] = bad
        _recovery_response_reject(record, 'invalid_value')
    for key, value in (('database_open', False), ('owner_closure_receipt_id', OTHER),
                       ('continued_receipt_id', SUBJECT),
                       ('cut_transaction_id', OTHER), ('requested_graph_ids', [CUST_GRAPH])):
        record = _recovery_response()
        record['payload'][key] = value
        _recovery_response_reject(record, 'invalid_shape')
    record = dict(_recovery_response(), issuer_role='driver')
    record['payload']['message_kind'] = 'unknown'
    _recovery_response_reject(record, 'invalid_value')


def test_recovery_response_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_response_accept(dict(_recovery_response(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_response_reject(dict(_recovery_response(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RR_ENVELOPE_TYPES), (True, RR_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_response()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_response_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_response_accept(dict(_recovery_response(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('original_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_response()
            record['payload'][key] = value
            _recovery_response_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_response()
            record['payload'][key] = value
            _recovery_response_reject(record, 'invalid_value')

    for key in ('runtime_lock_sha256',):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_response()
            record['payload'][key] = value
            _recovery_response_accept(record)


    # Invalid lists are refused, never sorted, deduplicated or truncated.
    for bindings in ([SUBJECT, SUBJECT], [OTHER, SUBJECT], [SUBJECT, OTHER, CUST_GRAPH, CUST_RECEIPT]):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = bindings
        before = list(bindings)
        _recovery_response_reject(record, 'invalid_value')
        assert bindings == before
    for bad in (None, True, False, 0, 1.0, SUBJECT.upper(), SUBJECT + '\n', SUBJECT + 'x',
                'x' + SUBJECT, SUBJECT[:-1], '', 'x' * 100, SUBJECT.replace('-4234-', '-1234-'),
                SUBJECT.replace('-9234-', '-7234-'), [], {}):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = [bad]
        _recovery_response_reject(record, 'invalid_value',
                                 decode_code='invalid_encoding' if type(bad) in (list, dict) else None)
    class ElementHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __hash__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for bindings in ([ElementHook(SUBJECT)], [SUBJECT, ElementHook(OTHER)]):
        record = _recovery_response()
        record['payload']['binding_receipt_ids'] = bindings
        _reject(lambda: codec.encode_recovery_response_receipt_record(record, *_recovery_response_args()), 'invalid_value')


def test_recovery_response_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_response(operation)
        args = _recovery_response_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_response_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_response_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_response_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_response_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_response_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_response_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_response_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_response()
    wire = _wire(record)
    args = _recovery_response_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_response_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"activation_id":null,')):
        _reject(lambda: codec.decode_recovery_response_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_response_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_response_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        nested_list = _recovery_response()
        nested_list['payload']['binding_receipt_ids'] = [[]]
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]', _wire(nested_list)):
            _reject(lambda: codec.decode_recovery_response_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_response_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_response_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_response_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_response_reject(dict(_recovery_response(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_response(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_response_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_response_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent refusal-receipt expectations; no production-table imports.
RRF_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RRF_PAYLOAD_TYPES = (
    ('activation_id', 'uuid'), ('case_id', 'uuid'), ('challenge_id', 'uuid'),
    ('channel_sequence', 'integer'), ('clock_epoch_id', 'uuid'),
    ('engagement_id', 'uuid'), ('message_kind', 'enum'), ('monitor_session_id', 'uuid'),
    ('old_owner_graph_id', 'uuid'), ('old_owner_id', 'uuid'), ('original_deadline_ns', 'integer'),
    ('reason', 'enum'), ('recovery_instance_id', 'uuid'),
    ('recovery_owner_id', 'uuid'), ('recovery_session_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
)
RRF_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RRF_ALLOWED_ROLES = ('supervisor', 'broker')
RRF_REASONS = ('binding_refused', 'bootstrap_refused', 'closure_unproved', 'deadline',
               'resource_limit', 'unexpected_transition', 'authority_unavailable')
RRF_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_refused(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_refused', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(activation_id=SUBJECT, case_id=OTHER, challenge_id=OTHER, channel_sequence=0,
            clock_epoch_id=SUBJECT, engagement_id=SUBJECT,
            message_kind='recovery_refused', monitor_session_id=SUBJECT, old_owner_graph_id=CUST_GRAPH,
            old_owner_id=CUST_OWNER, original_deadline_ns=0, reason='binding_refused',
            recovery_instance_id=OTHER, recovery_owner_id=SUBJECT, recovery_session_id=OTHER,
            runtime_lock_sha256='f' * 64))


RRF_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123'
    b'456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervisor'
    b'","kind":"recovery_control_refused","observed_monotonic_ns":0,"observer_session_id":"22345678-12'
    b'34-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payload":{"act'
    b'ivation_id":"12345678-1234-4234-9234-123456789abc","case_id":"22345678-1234-4234-9234-123456789a'
    b'bc","challenge_id":"22345678-1234-4234-9234-123456789abc","channel_sequence":0,"clock_epoch_id":'
    b'"12345678-1234-4234-9234-123456789abc","engagement_id":"12345678-1234-4234-9234-123456789abc","m'
    b'essage_kind":"recovery_refused","monitor_session_id":"12345678-1234-4234-9234-123456789abc","old'
    b'_owner_graph_id":"72345678-1234-4234-9234-123456789abc","old_owner_id":"62345678-1234-4234-9234-'
    b'123456789abc","original_deadline_ns":0,"reason":"binding_refused","recovery_instance_id":"223456'
    b'78-1234-4234-9234-123456789abc","recovery_owner_id":"12345678-1234-4234-9234-123456789abc","reco'
    b'very_session_id":"22345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"fffffffffffffffff'
    b'fffffffffffffffffffffffffffffffffffffffffffffff"},"phase":"ready","receipt_id":"82345678-1234-42'
    b'34-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaa","schema_version":"s43-physical-receipt-v1","subject_owner_id":"62345678-1234-4234'
    b'-9234-123456789abc"}'
)


def _recovery_refused_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_refused_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_refused_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_refused_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_refused_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_refused_args(operation)
    _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_refused_receipt_record_canonical_examples():
    assert len(RRF_ENVELOPE_TYPES) == 14 and len(RRF_PAYLOAD_TYPES) == 16 and len(RRF_KNOWN_ROLES) == 11
    assert codec.encode_recovery_refused_receipt_record(_recovery_refused(), *_recovery_refused_args()) == RRF_CANONICAL_BYTES
    assert codec.decode_recovery_refused_receipt_record(RRF_CANONICAL_BYTES, *_recovery_refused_args()) == _recovery_refused()
    for operation in (None, SUBJECT):
        for phase in RRF_PHASES:
            for issuer in RRF_ALLOWED_ROLES:
                record = dict(_recovery_refused(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RRF_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RRF_PAYLOAD_TYPES}
                first, second = _recovery_refused_accept(record), _recovery_refused_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_refused_receipt_record(reversed_record, *_recovery_refused_args(operation)) == _wire(record)
    # Every reason is a parsed failure claim, not proof of actual cause or recovery.
    assert len(RRF_REASONS) == 7
    for reason in RRF_REASONS:
        record = _recovery_refused()
        record['payload']['reason'] = reason
        _recovery_refused_accept(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for monitor in (SUBJECT, OTHER):
        record = _recovery_refused()
        record['payload']['monitor_session_id'] = monitor
        _recovery_refused_accept(record)
    record = _recovery_refused()
    for nested, fields in ((False, RRF_ENVELOPE_TYPES), (True, RRF_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_refused_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_refused(), observed_monotonic_ns=observed)
        record['payload']['original_deadline_ns'] = deadline
        _recovery_refused_accept(record)
    record = dict(_recovery_refused(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, original_deadline_ns=9223372036854775807)
    record['payload']['reason'] = 'unexpected_transition'
    assert len(_wire(record)) == 1538
    _recovery_refused_accept(record)


def test_recovery_refused_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_refused_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_refused_receipt_record(DictHook(_recovery_refused()), *_recovery_refused_args()), 'invalid_shape')
    for nested, fields in ((False, RRF_ENVELOPE_TYPES), (True, RRF_PAYLOAD_TYPES)):
        record = _recovery_refused()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_refused_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_refused()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_refused_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_refused()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_refused_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_refused()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *_recovery_refused_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_refused()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *_recovery_refused_args()), 'invalid_shape')

    record = _recovery_refused()
    for wrapper in ('payload', 'packet'):
        _recovery_refused_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape')
    for nested in (False, True):
        record = _recovery_refused()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *_recovery_refused_args()), 'invalid_shape')


def test_recovery_refused_receipt_record_issuer_and_literals():
    for role in RRF_KNOWN_ROLES:
        record = dict(_recovery_refused(), issuer_role=role)
        if role in RRF_ALLOWED_ROLES:
            _recovery_refused_accept(record)
        else:
            _recovery_refused_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_refused_reject(dict(_recovery_refused(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_prepared', 'recovery_control_activate', 'recovery_control_response',
                 'recovery_control_challenge', 'recovery_control_fixed_failure', 'RAW_SENTINEL', ''):
        _recovery_refused_reject(dict(_recovery_refused(), kind=kind), 'invalid_value')
    for bad in ('recovery_prepared', 'recovery_activate', 'recovery_response', 'recovery_challenge',
                'fixed_failure', 'RECOVERY_REFUSED', 'recovery_refused\n', '1', 1, '', None):
        record = _recovery_refused()
        record['payload']['message_kind'] = bad
        _recovery_refused_reject(record, 'invalid_value')
    for key, value in (('database_open', False), ('binding_receipt_ids', [SUBJECT]),
                       ('owner_closure_receipt_id', OTHER), ('continued_receipt_id', SUBJECT),
                       ('cut_transaction_id', OTHER), ('requested_graph_ids', [CUST_GRAPH])):
        record = _recovery_refused()
        record['payload'][key] = value
        _recovery_refused_reject(record, 'invalid_shape')
    record = dict(_recovery_refused(), issuer_role='driver')
    record['payload']['reason'] = 'unknown'
    _recovery_refused_reject(record, 'invalid_value')

    for bad in ('protocol_refused', 'unexpected_exit', 'RAW_SENTINEL', '',
                'binding_refused\n', 'Binding_refused', 'binding_refusedx', 'x' * 100000):
        record = _recovery_refused()
        record['payload']['reason'] = bad
        _recovery_refused_reject(record, 'invalid_value',
                                decode_code='invalid_encoding' if len(bad) > 2048 else None)
    class ReasonHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
    record = _recovery_refused()
    record['payload']['reason'] = ReasonHook('deadline')
    _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *_recovery_refused_args()), 'invalid_value')


def test_recovery_refused_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_refused_accept(dict(_recovery_refused(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_refused_reject(dict(_recovery_refused(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RRF_ENVELOPE_TYPES), (True, RRF_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_refused()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_refused_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_refused_accept(dict(_recovery_refused(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('original_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_refused()
            record['payload'][key] = value
            _recovery_refused_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_refused()
            record['payload'][key] = value
            _recovery_refused_reject(record, 'invalid_value')

    for key in ('runtime_lock_sha256',):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_refused()
            record['payload'][key] = value
            _recovery_refused_accept(record)


def test_recovery_refused_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_refused(operation)
        args = _recovery_refused_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_refused_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_refused_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_refused_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_refused_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_refused()
    wire = _wire(record)
    args = _recovery_refused_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_refused_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"activation_id":null,')):
        _reject(lambda: codec.decode_recovery_refused_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_refused_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_refused_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_refused_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_refused_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_refused_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_refused_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_refused_reject(dict(_recovery_refused(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_refused(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_refused_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_refused_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent fixed-failure receipt expectations; no production-table imports.
RFF_ENVELOPE_TYPES = (
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('kind', 'enum'), ('observed_monotonic_ns', 'integer'),
    ('observer_session_id', 'uuid'), ('operation_id', 'uuid?'), ('payload', 'object'),
    ('phase', 'enum'), ('receipt_id', 'uuid'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'enum'), ('subject_owner_id', 'uuid'),
)
RFF_PAYLOAD_TYPES = (
    ('bootstrap_manifest_sha256', 'hash'), ('case_id', 'uuid'), ('channel_sequence', 'integer'),
    ('clock_epoch_id', 'uuid'), ('graph_id', 'uuid'), ('message_kind', 'enum'),
    ('owner_id', 'uuid'), ('reason', 'enum'), ('role', 'enum'), ('role_instance_id', 'uuid'),
    ('runtime_lock_sha256', 'hash'), ('session_deadline_ns', 'integer'),
    ('session_id', 'uuid'), ('stage', 'enum'),
)
RFF_KNOWN_ROLES = ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'connector',
                  'operation_worker', 'release_guard', 'owned_service', 'graphical_display', 'fixture_probe')
RFF_ALLOWED_ROLES = ('supervisor', 'broker')
RFF_REASONS = ('bootstrap_refused', 'binding_refused', 'protocol_refused', 'deadline', 'resource_limit', 'unexpected_exit', 'authority_unavailable')
RFF_STAGES = ('bootstrap', 'ready', 'reserved', 'tls', 'released', 'exchange', 'cleanup')
RFF_PHASES = ('ready', 'socket_transferred', 'credential_transferred', 'result_released', 'closed')


def _recovery_fixed_failure(operation=SUBJECT):
    return dict(clock_epoch_id=OTHER, graph_id=CUST_GRAPH, issuer_instance_id=SUBJECT,
        issuer_role='supervisor', kind='recovery_control_fixed_failure', observed_monotonic_ns=0,
        observer_session_id=OTHER, operation_id=operation, phase='ready', receipt_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, schema_version='s43-physical-receipt-v1', subject_owner_id=CUST_OWNER,
        payload=dict(bootstrap_manifest_sha256='b' * 64, case_id=OTHER, channel_sequence=0,
            clock_epoch_id=SUBJECT, graph_id=CUST_GRAPH, message_kind='fixed_failure',
            owner_id=CUST_OWNER, reason='binding_refused', role='broker', role_instance_id=OTHER,
            runtime_lock_sha256='f' * 64, session_deadline_ns=0, session_id=SUBJECT, stage='bootstrap'))


RFF_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-12'
    b'3456789abc","issuer_instance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"supervis'
    b'or","kind":"recovery_control_fixed_failure","observed_monotonic_ns":0,"observer_session_id":"22'
    b'345678-1234-4234-9234-123456789abc","operation_id":"12345678-1234-4234-9234-123456789abc","payl'
    b'oad":{"bootstrap_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
    b'bbbb","case_id":"22345678-1234-4234-9234-123456789abc","channel_sequence":0,"clock_epoch_id":"1'
    b'2345678-1234-4234-9234-123456789abc","graph_id":"72345678-1234-4234-9234-123456789abc","message'
    b'_kind":"fixed_failure","owner_id":"62345678-1234-4234-9234-123456789abc","reason":"binding_refu'
    b'sed","role":"broker","role_instance_id":"22345678-1234-4234-9234-123456789abc","runtime_lock_sh'
    b'a256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","session_deadline_ns":'
    b'0,"session_id":"12345678-1234-4234-9234-123456789abc","stage":"bootstrap"},"phase":"ready","rec'
    b'eipt_id":"82345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-physical-receipt-v1","subject_o'
    b'wner_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _recovery_fixed_failure_args(operation=SUBJECT):
    return CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT


def _recovery_fixed_failure_accept(record):
    args = tuple(record[k] for k in ('subject_owner_id', 'operation_id', 'graph_id', 'receipt_id'))
    wire = _wire(record)
    assert codec.encode_recovery_fixed_failure_receipt_record(record, *args) == wire
    decoded = codec.decode_recovery_fixed_failure_receipt_record(wire, *args)
    assert decoded == record and decoded is not record
    assert type(decoded) is dict and type(decoded['payload']) is dict
    assert decoded['payload'] is not record['payload']
    return decoded


def _recovery_fixed_failure_reject(record, code, operation=SUBJECT, decode_code=None):
    args = _recovery_fixed_failure_args(operation)
    _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *args), code)
    return _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record), *args), decode_code or code)


def test_recovery_fixed_failure_receipt_record_canonical_examples():
    assert len(RFF_ENVELOPE_TYPES) == 14 and len(RFF_PAYLOAD_TYPES) == 14 and len(RFF_KNOWN_ROLES) == 11
    assert codec.encode_recovery_fixed_failure_receipt_record(_recovery_fixed_failure(), *_recovery_fixed_failure_args()) == RFF_CANONICAL_BYTES
    assert codec.decode_recovery_fixed_failure_receipt_record(RFF_CANONICAL_BYTES, *_recovery_fixed_failure_args()) == _recovery_fixed_failure()
    for operation in (None, SUBJECT):
        for phase in RFF_PHASES:
            for issuer in RFF_ALLOWED_ROLES:
                record = dict(_recovery_fixed_failure(operation), phase=phase, issuer_role=issuer)
                assert set(record) == {k for k, _ in RFF_ENVELOPE_TYPES}
                assert set(record['payload']) == {k for k, _ in RFF_PAYLOAD_TYPES}
                first, second = _recovery_fixed_failure_accept(record), _recovery_fixed_failure_accept(record)
                first['payload'].clear()
                first['receipt_id'] = 'changed'
                assert second == record
                reversed_record = dict(reversed(tuple(record.items())))
                reversed_record['payload'] = dict(reversed(tuple(record['payload'].items())))
                assert codec.encode_recovery_fixed_failure_receipt_record(reversed_record, *_recovery_fixed_failure_args(operation)) == _wire(record)
    # Every reason is a parsed failure claim, not proof of actual cause or recovery.
    assert len(RFF_REASONS) == len(RFF_STAGES) == 7
    for reason in RFF_REASONS:
        record = _recovery_fixed_failure()
        record['payload']['reason'] = reason
        _recovery_fixed_failure_accept(record)
    for stage in RFF_STAGES:
        for phase in RFF_PHASES:
            record = dict(_recovery_fixed_failure(), phase=phase)
            record['payload']['stage'] = stage
            _recovery_fixed_failure_accept(record)
    for role in RFF_KNOWN_ROLES:
        for issuer in RFF_ALLOWED_ROLES:
            record = dict(_recovery_fixed_failure(), issuer_role=issuer)
            record['payload']['role'] = role
            _recovery_fixed_failure_accept(record)
    # Equal/distinct context values are claims, not live immutable-manifest proof.
    for session in (SUBJECT, OTHER):
        record = _recovery_fixed_failure()
        record['payload']['session_id'] = session
        _recovery_fixed_failure_accept(record)
    record = _recovery_fixed_failure()
    for nested, fields in ((False, RFF_ENVELOPE_TYPES), (True, RFF_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ.startswith('uuid'):
                (record['payload'] if nested else record)[key] = SUBJECT
            elif typ == 'hash':
                (record['payload'] if nested else record)[key] = 'a' * 64
    _recovery_fixed_failure_accept(record)
    for observed, deadline in ((0, 0), (0, 1), (1, 0), (0, 9223372036854775807),
                              (9223372036854775807, 0), (9223372036854775807, 9223372036854775807)):
        record = dict(_recovery_fixed_failure(), observed_monotonic_ns=observed)
        record['payload']['session_deadline_ns'] = deadline
        _recovery_fixed_failure_accept(record)
    record = dict(_recovery_fixed_failure(), phase='credential_transferred', observed_monotonic_ns=9223372036854775807)
    record['payload'].update(channel_sequence=18446744073709551615, session_deadline_ns=9223372036854775807)
    record['payload'].update(reason='authority_unavailable', role='graphical_display', stage='bootstrap')
    assert len(_wire(record)) == 1372
    _recovery_fixed_failure_accept(record)


def test_recovery_fixed_failure_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _recovery_fixed_failure_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(DictHook(_recovery_fixed_failure()), *_recovery_fixed_failure_args()), 'invalid_shape')
    for nested, fields in ((False, RFF_ENVELOPE_TYPES), (True, RFF_PAYLOAD_TYPES)):
        record = _recovery_fixed_failure()
        target = record['payload'] if nested else record
        target['RAW_SENTINEL'] = 'extra'
        _recovery_fixed_failure_reject(record, 'invalid_shape')
        for key, typ in fields:
            for mutation in ('missing', 'unknown'):
                record = _recovery_fixed_failure()
                target = record['payload'] if nested else record
                value = target.pop(key)
                if mutation == 'unknown':
                    target['RAW_SENTINEL'] = value
                _recovery_fixed_failure_reject(record, 'invalid_shape')
            bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
            if typ != 'integer':
                bad_values += (0, 1)
            for bad in bad_values:
                if bad is None and typ.endswith('?'):
                    continue
                record = _recovery_fixed_failure()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_fixed_failure_reject(record, 'invalid_shape' if typ == 'object' else 'invalid_value',
                                   decode_code='invalid_value' if typ == 'object' and type(bad) is float else None)
            record = _recovery_fixed_failure()
            target = record['payload'] if nested else record
            target[key] = (DictHook() if typ == 'object' else IntHook(1) if typ == 'integer'
                           else StringHook('RAW_SENTINEL'))
            _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *_recovery_fixed_failure_args()),
                    'invalid_shape' if typ == 'object' else 'invalid_value')
        for bad_key in (StringHook('x'), 'x' * 100000, 1):
            record = _recovery_fixed_failure()
            target = record['payload'] if nested else record
            target[bad_key] = target.pop(fields[0][0])
            _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *_recovery_fixed_failure_args()), 'invalid_shape')

    record = _recovery_fixed_failure()
    for wrapper in ('payload', 'packet'):
        _recovery_fixed_failure_reject(dict(record, payload={wrapper: record['payload']}), 'invalid_shape')
    for nested in (False, True):
        record = _recovery_fixed_failure()
        target = record['payload'] if nested else record
        target.update({str(n): None for n in range(10000)})
        _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *_recovery_fixed_failure_args()), 'invalid_shape')


def test_recovery_fixed_failure_receipt_record_issuer_and_literals():
    for role in RFF_KNOWN_ROLES:
        record = dict(_recovery_fixed_failure(), issuer_role=role)
        if role in RFF_ALLOWED_ROLES:
            _recovery_fixed_failure_accept(record)
        else:
            _recovery_fixed_failure_reject(record, 'invalid_result')
    for key, bad in (('issuer_role', 'lifecycle_monitor'), ('phase', 'pre_write'),
                     ('schema_version', 's43-observation-v1')):
        _recovery_fixed_failure_reject(dict(_recovery_fixed_failure(), **{key: bad}), 'invalid_value')
    for kind in ('process_identity', 'descriptor_identity', 'socket_custody', 'source_custody',
                 'monitor_termination', 'graph_closure', 'recovery_lifecycle', 'recovery_closure_binding',
                 'recovery_control_prepared', 'recovery_control_activate', 'recovery_control_response',
                 'recovery_control_challenge', 'recovery_control_refused', 'RAW_SENTINEL', ''):
        _recovery_fixed_failure_reject(dict(_recovery_fixed_failure(), kind=kind), 'invalid_value')
    for bad in ('recovery_prepared', 'recovery_activate', 'recovery_response', 'recovery_challenge',
                'recovery_refused', 'recovery_fixed_failure', 'FIXED_FAILURE', 'fixed_failure\n', '1', 1, '', None):
        record = _recovery_fixed_failure()
        record['payload']['message_kind'] = bad
        _recovery_fixed_failure_reject(record, 'invalid_value')
    for key, value in (('database_open', False), ('binding_receipt_ids', [SUBJECT]),
                       ('owner_closure_receipt_id', OTHER), ('continued_receipt_id', SUBJECT),
                       ('cut_transaction_id', OTHER), ('requested_graph_ids', [CUST_GRAPH]),
                       ('activation_id', SUBJECT), ('challenge_id', OTHER), ('engagement_id', SUBJECT),
                       ('monitor_session_id', OTHER), ('old_owner_graph_id', CUST_GRAPH),
                       ('old_owner_id', CUST_OWNER), ('original_deadline_ns', 0),
                       ('recovery_instance_id', SUBJECT), ('recovery_owner_id', CUST_OWNER),
                       ('recovery_session_id', OTHER)):
        record = _recovery_fixed_failure()
        record['payload'][key] = value
        _recovery_fixed_failure_reject(record, 'invalid_shape')
    for key in ('reason', 'stage', 'role'):
        record = dict(_recovery_fixed_failure(), issuer_role='driver')
        record['payload'][key] = 'unknown'
        _recovery_fixed_failure_reject(record, 'invalid_value')

    for bad in ('closure_unproved', 'unexpected_transition', 'RAW_SENTINEL', '',
                'binding_refused\n', 'Binding_refused', 'binding_refusedx', 'x' * 100000):
        record = _recovery_fixed_failure()
        record['payload']['reason'] = bad
        _recovery_fixed_failure_reject(record, 'invalid_value',
                                decode_code='invalid_encoding' if len(bad) > 2048 else None)
    for bad in ('pre_write', 'closed', 'RAW_SENTINEL', '', 'bootstrap\n',
                'Bootstrap', 'bootstrapx', 'x' * 100000):
        record = _recovery_fixed_failure()
        record['payload']['stage'] = bad
        _recovery_fixed_failure_reject(record, 'invalid_value',
                                      decode_code='invalid_encoding' if len(bad) > 2048 else None)
    class ReasonHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
    for key, value in (('reason', 'deadline'), ('stage', 'bootstrap'), ('role', 'broker')):
        record = _recovery_fixed_failure()
        record['payload'][key] = ReasonHook(value)
        _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *_recovery_fixed_failure_args()), 'invalid_value')


def test_recovery_fixed_failure_receipt_record_scalar_bounds():
    for value in (0, 9223372036854775807):
        _recovery_fixed_failure_accept(dict(_recovery_fixed_failure(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, 0.0):
        _recovery_fixed_failure_reject(dict(_recovery_fixed_failure(), observed_monotonic_ns=value), 'invalid_value')
    for nested, fields in ((False, RFF_ENVELOPE_TYPES), (True, RFF_PAYLOAD_TYPES)):
        for key, typ in fields:
            if typ not in ('uuid', 'uuid?', 'hash'):
                continue
            valid = 'f' * 64 if typ == 'hash' else SUBJECT
            bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
            if typ != 'hash':
                bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
            for bad in bad_values:
                record = _recovery_fixed_failure()
                target = record['payload'] if nested else record
                target[key] = bad
                _recovery_fixed_failure_reject(record, 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _recovery_fixed_failure_accept(dict(_recovery_fixed_failure(), runtime_lock_sha256=value))
    for key, minimum, maximum in (
            ('channel_sequence', 0, 18446744073709551615), ('session_deadline_ns', 0, 9223372036854775807)):
        for value in (minimum, 1, 2, maximum):
            record = _recovery_fixed_failure()
            record['payload'][key] = value
            _recovery_fixed_failure_accept(record)
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            record = _recovery_fixed_failure()
            record['payload'][key] = value
            _recovery_fixed_failure_reject(record, 'invalid_value')

    for key in ('runtime_lock_sha256', 'bootstrap_manifest_sha256'):
        for value in ('0' * 64, 'f' * 64):
            record = _recovery_fixed_failure()
            record['payload'][key] = value
            _recovery_fixed_failure_accept(record)


def test_recovery_fixed_failure_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    for operation in (None, SUBJECT):
        record = _recovery_fixed_failure(operation)
        args = _recovery_fixed_failure_args(operation)
        for index in range(4):
            changed = list(args)
            changed[index] = OTHER
            _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *changed), 'wrong_subject')
            _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record), *changed), 'wrong_subject')
            for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
                changed = list(args)
                changed[index] = bad
                code = 'invalid_value' if type(bad) is str else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record), *changed), code)
                _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(None, *changed), code)
                _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(b'', *changed), code)
            changed = list(args)
            changed[index] = None
            if index != 1 or operation is not None:
                code = 'wrong_subject' if index == 1 else 'invalid_shape'
                _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *changed), code)
                _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record), *changed), code)
        wrong = (OTHER, operation, CUST_GRAPH, CUST_RECEIPT)
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
        record['issuer_role'] = 'driver'
        _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(record, *wrong), 'invalid_result')
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(record), *wrong), 'invalid_result')


def test_recovery_fixed_failure_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _recovery_fixed_failure()
    wire = _wire(record)
    args = _recovery_fixed_failure_args()
    reverse_payload = json.dumps(dict(reversed(tuple(record['payload'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(_wire(record['payload']), reverse_payload), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"s43-physical-receipt-v1"', b'"\\u007343-physical-receipt-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
        error = _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"receipt_id":null,' + wire[1:], b'{"receip\\u0074_id":null,' + wire[1:],
                  wire.replace(b'"payload":{', b'"payload":{"bootstrap_manifest_sha256":null,')):
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 2049, b'{"a":{"b":{"c":{}}}}', b'[[[[]]]]'):
            _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(b' ' * 2048, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(b'{"a":{"b":{}}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _recovery_fixed_failure_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _recovery_fixed_failure_reject(dict(_recovery_fixed_failure(), schema_version=text), 'invalid_value')
        oversized = dict(_recovery_fixed_failure(), schema_version='x' * 100000)
        _reject(lambda: codec.encode_recovery_fixed_failure_receipt_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_recovery_fixed_failure_receipt_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent progress-record expectations; no production-table imports.
PROG_TYPES = (
    ('clock_epoch_id', 'uuid'), ('connection_attempts', 'count?'), ('credential_reads', 'count?'),
    ('graph_id', 'uuid'), ('http_requests', 'count?'), ('issuer_instance_id', 'uuid'),
    ('issuer_role', 'enum'), ('observed_monotonic_ns', 'integer'), ('operation_id', 'uuid'),
    ('owner_id', 'uuid'), ('perspective', 'enum'), ('plaintext_request_bytes', 'bytes?'),
    ('plaintext_response_bytes', 'bytes?'), ('reason', 'enum?'), ('record_id', 'uuid'),
    ('runtime_lock_sha256', 'hash'), ('sample_sequence', 'integer'), ('schema_version', 'enum'),
    ('server_received_requests', 'count?'), ('session_id', 'uuid'), ('stage', 'enum'),
    ('tls_handshakes', 'count?'), ('tls_inbound_bytes', 'bytes?'), ('tls_outbound_bytes', 'bytes?'),
)
PROG_ROLE_PAIRS = (('connector', 'connector_local'), ('operation_worker', 'client_local'),
                   ('owned_service', 'server_local'))
PROG_STAGES = ('prepared', 'reserved', 'socket_transferred', 'tls_verified', 'released', 'pre_write', 'exchange', 'closed')
PROG_REASONS = (None, 'operator_cancel', 'deadline', 'authority_lost', 'revoked',
                'protocol_failure', 'resource_limit', 'case_complete')
PROG_KNOWN = {
    'connector': ('connection_attempts',),
    'operation_worker': ('credential_reads', 'http_requests', 'tls_handshakes',
                         'plaintext_request_bytes', 'plaintext_response_bytes', 'tls_inbound_bytes', 'tls_outbound_bytes'),
    'owned_service': ('server_received_requests', 'tls_handshakes',
                      'plaintext_request_bytes', 'plaintext_response_bytes', 'tls_inbound_bytes', 'tls_outbound_bytes'),
}
PROG_CAPS = {
    'connector': (),
    'operation_worker': (('tls_outbound_bytes', 8192), ('tls_inbound_bytes', 16384),
                         ('plaintext_request_bytes', 512), ('plaintext_response_bytes', 2048)),
    'owned_service': (('tls_outbound_bytes', 16384), ('tls_inbound_bytes', 8192),
                      ('plaintext_request_bytes', 512), ('plaintext_response_bytes', 2048)),
}


def _progress(role='operation_worker'):
    return dict(clock_epoch_id=OTHER, connection_attempts=None, credential_reads=None,
        graph_id=CUST_GRAPH, http_requests=None, issuer_instance_id=SUBJECT, issuer_role=role,
        observed_monotonic_ns=0, operation_id=SUBJECT, owner_id=CUST_OWNER,
        perspective=dict(PROG_ROLE_PAIRS)[role], plaintext_request_bytes=None,
        plaintext_response_bytes=None, reason=None, record_id=CUST_RECEIPT,
        runtime_lock_sha256='a' * 64, sample_sequence=1, schema_version='s43-progress-v1',
        server_received_requests=None, session_id=OTHER, stage='prepared', tls_handshakes=None,
        tls_inbound_bytes=None, tls_outbound_bytes=None)


PROG_CANONICAL_BYTES = (
    b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","connection_attempts":null,"credential'
    b'_reads":null,"graph_id":"72345678-1234-4234-9234-123456789abc","http_requests":null,"issuer_ins'
    b'tance_id":"12345678-1234-4234-9234-123456789abc","issuer_role":"operation_worker","observed_mon'
    b'otonic_ns":0,"operation_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62345678-1234-42'
    b'34-9234-123456789abc","perspective":"client_local","plaintext_request_bytes":null,"plaintext_re'
    b'sponse_bytes":null,"reason":null,"record_id":"82345678-1234-4234-9234-123456789abc","runtime_lo'
    b'ck_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sample_sequence"'
    b':1,"schema_version":"s43-progress-v1","server_received_requests":null,"session_id":"22345678-12'
    b'34-4234-9234-123456789abc","stage":"prepared","tls_handshakes":null,"tls_inbound_bytes":null,"t'
    b'ls_outbound_bytes":null}'
)
PROG_MAXIMUM_SIZES = (('connector', 918, True), ('operation_worker', 923, True), ('owned_service', 920, True))


def _progress_maximum(role):
    record = dict(_progress(role), observed_monotonic_ns=9223372036854775807,
                  sample_sequence=16, stage='socket_transferred', reason='protocol_failure')
    # Null is longer than 0/1 and 512; do not mistake all-known for maximum size.
    for key, maximum in PROG_CAPS[role]:
        if len(str(maximum)) >= 4:
            record[key] = maximum
    return record


def _progress_args():
    return CUST_OWNER, SUBJECT, CUST_GRAPH, CUST_RECEIPT


def _progress_accept(record):
    args = tuple(record[k] for k in ('owner_id', 'operation_id', 'graph_id', 'record_id'))
    before = _wire(record)
    assert codec.encode_progress_record(record, *args) == before
    assert _wire(record) == before
    result = codec.decode_progress_record(before, *args)
    assert type(result) is dict and result == record and result is not record
    assert all(type(v) in (str, int, type(None)) for v in result.values())
    return result


def _progress_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_progress_record(record, *_progress_args()), code)
    return _reject(lambda: codec.decode_progress_record(_wire(record), *_progress_args()), decode_code or code)


def test_progress_record_canonical_examples():
    assert len(PROG_TYPES) == 24 and len(PROG_ROLE_PAIRS) == 3
    assert len(PROG_STAGES) == len(PROG_REASONS) == 8
    assert codec.encode_progress_record(_progress(), *_progress_args()) == PROG_CANONICAL_BYTES
    assert codec.decode_progress_record(PROG_CANONICAL_BYTES, *_progress_args()) == _progress()
    for role, perspective in PROG_ROLE_PAIRS:
        for stage in PROG_STAGES:
            for reason in PROG_REASONS:
                record = dict(_progress(role), stage=stage, reason=reason)
                assert record['perspective'] == perspective and set(record) == {k for k, _ in PROG_TYPES}
                first, second = _progress_accept(record), _progress_accept(record)
                first['stage'] = 'changed'
                assert second == record
                assert codec.encode_progress_record(dict(reversed(tuple(record.items()))), *_progress_args()) == _wire(record)
        for key in PROG_KNOWN[role]:
            maximum = dict(PROG_CAPS[role]).get(key, 1)
            for value in (None, 0, maximum):
                _progress_accept(dict(_progress(role), **{key: value}))
        # Claims at every stage do not prove that stage or observed progress.
        for stage in PROG_STAGES:
            record = dict(_progress(role), stage=stage)
            record.update({key: dict(PROG_CAPS[role]).get(key, 1) for key in PROG_KNOWN[role]})
            _progress_accept(record)
    equal = _progress()
    for key, typ in PROG_TYPES:
        if typ == 'uuid':
            equal[key] = SUBJECT
    _progress_accept(equal)
    for role, size, recovery_fits in PROG_MAXIMUM_SIZES:
        record = _progress_maximum(role)
        assert len(_wire(record)) == size and size <= 3072
        assert (size <= 1024) is recovery_fits
        _progress_accept(record)
    assert len(PROG_MAXIMUM_SIZES) == 3


def test_progress_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    class IntHook(int):
        def __lt__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _progress_reject(value, 'invalid_shape')
    _progress_reject([{}], 'invalid_shape', 'invalid_encoding')
    _reject(lambda: codec.encode_progress_record(DictHook(_progress()), *_progress_args()), 'invalid_shape')
    _reject(lambda: codec.encode_progress_record(1.0, *_progress_args()), 'invalid_shape')
    _reject(lambda: codec.decode_progress_record(b'1.0', *_progress_args()), 'invalid_value')
    for key, typ in PROG_TYPES:
        for mutation in ('missing', 'unknown'):
            record = _progress()
            value = record.pop(key)
            if mutation == 'unknown':
                record['RAW_SENTINEL'] = value
            _progress_reject(record, 'invalid_shape')
        bad_values = (None, True, False, 1.0, [], {}, 'RAW_SENTINEL')
        if typ not in ('integer', 'count?', 'bytes?'):
            bad_values += (0, 1)
        for bad in bad_values:
            if bad is None and typ.endswith('?'):
                continue
            _progress_reject(dict(_progress(), **{key: bad}), 'invalid_value',
                             'invalid_encoding' if type(bad) in (dict, list) else None)
        bad = IntHook(1) if typ in ('integer', 'count?', 'bytes?') else StringHook('RAW_SENTINEL')
        _reject(lambda: codec.encode_progress_record(dict(_progress(), **{key: bad}), *_progress_args()), 'invalid_value')
        _reject(lambda: codec.encode_progress_record(dict(_progress(), **{key: b'RAW_SENTINEL'}), *_progress_args()), 'invalid_value')
    for bad_key in (StringHook('x'), 'x' * 100000, 1):
        record = _progress()
        record[bad_key] = record.pop('clock_epoch_id')
        _reject(lambda: codec.encode_progress_record(record, *_progress_args()), 'invalid_shape')
    _progress_reject(dict(_progress(), RAW_SENTINEL=0), 'invalid_shape')
    for wrapper in ('payload', 'packet'):
        _progress_reject({wrapper: _progress()}, 'invalid_shape', 'invalid_encoding')
    record = dict(_progress(), **{str(n): None for n in range(10000)})
    _reject(lambda: codec.encode_progress_record(record, *_progress_args()), 'invalid_shape')


def test_progress_record_roles_and_literals():
    for role, expected in PROG_ROLE_PAIRS:
        for _, perspective in PROG_ROLE_PAIRS:
            record = dict(_progress(role), perspective=perspective)
            if perspective == expected:
                _progress_accept(record)
            else:
                _progress_reject(record, 'invalid_result')
                _progress_reject(dict(record, stage='unknown'), 'invalid_value')
        for key, typ in PROG_TYPES:
            if typ not in ('count?', 'bytes?') or key in PROG_KNOWN[role]:
                continue
            for known in (0, 1):
                _progress_reject(dict(_progress(role), **{key: known}), 'invalid_result')
            _progress_reject(dict(_progress(role), **{key: 0, 'sample_sequence': 17}), 'invalid_value')
    for role in ('driver', 'supervisor', 'broker', 'reviewer', 'fixture_source', 'release_guard',
                 'graphical_display', 'fixture_probe', 'unknown'):
        _progress_reject(dict(_progress(), issuer_role=role), 'invalid_value')
    for key, values in (
            ('issuer_role', ('operation_worker',)), ('perspective', ('client_local',)),
            ('stage', PROG_STAGES), ('reason', PROG_REASONS[1:]),
            ('schema_version', ('s43-progress-v1',))):
        for value in values:
            for bad in (value.upper(), value + '\n', value + 'x', '', 'x' * 100000):
                _progress_reject(dict(_progress(), **{key: bad}), 'invalid_value',
                                 'invalid_encoding' if len(bad) > 3072 else None)
    for key, value in (('stage', 'ready'), ('stage', 'closure'), ('reason', 'unexpected_exit'),
                       ('reason', 'bootstrap_refused'), ('schema_version', 's43-physical-receipt-v1')):
        _progress_reject(dict(_progress(), **{key: value}), 'invalid_value')
    class EnumHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
    for key, value in (('issuer_role', 'operation_worker'), ('perspective', 'client_local'),
                       ('stage', 'prepared'), ('reason', 'deadline'), ('schema_version', 's43-progress-v1')):
        _reject(lambda: codec.encode_progress_record(dict(_progress(), **{key: EnumHook(value)}), *_progress_args()), 'invalid_value')


def test_progress_record_scalar_bounds():
    for key, minimum, maximum in (('sample_sequence', 1, 16), ('observed_monotonic_ns', 0, 9223372036854775807)):
        for value in (minimum, maximum):
            _progress_accept(dict(_progress(), **{key: value}))
        for value in (minimum - 1, maximum + 1, True, False, 1.0):
            _progress_reject(dict(_progress(), **{key: value}), 'invalid_value')
    for key, typ in PROG_TYPES:
        if typ not in ('uuid', 'hash'):
            continue
        valid = 'f' * 64 if typ == 'hash' else SUBJECT
        bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '')
        if typ == 'uuid':
            bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
        for bad in bad_values:
            _progress_reject(dict(_progress(), **{key: bad}), 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _progress_accept(dict(_progress(), runtime_lock_sha256=value))
    for role, _ in PROG_ROLE_PAIRS:
        for key in PROG_KNOWN[role]:
            if dict(PROG_TYPES)[key] == 'count?':
                for value in (None, 0, 1):
                    _progress_accept(dict(_progress(role), **{key: value}))
                for value in (-1, 2, True, False, 1.0):
                    _progress_reject(dict(_progress(role), **{key: value}), 'invalid_value')
        for key, cap in PROG_CAPS[role]:
            for value in (None, 0, cap):
                _progress_accept(dict(_progress(role), **{key: value}))
            for value in dict.fromkeys((cap + 1, 16384)):
                record = dict(_progress(role), **{key: value})
                if value <= cap:
                    _progress_accept(record)
                else:
                    _progress_reject(record, 'invalid_value' if value > 16384 else 'invalid_result')
            for value in (-1, 16385, True, False, 1.0):
                _progress_reject(dict(_progress(role), **{key: value}), 'invalid_value')
    # Server direction inverts TLS only, not named plaintext request/response.
    _progress_accept(dict(_progress('owned_service'), tls_outbound_bytes=16384, tls_inbound_bytes=8192,
                          plaintext_request_bytes=512, plaintext_response_bytes=2048))
    _progress_accept(dict(_progress(), tls_outbound_bytes=8192, tls_inbound_bytes=16384,
                          plaintext_request_bytes=512, plaintext_response_bytes=2048))
    _progress_reject(dict(_progress(), tls_outbound_bytes=8193), 'invalid_result')
    _progress_reject(dict(_progress('owned_service'), tls_inbound_bytes=8193), 'invalid_result')
    for role in ('operation_worker', 'owned_service'):
        _progress_reject(dict(_progress(role), plaintext_request_bytes=513), 'invalid_result')
        _progress_reject(dict(_progress(role), plaintext_response_bytes=2049), 'invalid_result')


def test_progress_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    record, args = _progress(), _progress_args()
    for index in range(4):
        changed = list(args)
        changed[index] = OTHER
        _reject(lambda: codec.encode_progress_record(record, *changed), 'wrong_subject')
        _reject(lambda: codec.decode_progress_record(_wire(record), *changed), 'wrong_subject')
        for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
            changed = list(args)
            changed[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            _reject(lambda: codec.encode_progress_record(record, *changed), code)
            _reject(lambda: codec.decode_progress_record(_wire(record), *changed), code)
            _reject(lambda: codec.encode_progress_record(None, *changed), code)
            _reject(lambda: codec.decode_progress_record(b'', *changed), code)
    wrong = (OTHER, SUBJECT, CUST_GRAPH, CUST_RECEIPT)
    _reject(lambda: codec.decode_progress_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
    for bad, code in ((dict(record, stage='unknown'), 'invalid_value'),
                      (dict(record, perspective='server_local'), 'invalid_result')):
        _reject(lambda: codec.encode_progress_record(bad, *wrong), code)
        _reject(lambda: codec.decode_progress_record(_wire(bad), *wrong), code)


def test_progress_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record, args = _progress(), _progress_args()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"s43-progress-v1"', b'"\\u007343-progress-v1"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{}}', b'[[]]'):
        error = _reject(lambda: codec.decode_progress_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"record_id":null,' + wire[1:], b'{"recor\\u0064_id":null,' + wire[1:]):
        _reject(lambda: codec.decode_progress_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_progress_record(wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_progress_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{}}', b'[[]]'):
            _reject(lambda: codec.decode_progress_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_progress_record(b' ' * 3072, *args), 'invalid_encoding')
        assert len(calls) == 1
        for frame in (b'{}', b'[]'):
            _reject(lambda: codec.decode_progress_record(frame, *args), 'invalid_shape')
        assert len(calls) == 3
        _progress_accept(record)
        assert len(calls) == 4
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _progress_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, schema_version='x' * 100000)
        _reject(lambda: codec.encode_progress_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_progress_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent public-binding expectations; list order is significant and preserved.
PUBB_TYPES = (('kind', 'enum'), ('public_manifest_sha256', 'hash'), ('record_id', 'uuid'),
              ('related_ids', 'list'), ('schema_version', 'enum'), ('subject_id', 'uuid'))
PUBB_KINDS = ('runtime', 'graph', 'role', 'input', 'source_manifest')
PUBB_IDS = (
    '00000000-1234-4234-9234-123456789abc', '00000001-1234-4234-9234-123456789abc',
    '00000002-1234-4234-9234-123456789abc', '00000003-1234-4234-9234-123456789abc',
    '00000004-1234-4234-9234-123456789abc', '00000005-1234-4234-9234-123456789abc',
    '00000006-1234-4234-9234-123456789abc', '00000007-1234-4234-9234-123456789abc',
    '00000008-1234-4234-9234-123456789abc', '00000009-1234-4234-9234-123456789abc',
    '0000000a-1234-4234-9234-123456789abc',
)


def _public_binding():
    return dict(kind='runtime', public_manifest_sha256='a' * 64, record_id=OTHER,
                related_ids=[OTHER, SUBJECT], schema_version='s43-public-binding-v1', subject_id=SUBJECT)


PUBB_CANONICAL_BYTES = (
    b'{"kind":"runtime","public_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaa","record_id":"22345678-1234-4234-9234-123456789abc","related_ids":["22345678-1234'
    b'-4234-9234-123456789abc","12345678-1234-4234-9234-123456789abc"],"schema_version":"s43-public-b'
    b'inding-v1","subject_id":"12345678-1234-4234-9234-123456789abc"}'
)
PUBB_MAXIMUM_BYTES = 707


def _public_binding_args():
    return SUBJECT, OTHER


def _public_binding_accept(record):
    args = record['subject_id'], record['record_id']
    before = _wire(record)
    assert codec.encode_public_binding_record(record, *args) == before
    assert _wire(record) == before
    result = codec.decode_public_binding_record(before, *args)
    assert type(result) is dict and result == record and result is not record
    assert type(result['related_ids']) is list and result['related_ids'] is not record['related_ids']
    return result


def _public_binding_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_public_binding_record(record, *_public_binding_args()), code)
    return _reject(lambda: codec.decode_public_binding_record(_wire(record), *_public_binding_args()), decode_code or code)


def test_public_binding_record_canonical_examples():
    assert len(PUBB_TYPES) == 6 and len(PUBB_KINDS) == 5 and len(PUBB_IDS) == 11
    assert codec.encode_public_binding_record(_public_binding(), *_public_binding_args()) == PUBB_CANONICAL_BYTES
    assert codec.decode_public_binding_record(PUBB_CANONICAL_BYTES, *_public_binding_args()) == _public_binding()
    orders = ([], [SUBJECT], [OTHER, SUBJECT], list(PUBB_IDS),
              list(reversed(PUBB_IDS)), list(PUBB_IDS[5:] + PUBB_IDS[:5]))
    for kind in PUBB_KINDS:
        for ids in orders:
            record = dict(_public_binding(), kind=kind, related_ids=list(ids))
            assert set(record) == {k for k, _ in PUBB_TYPES}
            first, second = _public_binding_accept(record), _public_binding_accept(record)
            first['related_ids'].append('changed')
            first['kind'] = 'changed'
            assert second == record and record['related_ids'] == ids
            assert codec.encode_public_binding_record(dict(reversed(tuple(record.items()))), *_public_binding_args()) == _wire(record)
    _public_binding_accept(dict(_public_binding(), record_id=SUBJECT, related_ids=[SUBJECT]))
    maximum = dict(_public_binding(), kind='source_manifest', related_ids=list(PUBB_IDS))
    assert len(_wire(maximum)) == PUBB_MAXIMUM_BYTES == 707
    assert PUBB_MAXIMUM_BYTES <= 1024 < 3072
    _public_binding_accept(maximum)
    original = _public_binding()
    first = _public_binding_accept(original)
    original['related_ids'].clear()
    assert first['related_ids'] == [OTHER, SUBJECT]


def test_public_binding_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class ListHook(list):
        def __len__(self):
            raise AssertionError('hook reached')
        def __iter__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1], [{}]):
        _public_binding_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_public_binding_record(1.0, *_public_binding_args()), 'invalid_shape')
    _reject(lambda: codec.decode_public_binding_record(b'1.0', *_public_binding_args()), 'invalid_value')
    _reject(lambda: codec.encode_public_binding_record(DictHook(_public_binding()), *_public_binding_args()), 'invalid_shape')
    for key, typ in PUBB_TYPES:
        for mutation in ('missing', 'unknown'):
            record = _public_binding()
            value = record.pop(key)
            if mutation == 'unknown':
                record['RAW_SENTINEL'] = value
            _public_binding_reject(record, 'invalid_shape')
        for bad in (None, True, False, 0, 1, 1.0, {}, 'RAW_SENTINEL'):
            _public_binding_reject(dict(_public_binding(), **{key: bad}),
                'invalid_shape' if typ == 'list' else 'invalid_value',
                'invalid_value' if typ == 'list' and type(bad) is float else None)
        if typ != 'list':
            _public_binding_reject(dict(_public_binding(), **{key: []}), 'invalid_value')
        bad = ListHook([SUBJECT]) if typ == 'list' else StringHook('RAW_SENTINEL')
        _reject(lambda: codec.encode_public_binding_record(dict(_public_binding(), **{key: bad}), *_public_binding_args()),
                'invalid_shape' if typ == 'list' else 'invalid_value')
        _reject(lambda: codec.encode_public_binding_record(dict(_public_binding(), **{key: b'RAW_SENTINEL'}), *_public_binding_args()),
                'invalid_shape' if typ == 'list' else 'invalid_value')
    for bad_key in (StringHook('x'), 'x' * 100000, 1):
        record = _public_binding()
        record[bad_key] = record.pop('kind')
        _reject(lambda: codec.encode_public_binding_record(record, *_public_binding_args()), 'invalid_shape')
    _public_binding_reject(dict(_public_binding(), RAW_SENTINEL=0), 'invalid_shape')
    for wrapper in ('payload', 'packet'):
        _public_binding_reject({wrapper: _public_binding()}, 'invalid_shape', 'invalid_encoding')
    record = dict(_public_binding(), **{str(n): None for n in range(10000)})
    _reject(lambda: codec.encode_public_binding_record(record, *_public_binding_args()), 'invalid_shape')


def test_public_binding_record_kind_and_literals():
    for kind in PUBB_KINDS:
        _public_binding_accept(dict(_public_binding(), kind=kind))
    for key, values in (('kind', PUBB_KINDS), ('schema_version', ('s43-public-binding-v1',))):
        for value in values:
            for bad in (value.upper(), value + '\n', value + 'x', '', 'x' * 100000):
                _public_binding_reject(dict(_public_binding(), **{key: bad}), 'invalid_value',
                                       'invalid_encoding' if len(bad) > 3072 else None)
    for key, bad in (('kind', 'recovery_closure_binding'), ('kind', 'public_binding'),
                     ('kind', 'manifest'), ('kind', 'unknown'), ('schema_version', 's43-physical-receipt-v1')):
        _public_binding_reject(dict(_public_binding(), **{key: bad}), 'invalid_value')
    class EnumHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
    for key, value in (('kind', 'runtime'), ('schema_version', 's43-public-binding-v1')):
        _reject(lambda: codec.encode_public_binding_record(dict(_public_binding(), **{key: EnumHook(value)}), *_public_binding_args()), 'invalid_value')


def test_public_binding_record_list_and_scalar_bounds():
    for key, typ in PUBB_TYPES:
        if typ not in ('uuid', 'hash'):
            continue
        valid = 'f' * 64 if typ == 'hash' else SUBJECT
        bad_values = (valid.upper(), valid + '\n', valid + 'x', 'x' + valid, valid[:-1], '', 'x' * 100000)
        if typ == 'uuid':
            bad_values += (SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'))
        for bad in bad_values:
            _public_binding_reject(dict(_public_binding(), **{key: bad}), 'invalid_value',
                                   'invalid_encoding' if len(bad) > 3072 else None)
    for value in ('0' * 64, 'f' * 64):
        _public_binding_accept(dict(_public_binding(), public_manifest_sha256=value))
    for count in (0, 1, 2, 11):
        _public_binding_accept(dict(_public_binding(), related_ids=list(PUBB_IDS[:count])))
    _public_binding_reject(dict(_public_binding(), related_ids=[*PUBB_IDS, SUBJECT]), 'invalid_value')
    _public_binding_reject(dict(_public_binding(), related_ids=[SUBJECT] * 12), 'invalid_value')
    class HashHook(str):
        def __hash__(self):
            raise AssertionError('hash hook reached')
        def __eq__(self, other):
            raise AssertionError('comparison hook reached')
    class RawHook:
        def __hash__(self):
            raise AssertionError('hash hook reached')
    for ids in ([HashHook(SUBJECT)], [SUBJECT, SUBJECT, HashHook(OTHER)],
                [RawHook()] * 12, [HashHook(SUBJECT)] * 100000):
        _reject(lambda: codec.encode_public_binding_record(dict(_public_binding(), related_ids=ids), *_public_binding_args()), 'invalid_value')
    for ids in ([SUBJECT, SUBJECT], [SUBJECT, OTHER, SUBJECT], [OTHER, SUBJECT, SUBJECT],
                [*PUBB_IDS[:-1], PUBB_IDS[0]], [SUBJECT, SUBJECT, 'RAW_SENTINEL']):
        _public_binding_reject(dict(_public_binding(), related_ids=ids), 'invalid_value')
    bad_ids = (None, True, False, 0, 1, 1.0, {}, [], '', SUBJECT.upper(), SUBJECT + '\n',
               SUBJECT + 'x', 'x' + SUBJECT, SUBJECT[:-1], SUBJECT.replace('-4234-', '-1234-'),
               SUBJECT.replace('-9234-', '-7234-'), 'x' * 100000)
    for bad in bad_ids:
        decode_code = 'invalid_encoding' if type(bad) in (dict, list) or (type(bad) is str and len(bad) > 3072) else None
        _public_binding_reject(dict(_public_binding(), related_ids=[bad]), 'invalid_value', decode_code)
    for bad in ((SUBJECT,), {SUBJECT}, iter([SUBJECT])):
        _reject(lambda: codec.encode_public_binding_record(dict(_public_binding(), related_ids=bad), *_public_binding_args()), 'invalid_shape')


def test_public_binding_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    record, args = _public_binding(), _public_binding_args()
    for index in range(2):
        changed = list(args)
        changed[index] = PUBB_IDS[0]
        _reject(lambda: codec.encode_public_binding_record(record, *changed), 'wrong_subject')
        _reject(lambda: codec.decode_public_binding_record(_wire(record), *changed), 'wrong_subject')
        for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
            changed = list(args)
            changed[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            _reject(lambda: codec.encode_public_binding_record(record, *changed), code)
            _reject(lambda: codec.decode_public_binding_record(_wire(record), *changed), code)
            _reject(lambda: codec.encode_public_binding_record(None, *changed), code)
            _reject(lambda: codec.decode_public_binding_record(b'', *changed), code)
    wrong = (PUBB_IDS[0], OTHER)
    _reject(lambda: codec.decode_public_binding_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
    for bad, code in ((dict(record, kind='unknown'), 'invalid_value'),
                      (dict(record, related_ids=[SUBJECT, SUBJECT]), 'invalid_value'),
                      (dict(record, related_ids=None), 'invalid_shape')):
        _reject(lambda: codec.encode_public_binding_record(bad, *wrong), code)
        _reject(lambda: codec.decode_public_binding_record(_wire(bad), *wrong), code)


def test_public_binding_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record, args = _public_binding(), _public_binding_args()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"runtime"', b'"\\u0072untime"'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{"b":{}}}', b'[[[]]]'):
        error = _reject(lambda: codec.decode_public_binding_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"record_id":null,' + wire[1:], b'{"recor\\u0064_id":null,' + wire[1:]):
        _reject(lambda: codec.decode_public_binding_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_public_binding_record(wire.replace(b'"runtime"', scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_public_binding_record(frame, *args), 'invalid_shape')
    reordered = dict(record, related_ids=list(reversed(record['related_ids'])))
    assert _wire(reordered) != wire
    _public_binding_accept(reordered)
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{"b":{}}}', b'[[[]]]'):
            _reject(lambda: codec.decode_public_binding_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_public_binding_record(b' ' * 3072, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_public_binding_record(b'{"related_ids":[]}', *args), 'invalid_shape')
        assert len(calls) == 2
        _public_binding_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _public_binding_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, schema_version='x' * 100000)
        _reject(lambda: codec.encode_public_binding_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_public_binding_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent lookup-observation grammar and fixtures; no production-table oracle.
LOOKO_TYPES = (
    ('clock_epoch_id', 'uuid'), ('closure_event_id', 'uuid?'), ('completion_event_id', 'uuid?'),
    ('issuer_instance_id', 'uuid'), ('lease_id', 'uuid?'), ('observed_monotonic_ns', 'integer'),
    ('operation_id', 'uuid'), ('owner_id', 'uuid'), ('record_id', 'uuid'),
    ('result_operation_id', 'uuid?'), ('runtime_lock_sha256', 'hash'),
    ('schema_version', 'literal'), ('session_id', 'uuid'), ('status', 'enum'),
)
LOOKO_STATUSES = ('closed', 'not_closed', 'absent', 'unavailable')
LOOKO_REFERENCES = ('lease_id', 'closure_event_id', 'completion_event_id', 'result_operation_id')
LOOKO_OWNER = '62345678-1234-4234-9234-123456789abc'
LOOKO_RECORD = '82345678-1234-4234-9234-123456789abc'
LOOKO_CASES = (('closed', False), ('closed', True), ('not_closed', False),
               ('absent', False), ('unavailable', False))
LOOKO_GOLDEN_CASES = (
    ('closed', False, (
        b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","closure_event_id":"22345678-1234-4234'
        b'-9234-123456789abc","completion_event_id":null,"issuer_instance_id":"12345678-1234-4234-9234-12'
        b'3456789abc","lease_id":"22345678-1234-4234-9234-123456789abc","observed_monotonic_ns":0,"operat'
        b'ion_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62345678-1234-4234-9234-123456789abc'
        b'","record_id":"82345678-1234-4234-9234-123456789abc","result_operation_id":null,"runtime_lock_s'
        b'ha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43'
        b'-lookup-observed-v1","session_id":"22345678-1234-4234-9234-123456789abc","status":"closed"}'
    )),
    ('closed', True, (
        b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","closure_event_id":"22345678-1234-4234'
        b'-9234-123456789abc","completion_event_id":"22345678-1234-4234-9234-123456789abc","issuer_instan'
        b'ce_id":"12345678-1234-4234-9234-123456789abc","lease_id":"22345678-1234-4234-9234-123456789abc"'
        b',"observed_monotonic_ns":0,"operation_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62'
        b'345678-1234-4234-9234-123456789abc","record_id":"82345678-1234-4234-9234-123456789abc","result_'
        b'operation_id":"12345678-1234-4234-9234-123456789abc","runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema_version":"s43-lookup-observed-v1","sessi'
        b'on_id":"22345678-1234-4234-9234-123456789abc","status":"closed"}'
    )),
    ('not_closed', False, (
        b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","closure_event_id":null,"completion_ev'
        b'ent_id":null,"issuer_instance_id":"12345678-1234-4234-9234-123456789abc","lease_id":null,"obser'
        b'ved_monotonic_ns":0,"operation_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62345678-'
        b'1234-4234-9234-123456789abc","record_id":"82345678-1234-4234-9234-123456789abc","result_operati'
        b'on_id":null,"runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaa","schema_version":"s43-lookup-observed-v1","session_id":"22345678-1234-4234-9234-123456789'
        b'abc","status":"not_closed"}'
    )),
    ('absent', False, (
        b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","closure_event_id":null,"completion_ev'
        b'ent_id":null,"issuer_instance_id":"12345678-1234-4234-9234-123456789abc","lease_id":null,"obser'
        b'ved_monotonic_ns":0,"operation_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62345678-'
        b'1234-4234-9234-123456789abc","record_id":"82345678-1234-4234-9234-123456789abc","result_operati'
        b'on_id":null,"runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaa","schema_version":"s43-lookup-observed-v1","session_id":"22345678-1234-4234-9234-123456789'
        b'abc","status":"absent"}'
    )),
    ('unavailable', False, (
        b'{"clock_epoch_id":"22345678-1234-4234-9234-123456789abc","closure_event_id":null,"completion_ev'
        b'ent_id":null,"issuer_instance_id":"12345678-1234-4234-9234-123456789abc","lease_id":null,"obser'
        b'ved_monotonic_ns":0,"operation_id":"12345678-1234-4234-9234-123456789abc","owner_id":"62345678-'
        b'1234-4234-9234-123456789abc","record_id":"82345678-1234-4234-9234-123456789abc","result_operati'
        b'on_id":null,"runtime_lock_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaa","schema_version":"s43-lookup-observed-v1","session_id":"22345678-1234-4234-9234-123456789'
        b'abc","status":"unavailable"}'
    )),
)
LOOKO_MAXIMUM_SIZES = (('closed', False, 679), ('closed', True, 747), ('not_closed', False, 615), ('absent', False, 611), ('unavailable', False, 616))


def _lookup_observed(status='closed', completed=True):
    closed = status == 'closed'
    return dict(clock_epoch_id=OTHER, closure_event_id=OTHER if closed else None,
        completion_event_id=OTHER if closed and completed else None, issuer_instance_id=SUBJECT,
        lease_id=OTHER if closed else None, observed_monotonic_ns=0, operation_id=SUBJECT,
        owner_id=LOOKO_OWNER, record_id=LOOKO_RECORD,
        result_operation_id=SUBJECT if closed and completed else None,
        runtime_lock_sha256='a' * 64, schema_version='s43-lookup-observed-v1',
        session_id=OTHER, status=status)


def _lookup_observed_args():
    return LOOKO_OWNER, SUBJECT, LOOKO_RECORD


def _lookup_observed_accept(record):
    args = tuple(record[k] for k in ('owner_id', 'operation_id', 'record_id'))
    before = _wire(record)
    assert codec.encode_lookup_observed_record(record, *args) == before
    assert _wire(record) == before
    result = codec.decode_lookup_observed_record(before, *args)
    assert type(result) is dict and result == record and result is not record
    assert all(type(v) in (str, int, type(None)) for v in result.values())
    return result


def _lookup_observed_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_lookup_observed_record(record, *_lookup_observed_args()), code)
    return _reject(lambda: codec.decode_lookup_observed_record(_wire(record), *_lookup_observed_args()), decode_code or code)


def test_lookup_observed_record_canonical_examples():
    assert len(LOOKO_TYPES) == 14 and len(LOOKO_STATUSES) == 4 and len(LOOKO_CASES) == 5
    assert tuple((s, c) for s, c, _ in LOOKO_GOLDEN_CASES) == LOOKO_CASES
    for status, completed, golden in LOOKO_GOLDEN_CASES:
        record = _lookup_observed(status, completed)
        assert set(record) == {k for k, _ in LOOKO_TYPES}
        assert codec.encode_lookup_observed_record(record, *_lookup_observed_args()) == golden
        assert codec.decode_lookup_observed_record(golden, *_lookup_observed_args()) == record
        first, second = _lookup_observed_accept(record), _lookup_observed_accept(record)
        first['status'] = 'changed'
        assert second == record
        assert codec.encode_lookup_observed_record(dict(reversed(tuple(record.items()))), *_lookup_observed_args()) == golden
    for status, completed, size in LOOKO_MAXIMUM_SIZES:
        record = dict(_lookup_observed(status, completed), observed_monotonic_ns=9223372036854775807)
        assert len(_wire(record)) == size and size <= 2048 < 3072
        _lookup_observed_accept(record)
    assert len(LOOKO_MAXIMUM_SIZES) == 5
    assert max(LOOKO_MAXIMUM_SIZES, key=lambda row: row[2])[:2] == ('closed', True)
    equal = _lookup_observed()
    for key, typ in LOOKO_TYPES:
        if typ.startswith('uuid'):
            equal[key] = SUBJECT
    _lookup_observed_accept(equal)


def test_lookup_observed_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        __hash__ = str.__hash__
    class IntHook(int):
        def __le__(self, other):
            raise AssertionError('hook reached')
        def __ge__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _lookup_observed_reject(value, 'invalid_shape')
    for value in ([{}], {'payload': _lookup_observed()}, {'packet': _lookup_observed()}):
        _lookup_observed_reject(value, 'invalid_shape', 'invalid_encoding')
    _reject(lambda: codec.encode_lookup_observed_record(DictHook(_lookup_observed()), *_lookup_observed_args()), 'invalid_shape')
    _reject(lambda: codec.encode_lookup_observed_record(1.0, *_lookup_observed_args()), 'invalid_shape')
    _reject(lambda: codec.decode_lookup_observed_record(b'1.0', *_lookup_observed_args()), 'invalid_value')
    for key, typ in LOOKO_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            record = _lookup_observed()
            if mutation != 'extra':
                record.pop(key)
            if mutation != 'missing':
                record['RAW_SENTINEL'] = None
            _lookup_observed_reject(record, 'invalid_shape')
        for bad in (None, True, False, 1.0, [], {}, 'RAW_SENTINEL', 0):
            if typ == 'integer' and type(bad) is int:
                continue
            code = 'invalid_result' if bad is None and typ.endswith('?') else 'invalid_value'
            _lookup_observed_reject(dict(_lookup_observed(), **{key: bad}), code,
                                    'invalid_encoding' if type(bad) in (dict, list) else code)
        hook = IntHook(0) if typ == 'integer' else StringHook(SUBJECT)
        _reject(lambda: codec.encode_lookup_observed_record(dict(_lookup_observed(), **{key: hook}), *_lookup_observed_args()), 'invalid_value')
    for key in ('x' * 33, 'x' * 100000, 1, StringHook('status')):
        record = _lookup_observed()
        record.pop('status')
        record[key] = 'closed'
        _reject(lambda: codec.encode_lookup_observed_record(record, *_lookup_observed_args()), 'invalid_shape')
    _reject(lambda: codec.encode_lookup_observed_record(dict.fromkeys(range(10000)), *_lookup_observed_args()), 'invalid_shape')


def test_lookup_observed_record_status_and_literals():
    for status in LOOKO_STATUSES:
        for mask in range(16):
            record = _lookup_observed(status)
            for bit, key in enumerate(LOOKO_REFERENCES):
                record[key] = SUBJECT if mask & (1 << bit) else None
            accepted = mask in (3, 15) if status == 'closed' else mask == 0
            if accepted:
                _lookup_observed_accept(record)
            else:
                _lookup_observed_reject(record, 'invalid_result')
    _lookup_observed_reject(dict(_lookup_observed(), result_operation_id=OTHER), 'invalid_result')
    # Every scalar is checked before any status/link relationship.
    for key, typ in LOOKO_TYPES:
        bad = dict(_lookup_observed('absent'), lease_id=SUBJECT)
        bad[key] = 'RAW_SENTINEL'
        _lookup_observed_reject(bad, 'invalid_value')
    for key, literal in (('status', 'closed'), ('schema_version', 's43-lookup-observed-v1')):
        for bad in ('', literal.upper(), literal + '\n', literal + 'x', 'x' * 65, 'x' * 100000):
            _reject(lambda: codec.encode_lookup_observed_record(dict(_lookup_observed(), **{key: bad}), *_lookup_observed_args()), 'invalid_value')
            if len(bad) < 100000:
                _lookup_observed_reject(dict(_lookup_observed(), **{key: bad}), 'invalid_value')


def test_lookup_observed_record_scalar_bounds():
    for key, typ in LOOKO_TYPES:
        if not typ.startswith('uuid'):
            continue
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''), SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), '0' * 36, 'x' * 65):
            _lookup_observed_reject(dict(_lookup_observed(), **{key: bad}), 'invalid_value')
    for bad in ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 63 + '\n', 'é' * 64):
        _lookup_observed_reject(dict(_lookup_observed(), runtime_lock_sha256=bad), 'invalid_value')
    for value in ('0' * 64, 'f' * 64):
        _lookup_observed_accept(dict(_lookup_observed(), runtime_lock_sha256=value))
    for value in (0, 9223372036854775807):
        _lookup_observed_accept(dict(_lookup_observed(), observed_monotonic_ns=value))
    for value in (-1, 9223372036854775808, True, False, 0.0, '0', None):
        _lookup_observed_reject(dict(_lookup_observed(), observed_monotonic_ns=value), 'invalid_value')


def test_lookup_observed_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    record, args = _lookup_observed(), _lookup_observed_args()
    for index in range(3):
        changed = list(args)
        changed[index] = OTHER
        _reject(lambda: codec.encode_lookup_observed_record(record, *changed), 'wrong_subject')
        _reject(lambda: codec.decode_lookup_observed_record(_wire(record), *changed), 'wrong_subject')
        for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
            changed = list(args)
            changed[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            for value in (record, None):
                _reject(lambda: codec.encode_lookup_observed_record(value, *changed), code)
            for value in (_wire(record), b''):
                _reject(lambda: codec.decode_lookup_observed_record(value, *changed), code)
    for first, second in ((0, 1), (0, 2), (1, 2)):
        changed = list(args)
        changed[first], changed[second] = 'malformed', None
        _reject(lambda: codec.encode_lookup_observed_record(None, *changed), 'invalid_value')
        _reject(lambda: codec.decode_lookup_observed_record(b'', *changed), 'invalid_value')
        changed[first], changed[second] = None, 'malformed'
        _reject(lambda: codec.encode_lookup_observed_record(None, *changed), 'invalid_shape')
        _reject(lambda: codec.decode_lookup_observed_record(b'', *changed), 'invalid_shape')
    wrong = (OTHER, OTHER, OTHER)
    _reject(lambda: codec.decode_lookup_observed_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
    for bad, code in ((dict(record, status='unknown'), 'invalid_value'),
                      (dict(record, result_operation_id=OTHER), 'invalid_result'),
                      (dict(record, lease_id=None), 'invalid_result')):
        _reject(lambda: codec.encode_lookup_observed_record(bad, *wrong), code)
        _reject(lambda: codec.decode_lookup_observed_record(_wire(bad), *wrong), code)


def test_lookup_observed_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record, args = _lookup_observed(), _lookup_observed_args()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"closed"', b'"\\u0063losed"'),
                  wire.replace(b'"observed_monotonic_ns":0', b'"observed_monotonic_ns":-0'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{}}', b'[[]]'):
        error = _reject(lambda: codec.decode_lookup_observed_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"record_id":null,' + wire[1:], b'{"recor\\u0064_id":null,' + wire[1:]):
        _reject(lambda: codec.decode_lookup_observed_record(frame, *args), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity'):
        _reject(lambda: codec.decode_lookup_observed_record(wire.replace(b'"closed"', scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_lookup_observed_record(frame, *args), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{}}', b'[[]]', _wire({'payload': record})):
            _reject(lambda: codec.decode_lookup_observed_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_lookup_observed_record(b' ' * 3072, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_lookup_observed_record(b'{}', *args), 'invalid_shape')
        assert len(calls) == 2
        _lookup_observed_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _lookup_observed_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, schema_version='x' * 100000)
        _reject(lambda: codec.encode_lookup_observed_record(oversized, *args), 'invalid_value')
        _reject(lambda: codec.decode_lookup_observed_record(_wire(oversized), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent transaction-result grammar and fixtures; no production-table oracle.
TXNR_TYPES = (
    ('call_id', 'uuid'), ('last_event_sequence', 'sequence?'), ('lease_id', 'uuid?'),
    ('operation_id', 'uuid?'), ('reason', 'reason?'), ('schema_version', 'literal'),
    ('status', 'enum'), ('transaction_id', 'uuid?'),
)
TXNR_STATUSES = ('committed', 'refused', 'unavailable', 'uncertain')
TXNR_REASONS = (None, 'invalid_input', 'stale_authority', 'wrong_state', 'expired',
                'budget_exhausted', 'scope_refused', 'audit_unavailable', 'store_unavailable',
                'commit_unknown', 'cleanup_unconfirmed')
TXNR_COMMIT_FIELDS = ('transaction_id', 'last_event_sequence', 'operation_id', 'lease_id')
TXNR_LEASE = '32345678-1234-4234-9234-123456789abc'
TXNR_TRANSACTION = '42345678-1234-4234-9234-123456789abc'
TXNR_CASES = (
    ('committed', None, False), ('committed', None, True),
    ('refused', 'invalid_input', False), ('refused', 'stale_authority', False),
    ('refused', 'wrong_state', False), ('refused', 'expired', False),
    ('refused', 'budget_exhausted', False), ('refused', 'scope_refused', False),
    ('unavailable', 'audit_unavailable', False), ('unavailable', 'store_unavailable', False),
    ('unavailable', 'cleanup_unconfirmed', False), ('uncertain', 'commit_unknown', False),
)
TXNR_GOLDEN_CASES = (
    ('committed', None, False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":1,"lease_id":null,"oper'
        b'ation_id":null,"reason":null,"schema_version":"s43-txn-result-v1","status":"committed","transac'
        b'tion_id":"42345678-1234-4234-9234-123456789abc"}'
    )),
    ('committed', None, True, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":1,"lease_id":"32345678-'
        b'1234-4234-9234-123456789abc","operation_id":"22345678-1234-4234-9234-123456789abc","reason":nul'
        b'l,"schema_version":"s43-txn-result-v1","status":"committed","transaction_id":"42345678-1234-423'
        b'4-9234-123456789abc"}'
    )),
    ('refused', 'invalid_input', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"invalid_input","schema_version":"s43-txn-result-v1","status":"refus'
        b'ed","transaction_id":null}'
    )),
    ('refused', 'stale_authority', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"stale_authority","schema_version":"s43-txn-result-v1","status":"ref'
        b'used","transaction_id":null}'
    )),
    ('refused', 'wrong_state', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"wrong_state","schema_version":"s43-txn-result-v1","status":"refused'
        b'","transaction_id":null}'
    )),
    ('refused', 'expired', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"expired","schema_version":"s43-txn-result-v1","status":"refused","t'
        b'ransaction_id":null}'
    )),
    ('refused', 'budget_exhausted', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"budget_exhausted","schema_version":"s43-txn-result-v1","status":"re'
        b'fused","transaction_id":null}'
    )),
    ('refused', 'scope_refused', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"scope_refused","schema_version":"s43-txn-result-v1","status":"refus'
        b'ed","transaction_id":null}'
    )),
    ('unavailable', 'audit_unavailable', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"audit_unavailable","schema_version":"s43-txn-result-v1","status":"u'
        b'navailable","transaction_id":null}'
    )),
    ('unavailable', 'store_unavailable', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"store_unavailable","schema_version":"s43-txn-result-v1","status":"u'
        b'navailable","transaction_id":null}'
    )),
    ('unavailable', 'cleanup_unconfirmed', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"cleanup_unconfirmed","schema_version":"s43-txn-result-v1","status":'
        b'"unavailable","transaction_id":null}'
    )),
    ('uncertain', 'commit_unknown', False, (
        b'{"call_id":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"o'
        b'peration_id":null,"reason":"commit_unknown","schema_version":"s43-txn-result-v1","status":"unce'
        b'rtain","transaction_id":null}'
    )),
)
TXNR_MAXIMUM_SIZES = (('committed', None, False, 247), ('committed', None, True, 315), ('refused', 'invalid_input', False, 216), ('refused', 'stale_authority', False, 218), ('refused', 'wrong_state', False, 214), ('refused', 'expired', False, 210), ('refused', 'budget_exhausted', False, 219), ('refused', 'scope_refused', False, 216), ('unavailable', 'audit_unavailable', False, 224), ('unavailable', 'store_unavailable', False, 224), ('unavailable', 'cleanup_unconfirmed', False, 226), ('uncertain', 'commit_unknown', False, 219))


def _txn_result(status='committed', reason=None, lease_scope=True):
    committed = status == 'committed'
    return dict(call_id=SUBJECT, last_event_sequence=1 if committed else None,
        lease_id=TXNR_LEASE if committed and lease_scope else None,
        operation_id=OTHER if committed and lease_scope else None, reason=reason,
        schema_version='s43-txn-result-v1', status=status,
        transaction_id=TXNR_TRANSACTION if committed else None)


def _txn_result_accept(record):
    before = _wire(record)
    assert codec.encode_transaction_result(record, record['call_id']) == before
    assert _wire(record) == before
    result = codec.decode_transaction_result(before, record['call_id'])
    assert type(result) is dict and result == record and result is not record
    assert all(type(v) in (str, int, type(None)) for v in result.values())
    return result


def _txn_result_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_transaction_result(record, SUBJECT), code)
    return _reject(lambda: codec.decode_transaction_result(_wire(record), SUBJECT), decode_code or code)


def test_transaction_result_canonical_examples():
    assert len(TXNR_TYPES) == 8 and len(TXNR_STATUSES) == 4 and len(TXNR_REASONS) == 11
    assert tuple((s, r, lease) for s, r, lease, _ in TXNR_GOLDEN_CASES) == TXNR_CASES
    assert len(TXNR_CASES) == 12
    for status, reason, lease_scope, golden in TXNR_GOLDEN_CASES:
        record = _txn_result(status, reason, lease_scope)
        assert set(record) == {k for k, _ in TXNR_TYPES}
        assert codec.encode_transaction_result(record, SUBJECT) == golden
        assert codec.decode_transaction_result(golden, SUBJECT) == record
        first, second = _txn_result_accept(record), _txn_result_accept(record)
        first['status'] = 'changed'
        assert second == record
        assert codec.encode_transaction_result(dict(reversed(tuple(record.items()))), SUBJECT) == golden
    for status, reason, lease_scope, size in TXNR_MAXIMUM_SIZES:
        record = _txn_result(status, reason, lease_scope)
        if status == 'committed':
            record['last_event_sequence'] = 2147483647
        assert len(_wire(record)) == size and size <= 1024
        _txn_result_accept(record)
    assert len(TXNR_MAXIMUM_SIZES) == 12
    assert max(TXNR_MAXIMUM_SIZES, key=lambda row: row[3])[:3] == ('committed', None, True)
    equal = _txn_result()
    for key, typ in TXNR_TYPES:
        if typ.startswith('uuid'):
            equal[key] = SUBJECT
    _txn_result_accept(equal)


def test_transaction_result_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        __hash__ = str.__hash__
    class IntHook(int):
        def __le__(self, other):
            raise AssertionError('hook reached')
        def __ge__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1]):
        _txn_result_reject(value, 'invalid_shape')
    for value in ([{}], {'payload': _txn_result()}, {'packet': _txn_result()}):
        _txn_result_reject(value, 'invalid_shape', 'invalid_encoding')
    _reject(lambda: codec.encode_transaction_result(DictHook(_txn_result()), SUBJECT), 'invalid_shape')
    _reject(lambda: codec.encode_transaction_result(1.0, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_transaction_result(b'1.0', SUBJECT), 'invalid_value')
    for key, typ in TXNR_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            record = _txn_result()
            if mutation != 'extra':
                record.pop(key)
            if mutation != 'missing':
                record['RAW_SENTINEL'] = None
            _txn_result_reject(record, 'invalid_shape')
        for bad in (None, True, False, 1.0, [], {}, 'RAW_SENTINEL', 0):
            if bad is None and key == 'reason':
                _txn_result_accept(dict(_txn_result(), reason=None))
                continue
            code = 'invalid_result' if bad is None and typ.endswith('?') else 'invalid_value'
            _txn_result_reject(dict(_txn_result(), **{key: bad}), code,
                               'invalid_encoding' if type(bad) in (dict, list) else code)
        hook = IntHook(1) if typ == 'sequence?' else StringHook(SUBJECT)
        _reject(lambda: codec.encode_transaction_result(dict(_txn_result(), **{key: hook}), SUBJECT), 'invalid_value')
    for key in ('x' * 33, 'x' * 100000, 1, StringHook('status')):
        record = _txn_result()
        record.pop('status')
        record[key] = 'committed'
        _reject(lambda: codec.encode_transaction_result(record, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.encode_transaction_result(dict.fromkeys(range(10000)), SUBJECT), 'invalid_shape')


def test_transaction_result_status_and_literals():
    cases = 0
    for status in TXNR_STATUSES:
        for reason in TXNR_REASONS:
            for mask in range(16):
                record = _txn_result(status, reason)
                for bit, key in enumerate(TXNR_COMMIT_FIELDS):
                    record[key] = (1 if key == 'last_event_sequence' else SUBJECT) if mask & (1 << bit) else None
                if status == 'committed':
                    accepted = reason is None and mask in (3, 15)
                elif status == 'refused':
                    accepted = mask == 0 and reason in ('invalid_input', 'stale_authority', 'wrong_state',
                                                        'expired', 'budget_exhausted', 'scope_refused')
                elif status == 'unavailable':
                    accepted = mask == 0 and reason in ('audit_unavailable', 'store_unavailable', 'cleanup_unconfirmed')
                else:
                    accepted = mask == 0 and reason == 'commit_unknown'
                if accepted:
                    _txn_result_accept(record)
                else:
                    _txn_result_reject(record, 'invalid_result')
                cases += 1
    assert cases == 704
    # Every scalar is checked before any status/reason/subject relationship.
    for key, typ in TXNR_TYPES:
        bad = dict(_txn_result('refused', 'commit_unknown'), transaction_id=SUBJECT)
        bad[key] = 'RAW_SENTINEL'
        _txn_result_reject(bad, 'invalid_value')
    for key, literal in (('status', 'committed'), ('schema_version', 's43-txn-result-v1'),
                         ('reason', 'commit_unknown')):
        for bad in ('', literal.upper(), literal + '\n', literal + 'x', 'x' * 65, 'x' * 100000):
            _reject(lambda: codec.encode_transaction_result(dict(_txn_result(), **{key: bad}), SUBJECT), 'invalid_value')
            if len(bad) < 100000:
                _txn_result_reject(dict(_txn_result(), **{key: bad}), 'invalid_value')


def test_transaction_result_scalar_bounds():
    for key, typ in TXNR_TYPES:
        if not typ.startswith('uuid'):
            continue
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''), SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), '0' * 36, 'x' * 65):
            _txn_result_reject(dict(_txn_result(), **{key: bad}), 'invalid_value')
    for value in (1, 2147483647):
        _txn_result_accept(dict(_txn_result(), last_event_sequence=value))
    for value in (0, -1, 2147483648, True, False, 1.0, '1'):
        _txn_result_reject(dict(_txn_result(), last_event_sequence=value), 'invalid_value')
    _txn_result_reject(dict(_txn_result(), last_event_sequence=None), 'invalid_result')
    _txn_result_accept(_txn_result('uncertain', 'commit_unknown'))
    _txn_result_accept(_txn_result(lease_scope=False))


def test_transaction_result_expected_subject_binding():
    class StringSubclass(str):
        pass
    record = _txn_result()
    _reject(lambda: codec.encode_transaction_result(record, OTHER), 'wrong_subject')
    _reject(lambda: codec.decode_transaction_result(_wire(record), OTHER), 'wrong_subject')
    for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
        code = 'invalid_value' if type(bad) is str else 'invalid_shape'
        for value in (record, None):
            _reject(lambda: codec.encode_transaction_result(value, bad), code)
        for value in (_wire(record), b''):
            _reject(lambda: codec.decode_transaction_result(value, bad), code)
    _reject(lambda: codec.decode_transaction_result(_wire(record) + b'\n', OTHER), 'invalid_encoding')
    for bad, code in ((dict(record, status='unknown'), 'invalid_value'),
                      (dict(record, reason='commit_unknown'), 'invalid_result'),
                      (dict(record, lease_id=None), 'invalid_result')):
        _reject(lambda: codec.encode_transaction_result(bad, OTHER), code)
        _reject(lambda: codec.decode_transaction_result(_wire(bad), OTHER), code)


def test_transaction_result_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _txn_result()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"committed"', b'"\\u0063ommitted"'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 1025, b'{"a":{}}', b'[[]]'):
        error = _reject(lambda: codec.decode_transaction_result(frame, SUBJECT), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"call_id":null,' + wire[1:], b'{"call_\\u0069d":null,' + wire[1:]):
        _reject(lambda: codec.decode_transaction_result(frame, SUBJECT), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity', b'-0'):
        frame = wire.replace(b'"last_event_sequence":1', b'"last_event_sequence":' + scalar)
        _reject(lambda: codec.decode_transaction_result(frame, SUBJECT), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_transaction_result(frame, SUBJECT), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 1025, b'{"a":{}}', b'[[]]', _wire({'payload': record})):
            _reject(lambda: codec.decode_transaction_result(frame, SUBJECT), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_transaction_result(b' ' * 1024, SUBJECT), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_transaction_result(b'{}', SUBJECT), 'invalid_shape')
        assert len(calls) == 2
        _txn_result_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _txn_result_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, schema_version='x' * 100000)
        _reject(lambda: codec.encode_transaction_result(oversized, SUBJECT), 'invalid_value')
        _reject(lambda: codec.decode_transaction_result(_wire(oversized), SUBJECT), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent witness grammar/fixtures; no production-table oracle.
TXNW_TYPES = (
    ('barrier', 'enum'), ('call_id', 'uuid'), ('event_ids', 'list'), ('method', 'enum'),
    ('ordinal', 'integer'), ('record_id', 'uuid'), ('schema_version', 'literal'),
    ('transaction_result', 'record?'), ('writer_id', 'uuid'),
)
TXNW_METHODS = ('adopt_roe', 'cancel_lease', 'close_lease', 'observe_exchange',
                'observe_result', 'prepare_lease', 'recover_owner', 'release', 'reserve', 'revoke_engagement')
TXNW_BARRIERS = ('call_entered', 'before_begin', 'after_begin', 'before_event_insert',
                 'before_commit', 'after_commit_before_ack', 'refused', 'unknown_commit')
TXNW_WRITER = '62345678-1234-4234-9234-123456789abc'
TXNW_RECORD = '82345678-1234-4234-9234-123456789abc'
TXNW_EVENT = '92345678-1234-4234-9234-123456789abc'
TXNW_CASES = (
    None, ('committed', None, False), ('committed', None, True),
    ('refused', 'invalid_input', False), ('refused', 'stale_authority', False),
    ('refused', 'wrong_state', False), ('refused', 'expired', False),
    ('refused', 'budget_exhausted', False), ('refused', 'scope_refused', False),
    ('unavailable', 'audit_unavailable', False), ('unavailable', 'store_unavailable', False),
    ('unavailable', 'cleanup_unconfirmed', False), ('uncertain', 'commit_unknown', False),
)
TXNW_GOLDEN_CASES = (
    (None, (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":null,"wr'
        b'iter_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('committed', None, False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":1,"lease_id":null,"operation_id'
        b'":null,"reason":null,"schema_version":"s43-txn-result-v1","status":"committed","transaction_id"'
        b':"42345678-1234-4234-9234-123456789abc"},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('committed', None, True), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":1,"lease_id":"32345678-1234-423'
        b'4-9234-123456789abc","operation_id":"22345678-1234-4234-9234-123456789abc","reason":null,"schem'
        b'a_version":"s43-txn-result-v1","status":"committed","transaction_id":"42345678-1234-4234-9234-1'
        b'23456789abc"},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'invalid_input', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"invalid_input","schema_version":"s43-txn-result-v1","status":"refused","tra'
        b'nsaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'stale_authority', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"stale_authority","schema_version":"s43-txn-result-v1","status":"refused","t'
        b'ransaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'wrong_state', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"wrong_state","schema_version":"s43-txn-result-v1","status":"refused","trans'
        b'action_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'expired', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"expired","schema_version":"s43-txn-result-v1","status":"refused","transacti'
        b'on_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'budget_exhausted', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"budget_exhausted","schema_version":"s43-txn-result-v1","status":"refused","'
        b'transaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('refused', 'scope_refused', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"scope_refused","schema_version":"s43-txn-result-v1","status":"refused","tra'
        b'nsaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('unavailable', 'audit_unavailable', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"audit_unavailable","schema_version":"s43-txn-result-v1","status":"unavailab'
        b'le","transaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('unavailable', 'store_unavailable', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"store_unavailable","schema_version":"s43-txn-result-v1","status":"unavailab'
        b'le","transaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('unavailable', 'cleanup_unconfirmed', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"cleanup_unconfirmed","schema_version":"s43-txn-result-v1","status":"unavail'
        b'able","transaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
    (('uncertain', 'commit_unknown', False), (
        b'{"barrier":"call_entered","call_id":"12345678-1234-4234-9234-123456789abc","event_ids":["223456'
        b'78-1234-4234-9234-123456789abc"],"method":"reserve","ordinal":1,"record_id":"82345678-1234-4234'
        b'-9234-123456789abc","schema_version":"s43-transaction-witness-v1","transaction_result":{"call_i'
        b'd":"12345678-1234-4234-9234-123456789abc","last_event_sequence":null,"lease_id":null,"operation'
        b'_id":null,"reason":"commit_unknown","schema_version":"s43-txn-result-v1","status":"uncertain","'
        b'transaction_id":null},"writer_id":"62345678-1234-4234-9234-123456789abc"}'
    )),
)
TXNW_MAXIMUM_SIZES = ((None, 402), (('committed', None, False), 645), (('committed', None, True), 713), (('refused', 'invalid_input', False), 614), (('refused', 'stale_authority', False), 616), (('refused', 'wrong_state', False), 612), (('refused', 'expired', False), 608), (('refused', 'budget_exhausted', False), 617), (('refused', 'scope_refused', False), 614), (('unavailable', 'audit_unavailable', False), 622), (('unavailable', 'store_unavailable', False), 622), (('unavailable', 'cleanup_unconfirmed', False), 624), (('uncertain', 'commit_unknown', False), 617))
TXNW_MAXIMUM_BYTES = (
    b'{"barrier":"after_commit_before_ack","call_id":"12345678-1234-4234-9234-123456789abc","event_id'
    b's":["22345678-1234-4234-9234-123456789abc","92345678-1234-4234-9234-123456789abc"],"method":"re'
    b'voke_engagement","ordinal":2147483647,"record_id":"82345678-1234-4234-9234-123456789abc","schem'
    b'a_version":"s43-transaction-witness-v1","transaction_result":{"call_id":"12345678-1234-4234-923'
    b'4-123456789abc","last_event_sequence":2147483647,"lease_id":"32345678-1234-4234-9234-123456789a'
    b'bc","operation_id":"22345678-1234-4234-9234-123456789abc","reason":null,"schema_version":"s43-t'
    b'xn-result-v1","status":"committed","transaction_id":"42345678-1234-4234-9234-123456789abc"},"wr'
    b'iter_id":"62345678-1234-4234-9234-123456789abc"}'
)


def _txnw(case=None):
    return dict(barrier='call_entered', call_id=SUBJECT, event_ids=[OTHER],
        method='reserve', ordinal=1, record_id=TXNW_RECORD,
        schema_version='s43-transaction-witness-v1',
        transaction_result=None if case is None else _txn_result(*case), writer_id=TXNW_WRITER)


def _txnw_maximum(case):
    record = dict(_txnw(case), barrier='after_commit_before_ack', method='revoke_engagement',
                  ordinal=2147483647, event_ids=[OTHER, TXNW_EVENT])
    nested = record['transaction_result']
    if nested is not None and nested['status'] == 'committed':
        nested['last_event_sequence'] = 2147483647
    return record


def _txnw_args():
    return TXNW_WRITER, SUBJECT, TXNW_RECORD


def _txnw_accept(record):
    args = tuple(record[k] for k in ('writer_id', 'call_id', 'record_id'))
    before = _wire(record)
    assert codec.encode_transaction_witness_record(record, *args) == before
    assert _wire(record) == before
    result = codec.decode_transaction_witness_record(before, *args)
    assert type(result) is dict and result == record and result is not record
    assert type(result['event_ids']) is list and result['event_ids'] is not record['event_ids']
    if result['transaction_result'] is not None:
        assert type(result['transaction_result']) is dict
        assert result['transaction_result'] is not record['transaction_result']
    return result


def _txnw_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_transaction_witness_record(record, *_txnw_args()), code)
    return _reject(lambda: codec.decode_transaction_witness_record(_wire(record), *_txnw_args()), decode_code or code)


def test_transaction_witness_record_canonical_examples():
    assert len(TXNW_TYPES) == 9 and len(TXNW_METHODS) == 10 and len(TXNW_BARRIERS) == 8
    assert tuple(case for case, _ in TXNW_GOLDEN_CASES) == TXNW_CASES and len(TXNW_CASES) == 13
    for case, golden in TXNW_GOLDEN_CASES:
        record = _txnw(case)
        assert set(record) == {k for k, _ in TXNW_TYPES}
        assert codec.encode_transaction_witness_record(record, *_txnw_args()) == golden
        assert codec.decode_transaction_witness_record(golden, *_txnw_args()) == record
        first, second = _txnw_accept(record), _txnw_accept(record)
        first['ordinal'] = 2
        first['event_ids'].append(TXNW_EVENT)
        if first['transaction_result'] is not None:
            first['transaction_result']['reason'] = 'changed'
        assert second == record
        assert codec.encode_transaction_witness_record(dict(reversed(tuple(record.items()))), *_txnw_args()) == golden
        for ids in ([], [OTHER], [OTHER, TXNW_EVENT], [TXNW_EVENT, OTHER]):
            _txnw_accept(dict(record, event_ids=ids))
    for case, size in TXNW_MAXIMUM_SIZES:
        record = _txnw_maximum(case)
        assert len(_wire(record)) == size and size <= 2048 < 3072
        if record['transaction_result'] is not None:
            assert len(_wire(record['transaction_result'])) <= 315 < 1024
        _txnw_accept(record)
    assert len(TXNW_MAXIMUM_SIZES) == 13
    maximum = _txnw_maximum(('committed', None, True))
    assert _wire(maximum) == TXNW_MAXIMUM_BYTES
    assert max(size for _, size in TXNW_MAXIMUM_SIZES) == len(TXNW_MAXIMUM_BYTES)
    equal = dict(_txnw(('committed', None, True)), writer_id=SUBJECT, record_id=SUBJECT, event_ids=[SUBJECT])
    for key in ('call_id', 'transaction_id', 'operation_id', 'lease_id'):
        equal['transaction_result'][key] = SUBJECT
    _txnw_accept(equal)


def test_transaction_witness_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class ListHook(list):
        def __len__(self):
            raise AssertionError('hook reached')
        def __iter__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        __hash__ = str.__hash__
    class IntHook(int):
        def __le__(self, other):
            raise AssertionError('hook reached')
        def __ge__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1], [{}]):
        _txnw_reject(value, 'invalid_shape')
    for case in (None, ('committed', None, True)):
        _txnw_reject({'payload': _txnw(case)}, 'invalid_shape', 'invalid_encoding')
        _txnw_reject([_txnw(case)], 'invalid_shape', 'invalid_encoding')
    _reject(lambda: codec.encode_transaction_witness_record(DictHook(_txnw()), *_txnw_args()), 'invalid_shape')
    _reject(lambda: codec.encode_transaction_witness_record(1.0, *_txnw_args()), 'invalid_shape')
    _reject(lambda: codec.decode_transaction_witness_record(b'1.0', *_txnw_args()), 'invalid_value')
    for key, typ in TXNW_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            record = _txnw()
            if mutation != 'extra':
                record.pop(key)
            if mutation != 'missing':
                record['RAW_SENTINEL'] = None
            _txnw_reject(record, 'invalid_shape')
        if typ in ('list', 'record?'):
            continue
        for bad in (None, True, False, 1.0, [], {}, 'RAW_SENTINEL', 0):
            _txnw_reject(dict(_txnw(), **{key: bad}), 'invalid_value')
        hook = IntHook(1) if typ == 'integer' else StringHook(SUBJECT)
        _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), **{key: hook}), *_txnw_args()), 'invalid_value')
    for bad in (None, True, 1, 'RAW_SENTINEL', {}):
        _txnw_reject(dict(_txnw(), event_ids=bad), 'invalid_shape')
    _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), event_ids=ListHook([SUBJECT])), *_txnw_args()), 'invalid_shape')
    for bad in ((SUBJECT,), set(), b'ids'):
        _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), event_ids=bad), *_txnw_args()), 'invalid_shape')
    _txnw_accept(dict(_txnw(), transaction_result=None))
    for bad in (True, 1, 'RAW_SENTINEL', [], [1], {}):
        _txnw_reject(dict(_txnw(), transaction_result=bad), 'invalid_shape')
    _txnw_reject(dict(_txnw(), transaction_result=[{}]), 'invalid_shape', 'invalid_encoding')
    _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), transaction_result=DictHook(_txn_result())), *_txnw_args()), 'invalid_shape')
    for key, typ in TXNR_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            nested = _txn_result()
            if mutation != 'extra':
                nested.pop(key)
            if mutation != 'missing':
                nested['RAW_SENTINEL'] = None
            _txnw_reject(dict(_txnw(), transaction_result=nested), 'invalid_shape')
        for bad in (True, False, 1.0, [], {}, 'RAW_SENTINEL'):
            _txnw_reject(dict(_txnw(), transaction_result=dict(_txn_result(), **{key: bad})),
                         'invalid_value', 'invalid_encoding' if type(bad) in (dict, list) else None)
        hook = IntHook(1) if typ == 'sequence?' else StringHook(SUBJECT)
        _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), transaction_result=dict(_txn_result(), **{key: hook})), *_txnw_args()), 'invalid_value')
    for key in ('x' * 33, 'x' * 100000, 1, StringHook('method')):
        record = _txnw()
        record.pop('method')
        record[key] = 'reserve'
        _reject(lambda: codec.encode_transaction_witness_record(record, *_txnw_args()), 'invalid_shape')
    _reject(lambda: codec.encode_transaction_witness_record(dict.fromkeys(range(10000)), *_txnw_args()), 'invalid_shape')


def test_transaction_witness_record_enums_and_nested_relationships():
    # Syntax only: there is no declared barrier/result or method/event-count table.
    for method in TXNW_METHODS:
        for barrier in TXNW_BARRIERS:
            _txnw_accept(dict(_txnw(), method=method, barrier=barrier, event_ids=[OTHER, TXNW_EVENT]))
    for barrier in TXNW_BARRIERS:
        for case in TXNW_CASES:
            for ids in ([], [OTHER], [OTHER, TXNW_EVENT]):
                _txnw_accept(dict(_txnw(case), barrier=barrier, event_ids=ids))
    for key, literal in (('method', 'reserve'), ('barrier', 'call_entered'), ('schema_version', 's43-transaction-witness-v1')):
        for bad in ('', literal.upper(), literal + '\n', literal + 'x', 'x' * 65, 'x' * 100000):
            _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), **{key: bad}), *_txnw_args()), 'invalid_value')
            if len(bad) < 100000:
                _txnw_reject(dict(_txnw(), **{key: bad}), 'invalid_value')
    count = 0
    for status in TXNR_STATUSES:
        for reason in TXNR_REASONS:
            for mask in range(16):
                nested = _txn_result(status, reason)
                for bit, key in enumerate(TXNR_COMMIT_FIELDS):
                    nested[key] = (1 if key == 'last_event_sequence' else SUBJECT) if mask & (1 << bit) else None
                if status == 'committed':
                    accepted = reason is None and mask in (3, 15)
                elif status == 'refused':
                    accepted = mask == 0 and reason in ('invalid_input', 'stale_authority', 'wrong_state', 'expired', 'budget_exhausted', 'scope_refused')
                elif status == 'unavailable':
                    accepted = mask == 0 and reason in ('audit_unavailable', 'store_unavailable', 'cleanup_unconfirmed')
                else:
                    accepted = mask == 0 and reason == 'commit_unknown'
                record = dict(_txnw(), transaction_result=nested)
                if accepted:
                    _txnw_accept(record)
                else:
                    _txnw_reject(record, 'invalid_result')
                count += 1
    assert count == 704
    for case in TXNW_CASES[1:]:
        nested = dict(_txn_result(*case), call_id=OTHER)
        _txnw_reject(dict(_txnw(), transaction_result=nested), 'invalid_result')
        nested['call_id'] = 'RAW_SENTINEL'
        _txnw_reject(dict(_txnw(), transaction_result=nested), 'invalid_value')
    bad_nested = dict(_txn_result(), call_id=OTHER, reason='commit_unknown')
    _txnw_reject(dict(_txnw(), ordinal=0, event_ids=None, transaction_result=bad_nested), 'invalid_value')
    _txnw_reject(dict(_txnw(), event_ids=None, transaction_result=bad_nested), 'invalid_shape')
    _txnw_reject(dict(_txnw(), event_ids=['RAW_SENTINEL'], transaction_result=bad_nested), 'invalid_value')


def test_transaction_witness_record_list_and_scalar_bounds():
    class StringHooks(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        def __hash__(self):
            raise AssertionError('hook reached')
    for key in ('writer_id', 'call_id', 'record_id'):
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''), SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), '0' * 36, 'x' * 65):
            _txnw_reject(dict(_txnw(), **{key: bad}), 'invalid_value')
    for value in (1, 2147483647):
        _txnw_accept(dict(_txnw(), ordinal=value))
    for value in (0, -1, 2147483648, True, False, 1.0, '1', None):
        _txnw_reject(dict(_txnw(), ordinal=value), 'invalid_value')
    for ids in ([], [SUBJECT], [SUBJECT, OTHER], [OTHER, SUBJECT]):
        _txnw_accept(dict(_txnw(), event_ids=ids))
    for ids in ([SUBJECT, OTHER, TXNW_EVENT], [SUBJECT] * 3, [SUBJECT, SUBJECT], [OTHER, OTHER]):
        _txnw_reject(dict(_txnw(), event_ids=ids), 'invalid_value')
    for ids in ([StringHooks(SUBJECT), OTHER, TXNW_EVENT], [SUBJECT, StringHooks(SUBJECT)],
                [StringHooks(SUBJECT), SUBJECT]):
        _reject(lambda: codec.encode_transaction_witness_record(dict(_txnw(), event_ids=ids), *_txnw_args()), 'invalid_value')
    for bad in (None, True, 0, 1.0, '', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''),
                SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'),
                '0' * 36, 'x' * 65, [], {}):
        for ids in ([bad, SUBJECT], [SUBJECT, bad]):
            _txnw_reject(dict(_txnw(), event_ids=ids), 'invalid_value',
                         'invalid_encoding' if type(bad) in (dict, list) else None)
    for key in ('call_id', 'operation_id', 'lease_id', 'transaction_id'):
        for bad in ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-4234-', '-1234-'),
                    SUBJECT.replace('-9234-', '-7234-'), '0' * 36, 'x' * 65):
            _txnw_reject(dict(_txnw(), transaction_result=dict(_txn_result(), **{key: bad})), 'invalid_value')
    for value in (0, -1, 2147483648, True, 1.0, '1'):
        _txnw_reject(dict(_txnw(), transaction_result=dict(_txn_result(), last_event_sequence=value)), 'invalid_value')


def test_transaction_witness_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    record, args = _txnw(('committed', None, True)), _txnw_args()
    for index in range(3):
        changed = list(args)
        changed[index] = OTHER
        _reject(lambda: codec.encode_transaction_witness_record(record, *changed), 'wrong_subject')
        _reject(lambda: codec.decode_transaction_witness_record(_wire(record), *changed), 'wrong_subject')
        for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
            changed = list(args)
            changed[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            for value in (record, None):
                _reject(lambda: codec.encode_transaction_witness_record(value, *changed), code)
            for value in (_wire(record), b''):
                _reject(lambda: codec.decode_transaction_witness_record(value, *changed), code)
    for first, second in ((0, 1), (0, 2), (1, 2)):
        changed = list(args)
        changed[first], changed[second] = 'malformed', None
        _reject(lambda: codec.encode_transaction_witness_record(None, *changed), 'invalid_value')
        _reject(lambda: codec.decode_transaction_witness_record(b'', *changed), 'invalid_value')
        changed[first], changed[second] = None, 'malformed'
        _reject(lambda: codec.encode_transaction_witness_record(None, *changed), 'invalid_shape')
        _reject(lambda: codec.decode_transaction_witness_record(b'', *changed), 'invalid_shape')
    wrong = (OTHER, OTHER, OTHER)
    _reject(lambda: codec.decode_transaction_witness_record(_wire(record) + b'\n', *wrong), 'invalid_encoding')
    for bad, code in ((dict(record, method='unknown'), 'invalid_value'),
                      (dict(record, event_ids=None), 'invalid_shape'),
                      (dict(record, transaction_result=dict(_txn_result(), call_id=OTHER)), 'invalid_result')):
        _reject(lambda: codec.encode_transaction_witness_record(bad, *wrong), code)
        _reject(lambda: codec.decode_transaction_witness_record(_wire(bad), *wrong), code)


def test_transaction_witness_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record, args = _txnw(('committed', None, True)), _txnw_args()
    wire = _wire(record)
    nested_wire = _wire(record['transaction_result'])
    reversed_nested = json.dumps(dict(reversed(tuple(record['transaction_result'].items()))), separators=(',', ':')).encode('ascii')
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire.replace(nested_wire, reversed_nested), wire + b'\n', b' ' + wire,
                  wire.replace(b':', b': ', 1), wire.replace(b'"reserve"', b'"\\u0072eserve"'),
                  wire.replace(b'"committed"', b'"\\u0063ommitted"'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{"b":{}}}', b'[[[]]]'):
        error = _reject(lambda: codec.decode_transaction_witness_record(frame, *args), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"record_id":null,' + wire[1:], b'{"recor\\u0064_id":null,' + wire[1:],
                  wire.replace(nested_wire, b'{"call_id":null,' + nested_wire[1:]),
                  wire.replace(nested_wire, b'{"call_\\u0069d":null,' + nested_wire[1:])):
        _reject(lambda: codec.decode_transaction_witness_record(frame, *args), 'invalid_shape')
    for field in (b'ordinal', b'last_event_sequence'):
        for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity', b'-0'):
            _reject(lambda: codec.decode_transaction_witness_record(wire.replace(b'"' + field + b'":1', b'"' + field + b'":' + scalar), *args), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_transaction_witness_record(frame, *args), 'invalid_shape')
    reordered = dict(record, event_ids=[OTHER, TXNW_EVENT])
    reversed_ids = dict(record, event_ids=[TXNW_EVENT, OTHER])
    assert _wire(reordered) != _wire(reversed_ids)
    _txnw_accept(reordered)
    _txnw_accept(reversed_ids)
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{"b":{}}}', b'[[[]]]', _wire({'payload': record}),
                      _wire({'payload': _txnw()}), _wire(dict(record, event_ids=[{}]))):
            _reject(lambda: codec.decode_transaction_witness_record(frame, *args), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_transaction_witness_record(b' ' * 3072, *args), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_transaction_witness_record(b'{"event_ids":[],"transaction_result":{}}', *args), 'invalid_shape')
        assert len(calls) == 2
        _txnw_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _txnw_reject(dict(record, schema_version=text), 'invalid_value')
            _txnw_reject(dict(record, transaction_result=dict(_txn_result(), schema_version=text)), 'invalid_value')
        _reject(lambda: codec.encode_transaction_witness_record(dict(record, schema_version='x' * 100000), *args), 'invalid_value')
        _reject(lambda: codec.decode_transaction_witness_record(_wire(dict(record, schema_version='x' * 100000)), *args), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent case-context grammar and frozen inventory mappings; no production oracle.
CCX_TYPES = (
    ('bundle_id', 'uuid'), ('case_id', 'uuid'), ('case_status', 'enum'),
    ('code_manifest_sha256', 'sha'), ('fixture_id', 'enum'), ('graph_manifest_sha256', 'sha'),
    ('node_id', 'node'), ('parent_id', 'parent'), ('review_view', 'enum'),
    ('runtime_lock_sha256', 'sha'), ('schema_version', 'literal'), ('variant_id', 'variant'),
)
CCX_STATUSES = ('observed', 'refused', 'failed', 'interrupted_unknown')
CCX_FIXTURES = ('allowed', 'invalid', 'restricted')
CCX_VIEWS = ('terminal', 'graphical')
CCX_MAPPINGS = (('S4-A01', 'terminal', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]'),
 ('S4-A02', 'degraded', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a02[degraded]'),
 ('S4-A03',
  'invalid_credential_401',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a03[invalid_credential_401]'),
 ('S4-A04',
  'restricted_credential_403',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a04[restricted_credential_403]'),
 ('S4-A05', 'cookie', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a05[cookie]'),
 ('S4-A05', 'redirect', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a05[redirect]'),
 ('S4-A05', 'referral_header', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a05[referral_header]'),
 ('S4-A05', 'second_request', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a05[second_request]'),
 ('S4-A05', 'token_refresh', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a05[token_refresh]'),
 ('S4-A06',
  'certificate_name',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[certificate_name]'),
 ('S4-A06', 'cipher_suite', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[cipher_suite]'),
 ('S4-A06',
  'expired_certificate',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[expired_certificate]'),
 ('S4-A06', 'host', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[host]'),
 ('S4-A06',
  'numeric_endpoint',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[numeric_endpoint]'),
 ('S4-A06', 'sni', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[sni]'),
 ('S4-A06', 'tls_version', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[tls_version]'),
 ('S4-A06', 'untrusted_ca', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a06[untrusted_ca]'),
 ('S4-A07', 'body_over_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[body_over_cap]'),
 ('S4-A07', 'chunked', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[chunked]'),
 ('S4-A07', 'compressed', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[compressed]'),
 ('S4-A07', 'duplicate_field', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[duplicate_field]'),
 ('S4-A07', 'header_over_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[header_over_cap]'),
 ('S4-A07', 'invalid_utf8', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[invalid_utf8]'),
 ('S4-A07', 'malformed_json', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[malformed_json]'),
 ('S4-A07', 'partial_body', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[partial_body]'),
 ('S4-A07', 'partial_headers', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[partial_headers]'),
 ('S4-A07', 'trailing_data', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[trailing_data]'),
 ('S4-A07',
  'unexpected_http_status',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[unexpected_http_status]'),
 ('S4-A07', 'unknown_schema', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a07[unknown_schema]'),
 ('S4-A08', 'connection_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[connection_cap]'),
 ('S4-A08', 'operator_cancel', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[operator_cancel]'),
 ('S4-A08',
  'plaintext_request_cap',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[plaintext_request_cap]'),
 ('S4-A08',
  'plaintext_response_cap',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[plaintext_response_cap]'),
 ('S4-A08', 'process_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[process_cap]'),
 ('S4-A08',
  'public_output_cap',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[public_output_cap]'),
 ('S4-A08',
  'revoke_after_release',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[revoke_after_release]'),
 ('S4-A08', 'tls_receive_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[tls_receive_cap]'),
 ('S4-A08', 'tls_send_cap', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[tls_send_cap]'),
 ('S4-A08', 'work_deadline', 'tests/test_secure_synthetic_custody_linux.py::test_s43_a08[work_deadline]'),
 ('S4-K01', 'graphical', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[graphical]'),
 ('S4-K01', 'terminal', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]'),
 ('S4-K02', 'copied_handle', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[copied_handle]'),
 ('S4-K02',
  'duplicate_consume',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[duplicate_consume]'),
 ('S4-K02',
  'environment_source',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[environment_source]'),
 ('S4-K02', 'file_source', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[file_source]'),
 ('S4-K02', 'foreign_action', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[foreign_action]'),
 ('S4-K02',
  'foreign_engagement',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[foreign_engagement]'),
 ('S4-K02', 'foreign_service', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[foreign_service]'),
 ('S4-K02', 'legacy_source', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k02[legacy_source]'),
 ('S4-K03', 'clock_forward', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[clock_forward]'),
 ('S4-K03', 'clock_rollback', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[clock_rollback]'),
 ('S4-K03',
  'engagement_revocation',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[engagement_revocation]'),
 ('S4-K03', 'lease_expiry', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[lease_expiry]'),
 ('S4-K03',
  'lease_revocation',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[lease_revocation]'),
 ('S4-K03',
  'revoke_before_release',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[revoke_before_release]'),
 ('S4-K03', 'window_expiry', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k03[window_expiry]'),
 ('S4-K04',
  'argv_environment',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k04[argv_environment]'),
 ('S4-K04',
  'both_review_views',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k04[both_review_views]'),
 ('S4-K04',
  'diagnostic_failure',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k04[diagnostic_failure]'),
 ('S4-K04', 'fds_mounts', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k04[fds_mounts]'),
 ('S4-K04', 'keylog_disabled', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k04[keylog_disabled]'),
 ('S4-K05', 'base64_body', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[base64_body]'),
 ('S4-K05', 'error_body', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[error_body]'),
 ('S4-K05',
  'json_escaped_body',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[json_escaped_body]'),
 ('S4-K05', 'literal_body', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[literal_body]'),
 ('S4-K05', 'unknown_field', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[unknown_field]'),
 ('S4-K05', 'unknown_header', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k05[unknown_header]'),
 ('S4-K06',
  'after_release_before_write',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[after_release_before_write]'),
 ('S4-K06', 'before_release', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[before_release]'),
 ('S4-K06', 'during_read', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[during_read]'),
 ('S4-K06', 'during_write', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[during_write]'),
 ('S4-K06',
  'lost_completion_ack',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k06[lost_completion_ack]'),
 ('S4-K07', 'arbitrary_path', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k07[arbitrary_path]'),
 ('S4-K07',
  'environment_name',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k07[environment_name]'),
 ('S4-K07',
  'legacy_case_path',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_k07[legacy_case_path]'),
 ('S4-K07', 'mode_switch', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k07[mode_switch]'),
 ('S4-K07', 'unlisted_value', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k07[unlisted_value]'),
 ('S4-P02',
  'ambient_credentials',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_p02[ambient_credentials]'),
 ('S4-P02', 'legacy_json', 'tests/test_secure_synthetic_custody_linux.py::test_s43_p02[legacy_json]'),
 ('S4-P02', 'legacy_markdown', 'tests/test_secure_synthetic_custody_linux.py::test_s43_p02[legacy_markdown]'),
 ('S43-AUTH01',
  'distinct_actions_final_allowance',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[distinct_actions_final_allowance]'),
 ('S43-AUTH02',
  'broker_restart_after_reservation',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[broker_restart_after_reservation]'),
 ('S43-AUTH03',
  'broker_restart_after_release',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[broker_restart_after_release]'),
 ('S43-AUTH04',
  'broker_restart_after_completion_before_ack',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[broker_restart_after_completion_before_ack]'),
 ('S43-AUTH05',
  'reservation_commit_failure',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[reservation_commit_failure]'),
 ('S43-AUTH06',
  'release_commit_failure',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[release_commit_failure]'),
 ('S43-AUTH07',
  'completion_commit_failure',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[completion_commit_failure]'),
 ('S43-AUTH08',
  'audit_failure_before_release',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[audit_failure_before_release]'),
 ('S43-AUTH09',
  'audit_failure_after_release',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[audit_failure_after_release]'),
 ('S43-AUTH10',
  'concurrent_generation_writers',
  'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[concurrent_generation_writers]'))
CCX_DEFAULT = ('S4-K01', 'terminal', 'tests/test_secure_synthetic_custody_linux.py::test_s43_k01[terminal]')
CCX_LONGEST = ('S43-AUTH04', 'broker_restart_after_completion_before_ack', 'tests/test_secure_synthetic_custody_linux.py::test_s43_authority[broker_restart_after_completion_before_ack]')
CCX_GOLDENS = (
    ('observed', (
        b'{"bundle_id":"22345678-1234-4234-9234-123456789abc","case_id":"12345678-1234-4234-9234-12345678'
        b'9abc","case_status":"observed","code_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaa","fixture_id":"allowed","graph_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbb'
        b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","node_id":"tests/test_secure_synthetic_custody_lin'
        b'ux.py::test_s43_k01[terminal]","parent_id":"S4-K01","review_view":"terminal","runtime_lock_sha2'
        b'56":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","schema_version":"s43-ca'
        b'se-context-v1","variant_id":"terminal"}'
    )),
    ('refused', (
        b'{"bundle_id":"22345678-1234-4234-9234-123456789abc","case_id":"12345678-1234-4234-9234-12345678'
        b'9abc","case_status":"refused","code_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaa","fixture_id":"allowed","graph_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbb'
        b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","node_id":"tests/test_secure_synthetic_custody_linu'
        b'x.py::test_s43_k01[terminal]","parent_id":"S4-K01","review_view":"terminal","runtime_lock_sha25'
        b'6":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","schema_version":"s43-cas'
        b'e-context-v1","variant_id":"terminal"}'
    )),
    ('failed', (
        b'{"bundle_id":"22345678-1234-4234-9234-123456789abc","case_id":"12345678-1234-4234-9234-12345678'
        b'9abc","case_status":"failed","code_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaa","fixture_id":"allowed","graph_manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbb'
        b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","node_id":"tests/test_secure_synthetic_custody_linux'
        b'.py::test_s43_k01[terminal]","parent_id":"S4-K01","review_view":"terminal","runtime_lock_sha256'
        b'":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","schema_version":"s43-case'
        b'-context-v1","variant_id":"terminal"}'
    )),
    ('interrupted_unknown', (
        b'{"bundle_id":"22345678-1234-4234-9234-123456789abc","case_id":"12345678-1234-4234-9234-12345678'
        b'9abc","case_status":"interrupted_unknown","code_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","fixture_id":"allowed","graph_manifest_sha256":"bbbbbbbbbb'
        b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","node_id":"tests/test_secure_synthetic_'
        b'custody_linux.py::test_s43_k01[terminal]","parent_id":"S4-K01","review_view":"terminal","runtim'
        b'e_lock_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","schema_versi'
        b'on":"s43-case-context-v1","variant_id":"terminal"}'
    )),
)
CCX_MAXIMUM_BYTES = (
    b'{"bundle_id":"22345678-1234-4234-9234-123456789abc","case_id":"12345678-1234-4234-9234-12345678'
    b'9abc","case_status":"interrupted_unknown","code_manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","fixture_id":"restricted","graph_manifest_sha256":"bbbbbbb'
    b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","node_id":"tests/test_secure_synthet'
    b'ic_custody_linux.py::test_s43_authority[broker_restart_after_completion_before_ack]","parent_id'
    b'":"S43-AUTH04","review_view":"graphical","runtime_lock_sha256":"ccccccccccccccccccccccccccccccc'
    b'ccccccccccccccccccccccccccccccccc","schema_version":"s43-case-context-v1","variant_id":"broker_'
    b'restart_after_completion_before_ack"}'
)
CCX_MAXIMUM_SIZE = 702


def _ccx_record(mapping=CCX_DEFAULT, status='observed', fixture='allowed', view='terminal'):
    parent, variant, node = mapping
    return dict(bundle_id=OTHER, case_id=SUBJECT, case_status=status,
                code_manifest_sha256='a' * 64, fixture_id=fixture,
                graph_manifest_sha256='b' * 64, node_id=node, parent_id=parent,
                review_view=view, runtime_lock_sha256='c' * 64,
                schema_version='s43-case-context-v1', variant_id=variant)


def _ccx_maximum(mapping):
    return _ccx_record(mapping, 'interrupted_unknown', 'restricted', 'graphical')


def _ccx_accept(record):
    before = _wire(record)
    args = (record['case_id'], record['bundle_id'])
    assert codec.encode_case_context_record(record, *args) == before
    assert _wire(record) == before
    result = codec.decode_case_context_record(before, *args)
    assert type(result) is dict and result == record and result is not record
    assert all(type(value) is str for value in result.values())
    return result


def _ccx_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_case_context_record(record, SUBJECT, OTHER), code)
    return _reject(lambda: codec.decode_case_context_record(_wire(record), SUBJECT, OTHER), decode_code or code)


def test_case_context_record_canonical_examples():
    assert len(CCX_TYPES) == 12 and len(CCX_MAPPINGS) == len(set(CCX_MAPPINGS)) == 90
    assert len({row[2] for row in CCX_MAPPINGS}) == 89
    assert tuple(status for status, _ in CCX_GOLDENS) == CCX_STATUSES
    for status, golden in CCX_GOLDENS:
        record = _ccx_record(status=status)
        assert set(record) == {key for key, _ in CCX_TYPES}
        assert codec.encode_case_context_record(record, SUBJECT, OTHER) == golden
        assert codec.decode_case_context_record(golden, SUBJECT, OTHER) == record
        first, second = _ccx_accept(record), _ccx_accept(record)
        first['case_status'] = 'changed'
        assert second == record
        assert codec.encode_case_context_record(dict(reversed(tuple(record.items()))), SUBJECT, OTHER) == golden
    maximum = _ccx_maximum(CCX_LONGEST)
    assert _wire(maximum) == CCX_MAXIMUM_BYTES
    assert len(CCX_MAXIMUM_BYTES) == CCX_MAXIMUM_SIZE <= 3072 < 4096
    assert max(len(_wire(_ccx_maximum(row))) for row in CCX_MAPPINGS) == CCX_MAXIMUM_SIZE
    _ccx_accept(maximum)
    _ccx_accept(dict(_ccx_record(), bundle_id=SUBJECT))
    _ccx_accept(dict(_ccx_record(), graph_manifest_sha256='a' * 64, runtime_lock_sha256='a' * 64))


def test_case_context_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        __hash__ = str.__hash__
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1], {}):
        _ccx_reject(value, 'invalid_shape')
    for value in ([{}], {'payload': _ccx_record()}, {'packet': _ccx_record()}):
        _ccx_reject(value, 'invalid_shape', 'invalid_encoding')
    for value in (DictHook(_ccx_record()), 1.0, (), b'raw'):
        _reject(lambda: codec.encode_case_context_record(value, SUBJECT, OTHER), 'invalid_shape')
    _reject(lambda: codec.decode_case_context_record(b'1.0', SUBJECT, OTHER), 'invalid_value')
    for key, _ in CCX_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            record = _ccx_record()
            if mutation != 'extra':
                record.pop(key)
            if mutation != 'missing':
                record['RAW_SENTINEL'] = None
            _ccx_reject(record, 'invalid_shape')
        for bad in (None, True, False, 1, 1.0, [], {}, 'RAW_SENTINEL'):
            _ccx_reject(dict(_ccx_record(), **{key: bad}), 'invalid_value',
                        'invalid_encoding' if type(bad) in (dict, list) else 'invalid_value')
        hook = StringHook(_ccx_record()[key])
        _reject(lambda: codec.encode_case_context_record(dict(_ccx_record(), **{key: hook}), SUBJECT, OTHER), 'invalid_value')
    for key in ('x' * 33, 'x' * 100000, 1, StringHook('case_status')):
        record = _ccx_record()
        record.pop('case_status')
        record[key] = 'observed'
        _reject(lambda: codec.encode_case_context_record(record, SUBJECT, OTHER), 'invalid_shape')
    _reject(lambda: codec.encode_case_context_record(dict.fromkeys(range(10000)), SUBJECT, OTHER), 'invalid_shape')


def test_case_context_record_enums_and_mapping():
    count = 0
    for mapping in CCX_MAPPINGS:
        for status in CCX_STATUSES:
            for fixture in CCX_FIXTURES:
                for view in CCX_VIEWS:
                    _ccx_accept(_ccx_record(mapping, status, fixture, view))
                    count += 1
    assert count == 2160
    assert {row[0] for row in CCX_MAPPINGS if row[2] == CCX_DEFAULT[2]} == {'S4-K01', 'S4-A01'}
    assert not {'S4-V02', 'S4-V03', 'S4-V04'} & {row[0] for row in CCX_MAPPINGS}
    invalid = 0
    for mapping in CCX_MAPPINGS:
        for other in (CCX_MAPPINGS[0], CCX_MAPPINGS[-1]):
            for column in range(3):
                candidate = list(mapping)
                candidate[column] = other[column]
                candidate = tuple(candidate)
                if candidate not in CCX_MAPPINGS:
                    _ccx_reject(_ccx_record(candidate), 'invalid_result')
                    invalid += 1
    assert invalid > 300
    mismatched = dict(_ccx_record(), parent_id='S4-A02')
    _ccx_reject(mismatched, 'invalid_result')
    for key, _ in CCX_TYPES:
        _ccx_reject(dict(mismatched, **{key: 'RAW_SENTINEL'}), 'invalid_value')
    for key, values in (('case_status', CCX_STATUSES), ('fixture_id', CCX_FIXTURES),
                        ('review_view', CCX_VIEWS), ('schema_version', ('s43-case-context-v1',))):
        for value in values:
            for bad in ('', value.upper(), value + '\n', value + 'x', 'x' * 65):
                _ccx_reject(dict(_ccx_record(), **{key: bad}), 'invalid_value')


def test_case_context_record_scalar_bounds():
    for key, typ in CCX_TYPES:
        if typ == 'uuid':
            bads = ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''),
                    SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'),
                    '0' * 36, 'x' * 65)
        elif typ == 'sha':
            bads = ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 64 + '\n', 'é' * 64)
        elif typ in ('node', 'parent', 'variant'):
            limit = 256 if typ == 'node' else 64
            bads = ('', 'x' * limit, 'x' * (limit + 1), _ccx_record()[key] + '\n',
                    _ccx_record()[key].swapcase(), 'é' * 10, '../RAW_SENTINEL')
        else:
            continue
        for bad in bads:
            _ccx_reject(dict(_ccx_record(), **{key: bad}), 'invalid_value')
    for parent in ('S4-V02', 'S4-V03', 'S4-V04', 'S43-AUTH11'):
        _ccx_reject(dict(_ccx_record(), parent_id=parent), 'invalid_value')
    for node in ('tests/test_secure_synthetic_custody_contract.py::test_s43_k01',
                 CCX_DEFAULT[2] + '[other]', 'tests/test_secure_synthetic_custody_linux.py::test_unknown'):
        _ccx_reject(dict(_ccx_record(), node_id=node), 'invalid_value')


def test_case_context_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    record = _ccx_record()
    for args in ((OTHER, OTHER), (SUBJECT, SUBJECT)):
        _reject(lambda: codec.encode_case_context_record(record, *args), 'wrong_subject')
        _reject(lambda: codec.decode_case_context_record(_wire(record), *args), 'wrong_subject')
    for index in range(2):
        for bad in (None, True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
            args = [SUBJECT, OTHER]
            args[index] = bad
            code = 'invalid_value' if type(bad) is str else 'invalid_shape'
            for value in (record, None):
                _reject(lambda: codec.encode_case_context_record(value, *args), code)
            for value in (_wire(record), b''):
                _reject(lambda: codec.decode_case_context_record(value, *args), code)
    for args, code in (((None, ''), 'invalid_shape'), (('', None), 'invalid_value')):
        _reject(lambda: codec.encode_case_context_record(None, *args), code)
        _reject(lambda: codec.decode_case_context_record(b'', *args), code)
    for bad, code in ((None, 'invalid_shape'), (dict(record, case_status='unknown'), 'invalid_value'),
                      (dict(record, parent_id='S4-A02'), 'invalid_result')):
        _reject(lambda: codec.encode_case_context_record(bad, OTHER, SUBJECT), code)
        _reject(lambda: codec.decode_case_context_record(_wire(bad), OTHER, SUBJECT), code)
    _reject(lambda: codec.decode_case_context_record(_wire(record) + b'\n', OTHER, SUBJECT), 'invalid_encoding')


def test_case_context_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _ccx_record()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"observed"', b'"\\u006fbserved"'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{}}', b'[[]]'):
        error = _reject(lambda: codec.decode_case_context_record(frame, SUBJECT, OTHER), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"case_id":null,' + wire[1:], b'{"case_\\u0069d":null,' + wire[1:]):
        _reject(lambda: codec.decode_case_context_record(frame, SUBJECT, OTHER), 'invalid_shape')
    for scalar in (b'1.0', b'1e0', b'NaN', b'Infinity', b'-Infinity', b'-0'):
        frame = wire.replace(b'"case_status":"observed"', b'"case_status":' + scalar)
        _reject(lambda: codec.decode_case_context_record(frame, SUBJECT, OTHER), 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_case_context_record(frame, SUBJECT, OTHER), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{}}', b'[[]]', _wire({'payload': record}), _wire(dict(record, node_id=[]))):
            _reject(lambda: codec.decode_case_context_record(frame, SUBJECT, OTHER), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_case_context_record(b' ' * 3072, SUBJECT, OTHER), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_case_context_record(b'{}', SUBJECT, OTHER), 'invalid_shape')
        assert len(calls) == 2
        _ccx_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _ccx_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, node_id='x' * 100000)
        _reject(lambda: codec.encode_case_context_record(oversized, SUBJECT, OTHER), 'invalid_value')
        _reject(lambda: codec.decode_case_context_record(_wire(oversized), SUBJECT, OTHER), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent inspection receipt grammar and fixtures; no production-table oracle.
RDR_TYPES = (
    ('bundle_id', 'uuid?'), ('manifest_sha256', 'sha?'), ('member_count', 'count'),
    ('reader_code_sha256', 'sha'), ('reader_kind', 'enum'), ('reason', 'enum'),
    ('record_count', 'count'), ('schema_version', 'literal'), ('status', 'enum'),
)
RDR_STATUSES = ('valid', 'invalid', 'unavailable')
RDR_KINDS = ('python', 'cli')
RDR_REASONS = ('none', 'schema', 'identity', 'ordering', 'custody', 'budget', 'unsafe_path',
               'changed_member', 'oversize', 'missing_member', 'unknown_member', 'unavailable_context')
RDR_CASES = (('valid', 'none'), ('invalid', 'schema'), ('invalid', 'identity'), ('invalid', 'ordering'), ('invalid', 'custody'), ('invalid', 'budget'), ('invalid', 'unsafe_path'), ('invalid', 'changed_member'), ('invalid', 'oversize'), ('invalid', 'missing_member'), ('invalid', 'unknown_member'), ('invalid', 'unavailable_context'), ('unavailable', 'schema'), ('unavailable', 'identity'), ('unavailable', 'ordering'), ('unavailable', 'custody'), ('unavailable', 'budget'), ('unavailable', 'unsafe_path'), ('unavailable', 'changed_member'), ('unavailable', 'oversize'), ('unavailable', 'missing_member'), ('unavailable', 'unknown_member'), ('unavailable', 'unavailable_context'))
RDR_GOLDENS = (
    ('valid', 'none', (
        b'{"bundle_id":"12345678-1234-4234-9234-123456789abc","manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbb'
        b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","member_count":9,"reader_code_sha256":"aaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"none","rec'
        b'ord_count":2,"schema_version":"s43-inspection-v1","status":"valid"}'
    )),
    ('invalid', 'schema', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"schema","re'
        b'cord_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'identity', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"identity","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'ordering', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"ordering","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'custody', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"custody","r'
        b'ecord_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'budget', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"budget","re'
        b'cord_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'unsafe_path', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unsafe_path'
        b'","record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'changed_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"changed_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'oversize', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"oversize","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'missing_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"missing_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'unknown_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unknown_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('invalid', 'unavailable_context', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unavailable'
        b'_context","record_count":0,"schema_version":"s43-inspection-v1","status":"invalid"}'
    )),
    ('unavailable', 'schema', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"schema","re'
        b'cord_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'identity', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"identity","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'ordering', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"ordering","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'custody', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"custody","r'
        b'ecord_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'budget', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"budget","re'
        b'cord_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'unsafe_path', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unsafe_path'
        b'","record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'changed_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"changed_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'oversize', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"oversize","'
        b'record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'missing_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"missing_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'unknown_member', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unknown_mem'
        b'ber","record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
    ('unavailable', 'unavailable_context', (
        b'{"bundle_id":null,"manifest_sha256":null,"member_count":0,"reader_code_sha256":"aaaaaaaaaaaaaaa'
        b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"unavailable'
        b'_context","record_count":0,"schema_version":"s43-inspection-v1","status":"unavailable"}'
    )),
)
RDR_MAXIMUM_SIZES = (('valid', 'none', 355), ('invalid', 'schema', 263), ('invalid', 'identity', 265), ('invalid', 'ordering', 265), ('invalid', 'custody', 264), ('invalid', 'budget', 263), ('invalid', 'unsafe_path', 268), ('invalid', 'changed_member', 271), ('invalid', 'oversize', 265), ('invalid', 'missing_member', 271), ('invalid', 'unknown_member', 271), ('invalid', 'unavailable_context', 276), ('unavailable', 'schema', 267), ('unavailable', 'identity', 269), ('unavailable', 'ordering', 269), ('unavailable', 'custody', 268), ('unavailable', 'budget', 267), ('unavailable', 'unsafe_path', 272), ('unavailable', 'changed_member', 275), ('unavailable', 'oversize', 269), ('unavailable', 'missing_member', 275), ('unavailable', 'unknown_member', 275), ('unavailable', 'unavailable_context', 280))
RDR_MAXIMUM_BYTES = (
    b'{"bundle_id":"12345678-1234-4234-9234-123456789abc","manifest_sha256":"bbbbbbbbbbbbbbbbbbbbbbbb'
    b'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","member_count":9,"reader_code_sha256":"aaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","reader_kind":"python","reason":"none","rec'
    b'ord_count":1530,"schema_version":"s43-inspection-v1","status":"valid"}'
)


def _rr_record(status='valid', reason='none', kind='python'):
    return dict(bundle_id=SUBJECT if status == 'valid' else None,
                manifest_sha256='b' * 64 if status == 'valid' else None,
                member_count=9 if status == 'valid' else 0,
                reader_code_sha256='a' * 64, reader_kind=kind, reason=reason,
                record_count=2 if status == 'valid' else 0,
                schema_version='s43-inspection-v1', status=status)


def _rr_maximum(status, reason):
    return dict(_rr_record(status, reason), member_count=9, record_count=1530)


def _rr_accept(record):
    before = _wire(record)
    expected = record['bundle_id']
    assert codec.encode_reader_receipt_record(record, expected) == before
    assert _wire(record) == before
    result = codec.decode_reader_receipt_record(before, expected)
    assert type(result) is dict and result == record and result is not record
    assert all(type(value) in (str, int, type(None)) for value in result.values())
    return result


def _rr_reject(record, code, decode_code=None):
    _reject(lambda: codec.encode_reader_receipt_record(record, SUBJECT), code)
    return _reject(lambda: codec.decode_reader_receipt_record(_wire(record), SUBJECT), decode_code or code)


def test_reader_receipt_record_canonical_examples():
    assert len(RDR_TYPES) == 9 and len(RDR_CASES) == 23 and len(RDR_REASONS) == 12
    assert tuple((s, r) for s, r, _ in RDR_GOLDENS) == RDR_CASES
    for status, reason, golden in RDR_GOLDENS:
        record = _rr_record(status, reason)
        assert set(record) == {key for key, _ in RDR_TYPES}
        expected = record['bundle_id']
        assert codec.encode_reader_receipt_record(record, expected) == golden
        assert codec.decode_reader_receipt_record(golden, expected) == record
        first, second = _rr_accept(record), _rr_accept(record)
        first['status'] = 'changed'
        assert second == record
        assert codec.encode_reader_receipt_record(dict(reversed(tuple(record.items()))), expected) == golden
        _rr_accept(dict(record, reader_kind='cli'))
    for status, reason, size in RDR_MAXIMUM_SIZES:
        record = _rr_maximum(status, reason)
        assert len(_wire(record)) == size <= 3072
        _rr_accept(record)
    assert len(RDR_MAXIMUM_SIZES) == 23
    assert _wire(_rr_maximum('valid', 'none')) == RDR_MAXIMUM_BYTES
    assert max(row[2] for row in RDR_MAXIMUM_SIZES) == len(RDR_MAXIMUM_BYTES)
    _rr_accept(dict(_rr_record(), reader_code_sha256='b' * 64))


def test_reader_receipt_record_shape_and_type_rejections():
    class DictHook(dict):
        def __len__(self):
            raise AssertionError('hook reached')
    class StringHook(str):
        def __len__(self):
            raise AssertionError('hook reached')
        def __eq__(self, other):
            raise AssertionError('hook reached')
        __hash__ = str.__hash__
    class IntHook(int):
        def __le__(self, other):
            raise AssertionError('hook reached')
        def __ge__(self, other):
            raise AssertionError('hook reached')
    for value in (None, True, 0, 'RAW_SENTINEL', [], [1], {}):
        _rr_reject(value, 'invalid_shape')
    for value in ([{}], {'payload': _rr_record()}, {'packet': _rr_record()}):
        _rr_reject(value, 'invalid_shape', 'invalid_encoding')
    for value in (DictHook(_rr_record()), 1.0, (), b'raw'):
        _reject(lambda: codec.encode_reader_receipt_record(value, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_reader_receipt_record(b'1.0', SUBJECT), 'invalid_value')
    for key, typ in RDR_TYPES:
        for mutation in ('missing', 'unknown', 'extra'):
            record = _rr_record()
            if mutation != 'extra':
                record.pop(key)
            if mutation != 'missing':
                record['RAW_SENTINEL'] = None
            _rr_reject(record, 'invalid_shape')
        for bad in (None, True, False, 1.0, [], {}, 'RAW_SENTINEL', 0):
            if type(bad) is int and typ == 'count':
                _rr_accept(dict(_rr_record(), **{key: bad}))
                continue
            code = 'invalid_result' if bad is None and typ.endswith('?') else 'invalid_value'
            _rr_reject(dict(_rr_record(), **{key: bad}), code,
                       'invalid_encoding' if type(bad) in (dict, list) else code)
        hook = IntHook(1) if typ == 'count' else StringHook(_rr_record()[key])
        _reject(lambda: codec.encode_reader_receipt_record(dict(_rr_record(), **{key: hook}), SUBJECT), 'invalid_value')
    for key in ('x' * 33, 'x' * 100000, 1, StringHook('status')):
        record = _rr_record()
        record.pop('status')
        record[key] = 'valid'
        _reject(lambda: codec.encode_reader_receipt_record(record, SUBJECT), 'invalid_shape')
    _reject(lambda: codec.encode_reader_receipt_record(dict.fromkeys(range(10000)), SUBJECT), 'invalid_shape')


def test_reader_receipt_record_status_and_relationships():
    count = accepted = 0
    for kind in RDR_KINDS:
        for status in RDR_STATUSES:
            for reason in RDR_REASONS:
                for mask in range(4):
                    record = _rr_record(status, reason, kind)
                    record['bundle_id'] = SUBJECT if mask & 1 else None
                    record['manifest_sha256'] = 'b' * 64 if mask & 2 else None
                    valid = ((status == 'valid' and reason == 'none' and mask == 3)
                             or (status in ('invalid', 'unavailable') and reason != 'none' and mask == 0))
                    if valid:
                        _rr_accept(record)
                        accepted += 1
                    else:
                        _rr_reject(record, 'invalid_result')
                    count += 1
    assert count == 288 and accepted == 46
    for key, _ in RDR_TYPES:
        _rr_reject(dict(_rr_record('valid', 'schema'), **{key: 'RAW_SENTINEL'}), 'invalid_value')
    for key, values in (('reader_kind', RDR_KINDS), ('status', RDR_STATUSES),
                        ('reason', RDR_REASONS), ('schema_version', ('s43-inspection-v1',))):
        for value in values:
            for bad in ('', value.upper(), value + '\n', value + 'x', 'x' * 65):
                _rr_reject(dict(_rr_record(), **{key: bad}), 'invalid_value')
    for status, reason in RDR_CASES:
        # Bounded count claims do not establish actual completed inspection.
        for members, records in ((0, 0), (0, 1), (1, 0), (3, 10), (9, 1530)):
            _rr_accept(dict(_rr_record(status, reason), member_count=members, record_count=records))
    _rr_reject(dict(_rr_record('invalid', 'schema'), reader_code_sha256=None), 'invalid_value')


def test_reader_receipt_record_scalar_bounds():
    for key, typ in RDR_TYPES:
        if typ.startswith('uuid'):
            bads = ('', SUBJECT.upper(), SUBJECT + '\n', SUBJECT.replace('-', ''),
                    SUBJECT.replace('-4234-', '-1234-'), SUBJECT.replace('-9234-', '-7234-'),
                    '0' * 36, 'x' * 65)
        elif typ.startswith('sha'):
            bads = ('', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 64 + '\n', 'é' * 64)
        else:
            continue
        for bad in bads:
            _rr_reject(dict(_rr_record(), **{key: bad}), 'invalid_value')
    for key, maximum in (('member_count', 9), ('record_count', 1530)):
        for value in (0, 1, maximum):
            _rr_accept(dict(_rr_record(), **{key: value}))
        for value in (-1, maximum + 1, 2147483647, True, False, 0.0, 1.0, '0', None):
            _rr_reject(dict(_rr_record(), **{key: value}), 'invalid_value')
    _rr_reject(dict(_rr_record(), bundle_id=None), 'invalid_result')
    _rr_reject(dict(_rr_record(), manifest_sha256=None), 'invalid_result')
    _rr_accept(_rr_record('unavailable', 'unavailable_context'))


def test_reader_receipt_record_expected_subject_binding():
    class StringSubclass(str):
        pass
    valid = _rr_record()
    failed = _rr_record('invalid', 'schema')
    for record, expected in ((valid, SUBJECT), (failed, None)):
        assert codec.decode_reader_receipt_record(_wire(record), expected) == record
        assert codec.encode_reader_receipt_record(record, expected) == _wire(record)
    for record, expected in ((valid, None), (valid, OTHER), (failed, SUBJECT), (failed, OTHER)):
        _reject(lambda: codec.encode_reader_receipt_record(record, expected), 'wrong_subject')
        _reject(lambda: codec.decode_reader_receipt_record(_wire(record), expected), 'wrong_subject')
    for bad in (True, 1, b'uuid', [], {}, '', SUBJECT.upper(), SUBJECT + '\n', StringSubclass(SUBJECT)):
        code = 'invalid_value' if type(bad) is str else 'invalid_shape'
        for value in (valid, failed, None):
            _reject(lambda: codec.encode_reader_receipt_record(value, bad), code)
        for value in (_wire(valid), _wire(failed), b''):
            _reject(lambda: codec.decode_reader_receipt_record(value, bad), code)
    for expected in (None, OTHER):
        for record, code in ((None, 'invalid_shape'), (dict(valid, reader_kind='unknown'), 'invalid_value'),
                             (dict(valid, reason='schema'), 'invalid_result')):
            _reject(lambda: codec.encode_reader_receipt_record(record, expected), code)
            _reject(lambda: codec.decode_reader_receipt_record(_wire(record), expected), code)
        _reject(lambda: codec.decode_reader_receipt_record(_wire(valid) + b'\n', expected), 'invalid_encoding')
    _reject(lambda: codec.decode_reader_receipt_record(_wire(failed) + b'\n', SUBJECT), 'invalid_encoding')
    _reject(lambda: codec.decode_reader_receipt_record(b'', None), 'invalid_encoding')


def test_reader_receipt_record_encoding_and_depth():
    class BytesSubclass(bytes):
        pass
    record = _rr_record()
    wire = _wire(record)
    for frame in (json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii'),
                  wire + b'\n', b' ' + wire, wire.replace(b':', b': ', 1),
                  wire.replace(b'"valid"', b'"\\u0076alid"'),
                  b'\xef\xbb\xbf' + wire, wire + b'\xff', b'', b' ', b'{', b'}', b'{}x', b'{"x":"\\q"}',
                  b'x' * 3073, b'{"a":{}}', b'[[]]'):
        error = _reject(lambda: codec.decode_reader_receipt_record(frame, SUBJECT), 'invalid_encoding')
        assert error.__context__ is None and error.__cause__ is None
    for frame in (b'{"bundle_id":null,' + wire[1:], b'{"bundle_\\u0069d":null,' + wire[1:]):
        _reject(lambda: codec.decode_reader_receipt_record(frame, SUBJECT), 'invalid_shape')
    for key in ('member_count', 'record_count'):
        base = dict(record, **{key: 0})
        token = ('"' + key + '":0').encode('ascii')
        for scalar in (b'0.0', b'0e0', b'NaN', b'Infinity', b'-Infinity', b'-0'):
            frame = _wire(base).replace(token, ('"' + key + '":').encode('ascii') + scalar)
            _reject(lambda: codec.decode_reader_receipt_record(frame, SUBJECT),
                    'invalid_encoding' if scalar == b'-0' else 'invalid_value')
    for frame in (bytearray(wire), memoryview(wire), wire.decode('ascii'), None, BytesSubclass(wire)):
        _reject(lambda: codec.decode_reader_receipt_record(frame, SUBJECT), 'invalid_shape')
    calls = []
    original_loads = json.loads
    def observed_loads(*values, **kwargs):
        calls.append(1)
        return original_loads(*values, **kwargs)
    json.loads = observed_loads
    try:
        for frame in (b'x' * 3073, b'{"a":{}}', b'[[]]', _wire({'payload': record}), _wire(dict(record, reason=[]))):
            _reject(lambda: codec.decode_reader_receipt_record(frame, SUBJECT), 'invalid_encoding')
            assert not calls
        _reject(lambda: codec.decode_reader_receipt_record(b' ' * 3072, SUBJECT), 'invalid_encoding')
        assert len(calls) == 1
        _reject(lambda: codec.decode_reader_receipt_record(b'{}', SUBJECT), 'invalid_shape')
        assert len(calls) == 2
        _rr_accept(record)
        assert len(calls) == 3
        for text in ('[' * 20, '\\"' + '[' * 20, '\\\\' + ']' * 20):
            _rr_reject(dict(record, schema_version=text), 'invalid_value')
        oversized = dict(record, reader_kind='x' * 100000)
        _reject(lambda: codec.encode_reader_receipt_record(oversized, SUBJECT), 'invalid_value')
        _reject(lambda: codec.decode_reader_receipt_record(_wire(oversized), SUBJECT), 'invalid_encoding')
    finally:
        json.loads = original_loads


# Independent manifest fixtures: never read production tables or local evidence.
PM_ROWS = (
    ('authority.jsonl', 524288, 128), ('bindings.jsonl', 131072, 64),
    ('context.json', 4096, 1), ('observations.jsonl', 131072, 32),
    ('physical.jsonl', 3145728, 1075), ('progress.jsonl', 65536, 64),
    ('result.json', 1024, 1), ('transactions.jsonl', 131072, 64),
)
PM_MINIMUM_BYTES = (
    b'{"bundle_id":"12345678-1234-4234-9234-123456789abc","context_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","members":[{"bytes":0,"name":"authority.jsonl","record'
    b's":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":0,"n'
    b'ame":"bindings.jsonl","records":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaa"},{"bytes":0,"name":"context.json","records":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":0,"name":"observations.jsonl","records":0,"'
    b'sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":0,"name":"'
    b'physical.jsonl","records":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaa"},{"bytes":0,"name":"progress.jsonl","records":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":0,"name":"result.json","records":0,"sha256":"aa'
    b'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"bytes":0,"name":"transaction'
    b's.jsonl","records":0,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
    b'"}],"schema_version":"s43-public-bundle-v1","total_bytes":0}'
)
PM_MAXIMUM_BYTES = (
    b'{"bundle_id":"ffffffff-ffff-4fff-bfff-ffffffffffff","context_sha256":"fffffffffffffffffffffffff'
    b'fffffffffffffffffffffffffffffffffffffff","members":[{"bytes":524288,"name":"authority.jsonl","r'
    b'ecords":128,"sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},{"byte'
    b's":131072,"name":"bindings.jsonl","records":64,"sha256":"ffffffffffffffffffffffffffffffffffffff'
    b'ffffffffffffffffffffffffff"},{"bytes":4096,"name":"context.json","records":1,"sha256":"ffffffff'
    b'ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},{"bytes":131072,"name":"observations'
    b'.jsonl","records":32,"sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
    b'"},{"bytes":3145728,"name":"physical.jsonl","records":1075,"sha256":"ffffffffffffffffffffffffff'
    b'ffffffffffffffffffffffffffffffffffffff"},{"bytes":65536,"name":"progress.jsonl","records":64,"s'
    b'ha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"},{"bytes":1024,"name"'
    b':"result.json","records":1,"sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
    b'ffffff"},{"bytes":131072,"name":"transactions.jsonl","records":64,"sha256":"fffffffffffffffffff'
    b'fffffffffffffffffffffffffffffffffffffffffffff"}],"schema_version":"s43-public-bundle-v1","total'
    b'_bytes":4194304}'
)


def _pm_record(maximum=False):
    return dict(bundle_id='ffffffff-ffff-4fff-bfff-ffffffffffff' if maximum else SUBJECT,
                context_sha256=('f' if maximum else 'a') * 64,
                members=[dict(name=n, bytes=b if maximum else 0,
                              sha256=('f' if maximum else 'a') * 64,
                              records=r if maximum else 0) for n, b, r in PM_ROWS],
                schema_version='s43-public-bundle-v1', total_bytes=4194304 if maximum else 0)


def _pm_accept(record):
    expected = record['bundle_id']
    before = _wire(record)
    encoded = codec.encode_public_manifest_record(record, expected)
    assert encoded == before
    first = codec.decode_public_manifest_record(encoded, expected)
    second = codec.decode_public_manifest_record(encoded, expected)
    assert first == second == record and first is not second
    assert first['members'] is not second['members'] and first['members'] is not record['members']
    for a, b, c in zip(first['members'], second['members'], record['members']):
        assert a is not b and a is not c
    first['members'][0]['records'] = -1
    first['members'].pop()
    assert second == record and _wire(record) == before
    return encoded


def _pm_reject(record, code, decode_code=None):
    for call, expected in (
            (lambda: codec.encode_public_manifest_record(record, SUBJECT), code),
            (lambda: codec.decode_public_manifest_record(_wire(record), SUBJECT), decode_code or code)):
        error = _reject(call, expected)
        assert error.__cause__ is None and error.__context__ is None


def _pm_bomb(*_args, **_kwargs):
    raise AssertionError('untrusted hook or unbounded iteration was called')


def test_public_manifest_record_canonical_examples():
    assert len(PM_MINIMUM_BYTES) == 1200
    assert len(PM_MAXIMUM_BYTES) == 1251
    assert _pm_accept(_pm_record()) == PM_MINIMUM_BYTES
    assert _pm_accept(_pm_record(True)) == PM_MAXIMUM_BYTES
    assert json.loads(PM_MINIMUM_BYTES) == _pm_record()
    assert json.loads(PM_MAXIMUM_BYTES) == _pm_record(True)
    # Neither a total sum nor context-digest equality has been specified.
    record = _pm_record(True)
    record['total_bytes'] = 0
    record['context_sha256'] = 'a' * 64
    assert sum(e['bytes'] for e in record['members']) > record['total_bytes']
    assert record['context_sha256'] != record['members'][2]['sha256']
    _pm_accept(record)  # Grammar acceptance gives no valid-bundle credit.
    record = _pm_record()
    record['total_bytes'] = 4194304
    record['members'][2]['records'] = 1
    record['members'][2]['bytes'] = 0
    _pm_accept(record)
    reordered = dict(reversed(tuple(record.items())))
    reordered['members'] = [dict(reversed(tuple(e.items()))) for e in record['members']]
    assert _pm_accept(reordered) == _wire(record)


def test_public_manifest_record_shape_and_type_rejections():
    for value in (None, True, 0, 'RAW_SENTINEL', [], [0]):
        _pm_reject(value, 'invalid_shape')
    _reject(lambda: codec.encode_public_manifest_record([_pm_record()], SUBJECT), 'invalid_shape')
    _reject(lambda: codec.decode_public_manifest_record(b'[' + PM_MINIMUM_BYTES + b']', SUBJECT),
            'invalid_encoding')
    for level in ('root', 'entry'):
        keys = tuple(_pm_record()) if level == 'root' else ('name', 'bytes', 'sha256', 'records')
        for key in keys:
            record = _pm_record()
            target = record if level == 'root' else record['members'][0]
            del target[key]
            _pm_reject(record, 'invalid_shape')
            record = _pm_record()
            target = record if level == 'root' else record['members'][0]
            target['x'] = target.pop(key)
            _pm_reject(record, 'invalid_shape')
        for key in ('x', 'x' * 10000):
            record = _pm_record()
            target = record if level == 'root' else record['members'][0]
            target[key] = 0
            _pm_reject(record, 'invalid_shape', 'invalid_encoding' if len(key) > 100 else None)
        for key in (None, 1):
            record = _pm_record()
            target = record if level == 'root' else record['members'][0]
            del target[next(iter(target))]
            target[key] = 0
            _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_shape')
    for value in (None, 0, 'RAW_SENTINEL', {}, ()):
        record = _pm_record()
        record['members'] = value
        _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_shape')
        # A tuple has JSON list spelling, not an exact Python type representation.
        if type(value) is not tuple:
            _reject(lambda: codec.decode_public_manifest_record(_wire(record), SUBJECT), 'invalid_shape')
    for value in (None, 0, 'RAW_SENTINEL', []):
        record = _pm_record()
        record['members'][0] = value
        _pm_reject(record, 'invalid_shape')

    class HostileDict(dict):
        __len__ = __iter__ = items = keys = copy = _pm_bomb

    class HostileList(list):
        __len__ = __iter__ = __getitem__ = copy = _pm_bomb

    class HostileString(str):
        __len__ = __eq__ = __hash__ = _pm_bomb

    class HostileKey(str):
        __len__ = __eq__ = _pm_bomb
        __hash__ = str.__hash__

    class HostileInt(int):
        __le__ = __ge__ = __eq__ = __int__ = _pm_bomb

    _reject(lambda: codec.encode_public_manifest_record(HostileDict(_pm_record()), SUBJECT), 'invalid_shape')
    record = _pm_record()
    record['members'] = HostileList(record['members'])
    _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_shape')
    record = _pm_record()
    record['members'][0] = HostileDict(record['members'][0])
    _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_shape')
    for level, keys in (('root', ('bundle_id', 'context_sha256', 'schema_version', 'total_bytes')),
                        ('entry', ('name', 'bytes', 'sha256', 'records'))):
        for key in keys:
            record = _pm_record()
            target = record if level == 'root' else record['members'][0]
            target[key] = HostileInt(0) if type(target[key]) is int else HostileString(target[key])
            _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_value')
        record = _pm_record()
        target = record if level == 'root' else record['members'][0]
        key = next(iter(target))
        value = target.pop(key)
        target[HostileKey(key)] = value
        _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_shape')
    # Non-exact scalar types are rejected before their hooks; byte values stay private.
    for key in ('bundle_id', 'context_sha256', 'schema_version', 'total_bytes'):
        record = _pm_record()
        record[key] = b'RAW_SENTINEL'
        _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_value')


def test_public_manifest_record_member_set_and_order():
    for size in (0, 7, 9):
        record = _pm_record()
        record['members'] = [None] * size
        _pm_reject(record, 'invalid_value')  # Cardinality before entries.
    record = _pm_record()
    record['members'] = [_pm_bomb] * 10000
    _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_value')
    for index in range(8):
        record = _pm_record()
        del record['members'][index]
        _pm_reject(record, 'invalid_value')
        record = _pm_record()
        record['members'][index] = dict(record['members'][(index + 1) % 8])
        _pm_reject(record, 'invalid_value')
    for index in range(7):
        record = _pm_record()
        members = record['members']
        members[index], members[index + 1] = members[index + 1], members[index]
        before = _wire(record)
        _pm_reject(record, 'invalid_value')
        assert _wire(record) == before  # No in-place sorting/normalization.
    record = _pm_record()
    record['members'].reverse()
    _pm_reject(record, 'invalid_value')
    for name in ('manifest.json', '../context.json', '/context.json', 'context.json/',
                 'CONTEXT.JSON', 'context.json\n', '', 'unknown', 'authority.json'):
        record = _pm_record()
        record['members'][0]['name'] = name
        _pm_reject(record, 'invalid_value')
    # All entry shapes/scalars precede the final ordered-name check.
    record = _pm_record()
    record['members'][0], record['members'][1] = record['members'][1], record['members'][0]
    record['members'][-1].pop('sha256')
    _pm_reject(record, 'invalid_shape')
    record = _pm_record()
    record['bundle_id'] = 'bad'
    record['members'] = None
    _pm_reject(record, 'invalid_value')  # Root scalar before list shape.


def test_public_manifest_record_scalar_bounds():
    for level, index, key, maximum in (
            [('root', None, 'total_bytes', 4194304)] +
            [('entry', j, k, cap) for j, (_, b, r) in enumerate(PM_ROWS)
             for k, cap in (('bytes', b), ('records', r))]):
        for value in (0, maximum):
            record = _pm_record()
            target = record if level == 'root' else record['members'][index]
            target[key] = value
            _pm_accept(record)
        for value in (-1, maximum + 1, True, False, 0.0, 1.0, '0', None, [], {}):
            record = _pm_record()
            target = record if level == 'root' else record['members'][index]
            target[key] = value
            decoder = 'invalid_encoding' if level == 'entry' and type(value) in (list, dict) else None
            _pm_reject(record, 'invalid_value', decoder)
    for key in ('bundle_id', 'context_sha256', 'schema_version'):
        for value in (None, True, 0, '', [], {}):
            record = _pm_record()
            record[key] = value
            _pm_reject(record, 'invalid_value')
    for value in ('A' * 64, 'g' * 64, 'a' * 63, 'a' * 65, 'a' * 63 + '\n'):
        record = _pm_record()
        record['context_sha256'] = value
        _pm_reject(record, 'invalid_value')
        for index in range(8):
            record = _pm_record()
            record['members'][index]['sha256'] = value
            _pm_reject(record, 'invalid_value')
    for value in (SUBJECT.upper(), SUBJECT[:14] + '1' + SUBJECT[15:],
                  SUBJECT[:19] + '7' + SUBJECT[20:], SUBJECT[:-1], SUBJECT + '0',
                  '0' * 36, 'x' * 65, SUBJECT + '\n'):
        record = _pm_record()
        record['bundle_id'] = value
        _pm_reject(record, 'invalid_value')
    for value in ('s43-public-bundle-v2', 'S43-public-bundle-v1', 's43-public-bundle-v1\n'):
        record = _pm_record()
        record['schema_version'] = value
        _pm_reject(record, 'invalid_value')
    for key in ('name', 'sha256'):
        for value in (None, True, 0, [], {}):
            record = _pm_record()
            record['members'][0][key] = value
            _pm_reject(record, 'invalid_value',
                       'invalid_encoding' if type(value) in (list, dict) else None)
    record = _pm_record()
    record['context_sha256'] = 'x' * 10000
    _pm_reject(record, 'invalid_value', 'invalid_encoding')


def test_public_manifest_record_expected_subject_binding():
    for expected, code in ((None, 'invalid_shape'), (0, 'invalid_shape'), (True, 'invalid_shape'),
                           ([], 'invalid_shape'), (b'bad', 'invalid_shape'), ('', 'invalid_value'),
                           (OTHER.upper(), 'invalid_value'), ('x' * 10000, 'invalid_value'),
                           (SUBJECT[:14] + '1' + SUBJECT[15:], 'invalid_value'),
                           (SUBJECT[:19] + '7' + SUBJECT[20:], 'invalid_value')):
        for record in (_pm_record(), None):
            _reject(lambda: codec.encode_public_manifest_record(record, expected), code)
        for frame in (PM_MINIMUM_BYTES, b'{', None, b'x' * 1252):
            _reject(lambda: codec.decode_public_manifest_record(frame, expected), code)
    class HostileExpected(str):
        __len__ = __eq__ = __hash__ = _pm_bomb
    _reject(lambda: codec.encode_public_manifest_record(None, HostileExpected(SUBJECT)), 'invalid_shape')
    _reject(lambda: codec.decode_public_manifest_record(b'{', HostileExpected(SUBJECT)), 'invalid_shape')
    _reject(lambda: codec.encode_public_manifest_record(_pm_record(), OTHER), 'wrong_subject')
    _reject(lambda: codec.decode_public_manifest_record(PM_MINIMUM_BYTES, OTHER), 'wrong_subject')
    record = _pm_record()
    record['bundle_id'] = OTHER
    _pm_accept(record)
    record['total_bytes'] = -1
    _reject(lambda: codec.encode_public_manifest_record(record, SUBJECT), 'invalid_value')
    _reject(lambda: codec.decode_public_manifest_record(_wire(record), SUBJECT), 'invalid_value')
    _reject(lambda: codec.decode_public_manifest_record(PM_MINIMUM_BYTES + b'\n', OTHER), 'invalid_encoding')
    with pytest.raises(TypeError):
        codec.encode_public_manifest_record(_pm_record())
    with pytest.raises(TypeError):
        codec.decode_public_manifest_record(PM_MINIMUM_BYTES)


def test_public_manifest_record_encoding_and_depth():
    for frame in (None, '', bytearray(PM_MINIMUM_BYTES), memoryview(PM_MINIMUM_BYTES), []):
        _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_shape')
    class HostileBytes(bytes):
        __len__ = isascii = decode = _pm_bomb
    _reject(lambda: codec.decode_public_manifest_record(HostileBytes(PM_MINIMUM_BYTES), SUBJECT), 'invalid_shape')
    for frame in (b'', b'{', b'{"x":}', b'{"x":"\\q"}', b'\xef\xbb\xbf' + PM_MINIMUM_BYTES,
                  b'\xff', PM_MINIMUM_BYTES[:-1], PM_MINIMUM_BYTES + b'0',
                  b' ' + PM_MINIMUM_BYTES, PM_MINIMUM_BYTES + b'\n',
                  PM_MINIMUM_BYTES.replace(b'{"bundle_id"', b'{ "bundle_id"', 1),
                  PM_MINIMUM_BYTES.replace(b'context.json', b'context\\u002ejson', 1)):
        _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_encoding')
    for frame in (
            PM_MINIMUM_BYTES[:-1] + b',"total_bytes":0}',
            PM_MINIMUM_BYTES[:-1] + b',"total_\\u0062ytes":0}',
            PM_MINIMUM_BYTES.replace(b'"records":0', b'"records":0,"records":0', 1),
            PM_MINIMUM_BYTES.replace(b'"records":0', b'"records":0,"\\u0072ecords":0', 1)):
        assert len(frame) < 1251
        _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_shape')
    for key in (b'bytes', b'records', b'total_bytes'):
        needle = b'"' + key + b'":0'
        for value in (b'0.0', b'0e0', b'NaN', b'Infinity', b'-Infinity'):
            frame = PM_MINIMUM_BYTES.replace(needle, b'"' + key + b'":' + value, 1)
            _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_value')
        frame = PM_MINIMUM_BYTES.replace(needle, b'"' + key + b'":-0', 1)
        _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_encoding')
    # Canonical root/entry key order matters; supplied member order is intrinsic.
    record = _pm_record()
    reversed_root = json.dumps(dict(reversed(tuple(record.items()))), separators=(',', ':')).encode('ascii')
    assert len(reversed_root) < 1251 and reversed_root != PM_MINIMUM_BYTES
    _reject(lambda: codec.decode_public_manifest_record(reversed_root, SUBJECT), 'invalid_encoding')
    frame = PM_MINIMUM_BYTES.replace(b'{"bytes":0,"name":"authority.jsonl"',
                                    b'{"name":"authority.jsonl","bytes":0', 1)
    _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_encoding')
    # Byte/depth preflight must finish before the JSON parser can be called.
    original_loads = codec.json.loads
    try:
        codec.json.loads = _pm_bomb
        for frame in (b'x' * 1252, PM_MAXIMUM_BYTES + b'\n', b'[[[[]]]]',
                      b'[' + PM_MINIMUM_BYTES + b']', b'\xff'):
            _reject(lambda: codec.decode_public_manifest_record(frame, SUBJECT), 'invalid_encoding')
    finally:
        codec.json.loads = original_loads
    # Root scalar containers fit depth3; entry scalar containers reach depth4.
    record = _pm_record()
    record['total_bytes'] = []
    _pm_reject(record, 'invalid_value')
    record = _pm_record()
    record['members'][0]['records'] = []
    _pm_reject(record, 'invalid_value', 'invalid_encoding')


def test_public_manifest_claims_consistent_examples():
    # Hypothetical claims only: no member bytes or actual digests are supplied.
    vectors = (
        ((0, 0, 0, 0, 0, 0, 0, 0), 0),
        ((1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000), 8000),
        ((0, 0, 0, 0, 9999, 0, 0, 0), 9999),
        ((0, 0, 0, 0, 10000, 0, 0, 0), 10000),
        ((524288, 131072, 4096, 131072, 3145728, 65536, 1024, 131072), 4133888),
    )
    for sizes, total in vectors:
        record = _pm_record()
        for entry, size in zip(record['members'], sizes):
            entry['bytes'] = size
        record['total_bytes'] = total
        frame = _wire(record)
        first = codec.decode_public_manifest_claims(frame, SUBJECT)
        second = codec.decode_public_manifest_claims(frame, SUBJECT)
        assert first == second == record and first is not second
        assert first['members'] is not second['members']
        for a, b in zip(first['members'], second['members']):
            assert a is not b
        first['members'][0]['bytes'] = -1
        first['members'].pop()
        assert second == record and _wire(record) == frame
        reordered = dict(reversed(tuple(record.items())))
        reordered['members'] = [dict(reversed(tuple(e.items()))) for e in record['members']]
        assert codec.decode_public_manifest_claims(_wire(reordered), SUBJECT) == record
    maximum = _pm_record(True)
    assert codec.decode_public_manifest_record(PM_MAXIMUM_BYTES, maximum['bundle_id']) == maximum
    _reject(lambda: codec.decode_public_manifest_claims(PM_MAXIMUM_BYTES, maximum['bundle_id']),
            'invalid_result')
    maximum['total_bytes'] = 4133888
    assert codec.decode_public_manifest_claims(_wire(maximum), maximum['bundle_id']) == maximum
    assert codec.decode_public_manifest_claims(PM_MINIMUM_BYTES, SUBJECT) == _pm_record()


def test_public_manifest_claims_payload_totals():
    record = _pm_record()
    for entry in record['members']:
        entry['bytes'] = 1000
    record['total_bytes'] = 8000
    for total in (0, 7999, 8001, 4194304):
        wrong = dict(record, total_bytes=total)
        _reject(lambda: codec.decode_public_manifest_claims(_wire(wrong), SUBJECT), 'invalid_result')
        assert codec.decode_public_manifest_record(_wire(wrong), SUBJECT) == wrong
    for index in range(8):
        for change in (-1, 1):
            changed = json.loads(_wire(record))
            changed['members'][index]['bytes'] += change
            _reject(lambda: codec.decode_public_manifest_claims(_wire(changed), SUBJECT),
                    'invalid_result')
            changed['total_bytes'] = 8000 + change
            # Agreeing false sizes pass this precheck, not actual file validation.
            assert codec.decode_public_manifest_claims(_wire(changed), SUBJECT) == changed
    for entry, (_, _, limit) in zip(record['members'], PM_ROWS):
        entry['records'] = limit
        if entry['name'] != 'context.json':
            entry['sha256'] = 'b' * 64
    assert codec.decode_public_manifest_claims(_wire(record), SUBJECT) == record
    record['members'][0]['records'] = 0
    assert codec.decode_public_manifest_claims(_wire(record), SUBJECT) == record


def test_public_manifest_claims_context_digest_relation():
    for digest in ('0' * 64, 'b' * 64, 'f' * 64):
        for changed in ('outer', 'context'):
            record = _pm_record()
            if changed == 'outer':
                record['context_sha256'] = digest
            else:
                record['members'][2]['sha256'] = digest
            # Agreement with another member never substitutes for context.json.
            record['members'][0]['sha256'] = record['context_sha256']
            _reject(lambda: codec.decode_public_manifest_claims(_wire(record), SUBJECT),
                    'invalid_result')
            assert codec.decode_public_manifest_record(_wire(record), SUBJECT) == record
        record = _pm_record()
        record['context_sha256'] = record['members'][2]['sha256'] = digest
        assert codec.decode_public_manifest_claims(_wire(record), SUBJECT) == record
        for index in (0, 1, 3, 4, 5, 6, 7):
            record['members'][index]['sha256'] = digest
            assert codec.decode_public_manifest_claims(_wire(record), SUBJECT) == record
    # No hashing occurred: these matching digest claims need not describe a file.


def test_public_manifest_claims_validation_precedence():
    inconsistent = dict(_pm_record(), total_bytes=1, context_sha256='b' * 64)
    frame = _wire(inconsistent)
    for expected, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                           ('', 'invalid_value'), (SUBJECT.upper(), 'invalid_value')):
        _reject(lambda: codec.decode_public_manifest_claims(frame, expected), code)
        _reject(lambda: codec.decode_public_manifest_claims(b'', expected), code)
    _reject(lambda: codec.decode_public_manifest_claims(frame, OTHER), 'wrong_subject')
    _reject(lambda: codec.decode_public_manifest_claims(frame, SUBJECT), 'invalid_result')
    bad_frames = (
        (None, 'invalid_shape'), (bytearray(frame), 'invalid_shape'),
        (b'', 'invalid_encoding'), (b'{', 'invalid_encoding'),
        (b'x' * 1252, 'invalid_encoding'), (frame + b'\n', 'invalid_encoding'),
        (b'{"bundle_id":null,' + frame[1:], 'invalid_shape'),
    )
    for value, code in bad_frames:
        for expected in (SUBJECT, OTHER):
            error = _reject(lambda: codec.decode_public_manifest_claims(value, expected), code)
            assert error.__cause__ is None and error.__context__ is None
    for mutation, code in (
            ('missing_field', 'invalid_shape'), ('wrong_members_type', 'invalid_shape'),
            ('name', 'invalid_value'), ('order', 'invalid_value'),
            ('byte_range', 'invalid_value'), ('byte_type', 'invalid_value')):
        record = json.loads(frame)
        if mutation == 'missing_field':
            del record['members'][0]['records']
        elif mutation == 'wrong_members_type':
            record['members'] = {}
        elif mutation == 'name':
            record['members'][0]['name'] = 'manifest.json'
        elif mutation == 'order':
            record['members'][0], record['members'][1] = record['members'][1], record['members'][0]
        elif mutation == 'byte_range':
            record['members'][0]['bytes'] = 524289
        else:
            record['members'][0]['bytes'] = True
        for expected in (SUBJECT, OTHER):
            _reject(lambda: codec.decode_public_manifest_claims(_wire(record), expected), code)
    calls = []
    returned = []
    original = codec.decode_public_manifest_record
    def observed(value, expected):
        calls.append((value, expected))
        result = original(value, expected)
        returned.append(result)
        return result
    codec.decode_public_manifest_record = observed
    try:
        accepted = codec.decode_public_manifest_claims(PM_MINIMUM_BYTES, SUBJECT)
        assert len(calls) == 1 and calls[0][0] is PM_MINIMUM_BYTES and calls[0][1] is SUBJECT
        assert len(returned) == 1 and accepted is returned[0]
        _reject(lambda: codec.decode_public_manifest_claims(b'{', SUBJECT), 'invalid_encoding')
        assert len(calls) == 2 and len(returned) == 1
        _reject(lambda: codec.decode_public_manifest_claims(frame, SUBJECT), 'invalid_result')
        assert len(calls) == 3 and len(returned) == 2
    finally:
        codec.decode_public_manifest_record = original


# Literal owned result vectors; no production table or computed digest oracle.
PRM_READY_SHA256 = '71d9b664f8b4b5dd07a43998bc51a6892334623e8b627dff616e93651e5ec271'
PRM_REFUSED_BYTES = (
    b'{"http_status":403,"operation_id":"22345678-1234-4234-9234-123456789abc",'
    b'"outcome":"authorization_refused","schema_version":"1",'
    b'"service_identifier":null,"service_status":null}'
)
PRM_REFUSED_SHA256 = '7184c520cefc7a60a92e066015c5bd20f2d9774bc5c6ed7bf5e5c4fcec9cca4e'


def _prm_manifest(size=182, digest=PRM_READY_SHA256, records=1, bundle=OTHER):
    manifest = _pm_record()
    manifest['bundle_id'] = bundle
    manifest['members'][6].update(bytes=size, records=records, sha256=digest)
    manifest['total_bytes'] = size
    return manifest


def test_public_result_member_canonical_examples():
    refused = dict(_record(RELATIONS[3]), operation_id=OTHER)
    for frame, size, digest, bundle, operation, expected in (
            (READY_BYTES, 182, PRM_READY_SHA256, OTHER, SUBJECT, _record()),
            (PRM_REFUSED_BYTES, 176, PRM_REFUSED_SHA256, SUBJECT, OTHER, refused)):
        assert len(frame) == size and _wire(expected) == frame
        manifest = _prm_manifest(size, digest, bundle=bundle)
        # The other seven members deliberately have false/unverified claims.
        manifest['members'][0].update(bytes=17, records=128, sha256='f' * 64)
        manifest['total_bytes'] += 17
        before = _wire(manifest)
        first = codec.decode_public_result_member(before, frame, bundle, operation)
        second = codec.decode_public_result_member(before, frame, bundle, operation)
        assert type(first) is dict and first == second == expected and first is not second
        first['outcome'] = 'mutated'
        assert second == expected and _wire(manifest) == before and _wire(expected) == frame


def test_public_result_member_count_and_length():
    original = codec.hashlib.sha256
    codec.hashlib.sha256 = _pm_bomb
    try:
        for count, size in ((0, 182), (0, 0), (1, 0), (1, 181), (1, 183), (1, 1024)):
            manifest = _prm_manifest(size=size, records=count)
            # Coherent false counts/sizes pass the unchanged claims decoder.
            frame = _wire(manifest)
            assert codec.decode_public_manifest_claims(frame, OTHER) == manifest
            _reject(lambda: codec.decode_public_result_member(frame, READY_BYTES, OTHER, SUBJECT),
                    'invalid_result')
        for field, value in (('records', 2), ('records', True), ('bytes', 1025),
                             ('name', 'manifest.json')):
            manifest = _prm_manifest()
            manifest['members'][6][field] = value
            _reject(lambda: codec.decode_public_result_member(_wire(manifest), READY_BYTES, OTHER, SUBJECT),
                    'invalid_value')
        manifest = _prm_manifest()
        manifest['members'][5], manifest['members'][6] = manifest['members'][6], manifest['members'][5]
        _reject(lambda: codec.decode_public_result_member(_wire(manifest), READY_BYTES, OTHER, SUBJECT),
                'invalid_value')
    finally:
        codec.hashlib.sha256 = original
    assert codec.decode_public_result_member(_wire(_prm_manifest()), READY_BYTES, OTHER, SUBJECT) == _record()


def test_public_result_member_exact_digest():
    calls = []
    original = codec.hashlib.sha256
    def observed(frame):
        assert frame is READY_BYTES
        calls.append(frame)
        return original(frame)
    codec.hashlib.sha256 = observed
    try:
        # Wrong member, LF suffix, domain prefix and a different canonical result.
        for digest in ('0' * 64,
                       '8c9fbae77b33630ebabeb35074c91e6b111c1801222e215a56984f240ba05b0e',
                       '87befb488e9b5716795b69309e29fbaaba9d5c0e1e3561eaeffee6485d0665fd',
                       '6afcca1569dd45af6ae09e2409fa19a3e3ecfd4b9535fda796fa6ad0f35a8571'):
            manifest = _prm_manifest(digest=digest)
            manifest['members'][0]['sha256'] = PRM_READY_SHA256
            before = len(calls)
            _reject(lambda: codec.decode_public_result_member(_wire(manifest), READY_BYTES, OTHER, SUBJECT),
                    'invalid_result')
            assert len(calls) == before + 1
        before = len(calls)
        assert codec.decode_public_result_member(_wire(_prm_manifest()), READY_BYTES, OTHER, SUBJECT) == _record()
        assert len(calls) == before + 1
        class HostileBytes(bytes):
            __len__ = isascii = decode = _pm_bomb
        manifest_frame = _wire(_prm_manifest())
        for frame, code in (
                (None, 'invalid_shape'), (bytearray(READY_BYTES), 'invalid_shape'),
                (memoryview(READY_BYTES), 'invalid_shape'), (READY_BYTES.decode('ascii'), 'invalid_shape'),
                (HostileBytes(READY_BYTES), 'invalid_shape'), (b'', 'invalid_encoding'),
                (b'{', 'invalid_encoding'), (b'x' * 1025, 'invalid_encoding'),
                (b'\xef\xbb\xbf' + READY_BYTES, 'invalid_encoding'), (b'\xff', 'invalid_encoding'),
                (READY_BYTES + b'\n', 'invalid_encoding'), (b' ' + READY_BYTES, 'invalid_encoding'),
                (READY_BYTES.replace(b'"ready"', b'"re\\u0061dy"'), 'invalid_encoding'),
                (_wire(dict(_record(), private='RAW_SENTINEL')), 'invalid_shape'),
                (b'{"outcome":"RAW_SENTINEL",' + READY_BYTES[1:], 'invalid_shape'),
                (_wire(dict(_record(), http_status=403)), 'invalid_result')):
            error = _reject(lambda: codec.decode_public_result_member(manifest_frame, frame, OTHER, SUBJECT), code)
            assert error.__cause__ is None and error.__context__ is None
        assert len(calls) == before + 1
    finally:
        codec.hashlib.sha256 = original


def test_public_result_member_validation_precedence():
    events, returned = [], []
    manifest_decode = codec.decode_public_manifest_claims
    result_decode = codec.decode_public_result
    sha256 = codec.hashlib.sha256
    def observed_manifest(frame, expected):
        events.append(('manifest', frame, expected))
        return manifest_decode(frame, expected)
    def observed_result(frame, expected):
        events.append(('result', frame, expected))
        result = result_decode(frame, expected)
        returned.append(result)
        return result
    def observed_hash(frame):
        events.append(('hash', frame))
        return sha256(frame)
    def refused(manifest, result, bundle, operation, code, order):
        events.clear()
        error = _reject(lambda: codec.decode_public_result_member(manifest, result, bundle, operation), code)
        assert [e[0] for e in events] == order
        assert error.__cause__ is None and error.__context__ is None
    codec.decode_public_manifest_claims = observed_manifest
    codec.decode_public_result = observed_result
    codec.hashlib.sha256 = observed_hash
    try:
        frame = _wire(_prm_manifest())
        class HostileString(str):
            __len__ = _pm_bomb
        for value, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                            (HostileString(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                            (SUBJECT.upper(), 'invalid_value')):
            refused(b'{', b'{', value, SUBJECT, code, [])
            refused(b'{', b'{', OTHER, value, code, [])
        refused(b'{', b'{', None, '', 'invalid_shape', [])
        refused(b'{', b'{', '', None, 'invalid_value', [])
        for bad, code in ((None, 'invalid_shape'), (b'{', 'invalid_encoding'),
                          (frame + b'\n', 'invalid_encoding'),
                          (_wire(dict(_prm_manifest(), total_bytes=0)), 'invalid_result'),
                          (_wire(dict(_prm_manifest(), context_sha256='b' * 64)), 'invalid_result')):
            refused(bad, b'{', OTHER, SUBJECT, code, ['manifest'])
        refused(frame, b'{', SUBJECT, SUBJECT, 'wrong_subject', ['manifest'])
        broken = _wire(_prm_manifest(size=0, digest='0' * 64, records=0))
        refused(broken, b'{', OTHER, SUBJECT, 'invalid_encoding', ['manifest', 'result'])
        refused(broken, READY_BYTES, OTHER, OTHER, 'wrong_subject', ['manifest', 'result'])
        refused(broken, READY_BYTES, OTHER, SUBJECT, 'invalid_result', ['manifest', 'result'])
        refused(_wire(_prm_manifest(size=181)), READY_BYTES, OTHER, SUBJECT,
                'invalid_result', ['manifest', 'result'])
        refused(_wire(_prm_manifest(digest='0' * 64)), READY_BYTES, OTHER, SUBJECT,
                'invalid_result', ['manifest', 'result', 'hash'])
        events.clear()
        result = codec.decode_public_result_member(frame, READY_BYTES, OTHER, SUBJECT)
        assert [e[0] for e in events] == ['manifest', 'result', 'hash']
        assert events[0][1] is frame and events[0][2] is OTHER
        assert events[1][1] is events[2][1] is READY_BYTES and events[1][2] is SUBJECT
        assert result is returned[-1] and result == _record()
    finally:
        codec.decode_public_manifest_claims = manifest_decode
        codec.decode_public_result = result_decode
        codec.hashlib.sha256 = sha256


def test_progress_jsonl_canonical_examples():
    assert codec.decode_progress_jsonl(PROG_CANONICAL_BYTES + b'\n', (_progress_args(),)) == [_progress()]
    empty = codec.decode_progress_jsonl(b'', ())
    assert empty == [] and empty is not codec.decode_progress_jsonl(b'', ())
    expected = ((CUST_OWNER, SUBJECT, CUST_GRAPH, CUST_RECEIPT),
                (CUST_OWNER, SUBJECT, OTHER, SUBJECT),
                (OTHER, CUST_OWNER, SUBJECT, OTHER))
    records = [dict(_progress(role), owner_id=owner, operation_id=operation,
                    graph_id=graph, record_id=record)
               for role, (owner, operation, graph, record) in
               zip(('connector', 'operation_worker', 'owned_service'), expected)]
    frame = b''.join(_wire(r) + b'\n' for r in records)
    first = codec.decode_progress_jsonl(frame, expected)
    second = codec.decode_progress_jsonl(frame, expected)
    assert type(first) is list and first == second == records and first is not second
    assert all(type(a) is dict and a is not b for a, b in zip(first, second))
    first[0]['stage'] = 'changed'
    first.pop()
    assert second == records and frame == b''.join(_wire(r) + b'\n' for r in records)
    # Repeated IDs/sequence16 are deliberately not a valid producer history.
    # 64 is only the structural ceiling, not the three-producer48 limit.
    maximum = _progress_maximum('operation_worker')
    frame = (_wire(maximum) + b'\n') * 64
    assert len(frame) == 59136  # 64 * (923 canonical bytes + one LF).
    result = codec.decode_progress_jsonl(frame, (_progress_args(),) * 64)
    assert len(result) == 64 and all(r == maximum for r in result)
    assert result[0] is not result[-1]


def test_progress_jsonl_expected_subjects():
    class HostileTuple(tuple):
        __len__ = __iter__ = __getitem__ = _pm_bomb
    class HostileString(str):
        __len__ = _pm_bomb
    original = codec.decode_progress_record
    codec.decode_progress_record = _pm_bomb
    try:
        for expected in (None, True, {}, [], iter(()), HostileTuple(())):
            _reject(lambda: codec.decode_progress_jsonl(b'{', expected), 'invalid_shape')
        _reject(lambda: codec.decode_progress_jsonl(b'{', ((),) * 65), 'invalid_value')
        for row in (None, [], {}, (), (SUBJECT,), (SUBJECT,) * 3, (SUBJECT,) * 5,
                    HostileTuple(_progress_args())):
            _reject(lambda: codec.decode_progress_jsonl(b'{', (row,)), 'invalid_shape')
        for index in range(4):
            for value, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                                (HostileString(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                                (SUBJECT.upper(), 'invalid_value')):
                row = list(_progress_args())
                row[index] = value
                _reject(lambda: codec.decode_progress_jsonl(b'{', (_progress_args(), tuple(row))), code)
        for row, code in (((None, '', SUBJECT, SUBJECT), 'invalid_shape'),
                           (('', None, SUBJECT, SUBJECT), 'invalid_value')):
            _reject(lambda: codec.decode_progress_jsonl(None, (row,)), code)
        _reject(lambda: codec.decode_progress_jsonl(None, (('',) * 4, (None,) * 4)), 'invalid_value')
        for frame, expected in ((b'', (_progress_args(),)),
                                (PROG_CANONICAL_BYTES + b'\n', ()),
                                (PROG_CANONICAL_BYTES + b'\n', (_progress_args(),) * 2)):
            _reject(lambda: codec.decode_progress_jsonl(frame, expected), 'invalid_result')
    finally:
        codec.decode_progress_record = original
    for index in range(4):
        row = list(_progress_args())
        row[index] = OTHER
        _reject(lambda: codec.decode_progress_jsonl(PROG_CANONICAL_BYTES + b'\n', (tuple(row),)),
                'wrong_subject')


def test_progress_jsonl_framing_and_bounds():
    calls = []
    original = codec.decode_progress_record
    def observed(frame, *expected):
        calls.append(frame)
        return original(frame, *expected)
    codec.decode_progress_record = observed
    try:
        class HostileBytes(bytes):
            __len__ = isascii = endswith = count = _pm_bomb
        for frame in (None, '', bytearray(PROG_CANONICAL_BYTES), memoryview(PROG_CANONICAL_BYTES),
                      HostileBytes(PROG_CANONICAL_BYTES)):
            _reject(lambda: codec.decode_progress_jsonl(frame, (_progress_args(),)), 'invalid_shape')
            assert not calls
        for frame in (PROG_CANONICAL_BYTES, PROG_CANONICAL_BYTES + b'\r\n',
                      b'\r' + PROG_CANONICAL_BYTES + b'\n', b'\xef\xbb\xbf' + PROG_CANONICAL_BYTES + b'\n',
                      b'\xff\n', b'\n', b'\n' + PROG_CANONICAL_BYTES + b'\n',
                      PROG_CANONICAL_BYTES + b'\n\n', b'x' * 65536 + b'\n', b'{}\n' * 65,
                      b'x' * 3073 + b'\n', PROG_CANONICAL_BYTES + b'\n' + b'x' * 3073 + b'\n'):
            _reject(lambda: codec.decode_progress_jsonl(frame, (_progress_args(),)), 'invalid_encoding')
            assert not calls
        # Exact bounds reach typed decoding; these are malformed, not valid
        # 3072-byte objects or valid 65536-byte typed progress files.
        for frame, expected in ((b'x' * 3072 + b'\n', (_progress_args(),)),
                                ((b'x' * 1023 + b'\n') * 64, (_progress_args(),) * 64)):
            calls.clear()
            _reject(lambda: codec.decode_progress_jsonl(frame, expected), 'invalid_encoding')
            assert len(calls) == 1
        for frame, code in ((b' ' + PROG_CANONICAL_BYTES + b'\n', 'invalid_encoding'),
                            (PROG_CANONICAL_BYTES + b' \n', 'invalid_encoding'),
                            (PROG_CANONICAL_BYTES + b'\v\n', 'invalid_encoding'),
                            (PROG_CANONICAL_BYTES.replace(b'"prepared"', b'"pre\\npared"') + b'\n', 'invalid_value')):
            calls.clear()
            _reject(lambda: codec.decode_progress_jsonl(frame, (_progress_args(),)), code)
            assert len(calls) == 1
        calls.clear()
        physical_lf = PROG_CANONICAL_BYTES.replace(b'"prepared"', b'"pre\npared"') + b'\n'
        _reject(lambda: codec.decode_progress_jsonl(physical_lf, (_progress_args(),)), 'invalid_result')
        assert not calls  # The physical LF is a second record delimiter.
    finally:
        codec.decode_progress_record = original


def test_progress_jsonl_delegation_and_precedence():
    calls, returned = [], []
    original = codec.decode_progress_record
    sha256 = codec.hashlib.sha256
    def observed(frame, *expected):
        calls.append((frame, expected))
        record = original(frame, *expected)
        returned.append(record)
        return record
    codec.decode_progress_record = observed
    codec.hashlib.sha256 = _pm_bomb
    try:
        first = PROG_CANONICAL_BYTES
        second = _wire(dict(_progress(), sample_sequence=2, record_id=OTHER))
        expected = (_progress_args(), (CUST_OWNER, SUBJECT, CUST_GRAPH, OTHER))
        result = codec.decode_progress_jsonl(first + b'\n' + second + b'\n', expected)
        assert calls == [(first, expected[0]), (second, expected[1])]
        assert result == returned and result is not returned
        assert all(a is b for a, b in zip(result, returned))
        calls.clear()
        # Intrinsic parsing does not establish increasing sample chronology.
        reversed_result = codec.decode_progress_jsonl(second + b'\n' + first + b'\n', tuple(reversed(expected)))
        assert [r['sample_sequence'] for r in reversed_result] == [2, 1]
        for frame, plan, code, count in (
                (b'{', (('',) * 4,), 'invalid_value', 0),
                (first + b'\n\n', (), 'invalid_encoding', 0),
                (first + b'\n', (), 'invalid_result', 0),
                (first + b'\n' + b' ' + second + b'\n', expected, 'invalid_encoding', 2),
                (first + b'\n' + second + b'\n' + first + b'\n',
                 (expected[0], expected[0], expected[0]), 'wrong_subject', 2),
                (_wire(dict(_progress(), private='RAW_SENTINEL')) + b'\n' + first + b'\n',
                 (expected[0], expected[0]), 'invalid_shape', 1),
                (_wire(dict(_progress(), perspective='server_local')) + b'\n',
                 (expected[0],), 'invalid_result', 1)):
            calls.clear()
            error = _reject(lambda: codec.decode_progress_jsonl(frame, plan), code)
            assert len(calls) == count
            assert error.__cause__ is None and error.__context__ is None
        assert codec.decode_progress_jsonl(b'', ()) == []
    finally:
        codec.decode_progress_record = original
        codec.hashlib.sha256 = sha256


def _producer_frame(records):
    return b''.join(_wire(record) + b'\n' for record in records)


def test_progress_producer_claims_canonical_examples():
    assert codec.decode_progress_producer_claims(PROG_CANONICAL_BYTES + b'\n', (_progress_args(),)) == [_progress()]
    empty = codec.decode_progress_producer_claims(b'', ())
    assert empty == [] and empty is not codec.decode_progress_producer_claims(b'', ())
    for role in ('connector', 'operation_worker', 'owned_service'):
        # Gaps/start>1, stage/time order and repeated IDs remain unchecked.
        # Matching runtime claims do not establish their provenance.
        records = [dict(_progress(role), sample_sequence=2, stage='closed',
                        observed_monotonic_ns=100, runtime_lock_sha256='b' * 64),
                   dict(_progress(role), sample_sequence=16, stage='prepared',
                        observed_monotonic_ns=1, runtime_lock_sha256='b' * 64)]
        frame = _producer_frame(records)
        first = codec.decode_progress_producer_claims(frame, (_progress_args(),) * 2)
        second = codec.decode_progress_producer_claims(frame, (_progress_args(),) * 2)
        assert first == second == records and first is not second
        assert all(type(a) is dict and a is not b for a, b in zip(first, second))
        assert all(r['credential_reads'] is None for r in first)
        first[0]['stage'] = 'changed'
        first.pop()
        assert second == records and _producer_frame(records) == frame
    records = [dict(_progress(), sample_sequence=i) for i in range(1, 17)]
    assert codec.decode_progress_producer_claims(_producer_frame(records), (_progress_args(),) * 16) == records


def test_progress_producer_claims_identity_and_count():
    # Each mutation is intrinsically valid, including the independently supplied
    # expected owner/op/graph IDs; only the cross-record agreement is false.
    for field, value, expected_index in (
            ('owner_id', OTHER, 0), ('operation_id', OTHER, 1), ('graph_id', OTHER, 2),
            ('issuer_instance_id', OTHER, None), ('session_id', SUBJECT, None),
            ('clock_epoch_id', SUBJECT, None), ('runtime_lock_sha256', 'b' * 64, None)):
        records = [_progress(), dict(_progress(), sample_sequence=2, **{field: value})]
        expected = list(_progress_args())
        if expected_index is not None:
            expected[expected_index] = value
        plan = (_progress_args(), tuple(expected))
        frame = _producer_frame(records)
        assert codec.decode_progress_jsonl(frame, plan) == records
        _reject(lambda: codec.decode_progress_producer_claims(frame, plan), 'invalid_result')
    # Role and perspective cannot vary independently in a valid record.
    for role in ('connector', 'owned_service'):
        records = [_progress(), dict(_progress(role), sample_sequence=2)]
        frame = _producer_frame(records)
        assert codec.decode_progress_jsonl(frame, (_progress_args(),) * 2) == records
        _reject(lambda: codec.decode_progress_producer_claims(frame, (_progress_args(),) * 2), 'invalid_result')
    records = [dict(_progress(), sample_sequence=(i % 16) + 1) for i in range(17)]
    frame = _producer_frame(records)
    assert len(codec.decode_progress_jsonl(frame, (_progress_args(),) * 17)) == 17
    _reject(lambda: codec.decode_progress_producer_claims(frame, (_progress_args(),) * 17), 'invalid_result')


def test_progress_producer_claims_sequence_and_counters():
    for sequences in ((1, 1), (2, 1), (1, 3, 2), (16, 16)):
        records = [dict(_progress(), sample_sequence=n) for n in sequences]
        _reject(lambda: codec.decode_progress_producer_claims(_producer_frame(records),
                                                              (_progress_args(),) * len(records)), 'invalid_result')
    # Independent existing fixture field sets cover all nine counters, across
    # their permitted perspectives; no production counter table is an oracle.
    covered = set()
    for role, fields in PROG_KNOWN.items():
        for field in fields:
            covered.add(field)
            for values, accepted in (((None, 0), True), ((0, 1, 1), True),
                                     ((0, None, 1), True), ((1, None, 1), True),
                                     ((None, None), True), ((0, None, 0), True),
                                     ((1, 0), False), ((1, None, 0), False),
                                     ((1, None, None, 0), False)):
                records = [dict(_progress(role), sample_sequence=i + 1, **{field: value})
                           for i, value in enumerate(values)]
                frame = _producer_frame(records)
                plan = (_progress_args(),) * len(records)
                if accepted:
                    decoded = codec.decode_progress_producer_claims(frame, plan)
                    assert decoded == records and tuple(r[field] for r in decoded) == values
                else:
                    _reject(lambda: codec.decode_progress_producer_claims(frame, plan), 'invalid_result')
                assert _producer_frame(records) == frame
    assert len(covered) == 9


def test_progress_producer_claims_delegation_and_precedence():
    calls, returned = [], []
    original = codec.decode_progress_jsonl
    sha256 = codec.hashlib.sha256
    def observed(frame, expected):
        calls.append((frame, expected))
        result = original(frame, expected)
        returned.append(result)
        return result
    codec.decode_progress_jsonl = observed
    codec.hashlib.sha256 = _pm_bomb
    try:
        frame, plan = PROG_CANONICAL_BYTES + b'\n', (_progress_args(),)
        result = codec.decode_progress_producer_claims(frame, plan)
        assert len(calls) == 1 and calls[0][0] is frame and calls[0][1] is plan
        assert result is returned[-1] and result[0] is returned[-1][0]
        assert codec.decode_progress_producer_claims(b'', ()) is returned[-1]
        early_inconsistent = [_progress(), dict(_progress(), sample_sequence=1)]
        for bad, expected, code in (
                (b'{', [], 'invalid_shape'), (b'{', (('',) * 4,), 'invalid_value'),
                (None, plan, 'invalid_shape'), (PROG_CANONICAL_BYTES, plan, 'invalid_encoding'),
                (frame, (), 'invalid_result'), (frame, ((OTHER, SUBJECT, CUST_GRAPH, CUST_RECEIPT),), 'wrong_subject'),
                (_producer_frame(early_inconsistent) + b'{}\n', plan * 3, 'invalid_shape'),
                (_producer_frame(early_inconsistent + [dict(_progress(), sample_sequence=0)]), plan * 3, 'invalid_value'),
                (_producer_frame(early_inconsistent + [dict(_progress(), record_id=OTHER)]), plan * 3, 'wrong_subject'),
                (_producer_frame(early_inconsistent), plan * 2, 'invalid_result')):
            before = len(calls)
            error = _reject(lambda: codec.decode_progress_producer_claims(bad, expected), code)
            assert len(calls) == before + 1
            assert error.__cause__ is None and error.__context__ is None
    finally:
        codec.decode_progress_jsonl = original
        codec.hashlib.sha256 = sha256


def test_public_bindings_jsonl_canonical_examples():
    assert codec.decode_public_bindings_jsonl(PUBB_CANONICAL_BYTES + b'\n', (_public_binding_args(),)) == [_public_binding()]
    empty = codec.decode_public_bindings_jsonl(b'', ())
    assert empty == [] and empty is not codec.decode_public_bindings_jsonl(b'', ())
    expected = tuple((SUBJECT if i % 2 else OTHER, PUBB_IDS[i]) for i in range(5))
    records = [dict(_public_binding(), kind=kind, subject_id=subject, record_id=record)
               for kind, (subject, record) in zip(PUBB_KINDS, expected)]
    frame = b''.join(_wire(record) + b'\n' for record in records)
    first = codec.decode_public_bindings_jsonl(frame, expected)
    second = codec.decode_public_bindings_jsonl(frame, expected)
    assert type(first) is list and first == second == records and first is not second
    assert all(type(a) is dict and a is not b and type(a['related_ids']) is list
               and a['related_ids'] is not b['related_ids'] for a, b in zip(first, second))
    first[0]['related_ids'].clear()
    first[0]['kind'] = 'changed'
    first.pop()
    assert second == records and frame == b''.join(_wire(record) + b'\n' for record in records)
    # Repeated records and unproved public digest claims remain grammatical.
    maximum = dict(_public_binding(), kind='source_manifest', related_ids=list(PUBB_IDS))
    assert len(_wire(maximum)) == 707
    frame = (_wire(maximum) + b'\n') * 64
    assert len(frame) == 45312
    result = codec.decode_public_bindings_jsonl(frame, (_public_binding_args(),) * 64)
    assert len(result) == 64 and all(record == maximum for record in result)
    assert result[0] is not result[-1] and result[0]['related_ids'] is not result[-1]['related_ids']


def test_public_bindings_jsonl_expected_subjects():
    class HostileTuple(tuple):
        __len__ = __iter__ = __getitem__ = _pm_bomb
    class HostileString(str):
        __len__ = _pm_bomb
    original = codec.decode_public_binding_record
    codec.decode_public_binding_record = _pm_bomb
    try:
        for expected in (None, True, {}, [], iter(()), HostileTuple(())):
            _reject(lambda: codec.decode_public_bindings_jsonl(b'{', expected), 'invalid_shape')
        _reject(lambda: codec.decode_public_bindings_jsonl(b'{', (HostileTuple(()),) * 65), 'invalid_value')
        for row in (None, [], {}, (), (SUBJECT,), (SUBJECT,) * 3, HostileTuple(_public_binding_args())):
            _reject(lambda: codec.decode_public_bindings_jsonl(b'{', (row,)), 'invalid_shape')
        for index in range(2):
            for value, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                                (HostileString(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                                ('not-a-uuid', 'invalid_value'), (SUBJECT.upper(), 'invalid_value')):
                row = list(_public_binding_args())
                row[index] = value
                _reject(lambda: codec.decode_public_bindings_jsonl(None, (_public_binding_args(), tuple(row))), code)
        for row, code in (((None, ''), 'invalid_shape'), (('', None), 'invalid_value')):
            _reject(lambda: codec.decode_public_bindings_jsonl(None, (row,)), code)
        _reject(lambda: codec.decode_public_bindings_jsonl(None, (('', OTHER), (None, OTHER))), 'invalid_value')
        for frame, expected in ((b'', (_public_binding_args(),)),
                                (PUBB_CANONICAL_BYTES + b'\n', ()),
                                (PUBB_CANONICAL_BYTES + b'\n', (_public_binding_args(),) * 2)):
            _reject(lambda: codec.decode_public_bindings_jsonl(frame, expected), 'invalid_result')
    finally:
        codec.decode_public_binding_record = original
    for row in ((OTHER, OTHER), (SUBJECT, SUBJECT)):
        _reject(lambda: codec.decode_public_bindings_jsonl(PUBB_CANONICAL_BYTES + b'\n', (row,)), 'wrong_subject')


def test_public_bindings_jsonl_framing_and_bounds():
    calls = []
    original = codec.decode_public_binding_record
    def observed(frame, *expected):
        calls.append(frame)
        return original(frame, *expected)
    codec.decode_public_binding_record = observed
    try:
        class HostileBytes(bytes):
            __len__ = isascii = endswith = count = _pm_bomb
        for frame in (None, '', bytearray(PUBB_CANONICAL_BYTES), memoryview(PUBB_CANONICAL_BYTES),
                      HostileBytes(PUBB_CANONICAL_BYTES)):
            _reject(lambda: codec.decode_public_bindings_jsonl(frame, (_public_binding_args(),)), 'invalid_shape')
            assert not calls
        for frame in (PUBB_CANONICAL_BYTES, PUBB_CANONICAL_BYTES + b'\r\n',
                      b'\r' + PUBB_CANONICAL_BYTES + b'\n', b'\xef\xbb\xbf' + PUBB_CANONICAL_BYTES + b'\n',
                      b'\xff\n', b'\n', b'\n' + PUBB_CANONICAL_BYTES + b'\n',
                      PUBB_CANONICAL_BYTES + b'\n\n', b'x' * 131072 + b'\n', b'{}\n' * 65,
                      b'x' * 3073 + b'\n', PUBB_CANONICAL_BYTES + b'\n' + b'x' * 3073 + b'\n'):
            _reject(lambda: codec.decode_public_bindings_jsonl(frame, (_public_binding_args(),)), 'invalid_encoding')
            assert not calls
        # Exact ceilings reach typed decoding; these are explicitly malformed
        # bytes, not valid canonical3072-byte objects or131072-byte files.
        for frame, expected in ((b'x' * 3072 + b'\n', (_public_binding_args(),)),
                                ((b'x' * 2047 + b'\n') * 64, (_public_binding_args(),) * 64)):
            calls.clear()
            _reject(lambda: codec.decode_public_bindings_jsonl(frame, expected), 'invalid_encoding')
            assert len(calls) == 1
        for frame, code in ((b' ' + PUBB_CANONICAL_BYTES + b'\n', 'invalid_encoding'),
                            (PUBB_CANONICAL_BYTES + b' \n', 'invalid_encoding'),
                            (PUBB_CANONICAL_BYTES + b'\v\n', 'invalid_encoding'),
                            (PUBB_CANONICAL_BYTES.replace(b'"runtime"', b'"run\\ntime"') + b'\n', 'invalid_value')):
            calls.clear()
            _reject(lambda: codec.decode_public_bindings_jsonl(frame, (_public_binding_args(),)), code)
            assert len(calls) == 1
        calls.clear()
        physical_lf = PUBB_CANONICAL_BYTES.replace(b'"runtime"', b'"run\ntime"') + b'\n'
        _reject(lambda: codec.decode_public_bindings_jsonl(physical_lf, (_public_binding_args(),)), 'invalid_result')
        assert not calls
    finally:
        codec.decode_public_binding_record = original


def test_public_bindings_jsonl_delegation_and_precedence():
    calls, returned = [], []
    original = codec.decode_public_binding_record
    sha256 = codec.hashlib.sha256
    def observed(frame, *expected):
        calls.append((frame, expected))
        record = original(frame, *expected)
        returned.append(record)
        return record
    codec.decode_public_binding_record = observed
    codec.hashlib.sha256 = _pm_bomb
    try:
        first = PUBB_CANONICAL_BYTES
        second = _wire(dict(_public_binding(), kind='graph', record_id=SUBJECT))
        expected = (_public_binding_args(), (SUBJECT, SUBJECT))
        result = codec.decode_public_bindings_jsonl(first + b'\n' + second + b'\n', expected)
        assert calls == [(first, expected[0]), (second, expected[1])]
        assert result == returned and result is not returned
        assert all(a is b and a['related_ids'] is b['related_ids'] for a, b in zip(result, returned))
        calls.clear()
        reversed_result = codec.decode_public_bindings_jsonl(second + b'\n' + first + b'\n', tuple(reversed(expected)))
        assert [record['kind'] for record in reversed_result] == ['graph', 'runtime']
        for frame, plan, code, count in (
                (b'{', (('', OTHER),), 'invalid_value', 0),
                (first + b'\n\n', (), 'invalid_encoding', 0),
                (b'{}\n', (), 'invalid_result', 0),
                (first + b'\n' + b' ' + second + b'\n', expected, 'invalid_encoding', 2),
                (first + b'\n' + second + b'\n' + first + b'\n',
                 (expected[0], expected[0], expected[0]), 'wrong_subject', 2),
                (_wire(dict(_public_binding(), private='RAW_SENTINEL')) + b'\n' + first + b'\n',
                 (expected[0], expected[0]), 'invalid_shape', 1),
                (_wire(dict(_public_binding(), related_ids=[SUBJECT, SUBJECT])) + b'\n',
                 (expected[0],), 'invalid_value', 1),
                (_wire(dict(_public_binding(), related_ids=None)) + b'\n', (expected[0],), 'invalid_shape', 1),
                (_wire(dict(_public_binding(), related_ids=[None])) + b'\n', (expected[0],), 'invalid_value', 1)):
            calls.clear()
            error = _reject(lambda: codec.decode_public_bindings_jsonl(frame, plan), code)
            assert len(calls) == count
            assert error.__cause__ is None and error.__context__ is None and 'RAW_SENTINEL' not in str(error)
        assert codec.decode_public_bindings_jsonl(b'', ()) == []
    finally:
        codec.decode_public_binding_record = original
        codec.hashlib.sha256 = sha256


def test_public_observations_jsonl_canonical_examples():
    single = _wire(_observation())
    assert len(single) <= 3072
    assert codec.decode_public_observations_jsonl(single + b'\n', (_observation_args(),)) == [_observation()]
    empty = codec.decode_public_observations_jsonl(b'', ())
    assert empty == [] and empty is not codec.decode_public_observations_jsonl(b'', ())
    kinds = ('action_prepared', 'approval_recorded', 'graph_closed', 'pre_write_reached',
             'result_released', 'tls_verified', 'graph_closed')
    expected, records = [], []
    for i, kind in enumerate(kinds):
        owner = i == 6
        row = _observation_args(kind, owner)
        expected.append((PUBB_IDS[i], row[1], row[2], PUBB_IDS[i + 1]))
        records.append(dict(_observation(kind, owner), engagement_id=PUBB_IDS[i],
                            reference_id=PUBB_IDS[i + 1], observed_monotonic_ns=100 - i))
    expected = tuple(expected)
    assert all(len(_wire(record)) <= 3072 for record in records)
    assert all(record['observer_owner_id'] != record['subject_owner_id'] for record in records)
    frame = b''.join(_wire(record) + b'\n' for record in records)
    first = codec.decode_public_observations_jsonl(frame, expected)
    second = codec.decode_public_observations_jsonl(frame, expected)
    assert type(first) is list and first == second == records and first is not second
    assert all(type(a) is dict and a is not b and type(a['payload']) is dict
               and a['payload'] is not b['payload'] for a, b in zip(first, second))
    assert first[4]['payload']['result'] is not second[4]['payload']['result']
    first[4]['payload']['result']['outcome'] = 'changed'
    first[0]['payload'].clear()
    first.pop()
    assert second == records and frame == b''.join(_wire(record) + b'\n' for record in records)
    # Repeated references and mixed grammatical subjects establish no history.
    result = codec.decode_public_observations_jsonl((single + b'\n') * 32, (_observation_args(),) * 32)
    assert len(result) == 32 and all(record == _observation() for record in result)
    assert result[0] is not result[-1] and result[0]['payload'] is not result[-1]['payload']


def test_public_observations_jsonl_expected_subjects():
    class HostileTuple(tuple):
        __len__ = __iter__ = __getitem__ = _pm_bomb
    class HostileString(str):
        __len__ = _pm_bomb
    original = codec.decode_observation_record
    codec.decode_observation_record = _pm_bomb
    single = _wire(_observation()) + b'\n'
    try:
        for expected in (None, True, {}, [], iter(()), HostileTuple(())):
            _reject(lambda: codec.decode_public_observations_jsonl(b'{', expected), 'invalid_shape')
        _reject(lambda: codec.decode_public_observations_jsonl(b'{', (HostileTuple(()),) * 33), 'invalid_value')
        for row in (None, [], {}, (), (SUBJECT,), (SUBJECT,) * 3, (SUBJECT,) * 5,
                    HostileTuple(_observation_args())):
            _reject(lambda: codec.decode_public_observations_jsonl(b'{', (row,)), 'invalid_shape')
        for index in range(4):
            cases = [(True, 'invalid_shape'), (HostileString(SUBJECT), 'invalid_shape'),
                     ('', 'invalid_value'), ('not-a-uuid', 'invalid_value'), (SUBJECT.upper(), 'invalid_value')]
            if index in (0, 3):
                cases.append((None, 'invalid_shape'))
            for value, code in cases:
                row = list(_observation_args())
                row[index] = value
                _reject(lambda: codec.decode_public_observations_jsonl(None, (_observation_args(), tuple(row))), code)
        # Engagement, reference, nullability, then non-null operation and lease.
        for row, code in (
                ((None, '', None, ''), 'invalid_shape'),
                (('', None, OBS_LEASE, None), 'invalid_value'),
                ((OBS_ENGAGEMENT, '', None, None), 'invalid_shape'),
                ((OBS_ENGAGEMENT, None, True, ''), 'invalid_value'),
                ((OBS_ENGAGEMENT, None, '', OBS_REFERENCE), 'invalid_shape'),
                ((OBS_ENGAGEMENT, '', True, OBS_REFERENCE), 'invalid_value'),
                ((OBS_ENGAGEMENT, True, '', OBS_REFERENCE), 'invalid_shape')):
            _reject(lambda: codec.decode_public_observations_jsonl(None, (row,)), code)
        for row in ((OBS_ENGAGEMENT, SUBJECT, None, OBS_REFERENCE),
                    (OBS_ENGAGEMENT, None, None, OBS_REFERENCE)):
            _reject(lambda: codec.decode_public_observations_jsonl(b'', (row,)), 'invalid_result')
        for frame, expected in ((b'', (_observation_args(),)), (single, ()),
                                (single, (_observation_args(),) * 2)):
            _reject(lambda: codec.decode_public_observations_jsonl(frame, expected), 'invalid_result')
    finally:
        codec.decode_observation_record = original
    for index in range(4):
        row = list(_observation_args())
        row[index] = OTHER
        _reject(lambda: codec.decode_public_observations_jsonl(single, (tuple(row),)), 'wrong_subject')
    _reject(lambda: codec.decode_public_observations_jsonl(single, ((OBS_ENGAGEMENT, None, None, OBS_REFERENCE),)),
            'wrong_subject')


def test_public_observations_jsonl_framing_and_bounds():
    calls = []
    original = codec.decode_observation_record
    def observed(frame, *expected):
        calls.append(frame)
        return original(frame, *expected)
    codec.decode_observation_record = observed
    single = _wire(_observation())
    try:
        class HostileBytes(bytes):
            __len__ = isascii = endswith = count = _pm_bomb
        for frame in (None, '', bytearray(single), memoryview(single), HostileBytes(single)):
            _reject(lambda: codec.decode_public_observations_jsonl(frame, (_observation_args(),)), 'invalid_shape')
            assert not calls
        for frame in (single, single + b'\r\n', b'\r' + single + b'\n',
                      b'\xef\xbb\xbf' + single + b'\n', b'\xff\n', b'\n', b'\n' + single + b'\n',
                      single + b'\n\n', b'x' * 131072 + b'\n', b'{}\n' * 33,
                      b'x' * 3073 + b'\n', single + b'\n' + b'x' * 3073 + b'\n'):
            _reject(lambda: codec.decode_public_observations_jsonl(frame, (_observation_args(),)), 'invalid_encoding')
            assert not calls
        # Exact member bytes cannot meet both public line/count limits.
        full_member = (b'x' * 4095 + b'\n') * 32
        assert len(full_member) == 131072
        _reject(lambda: codec.decode_public_observations_jsonl(full_member, (_observation_args(),) * 32),
                'invalid_encoding')
        assert not calls
        # Explicitly malformed bytes, not valid canonical records or witnesses.
        structural_maximum = (b'x' * 3072 + b'\n') * 32
        assert len(structural_maximum) == 98336
        for frame, expected in ((b'x' * 3072 + b'\n', (_observation_args(),)),
                                (structural_maximum, (_observation_args(),) * 32)):
            calls.clear()
            _reject(lambda: codec.decode_public_observations_jsonl(frame, expected), 'invalid_encoding')
            assert len(calls) == 1
        for frame, code in ((b' ' + single + b'\n', 'invalid_encoding'),
                            (single + b' \n', 'invalid_encoding'), (single + b'\v\n', 'invalid_encoding'),
                            (single.replace(b'"tls_verified"', b'"tls_\\nverified"') + b'\n', 'invalid_value')):
            calls.clear()
            _reject(lambda: codec.decode_public_observations_jsonl(frame, (_observation_args(),)), code)
            assert len(calls) == 1
        calls.clear()
        literal_lf = single.replace(b'"tls_verified"', b'"tls_\nverified"') + b'\n'
        _reject(lambda: codec.decode_public_observations_jsonl(literal_lf, (_observation_args(),)), 'invalid_result')
        assert not calls
    finally:
        codec.decode_observation_record = original


def test_public_observations_jsonl_delegation_and_precedence():
    calls, returned = [], []
    original = codec.decode_observation_record
    sha256 = codec.hashlib.sha256
    def observed(frame, *expected):
        calls.append((frame, expected))
        record = original(frame, *expected)
        returned.append(record)
        return record
    codec.decode_observation_record = observed
    codec.hashlib.sha256 = _pm_bomb
    try:
        first = _wire(_observation())
        second = _wire(dict(_observation('result_released'), reference_id=OTHER))
        expected = (_observation_args(), (OBS_ENGAGEMENT, SUBJECT, OBS_LEASE, OTHER))
        result = codec.decode_public_observations_jsonl(first + b'\n' + second + b'\n', expected)
        assert calls == [(first, expected[0]), (second, expected[1])]
        assert result == returned and result is not returned
        assert all(a is b and a['payload'] is b['payload'] for a, b in zip(result, returned))
        assert result[1]['payload']['result'] is returned[1]['payload']['result']
        calls.clear()
        reversed_result = codec.decode_public_observations_jsonl(second + b'\n' + first + b'\n', tuple(reversed(expected)))
        assert [record['kind'] for record in reversed_result] == ['result_released', 'tls_verified']
        approval = _observation('approval_recorded')
        approval['payload']['reviewed_action_sha256'] = 'b' * 64
        nested = _observation('result_released')
        nested['payload']['result']['operation_id'] = OTHER
        closure = _observation('graph_closed')
        closure['payload']['descriptors_closed'] = False
        for frame, plan, code, count in (
                (b'{', (('', SUBJECT, OBS_LEASE, OBS_REFERENCE),), 'invalid_value', 0),
                (first + b'\n\n', (), 'invalid_encoding', 0), (b'{}\n', (), 'invalid_result', 0),
                (first + b'\n' + b' ' + second + b'\n', expected, 'invalid_encoding', 2),
                (first + b'\n' + second + b'\n' + first + b'\n', (expected[0],) * 3, 'wrong_subject', 2),
                (_wire(dict(_observation(), private='RAW_SENTINEL')) + b'\n' + first + b'\n',
                 (expected[0],) * 2, 'invalid_shape', 1),
                (_wire(dict(_observation(), issuer_role='broker')) + b'\n', (expected[0],), 'invalid_result', 1),
                (_wire(dict(_observation(), lease_id=None)) + b'\n',
                 ((OBS_ENGAGEMENT, SUBJECT, None, OBS_REFERENCE),), 'invalid_result', 1),
                (_wire(approval) + b'\n', (_observation_args('approval_recorded'),), 'invalid_result', 1),
                (_wire(nested) + b'\n', (expected[0],), 'invalid_result', 1),
                (_wire(closure) + b'\n', (expected[0],), 'invalid_value', 1)):
            calls.clear()
            error = _reject(lambda: codec.decode_public_observations_jsonl(frame, plan), code)
            assert len(calls) == count
            assert error.__cause__ is None and error.__context__ is None and 'RAW_SENTINEL' not in str(error)
        assert codec.decode_public_observations_jsonl(b'', ()) == []
    finally:
        codec.decode_observation_record = original
        codec.hashlib.sha256 = sha256


def test_public_transactions_jsonl_canonical_examples():
    lookup = ('lookup_observed', *_lookup_observed_args())
    witness = ('transaction_witness', *_txnw_args())
    golden = LOOKO_GOLDEN_CASES[0][2]
    assert codec.decode_public_transactions_jsonl(golden + b'\n', (lookup,)) == [_lookup_observed('closed', False)]
    empty = codec.decode_public_transactions_jsonl(b'', ())
    assert empty == [] and empty is not codec.decode_public_transactions_jsonl(b'', ())
    for status in LOOKO_STATUSES:
        record = _lookup_observed(status)
        assert len(_wire(record)) <= 3072
        assert codec.decode_public_transactions_jsonl(_wire(record) + b'\n', (lookup,)) == [record]
    for case in (None, ('committed', None, True), ('uncertain', 'commit_unknown', False)):
        record = _txnw(case)
        assert len(_wire(record)) <= 3072
        assert codec.decode_public_transactions_jsonl(_wire(record) + b'\n', (witness,)) == [record]
    records = [_lookup_observed(), _txnw(('committed', None, True)),
               dict(_lookup_observed('absent'), owner_id=OTHER, operation_id=LOOKO_RECORD, record_id=SUBJECT),
               dict(_txnw(), writer_id=OTHER, call_id=TXNW_RECORD, record_id=SUBJECT)]
    plan = (lookup, witness, ('lookup_observed', OTHER, LOOKO_RECORD, SUBJECT),
            ('transaction_witness', OTHER, TXNW_RECORD, SUBJECT))
    assert all(len(_wire(record)) <= 3072 for record in records)
    frame = b''.join(_wire(record) + b'\n' for record in records)
    first = codec.decode_public_transactions_jsonl(frame, plan)
    second = codec.decode_public_transactions_jsonl(frame, plan)
    assert type(first) is list and first == second == records and first is not second
    assert all(type(a) is dict and a is not b for a, b in zip(first, second))
    for i in (1, 3):
        assert type(first[i]['event_ids']) is list and first[i]['event_ids'] is not second[i]['event_ids']
    assert type(first[1]['transaction_result']) is dict
    assert first[1]['transaction_result'] is not second[1]['transaction_result']
    first[1]['event_ids'].clear()
    first[1]['transaction_result']['status'] = 'changed'
    first.pop()
    assert second == records and frame == b''.join(_wire(record) + b'\n' for record in records)
    reverse = b''.join(_wire(record) + b'\n' for record in reversed(records))
    assert codec.decode_public_transactions_jsonl(reverse, tuple(reversed(plan))) == list(reversed(records))
    # Repeated IDs, mixed subjects and caller-selected ordering prove no history.
    result = codec.decode_public_transactions_jsonl(frame * 16, plan * 16)
    assert len(result) == 64 and result == records * 16 and result[0] is not result[4]
    assert result[1]['event_ids'] is not result[5]['event_ids']
    assert result[1]['transaction_result'] is not result[5]['transaction_result']


def test_public_transactions_jsonl_expected_records():
    class HostileTuple(tuple):
        __len__ = __iter__ = __getitem__ = _pm_bomb
    class HostileString(str):
        __len__ = __eq__ = __hash__ = _pm_bomb
    lookup = ('lookup_observed', *_lookup_observed_args())
    witness = ('transaction_witness', *_txnw_args())
    original_lookup = codec.decode_lookup_observed_record
    original_witness = codec.decode_transaction_witness_record
    codec.decode_lookup_observed_record = codec.decode_transaction_witness_record = _pm_bomb
    try:
        for expected in (None, True, {}, [], iter(()), HostileTuple(())):
            _reject(lambda: codec.decode_public_transactions_jsonl(b'{', expected), 'invalid_shape')
        _reject(lambda: codec.decode_public_transactions_jsonl(b'{', (HostileTuple(()),) * 65), 'invalid_value')
        for row in (None, [], {}, (), ('lookup_observed',), lookup[:3], lookup + (SUBJECT,), HostileTuple(lookup)):
            _reject(lambda: codec.decode_public_transactions_jsonl(b'{', (row,)), 'invalid_shape')
        for selector in (None, True, 1, b'lookup_observed', HostileString('lookup_observed')):
            _reject(lambda: codec.decode_public_transactions_jsonl(None, ((selector, None, None, None),)), 'invalid_shape')
        for selector in ('', 'LOOKUP_OBSERVED', 'unknown', '\u00e9', 'x' * 10000):
            _reject(lambda: codec.decode_public_transactions_jsonl(None, ((selector, None, None, None),)), 'invalid_value')
        for valid in (lookup, witness):
            for index in range(1, 4):
                for value, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                                    (HostileString(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                                    ('not-a-uuid', 'invalid_value'), (SUBJECT.upper(), 'invalid_value')):
                    row = list(valid)
                    row[index] = value
                    _reject(lambda: codec.decode_public_transactions_jsonl(None, (valid, tuple(row))), code)
            for row, code in (((valid[0], None, '', SUBJECT), 'invalid_shape'),
                              ((valid[0], '', None, SUBJECT), 'invalid_value')):
                _reject(lambda: codec.decode_public_transactions_jsonl(None, (row,)), code)
        single = _wire(_lookup_observed()) + b'\n'
        for frame, expected in ((b'', (lookup,)), (single, ()), (single, (lookup, witness))):
            _reject(lambda: codec.decode_public_transactions_jsonl(frame, expected), 'invalid_result')
    finally:
        codec.decode_lookup_observed_record = original_lookup
        codec.decode_transaction_witness_record = original_witness
    # Lookup's depth1 check rejects witness event_ids before closed-field checks.
    for record, valid, alternate, code in ((_lookup_observed(), lookup, witness, 'invalid_shape'),
                                           (_txnw(), witness, lookup, 'invalid_encoding')):
        frame = _wire(record) + b'\n'
        for index in range(1, 4):
            row = list(valid)
            row[index] = OTHER
            _reject(lambda: codec.decode_public_transactions_jsonl(frame, (tuple(row),)), 'wrong_subject')
        _reject(lambda: codec.decode_public_transactions_jsonl(frame, (alternate,)), code)


def test_public_transactions_jsonl_framing_and_bounds():
    calls = []
    original_lookup = codec.decode_lookup_observed_record
    original_witness = codec.decode_transaction_witness_record
    def lookup_observed(frame, *expected):
        calls.append(('lookup_observed', frame))
        return original_lookup(frame, *expected)
    def witness_observed(frame, *expected):
        calls.append(('transaction_witness', frame))
        return original_witness(frame, *expected)
    codec.decode_lookup_observed_record = lookup_observed
    codec.decode_transaction_witness_record = witness_observed
    try:
        class HostileBytes(bytes):
            __len__ = isascii = endswith = count = _pm_bomb
        for record, plan, literal, escaped, physical in (
                (_lookup_observed(), ('lookup_observed', *_lookup_observed_args()),
                 b'"closed"', b'"clo\\nsed"', b'"clo\nsed"'),
                (_txnw(), ('transaction_witness', *_txnw_args()),
                 b'"call_entered"', b'"call_\\nentered"', b'"call_\nentered"')):
            calls.clear()
            single = _wire(record)
            for frame in (None, '', bytearray(single), memoryview(single), HostileBytes(single)):
                _reject(lambda: codec.decode_public_transactions_jsonl(frame, (plan,)), 'invalid_shape')
                assert not calls
            for frame in (single, single + b'\r\n', b'\r' + single + b'\n',
                          b'\xef\xbb\xbf' + single + b'\n', b'\xff\n', b'\n', b'\n' + single + b'\n',
                          single + b'\n\n', b'x' * 131072 + b'\n', b'{}\n' * 65,
                          b'x' * 3073 + b'\n', single + b'\n' + b'x' * 3073 + b'\n'):
                _reject(lambda: codec.decode_public_transactions_jsonl(frame, (plan,)), 'invalid_encoding')
                assert not calls
            too_large = (b'x' * 3072 + b'\n') * 64
            assert len(too_large) == 196672
            _reject(lambda: codec.decode_public_transactions_jsonl(too_large, (plan,) * 64), 'invalid_encoding')
            assert not calls
            # Malformed boundary bytes, never valid records or accepted witnesses.
            exact_member = (b'x' * 2047 + b'\n') * 64
            assert len(exact_member) == 131072
            for frame, expected in ((b'x' * 3072 + b'\n', (plan,)), (exact_member, (plan,) * 64)):
                calls.clear()
                _reject(lambda: codec.decode_public_transactions_jsonl(frame, expected), 'invalid_encoding')
                assert len(calls) == 1 and calls[0][0] == plan[0]
            for frame, code in ((b' ' + single + b'\n', 'invalid_encoding'),
                                (single + b' \n', 'invalid_encoding'), (single + b'\v\n', 'invalid_encoding'),
                                (single.replace(literal, escaped) + b'\n', 'invalid_value')):
                calls.clear()
                _reject(lambda: codec.decode_public_transactions_jsonl(frame, (plan,)), code)
                assert len(calls) == 1 and calls[0][0] == plan[0]
            calls.clear()
            _reject(lambda: codec.decode_public_transactions_jsonl(single.replace(literal, physical) + b'\n', (plan,)),
                    'invalid_result')
            assert not calls
    finally:
        codec.decode_lookup_observed_record = original_lookup
        codec.decode_transaction_witness_record = original_witness


def test_public_transactions_jsonl_delegation_and_precedence():
    calls, returned = [], []
    original_lookup = codec.decode_lookup_observed_record
    original_witness = codec.decode_transaction_witness_record
    sha256 = codec.hashlib.sha256
    def lookup_observed(frame, *expected):
        calls.append(('lookup_observed', frame, expected))
        result = original_lookup(frame, *expected)
        returned.append(result)
        return result
    def witness_observed(frame, *expected):
        calls.append(('transaction_witness', frame, expected))
        result = original_witness(frame, *expected)
        returned.append(result)
        return result
    codec.decode_lookup_observed_record = lookup_observed
    codec.decode_transaction_witness_record = witness_observed
    codec.hashlib.sha256 = _pm_bomb
    try:
        lookup = ('lookup_observed', *_lookup_observed_args())
        witness = ('transaction_witness', *_txnw_args())
        first, second = _wire(_lookup_observed()), _wire(_txnw(('committed', None, True)))
        result = codec.decode_public_transactions_jsonl(first + b'\n' + second + b'\n', (lookup, witness))
        assert calls == [(lookup[0], first, lookup[1:]), (witness[0], second, witness[1:])]
        assert result == returned and result is not returned and all(a is b for a, b in zip(result, returned))
        assert result[1]['event_ids'] is returned[1]['event_ids']
        assert result[1]['transaction_result'] is returned[1]['transaction_result']
        bad_nested = _txnw(('committed', None, True))
        bad_nested['transaction_result']['call_id'] = OTHER
        wrong_witness = (witness[0], witness[1], OTHER, witness[3])
        for frame, plan, code, selected in (
                (b'{', (('unknown', None, None, None),), 'invalid_value', []),
                (b'{', ((lookup[0], '', SUBJECT, LOOKO_RECORD),), 'invalid_value', []),
                (first + b'\n\n', (), 'invalid_encoding', []), (b'{}\n', (), 'invalid_result', []),
                (first + b'\n' + b' ' + second + b'\n', (lookup, witness), 'invalid_encoding', [lookup[0], witness[0]]),
                (first + b'\n' + second + b'\n' + first + b'\n', (lookup, wrong_witness, lookup),
                 'wrong_subject', [lookup[0], witness[0]]),
                (first + b'\n' + first + b'\n', (witness, lookup), 'invalid_shape', [witness[0]]),
                (second + b'\n' + second + b'\n', (lookup, witness), 'invalid_encoding', [lookup[0]]),
                (_wire(dict(_lookup_observed(), private='RAW_SENTINEL')) + b'\n', (lookup,), 'invalid_shape', [lookup[0]]),
                (_wire(dict(_lookup_observed(), status='unknown')) + b'\n', (lookup,), 'invalid_value', [lookup[0]]),
                (_wire(dict(_lookup_observed(), lease_id=None)) + b'\n', (lookup,), 'invalid_result', [lookup[0]]),
                (_wire(dict(_txnw(), ordinal=0)) + b'\n', (witness,), 'invalid_value', [witness[0]]),
                (_wire(dict(_txnw(), event_ids=[OTHER, OTHER])) + b'\n', (witness,), 'invalid_value', [witness[0]]),
                (_wire(bad_nested) + b'\n', (witness,), 'invalid_result', [witness[0]])):
            calls.clear()
            error = _reject(lambda: codec.decode_public_transactions_jsonl(frame, plan), code)
            assert [row[0] for row in calls] == selected
            assert error.__cause__ is None and error.__context__ is None and 'RAW_SENTINEL' not in str(error)
        assert codec.decode_public_transactions_jsonl(b'', ()) == []
    finally:
        codec.decode_lookup_observed_record = original_lookup
        codec.decode_transaction_witness_record = original_witness
        codec.hashlib.sha256 = sha256


def test_public_authority_jsonl_canonical_examples():
    roe = ('roe', SUBJECT)
    lease = ('lease', SUBJECT, OTHER, LEASE_ID)
    event = ('event', SUBJECT, OTHER, LEASE_ID, EVENT_ID)
    owner = ('event', SUBJECT, None, None, EVENT_ID)
    literal = (
        b'{"active_operation_limit":1,"allowed_fixture_ids":["allowed"],'
        b'"budgets":{"actions":64,"connections":64,"inbound_tls_bytes":1048576,'
        b'"outbound_tls_bytes":524288,"runtime_ms":320000},'
        b'"engagement_id":"12345678-1234-4234-9234-123456789abc",'
        b'"excluded_operations":[],"expires_utc":"2026-11-19T00:00:00.000000Z",'
        b'"included_operations":["synthetic-service-status-v1"],'
        b'"not_before_utc":"2026-11-18T00:00:00.000000Z",'
        b'"operation_profile_sha256":"b0e32be82eb77085db8fed7a165cab5c13ca2219247958f69dfe0ed8fc47d5e2",'
        b'"previous_revision_sha256":null,"revision":1,"runtime_lock_sha256":"'
        + b'b' * 64 + b'","schema_version":"s43-roe-v1","trust_sha256":"'
        + b'c' * 64 + b'"}'
    )
    assert codec.decode_public_authority_jsonl(literal + b'\n', (roe,)) == [_roe()]
    empty = codec.decode_public_authority_jsonl(b'', ())
    assert empty == [] and empty is not codec.decode_public_authority_jsonl(b'', ())
    for record, expected in ((_roe(), roe), (_lease(), lease), (_event(), event), (_event('roe_adopted'), owner)):
        assert codec.decode_public_authority_jsonl(_wire(record) + b'\n', (expected,)) == [record]
    for kind in EVENT_DETAIL_TYPES:
        record = _event(kind)
        assert codec.decode_public_authority_jsonl(_wire(record) + b'\n', (('event', *_event_args(kind)),)) == [record]
    records = [_roe(), _lease('reserved'), _event('result_observed'), _event('roe_adopted'),
               dict(_roe(), engagement_id=OTHER),
               dict(_lease(), engagement_id=OTHER, operation_id=SUBJECT, lease_id=EVENT_ID),
               dict(_event(), engagement_id=OTHER, operation_id=SUBJECT, lease_id=EVENT_ID, event_id=LEASE_ID),
               _event('allowance_reserved')]
    plan = (roe, lease, event, owner, ('roe', OTHER), ('lease', OTHER, SUBJECT, EVENT_ID),
            ('event', OTHER, SUBJECT, EVENT_ID, LEASE_ID), event)
    assert all(len(_wire(record)) <= 3072 for record in records)
    frame = b''.join(_wire(record) + b'\n' for record in records)
    first = codec.decode_public_authority_jsonl(frame, plan)
    second = codec.decode_public_authority_jsonl(frame, plan)
    assert type(first) is list and first == second == records and first is not second
    assert all(type(a) is dict and a is not b for a, b in zip(first, second))
    assert first[0]['budgets'] is not second[0]['budgets']
    for key in ('included_operations', 'excluded_operations', 'allowed_fixture_ids'):
        assert first[0][key] is not second[0][key]
    assert first[2]['details'] is not second[2]['details']
    assert first[2]['details']['result'] is not second[2]['details']['result']
    assert first[7]['details']['reserved'] is not second[7]['details']['reserved']
    assert first[7]['details']['usage_after'] is not second[7]['details']['usage_after']
    first[0]['budgets']['actions'] = 0
    first[0]['allowed_fixture_ids'].clear()
    first[2]['details']['result']['outcome'] = 'changed'
    first[7]['details']['reserved']['actions'] = 0
    first.pop()
    assert second == records and frame == b''.join(_wire(record) + b'\n' for record in records)
    reverse = b''.join(_wire(record) + b'\n' for record in reversed(records))
    assert codec.decode_public_authority_jsonl(reverse, tuple(reversed(plan))) == list(reversed(records))
    # Repeated records/IDs/sequences and mixed subjects remain grammatical only.
    assert len(frame * 16) <= 524288
    result = codec.decode_public_authority_jsonl(frame * 16, plan * 16)
    assert len(result) == 128 and result == records * 16 and result[0] is not result[8]
    assert result[0]['budgets'] is not result[8]['budgets']
    assert result[2]['details']['result'] is not result[10]['details']['result']


def test_public_authority_jsonl_expected_records():
    class HostileTuple(tuple):
        __len__ = __iter__ = __getitem__ = _pm_bomb
    class HostileString(str):
        __len__ = __eq__ = __hash__ = _pm_bomb
    roe = ('roe', SUBJECT)
    lease = ('lease', SUBJECT, OTHER, LEASE_ID)
    event = ('event', SUBJECT, OTHER, LEASE_ID, EVENT_ID)
    owner = ('event', SUBJECT, None, None, EVENT_ID)
    originals = codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event
    codec.decode_public_roe = codec.decode_public_lease = codec.decode_public_event = _pm_bomb
    try:
        for plan in (None, True, {}, [], iter(()), HostileTuple(())):
            _reject(lambda: codec.decode_public_authority_jsonl(None, plan), 'invalid_shape')
        _reject(lambda: codec.decode_public_authority_jsonl(None, (HostileTuple(()),) * 129), 'invalid_value')
        for row in (None, [], {}, (), ('roe',), ('unknown', None, None), event + (SUBJECT,), HostileTuple(roe),
                    ('roe', None, None, None), ('lease', None), ('lease', None, None, None, None),
                    ('event', None), ('event', None, None, None)):
            _reject(lambda: codec.decode_public_authority_jsonl(None, (row,)), 'invalid_shape')
        for selector in (None, True, 1, b'roe', HostileString('roe')):
            _reject(lambda: codec.decode_public_authority_jsonl(None, ((selector, None),)), 'invalid_shape')
        for selector in ('', 'ROE', 'unknown', '\u00e9', 'x' * 10000):
            _reject(lambda: codec.decode_public_authority_jsonl(None, ((selector, None),)), 'invalid_value')
        for valid in (roe, lease, event):
            for index in range(1, len(valid)):
                for value, code in ((None, 'invalid_shape'), (True, 'invalid_shape'),
                                    (HostileString(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                                    ('not-a-uuid', 'invalid_value'), (SUBJECT.upper(), 'invalid_value')):
                    row = list(valid)
                    row[index] = value
                    _reject(lambda: codec.decode_public_authority_jsonl(None, (valid, tuple(row))), code)
        for row, code in (
                (('lease', None, '', LEASE_ID), 'invalid_shape'), (('lease', '', None, LEASE_ID), 'invalid_value'),
                (('event', '', None, OTHER, None), 'invalid_value'),
                (('event', SUBJECT, '', None, ''), 'invalid_value'),
                (('event', SUBJECT, '', None, EVENT_ID), 'invalid_shape'),
                (('event', SUBJECT, None, LEASE_ID, EVENT_ID), 'invalid_shape'),
                (('event', SUBJECT, '', False, EVENT_ID), 'invalid_value'),
                (('event', SUBJECT, False, '', EVENT_ID), 'invalid_shape')):
            _reject(lambda: codec.decode_public_authority_jsonl(b'{', (row,)), code)
        for plan, code in (((('roe', None), ('unknown', None)), 'invalid_shape'),
                           ((('unknown', None), ('roe', None)), 'invalid_value'),
                           ((('roe', ''), None), 'invalid_value')):
            _reject(lambda: codec.decode_public_authority_jsonl(None, plan), code)
        for frame, plan in ((b'', (roe,)), (b'', (owner,)), (b'{}\n', ()), (b'{}\n', (roe, event))):
            _reject(lambda: codec.decode_public_authority_jsonl(frame, plan), 'invalid_result')
    finally:
        codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event = originals
    for record, plan in ((_roe(), roe), (_lease(), lease), (_event(), event)):
        for index in range(1, len(plan)):
            wrong = list(plan)
            wrong[index] = OTHER if plan[index] != OTHER else SUBJECT
            _reject(lambda: codec.decode_public_authority_jsonl(_wire(record) + b'\n', (tuple(wrong),)), 'wrong_subject')
    # Standalone lease depth1 rejects nested alternatives before their fields.
    for record, plan, code in ((_roe(), lease, 'invalid_encoding'), (_roe(), event, 'invalid_shape'),
                               (_lease(), roe, 'invalid_shape'), (_lease(), event, 'invalid_shape'),
                               (_event(), roe, 'invalid_shape'), (_event(), lease, 'invalid_encoding'),
                               (_event('result_observed'), roe, 'invalid_encoding')):
        _reject(lambda: codec.decode_public_authority_jsonl(_wire(record) + b'\n', (plan,)), code)


def test_public_authority_jsonl_framing_and_bounds():
    calls = []
    originals = codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event
    def roe_spy(frame, *expected):
        calls.append(('roe', frame))
        return originals[0](frame, *expected)
    def lease_spy(frame, *expected):
        calls.append(('lease', frame))
        return originals[1](frame, *expected)
    def event_spy(frame, *expected):
        calls.append(('event', frame))
        return originals[2](frame, *expected)
    codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event = roe_spy, lease_spy, event_spy
    try:
        class HostileBytes(bytes):
            __len__ = isascii = endswith = count = _pm_bomb
        for record, plan, literal, escaped, physical in (
                (_roe(), ('roe', SUBJECT), b'"s43-roe-v1"', b'"s43-roe-\\nv1"', b'"s43-roe-\nv1"'),
                (_lease(), ('lease', SUBJECT, OTHER, LEASE_ID), b'"prepared"', b'"prep\\nared"', b'"prep\nared"'),
                (_event(), ('event', SUBJECT, OTHER, LEASE_ID, EVENT_ID),
                 b'"lease_prepared"', b'"lease_\\nprepared"', b'"lease_\nprepared"')):
            calls.clear()
            single = _wire(record)
            for frame in (None, '', bytearray(single), memoryview(single), HostileBytes(single)):
                _reject(lambda: codec.decode_public_authority_jsonl(frame, (plan,)), 'invalid_shape')
                assert not calls
            for frame in (single, single + b'\r\n', b'\r' + single + b'\n',
                          b'\xef\xbb\xbf' + single + b'\n', b'\xff\n', b'\n', b'\n' + single + b'\n',
                          single + b'\n\n', b'x' * 524288 + b'\n', b'{}\n' * 129,
                          b'x' * 3073 + b'\n', b'{}\n' + b'x' * 3073 + b'\n'):
                _reject(lambda: codec.decode_public_authority_jsonl(frame, (plan,)), 'invalid_encoding')
                assert not calls
            # Exact member cap cannot pass all public line/count bounds.
            exact_member = (b'x' * 4095 + b'\n') * 128
            assert len(exact_member) == 524288
            _reject(lambda: codec.decode_public_authority_jsonl(exact_member, (plan,) * 128), 'invalid_encoding')
            assert not calls
            framed_maximum = (b'x' * 3072 + b'\n') * 128
            assert len(framed_maximum) == 393344 < 524288
            for frame, expected in ((b'x' * 3072 + b'\n', (plan,)), (framed_maximum, (plan,) * 128)):
                calls.clear()
                _reject(lambda: codec.decode_public_authority_jsonl(frame, expected), 'invalid_encoding')
                assert len(calls) == 1 and calls[0][0] == plan[0]
            for frame, code in ((b' ' + single + b'\n', 'invalid_encoding'),
                                (single + b' \n', 'invalid_encoding'), (single + b'\v\n', 'invalid_encoding'),
                                (single.replace(literal, escaped) + b'\n', 'invalid_value')):
                calls.clear()
                _reject(lambda: codec.decode_public_authority_jsonl(frame, (plan,)), code)
                assert len(calls) == 1 and calls[0][0] == plan[0]
            calls.clear()
            _reject(lambda: codec.decode_public_authority_jsonl(single.replace(literal, physical) + b'\n', (plan,)),
                    'invalid_result')
            assert not calls
    finally:
        codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event = originals


def test_public_authority_jsonl_delegation_and_precedence():
    calls, returned = [], []
    originals = codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event
    sha256 = codec.hashlib.sha256
    def roe_spy(frame, *expected):
        calls.append(('roe', frame, expected))
        result = originals[0](frame, *expected)
        returned.append(result)
        return result
    def lease_spy(frame, *expected):
        calls.append(('lease', frame, expected))
        result = originals[1](frame, *expected)
        returned.append(result)
        return result
    def event_spy(frame, *expected):
        calls.append(('event', frame, expected))
        result = originals[2](frame, *expected)
        returned.append(result)
        return result
    codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event = roe_spy, lease_spy, event_spy
    codec.hashlib.sha256 = _pm_bomb
    try:
        roe, lease = ('roe', SUBJECT), ('lease', SUBJECT, OTHER, LEASE_ID)
        event = ('event', SUBJECT, OTHER, LEASE_ID, EVENT_ID)
        records = [_roe(), _lease(), _event('result_observed')]
        lines = [_wire(record) for record in records]
        result = codec.decode_public_authority_jsonl(b''.join(line + b'\n' for line in lines), (roe, lease, event))
        assert calls == [(p[0], line, p[1:]) for p, line in zip((roe, lease, event), lines)]
        assert result == returned and result is not returned and all(a is b for a, b in zip(result, returned))
        assert result[0]['budgets'] is returned[0]['budgets']
        assert result[0]['allowed_fixture_ids'] is returned[0]['allowed_fixture_ids']
        assert result[2]['details'] is returned[2]['details']
        assert result[2]['details']['result'] is returned[2]['details']['result']
        bad_nested = _event('result_observed')
        bad_nested['details']['result']['operation_id'] = SUBJECT
        wrong_event = ('event', SUBJECT, OTHER, LEASE_ID, SUBJECT)
        for frame, plan, code, selected in (
                (b'{', (('unknown', None),), 'invalid_value', []),
                (b'{', (('event', SUBJECT, '', None, EVENT_ID),), 'invalid_shape', []),
                (lines[0] + b'\n\n', (), 'invalid_encoding', []), (b'{}\n', (), 'invalid_result', []),
                (lines[0] + b'\n' + b' ' + lines[1] + b'\n', (roe, lease), 'invalid_encoding', ['roe', 'lease']),
                (lines[0] + b'\n' + lines[2] + b'\n' + lines[1] + b'\n', (roe, wrong_event, lease),
                 'wrong_subject', ['roe', 'event']),
                (lines[0] + b'\n' + lines[1] + b'\n', (lease, lease), 'invalid_encoding', ['lease']),
                (lines[1] + b'\n' + lines[2] + b'\n', (event, event), 'invalid_shape', ['event']),
                (lines[2] + b'\n' + lines[0] + b'\n', (roe, roe), 'invalid_encoding', ['roe']),
                (_wire(dict(_roe(), private='RAW_SENTINEL')) + b'\n', (roe,), 'invalid_shape', ['roe']),
                (_wire(dict(_roe(), revision=0)) + b'\n', (roe,), 'invalid_value', ['roe']),
                (_wire(dict(_roe(), revision=2)) + b'\n', (roe,), 'invalid_result', ['roe']),
                (_wire(dict(_lease(), state='unknown')) + b'\n', (lease,), 'invalid_value', ['lease']),
                (_wire(dict(_lease(), reservation_id=SUBJECT)) + b'\n', (lease,), 'invalid_result', ['lease']),
                (_wire(dict(_event(), kind='unknown')) + b'\n', (event,), 'invalid_value', ['event']),
                (_wire(dict(_event(), sequence=2)) + b'\n', (event,), 'invalid_result', ['event']),
                (_wire(bad_nested) + b'\n', (event,), 'invalid_result', ['event'])):
            calls.clear()
            error = _reject(lambda: codec.decode_public_authority_jsonl(frame, plan), code)
            assert [row[0] for row in calls] == selected
            assert error.__cause__ is None and error.__context__ is None and 'RAW_SENTINEL' not in str(error)
        assert codec.decode_public_authority_jsonl(b'', ()) == []
    finally:
        codec.decode_public_roe, codec.decode_public_lease, codec.decode_public_event = originals
        codec.hashlib.sha256 = sha256


def test_public_physical_jsonl_canonical_examples():
    cases = (
        ('custody_receipt', lambda operation: _custody(operation=operation)),
        ('descriptor_receipt', _descriptor),
        ('process_receipt', _process),
        ('termination_receipt', _termination),
        ('graph_closure_receipt', _graph_closure),
        ('recovery_closure_binding', _recovery_binding),
        ('recovery_lifecycle', _recovery_lifecycle),
        ('recovery_prepared_receipt', _recovery_prepared),
        ('recovery_activate_receipt', _recovery_activate),
        ('recovery_challenge_receipt', _recovery_challenge),
        ('recovery_response_receipt', _recovery_response),
        ('recovery_refused_receipt', _recovery_refused),
        ('recovery_fixed_failure_receipt', _recovery_fixed_failure),
    )
    decode = codec.decode_public_physical_jsonl
    assert decode(b'', ()) == [] and decode(b'', ()) is not decode(b'', ())
    assert _wire(_graph_closure()) == GC_CANONICAL_BYTES
    assert decode(GC_CANONICAL_BYTES + b'\n',
                  (('graph_closure_receipt', *_graph_closure_args()),)) == [_graph_closure()]
    records, expected = [], []
    for selector, factory in cases:
        for operation in (None, SUBJECT):
            records.append(factory(operation))
            expected.append((selector, CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT))
    for operation in (None, SUBJECT):
        records.append(_custody('source_custody', operation))
        expected.append(('custody_receipt', CUST_OWNER, operation, CUST_GRAPH, CUST_RECEIPT))
    distinct = dict(_custody(), subject_owner_id=OTHER, operation_id=OTHER,
                    graph_id=SUBJECT, receipt_id=SUBJECT)
    records.extend([distinct, _custody(), _custody()])
    expected.extend([('custody_receipt', OTHER, OTHER, SUBJECT, SUBJECT),
                     ('custody_receipt', *_custody_args()), ('custody_receipt', *_custody_args())])
    expected = tuple(expected)
    lines = tuple(_wire(record) for record in records)
    assert all(len(line) <= 3072 for line in lines)
    frame = b''.join(line + b'\n' for line in lines)
    first, second = decode(frame, expected), decode(frame, expected)
    assert first == second == records and first is not second
    for a, b, source in zip(first, second, records):
        assert a is not b and a is not source
        assert a['payload'] is not b['payload'] and a['payload'] is not source['payload']
        for key, value in source['payload'].items():
            if type(value) is list:
                assert a['payload'][key] is not b['payload'][key]
                assert a['payload'][key] is not value
                a['payload'][key].clear()
    first[0]['payload'].clear()
    first[-1]['receipt_id'] = 'mutated'
    assert second == records and tuple(_wire(record) for record in records) == lines
    assert decode(b''.join(line + b'\n' for line in reversed(lines)),
                  tuple(reversed(expected))) == list(reversed(records))
    line = _wire(_custody()) + b'\n'
    assert len(line) * 1075 <= 3145728
    many = decode(line * 1075, (('custody_receipt', *_custody_args()),) * 1075)
    assert many == [_custody()] * 1075 and len({id(record) for record in many}) == 1075
    assert len({id(record['payload']) for record in many}) == 1075


def test_public_physical_jsonl_expected_records():
    cases = (
        ('custody_receipt', lambda operation: _custody(operation=operation)),
        ('descriptor_receipt', _descriptor),
        ('process_receipt', _process),
        ('termination_receipt', _termination),
        ('graph_closure_receipt', _graph_closure),
        ('recovery_closure_binding', _recovery_binding),
        ('recovery_lifecycle', _recovery_lifecycle),
        ('recovery_prepared_receipt', _recovery_prepared),
        ('recovery_activate_receipt', _recovery_activate),
        ('recovery_challenge_receipt', _recovery_challenge),
        ('recovery_response_receipt', _recovery_response),
        ('recovery_refused_receipt', _recovery_refused),
        ('recovery_fixed_failure_receipt', _recovery_fixed_failure),
    )
    originals = (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record)
    decode = codec.decode_public_physical_jsonl
    class HostileTuple(tuple):
        def __iter__(self): raise AssertionError('iteration hook')
        def __len__(self): raise AssertionError('length hook')
    class HostileStr(str):
        def __hash__(self): raise AssertionError('hash hook')
        def __eq__(self, other): raise AssertionError('equality hook')
    row = ('custody_receipt', *_custody_args())
    for value in (None, [], {}, iter(()), HostileTuple(())):
        _reject(lambda: decode(object(), value), 'invalid_shape')
    _reject(lambda: decode(object(), (HostileTuple(()),) * 1076), 'invalid_value')
    for value in (None, [], {}, (), row[:-1], row + (SUBJECT,), HostileTuple(row)):
        _reject(lambda: decode(object(), (value,)), 'invalid_shape')
    for selector in (None, 1, [], {}, HostileStr('custody_receipt')):
        _reject(lambda: decode(object(), ((selector, *row[1:]),)), 'invalid_shape')
    for selector in ('', 'socket_custody', 'source_custody', 'unknown', '\u00e9', 'x' * 4096):
        _reject(lambda: decode(object(), ((selector, None, None, None, None),)), 'invalid_value')
    for selector, factory in cases:
        valid = (selector, *_custody_args())
        for slot in (1, 2, 3, 4):
            for value, code in (([], 'invalid_shape'), (1, 'invalid_shape'),
                                (HostileStr(SUBJECT), 'invalid_shape'), ('', 'invalid_value'),
                                ('RAW_SENTINEL', 'invalid_value')):
                changed = list(valid); changed[slot] = value
                _reject(lambda: decode(object(), (tuple(changed),)), code)
            if slot != 2:
                changed = list(valid); changed[slot] = None
                _reject(lambda: decode(object(), (tuple(changed),)), 'invalid_shape')
            wrong = list(valid); wrong[slot] = OTHER
            _reject(lambda: decode(_wire(factory(SUBJECT)) + b'\n', (tuple(wrong),)), 'wrong_subject')
        for ids in (('', [], None, None), (CUST_OWNER, [], '', None),
                    (CUST_OWNER, [], CUST_GRAPH, '')):
            _reject(lambda: decode(object(), ((selector, *ids),)), 'invalid_value')
        _reject(lambda: decode(object(), ((selector, CUST_OWNER, [], CUST_GRAPH, CUST_RECEIPT),)),
                'invalid_shape')
    _reject(lambda: decode(object(), (('custody_receipt', '', None, None, None), ())), 'invalid_value')
    _reject(lambda: decode(object(), (row, ())), 'invalid_shape')
    _reject(lambda: decode(object(), (('unknown', *row[1:]), row)), 'invalid_value')
    def bomb(*args): raise AssertionError('decoder before count check')
    try:
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = (bomb,) * 13
        for selector, _ in cases:
            owner_row = (selector, CUST_OWNER, None, CUST_GRAPH, CUST_RECEIPT)
            _reject(lambda: decode(b'', (owner_row,)), 'invalid_result')
            _reject(lambda: decode(b'{}\n', ()), 'invalid_result')
            _reject(lambda: decode(b'{}\n', (owner_row, owner_row)), 'invalid_result')
        _reject(lambda: decode(b'{}\n', (row, ('custody_receipt', '', None, None, None))),
                'invalid_value')
    finally:
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = originals


def test_public_physical_jsonl_framing_and_bounds():
    cases = (
        ('custody_receipt', lambda operation: _custody(operation=operation)),
        ('descriptor_receipt', _descriptor),
        ('process_receipt', _process),
        ('termination_receipt', _termination),
        ('graph_closure_receipt', _graph_closure),
        ('recovery_closure_binding', _recovery_binding),
        ('recovery_lifecycle', _recovery_lifecycle),
        ('recovery_prepared_receipt', _recovery_prepared),
        ('recovery_activate_receipt', _recovery_activate),
        ('recovery_challenge_receipt', _recovery_challenge),
        ('recovery_response_receipt', _recovery_response),
        ('recovery_refused_receipt', _recovery_refused),
        ('recovery_fixed_failure_receipt', _recovery_fixed_failure),
    )
    originals = (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record)
    decode = codec.decode_public_physical_jsonl
    calls = []
    def spy(selector, decoder):
        def invoke(frame, *ids):
            calls.append((selector, frame, ids))
            return decoder(frame, *ids)
        return invoke
    class HostileBytes(bytes):
        def __len__(self): raise AssertionError('length hook')
        def isascii(self): raise AssertionError('ASCII hook')
    try:
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = tuple(spy(name, decoder) for (name, _), decoder in zip(cases, originals))
        for selector, factory in cases:
            row = (selector, *_custody_args()); line = _wire(factory(SUBJECT)); valid = line + b'\n'
            for frame in (None, '', bytearray(valid), memoryview(valid), HostileBytes(valid)):
                calls.clear(); _reject(lambda: decode(frame, (row,)), 'invalid_shape'); assert calls == []
            for frame, rows in ((line, (row,)), (b'\xef\xbb\xbf' + valid, (row,)),
                                (b'\xff\n', (row,)), (line + b'\r\n', (row,)),
                                (b'\r' + valid, (row,)), (b'\n', (row,)),
                                (valid + b'\n', (row,)), (b'\n' + valid, (row, row)),
                                (b'\n' * 1076, ()), (b'x' * 3145729, ()),
                                (b'x' * 3073 + b'\n' + valid, (row, row)),
                                (valid + b'x' * 3073 + b'\n', (row, row))):
                calls.clear(); _reject(lambda: decode(frame, rows), 'invalid_encoding'); assert calls == []
            for size in (2048, 2049, 3072):
                calls.clear(); frame = b'x' * size + b'\n'
                _reject(lambda: decode(frame, (row,)), 'invalid_encoding')
                assert calls == [(selector, frame[:-1], row[1:])]
            for frame in (b' ' + valid, line + b' \n', b'\v' + valid):
                calls.clear(); _reject(lambda: decode(frame, (row,)), 'invalid_encoding')
                assert calls == [(selector, frame[:-1], row[1:])]
            escaped = _wire(dict(factory(SUBJECT), kind=factory(SUBJECT)['kind'] + '\n')) + b'\n'
            calls.clear(); _reject(lambda: decode(escaped, (row,)), 'invalid_value')
            assert calls == [(selector, escaped[:-1], row[1:])]
            raw_newline = escaped.replace(b'\\n', b'\n')
            calls.clear(); _reject(lambda: decode(raw_newline, (row,)), 'invalid_result'); assert calls == []
        boundary = (b'x' * 3072 + b'\n') * 1023 + b'x' * 2048 + b'\n'
        assert len(boundary) == 3145728 and boundary.count(b'\n') == 1024
        for selector in ('custody_receipt', 'termination_receipt'):
            row = (selector, *_custody_args())
            calls.clear(); _reject(lambda: decode(boundary, (row,) * 1024), 'invalid_encoding')
            assert calls == [(selector, b'x' * 3072, row[1:])]
        assert 1075 * 3073 > 3145728
    finally:
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = originals


def test_public_physical_jsonl_delegation_and_precedence():
    cases = (
        ('custody_receipt', lambda operation: _custody(operation=operation)),
        ('descriptor_receipt', _descriptor),
        ('process_receipt', _process),
        ('termination_receipt', _termination),
        ('graph_closure_receipt', _graph_closure),
        ('recovery_closure_binding', _recovery_binding),
        ('recovery_lifecycle', _recovery_lifecycle),
        ('recovery_prepared_receipt', _recovery_prepared),
        ('recovery_activate_receipt', _recovery_activate),
        ('recovery_challenge_receipt', _recovery_challenge),
        ('recovery_response_receipt', _recovery_response),
        ('recovery_refused_receipt', _recovery_refused),
        ('recovery_fixed_failure_receipt', _recovery_fixed_failure),
    )
    originals = (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record)
    decode = codec.decode_public_physical_jsonl
    calls, returned = [], []
    def spy(selector, decoder):
        def invoke(frame, *ids):
            calls.append((selector, frame, ids))
            result = decoder(frame, *ids)
            returned.append(result)
            return result
        return invoke
    def no_hash(*args, **kwargs): raise AssertionError('physical framing must not hash')
    original_hash = codec.hashlib.sha256
    try:
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = tuple(spy(name, decoder) for (name, _), decoder in zip(cases, originals))
        codec.hashlib.sha256 = no_hash
        lines = tuple(_wire(factory(SUBJECT)) for _, factory in cases)
        rows = tuple((selector, *_custody_args()) for selector, _ in cases)
        decoded = decode(b''.join(line + b'\n' for line in lines), rows)
        assert calls == [(row[0], line, row[1:]) for row, line in zip(rows, lines)]
        assert len(returned) == len(decoded) == 13 and all(a is b for a, b in zip(decoded, returned))
        assert all(a['payload'] is b['payload'] for a, b in zip(decoded, returned))
        # A different valid physical variant has the same envelope but the wrong kind.
        for source, selected in ((0, 1), (1, 0), (4, 5), (5, 4), (10, 11)):
            calls.clear(); assert len(lines[source]) <= 2048
            _reject(lambda: decode(lines[source] + b'\n', (rows[selected],)), 'invalid_value')
            assert calls == [(rows[selected][0], lines[source], rows[selected][1:])]
        corruptions = []
        unknown = dict(_custody(), RAW_SENTINEL='RAW_SENTINEL'); corruptions.append((0, unknown, 'invalid_shape'))
        payload = _descriptor(); payload['payload']['RAW_SENTINEL'] = 'RAW_SENTINEL'
        corruptions.append((1, payload, 'invalid_shape'))
        kind = dict(_process(), kind='unknown'); corruptions.append((2, kind, 'invalid_value'))
        closure = _graph_closure(); closure['payload']['reaped_processes'] = 1
        corruptions.append((4, closure, 'invalid_result'))
        binding = _recovery_binding(); binding['payload']['consumer_session_id'] = SUBJECT
        corruptions.append((5, binding, 'invalid_result'))
        for index, record, code in corruptions:
            calls.clear(); bad = _wire(record)
            error = _reject(lambda: decode(lines[0] + b'\n' + bad + b'\n' + lines[12] + b'\n',
                                           (rows[0], rows[index], rows[12])), code)
            assert calls == [(rows[0][0], lines[0], rows[0][1:]), (rows[index][0], bad, rows[index][1:])]
            assert error.__cause__ is None and error.__context__ is None
        owner = _graph_closure(None); owner['payload']['scope'] = 'operation_graph'
        calls.clear(); owner_row = ('graph_closure_receipt', *_graph_closure_args(None))
        _reject(lambda: decode(_wire(owner) + b'\n', (owner_row,)), 'invalid_result')
        assert calls == [(owner_row[0], _wire(owner), owner_row[1:])]
        wrong = (rows[5][0], OTHER, *rows[5][2:])
        calls.clear(); _reject(lambda: decode(lines[0] + b'\n' + lines[5] + b'\n' + lines[12] + b'\n',
                                              (rows[0], wrong, rows[12])), 'wrong_subject')
        assert calls == [(rows[0][0], lines[0], rows[0][1:]), (wrong[0], lines[5], wrong[1:])]
        for frame in (b'{\n', b' ' + lines[0] + b'\n', lines[0] + b' \n'):
            calls.clear(); error = _reject(lambda: decode(frame, (rows[0],)), 'invalid_encoding')
            assert calls == [(rows[0][0], frame[:-1], rows[0][1:])]
            assert error.__cause__ is None and error.__context__ is None
        calls.clear(); _reject(lambda: decode(b'{\n' + b'x' * 3073 + b'\n', (rows[0], rows[1])),
                               'invalid_encoding'); assert calls == []
        calls.clear(); _reject(lambda: decode(b'{\n', (rows[0], rows[1])), 'invalid_result'); assert calls == []
    finally:
        codec.hashlib.sha256 = original_hash
        (codec.decode_custody_receipt_record, codec.decode_descriptor_receipt_record, codec.decode_process_receipt_record, codec.decode_termination_receipt_record, codec.decode_graph_closure_receipt_record, codec.decode_recovery_closure_binding_record, codec.decode_recovery_lifecycle_record, codec.decode_recovery_prepared_receipt_record, codec.decode_recovery_activate_receipt_record, codec.decode_recovery_challenge_receipt_record, codec.decode_recovery_response_receipt_record, codec.decode_recovery_refused_receipt_record, codec.decode_recovery_fixed_failure_receipt_record) = originals


def test_public_jsonl_member_canonical_examples():
    cases = (
        ('authority.jsonl', 0, 524288, 128, [_roe(), _lease('reserved'), _event('roe_adopted')],
         (('roe', SUBJECT), ('lease', SUBJECT, OTHER, LEASE_ID), ('event', SUBJECT, None, None, EVENT_ID))),
        ('bindings.jsonl', 1, 131072, 64, [_public_binding(), dict(_public_binding(), subject_id=OTHER)],
         (_public_binding_args(), (OTHER, OTHER))),
        ('observations.jsonl', 3, 131072, 32, [_observation(), _observation('pre_write_reached')],
         (_observation_args(), _observation_args('pre_write_reached'))),
        ('physical.jsonl', 4, 3145728, 1075, [_custody(), _graph_closure(None)],
         (('custody_receipt', *_custody_args()), ('graph_closure_receipt', *_graph_closure_args(None)))),
        ('progress.jsonl', 5, 65536, 64,
         [_progress('connector'), dict(_progress('owned_service'), issuer_instance_id=OTHER)],
         (_progress_args(), _progress_args())),
        ('transactions.jsonl', 7, 131072, 64, [_lookup_observed(), _txnw()],
         (('lookup_observed', *_lookup_observed_args()), ('transaction_witness', *_txnw_args()))),
    )
    decode = codec.decode_public_jsonl_member
    sha256 = codec.hashlib.sha256
    def manifest(index, frame, count, digest=None):
        value = _pm_record()
        value['bundle_id'] = OTHER
        value['members'][index].update(bytes=len(frame), records=count,
                                      sha256=sha256(frame).hexdigest() if digest is None else digest)
        value['total_bytes'] = len(frame)
        return value
    literal = PUBB_CANONICAL_BYTES + b'\n'
    assert len(literal) == 349
    literal_digest = 'c8f1ff2d08cdc7232c8e8564c1977cefacac65d157b5a2f5f02c4a912fc6670a'
    assert sha256(literal).hexdigest() == literal_digest
    assert decode(_wire(manifest(1, literal, 1, literal_digest)), literal, OTHER,
                  'bindings.jsonl', (_public_binding_args(),)) == [_public_binding()]
    for name, index, _, _, records, plan in cases:
        full = b''.join(_wire(record) + b'\n' for record in records)
        for frame, expected, wanted in ((full, plan, records), (b'', (), [])):
            value = manifest(index, frame, len(wanted))
            if not frame:
                assert value['members'][index]['sha256'] == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
            for j, entry in enumerate(value['members']):
                if j != index:
                    entry.update(bytes=1, records=0)  # Other actual files are deliberately unchecked.
            value['total_bytes'] = sum(entry['bytes'] for entry in value['members'])
            wire = _wire(value); before = frame, wire, repr(expected), repr(records)
            first = decode(wire, frame, OTHER, name, expected)
            second = decode(wire, frame, OTHER, name, expected)
            assert first == second == wanted and first is not second
            for a, b, source in zip(first, second, wanted):
                assert a is not b and a is not source
                for key, item in source.items():
                    if type(item) in (dict, list):
                        assert a[key] is not b[key] and a[key] is not item
            if first:
                first[0].clear()
                assert second == wanted
            assert before == (frame, _wire(value), repr(expected), repr(records))


def test_public_jsonl_member_count_and_length():
    cases = (
        ('authority.jsonl', 0, 524288, 128, [_roe(), _lease('reserved'), _event('roe_adopted')],
         (('roe', SUBJECT), ('lease', SUBJECT, OTHER, LEASE_ID), ('event', SUBJECT, None, None, EVENT_ID))),
        ('bindings.jsonl', 1, 131072, 64, [_public_binding(), dict(_public_binding(), subject_id=OTHER)],
         (_public_binding_args(), (OTHER, OTHER))),
        ('observations.jsonl', 3, 131072, 32, [_observation(), _observation('pre_write_reached')],
         (_observation_args(), _observation_args('pre_write_reached'))),
        ('physical.jsonl', 4, 3145728, 1075, [_custody(), _graph_closure(None)],
         (('custody_receipt', *_custody_args()), ('graph_closure_receipt', *_graph_closure_args(None)))),
        ('progress.jsonl', 5, 65536, 64,
         [_progress('connector'), dict(_progress('owned_service'), issuer_instance_id=OTHER)],
         (_progress_args(), _progress_args())),
        ('transactions.jsonl', 7, 131072, 64, [_lookup_observed(), _txnw()],
         (('lookup_observed', *_lookup_observed_args()), ('transaction_witness', *_txnw_args()))),
    )
    decode = codec.decode_public_jsonl_member
    sha256 = codec.hashlib.sha256
    def manifest(index, frame, count, digest=None):
        value = _pm_record()
        value['bundle_id'] = OTHER
        value['members'][index].update(bytes=len(frame), records=count,
                                      sha256=sha256(frame).hexdigest() if digest is None else digest)
        value['total_bytes'] = len(frame)
        return value
    hashes = []
    def no_hash(frame):
        hashes.append(frame)
        raise AssertionError('hash before record count and length checks')
    try:
        codec.hashlib.sha256 = no_hash
        for name, index, byte_cap, record_cap, records, plan in cases:
            frame = b''.join(_wire(record) + b'\n' for record in records)
            for claimed_count, claimed_bytes in ((0, len(frame)), (len(records) + 1, len(frame)),
                                                 (len(records), 0), (len(records), len(frame) - 1),
                                                 (len(records), len(frame) + 1),
                                                 (len(records) + 1, len(frame) + 1)):
                value = manifest(index, frame, claimed_count)
                value['members'][index]['bytes'] = claimed_bytes; value['total_bytes'] = claimed_bytes
                _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_result')
                assert hashes == []
            value = manifest(index, b'', 1)
            _reject(lambda: decode(_wire(value), b'', OTHER, name, ()), 'invalid_result')
            for field, limit in (('bytes', byte_cap), ('records', record_cap)):
                value = manifest(index, frame, len(records)); value['members'][index][field] = limit + 1
                value['total_bytes'] = sum(entry['bytes'] for entry in value['members'])
                _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_value')
            value = manifest(index, frame, len(records)); value['members'].reverse()
            _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_value')
            value = manifest(index, frame, len(records)); value['members'][index]['name'] = 'unknown.jsonl'
            _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_value')
            wire = _wire(manifest(index, frame, len(records)))
            duplicate = wire.replace(b'"total_bytes":', b'"total_bytes":0,"total_bytes":', 1)
            assert len(duplicate) <= 1251
            _reject(lambda: decode(duplicate, frame, OTHER, name, plan), 'invalid_shape')
            assert hashes == []
    finally:
        codec.hashlib.sha256 = sha256


def test_public_jsonl_member_exact_digest():
    cases = (
        ('authority.jsonl', 0, 524288, 128, [_roe(), _lease('reserved'), _event('roe_adopted')],
         (('roe', SUBJECT), ('lease', SUBJECT, OTHER, LEASE_ID), ('event', SUBJECT, None, None, EVENT_ID))),
        ('bindings.jsonl', 1, 131072, 64, [_public_binding(), dict(_public_binding(), subject_id=OTHER)],
         (_public_binding_args(), (OTHER, OTHER))),
        ('observations.jsonl', 3, 131072, 32, [_observation(), _observation('pre_write_reached')],
         (_observation_args(), _observation_args('pre_write_reached'))),
        ('physical.jsonl', 4, 3145728, 1075, [_custody(), _graph_closure(None)],
         (('custody_receipt', *_custody_args()), ('graph_closure_receipt', *_graph_closure_args(None)))),
        ('progress.jsonl', 5, 65536, 64,
         [_progress('connector'), dict(_progress('owned_service'), issuer_instance_id=OTHER)],
         (_progress_args(), _progress_args())),
        ('transactions.jsonl', 7, 131072, 64, [_lookup_observed(), _txnw()],
         (('lookup_observed', *_lookup_observed_args()), ('transaction_witness', *_txnw_args()))),
    )
    decode = codec.decode_public_jsonl_member
    sha256 = codec.hashlib.sha256
    def manifest(index, frame, count, digest=None):
        value = _pm_record()
        value['bundle_id'] = OTHER
        value['members'][index].update(bytes=len(frame), records=count,
                                      sha256=sha256(frame).hexdigest() if digest is None else digest)
        value['total_bytes'] = len(frame)
        return value
    hashes = []
    def observed_hash(frame):
        hashes.append(frame)
        return sha256(frame)
    class BytesSubclass(bytes): pass
    try:
        codec.hashlib.sha256 = observed_hash
        for name, index, byte_cap, _, records, plan in cases:
            frame = b''.join(_wire(record) + b'\n' for record in records)
            good = manifest(index, frame, len(records)); good_wire = _wire(good)
            hashes.clear(); assert decode(good_wire, frame, OTHER, name, plan) == records
            assert len(hashes) == 1 and hashes[0] is frame
            for wrong_digest in ('b' * 64, sha256(frame[:-1]).hexdigest(),
                                 sha256(b'prefix' + frame).hexdigest(), sha256(frame + b'\n').hexdigest(),
                                 sha256(frame * 2).hexdigest(), 'a' * 64):
                value = manifest(index, frame, len(records), wrong_digest)
                # The correct digest on a different, unchecked member cannot satisfy this member.
                value['members'][6]['sha256'] = good['members'][index]['sha256']
                hashes.clear(); _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_result')
                assert len(hashes) == 1 and hashes[0] is frame
            reversed_frame = b''.join(_wire(record) + b'\n' for record in reversed(records))
            assert reversed_frame != frame and len(reversed_frame) == len(frame)
            hashes.clear(); _reject(lambda: decode(good_wire, reversed_frame, OTHER, name, tuple(reversed(plan))),
                                   'invalid_result')
            assert len(hashes) == 1 and hashes[0] is reversed_frame
            lines = tuple(_wire(record) for record in records)
            late_private = b''.join(line + b'\n' for line in lines[:-1]) + _wire(dict(records[-1], RAW_SENTINEL='RAW_SENTINEL')) + b'\n'
            for bad, code in ((b'{\n', 'invalid_result'),
                              (b'{\n' + b''.join(line + b'\n' for line in lines[1:]), 'invalid_encoding'),
                              (b''.join(line + b'\n' for line in lines[:-1]) + b'{\n', 'invalid_encoding'),
                              (b' ' + frame, 'invalid_encoding'), (late_private, 'invalid_shape'),
                              (frame[:-1], 'invalid_encoding'), (b'x' * (byte_cap + 1), 'invalid_encoding'),
                              (BytesSubclass(frame), 'invalid_shape')):
                hashes.clear(); _reject(lambda: decode(good_wire, bad, OTHER, name, plan), code); assert hashes == []
            for bad_plan, code in (([], 'invalid_shape'), (((),), 'invalid_shape'), ((), 'invalid_result')):
                hashes.clear(); _reject(lambda: decode(good_wire, frame, OTHER, name, bad_plan), code); assert hashes == []
            bad_row = list(plan[0]); bad_row[1 if index in (0, 4, 7) else 0] = ''
            bad_plan = (tuple(bad_row),) + plan[1:]
            hashes.clear(); _reject(lambda: decode(good_wire, frame, OTHER, name, bad_plan), 'invalid_value'); assert hashes == []
            wrong_row = list(plan[0]); slot = 1 if index in (0, 4, 7) else 0
            wrong_row[slot] = SUBJECT if wrong_row[slot] == OTHER else OTHER
            wrong_plan = (tuple(wrong_row),) + plan[1:]
            hashes.clear(); _reject(lambda: decode(good_wire, frame, OTHER, name, wrong_plan), 'wrong_subject'); assert hashes == []
            if name == 'observations.jsonl':
                bad_plan = ((OBS_ENGAGEMENT, None, OBS_LEASE, OBS_REFERENCE),) + plan[1:]
                hashes.clear(); _reject(lambda: decode(good_wire, frame, OTHER, name, bad_plan), 'invalid_shape'); assert hashes == []
    finally:
        codec.hashlib.sha256 = sha256


def test_public_jsonl_member_delegation_and_precedence():
    cases = (
        ('authority.jsonl', 0, 524288, 128, [_roe(), _lease('reserved'), _event('roe_adopted')],
         (('roe', SUBJECT), ('lease', SUBJECT, OTHER, LEASE_ID), ('event', SUBJECT, None, None, EVENT_ID))),
        ('bindings.jsonl', 1, 131072, 64, [_public_binding(), dict(_public_binding(), subject_id=OTHER)],
         (_public_binding_args(), (OTHER, OTHER))),
        ('observations.jsonl', 3, 131072, 32, [_observation(), _observation('pre_write_reached')],
         (_observation_args(), _observation_args('pre_write_reached'))),
        ('physical.jsonl', 4, 3145728, 1075, [_custody(), _graph_closure(None)],
         (('custody_receipt', *_custody_args()), ('graph_closure_receipt', *_graph_closure_args(None)))),
        ('progress.jsonl', 5, 65536, 64,
         [_progress('connector'), dict(_progress('owned_service'), issuer_instance_id=OTHER)],
         (_progress_args(), _progress_args())),
        ('transactions.jsonl', 7, 131072, 64, [_lookup_observed(), _txnw()],
         (('lookup_observed', *_lookup_observed_args()), ('transaction_witness', *_txnw_args()))),
    )
    decode = codec.decode_public_jsonl_member
    sha256 = codec.hashlib.sha256
    def manifest(index, frame, count, digest=None):
        value = _pm_record()
        value['bundle_id'] = OTHER
        value['members'][index].update(bytes=len(frame), records=count,
                                      sha256=sha256(frame).hexdigest() if digest is None else digest)
        value['total_bytes'] = len(frame)
        return value
    original_manifest = codec.decode_public_manifest_claims
    originals = (codec.decode_public_authority_jsonl, codec.decode_public_bindings_jsonl, codec.decode_public_observations_jsonl, codec.decode_public_physical_jsonl, codec.decode_progress_jsonl, codec.decode_public_transactions_jsonl)
    calls, results = [], []
    def manifest_spy(frame, bundle):
        calls.append(('manifest', frame, bundle))
        return original_manifest(frame, bundle)
    def selected_spy(name, decoder):
        def invoke(frame, plan):
            calls.append((name, frame, plan))
            result = decoder(frame, plan); results.append(result)
            return result
        return invoke
    def hash_spy(frame):
        calls.append(('hash', frame))
        return sha256(frame)
    class HostileStr(str):
        def __hash__(self): raise AssertionError('name hash hook')
        def __eq__(self, other): raise AssertionError('name comparison hook')
    try:
        codec.decode_public_manifest_claims = manifest_spy
        (codec.decode_public_authority_jsonl, codec.decode_public_bindings_jsonl, codec.decode_public_observations_jsonl, codec.decode_public_physical_jsonl, codec.decode_progress_jsonl, codec.decode_public_transactions_jsonl) = tuple(selected_spy(case[0], decoder) for case, decoder in zip(cases, originals))
        codec.hashlib.sha256 = hash_spy
        for name, index, _, _, records, plan in cases:
            frame = b''.join(_wire(record) + b'\n' for record in records)
            value = manifest(index, frame, len(records)); wire = _wire(value)
            calls.clear(); results.clear(); answer = decode(wire, frame, OTHER, name, plan)
            assert answer is results[0] and answer == records
            assert calls == [('manifest', wire, OTHER), (name, frame, plan), ('hash', frame)]
            assert calls[0][1] is wire and calls[1][1] is frame and calls[1][2] is plan and calls[2][1] is frame
            calls.clear(); error = _reject(lambda: decode(b'{', object(), OTHER, name, []), 'invalid_encoding')
            assert calls == [('manifest', b'{', OTHER)] and error.__cause__ is None and error.__context__ is None
            wrong_subject = dict(value, bundle_id=SUBJECT)
            calls.clear(); _reject(lambda: decode(_wire(wrong_subject), object(), OTHER, name, []), 'wrong_subject')
            assert len(calls) == 1 and calls[0][0] == 'manifest'
            incoherent = dict(value, total_bytes=value['total_bytes'] + 1)
            calls.clear(); _reject(lambda: decode(_wire(incoherent), object(), OTHER, name, []), 'invalid_result')
            assert len(calls) == 1 and calls[0][0] == 'manifest'
            calls.clear(); _reject(lambda: decode(wire, object(), OTHER, name, []), 'invalid_shape')
            assert calls == [('manifest', wire, OTHER), (name, calls[1][1], [])]
            value['members'][index]['records'] = len(records) + 1
            calls.clear(); _reject(lambda: decode(_wire(value), frame, OTHER, name, plan), 'invalid_result')
            assert len(calls) == 2 and calls[-1][0] == name
        for bundle, name, code in ((None, 'unknown', 'invalid_shape'), ('', None, 'invalid_value')):
            calls.clear(); _reject(lambda: decode(object(), object(), bundle, name, object()), code); assert calls == []
        for name in (None, 1, [], {}, HostileStr('bindings.jsonl')):
            calls.clear(); _reject(lambda: decode(object(), object(), OTHER, name, object()), 'invalid_shape'); assert calls == []
        for name in ('context.json', 'result.json', 'manifest.json', '', 'Bindings.jsonl',
                     './bindings.jsonl', '../bindings.jsonl', '/bindings.jsonl', 'unknown', '\u00e9', 'x' * 4096):
            calls.clear(); _reject(lambda: decode(object(), object(), OTHER, name, object()), 'invalid_value'); assert calls == []
        # Instrument only the wrapper's count-before-length boundary; fake delegates avoid parsing the sentinel.
        order = []
        class LengthObserved:
            def __len__(self): order.append('length'); return 7
        buffer = LengthObserved(); parsed = [{}]
        value = manifest(1, b'', 2, 'a' * 64)
        codec.decode_public_manifest_claims = lambda *args: value
        codec.decode_public_bindings_jsonl = lambda *args: parsed
        calls.clear(); _reject(lambda: decode(b'', buffer, OTHER, 'bindings.jsonl', ()), 'invalid_result')
        assert order == [] and calls == []
        value['members'][1]['records'] = 1
        _reject(lambda: decode(b'', buffer, OTHER, 'bindings.jsonl', ()), 'invalid_result')
        assert order == ['length'] and calls == []
    finally:
        codec.decode_public_manifest_claims = original_manifest
        (codec.decode_public_authority_jsonl, codec.decode_public_bindings_jsonl, codec.decode_public_observations_jsonl, codec.decode_public_physical_jsonl, codec.decode_progress_jsonl, codec.decode_public_transactions_jsonl) = originals
        codec.hashlib.sha256 = sha256


def test_public_archive_selector_lengths_are_checked():
    member = 'observations.jsonlX'
    physical = 'recovery_fixed_failure_receiptX'
    expected = ((physical, *_graph_closure_args()),)
    measured = []

    def record_length(value):
        if value is member or value is physical:
            measured.append(value)
        return len(value)

    codec.len = record_length
    try:
        _reject(lambda: codec.decode_public_jsonl_member(b'', b'', SUBJECT, member, ()), 'invalid_value')
        _reject(lambda: codec.decode_public_physical_jsonl(b'', expected), 'invalid_value')
    finally:
        del codec.len

    assert measured == [member, physical]


def _a07_header(size):
    return (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '
            + str(size).encode('ascii') + b'\r\nConnection: close\r\n\r\n')


def _a07_check(label, frame, closed, kind, reason, header_bytes, body_bytes):
    parsed = http.classify_response(frame, closed)
    # Overruns are lower bounds. A total overrun precedes header/body parsing.
    assert type(parsed) is http.ResponseClassification, label
    assert parsed._fields == ('kind', 'reason', 'total_bytes', 'header_bytes', 'body_bytes'), label
    assert all(type(count) is int for count in parsed[2:]), label
    assert parsed == (kind, reason, min(len(frame), 2049), header_bytes, body_bytes), label
    return parsed


def test_s43_a07():
    """G2 only. Synthetic closure input and codec examples cannot prove an exchange."""
    ready = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
    degraded = b'{"public_service_identifier":"recon-owned-status-v1","status":"degraded"}'
    zero = b'\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    header = _a07_header(70)
    controls = (
        (header, ready, 'ready'),
        (_a07_header(73), degraded, 'degraded'),
        (b'HTTP/1.1 401 Unauthorized' + zero, b'', 'authentication_refused'),
        (b'HTTP/1.1 403 Forbidden' + zero, b'', 'authorization_refused'),
    )
    for head, body, outcome in controls:
        frame = head + body
        _a07_check(outcome, frame, True, outcome, 'none', len(head), len(body))
        _a07_check(outcome, frame, False, 'interrupted_unknown', 'missing_closure',
                   len(head), len(body))
        for cut in range(len(frame)):
            reason = 'incomplete_header' if cut < len(head) else 'body_or_framing'
            _a07_check((outcome, cut), frame[:cut], True, 'invalid_response', reason,
                       min(cut, len(head)), max(0, cut - len(head)))

    # Fixed gzip member of the ready body (mtime=0). No decoder needed in this test.
    compressed = bytes.fromhex(
        '1f8b08000000000002ffab562a284dcac94c8e2f4e2d2acb4c4e8dcf4c49cd2b'
        'c94ccb4c2d52b2522a4a4dcecfd3cd2fcf4b4dd12d2e492c292dd62d3354d251'
        '82b0c10a12532a956a01f1ab2ee546000000')
    gzip_header = header.replace(b'Content-Length: 70',
                                 b'Content-Encoding: gzip\r\nContent-Length: 82')
    chunk_header = header.replace(b'Content-Length: 70', b'Transfer-Encoding: chunked')
    chunk_body = b'46\r\n' + ready + b'\r\n0\r\n\r\n'
    long_header = b'HTTP/1.1 200 OK\r\nX: ' + b'x' * 1001 + b'\r\n\r\n'
    assert len(compressed) == 82 and len(long_header) == 1025
    invalid = ('invalid_response', 'body_or_framing')
    unsupported = ('unsupported_response', 'noncanonical_frame')
    cases = (
        ('malformed_json', _a07_header(10) + b'{"status":', invalid, 90, 10),
        ('unknown_schema', _a07_header(17) + b'{"other":"ready"}', invalid, 90, 17),
        ('duplicate_field', _a07_header(87) + ready[:-1] + b',"status":"ready"}', invalid, 90, 87),
        ('header_over_cap', long_header, ('limit_exceeded', 'header_cap'), 1025, 0),
        ('body_over_cap', _a07_header(257) + b'x' * 257, ('limit_exceeded', 'body_cap'), 91, 257),
        ('partial_headers', header[:49], ('invalid_response', 'incomplete_header'), 49, 0),
        ('partial_body', header + ready[:-1], invalid, 90, 69),
        ('chunked', chunk_header + chunk_body, unsupported, len(chunk_header), len(chunk_body)),
        ('compressed', gzip_header + compressed, unsupported, len(gzip_header), 82),
        ('trailing_data', header + ready + b'!', invalid, 90, 71),
        ('invalid_utf8', _a07_header(1) + b'\xff', invalid, 89, 1),
        ('unexpected_http_status', b'HTTP/1.1 500 Error' + zero, unsupported, 60, 0),
    )
    expected = sorted(variant for parent, variant, _ in CCX_MAPPINGS if parent == 'S4-A07')
    assert sorted(row[0] for row in cases) == expected
    assert len(cases) == len(set(expected)) == len({row[1] for row in cases}) == 12
    for label, frame, (kind, reason), h, b in cases:
        assert len(frame) == h + b, label
        parsed = _a07_check(label, frame, True, kind, reason, h, b)
        _a07_check(label, frame, False, kind, reason, h, b)
        # Check grammar independently of any guard. Other counters remain unknown.
        _progress_accept(dict(_progress(), stage='exchange', plaintext_response_bytes=parsed.total_bytes))
        record = _record((parsed.kind, None, None, None))
        wire = _wire(record)
        assert codec.encode_public_result(record, SUBJECT) == wire, label
        assert codec.decode_public_result(wire, SUBJECT) == record, label
        _reject_record(dict(record, detail='RAW_SENTINEL'), 'invalid_shape')
        _reject_record(dict(record, http_status=200), 'invalid_result')

    # At the cap, malformed syntax still fails on its own merits. Above it the
    # first applicable cap takes precedence, including when the overrun exceeds one.
    for delta in (-1, 0, 1, 2):
        h, b, total = 1024 + delta, 256 + delta, 2048 + delta
        framed = long_header[:20] + b'x' * (h - 24) + b'\r\n\r\n'
        if delta <= 0:
            _a07_check(h, framed, True, *unsupported, h, 0)
            _a07_check(b, _a07_header(b) + b'x' * b, True, *invalid, 91, b)
            _a07_check(total, b'x' * total, True, 'limit_exceeded', 'header_cap', 1025, 0)
        else:
            _a07_check(h, framed, True, 'limit_exceeded', 'header_cap', 1025, 0)
            _a07_check(b, _a07_header(b) + b'x' * b, True, 'limit_exceeded', 'body_cap', 91, 257)
            over = _a07_check(total, b'x' * total, True, 'limit_exceeded', 'response_cap', 0, 0)
            _progress_reject(dict(_progress(), stage='exchange',
                                  plaintext_response_bytes=over.total_bytes), 'invalid_result')


def _v02_example(mapping, index, *, status='failed', python_pin='d' * 64, cli_pin='e' * 64,
                 with_progress=False, runtime_lock='c' * 64):
    """In-memory public metadata only. No original reader runs or transcript."""
    case = f'00000000-0000-4000-8000-{index:012x}'
    bundle = f'11111111-1111-4111-8111-{index:012x}'
    context = _wire(dict(_ccx_record(mapping, status=status), case_id=case, bundle_id=bundle,
                         runtime_lock_sha256=runtime_lock))
    result = _wire(_record(('interrupted_unknown', None, None, None)))
    progress = _wire(dict(_progress(), runtime_lock_sha256=runtime_lock)) + b'\n' if with_progress else b''
    count = 4 if with_progress else 3
    manifest = _pm_record()
    manifest['bundle_id'] = bundle
    for entry in manifest['members']:
        data = {'context.json': context, 'result.json': result,
                'progress.jsonl': progress}.get(entry['name'], b'')
        entry.update(bytes=len(data), records=int(bool(data)), sha256=hashlib.sha256(data).hexdigest())
    manifest['context_sha256'] = hashlib.sha256(context).hexdigest()
    manifest['total_bytes'] = len(context) + len(result) + len(progress)
    manifest_bytes = _wire(manifest)
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    pair = tuple(_wire(dict(_rr_record(kind=kind), bundle_id=bundle, manifest_sha256=digest,
                            record_count=count, reader_code_sha256=pin))
                 for kind, pin in (('python', python_pin), ('cli', cli_pin)))
    return (mapping, case, bundle, digest, count, python_pin, cli_pin), (context, manifest_bytes, *pair)


def test_s43_v02():
    """G2 checks claims only. Replay cannot reconstruct secret-bearing transcripts."""
    by_node = {row[2]: row for row in CCX_MAPPINGS}
    shared = [row for row in CCX_MAPPINGS if row[:2] in (('S4-K01', 'terminal'), ('S4-A01', 'terminal'))]
    assert len(CCX_MAPPINGS) == 90 and len(by_node) == 89
    assert len(shared) == 2 and shared[0][2] == shared[1][2]
    assert sum(mapping[0].startswith('S43-AUTH') for mapping in by_node.values()) == 10
    # Choose the shared observation once. A caller can select either exact alias.
    mappings = [shared[0]] + [m for node, m in by_node.items() if node != shared[0][2]]
    plan, claims = zip(*(_v02_example(row, n) for n, row in enumerate(mappings, 1)))
    check = inspector.reader_inventory_claims_match
    assert check(plan, claims) is True
    assert check(plan[::-1], claims[::-1]) is True
    assert check(plan, claims[::-1]) is False
    alias, alias_frames = _v02_example(shared[1], 90, status='interrupted_unknown', cli_pin='d' * 64)
    assert check((alias, *plan[1:]), (alias_frames, *claims[1:])) is True
    # Even locally coherent rows cannot replace another node or reuse a bundle.
    assert check((*plan[:-1], alias), (*claims[:-1], alias_frames)) is False
    repeated, repeated_frames = _v02_example(mappings[1], 1)
    assert check((plan[0], repeated, *plan[2:]), (claims[0], repeated_frames, *claims[2:])) is False
    assert check(plan[:-1], claims[:-1]) is False
    assert check((*plan, alias), (*claims, alias_frames)) is False
    assert check(plan, claims[:-1]) is False
    assert check(plan[:-1], claims) is False
    assert check(plan, (*claims[:-1], claims[0])) is False

    def reject(expected, frames):
        # Boolean assertions avoid displaying any supplied frames on failure.
        if check((expected, *plan[1:]), (frames, *claims[1:])) is not False:
            pytest.fail('inconsistent reader inventory accepted', pytrace=False)

    class Hook(tuple):
        def __len__(self):
            raise AssertionError('untrusted length')

        def __iter__(self):
            raise AssertionError('untrusted iterator')

    first, frames = plan[0], claims[0]
    assert check(Hook(plan), claims) is False
    assert check(plan, Hook(claims)) is False
    for bad in ((), None, list(first), Hook(first), first[:-1], (*first, 0)):
        reject(bad, frames)
    for bad in ((), None, list(frames), Hook(frames), frames[:-1], (*frames, frames[2])):
        reject(first, bad)
    for pos, bad in ((0, shared[1]), (0, Hook(shared[0])), (0, ('x' * 10000, '', '')),
                     (1, plan[1][1]), (2, plan[1][2]), (2, None), (3, 'a' * 64),
                     (4, 3.0), (4, True), (4, 4), (5, first[6]), (6, first[5])):
        reject((*first[:pos], bad, *first[pos + 1:]), frames)
    for pos, frame in enumerate(frames):
        for bad in (claims[1][pos], bytearray(frame), b'', b' ' + frame, b'X' * 4097):
            reject(first, (*frames[:pos], bad, *frames[pos + 1:]))
    for pos in (2, 3):
        for change in (dict(member_count=8), dict(record_count=0), dict(record_count=4),
                       dict(reader_code_sha256='f' * 64), dict(manifest_sha256='f' * 64)):
            bad = _wire(dict(json.loads(frames[pos]), **change))
            reject(first, (*frames[:pos], bad, *frames[pos + 1:]))
        reject(first, (*frames[:pos], frames[5 - pos], *frames[pos + 1:]))
        for status in ('invalid', 'unavailable'):
            failed = dict(json.loads(frames[pos]), status=status, reason='schema',
                          bundle_id=None, manifest_sha256=None, member_count=0, record_count=0)
            wire = _wire(failed)
            assert codec.decode_reader_receipt_record(wire, None) == failed
            reject(first, (*frames[:pos], wire, *frames[pos + 1:]))

    # Equal code pins are allowed. They cannot make one reader stand in for both.
    reject(alias, (*alias_frames[:2], alias_frames[3], alias_frames[2]))
    extended, actual = _v02_example(shared[0], 1, with_progress=True)
    assert check((extended, *plan[1:]), (actual, *claims[1:])) is True
    # Two individually valid, agreeing readers can still contradict other metadata.
    for fault in ('record_total', 'context_hash', 'context_size', 'result_empty',
                  'result_count', 'context_count', 'unbound_manifest', 'missing_records',
                  'missing_bytes', 'short_line', 'oversize_line', 'empty_hash', 'progress_limit'):
        manifest = json.loads(actual[1])
        context, progress, result = (manifest['members'][i] for i in (2, 5, 6))
        if fault == 'context_hash':
            context['sha256'] = manifest['context_sha256'] = 'f' * 64
        if fault == 'context_size':
            context['bytes'] -= 1
        if fault == 'result_empty':
            result['bytes'] = 0
        if fault == 'result_count':
            result['records'] = 0
        if fault == 'context_count':
            context['records'] = 0
        if fault == 'missing_records':
            progress['records'] = 0
        if fault == 'missing_bytes':
            progress['bytes'] = 0
        if fault == 'short_line':
            progress['bytes'] = 2
        if fault == 'oversize_line':
            progress['bytes'] = 3074
        if fault == 'empty_hash':
            manifest['members'][0]['sha256'] = 'f' * 64
        if fault == 'progress_limit':
            progress['records'] = 49
        manifest['total_bytes'] = sum(e['bytes'] for e in manifest['members'])
        raw = _wire(manifest)
        digest = 'a' * 64 if fault == 'unbound_manifest' else hashlib.sha256(raw).hexdigest()
        count = 5 if fault == 'record_total' else 1 + sum(e['records'] for e in manifest['members'])
        pair = tuple(_wire(dict(json.loads(receipt), manifest_sha256=digest, record_count=count))
                     for receipt in actual[2:])
        if check(((*extended[:3], digest, count, *extended[5:]), *plan[1:]),
                 ((actual[0], raw, *pair), *claims[1:])) is not False:
            pytest.fail(f'accepted contradictory metadata ({fault})', pytrace=False)


def _v02_inventory():
    # The two terminal labels describe a single native observation.
    by_node = {mapping[2]: mapping for mapping in CCX_MAPPINGS}
    return [_v02_example(mapping, i) for i, mapping in enumerate(by_node.values(), 1)]


def _v02_member(pair, name, data, *, size=None, records=1):
    """Keep both readers and their independent selection consistent with the new manifest."""
    expected, frames = pair
    manifest = json.loads(frames[1])
    member, = (entry for entry in manifest['members'] if entry['name'] == name)
    member.update(sha256=hashlib.sha256(data).hexdigest(), records=records,
                  bytes=len(data) if size is None else size)
    manifest['total_bytes'] = sum(entry['bytes'] for entry in manifest['members'])
    count = 1 + sum(entry['records'] for entry in manifest['members'])
    raw = _wire(manifest)
    digest = hashlib.sha256(raw).hexdigest()
    readers = tuple(_wire(dict(json.loads(frame), record_count=count, manifest_sha256=digest))
                    for frame in frames[2:])
    return ((*expected[:3], digest, count, *expected[5:]), (frames[0], raw, *readers))


def _v02_compare(rows, expected):
    for order in (rows, rows[::-1]):
        if inspector.reader_inventory_claims_match(*zip(*order)) is not expected:
            pytest.fail('unexpected inventory consistency decision', pytrace=False)


@pytest.mark.parametrize('change', ['relations', 'too_small', 'gap', 'too_large', 'empty_digest'])
def test_v02_inventory_result_sizes(change):
    rows = _v02_inventory()
    results = [_wire(_record(row)) for row in RELATIONS]
    sizes = {len(data) for data in results}
    if change == 'relations':
        for i, data in enumerate(results):
            rows[i] = _v02_member(rows[i], 'result.json', data)
    else:
        # Use an independent digest, so a conflict with another bundle cannot
        # mask the singleton size check. Include a hole between valid sizes.
        gap = next(n for n in range(min(sizes), max(sizes)) if n not in sizes)
        size = {'too_small': min(sizes) - 1, 'gap': gap, 'too_large': 1024,
                'empty_digest': len(results[0])}[change]
        data = b'' if change == 'empty_digest' else results[0]
        rows[-1] = _v02_member(rows[-1], 'result.json', data, size=size)
    _v02_compare(rows, change == 'relations')


@pytest.mark.parametrize('name,example', [
    ('authority.jsonl', _event), ('bindings.jsonl', _public_binding),
    ('observations.jsonl', _observation), ('physical.jsonl', _termination),
    ('progress.jsonl', _progress), ('transactions.jsonl', _lookup_observed),
])
@pytest.mark.parametrize('change', ['consistent', 'too_short', 'empty_digest'])
def test_v02_inventory_lines(name, example, change):
    rows = _v02_inventory()
    line = _wire(example()) + b'\n'
    data = b'' if change == 'empty_digest' else line
    size = 3 if change == 'too_short' else len(line)
    rows[0] = _v02_member(rows[0], name, data, size=size)
    _v02_compare(rows, change == 'consistent')


@pytest.mark.parametrize('change', [
    'repeat', 'other_digest', 'size', 'count', 'other_member', 'other_schema', 'result_size',
])
def test_v02_inventory_repeated_content(change):
    rows = _v02_inventory()
    if change == 'result_size':
        # Both sizes occur in the result grammar. Only the repeated digest
        # exposes their disagreement, even when the two bundles are far apart.
        result = _wire(_record(RELATIONS[0]))
        rows[0] = _v02_member(rows[0], 'result.json', result)
        rows[-1] = _v02_member(rows[-1], 'result.json', result, size=len(_wire(_record(RELATIONS[1]))))
    else:
        first, second = (_wire(_progress(role)) + b'\n' for role in ('connector', 'operation_worker'))
        data = first + second
        assert len(data) < 3073
        rows[0] = _v02_member(rows[0], 'progress.jsonl', data, records=2)
        # Every nonempty JSONL family has disjoint schema versions. Compare
        # both different-size and identical-size cross-family claims.
        name = 'observations.jsonl' if change in ('other_member', 'other_schema') else 'progress.jsonl'
        size = len(data) + int(change in ('size', 'other_member'))
        if change == 'other_digest':
            data = second + first
        rows[-1] = _v02_member(rows[-1], name, data, size=size, records=1 if change == 'count' else 2)
    _v02_compare(rows, change in ('repeat', 'other_digest'))
    # A failed comparison must never poison a later, independent call.
    if change in ('size', 'count', 'result_size'):
        rows[0] = _v02_inventory()[0]
        _v02_compare(rows, True)



@pytest.mark.parametrize('change', ['line_framing', 'separate_pins'])
def test_v02_inventory_digest_domains(change):
    rows = _v02_inventory()
    expected, frames = rows[0]
    if change == 'line_framing':
        # Exact context bytes have no trailing LF. A nonempty JSONL member
        # cannot claim the same bytes even with equal length and record count.
        rows[0] = _v02_member(rows[0], 'bindings.jsonl', frames[0])
    else:
        # A code pin is outside the inventory of payload byte counts.
        pin = hashlib.sha256(b'').hexdigest()
        receipt = _wire(dict(json.loads(frames[2]), reader_code_sha256=pin))
        rows[0] = ((*expected[:5], pin, expected[6]), (frames[0], frames[1], receipt, frames[3]))
    _v02_compare(rows, change == 'separate_pins')



def test_v02_inventory_progress_lock():
    rows = _v02_inventory()
    first, last = rows[0][0][0], rows[-1][0][0]
    rows[-1] = _v02_example(last, len(rows), runtime_lock='f' * 64)
    _v02_compare(rows, True)  # Empty progress and identical results across locks.
    rows[0] = _v02_example(first, 1, with_progress=True)
    rows[-1] = _v02_example(last, len(rows), with_progress=True, runtime_lock='f' * 64)
    _v02_compare(rows, True)  # Distinct nonempty progress under different locks.
    shared = _wire(dict(_progress(), runtime_lock_sha256='c' * 64)) + b'\n'
    rows[-1] = _v02_member(rows[-1], 'progress.jsonl', shared)
    _v02_compare(rows, False)  # Same bytes would have to carry two different locks.
    rows[-1] = _v02_example(last, len(rows), with_progress=True)
    _v02_compare(rows, True)


@pytest.mark.parametrize('parent,physical,transactions', [
    ('S43-AUTH01', 1072, 51), ('S43-AUTH02', 1070, 50),
    ('S43-AUTH03', 1070, 50), ('S43-AUTH04', 1070, 50),
])
@pytest.mark.parametrize('member,width', [
    ('physical.jsonl', 2049), ('transactions.jsonl', 2049), ('progress.jsonl', 1025),
])
@pytest.mark.parametrize('boundary', ['count', 'single_bytes', 'full_bytes'])
def test_v02_inventory_profile_limits(parent, physical, transactions, member, width, boundary):
    # Only metadata is compared. Exact aggregate limits cannot validate unseen lines.
    limit = {'physical.jsonl': physical, 'transactions.jsonl': transactions, 'progress.jsonl': 48}[member]
    count = 1 if boundary == 'single_bytes' else limit
    rows = _v02_inventory()
    index, = (i for i, row in enumerate(rows) if row[0][0][0] == parent)
    status = 'interrupted_unknown' if boundary == 'single_bytes' else 'failed'
    original = _v02_example(rows[index][0][0], index + 1, status=status)
    data = member.encode('ascii')  # Unique digest input, never a record or reader output.
    rows[index] = _v02_member(original, member, data, records=count, size=count * width)
    _v02_compare(rows, True)
    rows[index] = _v02_member(original, member, data, records=count + int(boundary == 'count'),
                              size=count * width + int(boundary != 'count'))
    _v02_compare(rows, False)


@pytest.mark.parametrize('member,count,size', [
    ('physical.jsonl', 1075, 1075 * 2049 + 1),
    ('transactions.jsonl', 64, 131072),
    ('progress.jsonl', 48, 48 * 1025 + 1),
])
def test_v02_inventory_ordinary_limits(member, count, size):
    rows = _v02_inventory()
    index, = (i for i, row in enumerate(rows) if row[0][0][0] == 'S43-AUTH05')
    rows[index] = _v02_member(rows[index], member, member.encode('ascii'), records=count, size=size)
    _v02_compare(rows, True)


def _v02_binding_lines():
    for kind in PUBB_KINDS:
        for n in range(len(PUBB_IDS) + 1):
            yield _wire(dict(_public_binding(), kind=kind, related_ids=list(PUBB_IDS[:n]))) + b'\n'


def test_v02_inventory_binding_shapes():
    lines = list(_v02_binding_lines())
    sizes = set(map(len, lines))
    assert (len(lines), len(sizes), min(sizes), max(sizes)) == (60, 48, 269, 708)
    rows = _v02_inventory()
    for i, line in enumerate(lines):
        rows[i] = _v02_member(rows[i], 'bindings.jsonl', line)
    _v02_compare(rows, True)

    # Test every allowed count in one inventory, including zero. Mix line
    # lengths, with distinct record IDs even when the shape repeats.
    rows = _v02_inventory()
    data = b''
    for n in range(65):
        rows[n] = _v02_member(rows[n], 'bindings.jsonl', data, records=n)
        if n < 64:
            record_id = f'00000000-1234-4234-9234-{n:012x}'
            data += lines[n % len(lines)].replace(OTHER.encode(), record_id.encode())
    _v02_compare(rows, True)


@pytest.mark.parametrize('count,claimed', [
    (1, 268), (1, 271), (1, 709), (2, 700), (2, 1415),
    (64, 269 * 64 - 1), (64, 708 * 64 - 1), (64, 708 * 64 + 1),
])
def test_v02_inventory_binding_impossible_totals(count, claimed):
    # Recompute the manifest, both reader receipts and independent pins.
    # A total possible for a different count must still be refused.
    rows = _v02_inventory()
    longest = max(_v02_binding_lines(), key=len)
    data = b''.join(longest.replace(OTHER.encode(), f'00000000-1234-4234-9234-{i:012x}'.encode())
                    for i in range(count))
    assert len(data) == 708 * count
    rows[0] = _v02_member(rows[0], 'bindings.jsonl', data, records=count)
    _v02_compare(rows, True)
    rows[0] = _v02_member(rows[0], 'bindings.jsonl', data, size=claimed, records=count)
    _v02_compare(rows, False)


def test_v02_inventory_binding_digest_domain():
    # Equal feasible lengths isolate the single-object versus JSONL digest check.
    rows = _v02_inventory()
    lines = {len(line): line for line in _v02_binding_lines()}
    i, context = next((i, frames[0]) for i, (_, frames) in enumerate(rows) if len(frames[0]) in lines)
    rows[i] = _v02_member(rows[i], 'bindings.jsonl', lines[len(context)])
    _v02_compare(rows, True)
    rows[i] = _v02_member(rows[i], 'bindings.jsonl', context)
    _v02_compare(rows, False)


def _linux_only_portable(test):
    if sys.platform != 'linux':
        return pytest.mark.integration(test)
    return test


@_linux_only_portable
def test_s43_p02(tmp_path):
    """Offline entrypoint boundaries only. No physical denied-access witness."""
    import test_secure_synthetic_custody_runtime as runtime

    for variant in ('legacy_json', 'legacy_markdown', 'ambient_credentials'):
        root = tmp_path / variant
        root.mkdir(mode=0o700)
        original = copies._source(root)
        context = json.loads((original / 'context.json').read_bytes())
        context.update(parent_id='S4-P02', variant_id=variant,
                       node_id=f'tests/test_secure_synthetic_custody_linux.py::test_s43_p02[{variant}]')
        copies._write(original / 'context.json',
                      codec.encode_case_context_record(context, copies.CASE, copies.BUNDLE))
        copies._manifest_for(original)
        before = copies._original_snapshot(original)
        runtime.check_legacy_separation(root, variant, copies.CASE, copies.BUNDLE, copies.OPERATION)
        if copies._original_snapshot(original) != before:
            pytest.fail('original changed during legacy separation check', pytrace=False)


@_linux_only_portable
@pytest.mark.parametrize('variant', [
    'distinct_actions_final_allowance',
    'concurrent_generation_writers', 'broker_restart_after_completion_before_ack',
    'broker_restart_after_reservation', 'broker_restart_after_release',
    'reservation_commit_failure', 'release_commit_failure', 'completion_commit_failure',
    'audit_failure_before_release', 'audit_failure_after_release',
])
def test_s43_authority(tmp_path, monkeypatch, variant):
    """Offline G2. No live owner, runtime or physical evidence."""
    import test_secure_synthetic_custody_authority as store

    if variant == 'distinct_actions_final_allowance':
        for first, second in ((0, 1), (1, 0)):
            root = tmp_path / str(first)
            root.mkdir(mode=0o700)
            with monkeypatch.context() as patch:
                trace, observed = store.check_last_action(root, patch, first)
            assert trace == [
                (first, 'BEGIN IMMEDIATE;'), (first, 'budget', 1), (first, 'COMMIT;'),
                (first, 'BEGIN;'), (first, 'ROLLBACK;'), (first, 'confirmed'),
                (second, 'BEGIN IMMEDIATE;'), (second, 'budget', 0), (second, 'ROLLBACK;'),
            ]
            assert observed['reservation_count'] == observed['budgets']['actions'] == 1
            assert observed['next_reservation_fits'] is False
        return

    faults = {
        'reservation_commit_failure': ('allowance_reserved', 1021, (1019,)),
        'release_commit_failure': ('credential_released', 1025, (1023,)),
        'completion_commit_failure': ('lease_closed', 1037, (1033, 1036)),
        'audit_failure_before_release': ('credential_released', 1025, (1023,)),
        'audit_failure_after_release': ('exchange_observed', 1029, (1027,)),
    }
    if variant in faults:
        stage, call, attempted = faults[variant]
        uid = copies._progress_id
        modes = ('audit',) if variant.startswith('audit_') else ('busy', 'lost_return')
        outcomes = {}
        expected = {}
        for fault in modes:
            root = tmp_path / fault
            root.mkdir(mode=0o700)
            plan = copies.fault_expectations(variant, fault)
            ids = iter(copies.OPERATION if n == 1006 else uid(n) for n in range(1001, call + 1))
            with monkeypatch.context() as patch:
                history, call_id, event_ids = store.check_fault_boundary(root, patch, stage, fault, ids)
            assert next(ids, None) is None
            assert call_id == uid(call) and tuple(event_ids) == tuple(uid(i) for i in attempted)
            outcomes[fault] = copies.check_fault_copies(root, plan, variant, fault, history, call, attempted)
            statuses = {
                'retained': 'structural_consistency', 'null_result': 'structural_consistency',
                'reversed_barriers': 'ordering', 'tied_ordinals': 'ordering',
                'contradictory_status': 'identity', 'early_terminal': 'ordering',
            }
            if fault == 'lost_return':
                statuses['mixed_allocations'] = 'identity'
                if stage in ('credential_released', 'lease_closed'):
                    outcomes['indirect'] = copies.check_fault_links(root, variant, history)
                    expected['indirect'] = {
                        'single': 'structural_consistency', 'extra': 'identity',
                        'refused': 'identity', 'other_method': 'identity', 'reused': 'identity',
                        'committed': 'structural_consistency', 'wrong_subject': 'identity',
                        'wrong_allocation': 'identity',
                        'wrong_position': 'identity' if stage == 'credential_released' else 'ordering',
                    }
                    if stage == 'lease_closed':
                        outcomes['exchange'] = copies.check_fault_links(root, variant, history, exchange_only=True)
                        expected['exchange'] = expected['indirect']
            if stage == 'lease_closed' and fault == 'lost_return':
                statuses.update(unconfirmed_success='identity', wrong_digest='identity',
                                unrelated_uncertainty='identity')
                partial = copies.check_fault_partials(root, variant, history)
                allowed = 'structural_consistency'
                expected['partial'] = {
                    'selected_pair': allowed, 'separate_failure': allowed, 'other_call': 'identity',
                    'other_writer': 'identity', 'split_ack': 'identity', 'foreign_lease': 'identity',
                    'uncharged_ids': allowed, 'only_recorded': allowed, 'wrong_visible_pair': 'identity',
                    'missing_digest_input': 'identity', 'third_insert': 'ordering',
                    'prefix_reversed': allowed, 'early_result': 'identity', 'prior_claim': 'identity',
                    'unmatched_status': 'identity', 'lookup_mismatch': 'identity',
                }
                outcomes['partial'] = partial
            expected[fault] = {name: (value, value) for name, value in statuses.items()}
        assert outcomes == expected
        return

    if variant in ('broker_restart_after_reservation', 'broker_restart_after_release'):
        released = variant == 'broker_restart_after_release'
        plan = copies.interrupted_expectations(released)
        identifiers = iter(copies.OPERATION if n == 1006 else copies._progress_id(n)
                           for n in range(1001, 1037 if released else 1033))
        with monkeypatch.context() as patch:
            history, reader = store.check_interrupted_owner(tmp_path, patch, released, identifiers)
        assert next(identifiers, None) is None
        pairs, partial = copies.check_interrupted_copies(tmp_path, plan, history, reader, released)
        allowed = 'structural_consistency'
        rejected = ('identity', 'identity')
        assert (pairs, partial) == ({
            'unchanged': (allowed, allowed), 'late_old_owner': rejected, 'aliased_owner_tx': rejected,
            'aliased_close_tx': ('ordering', 'ordering'), 'changed_head': rejected,
            'changed_revision': rejected, 'changed_generation': rejected,
        }, {
            'cancelled': allowed, 'without_transition': allowed, 'earlier_inherited_close': allowed,
            'missing_cancellation': 'identity', 'same_session': 'identity',
            'foreign_predecessor': 'identity', 'old_actor_no_lease': 'identity',
            'wrong_engagement': 'identity', 'unrelated_operation': allowed,
            'other_cut': 'identity', 'extra_cancellation': 'ordering', 'third_close': 'ordering',
            'visible_sibling': allowed, 'reversed_leases': 'ordering', 'prior_historical_close': allowed,
            'changed_cut': 'identity', 'cut_gap': 'ordering', 'inherited_unknown': allowed,
            'wrong_cut_without_lease': 'identity', 'omitted_cut': allowed,
            'omitted_historical_close': allowed, 'prior_unrelated': allowed,
            'prior_unrelated_omitted': allowed, 'two_reserved': 'identity',
            'two_unknown': 'identity', 'old_closed_at_cut': 'identity',
            'charged_sibling': 'identity', 'charged_sibling_no_lease': 'identity',
            'uncharged_first': allowed, 'uncharged_second': allowed,
            'larger_first': 'ordering', 'smaller_second': 'ordering',
            'two_siblings': 'ordering', 'two_siblings_no_lease': 'ordering',
        })
        return

    if variant == 'broker_restart_after_completion_before_ack':
        # Preselect every synthetic ID before the writer starts. Neither reader
        # learns a subject, a selector or an expected result from the bundle.
        expected = dict(_record(), operation_id=copies.OPERATION)
        pins = copies.auth04_expectations()
        identifiers = iter(copies.OPERATION if n == 1006 else copies._progress_id(n)
                           for n in range(1001, 1045))
        with monkeypatch.context() as patch:
            history, reader, result = store.check_auth04_pinned_return(tmp_path, patch, identifiers)
        assert next(identifiers, None) is None
        assert _wire(result) == _wire(expected)
        outcomes = copies.check_auth04_copies(tmp_path, pins, history, reader, result)
        expected = {
            'unchanged': 'structural_consistency', 'old_session': 'identity',
            'old_broker': 'identity', 'other_epoch': 'identity', 'wrong_actor': 'identity',
            'wrong_predecessor': 'identity', 'earlier_recovery': 'ordering',
            'changed_head_link': 'identity', 'changed_result': 'identity',
            'changed_completion': 'identity',
            'recovery_gap': 'ordering', 'shared_transaction': 'identity',
            'second_lookup': 'structural_consistency', 'other_issuer': 'identity',
        }
        partial = copies.check_auth04_partial_lookups(tmp_path)
        assert (outcomes, partial) == ({k: (v, v) for k, v in expected.items()}, {
            'same_reader': 'structural_consistency', 'unrelated': 'structural_consistency',
            'epoch_mismatch': 'identity', 'session_id': 'identity',
            'issuer_instance_id': 'identity', 'owner_id': 'identity',
        })
        return
    assert variant == 'concurrent_generation_writers'
    for expected in (
            ('adopt_roe', 'revoke_engagement', 'roe_adopted', 2),
            ('revoke_engagement', 'adopt_roe', 'engagement_revoked', 1)):
        root = tmp_path / expected[0]
        root.mkdir(mode=0o700)
        with monkeypatch.context() as patch:
            assert store.check_generation_race(root, patch, expected[0]) == expected


@_linux_only_portable
def test_s43_v03(tmp_path, capfd):
    """Offline G2. A fixed CLI caller and inert copies give no original reader evidence."""
    expected = (
        ('engagement', 'schema'),
        ('revision', 'identity'),
        ('action', 'identity'),
        ('lease', 'identity'),
        ('result', 'identity'),
        ('generation', 'identity'),
        ('reservation', 'identity'),
        ('completion_order', 'ordering'),
        ('release_order', 'ordering'),
        ('runtime_identity', 'identity'),
        ('owner_identity', 'identity'),
        ('duplicate_operation', 'schema'),
    )
    assert copies.check_v03_copies(tmp_path, capfd, expected) == expected


@_linux_only_portable
def test_s43_v04(tmp_path, monkeypatch, capfd):
    """Offline G2 only. No qualifying originals or original reader receipts."""
    expected = (
        ('symlink_root', 'unsafe_path'),
        ('symlink_member', 'unsafe_path'),
        ('oversized_member', 'oversize'),
        ('member_replaced', 'changed_member'),
        ('member_changes_during_read', 'changed_member'),
        ('unknown_secret_field', 'schema'),
        ('secret_error_string', 'schema'),
        ('unexpected_member', 'unknown_member'),
        ('missing_member', 'missing_member'),
    )
    assert copies.check_v04_copies(tmp_path, monkeypatch, capfd, expected) == expected


def _k07_refusal(error, reason, call, *args):
    with pytest.raises(error) as caught:
        call(*args)
    if caught.value.args != (reason,):
        pytest.fail('unexpected source diagnostic', pytrace=False)


def _k07_check_version(record, packet, inputs):
    class Version(str):
        pass

    class Trap:
        def __eq__(self, other):
            pytest.fail('caller comparison executed', pytrace=False)

        __ne__ = __eq__

    for bad in ('s43-source-input-v2', Version(record['schema_version']), Trap()):
        offered = dict(record, schema_version=bad)
        envelope = dict(packet, payload=dict(packet['payload'], source_input=offered))
        _k07_refusal(codec.ResultCodecError, 'invalid_value', codec.encode_source_input, offered)
        _k07_refusal(codec.ResultCodecError, 'invalid_value',
                     codec.encode_k07_integrated_start, envelope)
        _k07_refusal(inputs.protocol.ProtocolRefusal, 'protocol_refused',
                     inputs.source.classify_k07_source_input, offered)


def _k07_check_bindings(frame, manifest, digest, protocol):
    # Each change is a valid scalar. Keep the original independent pins.
    wrong_id = '99999999-9999-4999-8999-999999999999'
    changes = {field: wrong_id for field in (
        'case_id', 'clock_epoch_id', 'graph_id', 'owner_id', 'role_instance_id',
        'selected_receipt_id', 'session_id', 'operation_id')}
    changes.update({field: '0' * 64 for field in (
        'bootstrap_manifest_sha256', 'runtime_lock_sha256', 'fd_layout_sha256',
        'mount_policy_sha256', 'syscall_policy_sha256')})
    changes['session_deadline_ns'] = manifest['session_deadline_ns'] - 1
    for field, value in changes.items():
        changed = json.loads(frame)
        target = changed if field == 'operation_id' else changed['payload']
        assert target[field] != value
        target[field] = value
        swapped = codec.encode_k07_integrated_start(changed)
        _k07_refusal(protocol.ProtocolRefusal, 'protocol_refused',
                     protocol.decode_integrated_k07_start, swapped, manifest, digest)


def test_s43_k07(monkeypatch, capfd):
    """Pure offline G2 checks. No role, source access, approval or receipt."""
    import recon_cockpit_synthetic.fixture as fixture
    import test_secure_synthetic_custody_runtime as runtime
    import test_secure_synthetic_custody_source as inputs
    import test_secure_synthetic_fixture as public

    variants = ('unlisted_value', 'arbitrary_path', 'environment_name',
                'legacy_case_path', 'mode_switch')
    assert tuple(row[0] for row in inputs.ROWS) == variants
    assert set(public.VALUES) == {'allowed', 'invalid', 'restricted'}
    protocol = inputs.protocol
    classify = inputs.source.classify_k07_source_input
    with monkeypatch.context() as patch:
        attempts = inputs._guard_source_io(patch, fixture)
        # Compare static declarations only. Never build or read a descriptor.
        for label, value in public.VALUES.items():
            if fixture._selected_bytes(label) != value:
                pytest.fail('fixture selection mismatch', pytrace=False)
        for variant in variants:
            offered = inputs._input(variant)
            _k07_refusal(fixture.FixtureRefusal, 'fixture_unavailable',
                         fixture._selected_bytes, offered['value'])
            # A case identifier correlates a launch. It cannot choose a class.
            for case_id in (runtime._id(1), runtime._id(51)):
                planned = dict(runtime._manifest(), variant_id=variant, case_id=case_id)
                preimage = _wire(planned)
                digest = hashlib.sha256(preimage).hexdigest()
                _k07_refusal(runtime.linux.PeerRefusal, 'peer_refused',
                             runtime.linux.verify_launch_manifest, preimage, '0' * 64)
                manifest = runtime.linux.verify_launch_manifest(preimage, digest)
                start = runtime._start(planned, digest)
                start['payload']['source_input'] = offered
                frame = codec.encode_k07_integrated_start(start)
                selected = protocol.decode_integrated_k07_start(frame, manifest, digest)
                actual = selected['payload']['source_input']
                if actual != offered or classify(actual) != (variant, 'refused'):
                    pytest.fail('selected source was not refused', pytrace=False)
            _k07_check_bindings(frame, manifest, digest, protocol)
            _k07_check_version(offered, start, inputs)
            for other in variants:
                if other == variant:
                    continue
                foreign = inputs._input(other)
                # A different complete pair is well formed but belongs to another selection.
                start['payload']['source_input'] = foreign
                swapped = codec.encode_k07_integrated_start(start)
                _k07_refusal(protocol.ProtocolRefusal, 'protocol_refused',
                             protocol.decode_integrated_k07_start, swapped, manifest, digest)
                # A mixed pair is invalid even without any launch context.
                mixed = dict(offered, value=foreign['value'])
                _k07_refusal(protocol.ProtocolRefusal, 'protocol_refused', classify, mixed)
                start['payload']['source_input'] = mixed
                _k07_refusal(protocol.ProtocolRefusal, 'protocol_refused',
                             protocol.decode_integrated_k07_start, _wire(start), manifest, digest)
    assert not attempts
    if capfd.readouterr() != ('', ''):
        pytest.fail('unexpected source output', pytrace=False)


def _private_frame(payload):
    return len(payload).to_bytes(4, 'big') + payload


def _expect_guard_refusal(frame, subject=SUBJECT):
    if guard.validate_private_result_frame(frame, subject) is not None:
        pytest.fail('private frame was not refused', pytrace=False)


def _guard_control(row, subject=SUBJECT):
    expected = dict(_record(row), operation_id=subject)
    frame = _private_frame(_wire(expected))
    result = guard.validate_private_result_frame(frame, subject)
    if type(result) is not dict or result != expected or result['operation_id'] is not subject:
        pytest.fail('wrong closed guard result', pytrace=False)
    if _wire(result) != frame[4:]:
        pytest.fail('guard changed canonical payload', pytrace=False)
    return frame


def _fixed_outcome(kind):
    row, = (row for row in RELATIONS if row[0] == kind)
    return row


def test_private_result_frame_membership_is_exact(capfd):
    class NoCallbacks(bytes):
        def __len__(self):
            pytest.fail('called an untrusted length', pytrace=False)

    class BadSubject(str):
        def __eq__(self, _):
            pytest.fail('called an untrusted subject comparison', pytrace=False)

    for row in RELATIONS:
        framed = _guard_control(row)
        _guard_control(row, OTHER)
        _expect_guard_refusal(framed, OTHER)
        _expect_guard_refusal(framed + framed)
        for cut in range(len(framed)):
            _expect_guard_refusal(framed[:cut])
        # Cross each outcome with every other distinct service/status tuple.
        for other in RELATIONS:
            if row[1:] != other[1:]:
                mixed = _record((row[0], *other[1:]))
                _expect_guard_refusal(_private_frame(_wire(mixed)))

    frame = _private_frame(READY_BYTES)
    for bad in (None, True, bytearray(frame), memoryview(frame), NoCallbacks(frame),
                READY_BYTES, frame + b'\0', frame + b'\n'):
        _expect_guard_refusal(bad)
    for subject in (None, '', SUBJECT.upper(), BadSubject(SUBJECT), SUBJECT.encode()):
        _expect_guard_refusal(frame, subject)
    for size in (0, 1, len(READY_BYTES) - 1, len(READY_BYTES) + 1, 1024, 1025, 2**32 - 1):
        _expect_guard_refusal(size.to_bytes(4, 'big') + READY_BYTES)
    _expect_guard_refusal(len(READY_BYTES).to_bytes(4, 'little') + READY_BYTES)
    for payload in (
            b'', b'\xff', b' ' + READY_BYTES, READY_BYTES + b'\n', READY_BYTES * 2,
            READY_BYTES.replace(b'"ready"', b'"r\\u0065ady"'),
            READY_BYTES[:-1] + b',"outcome":"ready"}',
            _wire(dict(_record(), http_status=True)), _wire(dict(_record(), detail='extra')),
            b'[' * 70 + b']' * 70, *(b'X' * size for size in (1024, 1025, 4092, 4093))):
        _expect_guard_refusal(_private_frame(payload))
    prior = guard.validate_private_result_frame(frame, SUBJECT)
    prior['http_status'] = 403
    _guard_control(_fixed_outcome('ready'))
    if capfd.readouterr() != ('', ''):
        pytest.fail('unexpected guard output', pytrace=False)


def _check_inert_response(label, header, body, row, reason):
    """Independent parser and guard examples. Never promote a parser result."""
    response = header + body
    for closed in (True, False):
        outcome = row[0]
        expected_reason = reason
        if reason == 'none' and not closed:
            outcome, expected_reason = 'interrupted_unknown', 'missing_closure'
        result = http.classify_response(response, closed)
        expected = (outcome, expected_reason, len(response), len(header), len(body))
        if (type(result) is not http.ResponseClassification
                or tuple(map(type, result)) != (str, str, int, int, int)
                or result != expected):
            pytest.fail('unexpected private classification for ' + label, pytrace=False)
    _progress_accept(dict(_progress(), stage='exchange', plaintext_response_bytes=len(response)))
    _guard_control(row)
    _expect_guard_refusal(_private_frame(response))


def _nominal_response(parent, variant, header, body, row):
    nodes = [node for p, v, node in CCX_MAPPINGS if (p, v) == (parent, variant)]
    assert len(nodes) == 1
    if parent == 'S4-A01':
        assert nodes == [node for p, v, node in CCX_MAPPINGS if (p, v) == ('S4-K01', 'terminal')]
    _check_inert_response(variant, header, body, row, 'none')
    _check_inert_response(variant, header, body + b'!', _fixed_outcome('invalid_response'),
                          'body_or_framing')
    _guard_control(_fixed_outcome('interrupted_unknown'))


def test_s43_a01():
    """One offline ready control. No second K01 terminal observation."""
    body = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
    _nominal_response('S4-A01', 'terminal', _a07_header(70), body, _fixed_outcome('ready'))


def test_s43_a02():
    body = b'{"public_service_identifier":"recon-owned-status-v1","status":"degraded"}'
    _nominal_response('S4-A02', 'degraded', _a07_header(73), body, _fixed_outcome('degraded'))


def test_s43_a03():
    head = b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    _nominal_response('S4-A03', 'invalid_credential_401', head, b'',
                      _fixed_outcome('authentication_refused'))


def test_s43_a04():
    head = b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    _nominal_response('S4-A04', 'restricted_credential_403', head, b'',
                      _fixed_outcome('authorization_refused'))


def _check_adverse_responses(parent, cases):
    assert len(cases) == len({name for name, *_ in cases})
    assert {name for name, *_ in cases} == {v for p, v, _ in CCX_MAPPINGS if p == parent}
    for name, header, body, unsupported in cases:
        row = _fixed_outcome('unsupported_response' if unsupported else 'invalid_response')
        reason = 'noncanonical_frame' if unsupported else 'body_or_framing'
        _check_inert_response(name, header, body, row, reason)


def test_s43_a05(monkeypatch):
    """No listener or real counters. Response instructions remain inert bytes."""
    import test_secure_synthetic_custody_source as inputs

    ready = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
    ok = _a07_header(len(ready))
    redirect = ok.replace(b'200 OK', b'302 Found\r\nLocation: /owned-next')
    referral = ok.replace(b'Connection:', b'Link: </owned-next>; rel="next"\r\nConnection:')
    cookie = ok.replace(b'Connection:', b'Set-Cookie: inert=1\r\nConnection:')
    refresh = ready[:-1] + b',"token_refresh":true}'
    again = ready[:-1] + b',"second_request":true}'
    cases = (
        ('redirect', redirect, ready, True),
        ('referral_header', referral, ready, True),
        ('cookie', cookie, ready, True),
        ('token_refresh', _a07_header(len(refresh)), refresh, False),
        ('second_request', _a07_header(len(again)), again, False),
    )
    with monkeypatch.context() as patch:
        attempts = inputs._guard_source_io(patch)
        _check_inert_response('control', ok, ready, _fixed_outcome('ready'), 'none')
        _check_adverse_responses('S4-A05', cases)
    assert not attempts


@_linux_only_portable
def test_s43_k01(tmp_path, monkeypatch, capfd):
    """Two saved review histories. No live approval, authentication or cleanup proof."""
    frame = _guard_control(_fixed_outcome('ready'), copies.OPERATION)
    ready = json.loads(frame[4:])
    expected = dict.fromkeys((
        'excluded', 'wrong_fixture', 'trust_sha256', 'runtime_lock_sha256',
        'before_window', 'after_window', 'wrong_digest', 'review_view', 'wrong_action',
        'wrong_tls', 'wrong_source', 'wrong_exchange', 'wrong_progress', 'wrong_result',
        'wrong_cleanup', 'revision', 'generation', 'revoked', 'adopted', 'recovered'), 'identity')
    expected.update(control='structural_consistency', exact_window='structural_consistency',
                    later_revocation='structural_consistency',
                    omitted_cleanup='structural_consistency', late_approval='ordering')
    results = {}
    for view in ('terminal', 'graphical'):
        root = tmp_path / view
        root.mkdir(mode=0o700)
        results[view] = copies.check_k01_copies(root, monkeypatch, capfd, view, ready, expected)
    assert results == {'terminal': expected, 'graphical': expected}


@_linux_only_portable
def test_s43_k04(tmp_path, monkeypatch, capfd):
    """Closed records and retained outputs only. No process or keylog witness."""
    import test_secure_synthetic_custody_runtime as runtime
    import test_secure_synthetic_fixture as public

    forbidden = {
        'argv_environment': ('argv', 'environment'),
        'fds_mounts': ('file_descriptor', 'mount_path'),
        'both_review_views': ('review_detail',),
        'diagnostic_failure': ('diagnostic',),
        'keylog_disabled': ('SSLKEYLOGFILE', 'keylog_filename'),
    }
    mappings = {row[1]: row for row in CCX_MAPPINGS if row[0] == 'S4-K04'}
    assert mappings.keys() == forbidden.keys()
    for variant, fields in forbidden.items():
        context = _ccx_accept(_ccx_record(mappings[variant]))
        for field in fields:
            _ccx_reject(dict(context, **{field: 'extra'}), 'invalid_shape')

    # The available bootstrap schema belongs to K07. Exercise its closed
    # metadata in memory only, without constructing a K04 launch plan.
    manifest = runtime._manifest()
    wire = runtime.linux.encode_launch_manifest(manifest)
    digest = hashlib.sha256(wire).hexdigest()
    assert runtime.linux.verify_launch_manifest(wire, digest) == manifest
    for variant in ('argv_environment', 'fds_mounts', 'keylog_disabled'):
        for field in forbidden[variant]:
            extra = dict(manifest, **{field: 'enabled'})
            with pytest.raises(runtime.linux.PeerRefusal, match='^peer_refused$'):
                runtime.linux.encode_launch_manifest(extra)
            # Supply the matching digest so only the closed schema can refuse it.
            frame = _wire(extra)
            with pytest.raises(runtime.linux.PeerRefusal, match='^peer_refused$'):
                runtime.linux.verify_launch_manifest(frame, hashlib.sha256(frame).hexdigest())
    for policy in ('fd_layout_sha256', 'mount_policy_sha256'):
        with pytest.raises(runtime.linux.PeerRefusal, match='^peer_refused$'):
            runtime.linux.encode_launch_manifest(dict(manifest, **{policy: 'unbound'}))
    descriptor = _descriptor_accept(_descriptor())
    for field in forbidden['fds_mounts']:
        payload = dict(descriptor['payload'], **{field: 'extra'})
        _descriptor_reject(dict(descriptor, payload=payload), 'invalid_shape')

    failure = _fixed_outcome('invalid_response')
    _guard_control(failure)
    unlisted = b'RECON_PUBLIC_SYNTHETIC_' + b'UNLISTED_V1'
    with monkeypatch.context() as patch:
        copies.block_k04_diagnostic_io(patch)
        for marker in (*public.VALUES.values(), unlisted):
            for kind in ('action_prepared', 'approval_recorded'):
                review = _observation_accept(_observation(kind))
                review['payload']['diagnostic'] = marker.decode('ascii')
                _observation_reject(review, 'invalid_shape', kind)
            payload = _wire(dict(_record(failure), diagnostic=marker.decode('ascii')))
            _expect_guard_refusal(_private_frame(payload))
    if capfd.readouterr() != ('', ''):
        pytest.fail('unexpected diagnostic output', pytrace=False)
    copies.check_k04_retained(tmp_path, monkeypatch, capfd, base64.b64encode(unlisted))



def test_s43_k05(capfd):
    """Reflect only public test declarations. No raw input in failures or IDs."""
    import test_secure_synthetic_fixture as public

    ready = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
    empty = b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
    for marker in public.VALUES.values():
        escaped = b'{"debug":"\\u0052' + marker[1:] + b'"}'
        encoded = base64.b64encode(marker)
        unknown = ready[:-1] + b',"unknown":"' + marker + b'"}'
        header = _a07_header(70).replace(b'Connection:', b'X-Debug: ' + marker + b'\r\nConnection:')
        error = empty.replace(b'Length: 0', b'Length: ' + str(len(marker)).encode('ascii'))
        cases = (
            ('literal_body', _a07_header(len(marker)), marker, False),
            ('json_escaped_body', _a07_header(len(escaped)), escaped, False),
            ('base64_body', _a07_header(len(encoded)), encoded, False),
            ('unknown_field', _a07_header(len(unknown)), unknown, False),
            ('unknown_header', header, ready, True),
            ('error_body', error, marker, True),
        )
        _check_adverse_responses('S4-K05', cases)
        _check_inert_response('trailing_error_control', empty, marker,
                              _fixed_outcome('invalid_response'), 'body_or_framing')
        for injected in (marker, encoded, escaped):
            payload = _wire(dict(_record(_fixed_outcome('invalid_response')),
                                 detail=injected.decode('ascii')))
            _expect_guard_refusal(_private_frame(payload))
    if capfd.readouterr() != ('', ''):
        pytest.fail('unexpected reflection output', pytrace=False)
