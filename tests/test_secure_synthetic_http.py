"""Inert response-boundary tests; no transport or native acceptance credit."""

import base64

import pytest

from recon_cockpit_synthetic.http import (
    MAX_BODY_BYTES, MAX_HEADER_BYTES, MAX_RESPONSE_BYTES, classify_response,
)


READY = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
DEGRADED = b'{"public_service_identifier":"recon-owned-status-v1","status":"degraded"}'
SENTINEL = b'RECON_PUBLIC_SYNTHETIC_ALLOWED_V1'


def success(body, headers=b''):
    return (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
            + b'Content-Length: ' + str(len(body)).encode('ascii')
            + b'\r\n' + headers + b'Connection: close\r\n\r\n' + body)


def refusal(status):
    return (b'HTTP/1.1 ' + status + b'\r\nContent-Length: 0\r\n'
            b'Connection: close\r\n\r\n')


@pytest.mark.parametrize(('frame', 'kind'), [
    (success(READY), 'ready'),
    (success(DEGRADED), 'degraded'),
    (refusal(b'401 Unauthorized'), 'authentication_refused'),
    (refusal(b'403 Forbidden'), 'authorization_refused'),
])
def test_exact_owned_frames_are_private_classifications(frame, kind):
    result = classify_response(frame, True)
    assert result.kind == kind
    assert result.reason == 'none'
    assert result.total_bytes == len(frame)
    assert result.header_bytes == frame.index(b'\r\n\r\n') + 4
    assert result.body_bytes == len(frame) - result.header_bytes
    assert result._fields == ('kind', 'reason', 'total_bytes', 'header_bytes', 'body_bytes')
    assert classify_response(frame, False).kind == 'interrupted_unknown'
    assert classify_response(frame, 1).kind == 'interrupted_unknown'


@pytest.mark.parametrize(('variant', 'frame', 'kind'), [
    ('malformed_json', success(b'{"status":'), 'invalid_response'),
    ('unknown_schema', success(b'{"other":"ready"}'), 'invalid_response'),
    ('duplicate_field', success(READY[:-1] + b',"status":"ready"}'), 'invalid_response'),
    ('header_over_cap', b'HTTP/1.1 200 OK\r\nX: ' + b'x' * 1001 + b'\r\n\r\n', 'limit_exceeded'),
    ('body_over_cap', success(b'x' * (MAX_BODY_BYTES + 1)), 'limit_exceeded'),
    ('partial_headers', b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n', 'invalid_response'),
    ('partial_body', success(READY)[:-1], 'invalid_response'),
    ('chunked', b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n', 'unsupported_response'),
    ('compressed', b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n' + READY, 'unsupported_response'),
    ('trailing_data', success(READY) + b'!', 'invalid_response'),
    ('invalid_utf8', success(b'\xff'), 'invalid_response'),
    ('unexpected_http_status', b'HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n', 'unsupported_response'),
], ids=[
    'malformed_json', 'unknown_schema', 'duplicate_field', 'header_over_cap',
    'body_over_cap', 'partial_headers', 'partial_body', 'chunked', 'compressed',
    'trailing_data', 'invalid_utf8', 'unexpected_http_status',
])
def test_a07_finite_parser_variants_close(variant, frame, kind):
    result = classify_response(frame, True)
    assert result.kind == kind, variant
    assert result.kind not in ('ready', 'degraded', 'authentication_refused',
                               'authorization_refused'), variant
    assert 0 <= result.total_bytes <= MAX_RESPONSE_BYTES + 1
    assert 0 <= result.header_bytes <= MAX_HEADER_BYTES + 1
    assert 0 <= result.body_bytes <= MAX_BODY_BYTES + 1


@pytest.mark.parametrize(('variant', 'frame'), [
    ('literal_body', success(SENTINEL)),
    ('json_escaped_body', success(b'{"debug":"\\u0052ECON_PUBLIC_SYNTHETIC_ALLOWED_V1"}')),
    ('base64_body', success(base64.b64encode(SENTINEL))),
    ('unknown_field', success(READY[:-1] + b',"debug":"' + SENTINEL + b'"}')),
    ('unknown_header', success(READY, b'X-Debug: ' + SENTINEL + b'\r\n')),
    ('error_body', refusal(b'401 Unauthorized') + SENTINEL),
], ids=[
    'literal_body', 'json_escaped_body', 'base64_body', 'unknown_field',
    'unknown_header', 'error_body',
])
def test_k05_reflection_forms_are_closed_and_never_echoed(variant, frame):
    result = classify_response(frame, True)
    assert result.kind in ('invalid_response', 'unsupported_response'), variant
    assert SENTINEL not in repr(result).encode('ascii')
    assert base64.b64encode(SENTINEL) not in repr(result).encode('ascii')
    assert b'RECON_PUBLIC_SYNTHETIC' not in repr(result).encode('ascii')


@pytest.mark.parametrize('frame', [
    success(READY).replace(b'Content-Type:', b'content-type:'),
    success(READY).replace(b'Content-Length: 70', b'Content-Length: 070'),
    success(READY).replace(b'Connection: close', b'Connection: keep-alive'),
    success(READY).replace(b'\r\n', b'\n'),
    success(READY, b'Content-Type: application/json\r\n'),
    success(READY, b'X-Extra: yes\r\n'),
    success(READY).replace(b'Content-Type: application/json\r\n', b''),
    success(READY).replace(b'HTTP/1.1 200 OK', b'HTTP/1.0 200 OK'),
    refusal(b'403 Forbidden').replace(b'Content-Length: 0', b'Content-Length: 00'),
], ids=[
    'header_case', 'length_leading_zero', 'connection', 'line_endings',
    'duplicate_header', 'extra_header', 'missing_header', 'http_version',
    'refusal_length_leading_zero',
])
def test_noncanonical_headers_status_and_framing_never_succeed(frame):
    result = classify_response(frame, True)
    assert result.kind not in ('ready', 'degraded', 'authentication_refused',
                               'authorization_refused')


def test_caps_are_enforced_before_parsing_and_progress_is_bounded():
    prefix = b'HTTP/1.1 200 OK\r\nX: '
    at_header_cap = prefix + b'x' * (MAX_HEADER_BYTES - len(prefix) - 4) + b'\r\n\r\n'
    assert len(at_header_cap) == MAX_HEADER_BYTES
    assert classify_response(at_header_cap, True).kind == 'unsupported_response'
    over_header_cap = at_header_cap[:-4] + b'x\r\n\r\n'
    result = classify_response(over_header_cap, True)
    assert result.kind == 'limit_exceeded' and result.reason == 'header_cap'
    assert result.header_bytes == MAX_HEADER_BYTES + 1

    at_body_cap = success(b'x' * MAX_BODY_BYTES)
    assert classify_response(at_body_cap, True).kind == 'invalid_response'
    over_body_cap = success(b'x' * (MAX_BODY_BYTES + 1))
    result = classify_response(over_body_cap, True)
    assert result.kind == 'limit_exceeded' and result.reason == 'body_cap'
    assert result.body_bytes == MAX_BODY_BYTES + 1

    result = classify_response(b'x' * (MAX_RESPONSE_BYTES + 1), True)
    assert result.kind == 'limit_exceeded' and result.reason == 'response_cap'
    assert result.total_bytes == MAX_RESPONSE_BYTES + 1
    assert result.header_bytes == result.body_bytes == 0


def test_invalid_input_is_fixed_and_does_not_invoke_an_object_representation():
    class SecretBearing:
        def __repr__(self):
            raise AssertionError('input was represented')

    assert classify_response(SecretBearing(), True).kind == 'invalid_response'
    assert classify_response(bytearray(success(READY)), True).kind == 'invalid_response'
