"""Private, bounded response parser for the owned S4.3 synthetic status profile.

This is an intrinsic byte classifier. The caller must independently establish
the owned exchange, authenticated transport closure, authority, and provenance.
Its output is not a public result or an acceptance receipt.
"""

from typing import NamedTuple


MAX_RESPONSE_BYTES = 2048
MAX_HEADER_BYTES = 1024
MAX_BODY_BYTES = 256

_READY_BODY = b'{"public_service_identifier":"recon-owned-status-v1","status":"ready"}'
_DEGRADED_BODY = b'{"public_service_identifier":"recon-owned-status-v1","status":"degraded"}'


def _success_header(body: bytes) -> bytes:
    return (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
            + b'Content-Length: ' + str(len(body)).encode('ascii')
            + b'\r\nConnection: close\r\n\r\n')


_READY_HEADER = _success_header(_READY_BODY)
_DEGRADED_HEADER = _success_header(_DEGRADED_BODY)
_SUCCESS_PREFIX = (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n'
                   b'Content-Length: ')
_SUCCESS_SUFFIX = b'\r\nConnection: close\r\n\r\n'
_UNAUTHORIZED_HEADER = (b'HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n'
                        b'Connection: close\r\n\r\n')
_FORBIDDEN_HEADER = (b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n'
                     b'Connection: close\r\n\r\n')


class ResponseClassification(NamedTuple):
    """Fixed private kind/reason and bounded byte progress; never holds input.

    A total of MAX_RESPONSE_BYTES + 1 is a lower bound for an over-cap input.
    An incomplete header counts observed bytes as header progress. No field
    proves the physical TLS exchange or an authenticated close.
    """

    kind: str
    reason: str
    total_bytes: int
    header_bytes: int
    body_bytes: int


def classify_response(frame: bytes, transport_closed: bool) -> ResponseClassification:
    """Classify already-collected bytes for the one fixed, closed fixture profile.

    ``transport_closed`` is a caller-supplied observation. It prevents a
    positive parse when false, but cannot authenticate physical TLS closure.
    No input bytes, fragments, hash, or free-form diagnostic are returned.
    """
    if type(frame) is not bytes:
        return ResponseClassification('invalid_response', 'invalid_input', 0, 0, 0)

    size = len(frame)
    if size > MAX_RESPONSE_BYTES:
        return ResponseClassification('limit_exceeded', 'response_cap',
                                      MAX_RESPONSE_BYTES + 1, 0, 0)

    marker = frame.find(b'\r\n\r\n')
    if marker < 0:
        observed_header = min(size, MAX_HEADER_BYTES + 1)
        if size > MAX_HEADER_BYTES:
            return ResponseClassification('limit_exceeded', 'header_cap',
                                          size, observed_header, 0)
        return ResponseClassification('invalid_response', 'incomplete_header',
                                      size, size, 0)

    header_size = marker + 4
    if header_size > MAX_HEADER_BYTES:
        return ResponseClassification('limit_exceeded', 'header_cap',
                                      size, MAX_HEADER_BYTES + 1, 0)

    body_size = size - header_size
    if body_size > MAX_BODY_BYTES:
        return ResponseClassification('limit_exceeded', 'body_cap',
                                      size, header_size, MAX_BODY_BYTES + 1)

    header = frame[:header_size]
    body = frame[header_size:]
    if header == _UNAUTHORIZED_HEADER:
        kind = 'authentication_refused' if not body else 'invalid_response'
    elif header == _FORBIDDEN_HEADER:
        kind = 'authorization_refused' if not body else 'invalid_response'
    elif header.startswith(_SUCCESS_PREFIX) and header.endswith(_SUCCESS_SUFFIX):
        decimal = header[len(_SUCCESS_PREFIX):-len(_SUCCESS_SUFFIX)]
        if not 1 <= len(decimal) <= 3 or not decimal.isdigit() or (
                len(decimal) > 1 and decimal.startswith(b'0')):
            return ResponseClassification('unsupported_response', 'noncanonical_frame',
                                          size, header_size, body_size)
        if int(decimal) != body_size:
            kind = 'invalid_response'
        elif header == _READY_HEADER and body == _READY_BODY:
            kind = 'ready'
        elif header == _DEGRADED_HEADER and body == _DEGRADED_BODY:
            kind = 'degraded'
        else:
            kind = 'invalid_response'
    else:
        return ResponseClassification('unsupported_response', 'noncanonical_frame',
                                      size, header_size, body_size)

    if kind == 'invalid_response':
        return ResponseClassification(kind, 'body_or_framing', size,
                                      header_size, body_size)
    if transport_closed is not True:
        return ResponseClassification('interrupted_unknown', 'missing_closure',
                                      size, header_size, body_size)
    return ResponseClassification(kind, 'none', size, header_size, body_size)
