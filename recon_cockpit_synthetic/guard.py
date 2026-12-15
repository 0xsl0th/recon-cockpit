"""Offline validation of one complete, already bounded private result frame.

No pipe access, public output, custody proof or permission to release a result.
"""

import recon_cockpit_synthetic.codec as codec
import recon_cockpit_synthetic.contract as contract


def validate_private_result_frame(frame: bytes, expected_operation_id: str) -> dict | None:
    """Return a fresh constant record for a matching frame, otherwise None.

    The caller must supply the trusted operation independently. Buffer validation
    cannot establish the producer, the exchange or the absence of later writes.
    """
    if type(frame) is not bytes or not 4 < len(frame) <= 4096:
        return None
    size = int.from_bytes(frame[:4], 'big')
    if size != len(frame) - 4 or size > contract.RESULT_MAX_BYTES:
        return None

    # Never deserialize private bytes. The encoder checks the trusted UUID
    # before constructing any of the finite canonical payloads.
    for outcome, identifier, status, http_status in contract.RESULT_RELATIONS:
        record = dict(schema_version='1', operation_id=expected_operation_id,
                      outcome=outcome, service_identifier=identifier,
                      service_status=status, http_status=http_status)
        try:
            allowed = codec.encode_public_result(record, expected_operation_id)
        except codec.ResultCodecError:
            return None
        if frame.startswith(allowed, 4) and len(allowed) == size:
            return record
    return None
