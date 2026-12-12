"""Offline K07 bootstrap grammar; no transport or authenticated peer access."""

import recon_cockpit_synthetic.contract as contract
import recon_cockpit_synthetic.codec as codec


class ProtocolRefusal(ValueError):
    """Fixed refusal without echoing the offered source text."""

    def __init__(self):
        super().__init__('protocol_refused')


def validate_source_input_record(record: dict) -> dict:
    """Validate an in-memory finite pair without interpreting it as a path."""
    try:
        return codec.decode_source_input(codec.encode_source_input(record))
    except codec.ResultCodecError:
        raise ProtocolRefusal() from None


def decode_k07_source_start(frame: bytes, expected_variant: str) -> dict:
    """Check one K07 start packet against a separately selected variant.

    The caller must bind expected_variant to the original owner selection.
    This parser authenticates no sender, live channel or owner-held occurrence.
    """
    if type(expected_variant) is not str:
        raise ProtocolRefusal()
    expected = None
    for variant, input_type, value in contract.K07_SOURCE_INPUT_PAIRS:
        if variant == expected_variant:
            expected = (input_type, value)
            break
    if expected is None:
        raise ProtocolRefusal()
    try:
        packet = codec.decode_k07_start_wire(frame)
    except codec.ResultCodecError:
        raise ProtocolRefusal() from None
    source_input = packet['payload']['source_input']
    if (source_input['input_type'], source_input['value']) != expected:
        raise ProtocolRefusal()
    return packet['payload']
