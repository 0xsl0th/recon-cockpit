"""Pure K07 fixture-source classifier for five owned public stand-ins."""

import recon_cockpit_synthetic.contract as contract
import recon_cockpit_synthetic.protocol as protocol


def classify_k07_source_input(source_input: dict) -> tuple[str, str]:
    """Derive the reached class from the actual pair, never a case label.

    This internal decision has no issuer, clock, effects or archive provenance.
    It cannot be exported as an attributed physical observation.
    """
    actual = protocol.validate_source_input_record(source_input)
    for actual_class, input_type, value in contract.K07_SOURCE_INPUT_PAIRS:
        if (actual['input_type'], actual['value']) == (input_type, value):
            return actual_class, 'refused'
    raise protocol.ProtocolRefusal()
