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


def decode_integrated_k07_start(frame: bytes, manifest: dict,
                                expected_manifest_sha256: str) -> dict:
    """Bind an integrated source start to an independently pinned launch.

    Peer and exact launch-preimage authentication precede this pure parser.
    """
    try:
        packet = codec.decode_k07_integrated_start(frame)
        payload = packet['payload']
        for source_key, manifest_key in (
                ('case_id', 'case_id'), ('clock_epoch_id', 'clock_epoch_id'),
                ('graph_id', 'graph_id'), ('owner_id', 'owner_id'),
                ('role_instance_id', 'source_instance_id'),
                ('session_id', 'session_id'),
                ('runtime_lock_sha256', 'runtime_lock_sha256'),
                ('fd_layout_sha256', 'fd_layout_sha256'),
                ('mount_policy_sha256', 'mount_policy_sha256'),
                ('syscall_policy_sha256', 'syscall_policy_sha256'),
                ('session_deadline_ns', 'session_deadline_ns')):
            if payload[source_key] != manifest[manifest_key]:
                raise ProtocolRefusal()
        if (packet['operation_id'] != manifest['operation_id']
                or payload['selected_receipt_id'] != manifest['selected_receipt_id']
                or payload['bootstrap_manifest_sha256'] != expected_manifest_sha256):
            raise ProtocolRefusal()
        pair = next((row[1:] for row in contract.K07_SOURCE_INPUT_PAIRS
                     if row[0] == manifest['variant_id']), None)
        if pair is None or (payload['source_input']['input_type'],
                            payload['source_input']['value']) != pair:
            raise ProtocolRefusal()
    except (codec.ResultCodecError, KeyError, TypeError):
        raise ProtocolRefusal() from None
    return packet


def decode_integrated_k07_proceed(frame: bytes, start_packet: dict) -> dict:
    """Check the one post-READY process-row barrier on the source channel."""
    try:
        packet = codec.decode_k07_proceed(frame)
        if (packet['operation_id'] != start_packet['operation_id']
                or packet['payload']['selected_receipt_id'] !=
                start_packet['payload']['selected_receipt_id']):
            raise ProtocolRefusal()
    except (codec.ResultCodecError, KeyError, TypeError):
        raise ProtocolRefusal() from None
    return packet
