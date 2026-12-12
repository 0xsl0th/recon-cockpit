"""Cold structural check of an independently anchored K07 owner archive.

The anchor must come from the private owner before any public candidate, while
the owner holds exclusive custody. A same-UID writer able to replace a coherent
archive during a scan is outside this hash-only boundary. This reader has no
live producer authentication, effect proof, or acceptance API.
"""

from dataclasses import dataclass
import hashlib

import recon_cockpit_synthetic.codec as codec
import recon_cockpit_synthetic.contract as contract
import recon_cockpit_synthetic.evidence as evidence


@dataclass(frozen=True)
class OwnerArchiveAnchor:
    directory_fd: int
    seal_ack: evidence.OwnerRevisionAck


def _inspect(anchor, candidate_physical_member):
    if type(anchor) is not OwnerArchiveAnchor:
        evidence._fail('archive_unavailable')
    evidence._ack(anchor.seal_ack, 2)
    evidence._directory(anchor.directory_fd)
    evidence._names(anchor.directory_fd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    selection_frame = evidence._read_regular(
        anchor.directory_fd, 'selection.json', contract.K07_ARCHIVE_SELECTION_MAX_BYTES)
    ingress_frame = evidence._read_regular(
        anchor.directory_fd, 'ingress.json', contract.K07_ARCHIVE_INGRESS_MAX_BYTES)
    final_frame = evidence._read_regular(
        anchor.directory_fd, 'final.json', contract.K07_ARCHIVE_FINAL_MAX_BYTES)
    selection = evidence._decode_selection(selection_frame)
    ingress = evidence._decode_ingress(ingress_frame)
    final = evidence._decode_final(final_frame)
    if (selection['archive_id'] != anchor.seal_ack.archive_id
            or ingress['archive_id'] != anchor.seal_ack.archive_id
            or final['archive_id'] != anchor.seal_ack.archive_id):
        evidence._fail('identity_conflict')
    if hashlib.sha256(final_frame).hexdigest() != anchor.seal_ack.sha256:
        evidence._fail('custody_conflict')
    if (ingress['previous_sha256'] != hashlib.sha256(selection_frame).hexdigest()
            or final['previous_sha256'] != hashlib.sha256(ingress_frame).hexdigest()
            or final['cutoff_observation_ref'] != selection['cutoff_reference_id']):
        evidence._fail('custody_conflict')
    index_frame = codec.encode_k07_archive_index(ingress['physical_index'])
    if final['owner_index_sha256'] != hashlib.sha256(index_frame).hexdigest():
        evidence._fail('custody_conflict')
    member = evidence._read_regular(
        anchor.directory_fd, 'physical.jsonl',
        contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX)
    if (final['original_physical_member_bytes'] != len(member)
            or final['original_physical_member_sha256'] != hashlib.sha256(member).hexdigest()):
        evidence._fail('custody_conflict')
    evidence._relations(selection, ingress, member)
    evidence._names(anchor.directory_fd, contract.K07_ARCHIVE_FINAL_FILENAMES)
    if candidate_physical_member is None:
        return 'structural_consistency'
    if (type(candidate_physical_member) is not bytes
            or len(candidate_physical_member) > contract.K07_ARCHIVE_PHYSICAL_BYTES_MAX):
        return 'invalid_candidate'
    if candidate_physical_member == member:
        return 'structural_consistency'
    try:
        candidate_lines, _ = evidence._physical_rows(candidate_physical_member)
    except evidence.ArchiveIntegrityError:
        return 'invalid_candidate'
    ordinal = ingress['physical_index']['ordinal']
    if ordinal > len(candidate_lines):
        return 'identity_conflict'
    try:
        candidate = codec.decode_source_refusal_effects_record(
            candidate_lines[ordinal - 1], selection['owner_id'],
            selection['operation_id'], selection['graph_id'],
            selection['selected_receipt_id'])
    except codec.ResultCodecError:
        return 'identity_conflict'
    if (candidate['issuer_instance_id'] != selection['source_instance_id']
            or candidate['payload']['actual_class'] != selection['variant_id']):
        return 'identity_conflict'
    return 'custody_conflict'


def inspect_k07_archive(anchor: OwnerArchiveAnchor,
                        candidate_physical_member: bytes | None = None) -> str:
    """Return a fixed structural result; never a native or issuer verdict."""
    try:
        return _inspect(anchor, candidate_physical_member)
    except evidence.ArchiveIntegrityError as error:
        return str(error)
