"""Offline grammar checks for the authority-free K07 setup exchange."""

import pytest

from recon_cockpit_synthetic import bootstrap


PLAN = b'p' * 32
ROLE = bytes.fromhex('0123456789ab4cde8f0123456789abcd')
NONCE = b'n' * 16


def frame(phase=1):
    return bootstrap.encode_frame(phase, PLAN, ROLE, NONCE)


def test_fixed_binary_layout_and_context():
    raw = frame()
    assert len(raw) == 73
    assert raw[:9] == b'S43BOOT1\x01'
    assert raw[9:41] == PLAN
    assert raw[41:57] == ROLE
    assert raw[57:73] == NONCE
    assert bootstrap.decode_frame(raw, PLAN, ROLE, NONCE) == 1


def test_four_phase_direction_and_single_use():
    parent = bootstrap.BootstrapExchange('pid1', PLAN, ROLE, NONCE)
    child = bootstrap.BootstrapExchange('child', PLAN, ROLE, NONCE)
    assert not parent.done and not child.done
    parent.accept(child.emit())
    child.accept(parent.emit())
    parent.accept(child.emit())
    child.accept(parent.emit())
    assert parent.done and child.done
    for actor in (parent, child):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_sequence'):
            actor.emit()
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_sequence'):
            actor.accept(frame())


def test_out_of_order_replay_and_wrong_direction_do_not_advance():
    parent = bootstrap.BootstrapExchange('pid1', PLAN, ROLE, NONCE)
    child = bootstrap.BootstrapExchange('child', PLAN, ROLE, NONCE)
    with pytest.raises(bootstrap.BootstrapFrameError):
        parent.accept(frame(3))
    with pytest.raises(bootstrap.BootstrapFrameError):
        child.accept(frame(2))
    with pytest.raises(bootstrap.BootstrapFrameError):
        parent.emit()
    first = child.emit()
    parent.accept(first)
    with pytest.raises(bootstrap.BootstrapFrameError):
        parent.accept(first)
    child.accept(parent.emit())


@pytest.mark.parametrize('raw', [
    b'', frame()[:-1], frame() + b'!',
    b'X' + frame()[1:], frame()[:8] + b'\x00' + frame()[9:],
    frame()[:9] + b'x' + frame()[10:],
    frame()[:41] + b'\x00' + frame()[42:],
    frame()[:-1] + b'\x00', bytearray(frame()),
])
def test_malformed_and_mismatched_frames_refuse_without_reflection(raw):
    with pytest.raises(bootstrap.BootstrapFrameError) as caught:
        bootstrap.decode_frame(raw, PLAN, ROLE, NONCE)
    assert str(caught.value) == 'invalid_frame'


@pytest.mark.parametrize('bad', [
    b'', b'x' * 31, bytearray(PLAN),
])
def test_invalid_plan_context_refuses(bad):
    with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_context'):
        bootstrap.encode_frame(1, bad, ROLE, NONCE)


def test_invalid_uuid_nonce_phase_and_actor_refuse():
    class HostileActor:
        def __eq__(self, _other):
            raise AssertionError('caller equality must not run')

    invalid_version = ROLE[:6] + b'\x50' + ROLE[7:]
    invalid_variant = ROLE[:8] + b'\x00' + ROLE[9:]
    for bad_role in (ROLE[:-1], invalid_version, invalid_variant, bytearray(ROLE)):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_context'):
            bootstrap.encode_frame(1, PLAN, bad_role, NONCE)
    for bad_nonce in (NONCE[:-1], bytearray(NONCE)):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_context'):
            bootstrap.encode_frame(1, PLAN, ROLE, bad_nonce)
    for bad_phase in (0, 5, True, '1'):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_phase'):
            bootstrap.encode_frame(bad_phase, PLAN, ROLE, NONCE)
    for bad_actor in ('driver', b'pid1', None, HostileActor()):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_context'):
            bootstrap.BootstrapExchange(bad_actor, PLAN, ROLE, NONCE)


def test_exchange_never_substitutes_peer_context():
    parent = bootstrap.BootstrapExchange('pid1', PLAN, ROLE, NONCE)
    for raw in (bootstrap.encode_frame(1, b'q' * 32, ROLE, NONCE),
                bootstrap.encode_frame(1, PLAN, ROLE, b'x' * 16)):
        with pytest.raises(bootstrap.BootstrapFrameError, match='invalid_frame'):
            parent.accept(raw)
    parent.accept(frame())
