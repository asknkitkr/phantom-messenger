"""Relay envelope encoding: binary wire format + legacy JSON decode."""

import base64
import json

import pytest

from messenger.transport.mesh import MAX_HOPS, RelayEnvelope

SOURCE = "a" * 64
DESTINATION = "b" * 64


def test_binary_roundtrip_message():
    env = RelayEnvelope.create(
        "message", SOURCE, DESTINATION, b"\x00payload\xff", packet_id="c" * 64
    )
    decoded = RelayEnvelope.decode(env.encode())
    assert decoded == env


def test_binary_roundtrip_ack():
    env = RelayEnvelope.create("ack", SOURCE, DESTINATION, b"receipt-bytes")
    assert RelayEnvelope.decode(env.encode()) == env


def test_binary_encoding_avoids_base64_inflation():
    # A typical encrypted message payload; JSON+base64 inflated this to
    # ~6.3 KB on the wire, the binary envelope stays close to the payload.
    env = RelayEnvelope.create(
        "message", SOURCE, DESTINATION, b"x" * 4552, packet_id="c" * 64
    )
    assert len(env.encode()) < 4552 + 200


def test_legacy_json_envelope_still_decodes():
    legacy = json.dumps({
        "id": "c" * 64,
        "kind": "message",
        "source": SOURCE,
        "destination": DESTINATION,
        "hops_left": MAX_HOPS,
        "payload": base64.b64encode(b"queued-payload").decode("ascii"),
    }).encode("utf-8")

    decoded = RelayEnvelope.decode(legacy)
    assert decoded.packet_id == "c" * 64
    assert decoded.payload == b"queued-payload"
    # Re-encoding a legacy packet emits the binary format.
    assert decoded.encode().startswith(b"PMR1")


def test_truncated_binary_envelope_rejected():
    env = RelayEnvelope.create(
        "message", SOURCE, DESTINATION, b"data", packet_id="c" * 64
    )
    with pytest.raises(ValueError):
        RelayEnvelope.decode(env.encode()[:-1])


def test_binary_envelope_with_too_many_hops_rejected():
    env = RelayEnvelope.create(
        "message", SOURCE, DESTINATION, b"data", packet_id="c" * 64
    )
    env.hops_left = MAX_HOPS + 1
    with pytest.raises(ValueError):
        RelayEnvelope.decode(env.encode())


def test_shelter_kinds_roundtrip():
    from messenger.transport.mesh import SHELTER_CHANNEL_ID, priority_for

    assert len(SHELTER_CHANNEL_ID) == 64
    assert priority_for("sos") == 3
    assert priority_for("status") == 2
    assert priority_for("request") == 2
    assert priority_for("message") == 1
    for kind in ("sos", "status", "request"):
        env = RelayEnvelope.create(kind, SOURCE, SHELTER_CHANNEL_ID, b"alert-payload")
        decoded = RelayEnvelope.decode(env.encode())
        assert decoded == env
        assert decoded.destination == SHELTER_CHANNEL_ID
