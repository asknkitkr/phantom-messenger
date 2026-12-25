"""Small store-and-forward envelope for opaque end-to-end encrypted payloads.

Wire format (binary, replaces the old JSON+base64 encoding which inflated
payloads by ~39%):
    magic b"PMR1" | kind:1 | hops:1 | id_len:1 | source:32 | destination:32
    | payload_len:4 (big-endian) | packet_id | payload
JSON envelopes from older versions are still accepted on decode so packets
already queued in the database survive the upgrade.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import uuid
from dataclasses import dataclass

MAX_HOPS = 16

_MAGIC = b"PMR1"
_HEADER_SIZE = len(_MAGIC) + 1 + 1 + 1 + 32 + 32 + 4
_KINDS = ("message", "ack", "sos", "status", "request")

# Well-known destination for open shelter broadcasts (everyone in range).
SHELTER_CHANNEL_ID = hashlib.sha256(b"PhantomShelterChannel-v1").hexdigest()

RELAY_PRIORITIES = {"sos": 3, "status": 2, "request": 2, "message": 1, "ack": 1}


def priority_for(kind: str) -> int:
    return RELAY_PRIORITIES.get(kind, 1)


def _validate(envelope: "RelayEnvelope") -> None:
    if (
        not isinstance(envelope.packet_id, str)
        or envelope.kind not in _KINDS
        or not 1 <= len(envelope.packet_id) <= 64
        or len(envelope.source) != 64
        or len(envelope.destination) != 64
        or not 0 <= envelope.hops_left <= MAX_HOPS
        or len(envelope.payload) > 48_000
    ):
        raise ValueError("Invalid relay envelope")
    if envelope.kind == "message" and len(envelope.packet_id) != 64:
        raise ValueError("Invalid relayed message ID")
    if envelope.kind == "message":
        bytes.fromhex(envelope.packet_id)
    bytes.fromhex(envelope.source)
    bytes.fromhex(envelope.destination)


@dataclass
class RelayEnvelope:
    packet_id: str
    kind: str
    source: str
    destination: str
    hops_left: int
    payload: bytes

    def encode(self) -> bytes:
        packet_id = self.packet_id.encode("utf-8")
        return b"".join((
            _MAGIC,
            struct.pack(">BBB", _KINDS.index(self.kind), self.hops_left, len(packet_id)),
            bytes.fromhex(self.source),
            bytes.fromhex(self.destination),
            struct.pack(">I", len(self.payload)),
            packet_id,
            self.payload,
        ))

    @classmethod
    def create(
        cls,
        kind: str,
        source: str,
        destination: str,
        payload: bytes,
        packet_id: str | None = None,
    ) -> "RelayEnvelope":
        return cls(packet_id or str(uuid.uuid4()), kind, source, destination, MAX_HOPS, payload)

    @classmethod
    def decode(cls, raw: bytes) -> "RelayEnvelope":
        if raw.startswith(_MAGIC):
            envelope = cls._decode_binary(raw)
        else:
            envelope = cls._decode_legacy_json(raw)
        _validate(envelope)
        return envelope

    @classmethod
    def _decode_binary(cls, raw: bytes) -> "RelayEnvelope":
        if len(raw) < _HEADER_SIZE:
            raise ValueError("Invalid relay envelope")
        kind_code, hops_left, id_len = raw[4], raw[5], raw[6]
        if kind_code >= len(_KINDS):
            raise ValueError("Invalid relay envelope")
        payload_len = struct.unpack(">I", raw[71:_HEADER_SIZE])[0]
        packet_id = raw[_HEADER_SIZE : _HEADER_SIZE + id_len].decode("utf-8")
        payload = raw[_HEADER_SIZE + id_len :]
        if len(payload) != payload_len:
            raise ValueError("Invalid relay envelope")
        return cls(
            packet_id=packet_id,
            kind=_KINDS[kind_code],
            source=raw[7:39].hex(),
            destination=raw[39:71].hex(),
            hops_left=hops_left,
            payload=payload,
        )

    @classmethod
    def _decode_legacy_json(cls, raw: bytes) -> "RelayEnvelope":
        data = json.loads(raw.decode("utf-8"))
        return cls(
            packet_id=data["id"],
            kind=data["kind"],
            source=data["source"],
            destination=data["destination"],
            hops_left=data["hops_left"],
            payload=base64.b64decode(data["payload"], validate=True),
        )
