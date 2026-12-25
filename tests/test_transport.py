"""Tests for BLE transport helpers that don't need Bluetooth hardware."""

import asyncio

import pytest

from messenger.config import HEADER_SIZE, MAX_CHUNK_PAYLOAD
from messenger.transport.peripheral import BLECentral, BLEPeripheral, _payload_for_mtu


class FakeCharacteristic:
    value = bytearray()


class FakeServer:
    """Minimal stand-in for a BlessServer."""

    def __init__(self, connected=False, update_results=()):
        self.connected = connected
        self._update_results = list(update_results)
        self.update_calls = 0
        self._characteristic = FakeCharacteristic()

    def get_characteristic(self, uuid):
        return self._characteristic

    def update_value(self, service_uuid, char_uuid):
        self.update_calls += 1
        return self._update_results.pop(0) if self._update_results else True

    async def is_connected(self):
        return self.connected


def test_chunk_capacity_falls_back_to_185_mtu_when_mtu_unknown():
    # bless/Bleak report a 23-byte MTU even on live links (Linux); deriving
    # the chunk size from that yields 9-byte chunks (~200s per key bundle).
    # Unknown MTU must fall back to the assumed 185-byte MTU payload (171).
    assert BLEPeripheral().max_chunk_payload == 171
    assert BLECentral().max_chunk_payload == 171


def test_chunk_capacity_uses_negotiated_mtu_when_known():
    from types import SimpleNamespace

    assert _payload_for_mtu(512) == 498
    assert _payload_for_mtu(185) == 171
    assert _payload_for_mtu(23) == 171
    assert _payload_for_mtu(None) == 171

    central = BLECentral()
    central._client = SimpleNamespace(mtu_size=512)
    assert central.max_chunk_payload == 498

    peripheral = BLEPeripheral()
    peripheral._server = SimpleNamespace(
        peripheral_manager_delegate=SimpleNamespace(
            peripheral_manager=SimpleNamespace(maximumUpdateValueLength=lambda: 509)
        )
    )
    assert peripheral.max_chunk_payload == 498


async def test_peripheral_send_retries_when_notify_queue_full():
    peripheral = BLEPeripheral()
    peripheral._server = FakeServer(update_results=[False, False, True])
    peripheral._connected = True

    await peripheral.send(b"chunk")

    assert peripheral._server.update_calls == 3
    assert bytes(peripheral._server._characteristic.value) == b"chunk"


async def test_peripheral_send_raises_when_queue_stays_full():
    peripheral = BLEPeripheral()
    peripheral._server = FakeServer(update_results=[False] * 10)
    peripheral._connected = True

    with pytest.raises(RuntimeError, match="notify queue"):
        await peripheral.send(b"chunk")


async def test_connection_watcher_fires_connect_and_disconnect():
    peripheral = BLEPeripheral()
    server = FakeServer(connected=True)
    peripheral._server = server
    events = []

    async def on_connect():
        events.append("connect")

    async def on_disconnect():
        events.append("disconnect")

    peripheral.set_callbacks(
        on_data=lambda data: asyncio.sleep(0, result=None),
        on_connect=on_connect,
        on_disconnect=on_disconnect,
    )
    watcher = asyncio.create_task(peripheral._connection_watcher())
    try:
        await asyncio.sleep(0.4)
        assert events == ["connect"]
        assert peripheral.is_connected()

        server.connected = False
        await asyncio.sleep(0.4)
        assert events == ["connect", "disconnect"]
        assert not peripheral.is_connected()
    finally:
        watcher.cancel()


def test_frames_fit_minimum_negotiated_mtu():
    # Frames larger than the negotiated MTU get truncated on notify.
    # The fallback (unknown MTU) must fit a 185-byte MTU, and the absolute
    # protocol cap must fit a 512-byte MTU.
    from messenger.transport.protocol import MessageType, chunk_message

    assert BLEPeripheral().max_chunk_payload + HEADER_SIZE <= 185
    assert MAX_CHUNK_PAYLOAD + HEADER_SIZE <= 512
    # A typical relayed message is ~4.7 KB on the wire (binary envelope);
    # at the fallback payload it should need at most ~40 chunks.
    chunks = chunk_message(
        MessageType.RELAY_MESSAGE, b"x" * 4691,
        max_payload_size=BLEPeripheral().max_chunk_payload,
    )
    assert len(chunks) <= 40
