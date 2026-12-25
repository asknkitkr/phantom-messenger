"""Tests for BLE transport helpers that don't need Bluetooth hardware."""

import asyncio

import pytest

from messenger.config import MAX_CHUNK_PAYLOAD
from messenger.transport.peripheral import BLECentral, BLEPeripheral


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


def test_chunk_capacity_uses_protocol_cap_not_default_mtu():
    # bless/Bleak report a 23-byte MTU even on live links; deriving the
    # chunk size from that yields 9-byte chunks (~200s per key bundle).
    assert BLEPeripheral().max_chunk_payload == MAX_CHUNK_PAYLOAD
    assert BLECentral().max_chunk_payload == MAX_CHUNK_PAYLOAD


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
    # Frames larger than the negotiated MTU get truncated on notify,
    # so the cap must stay within the usual 185-byte MTU.
    from messenger.config import HEADER_SIZE
    from messenger.transport.protocol import MessageType, chunk_message

    assert MAX_CHUNK_PAYLOAD + HEADER_SIZE <= 185
    # A typical relayed message is ~6.3 KB on the wire (PQ signatures);
    # it should need at most ~40 chunks at the current cap.
    chunks = chunk_message(MessageType.RELAY_MESSAGE, b"x" * 6318)
    assert len(chunks) <= 40
