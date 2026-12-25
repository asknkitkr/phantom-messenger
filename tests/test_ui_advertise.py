"""Advertise-button popup feedback, driven through the Textual pilot."""

import asyncio
import contextvars

from textual._context import active_app
from textual.widgets import Static

from messenger.crypto.keys import KeyManager
from messenger.storage.database import DatabaseManager
from messenger.transport.peripheral import BLEPeripheral
from messenger.transport.protocol import Chunk, MessageType
from messenger.ui.app import AdvertiseStatusScreen, MainScreen, PhantomApp


def _make_app(tmp_path):
    key_manager = KeyManager(keys_dir=tmp_path / "keys")
    key_manager.generate()
    key_manager.save("popup-test-passphrase")
    db_manager = DatabaseManager(db_path=tmp_path / "phantom.db")
    assert db_manager.open("popup-test-passphrase")
    return PhantomApp(key_manager=key_manager, db_manager=db_manager, transport=None), db_manager


def _popup_text(app) -> str:
    static = app.screen.query_one("#advertise-status-text", Static)
    return str(getattr(static, "content", None) or static.renderable)


async def test_advertise_click_shows_popup_and_updates_on_success(tmp_path, monkeypatch):
    async def fake_start(self):
        self._advertising = True

    monkeypatch.setattr(BLEPeripheral, "start", fake_start)
    app, db_manager = _make_app(tmp_path)
    try:
        async with app.run_test() as pilot:
            app.switch_screen(MainScreen())
            await pilot.pause()

            await pilot.click("#advertise-btn")
            await pilot.pause()
            await asyncio.sleep(0.3)
            await pilot.pause()

            assert isinstance(app.screen, AdvertiseStatusScreen)
            assert "Advertising now" in _popup_text(app)

            # Clicking Advertise again reports the already-advertising state.
            await pilot.click("#close-advertise-btn")
            await pilot.pause()
            await pilot.click("#advertise-btn")
            await pilot.pause()

            assert isinstance(app.screen, AdvertiseStatusScreen)
            assert "Already advertising" in _popup_text(app)
    finally:
        db_manager.close()


async def test_advertise_failure_is_shown_in_popup(tmp_path, monkeypatch):
    async def failing_start(self):
        raise RuntimeError("bluetooth unavailable")

    monkeypatch.setattr(BLEPeripheral, "start", failing_start)
    app, db_manager = _make_app(tmp_path)
    try:
        async with app.run_test() as pilot:
            app.switch_screen(MainScreen())
            await pilot.pause()

            await pilot.click("#advertise-btn")
            await pilot.pause()
            await asyncio.sleep(0.3)
            await pilot.pause()

            assert isinstance(app.screen, AdvertiseStatusScreen)
            text = _popup_text(app)
            assert "Advertising failed" in text
            assert "bluetooth unavailable" in text
    finally:
        db_manager.close()


async def test_ble_data_handler_restores_active_app_context(tmp_path):
    # BLE delegate threads create the data task outside Textual's context,
    # so active_app is unset; screens pushed from there (e.g. VerifyPeerScreen)
    # previously crashed their timers with LookupError on active_app.get().
    app, db_manager = _make_app(tmp_path)
    seen = {}

    async def record(msg_type, payload):
        seen["app"] = active_app.get()

    app._handle_complete_message = record
    try:
        async with app.run_test() as pilot:
            app.switch_screen(MainScreen())
            await pilot.pause()

            chunk = Chunk(MessageType.ACK, 0, 1, b"x" * 36)
            await asyncio.create_task(
                app._on_data_received(chunk.to_bytes()),
                context=contextvars.Context(),
            )

            assert seen.get("app") is app
    finally:
        db_manager.close()


async def test_app_exit_with_draft_does_not_crash_on_unmount(tmp_path):
    # Regression: at shutdown MainScreen.on_unmount queried #message-input
    # after Textual had pruned it, crashing app exit with NoMatches.
    from messenger.storage.models import Contact

    app, db_manager = _make_app(tmp_path)
    contact = Contact(name="Bob", public_key="b" * 64, verify_key="a" * 64)
    db_manager.save_contact(contact)
    try:
        async with app.run_test() as pilot:
            main = MainScreen()
            app.switch_screen(main)
            await pilot.pause()
            main.selected_contact = contact.id

            await pilot.click("#message-input")
            await pilot.press("h", "i")
            await pilot.pause()
            await asyncio.sleep(0.6)  # let the debounced draft save fire
            await pilot.pause()
            assert db_manager.get_draft(contact.id) == "hi"
        # Exiting run_test shuts the app down and prunes MainScreen;
        # on_unmount must not raise (it previously crashed with NoMatches).
    finally:
        db_manager.close()


async def test_send_clears_input_and_saved_draft(tmp_path):
    # Regression: after Send, refresh_messages() re-filled the input from
    # the still-saved draft, so the sent text reappeared in the field.
    from messenger.storage.models import Contact
    from textual.widgets import Input

    app, db_manager = _make_app(tmp_path)
    contact = Contact(name="Bob", public_key="b" * 64, verify_key="a" * 64)
    db_manager.save_contact(contact)
    try:
        async with app.run_test() as pilot:
            main = MainScreen()
            app.switch_screen(main)
            await pilot.pause()
            main.selected_contact = contact.id

            await pilot.click("#message-input")
            await pilot.press("h", "e", "l", "l", "o")
            await pilot.pause()
            await asyncio.sleep(0.6)  # let the debounced draft save persist
            await pilot.pause()
            assert db_manager.get_draft(contact.id) == "hello"

            await pilot.click("#send-btn")
            await pilot.pause()
            await asyncio.sleep(0.1)
            await pilot.pause()

            message_input = app.screen.query_one("#message-input", Input)
            assert message_input.value == ""
            assert db_manager.get_draft(contact.id) == ""
    finally:
        db_manager.close()


async def test_unlock_shows_busy_state_without_freezing_ui(tmp_path, monkeypatch):
    # Regression: Unlock ran the ~2.3s Argon2id derive synchronously on the
    # UI thread, freezing the login screen. It now runs in a worker thread
    # with the button showing progress.
    import time

    from textual.widgets import Button, Input

    from messenger.crypto.keys import KeyManager as KeyManagerClass
    from messenger.ui.app import LoginScreen

    app, db_manager = _make_app(tmp_path)
    db_manager.close()  # the unlock handler will reopen it
    snapshots = []

    async def snapshot_button():
        button = app.screen.query_one("#unlock-btn", Button)
        snapshots.append((str(button.label), button.disabled))

    def slow_load(self, passphrase):
        # Runs in the worker thread; snapshot the UI from the loop thread
        # while the derive is still in flight.
        asyncio.run_coroutine_threadsafe(snapshot_button(), loop).result(timeout=5)
        time.sleep(0.3)
        return True

    monkeypatch.setattr(KeyManagerClass, "load", slow_load)
    try:
        async with app.run_test() as pilot:
            loop = asyncio.get_running_loop()
            await pilot.pause()
            assert isinstance(app.screen, LoginScreen)
            app.screen.query_one("#passphrase-input", Input).value = "popup-test-passphrase"

            await pilot.click("#unlock-btn")
            await asyncio.sleep(0.9)
            await pilot.pause()

            assert snapshots == [("Unlocking…", True)]
            assert isinstance(app.screen, MainScreen)
    finally:
        db_manager.close()


async def test_refresh_messages_appends_and_prepends_without_rebuild(tmp_path):
    from messenger.storage.models import (
        Contact,
        Message as ChatMessage,
        MessageDirection,
        MessageStatus,
    )
    from textual.containers import ScrollableContainer

    app, db_manager = _make_app(tmp_path)
    contact = Contact(name="Bob", public_key="b" * 64, verify_key="a" * 64)
    db_manager.save_contact(contact)
    m1 = ChatMessage(contact_id=contact.id, content="one", direction=MessageDirection.SENT, status=MessageStatus.PENDING)
    m2 = ChatMessage(contact_id=contact.id, content="two", direction=MessageDirection.RECEIVED)
    m3 = ChatMessage(contact_id=contact.id, content="three", direction=MessageDirection.SENT, status=MessageStatus.PENDING)
    m0 = ChatMessage(contact_id=contact.id, content="zero", direction=MessageDirection.RECEIVED)
    try:
        async with app.run_test() as pilot:
            main = MainScreen()
            app.switch_screen(main)
            await pilot.pause()
            container = main.query_one("#chat-messages", ScrollableContainer)

            main.refresh_messages(contact, [m1, m2])
            await pilot.pause()
            rows_before = list(container.children)
            assert len(rows_before) == 2

            # Status change + append: existing row widgets are reused.
            m1.status = MessageStatus.DELIVERED
            main.refresh_messages(contact, [m1, m2, m3])
            await pilot.pause()
            rows_after = list(container.children)
            assert len(rows_after) == 3
            assert rows_after[0] is rows_before[0]
            assert rows_after[1] is rows_before[1]
            assert "(delivered)" in str(rows_after[0].content)

            # Load-older prepend: older row inserted at the top, others kept.
            main.refresh_messages(contact, [m0, m1, m2, m3])
            await pilot.pause()
            rows_prepended = list(container.children)
            assert len(rows_prepended) == 4
            assert rows_prepended[1] is rows_before[0]
            assert "zero" in str(rows_prepended[0].content)
    finally:
        db_manager.close()


async def test_receive_tries_connected_contact_first(tmp_path):
    from messenger.crypto.encryption import MessageEncryptor
    from messenger.storage.models import Contact
    from messenger.transport.protocol import MessageType

    app, db_manager = _make_app(tmp_path)
    senders = []
    contacts = []
    for i in range(2):
        km = KeyManager(keys_dir=tmp_path / f"sender{i}")
        km.generate()
        senders.append(km)
        contact = Contact(
            name=f"S{i}",
            public_key=km.public_key_hex,
            verify_key=km.identity_hex,
            kem_key=km.kem_public_key,
            pq_verify_key=km.pq_verify_key,
        )
        db_manager.save_contact(contact)
        contacts.append(contact)

    connected = contacts[1]
    app._connected_contact_id = connected.id
    order = []
    original = app.key_manager.decapsulate_message_key

    def recording(peer_public, peer_kem, kemct, eph):
        order.append(peer_public)
        return original(peer_public, peer_kem, kemct, eph)

    app.key_manager.decapsulate_message_key = recording
    sender_km = senders[1]
    mk, kemct, eph = sender_km.encapsulate_message_key(
        app.key_manager.public_key_hex, app.key_manager.kem_public_key
    )
    blob = MessageEncryptor(mk, sender_km.signing_key, sender_km.mldsa_private_key).encrypt(
        "hi from connected", kemct, bytes.fromhex(eph)
    )
    try:
        async with app.run_test() as pilot:
            app.switch_screen(MainScreen())
            await pilot.pause()
            await app._handle_complete_message(MessageType.TEXT_MESSAGE, blob)
            await pilot.pause()
            assert order[0] == connected.public_key
            messages = db_manager.get_messages(connected.id)
            assert [m.content for m in messages] == ["hi from connected"]
    finally:
        db_manager.close()


async def test_relay_counts_cache_avoids_redecoding(tmp_path, monkeypatch):
    from messenger.transport.mesh import RelayEnvelope

    app, db_manager = _make_app(tmp_path)
    dest_a, dest_b = "d" * 64, "e" * 64
    envelopes = [
        RelayEnvelope.create("message", "a" * 64, dest_a, b"p1", packet_id=f"{1:064x}"),
        RelayEnvelope.create("message", "a" * 64, dest_a, b"p2", packet_id=f"{2:064x}"),
        RelayEnvelope.create("ack", "a" * 64, dest_b, b"p3"),
    ]
    for env in envelopes:
        db_manager.queue_relay(env.packet_id, env.encode(), "")

    decode_calls = []
    original_decode = RelayEnvelope.decode.__func__

    def counting_decode(cls, raw):
        decode_calls.append(1)
        return original_decode(cls, raw)

    monkeypatch.setattr(RelayEnvelope, "decode", classmethod(counting_decode))
    try:
        assert app._relay_counts() == {dest_a: 2, dest_b: 1}
        assert len(decode_calls) == 3
        assert app._relay_counts() == {dest_a: 2, dest_b: 1}
        assert len(decode_calls) == 3  # cached: no re-decode

        extra = RelayEnvelope.create("ack", "a" * 64, dest_b, b"p4")
        db_manager.queue_relay(extra.packet_id, extra.encode(), "")
        assert app._relay_counts() == {dest_a: 2, dest_b: 2}
        assert len(decode_calls) == 4  # only the new packet decoded
    finally:
        db_manager.close()


async def test_disaster_mode_login_toggle_unlock_resumes_and_persists(tmp_path, monkeypatch):
    from textual.widgets import Button, Input

    from messenger.transport.peripheral import BLEPeripheral
    from messenger.ui.app import LoginScreen

    async def fake_start(self):
        self._advertising = True

    monkeypatch.setattr(BLEPeripheral, "start", fake_start)
    app, db_manager = _make_app(tmp_path)
    db_manager.close()  # real unlock reopens it
    try:
        async with app.run_test() as pilot:
            await pilot.pause()
            assert isinstance(app.screen, LoginScreen)

            await pilot.click("#disaster-login-btn")
            await pilot.pause()
            login_btn = app.screen.query_one("#disaster-login-btn", Button)
            assert str(login_btn.label) == "DISASTER MODE: ON"

            app.screen.query_one("#passphrase-input", Input).value = "popup-test-passphrase"
            await pilot.click("#unlock-btn")
            for _ in range(25):
                await pilot.pause()
                await asyncio.sleep(0.2)
                if isinstance(app.screen, MainScreen):
                    break

            assert isinstance(app.screen, MainScreen)
            assert app.disaster_mode is True
            assert db_manager.get_setting("disaster_mode") == "1"
            panel = app.screen.query_one("#crisis-panel")
            assert str(panel.styles.display) == "block"
            assert app._disaster_task is not None and not app._disaster_task.done()

            await pilot.click("#disaster-btn")  # exit disaster mode
            await pilot.pause()
            assert app.disaster_mode is False
            assert db_manager.get_setting("disaster_mode") == "0"
            assert str(panel.styles.display) == "none"
    finally:
        if app.disaster_mode:
            app.set_disaster_mode(False)
        db_manager.close()


async def test_crisis_buttons_send_status_messages(tmp_path, monkeypatch):
    from textual.widgets import Button, Input

    from messenger.storage.models import Contact
    from messenger.transport.peripheral import BLEPeripheral

    async def fake_start(self):
        self._advertising = True

    monkeypatch.setattr(BLEPeripheral, "start", fake_start)
    app, db_manager = _make_app(tmp_path)
    contact = Contact(name="Bob", public_key="b" * 64, verify_key="a" * 64)
    db_manager.save_contact(contact)
    try:
        async with app.run_test() as pilot:
            main = MainScreen()
            app.switch_screen(main)
            await pilot.pause()
            main.selected_contact = contact.id

            await pilot.click("#disaster-btn")
            await pilot.pause()
            assert app.disaster_mode is True

            main.query_one("#crisis-location", Input).value = "Gate 2"
            await pilot.click("#crisis-sos-btn")
            await pilot.pause()
            await asyncio.sleep(0.2)
            await pilot.pause()
            contents = [m.content for m in db_manager.get_messages(contact.id)]
            assert contents[-1] == "SOS — need help. Location: Gate 2"

            await pilot.click("#crisis-ok-btn")
            await pilot.pause()
            await asyncio.sleep(0.2)
            await pilot.pause()
            contents = [m.content for m in db_manager.get_messages(contact.id)]
            assert contents[-1].startswith("I'm OK")

            power_btn = main.query_one("#crisis-power-btn", Button)
            assert str(power_btn.label) == "Power: Battery saver"
            await pilot.click("#crisis-power-btn")
            await pilot.pause()
            assert str(power_btn.label) == "Power: Fast scan"
            assert app._disaster_fast_scan is True

            await pilot.click("#disaster-btn")  # cleanup: stop the loop
            await pilot.pause()
            assert app.disaster_mode is False
    finally:
        if app.disaster_mode:
            app.set_disaster_mode(False)
        db_manager.close()
