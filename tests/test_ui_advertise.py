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
