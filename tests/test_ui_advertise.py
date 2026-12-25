"""Advertise-button popup feedback, driven through the Textual pilot."""

import asyncio

from textual.widgets import Static

from messenger.crypto.keys import KeyManager
from messenger.storage.database import DatabaseManager
from messenger.transport.peripheral import BLEPeripheral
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
