"""Unit tests for the storage module."""

import time
import pytest

from messenger.storage.database import DatabaseManager
from messenger.storage.models import (
    Contact,
    Message,
    MessageDirection,
    MessageStatus,
)


@pytest.fixture
def db(tmp_path):
    """Create a fresh database for each test."""
    db_path = tmp_path / "test.db"
    manager = DatabaseManager(db_path=db_path)
    assert manager.open("test_passphrase") is True
    yield manager
    manager.close()


class TestDatabaseContacts:
    """Tests for contact CRUD operations."""

    def test_save_and_get_contact(self, db):
        contact = Contact(name="Alice", public_key="a" * 64, verify_key="b" * 64)
        db.save_contact(contact)

        loaded = db.get_contact(contact.id)
        assert loaded is not None
        assert loaded.name == "Alice"
        assert loaded.public_key == "a" * 64

    def test_get_contact_by_public_key(self, db):
        contact = Contact(name="Bob", public_key="c" * 64, verify_key="d" * 64)
        db.save_contact(contact)

        loaded = db.get_contact_by_public_key("c" * 64)
        assert loaded is not None
        assert loaded.name == "Bob"

    def test_get_nonexistent_contact(self, db):
        assert db.get_contact("nonexistent") is None

    def test_get_all_contacts(self, db):
        for i in range(3):
            db.save_contact(
                Contact(
                    name=f"User {i}",
                    public_key=f"{i}" * 64,
                    verify_key=f"{i}" * 64,
                    last_seen=time.time() + i,
                )
            )

        contacts = db.get_all_contacts()
        assert len(contacts) == 3
        # Should be ordered by last_seen DESC
        assert contacts[0].name == "User 2"

    def test_update_contact(self, db):
        contact = Contact(name="Old Name", public_key="e" * 64, verify_key="f" * 64)
        db.save_contact(contact)

        contact.name = "New Name"
        db.save_contact(contact)

        loaded = db.get_contact(contact.id)
        assert loaded.name == "New Name"

    def test_delete_contact(self, db):
        contact = Contact(name="Deleteme", public_key="g" * 64, verify_key="h" * 64)
        db.save_contact(contact)
        db.delete_contact(contact.id)
        assert db.get_contact(contact.id) is None

    def test_block_contact_persists(self, db):
        contact = Contact(name="Blocked", public_key="i" * 64, verify_key="j" * 64)
        db.save_contact(contact)

        db.set_contact_blocked(contact.id, True)

        assert db.get_contact(contact.id).blocked is True


class TestDatabaseMessages:
    """Tests for message CRUD operations."""

    @pytest.fixture
    def contact(self, db):
        c = Contact(name="TestPeer", public_key="x" * 64, verify_key="y" * 64)
        db.save_contact(c)
        return c

    def test_save_and_get_messages(self, db, contact):
        msg = Message(
            contact_id=contact.id,
            content="Hello there!",
            direction=MessageDirection.SENT,
        )
        db.save_message(msg)

        messages = db.get_messages(contact.id)
        assert len(messages) == 1
        assert messages[0].content == "Hello there!"
        assert messages[0].direction == MessageDirection.SENT

    def test_messages_ordered_chronologically(self, db, contact):
        for i in range(5):
            db.save_message(
                Message(
                    contact_id=contact.id,
                    content=f"Message {i}",
                    timestamp=1000 + i,
                    direction=MessageDirection.SENT,
                )
            )

        messages = db.get_messages(contact.id)
        assert len(messages) == 5
        assert messages[0].content == "Message 0"
        assert messages[4].content == "Message 4"

    def test_mark_messages_read(self, db, contact):
        db.save_message(
            Message(
                contact_id=contact.id,
                content="Unread msg",
                direction=MessageDirection.RECEIVED,
                is_read=False,
            )
        )

        db.mark_messages_read(contact.id)
        messages = db.get_messages(contact.id)
        assert all(m.is_read for m in messages)

    def test_update_message_status(self, db, contact):
        msg = Message(
            contact_id=contact.id,
            content="Pending msg",
            direction=MessageDirection.SENT,
            status=MessageStatus.PENDING,
        )
        db.save_message(msg)

        db.update_message_status(msg.id, MessageStatus.DELIVERED)
        messages = db.get_messages(contact.id)
        assert messages[0].status == MessageStatus.DELIVERED

    def test_get_messages_with_limit(self, db, contact):
        for i in range(10):
            db.save_message(
                Message(
                    contact_id=contact.id,
                    content=f"Msg {i}",
                    timestamp=1000 + i,
                )
            )

        messages = db.get_messages(contact.id, limit=3)
        assert len(messages) == 3

    def test_message_expiry_removes_only_old_messages(self, db, contact):
        db.save_message(
            Message(contact_id=contact.id, content="old", timestamp=time.time() - 120)
        )
        db.save_message(Message(contact_id=contact.id, content="new", timestamp=time.time()))

        db.set_message_expiry(60)

        assert [message.content for message in db.get_messages(contact.id)] == ["new"]

    def test_settings_are_persisted(self, db):
        db.set_setting("theme", "dark")

        assert db.get_setting("theme") == "dark"

    def test_delete_contact_cascades_messages(self, db, contact):
        db.save_message(
            Message(contact_id=contact.id, content="Will be deleted")
        )
        db.delete_contact(contact.id)
        messages = db.get_messages(contact.id)
        assert len(messages) == 0


class TestDatabaseConversations:
    """Tests for conversation aggregation."""

    def test_get_conversations(self, db):
        c1 = Contact(
            name="Alice", public_key="1" * 64, verify_key="2" * 64, last_seen=100
        )
        c2 = Contact(
            name="Bob", public_key="3" * 64, verify_key="4" * 64, last_seen=200
        )
        db.save_contact(c1)
        db.save_contact(c2)

        db.save_message(
            Message(contact_id=c1.id, content="Hi Alice", timestamp=50)
        )
        db.save_message(
            Message(contact_id=c2.id, content="Hi Bob", timestamp=100)
        )

        convos = db.get_conversations()
        assert len(convos) == 2
        # Most recent message first
        assert convos[0].contact.name == "Bob"

    def test_conversation_unread_count(self, db):
        c = Contact(name="Peer", public_key="5" * 64, verify_key="6" * 64)
        db.save_contact(c)

        db.save_message(
            Message(
                contact_id=c.id,
                content="Unread 1",
                direction=MessageDirection.RECEIVED,
                is_read=False,
            )
        )
        db.save_message(
            Message(
                contact_id=c.id,
                content="Unread 2",
                direction=MessageDirection.RECEIVED,
                is_read=False,
            )
        )
        db.save_message(
            Message(
                contact_id=c.id,
                content="Sent msg",
                direction=MessageDirection.SENT,
            )
        )

        convos = db.get_conversations()
        assert convos[0].unread_count == 2


class TestDatabaseSecurity:
    """Tests for database encryption behavior."""

    def test_wrong_passphrase_fails_with_sqlcipher(self, tmp_path):
        """If SQLCipher is installed, a wrong passphrase should fail."""
        from messenger.storage.database import HAS_SQLCIPHER

        db_path = tmp_path / "encrypted.db"

        db1 = DatabaseManager(db_path=db_path)
        db1.open("correct_password")
        db1.save_contact(Contact(name="Test"))
        db1.close()

        db2 = DatabaseManager(db_path=db_path)
        if HAS_SQLCIPHER:
            assert db2.open("wrong_password") is False
        else:
            # Without SQLCipher, the application fails closed rather than
            # silently creating an unencrypted database.
            assert db2.open("wrong_password") is False
        db2.close()

    def test_reset_removes_plaintext_migration_backup(self, tmp_path):
        db_path = tmp_path / "phantom.db"
        backup_path = tmp_path / "phantom.db.bak"
        db_path.write_bytes(b"encrypted-placeholder")
        backup_path.write_bytes(b"SQLite format 3\x00legacy")

        DatabaseManager(db_path=db_path).reset()

        assert not db_path.exists()
        assert not backup_path.exists()


def test_disaster_profile_raises_relay_caps(db):
    for i in range(600):
        db.queue_relay(f"{i:064x}", b"x", "")
    assert len(db.get_queued_relays()) == 500  # normal cap prunes to 500

    db.set_disaster_profile(True)
    for i in range(600, 1200):
        db.queue_relay(f"{i:064x}", b"x", "")
    assert len(db.get_queued_relays()) == 1100  # disaster cap keeps them

    # Retention: a 10-day-old packet survives disaster profile (30 days),
    # but is pruned under the normal 7-day retention.
    db.queue_relay("f" * 64, b"x", "")
    db._db.execute(
        "UPDATE relay_queue SET created_at=? WHERE packet_id=?",
        (time.time() - 10 * 86400, "f" * 64),
    )
    db._db.commit()
    assert any(pid == "f" * 64 for pid, _, _ in db.get_queued_relays())

    db.set_disaster_profile(False)
    assert all(pid != "f" * 64 for pid, _, _ in db.get_queued_relays())


def test_relay_priority_eviction_keeps_sos(db):
    # Fill past the normal 500 cap with chat packets, then add SOS packets:
    # eviction must drop low-priority chat, not SOS.
    for i in range(500):
        db.queue_relay(f"{i:064x}", b"x", "", priority=1)
    assert len(db.get_queued_relays()) == 500
    for i in range(500, 510):
        db.queue_relay(f"{i:064x}", b"x", "", priority=3)
    queued = db.get_queued_relays()
    assert len(queued) == 500
    queued_ids = {pid for pid, _, _ in queued}
    assert all(f"{i:064x}" in queued_ids for i in range(500, 510))
    # SOS packets forward first
    assert queued[0][0] == f"{500:064x}"


def test_shelter_messages_roundtrip(db):
    db.save_shelter_message("p" * 36, "a" * 64, "sos", {"text": "SOS", "location": "Gate 2"})
    rows = db.get_shelter_messages()
    assert len(rows) == 1
    assert rows[0]["kind"] == "sos"
    assert rows[0]["payload"] == {"text": "SOS", "location": "Gate 2"}


def test_relay_priority_column_migrates_existing_db(tmp_path):
    # Simulate a pre-Phase-1 database: drop the column/table, reopen, and
    # confirm migration restores them.
    path = tmp_path / "old.db"
    manager = DatabaseManager(db_path=path)
    assert manager.open("migration-passphrase")
    manager._db.execute("ALTER TABLE relay_queue DROP COLUMN priority")
    manager._db.execute("DROP TABLE shelter_messages")
    manager._db.commit()
    manager.close()

    reopened = DatabaseManager(db_path=path)
    assert reopened.open("migration-passphrase")
    reopened.queue_relay("a" * 64, b"x", "", priority=3)
    assert reopened.get_queued_relays()[0][0] == "a" * 64
    assert reopened.get_shelter_messages() == []
    reopened.close()
