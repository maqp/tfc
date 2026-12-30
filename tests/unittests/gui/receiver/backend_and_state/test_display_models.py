"""Test immutable Receiver display snapshots and optional metadata defaults.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import FrozenInstanceError, replace
from datetime import datetime

from src.common.statics import SECURITY_THREAT_PREFIX
from src.gui.common.theme.colors import TEXT_CAUTION, TEXT_DANGER
from src.gui.receiver.backend_and_state.display_models import (
    ConversationDisplay,
    FileReceptionDisplay,
    FileTransferDisplay,
    MessageDisplay,
    ReceiverProfileDisplay,
)


class TestReceiverDisplayModels(unittest.TestCase):
    """Check the data contract between Receiver backend events and GUI rendering."""

    def test_system_alert_color_requires_system_origin_and_recognized_prefix(self) -> None:
        """Classify warning and error prefixes without trusting contact message text."""
        cases = [('Error:', TEXT_DANGER), ('Error!', TEXT_DANGER),
                 ('Critical:', TEXT_DANGER), ('Danger!', TEXT_DANGER),
                 (SECURITY_THREAT_PREFIX, TEXT_CAUTION), ('Warning:', TEXT_CAUTION),
                 ('Warning!', TEXT_CAUTION), ('Ordinary notice', None)]
        for prefix, color in cases:
            for system in (False, True):
                with self.subTest(prefix=prefix, system=system):
                    message = MessageDisplay(datetime(2026, 7, 16), 'System', prefix + ' details',
                                             False, system, False)
                    self.assertEqual(message.system_alert_color, color if system else None)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_conversation_defaults_do_not_claim_psk_import_or_profile_identity(self) -> None:
        """Minimal display fixtures carry no inferred owner, identifier, or PSK availability."""
        contact = ConversationDisplay('alice-uid', 'Alice', 'contact', 'alice-address', True)
        group = ConversationDisplay('friends-uid', 'Friends', 'group', '2 member(s)', False)
        self.assertEqual((contact.uid, contact.name, contact.kind, contact.detail, contact.show_unread_counter),
                         ('alice-uid', 'Alice', 'contact', 'alice-address', True))
        self.assertEqual((group.uid, group.kind, group.show_unread_counter), ('friends-uid', 'group', False))
        self.assertEqual((contact.identifier, contact.profile_pub_key, contact.uses_psk, contact.psk_available),
                         ('', '', False, False))
        imported = replace(contact, identifier='alice-address', profile_pub_key='work-profile', uses_psk=True, psk_available=True)
        self.assertEqual((imported.uid, imported.identifier, imported.profile_pub_key, imported.uses_psk, imported.psk_available),
                         ('alice-uid', 'alice-address', 'work-profile', True, True))
        self.assertEqual((contact.profile_pub_key, contact.uses_psk, contact.psk_available), ('', False, False))

    def test_message_defaults_carry_no_file_or_outgoing_user_claim(self) -> None:
        """Text messages preserve raw content for the renderer without acquiring file metadata."""
        timestamp = datetime(2026, 7, 16, 14, 2, 31)
        message = MessageDisplay(timestamp, 'Bob', '<b>Raw & Unicode ☃</b>', True, False, False)
        self.assertEqual((message.timestamp, message.sender, message.content, message.whisper, message.system, message.event),
                         (timestamp, 'Bob', '<b>Raw & Unicode ☃</b>', True, False, False))
        self.assertEqual((message.is_from_user, message.file_name, message.file_size, message.file_path),
                         (False, None, None, None))
        file_message = replace(message, is_from_user=True, file_name='report.txt', file_size='42 MB', file_path='/tmp/report.txt')
        self.assertEqual((file_message.sender, file_message.content, file_message.file_name, file_message.file_size,
                          file_message.file_path, file_message.is_from_user),
                         ('Bob', message.content, 'report.txt', '42 MB', '/tmp/report.txt', True))
        self.assertIsNone(message.file_path)

    def test_profile_snapshots_distinguish_unknown_online_state_and_preserve_unread_identity(self) -> None:
        """Updating Bob's presence/unread snapshot cannot modify Alice's profile data."""
        alice = ReceiverProfileDisplay('alice-key', 'Alice', 'alice-address', 'alice', True, None)
        bob = ReceiverProfileDisplay('bob-key', 'Bob', 'bob-address', 'bob00', False, False, 7)
        charlie = ReceiverProfileDisplay('charlie-key', 'Charlie', 'charlie-address', 'charl', False, True, 13)
        updated = replace(bob, observed_online=True, unread_count=11)
        self.assertEqual((alice.observed_online, bob.observed_online, charlie.observed_online), (None, False, True))
        self.assertEqual((alice.unread_count, bob.unread_count, charlie.unread_count), (0, 7, 13))
        self.assertEqual((updated.profile_pub_key, updated.name, updated.onion_address, updated.truncated_address,
                          updated.active, updated.observed_online, updated.unread_count),
                         ('bob-key', 'Bob', 'bob-address', 'bob00', False, True, 11))
        self.assertNotEqual(updated.profile_pub_key, alice.profile_pub_key)
        self.assertNotEqual(updated.profile_pub_key, charlie.profile_pub_key)
        self.assertFalse(bob.observed_online)

    def test_transfer_and_reception_snapshots_keep_progress_and_routes_distinct(self) -> None:
        """Progress updates retain transfer ID, conversation UID, sender and source independently."""
        transfer = FileTransferDisplay('alice.txt', '1 MB', 'Alice', '2/4', .5, 'alice-uid')
        bob = FileReceptionDisplay('bob-transfer', 'bob-uid', 'Bob', 'bob.txt', '2 MB', .25, 1, 4)
        timestamp = datetime(2026, 7, 16, 14)
        charlie = FileReceptionDisplay('charlie-transfer', 'charlie-uid', 'Charlie', 'charlie.txt', '3 MB',
                                       .75, 3, 4, timestamp, 'traffic_masking')
        updated = replace(bob, percent=.5, current=2)
        self.assertEqual((transfer.file_name, transfer.size, transfer.sender, transfer.complete, transfer.percent, transfer.uid),
                         ('alice.txt', '1 MB', 'Alice', '2/4', .5, 'alice-uid'))
        self.assertEqual((updated.transfer_id, updated.uid, updated.sender, updated.file_name, updated.size,
                          updated.percent, updated.current, updated.total, updated.timestamp, updated.source),
                         ('bob-transfer', 'bob-uid', 'Bob', 'bob.txt', '2 MB', .5, 2, 4, None, 'multicast'))
        self.assertEqual((charlie.uid, charlie.transfer_id, charlie.timestamp, charlie.source),
                         ('charlie-uid', 'charlie-transfer', timestamp, 'traffic_masking'))
        self.assertEqual((bob.percent, bob.current), (.25, 1))
        self.assertNotEqual(updated.uid, transfer.uid)
        self.assertNotEqual(updated.uid, charlie.uid)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_delivered_snapshots_cannot_be_reassigned_to_another_identity(self) -> None:
        """Consumer code must construct a new snapshot rather than mutate delivered routing or sender fields."""
        snapshots = [(ConversationDisplay('alice-uid', 'Alice', 'contact', 'address', True), 'uid', 'bob-uid'),
                     (ReceiverProfileDisplay('alice-key', 'Alice', 'address', 'alice', True, None), 'profile_pub_key', 'bob-key'),
                     (MessageDisplay(datetime(2026, 7, 16), 'Alice', 'message', False, False, False), 'sender', 'Bob'),
                     (FileTransferDisplay('alice.txt', '1 MB', 'Alice', '1/2', .5, 'alice-uid'), 'uid', 'bob-uid'),
                     (FileReceptionDisplay('alice-transfer', 'alice-uid', 'Alice', 'alice.txt', '1 MB', .5, 1, 2), 'uid', 'bob-uid')]
        for snapshot, field, other_identity in snapshots:
            with self.subTest(snapshot=type(snapshot).__name__):
                original_identity = getattr(snapshot, field)
                with self.assertRaises(FrozenInstanceError):
                    setattr(snapshot, field, other_identity)
                self.assertEqual(getattr(snapshot, field), original_identity)


if __name__ == '__main__':
    unittest.main()
