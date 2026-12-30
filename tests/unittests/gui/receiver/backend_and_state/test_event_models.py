"""Test Receiver event identities, immutable routing and whois presentation.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import FrozenInstanceError, replace
from datetime import datetime

from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.backend_and_state.event_models import (
    ReceiverContactStatusEvent,
    ReceiverConversationEvent,
    ReceiverEmptyLogEvent,
    ReceiverHistoryLoadEvent,
    ReceiverProfileStatusEvent,
    ReceiverWhoisGroupIDEvent,
    ReceiverWhoisGroupMemberEvent,
)
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverEventModels(unittest.TestCase):
    """Keep event payloads associated with their original conversation or profile."""

    def setUp(self) -> None:
        """Use distinct profile-scoped UIDs for the same remote contact."""
        self.work = nick_to_profile_pub_key('Work')
        self.family = nick_to_profile_pub_key('Family')
        self.alice_work = create_contact(profile_pub_key=self.work)
        self.alice_family = create_contact(profile_pub_key=self.family)
        self.work_uid = str(WindowUID.for_contact(self.alice_work))
        self.family_uid = str(WindowUID.for_contact(self.alice_family))
        self.timestamp = datetime(2026, 7, 16, 12, 30)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_conversation_history_and_empty_log_events_keep_exact_target_and_payload(self) -> None:
        """History count/export intent cannot overwrite another profile's message route."""
        message = MessageDisplay(self.timestamp, 'Alice', 'private message', True, False, False)
        live = ReceiverConversationEvent(self.work_uid, message)
        history = ReceiverHistoryLoadEvent(self.family_uid, 17)
        empty = ReceiverEmptyLogEvent(self.work_uid, False)
        export = ReceiverEmptyLogEvent(self.family_uid, True)
        self.assertEqual(live.uid, self.work_uid)
        self.assertIs(live.message, message)
        self.assertEqual((history.uid, history.msg_to_load), (self.family_uid, 17))
        self.assertEqual((empty.uid, empty.export), (self.work_uid, False))
        self.assertEqual((export.uid, export.export), (self.family_uid, True))
        self.assertNotEqual(live.uid, history.uid)

    def test_presence_events_preserve_identity_time_and_generation_independently(self) -> None:
        """Relay observations carry their own account/UID without inferring trusted profile selection."""
        contact = ReceiverContactStatusEvent(self.timestamp, self.work_uid, True)
        profile = ReceiverProfileStatusEvent(self.timestamp, self.family.onion_address, False, 11, 2)
        updated = replace(profile, is_online=True, generation=12, reason_code=0)
        self.assertEqual((contact.timestamp, contact.uid, contact.is_online), (self.timestamp, self.work_uid, True))
        self.assertEqual((profile.timestamp, profile.address, profile.is_online, profile.generation, profile.reason_code),
                         (self.timestamp, self.family.onion_address, False, 11, 2))
        self.assertEqual((updated.timestamp, updated.address, updated.is_online, updated.generation, updated.reason_code),
                         (self.timestamp, self.family.onion_address, True, 12, 0))
        self.assertFalse(profile.is_online)
        self.assertEqual(profile.generation, 11)

    def test_delivered_events_cannot_be_reassigned_to_another_identity(self) -> None:
        """Immutable event routes prevent consumer code from retargeting queued notifications."""
        message = MessageDisplay(self.timestamp, 'Alice', 'text', False, False, False)
        events = [(ReceiverConversationEvent(self.work_uid, message), 'uid', self.family_uid),
                  (ReceiverHistoryLoadEvent(self.work_uid, 7), 'uid', self.family_uid),
                  (ReceiverEmptyLogEvent(self.work_uid, False), 'uid', self.family_uid),
                  (ReceiverContactStatusEvent(self.timestamp, self.work_uid, True), 'uid', self.family_uid),
                  (ReceiverProfileStatusEvent(self.timestamp, self.work.onion_address, True, 7, 0),
                   'address', self.family.onion_address),
                  (ReceiverWhoisGroupMemberEvent(self.timestamp, self.alice_work.onion_address, 'Alice'),
                   'address', self.family.onion_address)]
        for event, field, other_identity in events:
            with self.subTest(event=type(event).__name__):
                original_identity = getattr(event, field)
                with self.assertRaises(FrozenInstanceError):
                    setattr(event, field, other_identity)
                self.assertEqual(getattr(event, field), original_identity)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_whois_notification_truncates_address_but_preserves_raw_nickname_and_event_identity(self) -> None:
        """The PlainText notification owner receives raw nick text and a five-character public account prefix."""
        address = self.alice_work.onion_address
        event = ReceiverWhoisGroupMemberEvent(self.timestamp, address, '<b>Alice & Bob</b>')
        self.assertEqual(event.message, f'Addr: {address[:5]}\nNick: <b>Alice & Bob</b>')
        self.assertEqual((event.timestamp, event.address, event.nick), (self.timestamp, address, '<b>Alice & Bob</b>'))
        self.assertNotIn(address, event.message)

    def test_group_id_whois_notification_keeps_full_id_raw_name_and_line_breaks(self) -> None:
        """Present the exact two-line lookup result without interpreting group-name markup."""
        group_id = str(GroupID(b'abcd'))
        name     = '<b>Friends & family</b> 🧅'
        event    = ReceiverWhoisGroupIDEvent(self.timestamp, group_id, name)

        self.assertEqual(event.message, f'Group ID: {group_id}\nGroup name: {name}')
        self.assertEqual((event.timestamp, event.group_id, event.group_name), (self.timestamp, group_id, name))

    def test_missing_group_lookup_reports_the_requested_group_id(self) -> None:
        """Show which group could not be found without inventing a group name."""
        group_id = str(GroupID(b'abcd'))
        event    = ReceiverWhoisGroupIDEvent(self.timestamp, group_id, None)

        self.assertEqual(event.message, f'No group with ID {group_id}')
        self.assertEqual((event.timestamp, event.group_id, event.group_name), (self.timestamp, group_id, None))


if __name__ == '__main__':
    unittest.main()
