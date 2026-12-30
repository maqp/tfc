"""Test profile-scoped contact resolution for Receiver GUI workflows.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from unittest.mock import call, Mock

from src.common.entities.window_uid import WindowUID
from src.database.db_contacts import ContactList
from src.gui.receiver.contact_management.contact_backend import ReceiverContactBackend
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverContactBackend(unittest.TestCase):
    """Resolve real contact identities, mocking only the database lookup boundary."""

    def setUp(self) -> None:
        """Give the same remote contact distinct owning profiles and composite UIDs."""
        self.work = create_contact(profile_pub_key=nick_to_profile_pub_key('Work'))
        self.family = create_contact(profile_pub_key=nick_to_profile_pub_key('Family'))
        self.contacts = {WindowUID.for_contact(contact): contact for contact in (self.work, self.family)}
        self.contact_list = Mock(spec=ContactList)
        self.contact_list.get_contact_by_window_uid.side_effect = self.contacts.__getitem__
        self.backend = ReceiverContactBackend()
        self.backend.contact_list = self.contact_list

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_exact_composite_uid_resolves_contact_in_its_owning_profile(self) -> None:
        """Identical remote keys must never make Work's selection resolve to Family's contact."""
        for contact in (self.work, self.family):
            with self.subTest(profile=contact.profile_pub_key):
                uid = WindowUID.for_contact(contact)
                self.assertIs(self.backend._contact_from_uid(str(uid)), contact)
        self.assertEqual(self.contact_list.get_contact_by_window_uid.call_args_list,
                         [call(WindowUID.for_contact(self.work)), call(WindowUID.for_contact(self.family))])
        self.assertEqual(self.work.onion_pub_key, self.family.onion_pub_key)
        self.assertNotEqual(WindowUID.for_contact(self.work), WindowUID.for_contact(self.family))

    def test_malformed_hex_selection_fails_before_database_access(self) -> None:
        """Invalid GUI identifiers cannot initiate a fallback lookup by nickname or account."""
        for selection in ('not hex', 'a'):
            with self.subTest(selection=selection):
                with self.assertRaisesRegex(RuntimeError, r'^Invalid contact selection\.$') as raised:
                    self.backend._contact_from_uid(selection)
                self.assertIsInstance(raised.exception.__cause__, ValueError)
        self.contact_list.get_contact_by_window_uid.assert_not_called()

    def test_system_unknown_and_unscoped_remote_identity_are_rejected(self) -> None:
        """System windows and bare remote public keys cannot substitute for a profile-scoped contact UID."""
        for selection in (str(WindowUID.system_messages()), 'ff' * 32, self.work.onion_pub_key.public_bytes_raw.hex()):
            with self.subTest(selection=selection):
                with self.assertRaisesRegex(RuntimeError, r'^Selected conversation is not a contact\.$') as raised:
                    self.backend._contact_from_uid(selection)
                self.assertIsInstance(raised.exception.__cause__, KeyError)


if __name__ == '__main__':
    unittest.main()
