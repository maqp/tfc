"""Test profile-scoped Receiver conversation identity and PSK display state.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from unittest.mock import call, MagicMock, Mock

from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import ValidationError
from src.common.statics import KexStatus
from src.common.types_custom import BoolLogMessages, BoolShowNotifications
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.conversation_catalog import ReceiverConversationCatalog
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverConversationCatalog(unittest.TestCase):
    """Use real contacts, groups and composite UIDs, mocking only database access."""

    def setUp(self) -> None:
        """Give three profiles deliberately overlapping remote contacts and group IDs."""
        self.work = nick_to_profile_pub_key('Work')
        self.family = nick_to_profile_pub_key('Family')
        self.third = nick_to_profile_pub_key('Third')
        self.alice_work = create_contact(profile_pub_key=self.work, kex_status=KexStatus.PSK_NO_RX_PSK)
        self.alice_family = create_contact(profile_pub_key=self.family,
                                           kex_status=KexStatus.PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING,
                                           notifications=BoolShowNotifications(False))
        self.bob = create_contact('bob', profile_pub_key=self.work)
        self.charlie = create_contact('Charlie', profile_pub_key=self.third)
        self.contacts = [self.charlie, self.bob, self.alice_family, self.alice_work]
        settings = Mock(spec=Settings)
        settings.max_number_of_group_members = 10
        group_id = GroupID(b'\x01\x02\x03\x04')
        self.work_group = Group(GroupName('Work group'), group_id, BoolLogMessages(True), BoolShowNotifications(True),
                                 [self.alice_work, self.bob], settings, Mock(), self.work)
        self.family_group = Group(GroupName('Family group'), group_id, BoolLogMessages(True), BoolShowNotifications(False),
                                   [self.alice_family], settings, Mock(), self.family)
        self.groups = [self.work_group, self.family_group]
        self.catalog = ReceiverConversationCatalog()
        self.contact_list = Mock(spec=ContactList)
        self.contact_list.get_list_of_contacts.return_value = self.contacts
        self.group_list = MagicMock(spec=GroupList)
        self.group_list.__iter__.side_effect = lambda: iter(self.groups)
        self.group_list.get_groups_for_profile.side_effect = (
            lambda profile: [group for group in self.groups if group.profile_pub_key == profile])
        self.profiles = Mock(spec=ProfileDirectory)
        self.profiles.active_profile_pub_key = self.work
        self.key_store = Mock(spec=KeyStore)
        self.key_store.has_rx_mk.side_effect = (
            lambda contact_key, profile: contact_key == self.alice_family.onion_pub_key and profile == self.family)
        self.catalog.contact_list = self.contact_list
        self.catalog.group_list = self.group_list
        self.catalog.profiles = self.profiles
        self.catalog.key_store = self.key_store

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_no_trusted_active_profile_suppresses_all_queries_and_identity_maps(self) -> None:
        """Before a trusted snapshot exists, no contact/group identity may reach navigation or unread attribution."""
        self.profiles.active_profile_pub_key = None
        self.assertEqual(self.catalog.list_conversations(), [])
        self.assertEqual(self.catalog.list_all_conversations(), [])
        self.assertEqual(self.catalog.conversation_profile_ids(), {})
        self.assertIsNone(self.catalog.conversation_by_uid('unknown'))
        self.contact_list.get_list_of_contacts.assert_not_called()
        self.group_list.get_groups_for_profile.assert_not_called()
        self.group_list.__iter__.assert_not_called()
        self.key_store.has_rx_mk.assert_not_called()

    def test_active_profile_filters_contacts_and_groups_and_switching_replaces_visible_rows(self) -> None:
        """The same remote Alice and group ID belong to separate profile-scoped conversations."""
        work_rows = self.catalog.list_conversations()
        self.assertEqual([row.name for row in work_rows], ['Alice', 'bob', 'Work group'])
        self.assertEqual([row.uid for row in work_rows], [WindowUID.for_contact(self.alice_work).raw_bytes.hex(),
                                                        WindowUID.for_contact(self.bob).raw_bytes.hex(),
                                                        WindowUID.for_group(self.work_group).raw_bytes.hex()])
        self.assertTrue(all(row.profile_pub_key == self.work.public_bytes_raw.hex() for row in work_rows))
        self.profiles.active_profile_pub_key = self.family
        family_rows = self.catalog.list_conversations()
        self.assertEqual([row.name for row in family_rows], ['Alice', 'Family group'])
        self.assertTrue(all(row.profile_pub_key == self.family.public_bytes_raw.hex() for row in family_rows))
        self.assertTrue(set(row.uid for row in work_rows).isdisjoint(row.uid for row in family_rows))
        self.assertEqual(self.group_list.get_groups_for_profile.call_args_list, [call(self.work), call(self.family)])

    def test_background_lookup_and_unread_mapping_preserve_every_profile_identity(self) -> None:
        """Inactive-profile conversations remain resolvable by UID without confusing identical remote IDs."""
        rows = self.catalog.list_all_conversations()
        self.assertEqual([row.name for row in rows], ['Alice', 'Alice', 'bob', 'Charlie', 'Family group', 'Work group'])
        expected = {WindowUID.for_contact(contact).raw_bytes.hex(): contact.profile_pub_key.public_bytes_raw.hex()
                    for contact in self.contacts}
        expected.update({WindowUID.for_group(group).raw_bytes.hex(): group.profile_pub_key.public_bytes_raw.hex()
                         for group in self.groups})
        self.assertEqual(len({row.uid for row in rows}), 6)
        self.assertEqual(self.catalog.conversation_profile_ids(), expected)
        for row in rows:
            with self.subTest(uid=row.uid):
                resolved = self.catalog.conversation_by_uid(row.uid)
                self.assertEqual(resolved, row)
                self.assertEqual(row.profile_pub_key, expected[row.uid])
        self.assertIsNone(self.catalog.conversation_by_uid('unknown'))
        # Unscoped remote keys/group IDs cannot stand in for composite UIDs.
        self.assertIsNone(self.catalog.conversation_by_uid(self.alice_work.onion_pub_key.public_bytes_raw.hex()))
        self.assertIsNone(self.catalog.conversation_by_uid(self.work_group.group_id.raw_bytes.hex()))

    def test_psk_flags_and_key_queries_remain_scoped_to_each_contact_profile(self) -> None:
        """A PSK imported for Family's Alice must not mark Work's Alice ready."""
        rows = {row.uid: row for row in self.catalog.list_all_conversations()}
        work = rows[WindowUID.for_contact(self.alice_work).raw_bytes.hex()]
        family = rows[WindowUID.for_contact(self.alice_family).raw_bytes.hex()]
        bob = rows[WindowUID.for_contact(self.bob).raw_bytes.hex()]
        self.assertTrue(work.uses_psk)
        self.assertFalse(work.psk_available)
        self.assertTrue(family.uses_psk)
        self.assertTrue(family.psk_available)
        self.assertFalse(bob.uses_psk)
        self.assertFalse(bob.psk_available)
        self.assertEqual(self.key_store.has_rx_mk.call_args_list,
                         [call(contact.onion_pub_key, contact.profile_pub_key) for contact in self.contacts])

    def test_missing_or_invalid_keyset_displays_psk_as_unavailable(self) -> None:
        """Missing key material cannot imply that PSK import completed."""
        for error in (KeyError('missing'), ValidationError('Invalid key owner')):
            with self.subTest(error=type(error).__name__):
                self.key_store.has_rx_mk.side_effect = error
                self.assertTrue(all(not row.psk_available for row in self.catalog.list_conversations()))
                self.assertTrue(self.catalog.list_conversations()[0].uses_psk)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_and_group_metadata_retain_identifiers_and_notification_preferences(self) -> None:
        """Group IDs/member counts and contact addresses are bound to their own display rows."""
        rows = {row.uid: row for row in self.catalog.list_all_conversations()}
        for contact in self.contacts:
            row = rows[WindowUID.for_contact(contact).raw_bytes.hex()]
            self.assertEqual(row.kex_type, contact.kex_type)
            self.assertEqual((row.kind, row.name, row.detail, row.identifier, row.show_unread_counter),
                             ('contact', contact.nick.value, contact.onion_address, contact.onion_address,
                              bool(contact.notifications)))
        for group in self.groups:
            row = rows[WindowUID.for_group(group).raw_bytes.hex()]
            self.assertEqual((row.kind, row.name, row.detail, row.identifier, row.show_unread_counter),
                             ('group', group.group_name.value, f'{group.group_id.hr_value} · {len(group)} member(s)',
                              group.group_id.hr_value, bool(group.notifications)))
            self.assertFalse(row.uses_psk)
            self.assertFalse(row.psk_available)


if __name__ == '__main__':
    unittest.main()
