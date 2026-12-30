"""Test command-specific setting values from identity-distinct backend snapshots."""

import unittest

from dataclasses import replace

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.statics import FileReceptionMode, TxCommand
from src.gui.transmitter.main_window.conversation_pane.contact_setting_state import (
    contact_setting_enabled,
    contact_setting_values,
    group_setting_enabled,
)
from tests.factories import create_contact


class TestContactSettingState(unittest.TestCase):
    """Keep contact-only file reception separate from shared logging/notification settings."""

    def setUp(self) -> None:
        """Prepare contacts and groups with deliberately opposite policy values."""
        self.alice = replace(contact_display_from_contact(create_contact()),
                             log_messages=True, file_reception=FileReceptionMode.REJECT_AUTOMATICALLY, notifications=True)
        self.bob = replace(contact_display_from_contact(create_contact('Bob')),
                           log_messages=False, file_reception=FileReceptionMode.ACCEPT_AUTOMATICALLY, notifications=False)
        self.work = GroupDisplay('Work', 'work-group-id', (self.alice.address,), False, True)
        self.friends = GroupDisplay('Friends', 'friends-group-id', (self.bob.address,), True, False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_contact_command_reads_only_its_matching_policy(self) -> None:
        """Selecting a command or another contact must not substitute the neighboring flag or identity."""
        for command, expected in ((TxCommand.LOGGING, (True, False)), (TxCommand.STORE, (FileReceptionMode.REJECT_AUTOMATICALLY, FileReceptionMode.ACCEPT_AUTOMATICALLY)),
                                  (TxCommand.NOTIFY, (True, False))):
            with self.subTest(command=command):
                self.assertEqual(tuple(contact_setting_enabled(command, contact)
                                       for contact in (self.alice, self.bob)), expected)

    def test_group_commands_read_group_policy_and_reject_contact_only_store(self) -> None:
        """Group logging/notifications use their own flags; groups never acquire contact-only file reception."""
        self.assertEqual([group_setting_enabled(TxCommand.LOGGING, group)
                          for group in (self.work, self.friends)], [False, True])
        self.assertEqual([group_setting_enabled(TxCommand.NOTIFY, group)
                          for group in (self.work, self.friends)], [True, False])
        for command in (TxCommand.STORE, 'unsupported-command'):
            with self.subTest(command=command):
                with self.assertRaises(KeyError) as error:
                    group_setting_enabled(command, self.work)
                self.assertEqual(error.exception.args, (command,))
        with self.assertRaises(KeyError) as error:
            contact_setting_enabled('unsupported-command', self.alice)
        self.assertEqual(error.exception.args, ('unsupported-command',))

    def test_all_variant_keeps_contact_then_group_values_in_snapshot_order(self) -> None:
        """Shared command aggregation preserves distinct values even with one-pass backend iterables."""
        for command, expected in ((TxCommand.LOGGING, [True, False, False, True]),
                                  (TxCommand.NOTIFY, [True, False, True, False])):
            with self.subTest(command=command):
                values = contact_setting_values(command, iter((self.alice, self.bob)), iter((self.work, self.friends)))
                self.assertEqual(values, expected)
        self.assertTrue(self.alice.log_messages)
        self.assertFalse(self.bob.log_messages)
        self.assertFalse(self.work.log_messages)
        self.assertTrue(self.friends.log_messages)

    def test_store_all_skips_groups_and_empty_collections_stay_empty(self) -> None:
        """File reception aggregates contacts only; no rows means no implicit all-on/all-off state."""
        groups = iter((self.work, self.friends))
        self.assertEqual(contact_setting_values(TxCommand.STORE, iter((self.alice, self.bob)), groups),
                         [FileReceptionMode.REJECT_AUTOMATICALLY, FileReceptionMode.ACCEPT_AUTOMATICALLY])
        self.assertIs(next(groups), self.work)
        for command in (TxCommand.LOGGING, TxCommand.NOTIFY, TxCommand.STORE):
            with self.subTest(command=command):
                self.assertEqual(contact_setting_values(command, (), ()), [])
        self.assertEqual(contact_setting_values(TxCommand.LOGGING, (), (self.work, self.friends)), [False, True])
        self.assertEqual(contact_setting_values(TxCommand.STORE, (), (self.work, self.friends)), [])
