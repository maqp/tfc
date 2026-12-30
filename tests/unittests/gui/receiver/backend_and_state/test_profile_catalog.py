"""Test trusted Receiver profile identities and independent presence observations.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from unittest.mock import call, MagicMock

from src.common.entities.profile import ProfileReplica
from src.common.types_custom import IntOrderNo
from src.database.db_profiles import ProfileDirectory
from src.gui.receiver.backend_and_state.profile_catalog import ReceiverProfileCatalog
from tests.factories import nick_to_profile_pub_key


class TestReceiverProfileCatalog(unittest.TestCase):
    """Use actual public identities and mock only the profile directory boundary."""

    def setUp(self) -> None:
        """Give each profile different trusted metadata and Relay-observed presence."""
        self.work = ProfileReplica(nick_to_profile_pub_key('Work'), '<b>Work & travel</b>', IntOrderNo(0), 3)
        self.family = ProfileReplica(nick_to_profile_pub_key('Family'), 'Family', IntOrderNo(1), 7)
        self.third = ProfileReplica(nick_to_profile_pub_key('Third'), 'Third', IntOrderNo(2), 11)
        self.rows = [self.work, self.family, self.third]
        self.profiles = MagicMock(spec=ProfileDirectory)
        self.profiles.__iter__.side_effect = lambda: iter(self.rows)
        self.profiles.active_profile_pub_key = self.family.profile_pub_key
        self.presence = {self.work.profile_pub_key: None, self.family.profile_pub_key: False,
                         self.third.profile_pub_key: True}
        self.profiles.observed_status.side_effect = self.presence.__getitem__
        self.catalog = ReceiverProfileCatalog()
        self.catalog.profiles = self.profiles

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rows_bind_trusted_names_addresses_and_selection_to_each_public_identity(self) -> None:
        """Relay presence cannot select a profile or replace its trusted name/account."""
        displayed = self.catalog.list_profiles()
        self.assertEqual(len(displayed), 3)
        for profile, row in zip(self.rows, displayed):
            with self.subTest(profile=profile.name):
                self.assertEqual((row.profile_pub_key, row.name, row.onion_address, row.truncated_address),
                                 (profile.profile_pub_key.public_bytes_raw.hex(), profile.name,
                                  profile.onion_address, f'U:{profile.profile_pub_key.short_address}'))
                self.assertEqual(row.active, profile is self.family)
                self.assertIs(row.observed_online, self.presence[profile.profile_pub_key])
                self.assertEqual(row.unread_count, 0)
        self.assertEqual(self.profiles.observed_status.call_args_list,
                         [call(profile.profile_pub_key) for profile in self.rows])
        self.profiles.select_profile.assert_not_called()

    def test_unselected_and_empty_directories_do_not_infer_an_active_profile(self) -> None:
        """Observed online status is independent of authenticated selection."""
        self.profiles.active_profile_pub_key = None
        self.assertTrue(all(not row.active for row in self.catalog.list_profiles()))
        self.rows.clear()
        self.profiles.observed_status.reset_mock()
        self.assertEqual(self.catalog.list_profiles(), [])
        self.profiles.observed_status.assert_not_called()

    def test_authenticated_selection_converts_exact_bytes_to_typed_profile_key(self) -> None:
        """The selected public identity reaches the directory once, without name/address lookup."""
        self.catalog.select_profile_from_transmitter(self.work.profile_pub_key.public_bytes_raw)
        self.profiles.select_profile.assert_called_once_with(self.work.profile_pub_key)
        self.profiles.observed_status.assert_not_called()

    def test_malformed_selection_never_reaches_directory(self) -> None:
        """Truncated or oversized key bytes cannot select a different profile."""
        for raw_key in (b'', b'x' * 31, b'x' * 33):
            with self.subTest(length=len(raw_key)):
                with self.assertRaises(ValueError):
                    self.catalog.select_profile_from_transmitter(raw_key)
        self.profiles.select_profile.assert_not_called()

    def test_unknown_profile_selection_raises_directory_error(self) -> None:
        """A missing authenticated profile must not silently select another identity."""
        unknown = nick_to_profile_pub_key('Unknown')
        self.profiles.select_profile.side_effect = KeyError('unknown profile')
        with self.assertRaisesRegex(KeyError, 'unknown profile'):
            self.catalog.select_profile_from_transmitter(unknown.public_bytes_raw)
        self.profiles.select_profile.assert_called_once_with(unknown)
        self.assertEqual(self.profiles.active_profile_pub_key, self.family.profile_pub_key)


if __name__ == '__main__':
    unittest.main()
