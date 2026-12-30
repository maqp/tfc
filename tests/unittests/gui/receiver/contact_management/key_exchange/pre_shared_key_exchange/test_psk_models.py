"""Test the immutable, profile-scoped PSK import display contract.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import FrozenInstanceError

from src.common.entities.window_uid import WindowUID
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_models import ReceiverPSKImportDisplay
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverPSKImportDisplay(unittest.TestCase):
    """Keep import results tied to the imported contact's original conversation."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_same_remote_contact_keeps_separate_profile_routes_with_its_exact_name(self) -> None:
        """Composite UIDs identify the profile that owns each imported contact."""
        work     = create_contact(profile_pub_key=nick_to_profile_pub_key('Work'))
        family   = create_contact(profile_pub_key=nick_to_profile_pub_key('Family'))
        displays = [ReceiverPSKImportDisplay(str(WindowUID.for_contact(contact)), contact.nick.value)
                    for contact in (work, family)]
        self.assertNotEqual(displays[0].uid, displays[1].uid)
        self.assertEqual(displays[0].contact_name, displays[1].contact_name)
        for contact, display in zip((work, family), displays):
            self.assertEqual((display.uid, display.contact_name),
                             (str(WindowUID.for_contact(contact)), contact.nick.value))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_delivered_result_cannot_change_route_or_name(self) -> None:
        """The GUI cannot mutate an import result to display another contact's identity."""
        alice = create_contact(profile_pub_key=nick_to_profile_pub_key('Work'))
        bob   = create_contact('Bob', profile_pub_key=alice.profile_pub_key)

        result   = ReceiverPSKImportDisplay(str(WindowUID.for_contact(alice)), alice.nick.value)
        original = (result.uid, result.contact_name)
        for field, value in (('uid', str(WindowUID.for_contact(bob))), ('contact_name', bob.nick.value)):
            with self.subTest(field=field):
                with self.assertRaises(FrozenInstanceError):
                    setattr(result, field, value)
                self.assertEqual((result.uid, result.contact_name), original)


if __name__ == '__main__':
    unittest.main()
