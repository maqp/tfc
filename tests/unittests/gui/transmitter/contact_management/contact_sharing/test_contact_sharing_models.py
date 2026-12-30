"""Test immutable recipient identities used by contact sharing."""

import unittest

from dataclasses import FrozenInstanceError, replace

from src.gui.transmitter.contact_management.contact_sharing.contact_sharing_models import ContactShareTarget


class TestContactShareTarget(unittest.TestCase):
    """Keep recipient identities independent of display labels and search text."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_target_retains_exact_selector_and_recipients_even_when_labels_match(self) -> None:
        """Matching display names must not collapse different contact/group delivery targets."""
        alice = ContactShareTarget('contact:alice', 'Friends', 'alice', ('alice',), 'Friends')
        group = ContactShareTarget('group:42', 'Friends', '42 - 2 recipients', ('bob', 'carol'), 'Friends')
        self.assertEqual((alice.selector, alice.title, alice.meta, alice.recipient_addresses, alice.searchable_text),
                         ('contact:alice', 'Friends', 'alice', ('alice',), 'Friends'))
        self.assertEqual(group.recipient_addresses, ('bob', 'carol'))
        self.assertNotEqual(alice, group)
        self.assertEqual(alice, replace(alice))
        self.assertEqual(len({alice, group}), 2)

    def test_target_cannot_be_reassigned_after_selection(self) -> None:
        """Captured share targets cannot silently change their destination after construction."""
        target = ContactShareTarget('contact:bob', 'Bob', 'bob', ('bob',), 'Bob')
        with self.assertRaises(FrozenInstanceError):
            setattr(target, 'recipient_addresses', ('alice',))
        self.assertEqual(target.recipient_addresses, ('bob',))
