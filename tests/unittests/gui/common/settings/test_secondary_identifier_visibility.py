"""Test identifier visibility and validation of stored display preferences.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from src.gui.common.settings.secondary_identifier_visibility import (
    PROFILE_ACCOUNT_VISIBILITY_OPTIONS,
    ProfileAddressVisibility,
    SECONDARY_IDENTIFIER_VISIBILITY_OPTIONS,
    SecondaryIdentifierVisibility,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestIdentifierPresentation(unittest.TestCase):
    """Associate each display choice with its intended views and label."""

    def test_contact_and_group_scopes_show_only_the_selected_views(self) -> None:
        """List-only and header-only choices must not reveal the other view."""
        cases = ((SecondaryIdentifierVisibility.HIDDEN, False, False),
                 (SecondaryIdentifierVisibility.CONTACT_LIST, True, False),
                 (SecondaryIdentifierVisibility.HEADER, False, True),
                 (SecondaryIdentifierVisibility.BOTH_VIEWS, True, True))
        for scope, contact_list, header in cases:
            with self.subTest(scope=scope):
                self.assertEqual(scope.shows_contact_list(), contact_list)
                self.assertEqual(scope.shows_conversation_header(), header)

    def test_profile_scope_controls_only_profile_list_visibility(self) -> None:
        """The hidden choice must not expose profile accounts."""
        self.assertFalse(ProfileAddressVisibility.HIDDEN.shows_profile_list())
        self.assertTrue(ProfileAddressVisibility.PROFILE_LIST.shows_profile_list())

    def test_option_labels_select_the_corresponding_scope(self) -> None:
        """Display labels must not be cross-wired to a different visibility."""
        self.assertEqual(SECONDARY_IDENTIFIER_VISIBILITY_OPTIONS,
                         (('Nowhere', SecondaryIdentifierVisibility.HIDDEN),
                          ('Contact list', SecondaryIdentifierVisibility.CONTACT_LIST),
                          ('Conversation window', SecondaryIdentifierVisibility.HEADER),
                          ('Both', SecondaryIdentifierVisibility.BOTH_VIEWS)))
        self.assertEqual(PROFILE_ACCOUNT_VISIBILITY_OPTIONS,
                         (('Nowhere', ProfileAddressVisibility.HIDDEN),
                          ('Profile list', ProfileAddressVisibility.PROFILE_LIST)))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestStoredIdentifierVisibility(unittest.TestCase):
    """Validate backend values without broadening the supported scope names."""

    def test_supported_values_and_enum_members_are_valid(self) -> None:
        """Accept each stored value and its corresponding enum member."""
        cases = ((SecondaryIdentifierVisibility,
                  (('nowhere', SecondaryIdentifierVisibility.HIDDEN),
                   ('contact_list', SecondaryIdentifierVisibility.CONTACT_LIST),
                   ('conversation_window', SecondaryIdentifierVisibility.HEADER),
                   ('both', SecondaryIdentifierVisibility.BOTH_VIEWS))),
                 (ProfileAddressVisibility,
                  (('nowhere', ProfileAddressVisibility.HIDDEN),
                   ('profile_list', ProfileAddressVisibility.PROFILE_LIST))))
        for scope_type, supported in cases:
            for value, expected in supported:
                with self.subTest(scope_type=scope_type, value=value):
                    self.assertTrue(scope_type.is_valid(value))
                    self.assertTrue(scope_type.is_valid(expected))

    def test_invalid_values_are_rejected(self) -> None:
        """Malformed or foreign scope names must not expose additional identifiers."""
        common_invalid = (None, True, 1, [], {}, b'nowhere', '', 'NOWHERE', ' nowhere ', 'unknown')
        cases = ((SecondaryIdentifierVisibility, common_invalid + ('profile_list',)),
                 (ProfileAddressVisibility, common_invalid + ('contact_list', 'conversation_window', 'both')))
        for scope_type, invalid_values in cases:
            for value in invalid_values:
                with self.subTest(scope_type=scope_type, value=value):
                    self.assertFalse(scope_type.is_valid(value))


if __name__ == '__main__':
    unittest.main()
