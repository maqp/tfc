"""Test typed display preferences and immutable authentication previews."""

import unittest

from dataclasses import FrozenInstanceError, replace
from unittest.mock import Mock

from src.common.statics import TFCSettingKey
from src.common.types_custom import (
    StrAccentColor,
    StrContactAddressVisibility,
    StrDoubleSpaceAction,
    StrGroupIDVisibility,
    StrProfileAddressVisibility,
)
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.settings.settings_models import ACCESS_CONTROL_HELP, GuiDisplaySettings, SettingChangePreview


class TestGuiDisplaySettings(unittest.TestCase):
    """Keep profile, contact and group visibility types distinct at GUI and database boundaries."""

    def setUp(self) -> None:
        """Model an authenticated settings snapshot without database I/O."""
        self.stored = Mock(spec=Settings)
        self.stored.show_truncated_profile_address_in = StrProfileAddressVisibility('nowhere')
        self.stored.show_truncated_address_in = StrContactAddressVisibility('contact_list')
        self.stored.show_group_id_in = StrGroupIDVisibility('conversation_window')
        self.stored.double_space_action = StrDoubleSpaceAction('lock')
        self.stored.accent_color = StrAccentColor('#4f8cff')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_file_access_control_colors_match_their_existing_risk_styles(self) -> None:
        """Use the Send message gray for Passthrough and the Wipe red for Declassify."""
        self.assertEqual(ACCESS_CONTROL_HELP[TFCSettingKey.AUTH_PASSTHROUGH][0],
                         ACCESS_CONTROL_HELP[TFCSettingKey.AUTH_SEND_MESSAGE][0])
        self.assertEqual(ACCESS_CONTROL_HELP[TFCSettingKey.AUTH_DECLASSIFY][0],
                         ACCESS_CONTROL_HELP[TFCSettingKey.AUTH_WIPE][0])

    def test_defaults_use_typed_values_owned_by_each_instance(self) -> None:
        """Changing one shell's preferences cannot change another shell's defaults."""
        first, second = GuiDisplaySettings(), GuiDisplaySettings()
        self.assertIs(first.show_truncated_profile_address_in, ProfileAddressVisibility.PROFILE_LIST)
        self.assertIs(first.show_truncated_address_in, SecondaryIdentifierVisibility.BOTH_VIEWS)
        self.assertIs(first.show_group_id_in, SecondaryIdentifierVisibility.BOTH_VIEWS)
        self.assertEqual(first.double_space_action, 'deselect_contact')
        self.assertEqual(first.accent_color, ACCENT)
        first.show_truncated_profile_address_in = ProfileAddressVisibility.HIDDEN
        first.show_truncated_address_in = SecondaryIdentifierVisibility.HEADER
        first.show_group_id_in = SecondaryIdentifierVisibility.CONTACT_LIST
        first.double_space_action = 'lock'
        first.accent_color = '#123456'
        self.assertEqual(second, GuiDisplaySettings())

    def test_explicit_preferences_preserve_distinct_visibility_scopes(self) -> None:
        """A contact-header preference cannot become the group-list or profile-list preference."""
        settings = GuiDisplaySettings(show_truncated_profile_address_in=ProfileAddressVisibility.HIDDEN,
                                      show_truncated_address_in=SecondaryIdentifierVisibility.HEADER,
                                      show_group_id_in=SecondaryIdentifierVisibility.CONTACT_LIST,
                                      double_space_action='clear_ephemeral_log', accent_color='#123456')
        self.assertIs(settings.show_truncated_profile_address_in, ProfileAddressVisibility.HIDDEN)
        self.assertIs(settings.show_truncated_address_in, SecondaryIdentifierVisibility.HEADER)
        self.assertIs(settings.show_group_id_in, SecondaryIdentifierVisibility.CONTACT_LIST)
        self.assertEqual(settings.double_space_action, 'clear_ephemeral_log')
        self.assertEqual(settings.accent_color, '#123456')

    def test_constructor_rejects_raw_strings_and_the_wrong_visibility_enum_type(self) -> None:
        """Shared primitive scope names do not make profile and secondary-identifier enums interchangeable."""
        valid = GuiDisplaySettings()
        cases = (('show_truncated_profile_address_in', 'nowhere', 'Profile-address visibility'),
                 ('show_truncated_profile_address_in', SecondaryIdentifierVisibility.HIDDEN, 'Profile-address visibility'),
                 ('show_truncated_address_in', 'both', 'Contact-address visibility'),
                 ('show_truncated_address_in', ProfileAddressVisibility.HIDDEN, 'Contact-address visibility'),
                 ('show_group_id_in', 'both', 'Group-ID visibility'),
                 ('show_group_id_in', ProfileAddressVisibility.HIDDEN, 'Group-ID visibility'))
        for field, value, message in cases:
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(TypeError, message):
                    replace(valid, **{field: value})

    def test_authentication_preview_preserves_old_and_new_values_and_is_immutable(self) -> None:
        """A captured change cannot lose whitespace or markup-looking text or mutate before authentication."""
        preview = SettingChangePreview('Group name', '<b>Original</b>', "  Alice's team  ")
        self.assertEqual(preview.name, 'Group name')
        self.assertEqual(preview.previous, '<b>Original</b>')
        self.assertEqual(preview.new, "  Alice's team  ")
        with self.assertRaises(FrozenInstanceError):
            setattr(preview, 'new', 'Different group')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_authenticated_settings_convert_each_field_to_its_own_enum(self) -> None:
        """Loading must preserve the exact scopes, action and accent supplied by the owning settings database."""
        loaded = GuiDisplaySettings.from_settings(self.stored)
        self.assertIs(loaded.show_truncated_profile_address_in, ProfileAddressVisibility.HIDDEN)
        self.assertIs(loaded.show_truncated_address_in, SecondaryIdentifierVisibility.CONTACT_LIST)
        self.assertIs(loaded.show_group_id_in, SecondaryIdentifierVisibility.HEADER)
        self.assertEqual(loaded.double_space_action, 'lock')
        self.assertEqual(loaded.accent_color, '#4f8cff')
        self.stored.store_settings.assert_not_called()

    def test_unsupported_stored_visibility_fails_without_substituting_an_exposing_default(self) -> None:
        """A foreign or unsupported stored scope must fail conversion rather than silently show identifiers."""
        cases = (('show_truncated_profile_address_in', 'contact_list'),
                 ('show_truncated_address_in', 'profile_list'),
                 ('show_group_id_in', 'unsupported'))
        for field, value in cases:
            with self.subTest(field=field):
                original = getattr(self.stored, field)
                setattr(self.stored, field, value)
                with self.assertRaises(ValueError):
                    GuiDisplaySettings.from_settings(self.stored)
                setattr(self.stored, field, original)
        self.stored.store_settings.assert_not_called()

    def test_loaded_preferences_are_independent_of_later_database_and_gui_changes(self) -> None:
        """Conversion creates a GUI snapshot without changing persistent values or another loaded snapshot."""
        first = GuiDisplaySettings.from_settings(self.stored)
        second = GuiDisplaySettings.from_settings(self.stored)
        first.show_truncated_address_in = SecondaryIdentifierVisibility.HIDDEN
        first.accent_color = '#abcdef'
        self.assertEqual(self.stored.show_truncated_address_in, 'contact_list')
        self.assertEqual(self.stored.accent_color, '#4f8cff')
        self.assertIs(second.show_truncated_address_in, SecondaryIdentifierVisibility.CONTACT_LIST)
        self.assertEqual(second.accent_color, '#4f8cff')
        self.stored.show_group_id_in = StrGroupIDVisibility('nowhere')
        self.assertIs(second.show_group_id_in, SecondaryIdentifierVisibility.HEADER)
        self.stored.store_settings.assert_not_called()
