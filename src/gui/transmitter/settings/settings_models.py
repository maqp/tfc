#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from src.common.statics import TFCSettingKey
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.theme.colors import (
    ACCENT,
    ACCESS_CONTROL_CRITICAL_RISK,
    ACCESS_CONTROL_HIGH_RISK,
    ACCESS_CONTROL_LOW_RISK,
    ACCESS_CONTROL_MODERATE_RISK,
    ACCESS_CONTROL_SEVERE_RISK,
)

if TYPE_CHECKING:
    from src.database.db_settings import Settings


# Severity follows the wiki's Access controls table. The text assumes the password requirement is off.
ACCESS_CONTROL_HELP: dict[str, tuple[str, str]] = {
    TFCSettingKey.AUTH_NEW_LOCAL_KEY: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can replace the local key and decrypt commands including those used for message key installation',
    ),
    TFCSettingKey.AUTH_SEND_MESSAGE: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can send (whisper) messages to your contacts in your name.',
    ),
    TFCSettingKey.AUTH_VIEW_SCHEDULED_MESSAGES: (
        ACCESS_CONTROL_MODERATE_RISK,
        'Attacker with brief physical access can read and delete your scheduled messages.',
    ),
    TFCSettingKey.AUTH_EDIT_MESSAGE: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can edit what you sent. Your contact’s Receiver Program keeps a record of edits.',
    ),
    TFCSettingKey.AUTH_CLEAR_PACKET_HISTORY: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can erase packets you may need to resend after the data diode dropped them.',
    ),
    TFCSettingKey.AUTH_CLASSIFY: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can approve a malicious file from the Networked Computer for import to the Destination Computer.',
    ),
    TFCSettingKey.AUTH_DECLASSIFY: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can export unencrypted files from your Source Computer to the Networked Computer.',
    ),
    TFCSettingKey.AUTH_PASSTHROUGH: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can send files from your Source Computer to your Destination Computer.',
    ),
    TFCSettingKey.AUTH_RESEND_RELAY_SETUP: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can intercept the Relay setup resend and use the captured Onion Service private keys '
        'to impersonate your profiles.',
    ),
    TFCSettingKey.AUTH_SEND_FILE: (
        ACCESS_CONTROL_MODERATE_RISK,
        'Attacker with brief physical access can send files from your Source Computer to contacts you never meant to share them with.',
    ),
    TFCSettingKey.AUTH_DELETE_MESSAGE: (
        ACCESS_CONTROL_MODERATE_RISK,
        'Attacker with brief physical access can delete messages from your logs and from the logs of contacts who honor deletion requests.',
    ),
    TFCSettingKey.AUTH_RELAY_SETTINGS: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can change Relay settings so data arrives late or fails to arrive.',
    ),
    TFCSettingKey.AUTH_WIPE: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can erase all TFC data on this endpoint, including profiles, keys and chat history.',
    ),
    TFCSettingKey.AUTH_CREATE_PROFILE: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can add a profile you did not create.',
    ),
    TFCSettingKey.AUTH_MIGRATE_PROFILE: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can move contacts to a different address. Undoing the move takes work from those contacts too.',
    ),
    TFCSettingKey.AUTH_PROFILE_ONLINE: (
        ACCESS_CONTROL_MODERATE_RISK,
        'Attacker with brief physical access can take a profile offline so contacts can’t reach you on that address.',
    ),
    TFCSettingKey.AUTH_DELETE_PROFILE: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can permanently delete a profile. Contacts will lose that address as a way to reach you.',
    ),
    TFCSettingKey.AUTH_CONTACT_ACCOUNT: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can swap a contact’s address for their own and impersonate that contact '
        'if you accept the replacement keys.',
    ),
    TFCSettingKey.AUTH_PROFILE_SETTINGS: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can rename a profile or change when it comes online, making it harder to reach you on that address.',
    ),
    TFCSettingKey.AUTH_CONTACT_NICKNAME: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can rename a contact so you mistake them for someone else and send them the wrong messages.',
    ),
    TFCSettingKey.AUTH_CONTACT_MESSAGE_LOGGING: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can turn logging on to keep messages you expected to disappear, '
        'or turn it off so new messages are missing from your history.',
    ),
    TFCSettingKey.AUTH_CONTACT_NOTIFICATIONS: (
        ACCESS_CONTROL_MODERATE_RISK,
        'Attacker with brief physical access can hide the unread counter so you miss new messages in that conversation.',
    ),
    TFCSettingKey.AUTH_TRAFFIC_MASKING: (
        ACCESS_CONTROL_LOW_RISK,
        'Attacker with brief physical access can turn off traffic masking, exposing when you send data until you turn it back on.',
    ),
    TFCSettingKey.AUTH_COPY_CONTACT_ACCOUNT: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can copy a contact’s address and watch when they are online without leaving a trace in TFC.',
    ),
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can read, search or export your saved conversations.',
    ),
    TFCSettingKey.AUTH_REMOVE_CONTACT: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can remove a contact, erase the conversation history and force you to exchange and verify keys again.',
    ),
    TFCSettingKey.AUTH_START_KEY_EXCHANGE: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can discard a contact’s existing keys and force you to exchange and verify new ones.',
    ),
    TFCSettingKey.AUTH_CONTACT_FILE_RECEPTION: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can enable file reception for their own contact address and send malware to your Destination Computer.',
    ),
    TFCSettingKey.AUTH_SELF_DESTRUCT_MSG_TIMER: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can let a contact send self-destructing messages, so abusive messages may disappear '
        'before you can keep a record.',
    ),
    TFCSettingKey.AUTH_CONTACT_MESSAGE_PREVIEW: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can make messages from a private conversation appear in Receiver Program notifications.',
    ),
    TFCSettingKey.AUTH_CONTACT_KEY_VERIFICATION: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can mark unverified keys as trusted or clear a verification you already made.',
    ),
    TFCSettingKey.AUTH_SHARE_CONTACT: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can disclose a contact’s TFC address to another contact without your permission.',
    ),
    TFCSettingKey.AUTH_REMOVE_LOGS: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can permanently erase your saved conversation history.',
    ),
    TFCSettingKey.AUTH_BLOCK_CONTACT: (
        ACCESS_CONTROL_HIGH_RISK,
        'Attacker with brief physical access can block a contact from reaching you or unblock someone you chose to keep out.',
    ),
    TFCSettingKey.AUTH_START_PSK_IMPORT: (
        ACCESS_CONTROL_CRITICAL_RISK,
        'Attacker with brief physical access can get the Receiver Program to accept the wrong pre-shared reception keys '
        'and undermine the contact’s key exchange.',
    ),
    TFCSettingKey.AUTH_CREATE_JOIN_GROUP: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can put contacts in a group together and disclose their addresses to one another.',
    ),
    TFCSettingKey.AUTH_GROUP_MEMBERS: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can add someone who can then send messages to the group, or cut off messages '
        'from existing members by removing them.',
    ),
    TFCSettingKey.AUTH_GROUP_NAME: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can rename a group so you send a message to the wrong people.',
    ),
    TFCSettingKey.AUTH_REMOVE_GROUP: (
        ACCESS_CONTROL_SEVERE_RISK,
        'Attacker with brief physical access can remove a group, erase its chat history and leave you having to rejoin.',
    ),
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(slots=True)
class GuiDisplaySettings:
    """GUI-only display preferences for the transmitter shell."""
    show_truncated_profile_address_in : ProfileAddressVisibility      = ProfileAddressVisibility.PROFILE_LIST
    show_truncated_address_in         : SecondaryIdentifierVisibility = SecondaryIdentifierVisibility.BOTH_VIEWS
    show_group_id_in                  : SecondaryIdentifierVisibility = SecondaryIdentifierVisibility.BOTH_VIEWS
    double_space_action               : str                           = 'deselect_contact'
    accent_color                      : str                           = ACCENT

    def __post_init__(self) -> None:
        """Require the visibility enums used by the settings model."""
        if not isinstance(self.show_truncated_profile_address_in, ProfileAddressVisibility):
            raise TypeError('Profile-address visibility must be a ProfileAddressVisibility.')
        if not isinstance(self.show_truncated_address_in, SecondaryIdentifierVisibility):
            raise TypeError('Contact-address visibility must be a SecondaryIdentifierVisibility.')
        if not isinstance(self.show_group_id_in, SecondaryIdentifierVisibility):
            raise TypeError('Group-ID visibility must be a SecondaryIdentifierVisibility.')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @classmethod
    def from_settings(cls, settings: 'Settings') -> 'GuiDisplaySettings':
        """Build presentation state from the encrypted settings database."""
        return cls(
            show_truncated_profile_address_in = ProfileAddressVisibility(settings.show_truncated_profile_address_in),
            show_truncated_address_in         = SecondaryIdentifierVisibility(settings.show_truncated_address_in),
            show_group_id_in                  = SecondaryIdentifierVisibility(settings.show_group_id_in),
            double_space_action               = str(settings.double_space_action),
            accent_color                      = str(settings.accent_color),
        )


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                      Presentation of privileged changes                   │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class SettingChangePreview:
    """Human-readable old and new values shown before a privileged save."""
    name     : str
    previous : str
    new      : str
