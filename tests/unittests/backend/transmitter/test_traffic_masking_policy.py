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

import unittest

from contextlib import nullcontext
from queue import Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

import pytest

from src.backend.transmitter.commands.management.manage_profiles import ProfileManagementBackend
from src.backend.transmitter.commands.management.manage_relay_setup import RelaySetupBackend
from src.backend.transmitter.commands.management.manage_settings_system import SystemSettingsBackend
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.backend.transmitter.queue_packet.queue_packet import MessageRequest, queue_message
from src.backend.transmitter.sender.sender_traffic_masking import traffic_masking_sender
from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.assembly_packet import MessageAssemblyPacket
from src.common.entities.contact import Contact
from src.common.entities.nick import Nick
from src.common.exceptions import SoftError
from src.common.gateway.gateway import Gateway
from src.common.queues import TxQueue
from src.common.statics import FileReceptionMode, AsmPacket, CryptoVarLength, KexStatus, TFCSettingKey
from src.common.types_custom import BoolIsWhisperedMessage, BoolLogMessages, BoolShowNotifications, BytesMsgTimestamp, StrPlaintextMessage
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_masterkey import MasterKey
from src.database.db_onion import OnionService
from src.database.db_settings import Settings
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.backend_and_state.window_state import TxWindow

_checks = unittest.TestCase()


PROFILE_A = OnionServicePrivateKey(b'\xa1' * 32)
PROFILE_B = OnionServicePrivateKey(b'\xa2' * 32)
REMOTE = OnionServicePrivateKey(b'\xb1' * 32)


def _contact(profile: OnionServicePrivateKey, nick: str, remote: OnionServicePrivateKey = REMOTE) -> Contact:
    return Contact(OnionPublicKeyContact(remote.onion_pub_key.ed_25519_pub_key),
                   Nick(nick),
                   FingerprintUser(b'\x11' * 32),
                   FingerprintContact(b'\x12' * 32),
                   KexStatus.PUB_KEY_UNVERIFIED_TOFU,
                   BoolLogMessages(True),
                   FileReceptionMode.ACCEPT_AUTOMATICALLY,
                   BoolShowNotifications(True),
                   OnionPublicKeyProfile.from_private_key(profile))


def _payload_queues() -> SimpleNamespace:
    return SimpleNamespace(tm_message_packet=Queue(),
                           packet_tracking_events=Queue())


def test_profile_scoped_lock_rejects_same_remote_address_in_another_profile() -> None:
    """An identical contact account in another local profile is not the locked window."""
    contact_a = _contact(PROFILE_A, 'A')
    contact_b = _contact(PROFILE_B, 'B')
    window = TxWindow(cast(ContactList, cast(object, SimpleNamespace())),
                      cast(GroupList, cast(object, SimpleNamespace())))
    window.contact = contact_a
    window.bind_traffic_masking()
    locked_uid = window.traffic_masking_uid

    window.contact = contact_b
    queues = _payload_queues()
    message = MessageRequest(StrPlaintextMessage('blocked'),
                             BoolIsWhisperedMessage(False))

    with pytest.raises(SoftError, match='locked to another conversation'):
        queue_message(cast(Settings, cast(object, SimpleNamespace(traffic_masking=True))),
                      cast(TxQueue, cast(object, queues)),
                      window,
                      message)

    _checks.assertEqual(window.traffic_masking_uid, locked_uid)
    _checks.assertTrue(queues.tm_message_packet.empty())


def test_masking_validation_uses_fresh_profile_scoped_key_store() -> None:
    """A completed exchange in a non-default profile is found after sender synchronization."""
    contact = _contact(PROFILE_B, 'Alice')
    requested_identities = []

    class FreshKeyStore:
        """Record profile-scoped key lookups."""

        @staticmethod
        def has_keyset(contact_pub_key: OnionPublicKeyContact,
                       profile_pub_key: OnionPublicKeyProfile,
                       ) -> bool:
            """Return whether the requested profile/contact keyset exists."""
            requested_identities.append((profile_pub_key, contact_pub_key))
            return (profile_pub_key, contact_pub_key) == (contact.profile_pub_key, contact.onion_pub_key)

    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.key_store = cast(KeyStore, cast(object, SimpleNamespace(has_keyset_for_pub_key=lambda _public_key: False)))

    with patch.object(ProfileManagementBackend,
                      '_synchronized_key_store',
                      return_value=cast(KeyStore, cast(object, FreshKeyStore()))) as synchronize:
        backend._validate_traffic_masking_contacts([contact])

    synchronize.assert_called_once_with()
    _checks.assertEqual(requested_identities, [(contact.profile_pub_key, contact.onion_pub_key)])


def test_other_profile_conversation_is_browsable_but_cannot_send() -> None:
    """Browsing emits an encrypted selection without changing cross-profile write access."""
    contact_a = _contact(PROFILE_A, 'A')
    contact_b = _contact(PROFILE_B, 'B')

    class ActiveContacts:
        """Return the active contact for every supported lookup."""

        @staticmethod
        def has_onion_pub_key(_public_key: OnionPublicKeyContact) -> bool:
            """Report that the contact exists."""
            return True

        @staticmethod
        def get_contact_by_pub_key(_public_key: OnionPublicKeyContact) -> Contact:
            """Return the active contact by public key."""
            return contact_b

        @staticmethod
        def get_contact_by_address_or_nick(_selector: str) -> Contact:
            """Return the active contact by selector."""
            return contact_b

    contacts = ActiveContacts()
    groups = SimpleNamespace()
    window = TxWindow(cast(ContactList, cast(object, contacts)), cast(GroupList, cast(object, groups)))
    window.contact = contact_a
    window.bind_traffic_masking()
    locked_uid = window.traffic_masking_uid
    queues = SimpleNamespace(tm_command_packet=Queue(), packet_tracking_events=Queue())
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    backend.queues = cast(TxQueue, cast(object, queues))
    backend.window = window
    backend.contact_list = cast(ContactList, cast(object, contacts))
    backend.group_list = cast(GroupList, cast(object, groups))

    backend.select_contact(contact_b.onion_address)

    _checks.assertEqual(window.contact, contact_b)
    _checks.assertEqual(window.traffic_masking_uid, locked_uid)
    _checks.assertFalse(queues.tm_command_packet.empty())
    with pytest.raises(RuntimeError, match='locked to another conversation'):
        backend.send_message(contact_b.onion_address, 'blocked')


def test_clear_deselects_view_without_clearing_masking_lock_or_touching_relay() -> None:
    """Clear remains an encrypted Receiver command and preserves masked delivery state."""
    contact = _contact(PROFILE_A, 'A')
    window = TxWindow(cast(ContactList, cast(object, SimpleNamespace())),
                      cast(GroupList, cast(object, SimpleNamespace())))
    window.contact = contact
    window.bind_traffic_masking()
    locked_uid = window.traffic_masking_uid
    queues = SimpleNamespace(tm_command_packet=Queue(),
                             packet_tracking_events=Queue(),
                             relay_packet=Queue())
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    backend.queues = cast(TxQueue, cast(object, queues))
    backend.window = window

    backend.clear_conversation()

    _checks.assertFalse(window.is_selected)
    _checks.assertEqual(window.traffic_masking_uid, locked_uid)
    _checks.assertFalse(queues.tm_command_packet.empty())
    _checks.assertTrue(queues.relay_packet.empty())


@pytest.mark.parametrize('operation', (
    lambda backend: backend.resend_packet(1),
    lambda backend: backend.reset_conversation('recipient'),
    lambda backend: backend.reset_system_log(),
    lambda backend: backend.remove_message_log('recipient'),
    lambda backend: backend.create_profile('Blocked'),
    lambda backend: backend.delete_empty_profile('00' * 32),
    lambda backend: backend.set_profile_online('00' * 32, True),
    lambda backend: backend.update_profile_schedule('00' * 32,
                                                    bring_online_on_login=True,
                                                    timezone_name='UTC',
                                                    schedule=()),
    lambda backend: backend.set_accent_color('#112233'),
    lambda backend: backend.share_contact_card('contact', ['recipient']),
    lambda backend: backend.remove_contact('recipient'),
    lambda backend: backend.create_group('Group', []),
    lambda backend: backend.join_group('Group', '00000000', []),
    lambda backend: backend.remove_group('00000000'),
    lambda backend: backend.start_new_mlkem1024x448_key_exchange('recipient'),
    lambda backend: backend.start_new_psk_key_exchange('recipient'),
    lambda backend: backend.begin_mlkem1024x448_contact_add('address', 'nick', 'mlkem1024-x448'),
    lambda backend: backend.begin_psk_contact_add('address', 'nick', 'password', None),
    lambda backend: backend.begin_local_key_exchange(),
    lambda backend: backend.queue_receiver_psk_import('recipient'),
    lambda backend: backend.queue_receiver_master_password_change(),
    lambda backend: backend.queue_partial_tfc_address('partial'),
    lambda backend: backend.queue_partial_mlkem1024x448_public_key('partial'),
    lambda backend: backend.clear_mlkem1024x448_public_key_input(),
    lambda backend: backend.submit_contact_mlkem1024x448_public_key('key'),
    lambda backend: backend.validate_contact_mlkem1024x448_public_key('key'),
    lambda backend: backend.export_contact_fingerprints_to_relay('recipient'),
    lambda backend: backend.resend_mlkem1024x448_public_key(),
    lambda backend: backend.resend_mlkem1024x448_contact_data(),
    lambda backend: backend.resend_psk_contact_data(),
))
def test_relay_visible_and_key_exchange_actions_are_guarded_at_backend(operation) -> None:
    """Representative prohibited workflows fail before touching their dependencies."""
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))

    with pytest.raises(SoftError, match='disabled during traffic masking'):
        operation(backend)


def test_message_text_contrast_remains_available_during_traffic_masking() -> None:
    """The EMSEC display adjustment is local plus encrypted Receiver traffic, never Relay traffic."""
    queues = SimpleNamespace(tm_command_packet=Queue(),
                             packet_tracking_events=Queue(),
                             relay_packet=Queue())
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    backend.queues = cast(TxQueue, cast(object, queues))
    backend.master_key = cast(MasterKey, cast(object, SimpleNamespace()))
    backend.gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(key_list=[]))))
    backend.contact_list = cast(ContactList, cast(object, SimpleNamespace()))
    backend.group_list = cast(GroupList, cast(object, SimpleNamespace()))
    backend.window = cast(TxWindow, cast(object, SimpleNamespace()))
    display = SimpleNamespace(key=TFCSettingKey.MESSAGE_TEXT_CONTRAST, value=50)

    with patch.object(SystemSettingsBackend, '_change_setting_value_locally') as change_locally, \
            patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=display):
        result = backend.change_system_setting(TFCSettingKey.MESSAGE_TEXT_CONTRAST, '50')

    _checks.assertIs(result, display)
    change_locally.assert_called_once()
    _checks.assertFalse(queues.tm_command_packet.empty())
    _checks.assertTrue(queues.relay_packet.empty())


@pytest.mark.parametrize('setting_key', [
    TFCSettingKey.CONFIRM_TM_FILES,
    TFCSettingKey.ASK_PASSWORD_FOR_LOG_ACCESS,
])
def test_transmitter_local_preferences_remain_local_during_traffic_masking(setting_key) -> None:
    """Local confirmation preferences do not emit Relay or encrypted Receiver traffic."""
    queues = SimpleNamespace(tm_command_packet=Queue(),
                             packet_tracking_events=Queue(),
                             relay_packet=Queue())
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    backend.queues = cast(TxQueue, cast(object, queues))
    backend.master_key = cast(MasterKey, cast(object, SimpleNamespace(authenticate_action=lambda: True)))
    backend.gateway = cast(Gateway, cast(object, SimpleNamespace(settings=SimpleNamespace(key_list=[]))))
    backend.contact_list = cast(ContactList, cast(object, SimpleNamespace()))
    backend.group_list = cast(GroupList, cast(object, SimpleNamespace()))
    backend.window = cast(TxWindow, cast(object, SimpleNamespace()))
    display = SimpleNamespace(key=setting_key, value=False)

    with patch.object(SystemSettingsBackend, '_change_setting_value_locally') as change_locally, \
            patch.object(SystemSettingsBackend, '_standard_setting_display', return_value=display):
        result = backend.change_system_setting(setting_key, 'false')

    _checks.assertIs(result, display)
    change_locally.assert_called_once_with(setting_key, 'false')
    _checks.assertTrue(queues.tm_command_packet.empty())
    _checks.assertTrue(queues.relay_packet.empty())


def test_contact_receiver_preferences_remain_available_during_traffic_masking() -> None:
    """Logging, file reception, and unread counters emit encrypted Receiver commands only."""
    contact = _contact(PROFILE_A, 'Alice')

    class Contacts:
        """Persist changes to one configured contact."""

        stored = False

        @staticmethod
        def get_contact_by_address_or_nick(_selector: str) -> Contact:
            """Return the configured contact."""
            return contact

        def store_contacts(self) -> None:
            """Record persistence."""
            self.stored = True

    contacts = Contacts()
    queues = SimpleNamespace(tm_command_packet=Queue(),
                             packet_tracking_events=Queue(),
                             relay_packet=Queue(),
                             log_setting=Queue())
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    backend.queues = cast(TxQueue, cast(object, queues))
    backend.contact_list = cast(ContactList, cast(object, contacts))
    backend.group_list = cast(GroupList, cast(object, SimpleNamespace()))
    backend.window = cast(TxWindow, cast(object, SimpleNamespace(contact=contact, traffic_masking_uid=None)))

    with patch('src.backend.transmitter.commands.management.contact_backend.validate_nick'):
        backend.change_contact_details(contact.onion_address,
                                       contact.nick.value,
                                       log_messages              = False,
                                       file_reception            = FileReceptionMode.REJECT_AUTOMATICALLY,
                                       notifications             = False,
                                       respect_whisper_msg       = True,
                                       respect_self_destruct_msg = True,
                                       respect_msg_del_req       = True)

    _checks.assertTrue(contacts.stored)
    _checks.assertFalse(contact.log_messages)
    _checks.assertFalse(contact.file_reception)
    _checks.assertFalse(contact.notifications)
    _checks.assertEqual(queues.tm_command_packet.qsize(), 3)
    _checks.assertIs(queues.log_setting.get_nowait(), False)
    _checks.assertTrue(queues.relay_packet.empty())


def test_established_contact_trust_change_is_transmitter_local() -> None:
    """Trust verification changes persist locally without Receiver or Relay output."""
    contact = _contact(PROFILE_A, 'A')

    class Contacts:
        """Persist trust changes to one configured contact."""

        stored = False

        @staticmethod
        def get_contact_by_address_or_nick(_selector: str) -> Contact:
            """Return the configured contact."""
            return contact

        def store_contacts(self) -> None:
            """Record persistence."""
            self.stored = True

    contacts = Contacts()
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.contact_list = cast(ContactList, cast(object, contacts))
    backend.window = cast(TxWindow, cast(object, SimpleNamespace(contact=contact)))
    backend.queues = cast(TxQueue, cast(object, SimpleNamespace(command_packet=Queue(),
                                                   tm_command_packet=Queue(),
                                                   relay_packet=Queue())))

    backend.set_contact_trust_level(contact.onion_address, TrustLevel.LEVEL_1)

    _checks.assertTrue(contacts.stored)
    _checks.assertTrue(backend.queues.command_packet.empty())
    _checks.assertTrue(backend.queues.tm_command_packet.empty())
    _checks.assertTrue(backend.queues.relay_packet.empty())


def test_startup_setup_is_allowed_but_relay_recovery_requires_confirmation() -> None:
    """Persisted masking cannot deadlock startup; explicit Relay restart recovery remains guarded."""
    backend = TransmitterBackend.__new__(TransmitterBackend)
    backend.settings = cast(Settings, cast(object, SimpleNamespace(traffic_masking=True)))
    profiles = SimpleNamespace(has_delivered_profiles=False)
    backend.onion_service = cast(OnionService,
                                 cast(object, SimpleNamespace(onion_addr_user='address', profiles=profiles)))

    with patch.object(RelaySetupBackend, '_send_relay_setup_projection') as send_projection:
        _checks.assertEqual(backend.begin_relay_setup(), 'address')
        send_projection.assert_called_once_with()
        _checks.assertIs(backend._pending_relay_setup, send_projection.return_value)

        send_projection.reset_mock()
        profiles.has_delivered_profiles = True
        with pytest.raises(RuntimeError, match='reveals active endpoint use'):
            backend.begin_relay_setup()
        send_projection.assert_not_called()

        with pytest.raises(RuntimeError, match='reveals active endpoint use'):
            backend.resend_initial_relay_setup()
        send_projection.assert_not_called()

        _checks.assertEqual(backend.resend_initial_relay_setup(
            confirmed_traffic_masking_recovery=True), 'address')
        send_projection.assert_called_once_with()
        _checks.assertIs(backend._pending_relay_setup, send_projection.return_value)


def test_group_sender_cycles_one_assembly_then_one_command_per_member(monkeypatch) -> None:
    """Group masking stays sequential: AC BC DC, then repeats in the same order."""
    contacts = [_contact(PROFILE_A,
                         nick,
                         OnionServicePrivateKey(bytes([seed]) * 32))
                for seed, nick in ((0xb2, 'A'), (0xb3, 'B'), (0xb4, 'D'))]
    queue_names = (
        'tm_recipient_list', 'tm_message_packet', 'tm_file_packet', 'tm_command_packet',
        'tm_noise_packet', 'tm_noise_command', 'relay_packet', 'resend_packet_numbers',
        'log_packet', 'sender_mode', 'sender_setting_update', 'key_store_mgmt', 'local_key_mgmt',
        'packet_tracking_events', 'tm_no_longer_cancelable')
    queues = SimpleNamespace(**{name: Queue() for name in queue_names})
    queues.tm_recipient_list.put(contacts)
    noise_packet = MessageAssemblyPacket(AsmPacket.P_N_HEADER + bytes(CryptoVarLength.PADDING))
    for _ in range(3):
        queues.tm_noise_packet.put((noise_packet, False, False, bytes(8), 0, 1, [], BytesMsgTimestamp(b'TIME'), bytes(8)))
    for _ in range(8):
        queues.tm_noise_command.put((b'C' * 256, None, None, BytesMsgTimestamp(b'TIME')))

    sent = []

    class StopLoop(BaseException):
        """Stop the otherwise infinite sender loop after one observed cycle."""

    def record_message(_key_store, _gateway, _log_queue, _packet,
                       profile_pub_key, contact_pub_key, *_args, **_kwargs):
        """Record one masked send and stop after the expected prefix."""
        sent.append((profile_pub_key, contact_pub_key))
        if len(sent) == 7:
            raise StopLoop

    monkeypatch.setattr('src.backend.transmitter.sender.sender_traffic_masking.send_message', record_message)
    monkeypatch.setattr('src.backend.transmitter.sender.sender_traffic_masking.send_command', lambda *_a, **_k: None)
    monkeypatch.setattr('src.backend.transmitter.sender.sender_traffic_masking.monitor_proxy', lambda *_a, **_k: None)
    monkeypatch.setattr('src.backend.transmitter.sender.sender_traffic_masking.process_key_mgmt_command',
                        lambda *_a, **_k: None)
    monkeypatch.setattr('src.backend.transmitter.sender.sender_traffic_masking.HideRunTime',
                        lambda *_a, **_k: nullcontext())

    settings = SimpleNamespace(traffic_masking=True,
                               require_resends=False,
                               autoreplay_times=1,
                               tm_static_delay=0.0,
                               tm_random_delay=0.0,
                               set_setting_value=lambda *_a: None)

    with pytest.raises(StopLoop):
        traffic_masking_sender(cast(TxQueue, cast(object, queues)),
                               cast(Settings, cast(object, settings)),
                               cast(Gateway, cast(object, SimpleNamespace())),
                               cast(KeyStore, cast(object, SimpleNamespace())),
                               cast(LocalKeyDB, cast(object, SimpleNamespace())))

    expected_cycle = [(contact.profile_pub_key, contact.onion_pub_key) for contact in contacts]
    _checks.assertEqual(sent, expected_cycle + expected_cycle + expected_cycle[:1])
