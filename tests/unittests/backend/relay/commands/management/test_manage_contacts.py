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

import queue
import unittest

from datetime import datetime
from multiprocessing.queues import Queue as ProcessQueue
from types import SimpleNamespace
from typing import cast
from unittest import mock
from unittest.mock import MagicMock, sentinel

from src.backend.relay.commands.management import manage_contacts
from src.backend.relay.commands.management.manage_contacts import (
    add_existing_contact,
    add_pending_contact,
    clear_public_key_input,
    compare_addresses,
    compare_partial_address,
    compare_partial_pub_key,
    compare_pub_keys,
    complete_relay_setup,
    confirm_relay_setup,
    delete_public_key,
    edit_public_key_input,
    export_fingerprints,
    remove_contact,
)
from src.backend.relay.entities import RelayPublicKeyInput
from src.common.crypto.keys.pending_key import PendingKey, PendingKeyState
from src.common.queues import RelayQueue
from src.common.statics import MLKEMKeyMaterialType, ProgramID, PublicKeyEncoding, QueueSignal
from src.datagrams.tx_rp.command.clear_public_key_input import DatagramRelayClearPublicKeyInput
from src.datagrams.tx_rp.command.contact_address_change import DatagramRelayChangeContactAddress
from src.datagrams.tx_rp.command.contact_add import DatagramRelayAddContact
from src.datagrams.tx_rp.command.contact_remove import DatagramRelayRemoveContact
from src.datagrams.tx_rp.command.delete_public_key import DatagramRelayDeletePublicKey
from src.datagrams.tx_rp.command.export_fingerprints import DatagramRelayExportFingerprints
from src.datagrams.tx_rp.command.setup_complete import DatagramRelaySetupComplete, DatagramRelaySetupConfirmation
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address import DatagramRelayDiffComparisonAddress
from src.datagrams.tx_rp.diff_comparison.diff_comparison_address_change import DatagramRelayDiffComparisonAddressChange
from src.datagrams.tx_rp.diff_comparison.diff_comparison_public_key import DatagramRelayDiffComparisonPublicKey
from src.datagrams.tx_rp.diff_comparison.partial_mlkem1024x448_public_key import DatagramRelayPartialMLKEM1024X448PublicKey
from src.datagrams.tx_rp.diff_comparison.partial_tfc_address import DatagramRelayPartialTFCAddress
from src.datagrams.tx_rp.diff_comparison.public_key_edit import DatagramRelayPublicKeyEdit
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast
from src.datagrams.tx_rx.message import DatagramOutgoingMessage
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

NOW = datetime(2026, 1, 2, 3, 4, 5)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def pending_key(state: PendingKeyState = PendingKeyState.RECEIVED_PUBLIC_KEY,
                material_type: MLKEMKeyMaterialType = MLKEMKeyMaterialType.PUBLIC_KEY,
                ) -> MagicMock:
    """Return inspectable pending-key state for cache coordination tests."""
    key = MagicMock(spec=PendingKey)
    key.record_state        = state
    key.ml_kem_key_material = material_type + b'ml-kem-material'
    key.x448_public_key     = 'x448-public-key'
    return key


class TestContactRegistration(unittest.TestCase):
    """Test exact scheduler, group, request, and GUI updates for contact changes."""

    def setUp(self) -> None:
        """Create profile-scoped contact datagrams and synchronous queues."""
        self.queues   = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_existing_contact_updates_every_consumer(self) -> None:
        """Register an existing contact with explicit non-pending scheduler state."""
        datagram = DatagramRelayAddContact(self.contact, self.profile)

        add_existing_contact(self.queues, datagram)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], False, None, self.profile, None, False))
        self.assertEqual(self.queues.from_rec_to_gmm_group_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, self.contact))
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], self.profile))
        self.assertEqual(self.queues.relay_gui_contact_updates.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, self.contact.onion_address, self.profile.onion_address))

    def test_existing_contact_can_supply_buffer_key_or_defer_scheduler(self) -> None:
        """Append the supplied buffer key and let Onion Service manage the clients."""
        datagram = DatagramRelayAddContact(self.contact, self.profile)
        add_existing_contact(self.queues, datagram, sentinel.buffer_key)
        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], False, None, self.profile, sentinel.buffer_key, False))

        deferred = relay_queues()
        add_existing_contact(deferred, datagram, schedule_client=False)
        self.assertTrue(deferred.from_rec_to_sch_client_contact_mgmt_commands.empty())
        self.assertFalse(deferred.from_rec_to_gmm_group_mgmt.empty())

    def test_pending_contact_preserves_role_and_cache_context(self) -> None:
        """Register pending state and ask the profile cache for displayable key material."""
        datagram = DatagramRelayAddContact(self.contact, self.profile, True)

        with mock.patch.object(manage_contacts, '_queue_cached_public_key_for_pending_contact') as cached:
            add_pending_contact(self.queues, datagram, ProgramID.RP, sentinel.buffer_key)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], True, True, self.profile, sentinel.buffer_key, False))
        cached.assert_called_once_with(self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, True, self.profile)
        self.assertEqual(self.queues.from_rec_to_gmm_group_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, self.contact))
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], self.profile))

    def test_pending_contact_supports_keyless_and_deferred_scheduler_paths(self) -> None:
        """Keep all seven scheduler fields with explicit buffer selection."""
        datagram = DatagramRelayAddContact(self.contact, self.profile, False)
        with mock.patch.object(manage_contacts, '_queue_cached_public_key_for_pending_contact'):
            add_pending_contact(self.queues, datagram)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [self.contact], True, False, self.profile, None, False))

        deferred = relay_queues()
        with mock.patch.object(manage_contacts, '_queue_cached_public_key_for_pending_contact'):
            add_pending_contact(deferred, datagram, schedule_client=False)

        self.assertTrue(deferred.from_rec_to_sch_client_contact_mgmt_commands.empty())

    def test_remove_contact_updates_consumers_before_cache_cleanup(self) -> None:
        """Publish removal to all state managers with exact profile attribution."""
        datagram = DatagramRelayRemoveContact(self.contact, self.profile, NOW)

        with mock.patch.object(manage_contacts, '_remove_contact_relay_cache') as remove_cache:
            remove_contact(self.queues, ProgramID.RP, sentinel.buffer_key, datagram)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.contact], False, None, self.profile, None, False))
        self.assertEqual(self.queues.from_rec_to_gmm_group_mgmt.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, self.contact))
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.contact], self.profile))

        remove_cache.assert_called_once_with(self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, self.profile)

    def test_address_change_retires_old_route_and_leaves_restart_to_onion_service(self) -> None:
        """Preserve offline-profile scheduling while replacing every account consumer."""
        new_address = nick_to_contact_pub_key('New Alice')
        datagram    = DatagramRelayChangeContactAddress(self.profile, self.contact, new_address, NOW)

        manage_contacts.change_contact_address(self.queues, datagram)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.contact], False, None, self.profile, None, False))
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())

        removed = self.queues.from_txp_to_onion_profile_contact_updates.get_nowait()
        added   = self.queues.from_txp_to_onion_profile_contact_updates.get_nowait()
        self.assertEqual(removed[:2], (False, False))
        self.assertIsInstance(removed[2], DatagramRelayRemoveContact)
        self.assertEqual(removed[2].onion_pub_key, self.contact)
        self.assertEqual(removed[2].profile_pub_key, self.profile)
        self.assertEqual(added[:2], (True, False))
        self.assertIsInstance(added[2], DatagramRelayAddContact)
        self.assertEqual(added[2].onion_pub_key, new_address)
        self.assertEqual(added[2].profile_pub_key, self.profile)
        self.assertTrue(self.queues.from_txp_to_onion_profile_contact_updates.empty())

        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, [self.contact], self.profile))
        self.assertEqual(self.queues.from_rec_to_crm_contact_list_mgmt.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, [new_address], self.profile))
        self.assertTrue(self.queues.from_rec_to_crm_contact_list_mgmt.empty())
        self.assertEqual(self.queues.relay_gui_contact_updates.get_nowait(),
                         (QueueSignal.RP_REMOVE_CONTACT_HEADER, self.contact.onion_address, self.profile.onion_address))
        self.assertEqual(self.queues.relay_gui_contact_updates.get_nowait(),
                         (QueueSignal.RP_ADD_CONTACT_HEADER, new_address.onion_address, self.profile.onion_address))
        self.assertTrue(self.queues.relay_gui_contact_updates.empty())
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(), (self.profile, self.contact, None))
        self.assertTrue(self.queues.from_cli_to_onion_url_tokens.empty())


class TestPendingPublicKeyCache(unittest.TestCase):
    """Test cached hybrid-key role checks, formatting, and failure handling."""

    def setUp(self) -> None:
        """Create profile-scoped contact and synchronous queues."""
        self.queues   = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_cache_lookup_requires_both_program_and_buffer_key(self) -> None:
        """Do not open pending-key storage without complete database context."""
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys') as pending_keys:
            manage_contacts._queue_cached_public_key_for_pending_contact(
                self.queues, None, sentinel.buffer_key, self.contact, None, self.profile)
            manage_contacts._queue_cached_public_key_for_pending_contact(
                self.queues, ProgramID.RP, None, self.contact, None, self.profile)

        pending_keys.assert_not_called()

    def test_cache_lookup_failure_is_logged(self) -> None:
        """Report database failure without promoting or displaying key material."""
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys',
                        side_effect=OSError('database error')):
            manage_contacts._queue_cached_public_key_for_pending_contact(
                self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, None, self.profile)

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Failed to load cached public key for {self.contact.short_address}: database error')
        self.assertTrue(self.queues.relay_gui_public_keys.empty())

    def test_absent_incomplete_and_role_mismatched_keys_are_not_displayed(self) -> None:
        """Suppress cache records that are absent, incomplete, or intended for the other KEM role."""
        records = [None,
                   pending_key(PendingKeyState.PUBLIC_KEY_INPUT),
                   pending_key(material_type=MLKEMKeyMaterialType.CIPHERTEXT)]

        for record in records:
            with self.subTest(record=record):
                queues = relay_queues()
                database = MagicMock()
                database.get.return_value = record
                with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys',
                                return_value=database), \
                     mock.patch.object(manage_contacts, '_pending_public_key_text') as format_key:
                    manage_contacts._queue_cached_public_key_for_pending_contact(
                        queues, ProgramID.RP, sentinel.buffer_key, self.contact, False, self.profile)

                format_key.assert_not_called()
                self.assertTrue(queues.relay_gui_public_keys.empty())

    def test_formatting_failure_is_logged_without_displaying_key(self) -> None:
        """Keep malformed cached material out of GUI events."""
        database = MagicMock()
        database.get.return_value = pending_key()
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', return_value=database), \
             mock.patch.object(manage_contacts, '_pending_public_key_text', side_effect=ValueError('bad key')):
            manage_contacts._queue_cached_public_key_for_pending_contact(
                self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, False, self.profile)

        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Failed to show cached public key for {self.contact.short_address}: bad key')
        self.assertTrue(self.queues.relay_gui_public_keys.empty())

    def test_valid_cached_key_is_profile_bound_and_displayed(self) -> None:
        """Display exact cached material with its profile and role-specific label."""
        key      = pending_key()
        database = MagicMock()
        database.get.return_value = key
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', return_value=database) as pending_keys, \
             mock.patch.object(manage_contacts, '_pending_public_key_text', return_value='bound-key') as format_key, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_public_key') as queue_key:
            manage_contacts._queue_cached_public_key_for_pending_contact(
                self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, False, self.profile)

        pending_keys.assert_called_once_with(sentinel.buffer_key, ProgramID.RP, profile_pub_key=self.profile)
        database.get.assert_called_once_with(self.contact.onion_address, self.profile)
        format_key.assert_called_once_with(key, self.contact.onion_address, self.profile.onion_address)
        queue_key.assert_called_once_with(self.queues,
                                          self.profile.onion_address,
                                          self.contact.onion_address,
                                          'bound-key',
                                          key_label='request public key')

    def test_role_matching_handles_unknown_incomplete_and_both_kem_roles(self) -> None:
        """Accept only received material appropriate for the contact's protocol role."""
        incomplete = pending_key(PendingKeyState.PUBLIC_KEY_INPUT)
        request    = pending_key()
        response   = pending_key(material_type=MLKEMKeyMaterialType.CIPHERTEXT)

        self.assertTrue( manage_contacts._cached_public_key_matches_role(request,    None))
        self.assertTrue( manage_contacts._cached_public_key_matches_role(incomplete, False))
        self.assertTrue( manage_contacts._cached_public_key_matches_role(request,    False))
        self.assertFalse(manage_contacts._cached_public_key_matches_role(response,   False))
        self.assertTrue( manage_contacts._cached_public_key_matches_role(response,   True))
        self.assertFalse(manage_contacts._cached_public_key_matches_role(request,    True))

    def test_public_key_text_uses_bound_and_unbound_encodings(self) -> None:
        """Build raw hybrid material in marker, X448, ML-KEM order."""
        key = pending_key()
        with mock.patch('src.backend.relay.commands.management.manage_contacts.b58decode',               return_value=b'x448')  as decode, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.encode_bound_public_key', return_value='bound')  as encode_bound, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.b58encode',               return_value='unbound') as encode_unbound:
            self.assertEqual(manage_contacts._pending_public_key_text(key,                             'owner', 'recipient'), 'bound')
            self.assertEqual(manage_contacts._pending_public_key_text(key),                            'unbound')
            self.assertEqual(manage_contacts._pending_public_key_text(key, key_owner_address='owner'), 'unbound')

        raw_key = MLKEMKeyMaterialType.PUBLIC_KEY + b'x448' + b'ml-kem-material'
        decode.assert_called_with('x448-public-key', public_key=True)
        encode_bound.assert_called_once_with(raw_key, PublicKeyEncoding.BASE58, 'owner', 'recipient')
        encode_unbound.assert_has_calls([mock.call(raw_key, public_key=True), mock.call(raw_key, public_key=True)])

    def test_public_key_labels_cover_generic_request_and_response(self) -> None:
        """Name cached records according to state and typed ML-KEM material."""
        self.assertEqual(manage_contacts._pending_public_key_log_label(None),                                                       'public key')
        self.assertEqual(manage_contacts._pending_public_key_log_label(pending_key(PendingKeyState.LOCAL_EXCHANGE)),                'public key')
        self.assertEqual(manage_contacts._pending_public_key_log_label(pending_key()),                                              'request public key')
        self.assertEqual(manage_contacts._pending_public_key_log_label(pending_key(material_type=MLKEMKeyMaterialType.CIPHERTEXT)), 'response public key')


class TestContactCacheRemoval(unittest.TestCase):
    """Test pending-key, URL-token, buffer-file, and outgoing-queue cleanup."""

    def setUp(self) -> None:
        """Create profile-scoped identities and synchronous Relay queues."""
        self.queues        = relay_queues()
        self.contact       = nick_to_contact_pub_key('Alice')
        self.other         = nick_to_contact_pub_key('Bob')
        self.profile       = nick_to_profile_pub_key('Work')
        self.other_profile = nick_to_profile_pub_key('Cypherpunks')

    def test_missing_buffer_key_still_prunes_queues_and_revokes_profile_token(self) -> None:
        """Perform volatile cleanup before reporting unavailable persistent storage."""
        with mock.patch.object(manage_contacts, 'remove_contact_from_outgoing_queues') as prune:
            manage_contacts._remove_contact_relay_cache(self.queues, ProgramID.RP, None, self.contact, self.profile)

        prune.assert_called_once_with(self.queues, self.contact, self.profile)
        self.assertEqual(self.queues.from_cli_to_onion_url_tokens.get_nowait(),
                         (self.profile, self.contact, None))
        self.assertIn('pending-key database is not available',
                      self.queues.relay_gui_log_messages.get_nowait()[1])

    def test_persistent_cleanup_removes_key_files_and_gui_material(self) -> None:
        """Delete every durable Relay artifact before announcing GUI cleanup."""
        key      = pending_key(material_type=MLKEMKeyMaterialType.CIPHERTEXT)
        database = MagicMock()

        database.get.return_value = key

        with mock.patch.object(manage_contacts, 'remove_contact_from_outgoing_queues'), \
             mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', return_value=database) as pending_keys, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.remove_contact_server_buffer_files') as remove_files, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_deleted_public_key') as deleted:
            manage_contacts._remove_contact_relay_cache(self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, self.profile)

        pending_keys.assert_called_once_with(sentinel.buffer_key, ProgramID.RP, profile_pub_key=self.profile)
        database.remove.assert_called_once_with(self.contact.onion_address, self.profile)
        remove_files.assert_called_once_with(self.contact, sentinel.buffer_key, self.profile)
        deleted.assert_called_once_with(self.queues,
                                        self.profile.onion_address,
                                        self.contact.onion_address,
                                        key_label='response public key')

    def test_persistent_cleanup_failure_is_logged_without_success_event(self) -> None:
        """Do not claim deletion when pending-key or buffer cleanup fails."""
        with mock.patch.object(manage_contacts, 'remove_contact_from_outgoing_queues'), \
             mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', side_effect=OSError('disk error')), \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_deleted_public_key') as deleted:
            manage_contacts._remove_contact_relay_cache(self.queues, ProgramID.RP, sentinel.buffer_key, self.contact, self.profile)

        deleted.assert_not_called()
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait()[1],
                         f'Failed to remove cached Relay data for {self.contact.short_address}: disk error')

    def test_outgoing_queue_cleanup_visits_every_contact_and_file_channel(self) -> None:
        """Apply recipient cleanup to all queues capable of recreating remote state."""
        with mock.patch.object(manage_contacts, '_drop_queued_contact_datagrams') as drop, \
             mock.patch.object(manage_contacts, '_remove_contact_from_file_queue') as remove_file:
            manage_contacts.remove_contact_from_outgoing_queues(self.queues, self.contact, self.profile)

        expected_queues = [self.queues.from_txp_to_sxy_outgoing_x448_public_keys,
                           self.queues.from_txp_to_sxy_datagram_messages,
                           self.queues.from_sxy_to_rxp_datagram_messages,
                           self.queues.from_txp_to_srv_datagram_group_mgmt_invite,
                           self.queues.from_txp_to_srv_datagram_group_mgmt_join,
                           self.queues.from_txp_to_srv_datagram_group_mgmt_add,
                           self.queues.from_txp_to_srv_datagram_group_mgmt_rem,
                           self.queues.from_txp_to_srv_datagram_group_mgmt_exit,
                           self.queues.from_txp_to_srv_datagram_contact_cards,
                           self.queues.from_txp_to_srv_datagram_migration_requests,
                           self.queues.from_txp_to_srv_datagram_migration_responses]
        self.assertEqual(drop.call_args_list,
                         [mock.call(item, self.contact, self.profile) for item in expected_queues])
        remove_file.assert_called_once_with(self.queues.from_txp_to_sxy_datagram_file_mcast,
                                            self.contact, self.profile)

    def test_contact_datagram_cleanup_preserves_other_contact_and_profile(self) -> None:
        """Drop only the removed contact under the matching local profile."""
        removed       = SimpleNamespace(pub_key_contact=self.contact, profile_pub_key=self.profile)
        other_contact = SimpleNamespace(pub_key_contact=self.other,   profile_pub_key=self.profile)
        other_profile = SimpleNamespace(pub_key_contact=self.contact, profile_pub_key=self.other_profile)

        work_queue: queue.Queue[object] = queue.Queue()
        for item in (removed, other_contact, other_profile):
            work_queue.put(item)

        contact_queue = cast('ProcessQueue[DatagramOutgoingMessage]', cast(object, work_queue))
        manage_contacts._drop_queued_contact_datagrams(contact_queue, self.contact, self.profile)

        self.assertEqual([work_queue.get_nowait(), work_queue.get_nowait()], [other_contact, other_profile])
        self.assertTrue(work_queue.empty())

    def test_contact_datagram_cleanup_tolerates_disappearing_item(self) -> None:
        """Stop safely if a concurrent consumer empties the queue after sizing."""
        work_queue = MagicMock()
        work_queue.qsize.return_value = 1
        work_queue.get.side_effect = queue.Empty

        manage_contacts._drop_queued_contact_datagrams(work_queue, self.contact, self.profile)

        work_queue.put.assert_not_called()

    def test_file_cleanup_preserves_scope_and_rebuilds_remaining_multicast(self) -> None:
        """Keep unrelated files and remove only the selected multicast recipient."""
        unrelated_profile = SimpleNamespace(profile_pub_key=self.other_profile, recipient_pub_keys=(self.contact,),            file_ct=sentinel.unrelated_ct, ts=NOW)
        no_match          = SimpleNamespace(profile_pub_key=self.profile,       recipient_pub_keys=(self.other,),              file_ct=sentinel.no_match_ct,  ts=NOW)
        partial           = SimpleNamespace(profile_pub_key=self.profile,       recipient_pub_keys=(self.contact, self.other), file_ct=sentinel.partial_ct,   ts=NOW)
        removed           = SimpleNamespace(profile_pub_key=self.profile,       recipient_pub_keys=(self.contact,),            file_ct=sentinel.removed_ct,   ts=NOW)

        rebuilt = sentinel.rebuilt
        work_queue: queue.Queue[object] = queue.Queue()
        for item in (unrelated_profile, no_match, partial, removed):
            work_queue.put(item)

        file_queue = cast('ProcessQueue[DatagramFileMulticast]', cast(object, work_queue))
        with mock.patch('src.backend.relay.commands.management.manage_contacts.DatagramFileMulticast', return_value=rebuilt) as file_datagram:
            manage_contacts._remove_contact_from_file_queue(file_queue, self.contact, self.profile)

        self.assertEqual([work_queue.get_nowait(), work_queue.get_nowait(), work_queue.get_nowait()],
                         [unrelated_profile, no_match, rebuilt])
        file_datagram.assert_called_once_with(sentinel.partial_ct,
                                              [self.other],
                                              timestamp=NOW,
                                              profile_pub_key=self.profile)

    def test_file_cleanup_tolerates_disappearing_item(self) -> None:
        """Stop safely when a concurrent consumer wins the queue race."""
        work_queue = MagicMock()
        work_queue.qsize.return_value = 1
        work_queue.get.side_effect    = queue.Empty

        manage_contacts._remove_contact_from_file_queue(work_queue, self.contact, self.profile)

        work_queue.put.assert_not_called()


class TestDeletePublicKey(unittest.TestCase):
    """Test pending-key deletion and pending-contact promotion."""

    def setUp(self) -> None:
        """Create deterministic identities and synchronous queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_missing_database_logs_failure_without_promotion(self) -> None:
        """Reject deletion when durable pending-key storage is unavailable."""
        datagram = DatagramRelayDeletePublicKey(self.contact, self.profile, NOW)
        with mock.patch.object(manage_contacts, '_promote_pending_contact_to_existing') as promote:
            delete_public_key(self.queues, ProgramID.RP, None, datagram)

        promote.assert_not_called()
        self.assertIn('pending-key database is not available',
                      self.queues.relay_gui_log_messages.get_nowait()[1])

    def test_database_failure_logs_without_promotion(self) -> None:
        """Do not change scheduler state when durable deletion fails."""
        datagram = DatagramRelayDeletePublicKey(self.contact, self.profile, NOW)
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys',
                        side_effect=OSError('disk error')), \
             mock.patch.object(manage_contacts, '_promote_pending_contact_to_existing') as promote:
            delete_public_key(self.queues, ProgramID.RP, sentinel.buffer_key, datagram)

        promote.assert_not_called()
        self.assertEqual(self.queues.relay_gui_log_messages.get_nowait(),
                         (NOW, f'Failed to delete cached public key for {self.contact.short_address}: disk error'))

    def test_success_deletes_promotes_and_emits_profile_scoped_event(self) -> None:
        """Promote the contact only after its cached key has been removed."""
        datagram = DatagramRelayDeletePublicKey(self.contact, self.profile, NOW)
        database = MagicMock()

        database.get.return_value = pending_key()
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', return_value=database), \
             mock.patch.object(manage_contacts, '_promote_pending_contact_to_existing') as promote, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_deleted_public_key') \
                     as deleted:
            delete_public_key(self.queues, ProgramID.RP, sentinel.buffer_key, datagram)

        database.remove.assert_called_once_with(self.contact.onion_address, self.profile)
        promote.assert_called_once_with(self.queues, self.contact, self.profile)
        deleted.assert_called_once_with(self.queues, self.profile.onion_address, self.contact.onion_address, NOW, 'request public key')

    def test_missing_pending_record_emits_profile_scoped_deletion_event(self) -> None:
        """Retain profile attribution when no pending-key record exists."""
        datagram = DatagramRelayDeletePublicKey(self.contact, self.profile, NOW)
        database = MagicMock()
        database.get.return_value = None
        with mock.patch('src.backend.relay.commands.management.manage_contacts.PendingKeys', return_value=database), \
             mock.patch.object(manage_contacts, '_promote_pending_contact_to_existing'), \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_deleted_public_key') as deleted:
            delete_public_key(self.queues, ProgramID.RP, sentinel.buffer_key, datagram)

        deleted.assert_called_once_with(self.queues, self.profile.onion_address, self.contact.onion_address, NOW, 'public key')


class TestContactCommandFeedback(unittest.TestCase):
    """Test setup markers, promotion, comparison, and GUI projections."""

    def setUp(self) -> None:
        """Create deterministic identities and synchronous queues."""
        self.queues  = relay_queues()
        self.contact = nick_to_contact_pub_key('Alice')
        self.profile = nick_to_profile_pub_key('Work')

    def test_setup_confirmation_and_completion_emit_exact_events(self) -> None:
        """Consume confirmation and publish a timestamped ordered completion."""
        confirmation = MagicMock(spec=DatagramRelaySetupConfirmation, ts=NOW)
        with mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_confirmation_code_consumed') \
                as consumed:
            confirm_relay_setup(self.queues, confirmation)
        consumed.assert_called_once_with(self.queues, NOW)

        complete = MagicMock(spec=DatagramRelaySetupComplete, timestamp=NOW)
        with mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_setup_completed') as completed:
            complete_relay_setup(self.queues, complete)
        log.assert_called_once_with(self.queues, 'Relay setup data complete.', NOW)
        completed.assert_called_once_with(self.queues, NOW)

    def test_setup_completion_requires_receive_timestamp(self) -> None:
        """Reject completion that cannot preserve setup ordering."""
        with self.assertRaisesRegex(ValueError, 'missing its receive timestamp'):
            complete_relay_setup(self.queues, MagicMock(spec=DatagramRelaySetupComplete, timestamp=None))

    def test_promotion_restarts_scheduler_as_existing_contact(self) -> None:
        """Promote the profile-owned client without issuing a contact removal."""
        manage_contacts._promote_pending_contact_to_existing(self.queues, self.contact, self.profile)

        self.assertEqual(self.queues.from_rec_to_sch_client_contact_mgmt_commands.get_nowait(),
                         (QueueSignal.RP_PROMOTE_CONTACT_HEADER, [self.contact], False, None, self.profile, None, False))
        self.assertTrue(self.queues.from_rec_to_sch_client_contact_mgmt_commands.empty())

    def test_comparison_helpers_preserve_identity_and_field_values(self) -> None:
        """Route full and partial manual input to exact queues and GUI projections."""
        address = MagicMock(spec                  = DatagramRelayDiffComparisonAddress,
                            profile_pub_key       = self.profile,
                            invalid_onion_address = 'invalid-address')

        public_key = MagicMock(spec                  = DatagramRelayDiffComparisonPublicKey,
                               onion_pub_key_contact = self.contact,
                               invalid_key           = b'invalid-key',
                               profile_pub_key       = self.profile)

        partial_key = MagicMock(spec                  = DatagramRelayPartialMLKEM1024X448PublicKey,
                                onion_pub_key_contact = self.contact,
                                partial_key           = b'partial-key',
                                encoding              = PublicKeyEncoding.BASE58,
                                profile_pub_key       = self.profile)

        clear_key = MagicMock(spec            = DatagramRelayClearPublicKeyInput,
                              contact_pub_key = self.contact,
                              encoding        = PublicKeyEncoding.BASE32,
                              profile_pub_key = self.profile)

        partial_address = MagicMock(spec            = DatagramRelayPartialTFCAddress,
                                    partial_address = b'partial-address',
                                    profile_pub_key = self.profile)

        compare_addresses(self.queues, address)
        compare_pub_keys(self.queues, public_key)
        with mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_partial_tfc_address') as address_gui:
            compare_partial_pub_key(self.queues, partial_key, 41)
            clear_public_key_input(self.queues, clear_key, 42)
            compare_partial_address(self.queues, partial_address)

        self.assertEqual(self.queues.from_rec_to_diff_comp_purported_addresses.get_nowait(),
                         (self.profile, 'invalid-address'))
        self.assertEqual(self.queues.from_rec_to_diff_comp_user_input_x448_public_keys.get_nowait(),
                         (self.contact, 'invalid-key', self.profile))
        partial_input = self.queues.relay_gui_partial_public_keys.get_nowait()
        cleared_input = self.queues.relay_gui_partial_public_keys.get_nowait()
        assert isinstance(partial_input, RelayPublicKeyInput)
        assert isinstance(cleared_input, RelayPublicKeyInput)
        self.assertIs(partial_input.datagram, partial_key)
        self.assertEqual(partial_input.packet_number, 41)
        self.assertIs(cleared_input.datagram, clear_key)
        self.assertEqual(cleared_input.packet_number, 42)
        self.assertTrue(self.queues.relay_gui_partial_public_keys.empty())

        address_gui.assert_called_once_with(self.queues, self.profile.onion_address, 'partial-address')

    def test_public_key_edits_preserve_datagram_and_packet_order(self) -> None:
        """Forward edits with their transmission order so stale resends stay detectable."""
        datagram = DatagramRelayPublicKeyEdit(self.profile.public_bytes_raw[:16],
                                             self.contact.public_bytes_raw[:16],
                                             PublicKeyEncoding.BASE58,
                                             3,
                                             b'abc',
                                             NOW)
        edit_public_key_input(self.queues, datagram, 43)
        queued_input = self.queues.relay_gui_partial_public_keys.get_nowait()
        self.assertIsInstance(queued_input, RelayPublicKeyInput)
        self.assertIs(queued_input.datagram, datagram)
        self.assertEqual(queued_input.packet_number, 43)
        self.assertTrue(self.queues.relay_gui_partial_public_keys.empty())

    def test_fingerprint_export_preserves_pair_and_timestamp(self) -> None:
        """Forward the exact user/contact fingerprint pair to GUI output."""
        datagram = MagicMock(spec=DatagramRelayExportFingerprints, user_fingerprint=b'user', contact_fingerprint=b'contact', ts=NOW)
        with mock.patch('src.backend.relay.commands.management.manage_contacts.queue_relay_gui_fingerprints') \
                as fingerprints:
            export_fingerprints(self.queues, datagram)

        fingerprints.assert_called_once_with(self.queues, b'user', b'contact', NOW)

    def test_address_change_input_preserves_timestamp_and_profile_including_clear(self) -> None:
        """Route partial replacement accounts and field clearing to the owning profile."""
        for partial_address in (b'abc234', b''):
            with self.subTest(partial_address=partial_address):
                datagram = DatagramRelayDiffComparisonAddressChange(self.profile, partial_address, NOW)
                manage_contacts.compare_address_change(self.queues, datagram)

                self.assertEqual(self.queues.relay_gui_partial_address_changes.get_nowait(),
                                 (NOW, partial_address.decode('ascii'), self.profile.onion_address))
                self.assertTrue(self.queues.relay_gui_partial_address_changes.empty())
