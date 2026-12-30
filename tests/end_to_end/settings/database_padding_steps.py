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

import hashlib
import json

from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QLabel, QSpinBox

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.nick import Nick
from src.common.statics import KexStatus
from src.gui.local_testing.local_testing import LocalTestMainWindow


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


CAPACITIES   = ('max_number_of_contacts', 'max_number_of_groups',
                'max_number_of_group_members', 'max_number_of_profiles')
UPPER_LIMITS = (4_000, 4_000, 4_000, 4_000)


# noinspection PyProtectedMember
def check_padding_controls(window: LocalTestMainWindow) -> None:
    """Use real spin-box keys to check hundred-slot steps and prevent out-of-range drafts."""
    dialog = window.transmitter._conversation_page._settings_dialog
    if dialog is None:
        raise AssertionError('Padding controls require the open Settings dialog')
    for key, maximum in zip(CAPACITIES, UPPER_LIMITS, strict=True):
        _, control = dialog._controls[key]
        if not isinstance(control, QSpinBox):
            raise AssertionError(f'{key} did not provide a spin box')
        if control.singleStep() != 100 or control.maximum() != maximum or control.minimum() != 100:
            raise AssertionError(f'{key} lost its hundred-slot minimum, upper bound, or step')
        dialog._scroll.ensureWidgetVisible(control)
        original = control.value()
        QTest.keyClick(control, Qt.Key.Key_Down)
        if control.value() != original - 100:
            raise AssertionError(f'{key} did not step down by 100')
        QTest.keyClick(control, Qt.Key.Key_Up)
        if control.value() != original:
            raise AssertionError(f'{key} did not step up by 100')
        control.selectAll()
        QTest.keyClicks(control, str(maximum))
        QTest.keyClick(control, Qt.Key.Key_Tab)
        if control.value() != maximum:
            raise AssertionError(f'{key} did not accept its upper bound')
        QTest.keyClick(control, Qt.Key.Key_Up)
        if control.value() != maximum:
            raise AssertionError(f'{key} exceeded its upper bound')
        for below_minimum in ('0', '99'):
            control.selectAll()
            QTest.keyClicks(control, below_minimum)
            QTest.keyClick(control, Qt.Key.Key_Tab)
            if control.value() < 100:
                raise AssertionError(f'{key} accepted a capacity below 100')
        control.selectAll()
        QTest.keyClicks(control, '100')
        QTest.keyClick(control, Qt.Key.Key_Tab)
        if control.value() != 100:
            raise AssertionError(f'{key} did not accept its lower bound')
        QTest.keyClick(control, Qt.Key.Key_Down)
        if control.value() != 100:
            raise AssertionError(f'{key} stepped below its lower bound')
        control.selectAll()
        QTest.keyClicks(control, str(original))
        QTest.keyClick(control, Qt.Key.Key_Tab)


# noinspection PyProtectedMember
def check_resend_options(window: LocalTestMainWindow) -> None:
    """Check that Source Settings offers Require resends and omits the old bypass control."""
    dialog = window.transmitter._conversation_page._settings_dialog
    if dialog is None or not dialog.isVisible():
        raise AssertionError('Resend controls require the open Settings dialog')
    labels = {label.text().removesuffix(' *').casefold()
              for label in dialog.findChildren(QLabel) if label.isVisible()}
    if 'require resends' not in labels:
        raise AssertionError('Source Settings did not offer Require resends')
    if 'nc_bypass_messages' in dialog._controls or any('networked computer bypass' in label for label in labels):
        raise AssertionError('Source Settings still offered the Networked Computer bypass setting')


# noinspection PyProtectedMember
def reject_padding_save(journey: 'PreparedUsersJourney') -> None:
    """Authenticate a rejected batch and require every old capacity and ordinary setting to survive."""
    window = journey.window
    tx     = window.transmitter._conversation_page
    dialog = tx._settings_dialog
    if dialog is None or tx.backend is None or window.receiver.backend is None:
        raise AssertionError('Padding validation needs the open settings and both endpoint backends')
    before_tx = [(setting.key, setting.value) for setting in tx.backend.list_system_settings()]

    rx = window.receiver.backend

    before_rx = tuple(rx.settings.get_setting_value(key) for key in CAPACITIES)

    notifications_before = rx.settings.show_notifications_by_default
    QTest.mouseClick(dialog._save_button, Qt.MouseButton.LeftButton)
    auth = dialog._settings_authentication_popover
    if auth is None or not auth.isVisible():
        raise AssertionError('A database capacity change bypassed password authentication')
    QTest.keyClicks(auth.password_input, journey.password_old)
    QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
    if not dialog.isVisible() or tx._settings_dialog is not dialog:
        raise AssertionError('An invalid database capacity was accepted')
    error = dialog._status.text()
    expected = journey.expected_text or 'positive multiples of 100'
    if expected not in error:
        raise AssertionError(f'Expected padding error {expected!r}, got {error!r}')
    after_tx = [(setting.key, setting.value) for setting in tx.backend.list_system_settings()]
    if (before_tx != after_tx or before_rx != tuple(rx.settings.get_setting_value(key) for key in CAPACITIES)
            or rx.settings.show_notifications_by_default != notifications_before):
        raise AssertionError('A rejected padding batch partially changed a backend setting')


def seed_full_database(window: LocalTestMainWindow, kind: str) -> None:
    """Fill real stored records as a fixture; leave GUI validation and saving untouched."""
    backend = window.transmitter.backend
    if backend is None:
        raise AssertionError('Occupancy fixtures need the authenticated Transmitter')
    if kind == 'profiles':
        profiles = backend.onion_service.profiles
        while len(profiles) < 101:
            profiles.create_profile(f'Padding profile {len(profiles)}')
        return
    contacts = backend.contact_list
    sample   = contacts.get_list_of_contacts()[0]
    if kind in ('contacts', 'members'):
        while contacts.size_of_largest_profile() < 101:
            index  = contacts.size_of_largest_profile()
            public = Ed25519PrivateKey.from_private_bytes(index.to_bytes(32)).public_key()
            contacts.add_contact(OnionPublicKeyContact(public), Nick(f'Padding contact {index}'),
                                 sample.tx_fingerprint, sample.rx_fingerprint, KexStatus.PSK_NO_RX_PSK,
                                 sample.log_messages, sample.file_reception, sample.notifications,
                                 profile_pub_key=sample.profile_pub_key)
    if kind in ('groups', 'members'):
        groups = backend.group_list
        count  = 101 if kind == 'groups' else 1
        for index in range(count):
            members = contacts.get_list_of_contacts()[:101] if kind == 'members' else [sample]
            groups.add_group(GroupName(f'Padding group {index}'), GroupID((index + 1).to_bytes(4)),
                             sample.log_messages, sample.notifications, members,
                             profile_pub_key=sample.profile_pub_key)
    if kind not in ('contacts', 'groups', 'members'):
        raise AssertionError('Unknown database occupancy fixture')


# noinspection PyProtectedMember
def padding_identity(window: LocalTestMainWindow) -> dict[str, list[str]]:
    """Record profile identities and local-key fingerprints without exposing key material."""
    tx = window.transmitter.backend
    rx = window.receiver.backend
    if tx is None or rx is None:
        raise AssertionError('Checking resized databases requires both endpoint backends')

    # The sender owns live Transmitter keys, including exchanges made since login.
    tx_keys = tx._synchronized_key_store()

    result: dict[str, list[str]] = {}
    for backend, key_store in ((tx, tx_keys), (rx, rx.key_store)):
        owner = str(backend.settings.program_id)

        contacts = backend.contact_list.get_list_of_contacts()
        for contact in contacts:
            if not key_store.has_keyset(contact.onion_pub_key, contact.profile_pub_key):
                raise AssertionError(f'{owner} is missing an existing contact keyset')
        result[f'{owner}-contacts'] = sorted(hashlib.sha256(contact.serialize()).hexdigest() for contact in contacts)
        result[f'{owner}-groups'] = sorted(
            f'{group.group_id}:{group.group_name}:' + ','.join(member.onion_address for member in group.members)
            for group in backend.group_list)
        result[f'{owner}-local-key'] = [backend.local_key_db.lkpk_hash.lkpk_bytes.hex()]
    result['profiles'] = [profile.onion_address for profile in tx.list_profiles()]
    return result


def exercise_database_padding(journey: 'PreparedUsersJourney') -> None:
    """Run the requested capacity-editor or stored-data verification step."""
    method = journey.expected_method
    if method == 'controls':
        check_padding_controls(journey.window)
    elif method == 'resend-options':
        check_resend_options(journey.window)
    elif method == 'reject':
        reject_padding_save(journey)
    elif method in ('contacts', 'groups', 'members', 'profiles'):
        seed_full_database(journey.window, method)
    elif method in ('snapshot', 'check-snapshot'):
        path = journey.shared / f'{journey.side}.padding-identity.json'

        identity = padding_identity(journey.window)
        if method == 'snapshot':
            path.write_text(json.dumps(identity))
        elif identity != json.loads(path.read_text()):
            raise AssertionError('Resizing databases changed a contact, group, profile, or installed local key')
    else:
        raise AssertionError('Unknown database-padding scenario')
    journey.finish_command()
