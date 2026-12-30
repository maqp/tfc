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

import time

from dataclasses import replace
from typing import Callable, Optional as O

from PySide6.QtCore import QEvent, QPointF, Qt
from PySide6.QtGui import QEnterEvent
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength
from src.gui.receiver.application_shell.whois_notification import WhoisNotification
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID, WHOIS_NOTIFICATION_MARGIN
from src.gui.transmitter.contact_management.contact_details.contact_details_popovers import ContactSettingsCard
from src.gui.transmitter.group_management.group_details_dialog import GroupDetailDialog
from src.gui.transmitter.group_management.group_form_dialog import GroupFormDialog
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu
from src.gui.transmitter.shared_ui_infrastructure.action_authentication import ActionAuthenticationPopover
from src.gui.transmitter.statics import GROUP_SELECTOR_PREFIX
from tests.end_to_end.common.blocking_steps import ContactBlockingSteps
from tests.end_to_end.common.hybrid_kex_worker import publish
from tests.end_to_end.common.statics import MsgDir, User


# noinspection PyProtectedMember
class MessagePreviewSteps(ContactBlockingSteps):
    """Change preview settings and check the Source and Receiver copies."""

    def preview_profile(self) -> OnionPublicKeyProfile:
        """Resolve the original Main or Work owner independently of the most recent key exchange."""
        if self.expected_profile not in ('', 'main', 'work'):
            raise AssertionError('Preview settings require an explicit Main or Work profile fixture')
        record = 'ordering_Work' if self.expected_profile == 'work' else 'address'
        return OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, record)['address'])

    def preview_rows(
            self,
            uid      : WindowUID,
            selector : str,
            ) -> tuple[ContactDisplay | GroupDisplay, ConversationDisplay]:
        """Read the selected Source display and independently loaded Receiver conversation."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        source: ContactDisplay | GroupDisplay
        if self.expected_setting == 'contact':
            source = tx.contacts_by_address[selector]
        else:
            source = tx.groups_by_id[selector[len(GROUP_SELECTOR_PREFIX):]]

        conversations: list[ConversationDisplay] = rx._backend.list_conversations()

        matches = [row for row in conversations if row.uid == uid.raw_bytes.hex()]
        if len(matches) != 1:
            raise AssertionError('Message-preview settings lost their exact Receiver conversation identity')
        return source, matches[0]

    def preview_matches(
            self,
            uid      : WindowUID,
            selector : str,
            *,
            enabled  : bool,
            ) -> bool:
        """Require saved flags, display replicas, and full selected identities on both endpoints."""
        tx = self.window.transmitter._conversation_page
        rx = self.window.receiver._conversation_page
        if self.expected_setting == 'contact':
            source_flag = tx.backend.contact_list.get_contact_by_window_uid(uid).show_message_preview
            target_flag = rx._backend.contact_list.get_contact_by_window_uid(uid).show_message_preview
        else:
            source_flag = tx.backend.group_list.get_group_by_window_uid(uid).show_message_preview
            target_flag = rx._backend.group_list.get_group_by_window_uid(uid).show_message_preview
        source, receiver = self.preview_rows(uid, selector)
        cached = rx._conversation_state.conversations_by_uid.get(uid.raw_bytes.hex())
        return bool(bool(source_flag) == enabled and bool(target_flag) == enabled
                    and source.show_message_preview == enabled and receiver.show_message_preview == enabled
                    and cached is not None and cached.show_message_preview == enabled
                    and tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex())

    def open_preview_settings(self) -> ContactSettingsCard | GroupDetailDialog:
        """Open the contact or group form for the selected recipient."""
        tx = self.window.transmitter._conversation_page
        QTest.mouseClick(tx.conversation_title, Qt.MouseButton.LeftButton)
        popup: O[ContactSettingsCard | GroupDetailDialog] = (
            tx._contact_settings_card if self.expected_setting == 'contact' else tx._group_details_popover)
        if popup is None or not popup.isVisible():
            raise AssertionError('Message-preview settings form did not open')
        return popup

    @staticmethod
    def cancel_preview_settings(popup: ContactSettingsCard | GroupDetailDialog) -> None:
        """Cancel a settings draft using the form's actual button."""
        buttons = [button for button in popup.findChildren(QPushButton) if button.text() == 'Cancel']
        if len(buttons) != 1:
            raise AssertionError('Message-preview settings had no unique Cancel button')
        QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
        if isinstance(popup, ContactSettingsCard) and popup.protected_setting_changes():
            confirmation = popup._cancel_popover
            if confirmation is None or not confirmation.isVisible():
                raise AssertionError('Canceling the preview draft did not request discard confirmation')
            QTest.mouseClick(confirmation.yes_button, Qt.MouseButton.LeftButton)

    def message_preview_settings(self) -> None:
        """Check or edit one preview policy after selecting its original profile and exact recipient."""
        tx  = self.window.transmitter._conversation_page
        rx  = self.window.receiver._conversation_page
        own = self.preview_profile()
        if self.expected_setting == 'contact':
            record   = 'ordering_Work' if self.expected_method == 'work' else 'address'
            selector = self.required_record(self.expected_target, record)['address']
            uid      = WindowUID.for_profile_contact(own, OnionPublicKeyContact.from_onion_address(selector))
        elif self.expected_setting == 'group':
            profile_groups: list[GroupDisplay] = tx.backend.list_groups(own)

            groups = [group for group in profile_groups if group.name == self.expected_target]
            if len(groups) != 1:
                raise AssertionError('The preview-test group had no unique original owning profile')
            selector = GROUP_SELECTOR_PREFIX + groups[0].group_id
            uid      = WindowUID.for_profile_group(own, GroupID.from_string(groups[0].group_id))
        else:
            raise AssertionError('Message previews require a direct contact or group')
        self.click_profile_to_sync_receiver(own.public_bytes_raw.hex())
        self._click_settings_recipient(selector)

        def inspect_settings() -> None:
            """Retain unrelated preferences while canceling drafts or authenticating confirmed saves."""
            before, receiver_before = self.preview_rows(uid, selector)
            previous = before.show_message_preview
            if not self.preview_matches(uid, selector, enabled=previous):
                raise AssertionError('Message-preview editing started before the replicas synchronized')

            popup = self.open_preview_settings()
            if popup._show_message_preview.isChecked() != previous:
                raise AssertionError('The preview toggle differs from saved policy')
            if self.expected_value == 'check' or (self.expected_value == 'prepare' and previous == self.expected_enabled):
                if previous != self.expected_enabled:
                    raise AssertionError('Message previews did not retain their expected default or saved value')
                self.cancel_preview_settings(popup)
                self.finish_command()
                return
            if self.expected_value not in ('cancel', 'save', 'prepare') or previous == self.expected_enabled:
                raise AssertionError('A preview edit must change the flag and choose Save or Cancel')
            saved = QSignalSpy(popup.save_requested)
            QTest.mouseClick(popup._show_message_preview, Qt.MouseButton.LeftButton)
            changes = [(change.name, change.previous, change.new) for change in popup.protected_setting_changes()]
            wanted  = [('Message preview', 'On' if previous else 'Off', 'On' if self.expected_enabled else 'Off')]
            if popup._show_message_preview.isChecked() != self.expected_enabled or changes != wanted:
                raise AssertionError('The preview draft changed an unrelated setting or produced the wrong change preview')
            expected = previous if self.expected_value == 'cancel' else self.expected_enabled

            def confirmed() -> None:
                """Require unchanged identities and unrelated preferences, then reopen the saved toggle."""
                source, receiver = self.preview_rows(uid, selector)
                if (source != replace(before, show_message_preview=expected)
                        or receiver != replace(receiver_before, show_message_preview=expected)):
                    raise AssertionError('Message-preview changes altered an unrelated preference or conversation identity')
                reopened = self.open_preview_settings()
                if reopened._show_message_preview.isChecked() != expected:
                    raise AssertionError('Reopened settings displayed an unconfirmed message-preview flag')
                self.cancel_preview_settings(reopened)
                self.finish_command()

            def submit() -> None:
                """Keep the toggle local until explicit Save and honor the configured authentication policy."""
                if saved.count() or not self.preview_matches(uid, selector, enabled=previous):
                    raise AssertionError('Toggling message previews committed the draft before Save')
                if self.expected_value == 'cancel':
                    self.cancel_preview_settings(popup)
                else:
                    QTest.mouseClick(popup.save_button, Qt.MouseButton.LeftButton)
                    auth: O[ActionAuthenticationPopover] = tx._action_authentication_popover
                    if tx.backend.settings.auth_contact_message_preview:
                        surface = popup.content if isinstance(popup, GroupDetailDialog) else popup
                        if auth is None or not auth.isVisible() or surface.isEnabled():
                            raise AssertionError('Preview saving bypassed its configured password protection')
                        shown = [(name.text(), old.text(), new.text())
                                 for name, old, new in zip(auth.change_names, auth.previous_values,
                                                           auth.new_values, strict=True)]
                        if shown != wanted:
                            raise AssertionError('Preview authentication described an unrelated change')
                        if not self.preview_matches(uid, selector, enabled=previous):
                            raise AssertionError('The preview policy committed before password authentication')
                        self.authenticate_history_action()
                    elif auth is not None:
                        raise AssertionError('An unprotected preview save unexpectedly requested authentication')
                if saved.count() != (0 if self.expected_value == 'cancel' else 1) or popup.isVisible():
                    raise AssertionError('The preview settings form did not save/cancel exactly once and close')
                self.wait('message-preview policy saved on Source and Receiver',
                          lambda: self.preview_matches(uid, selector, enabled=expected), confirmed)

            self.later(submit)

        self.wait('preview recipient selected on both endpoints',
                  lambda: tx.selected_address == selector and rx._conversation_state.active_uid == uid.raw_bytes.hex(),
                  inspect_settings)

    def create_preview_group(self) -> None:
        """Select the owning profile before creating a fresh preview-test group through its real form."""
        tx  = self.window.transmitter._conversation_page
        rx  = self.window.receiver._conversation_page
        own = self.preview_profile().public_bytes_raw.hex()
        self.click_profile(own)
        self.wait('preview group owner selected on Source and Receiver',
                  lambda: any(profile.active and profile.profile_pub_key == own for profile in tx.backend.list_profiles())
                  and any(profile.active and profile.profile_pub_key == own for profile in rx._backend.list_profiles()),
                  self.open_preview_group_form)

    def open_preview_group_form(self) -> None:
        """Create a group with the requested peer and require its exact owning profile on Receiver."""
        tx  = self.window.transmitter._conversation_page
        own = self.preview_profile()
        QTest.mouseClick(tx.add_menu_button, Qt.MouseButton.LeftButton)
        menu: O[AddContactProfileOrGroupMenu] = tx._add_menu
        if menu is None or not menu.isVisible():
            raise AssertionError('The Add menu did not open for the new preview-default group')
        QTest.mouseClick(menu.create_group_button, Qt.MouseButton.LeftButton)

        def fill_form() -> None:
            """Name the group and select its member after the menu animation opens the form."""
            form: GroupFormDialog = tx.active_group_dialog
            QTest.keyClicks(form._name, self.expected_text)
            peer_side = self.expected_target or (User.Bob if self.side == User.Alice else User.Alice)
            peer      = self.required_record(peer_side, 'address')['address']
            cards     = [card for card in form._member_cards if card._address == peer]
            if len(cards) != 1 or not cards[0].isEnabled():
                raise AssertionError('The original peer was unavailable in the new group form')
            QTest.mouseClick(cards[0], Qt.MouseButton.LeftButton)

            def submit() -> None:
                """Submit the animated member choice before waiting for the new group replica."""
                if not form.can_submit or not tx.conversation_pane.group_submit_button.isEnabled():
                    raise AssertionError('The preview-default group form was not ready to submit')
                QTest.mouseClick(tx.conversation_pane.group_submit_button, Qt.MouseButton.LeftButton)
                if tx.backend.settings.auth_create_join_group:
                    self.authenticate_history_action()
                self.wait('new group in Source and Receiver',
                          lambda: any(group.name == self.expected_text for group in tx.backend.list_groups(own))
                          and any(row.name == self.expected_text and row.kind == 'group'
                                  and row.profile_pub_key == own.public_bytes_raw.hex()
                                  for row in self.window.receiver._conversation_page._backend.list_conversations()),
                          self.finish_command)

            self.wait('preview-default group member selected', lambda: peer in form._selected_addresses, submit)

        self.wait('preview-default group creation form', lambda: tx.active_group_dialog is not None, fill_form)

    def observe_message_preview(self, *, duration: O[float] = None) -> None:
        """Observe real message delivery and overlays in the chat selected through Source."""
        tx    = self.window.transmitter._conversation_page
        shell = self.window.receiver
        rx    = shell._conversation_page
        own   = OnionPublicKeyProfile.from_onion_address(self.required_record(self.side, 'address')['address'])
        peer  = self.required_record(self.expected_target, 'address')['address']

        preview_text = self.expected_keep or self.expected_text

        contact_uid = WindowUID.for_profile_contact(own, OnionPublicKeyContact.from_onion_address(peer))
        group_id    = self.required_record(User.Alice, 'group')['id']
        group_uid   = WindowUID.for_profile_group(own, GroupID.from_string(group_id))
        if self.expected_setting == 'contact':
            uid                 = contact_uid
            selector            = peer
            background          = group_uid
            background_selector = GROUP_SELECTOR_PREFIX + group_id
        elif self.expected_setting == 'group':
            uid                 = group_uid
            selector            = GROUP_SELECTOR_PREFIX + group_id
            background          = contact_uid
            background_selector = peer
        else:
            raise AssertionError('A preview probe requires a direct contact or Friends')
        if self.expected_value not in ('active', 'inactive') or self.expected_direction is None:
            raise AssertionError('A preview probe requires an explicit active chat and message direction')
        active_uid      = uid if self.expected_value == 'active' else background
        active_selector = selector if self.expected_value == 'active' else background_selector

        outgoing = self.expected_direction == MsgDir.Outgoing

        starting_uid      = uid if outgoing else active_uid
        starting_selector = selector if outgoing else active_selector
        self.click_profile(own.public_bytes_raw.hex())
        self._click_settings_recipient(starting_selector)

        def arm_observer() -> None:
            """Start observing the selected Receiver chat before permitting the peer to send."""
            source, receiver = self.preview_rows(uid, selector)
            if source.show_message_preview != self.expected_enabled or receiver.show_message_preview != self.expected_enabled:
                raise AssertionError('Preview delivery started with the wrong saved policy')
            if shell._whois_notification is not None:
                raise AssertionError('A previous notification was still present before the preview probe')
            if any(message.content == self.expected_text
                   for messages in rx._conversation_state.live_messages_by_uid.values() for message in messages):
                raise AssertionError('The preview probe text must be unique before sending')
            requested    = QSignalSpy(rx.message_preview_requested)
            delivered_at = 0.0

            def delivered() -> bool:
                """Wait for the real message event, even when no preview should appear."""
                nonlocal delivered_at
                messages: list[MessageDisplay] = rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])
                if not any(message.content == self.expected_text for message in messages):
                    return False
                delivered_at = time.monotonic()
                return True

            def verify() -> None:
                """Require exact message identity/direction, preview emissions, and visible author/content."""
                messages: list[MessageDisplay] = rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])

                matches = [message for message in messages if message.content == self.expected_text]
                if (len(matches) != 1 or matches[0].system or matches[0].event
                        or matches[0].is_from_user != (self.expected_direction == MsgDir.Outgoing)):
                    raise AssertionError('The preview probe did not arrive exactly once with its expected direction')
                if any(message.content == self.expected_text for other_uid, history
                       in rx._conversation_state.live_messages_by_uid.items() if other_uid != uid.raw_bytes.hex()
                       for message in history):
                    raise AssertionError('The preview probe crossed conversation identities')
                if rx._conversation_state.active_uid != active_uid.raw_bytes.hex() or tx.selected_address != active_selector:
                    raise AssertionError('Message delivery changed the selected chat or Source recipient')
                if requested.count() != self.expected_count:
                    raise AssertionError(f'Expected {self.expected_count} preview requests, got {requested.count()}')
                popup: O[WhoisNotification] = shell._whois_notification
                if self.expected_count:
                    nick   = rx._backend.contact_list.get_contact_by_window_uid(contact_uid).nick.value
                    author = nick
                    if self.expected_setting == 'group':
                        group  = rx._backend.group_list.get_group_by_window_uid(group_uid)
                        author = f'{group.group_name.value}/{nick}'
                    if matches[0].sender != nick:
                        raise AssertionError('The incoming preview probe has the wrong sender account')
                    if requested.at(0) != [f'{author}\n{preview_text}']:
                        raise AssertionError('The preview signal contains the wrong author or message content')
                    if popup is None or not popup.isVisible():
                        raise AssertionError('The incoming preview did not produce a visible overlay')
                    labels = [label for label in popup.findChildren(QLabel) if label is not popup._countdown]
                    if ([label.text() for label in labels] != [author, preview_text]
                            or any(label.textFormat() != Qt.TextFormat.PlainText for label in labels)):
                        raise AssertionError('The preview overlay displayed the wrong author/content or parsed markup')
                    if duration is not None:
                        self.wait_for_preview_expiry(popup, delivered_at, duration)
                        return
                    if self.expected_method == 'lock':
                        self.lock_receiver_over_preview(popup)
                    else:
                        QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
                    if shell._whois_notification is not None:
                        raise AssertionError('Dismissing the preview left a stale notification')
                elif popup is not None:
                    raise AssertionError('A suppressed message preview still created an overlay')
                self.finish_command()

            def watch_delivery() -> None:
                """Resume normal Receiver refreshes before checking real message events."""
                shell._conversation_refresh_timer.start()
                self.wait('preview probe delivered to its exact Receiver conversation', delivered,
                          lambda: self.later(verify))

            publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id})
            if outgoing:
                if not tx.send_button.isEnabled() or tx.message_input.toPlainText():
                    raise AssertionError('The preview probe composer was unavailable or held another draft')
                # Keep the real outgoing event queued until a subsequent authenticated chat selection is displayed.
                if self.expected_value == 'inactive':
                    shell._conversation_refresh_timer.stop()
                QApplication.clipboard().setText(self.expected_text)
                QTest.keyClick(tx.message_input, Qt.Key.Key_V, Qt.KeyboardModifier.ControlModifier)
                if tx.message_input.toPlainText() != self.expected_text:
                    raise AssertionError('Pasting changed the exact preview probe text')
                QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
                if tx.message_input.toPlainText() or tx.status_text != 'Message queued':
                    raise AssertionError('The preview probe was not queued through the composer')
                if self.expected_value == 'inactive':
                    self._click_settings_recipient(active_selector)

                    def follow_background_selection() -> bool:
                        """Apply the real Source selection before letting the queued outgoing event render."""
                        selected = rx._backend.drain_latest_window_selection()
                        if selected is None:
                            return False
                        if selected != active_uid.raw_bytes:
                            raise AssertionError('Source selected the wrong background conversation after sending')
                        rx.set_active_window(selected)
                        return bool(rx._conversation_state.active_uid == active_uid.raw_bytes.hex())

                    self.wait('authenticated background selection before outgoing copy',
                              follow_background_selection, watch_delivery)
                    return
            self.wait('preview probe delivered to its exact Receiver conversation', delivered,
                      lambda: self.later(verify))

        self.wait('preview probe recipient selected on both endpoints',
                  lambda: tx.selected_address == starting_selector
                  and rx._conversation_state.active_uid == starting_uid.raw_bytes.hex(),
                  arm_observer)

    def wait_for_preview_expiry(self,
                                popup        : WhoisNotification,
                                delivered_at : float,
                                duration     : float,
                                ) -> None:
        """Measure the banner's actual dismissal without clicking it or advancing its timer."""
        shell = self.window.receiver

        dismissed_at: list[float] = []
        popup.dismissed.connect(lambda: dismissed_at.append(time.monotonic()))
        destroyed = QSignalSpy(popup.destroyed)
        QApplication.sendEvent(popup, QEvent(QEvent.Type.Leave))

        def expired() -> bool:
            """Allow for the Receiver polling interval and scheduling delays in headless Qt."""
            if not dismissed_at:
                if time.monotonic() - delivered_at > duration + 0.75:
                    raise AssertionError(f'The message preview stayed open beyond its {duration:g}-second duration')
                return False
            elapsed = dismissed_at[0] - delivered_at
            if len(dismissed_at) != 1 or not duration - 0.2 <= elapsed <= duration + 0.75:
                raise AssertionError(f'The message preview closed after {elapsed:.2f}s, expected {duration:g}s')
            return shell._whois_notification is None and destroyed.count() == 1

        self.wait('message preview expires and is removed after the saved duration', expired, self.finish_command)

    def lock_receiver_over_preview(self, popup: WhoisNotification) -> None:
        """Lock through Receiver's visible button while its incoming preview is still displayed."""
        shell     = self.window.receiver
        dismissed = QSignalSpy(popup.dismissed)
        QTest.mouseClick(shell._conversation_page._header_bar.lock_button, Qt.MouseButton.LeftButton)
        if (shell._locked_widget is not shell._conversation_page
                or shell._stack.currentWidget() is not shell._login_page or shell._conversation_page.isVisible()
                or dismissed.count() != 1 or shell._whois_notification is not None
                or any(notification.isVisible() for notification in shell.findChildren(WhoisNotification))):
            raise AssertionError('Receiver locking did not dismiss its live preview before displaying login')
        source = self.window.transmitter
        if source._stack.currentWidget() is not source._conversation_page:
            raise AssertionError('Receiver-only locking unexpectedly locked Source')

    def receive_locked_preview(self) -> None:
        """Prove real delivery stays private while locked, then authenticate and display the queued message."""
        shell = self.window.receiver
        rx    = shell._conversation_page
        tx    = self.window.transmitter._conversation_page
        own   = self.preview_profile()
        peer  = OnionPublicKeyContact.from_onion_address(self.required_record(self.expected_target, 'address')['address'])

        contact_uid = WindowUID.for_profile_contact(own, peer)
        group_id    = self.required_record(User.Alice, 'group')['id']
        group_uid   = WindowUID.for_profile_group(own, GroupID.from_string(group_id))
        if self.expected_setting == 'contact':
            uid      = contact_uid
            active   = group_uid
            selector = GROUP_SELECTOR_PREFIX + group_id
        elif self.expected_setting == 'group':
            uid      = group_uid
            active   = contact_uid
            selector = peer.onion_address
        else:
            raise AssertionError('A locked preview requires a direct contact or Friends')
        requested = QSignalSpy(rx.message_preview_requested)
        refreshes = QSignalSpy(shell._conversation_refresh_timer.timeout)

        live_before = {key: tuple(messages) for key, messages in rx._conversation_state.live_messages_by_uid.items()}
        if any(message.content == self.expected_text
               for message in rx._backend.load_message_history(uid.raw_bytes.hex())):
            raise AssertionError('The locked-delivery marker was already present before sending')

        def locked_delivery() -> bool:
            """Observe multiple real refresh ticks and durable arrival without draining private GUI events."""
            if (shell._locked_widget is not rx or shell._stack.currentWidget() is not shell._login_page
                    or rx.isVisible() or requested.count() or shell._whois_notification is not None
                    or any(notification.isVisible() for notification in shell.findChildren(WhoisNotification))):
                raise AssertionError('Receiver exposed a preview or conversation while locked')
            if rx._conversation_state.active_uid != active.raw_bytes.hex() or tx.selected_address != selector:
                raise AssertionError('Locked Receiver changed its owning conversation or Source selection')
            if {key: tuple(messages) for key, messages in rx._conversation_state.live_messages_by_uid.items()} != live_before:
                raise AssertionError('Locked Receiver consumed private message events before authentication')
            for label in shell.findChildren(QLabel):
                if label.isVisible() and any(text and text in label.text()
                                             for text in (self.expected_text, self.expected_keep)):
                    raise AssertionError('A visible label exposed private message text on the lock screen')
            history: list[MessageDisplay] = rx._backend.load_message_history(uid.raw_bytes.hex())

            matches = [message for message in history if message.content == self.expected_text]
            if len(matches) > 1 or any(message.is_from_user or message.system or message.event for message in matches):
                raise AssertionError('The locked message had the wrong direction or duplicate stored copies')
            return len(matches) == 1 and refreshes.count() >= 2

        def verify_unlocked() -> None:
            """Require the authenticated backlog preview with exact author/content and unchanged selection."""
            messages: list[MessageDisplay] = rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])

            matches = [message for message in messages if message.content == self.expected_text]
            nick    = rx._backend.contact_list.get_contact_by_window_uid(contact_uid).nick.value
            author  = nick
            if self.expected_setting == 'group':
                group  = rx._backend.group_list.get_group_by_window_uid(group_uid)
                author = f'{group.group_name.value}/{nick}'

            popup: O[WhoisNotification] = shell._whois_notification
            if (len(matches) != 1 or matches[0].is_from_user or matches[0].sender != nick
                    or rx._conversation_state.active_uid != active.raw_bytes.hex() or tx.selected_address != selector
                    or requested.count() != 1 or requested.at(0) != [f'{author}\n{self.expected_text}']
                    or popup is None or not popup.isVisible()):
                raise AssertionError('Successful unlock did not restore the exact queued incoming preview')
            labels = [label for label in popup.findChildren(QLabel) if label is not popup._countdown]
            if [label.text() for label in labels] != [author, self.expected_text]:
                raise AssertionError('The unlocked overlay displayed the wrong incoming author/content')
            QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
            if shell._whois_notification is not None:
                raise AssertionError('The unlocked preview did not dismiss before the next message')
            self.finish_command()

        def unlock_correctly() -> None:
            """Keep private delivery hidden after a failed password, then authenticate through the real login form."""
            if not locked_delivery():
                raise AssertionError('A rejected unlock changed the locked message or refresh state')
            self.submit_login('receiver', self.password_old)
            self.wait('authenticated backlog after Receiver unlock',
                      lambda: shell._locked_widget is None and shell._stack.currentWidget() is rx
                      and any(message.content == self.expected_text
                              for message in rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])),
                      verify_unlocked)

        def reject_wrong_password() -> None:
            """Reject an incorrect password after confirming that the locked message truly arrived."""
            self.submit_login('receiver', 'incorrect-preview-unlock-password')
            self.wait('incorrect Receiver password rejected without a preview',
                      lambda: 'Invalid master password' in shell._login_page._status.text(), unlock_correctly)

        # Arm only after checking privacy, so the peer cannot send before the lock is confirmed.
        locked_delivery()
        publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id})
        self.wait('real message stored while Receiver stays locked', locked_delivery, reject_wrong_password)

    def check_overlay_layout(
            self,
            popup  : WhoisNotification,
            labels : list[str],
            ) -> None:
        """Require one correctly owned, anchored overlay with exact plain-text labels."""
        shell   = self.window.receiver
        visible = [notice for notice in shell.findChildren(WhoisNotification) if notice.isVisible()]
        content = [label for label in popup.findChildren(QLabel) if label is not popup._countdown]
        if (shell._whois_notification is not popup or visible != [popup] or popup.parentWidget() is not shell
                or [label.text() for label in content] != labels
                or any(label.textFormat() != Qt.TextFormat.PlainText for label in content)
                or popup.x() != max(0, shell.width() - popup.width() - WHOIS_NOTIFICATION_MARGIN)
                or popup.y() != WHOIS_NOTIFICATION_MARGIN):
            raise AssertionError('The notification had stale widgets, wrong author/content, or an incorrect anchor')

    def resize_preview_overlay(
            self,
            popup        : WhoisNotification,
            labels       : list[str],
            continuation : Callable[[], None],
            ) -> None:
        """Grow and shrink the real containing window, then hover over the unchanged overlay."""
        shell = self.window.receiver

        original_root = self.window.size()
        original_pane = shell.size()
        self.check_overlay_layout(popup, labels)
        # The headless screen can be smaller than the local-test window; deliver hover through Qt's widget boundary.
        point = QPointF(popup.rect().center())
        QApplication.sendEvent(popup, QEnterEvent(point, point, point))
        self.window.resize(original_root.width() + 180, original_root.height() + 120)

        def grown() -> None:
            """Check the enlarged anchor before restoring the original window dimensions."""
            self.check_overlay_layout(popup, labels)
            self.window.resize(original_root)

            def restored() -> None:
                """Keep the restored overlay visible for the next real replacement event."""
                self.check_overlay_layout(popup, labels)
                QApplication.sendEvent(popup, QEnterEvent(point, point, point))
                self.wait('notification hovered after resizing', lambda: popup._hovered, continuation)

            self.wait('Receiver shrank after notification resize', lambda: shell.size() == original_pane, restored)

        def grew() -> bool:
            """Require the same overlay while the containing layout grows."""
            if shell._whois_notification is not popup:
                raise AssertionError('The overlay disappeared before its resize could be checked')
            return bool(shell.width() > original_pane.width() and shell.height() > original_pane.height())

        self.wait('Receiver grew with its containing window', grew, grown)

    def observe_preview_overlays(self) -> None:
        """Replace real direct/group previews and a Relay WHOIS result while checking overlay lifetimes."""
        shell = self.window.receiver
        rx    = shell._conversation_page
        tx    = self.window.transmitter._conversation_page
        own   = self.preview_profile()
        peer  = OnionPublicKeyContact.from_onion_address(self.required_record(self.expected_target, 'address')['address'])

        contact_uid  = WindowUID.for_profile_contact(own, peer)
        group_id     = self.required_record(User.Alice, 'group')['id']
        group_uid    = WindowUID.for_profile_group(own, GroupID.from_string(group_id))

        contact      = rx._backend.contact_list.get_contact_by_window_uid(contact_uid)
        group        = rx._backend.group_list.get_group_by_window_uid(group_uid)
        nick         = contact.nick.value
        group_author = f'{group.group_name.value}/{nick}'

        requested = QSignalSpy(rx.message_preview_requested)
        if not contact.show_message_preview or not group.show_message_preview or shell._whois_notification is not None:
            raise AssertionError('Overlay replacement requires enabled direct/group previews and no existing notice')
        was_maximized = self.window.isMaximized()
        self.window.showNormal()
        # Settle Relay's graph and both endpoint panes before capturing resize baselines.
        self.window.resize(1900, 1200)

        def delivered(uid: WindowUID, stage: str) -> bool:
            """Wait for a unique real message in its complete owning conversation."""
            return any(message.content == f'{self.expected_text} {stage}'
                       for message in rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), []))

        def require_preview(
                uid    : WindowUID,
                stage  : str,
                author : str,
                count  : int,
                ) -> WhoisNotification:
            """Check exact incoming message identity and its preview signal before inspecting the overlay."""
            text = f'{self.expected_text} {stage}'

            rows: list[MessageDisplay] = rx._conversation_state.live_messages_by_uid.get(uid.raw_bytes.hex(), [])

            matches = [message for message in rows if message.content == text]
            if (len(matches) != 1 or matches[0].is_from_user or matches[0].system or matches[0].event
                    or matches[0].sender != nick or requested.count() != count
                    or requested.at(count - 1) != [f'{author}\n{text}']):
                raise AssertionError('Overlay replacement received the wrong message, author, or preview request')
            if any(message.content == text for other_uid, messages in rx._conversation_state.live_messages_by_uid.items()
                   if other_uid != uid.raw_bytes.hex() for message in messages):
                raise AssertionError('An overlay replacement message crossed conversation identities')
            popup: O[WhoisNotification] = shell._whois_notification
            if popup is None:
                raise AssertionError('The incoming message did not create its replacement preview')
            self.check_overlay_layout(popup, [author, text])
            return popup

        def first_preview() -> None:
            """Keep the first direct preview visible while its newer group message travels over Tor."""
            popup = require_preview(contact_uid, 'first', nick, 1)

            def await_group() -> None:
                """Observe dismissal and deletion of the direct overlay during the next delivery."""
                dismissed = QSignalSpy(popup.dismissed)
                destroyed = QSignalSpy(popup.destroyed)
                publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id + ':replacement'})
                self.wait('newer group message replaces direct preview', lambda: delivered(group_uid, 'replacement'),
                          lambda: group_preview(dismissed, destroyed))

            self.resize_preview_overlay(popup, [nick, f'{self.expected_text} first'], await_group)

        def group_preview(dismissed: QSignalSpy, destroyed: QSignalSpy) -> None:
            """Retain only the newer group/member author beyond the retired direct overlay's lifetime."""
            popup = require_preview(group_uid, 'replacement', group_author, 2)
            if dismissed.count() != 1:
                raise AssertionError('Replacing the first preview did not dismiss it exactly once')

            def hold_group() -> None:
                """Let real countdown ticks run while hover keeps the replacement open."""
                ticks = QSignalSpy(popup._timer.timeout)

                def still_current() -> bool:
                    """Reject stale timer cleanup clearing the newer notification."""
                    self.check_overlay_layout(popup, [group_author, f'{self.expected_text} replacement'])
                    return ticks.count() >= 28 and destroyed.count() == 1

                self.wait('hovered replacement outlives the retired overlay', still_current,
                          lambda: request_whois(popup))

            self.resize_preview_overlay(popup, [group_author, f'{self.expected_text} replacement'], hold_group)

        def request_whois(previous: WhoisNotification) -> None:
            """Request a real contact or group lookup through Relay's visible Groups tab."""
            relay    = self.window.relay
            page     = relay._groups_page
            tabs     = relay._tabs
            profiles = relay._profile_tabs

            profile_index = profiles.profile_index(own.onion_address)
            if profile_index < 0:
                raise AssertionError('Relay did not offer the preview group owner')
            QTest.mouseClick(profiles, Qt.MouseButton.LeftButton, pos=profiles.tabRect(profile_index).center())
            index = tabs.indexOf(page)
            QTest.mouseClick(tabs.tabBar(), Qt.MouseButton.LeftButton, pos=tabs.tabBar().tabRect(index).center())
            rows = [page._group_list.item(row) for row in range(page._group_list.count())
                    if page._group_list.item(row).data(Qt.ItemDataRole.UserRole) == (own.onion_address, group_id)]
            if len(rows) != 1:
                raise AssertionError('Relay did not show the exact profile-owned group for WHOIS')
            QTest.mouseClick(page._group_list.viewport(), Qt.MouseButton.LeftButton,
                             pos=page._group_list.visualItemRect(rows[0]).center())
            if not page._group_id_whois_button.isVisible() or not page._group_id_whois_button.isEnabled():
                raise AssertionError('The real Relay group WHOIS control was unavailable')

            def lookup() -> None:
                """Observe the chosen Relay lookup replacing the existing preview exactly once."""
                dismissed = QSignalSpy(previous.dismissed)
                destroyed = QSignalSpy(previous.destroyed)
                if self.expected_method == 'member':
                    lookups = QSignalSpy(page.whois_requested)
                    point   = page._graph._whois_button_rect(peer.onion_address).center().toPoint()
                    QTest.mouseClick(page._graph, Qt.MouseButton.LeftButton, pos=point)
                    expected = [peer.onion_address]
                else:
                    lookups = QSignalSpy(page.group_id_whois_requested)
                    QTest.mouseClick(page._group_id_whois_button, Qt.MouseButton.LeftButton)
                    expected = [group_id, own.onion_address]
                if lookups.count() != 1 or lookups.at(0) != expected:
                    raise AssertionError('Relay WHOIS requested a different identity or owning profile')
                self.wait('real WHOIS result replaces the group preview',
                          lambda: shell._whois_notification is not None and shell._whois_notification is not previous,
                          lambda: whois_result(dismissed, destroyed))

            if self.expected_method == 'member':
                self.wait('known member WHOIS control painted',
                          lambda: peer.onion_address in page._graph._node_positions
                          and peer.onion_address in page._known_addresses, lookup)
            else:
                lookup()

        def whois_result(dismissed: QSignalSpy, destroyed: QSignalSpy) -> None:
            """Require a WHOIS-only label with no leftover message-preview author."""
            popup: WhoisNotification = shell._whois_notification
            if self.expected_method == 'member':
                text = f'Addr: {peer.onion_address[:FieldLength.ONION_ADDRESS_TRUNC]}\nNick: {nick}'
            else:
                text = f'Group ID: {group_id}\nGroup name: {group.group_name.value}'
            self.check_overlay_layout(popup, [text])
            if dismissed.count() != 1 or requested.count() != 2:
                raise AssertionError('WHOIS did not replace its preview exactly once without a message-preview request')

            def await_direct() -> None:
                """Observe deletion of WHOIS when a new direct message restores its author label."""
                if destroyed.count() != 1:
                    raise AssertionError('The replaced group preview widget was not deleted')
                closed  = QSignalSpy(popup.dismissed)
                deleted = QSignalSpy(popup.destroyed)
                publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id + ':after_whois'})
                self.wait('direct preview replaces and deletes WHOIS result',
                          lambda: delivered(contact_uid, 'after_whois') and closed.count() == 1 and deleted.count() == 1,
                          lambda: click_direct(closed, deleted))

            self.resize_preview_overlay(popup, [text],
                                        lambda: self.wait('replaced group preview widget deleted',
                                                          lambda: destroyed.count() == 1, await_direct))

        def click_direct(dismissed: QSignalSpy, destroyed: QSignalSpy) -> None:
            """Dismiss the restored direct preview by mouse before accepting another notification."""
            popup = require_preview(contact_uid, 'after_whois', nick, 3)
            if dismissed.count() != 1 or destroyed.count() != 1:
                raise AssertionError('The new direct preview retained its old WHOIS widget')

            def click() -> None:
                """Require the clicked overlay to be dismissed and deleted exactly once."""
                closed  = QSignalSpy(popup.dismissed)
                deleted = QSignalSpy(popup.destroyed)
                QTest.mouseClick(popup, Qt.MouseButton.LeftButton)
                self.wait('clicked notification deleted',
                          lambda: shell._whois_notification is None and closed.count() == 1 and deleted.count() == 1,
                          await_expiring_preview)

            self.resize_preview_overlay(popup, [nick, f'{self.expected_text} after_whois'], click)

        def await_expiring_preview() -> None:
            """Request a fresh group message after click dismissal cleared the notification handle."""
            if any(notice.isVisible() for notice in shell.findChildren(WhoisNotification)):
                raise AssertionError('Click dismissal left a visible stale notification')
            publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id + ':expiry'})
            self.wait('fresh group preview after click dismissal', lambda: delivered(group_uid, 'expiry'), expire_preview)

        def expire_preview() -> None:
            """Leave the fresh overlay and require its real timer to clear and delete it."""
            popup = require_preview(group_uid, 'expiry', group_author, 4)

            def leave() -> None:
                """Let the natural countdown expire after moving the pointer outside the overlay."""
                dismissed = QSignalSpy(popup.dismissed)
                destroyed = QSignalSpy(popup.destroyed)
                QApplication.sendEvent(popup, QEvent(QEvent.Type.Leave))
                if popup._hovered:
                    raise AssertionError('Leaving the overlay did not resume its countdown')

                def finished() -> None:
                    """Retain the original conversation and no stale widgets after natural expiry."""
                    if (any(notice.isVisible() for notice in shell.findChildren(WhoisNotification))
                            or requested.count() != 4 or rx._conversation_state.active_uid != SYSTEM_LOG_UID
                            or not tx.is_system_log_address(tx.selected_address)):
                        raise AssertionError('Notification expiry left stale content or changed conversation selection')
                    if was_maximized:
                        self.window.showMaximized()
                    self.finish_command()

                self.wait('notification naturally expired and deleted',
                          lambda: shell._whois_notification is None and dismissed.count() == 1 and destroyed.count() == 1,
                          finished)

            self.resize_preview_overlay(popup, [group_author, f'{self.expected_text} expiry'], leave)

        QTest.mouseClick(tx.system_log_button, Qt.MouseButton.LeftButton)

        def ready() -> None:
            """Permit the first peer message only after both views show System Log."""
            publish(self.file(self.side, 'preview_armed'), {'id': self.pending_id + ':first'})
            self.wait('first incoming direct overlay', lambda: delivered(contact_uid, 'first'), first_preview)

        self.wait('System Log selected before overlay replacements',
                  lambda: tx.is_system_log_address(tx.selected_address) and rx._conversation_state.active_uid == SYSTEM_LOG_UID
                  and shell.width() >= 600 and shell.height() >= 400,
                  ready)
