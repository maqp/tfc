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

from datetime import datetime
from functools import partial
from typing import Callable, cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, QTimer
from PySide6.QtWidgets import QWidget

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.key_exchanges.key_trust_level import TrustLevel
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import FieldLength, KexMethod
from src.gui.common.theme.colors import AUTHENTICATION_BACKGROUND, TEXT_CAUTION
from src.gui.transmitter.contact_management.contact_key_verification.key_verification_popovers import KeyVerificationPopover
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_import import (
    ContactPSKImportPopover,
    PSKImportCleanupWarningPopover,
)
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_FINGERPRINTS_PAGE
from src.gui.transmitter.settings.settings_models import SettingChangePreview

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


KEY_VERIFICATION_MINOR_OVERFLOW = 16
KEY_VERIFICATION_PAGE_MARGIN    = 8
BACKEND_OPERATION_ERRORS        = (OSError, RuntimeError, SoftError, ValidationError, ValueError)


def key_verification_popover_height(preferred_height : int,
                                    anchor_y         : int,
                                    panel_bottom     : int,
                                    page_bottom      : int,
                                    ) -> int:
    """Allow minor panel overflow when the full popover still fits the page."""
    panel_height = max(1, panel_bottom - anchor_y)
    overflow     = preferred_height - panel_height

    if 0 < overflow <= KEY_VERIFICATION_MINOR_OVERFLOW:
        page_height = max(1, page_bottom - anchor_y - KEY_VERIFICATION_PAGE_MARGIN)
        if preferred_height <= page_height:
            return preferred_height

    return min(preferred_height, panel_height)


def _as_transmitter_window(mixin: 'KeyVerificationMixin') -> 'TransmitterMainWindow':
    """Narrow the key-verification mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class KeyVerificationMixin:
    """Key verification and Receiver contact-PSK import workflows."""

    def __init__(self) -> None:
        """Initialize verification and Contact PSK import state owned by this mixin."""
        super().__init__()
        self._key_verification_popover            : O[KeyVerificationPopover]         = None
        self._contact_psk_import_popover          : O[ContactPSKImportPopover]        = None
        self._contact_psk_import_anchor           : O[QWidget]                        = None
        self._psk_import_cleanup_warning_popover  : O[PSKImportCleanupWarningPopover] = None
        self._psk_import_cleanup_warning_on_close : O[Callable[[], None]]             = None

    def open_key_verification(self) -> None:
        """Open fingerprint verification for the selected contact.

        Fingerprints are verified over an authenticated out-of-band channel to
        detect MITM attacks against TFC's key exchange.

        MITM or man-in-the-middle attack is an attack against an inherent
        problem in cryptography:

        Cryptography is math, nothing more. During key exchange public keys
        are just very large numbers. There is no way to tell by looking if a
        number (received from an untrusted network / Networked Computer) is
        the same number the contact generated.

        Public key fingerprints are values designed to be compared by humans
        either visually or audibly (or sometimes by using semi-automatic
        means such as QR-codes). By comparing the fingerprint over an
        authenticated channel it's possible to verify that the correct key
        was received from the network.
        """
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if self._key_verification_popover is not None:
            self._key_verification_popover.request_reject()
            return

        selected_address = window.selected_address
        if (selected_address is None
                or window.is_special_window_address(selected_address)
                or window.is_group_selector(selected_address)):
            return

        contact = window.contacts_by_address[selected_address]
        if not contact.uses_psk and not contact.fingerprints_visible:
            window.set_status('No fingerprints for this contact')
            return
        if contact.uses_psk and not contact.psk_available:
            if window.traffic_masking_enabled():
                window.set_status('Contact PSK import is disabled during Traffic Masking.')
                return
            self.start_contact_psk_import_from_header()
            return

        popover = KeyVerificationPopover(window,
                                         contact,
                                         str(backend.onion_address),
                                         window.accent_color)
        self._key_verification_popover = popover
        popover.set_traffic_masking_restricted(window.traffic_masking_enabled())

        popover.export_requested    .connect(self._export_contact_fingerprints)
        popover.psk_import_requested.connect(partial(self._start_contact_psk_import_from_key_verification, popover))
        popover.help_requested      .connect(window.open_transmitter_help)
        popover.save_requested      .connect(partial(self._request_key_verification_save, contact,         popover))
        popover.finished            .connect(partial(self._clear_key_verification_popover,                 popover))

        self.position_key_verification_popover()
        QTimer.singleShot(0, _as_transmitter_window(self), partial(self._position_key_verification_if_open, popover))

    def _position_key_verification_if_open(self, popover: KeyVerificationPopover) -> None:
        """Reposition a verification popover only while it remains active."""
        if self._key_verification_popover is popover:
            self.position_key_verification_popover()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def position_key_verification_popover(self) -> None:
        """Size the key verification popover to the transcript bubble below the trust button."""
        if self._key_verification_popover is None:
            return

        window              = _as_transmitter_window(self)
        popover             = self._key_verification_popover
        verification_button = window.verification_button
        chat_panel          = window.chat_panel
        message_view        = window.message_view

        button_tip = window.mapFromGlobal(verification_button.mapToGlobal(
            QPoint(verification_button.width() // 2, verification_button.height())))
        chat_panel_top_left = window.mapFromGlobal(chat_panel.mapToGlobal(QPoint(0, 0)))
        bottom              = chat_panel_top_left.y() + chat_panel.height()

        if popover.compact_psk_trust_level:
            panel_margin = 14
            panel_left   = chat_panel_top_left.x() + panel_margin
            panel_top    = chat_panel_top_left.y() + panel_margin
            panel_right  = chat_panel_top_left.x() + chat_panel.width() - panel_margin
            panel_bottom = bottom - panel_margin

            width            = min(popover.PSK_TRUST_POPOVER_WIDTH, max(1, panel_right - panel_left))
            preferred_height = popover.preferred_height()

            x = button_tip.x() - (width // 2)
            y = button_tip.y()

            x = max(panel_left, min(x, panel_right - width))
            y = max(panel_top, min(y, panel_bottom - preferred_height))

            height = min(preferred_height, max(1, panel_bottom - y))

            popover.setGeometry(x, y, width, height)
            popover.set_arrow_tip_x(button_tip.x() - x)
            popover.show()
            popover.raise_()
            return

        transcript_top_left = window.mapFromGlobal(message_view.mapToGlobal(QPoint(0, 0)))
        x = transcript_top_left.x()
        y = button_tip.y()
        width = message_view.width()
        height = key_verification_popover_height(popover.preferred_height(),
                                                 y,
                                                 bottom,
                                                 window.height())

        popover.setGeometry(x, y, width, height)
        popover.set_arrow_tip_x(button_tip.x() - x)
        popover.show()
        popover.raise_()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def close_key_verification_popover(self) -> None:
        """Close the key verification popover if it is open."""
        if self._key_verification_popover is not None:
            self._key_verification_popover.request_reject()

    def close_key_header_popovers(self) -> None:
        """Close every popover that can be anchored to the header key action."""
        self.close_key_verification_popover()
        self._close_contact_psk_import_popover()
        self._close_psk_import_cleanup_warning_popover()

    def set_key_verification_accent(self, accent_color: str) -> None:
        """Apply an updated accent to the active verification popover."""
        if self._key_verification_popover is not None:
            self._key_verification_popover.set_accent_color(accent_color)

    def _clear_key_verification_popover(self,
                                        popover : KeyVerificationPopover,
                                        _result : int = 0,
                                        ) -> None:
        """Release the key verification popover reference once it closes."""
        if self._key_verification_popover is popover:
            self._close_contact_psk_import_popover()
            self._close_psk_import_cleanup_warning_popover()
            _as_transmitter_window(self).close_transmitter_help_page(TRANSMITTER_HELP_FINGERPRINTS_PAGE)
            self._key_verification_popover = None

    def position_psk_import_cleanup_warning_popover(self) -> None:
        """Place the post-import warning popover inside the conversation card."""
        if self._psk_import_cleanup_warning_popover is None:
            return

        window = _as_transmitter_window(self)
        anchor = window.verification_button
        if not anchor.isVisible():
            self._close_psk_import_cleanup_warning_popover()
            return

        popover             = self._psk_import_cleanup_warning_popover
        chat_panel          = window.chat_panel
        chat_panel_top_left = window.mapFromGlobal(chat_panel.mapToGlobal(QPoint(0, 0)))

        panel_margin = 14
        panel_left   = chat_panel_top_left.x() + panel_margin
        panel_top    = chat_panel_top_left.y() + panel_margin
        panel_right  = chat_panel_top_left.x() + chat_panel.width() - panel_margin
        panel_bottom = chat_panel_top_left.y() + chat_panel.height() - panel_margin

        width = min(popover.POPOVER_WIDTH, max(1, panel_right - panel_left))
        popover.setFixedWidth(width)
        popover.adjustSize()
        overlay_height = popover.height()
        anchor_tip     = self._contact_psk_import_anchor_tip(anchor)

        x = anchor_tip.x() - (width // 2)
        y = anchor_tip.y()

        x = max(panel_left, min(x, panel_right - width))
        y = max(panel_top, min(y, panel_bottom - overlay_height))

        popover.setGeometry(x, y, width, overlay_height)
        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.show()
        popover.raise_()

    def position_contact_psk_import_popover(self) -> None:
        """Place the Contact PSK import popover inside the conversation card."""
        if self._contact_psk_import_popover is None or self._contact_psk_import_anchor is None:
            return

        anchor = self._contact_psk_import_anchor
        if not anchor.isVisible():
            self._close_contact_psk_import_popover()
            return

        popover = self._contact_psk_import_popover
        popover.adjustSize()

        overlay_width  = popover.width()
        overlay_height = popover.height()
        anchor_tip     = self._contact_psk_import_anchor_tip(anchor)

        window              = _as_transmitter_window(self)
        chat_panel          = window.chat_panel
        chat_panel_top_left = window.mapFromGlobal(chat_panel.mapToGlobal(QPoint(0, 0)))

        panel_margin = 14
        panel_left   = chat_panel_top_left.x() + panel_margin
        panel_top    = chat_panel_top_left.y() + panel_margin
        panel_right  = chat_panel_top_left.x() + chat_panel.width() - panel_margin
        panel_bottom = chat_panel_top_left.y() + chat_panel.height() - panel_margin

        x = anchor_tip.x() - (overlay_width // 2)
        y = anchor_tip.y()

        x = max(panel_left, min(x, panel_right - overlay_width))
        y = max(panel_top, min(y, panel_bottom - overlay_height))

        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.move(x, y)
        popover.show()
        popover.raise_()

    def _contact_psk_import_anchor_tip(self, anchor: QWidget) -> QPoint:
        """Return the bottom-center point of the Contact PSK import start button."""
        window = _as_transmitter_window(self)
        return QPoint(window.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height()))))

    def _open_psk_import_cleanup_warning(self, on_close: Callable[[], None]) -> None:
        """Open the post-import cleanup warning before continuing to trust selection."""
        self._close_psk_import_cleanup_warning_popover()

        warning = PSKImportCleanupWarningPopover(_as_transmitter_window(self))
        self._psk_import_cleanup_warning_popover = warning
        self._psk_import_cleanup_warning_on_close = on_close
        warning.finished.connect(partial(self._finish_psk_import_cleanup_warning, warning))
        self.position_psk_import_cleanup_warning_popover()
        QTimer.singleShot(0, _as_transmitter_window(self), self.position_psk_import_cleanup_warning_popover)

    def _close_psk_import_cleanup_warning_popover(self) -> None:
        """Close the post-import cleanup warning without running its continuation."""
        self._psk_import_cleanup_warning_on_close = None
        if self._psk_import_cleanup_warning_popover is not None:
            self._psk_import_cleanup_warning_popover.close()

    def _finish_psk_import_cleanup_warning(self,
                                           popover : PSKImportCleanupWarningPopover,
                                           _result : int = 0,
                                           ) -> None:
        """Release the cleanup warning and continue to trust selection when appropriate."""
        if self._psk_import_cleanup_warning_popover is not popover:
            return

        on_close = self._psk_import_cleanup_warning_on_close

        self._psk_import_cleanup_warning_popover  = None
        self._psk_import_cleanup_warning_on_close = None
        if on_close is not None:
            QTimer.singleShot(0, _as_transmitter_window(self), on_close)

    def _close_contact_psk_import_popover(self) -> None:
        """Close any open Contact PSK import popover."""
        if self._contact_psk_import_popover is not None:
            self._contact_psk_import_popover.close()

    def _clear_contact_psk_import_popover(self,
                                          popover : ContactPSKImportPopover,
                                          _result : int = 0,
                                          ) -> None:
        """Release the Contact PSK import popover reference once it closes."""
        _as_transmitter_window(self).dismiss_action_authentication_for_owner(popover)
        if self._contact_psk_import_popover is popover:
            self._close_psk_import_cleanup_warning_popover()
            self._contact_psk_import_popover = None
            self._contact_psk_import_anchor  = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _export_contact_fingerprints(self, address: str) -> None:
        """Export selected contact fingerprints to Relay Program."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            backend.export_contact_fingerprints_to_relay(address)
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
        else:
            window.set_status('Fingerprints exported to Relay')

    def _save_key_verification(self,
                               address : str,
                               dialog  : KeyVerificationPopover,
                               ) -> None:
        """Apply the accepted key trust level."""
        if self._key_verification_popover is not dialog:
            return

        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            updated_contact = backend.set_contact_trust_level(address, dialog.trust_level)
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
            return

        window.apply_contact_display(updated_contact)
        window.set_status(f'Key trust level set to {int(updated_contact.trust_level)}')
        dialog.accept()

    def _request_key_verification_save(self,
                                       contact : ContactDisplay,
                                       popover : KeyVerificationPopover,
                                       ) -> None:
        """Authenticate a changed contact trust level before saving it."""
        if self._key_verification_popover is not popover:
            return
        save = partial(self._save_key_verification, contact.address, popover)

        changed = popover.trust_level != contact.trust_level
        if self._trust_level_change_requires_authentication(changed):
            window = _as_transmitter_window(self)
            window.open_action_authentication(
                owner            = window,
                anchor           = popover.save_button,
                on_authenticated = save,
                arrow_edge       = 'bottom',
                arrow_alignment  = 'right',
                changes          = (SettingChangePreview(name     = 'Key verification level',
                                                         previous = str(int(contact.trust_level)),
                                                         new      = str(int(popover.trust_level)),),),
                background       = AUTHENTICATION_BACKGROUND,
                blocked_widget   = popover,
                on_rejected      = partial(window.set_status, 'Authentication canceled.'))
            return

        save()

    def _trust_level_change_requires_authentication(self, changed: bool) -> bool:
        """Return whether a changed trust level requires master-password authentication."""
        if not changed:
            return False

        backend = _as_transmitter_window(self).backend
        if backend is None:
            return True

        return bool(backend.settings.auth_contact_key_verification)

    def start_contact_psk_import_from_header(self) -> bool:
        """Queue Receiver-side PSK import from the conversation-header action."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if (selected_address is None
                or window.is_special_window_address(selected_address)
                or window.is_group_selector(selected_address)):
            window.set_status('No contact selected')
            return False

        contact = window.contacts_by_address[selected_address]
        if not contact.uses_psk:
            window.set_status(f'Error: The current key was exchanged with {KexMethod.MLKEM1024_X448}.')
            return False
        if contact.psk_available:
            self.open_key_verification()
            return False

        if (self._contact_psk_import_popover is not None
                and self._contact_psk_import_popover.address == contact.address
                and self._contact_psk_import_anchor is window.verification_button):
            self._close_contact_psk_import_popover()
            return False

        self.close_key_verification_popover()
        return self.start_contact_psk_import(contact.address, window.verification_button)

    def _start_contact_psk_import_from_key_verification(self,
                                                        popover : KeyVerificationPopover,
                                                        address : str,
                                                        ) -> None:
        """Queue Receiver-side PSK import and open the anchored import popover."""
        anchor = popover.psk_import_anchor_button()
        if anchor is not None:
            self.start_contact_psk_import(address, anchor)

    def start_contact_psk_import(self,
                                 address    : str,
                                 anchor     : QWidget,
                                 *,
                                 on_success : O[Callable[[], None]] = None,
                                 ) -> bool:
        """Authenticate PSK import; return True only when already queued.

        Notify on_success after successful queueing, including delayed password
        authentication. Leave caller input intact while authorization is pending.
        """
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return False

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key

        def start_import() -> None:
            """Start the captured import and notify its caller only after queueing."""
            import_queued = self._queue_contact_psk_import(profile_pub_key, address, anchor)
            if import_queued and on_success is not None:
                on_success()

        if backend.settings.auth_start_psk_import:
            window.open_action_authentication(owner            = window,
                                              anchor           = anchor,
                                              on_authenticated = start_import,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              description      = f'Start Receiver PSK import for U:{address[:FieldLength.ONION_ADDRESS_TRUNC]}.',
                                              on_rejected      = partial(window.set_status, 'PSK import canceled.'),)
            return False

        queued = self._queue_contact_psk_import(profile_pub_key, address, anchor)
        if queued and on_success is not None:
            on_success()
        return queued

    def _queue_contact_psk_import(self,
                                  profile_pub_key : 'OnionPublicKeyProfile',
                                  address         : str,
                                  anchor          : QWidget,
                                  ) -> bool:
        """Queue the authorized PSK import only within its original profile."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return False
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('PSK import canceled: the active profile changed.')
            return False

        try:
            backend.queue_receiver_psk_import(address)
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
            return False

        window.set_status('PSK import command sent to Receiver')
        self._open_contact_psk_import_popover(profile_pub_key, address, anchor, datetime.now())
        return True

    def _open_contact_psk_import_popover(self,
                                         profile_pub_key : 'OnionPublicKeyProfile',
                                         address         : str,
                                         anchor          : QWidget,
                                         sent_at         : datetime,
                                         ) -> None:
        """Open the Contact PSK import popover anchored to the Start button."""
        self._close_psk_import_cleanup_warning_popover()
        if self._contact_psk_import_popover is not None:
            self._contact_psk_import_popover.close()

        import_popover = ContactPSKImportPopover(_as_transmitter_window(self), address)

        self._contact_psk_import_popover = import_popover
        self._contact_psk_import_anchor  = anchor

        import_popover.set_sent_timestamp(sent_at)
        resend = partial(self._queue_contact_psk_import_resend, profile_pub_key, import_popover)
        import_popover.resend_requested         .connect(resend)
        import_popover.confirmation_code_entered.connect(partial(self._confirm_contact_psk_import_from_popover, import_popover))
        import_popover.trust_level_saved        .connect(partial(self._save_contact_psk_import_trust_level,     import_popover))
        import_popover.finished                 .connect(partial(self._clear_contact_psk_import_popover,        import_popover))

        QTimer.singleShot(0, _as_transmitter_window(self), self.position_contact_psk_import_popover)
        self.position_contact_psk_import_popover()
        QTimer.singleShot(0, _as_transmitter_window(self), partial(self._focus_contact_psk_import_popover, import_popover))

    def _queue_contact_psk_import_resend(self,
                                         profile_pub_key : 'OnionPublicKeyProfile',
                                         popover         : ContactPSKImportPopover,
                                         address         : str,
                                         ) -> None:
        """Resend the authorized import within its captured profile and popover."""
        if self._contact_psk_import_popover is not popover:
            return

        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            popover.set_status('Transmitter backend is not ready.', TEXT_CAUTION)
            return
        if backend.onion_service.profiles.active_profile_pub_key != profile_pub_key:
            window.set_status('PSK import canceled: the active profile changed.')
            return

        try:
            backend.queue_receiver_psk_import(address)
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
            popover.set_status(str(error), TEXT_CAUTION)
            return

        window.set_status('PSK import command sent to Receiver')
        popover.set_sent_timestamp(datetime.now())

    def _focus_contact_psk_import_popover(self, popover: ContactPSKImportPopover) -> None:
        """Focus the Contact PSK import code field if the popover is still open."""
        if self._contact_psk_import_popover is popover:
            popover.focus_confirmation_code()

    def _confirm_contact_psk_import_from_popover(self,
                                                 popover : ContactPSKImportPopover,
                                                 address : str,
                                                 code    : str,
                                                 ) -> None:
        """Confirm Receiver-side PSK import from the Contact PSK import popover."""
        if self._contact_psk_import_popover is not popover:
            return

        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            popover.set_status('Transmitter backend is not ready.', TEXT_CAUTION)
            return

        try:
            updated_contact = backend.complete_receiver_psk_import(address, code)
        except ValueError:
            updated_contact = None
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
            popover.set_status(str(error), TEXT_CAUTION)
            return

        if updated_contact is None:
            popover.set_status('Incorrect Receiver confirmation code.', TEXT_CAUTION)
            popover.focus_confirmation_code()
            return

        imported_contact = updated_contact
        window.apply_contact_display(imported_contact)
        if window.selected_address == address:
            window.render_message_history(address, preserve_scroll=True)
            window.update_conversation_state()

        window.set_status('Contact PSK Import OK')
        popover.set_success()
        popover.hide()
        self._contact_psk_import_anchor = None
        self._open_psk_import_cleanup_warning(
            partial(self._show_psk_trust_level_after_import_warning, popover, imported_contact))

    def _show_psk_trust_level_after_import_warning(self,
                                                   popover         : ContactPSKImportPopover,
                                                   updated_contact : ContactDisplay,
                                                   ) -> None:
        """Open the appropriate PSK trust-level popover after the cleanup warning."""
        if self._contact_psk_import_popover is not popover:
            return

        if self._key_verification_popover is not None:
            self._key_verification_popover.show_psk_trust_level(updated_contact)
            self.position_key_verification_popover()
            QTimer.singleShot(900, _as_transmitter_window(self), partial(self._finish_contact_psk_import_success, popover))
            return

        self._contact_psk_import_anchor = _as_transmitter_window(self).verification_button
        popover.show_psk_trust_level(updated_contact)
        self.position_contact_psk_import_popover()
        QTimer.singleShot(0, _as_transmitter_window(self), self.position_contact_psk_import_popover)

    def _save_contact_psk_import_trust_level(self,
                                             popover     : ContactPSKImportPopover,
                                             address     : str,
                                             trust_level : TrustLevel,
                                             ) -> None:
        """Authenticate the PSK trust level selected after import confirmation."""
        if self._contact_psk_import_popover is not popover:
            return

        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            popover.set_status('Transmitter backend is not ready.', TEXT_CAUTION)
            return

        contact        = window.contacts_by_address[address]
        previous_level = contact.trust_level
        save_button    = cast(QWidget, popover.trust_save_button)

        if (trust_level != previous_level
                and self._trust_level_change_requires_authentication(True)):
            window.open_action_authentication(
                owner            = window,
                anchor           = save_button,
                on_authenticated = partial(self._apply_contact_psk_import_trust_level, popover, address, trust_level),
                arrow_edge       = 'bottom',
                arrow_alignment  = 'right',
                changes          = (SettingChangePreview(name     = 'Key verification level',
                                                         previous = str(int(previous_level)),
                                                         new      = str(int(trust_level)),),),
                background       = AUTHENTICATION_BACKGROUND,
                blocked_widget   = popover,
                on_rejected      = partial(popover.set_status, 'Authentication canceled.', TEXT_CAUTION))
            return

        self._apply_contact_psk_import_trust_level(popover, address, trust_level)

    def _apply_contact_psk_import_trust_level(self,
                                              popover     : ContactPSKImportPopover,
                                              address     : str,
                                              trust_level : TrustLevel,
                                              ) -> None:
        """Persist a previously authorized PSK trust-level change."""
        if self._contact_psk_import_popover is not popover:
            return

        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return

        try:
            updated_contact = backend.set_contact_trust_level(address, trust_level)
        except BACKEND_OPERATION_ERRORS as error:
            window.set_status(str(error))
            popover.set_status(str(error), TEXT_CAUTION)
            return

        window.apply_contact_display(updated_contact)
        window.set_status(f'Key trust level set to {int(updated_contact.trust_level)}')
        popover.close()

    def _finish_contact_psk_import_success(self, popover: ContactPSKImportPopover) -> None:
        """Close the import popover after showing success."""
        if self._contact_psk_import_popover is popover:
            popover.close()
