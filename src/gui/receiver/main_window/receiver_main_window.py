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

from functools import partial
from typing import Optional as O

from PySide6.QtCore import QEvent, QObject, QPoint, Qt, Signal
from PySide6.QtGui import QContextMenuEvent, QIcon, QResizeEvent, QShowEvent
from PySide6.QtWidgets import QLabel, QMenu, QSplitter, QWidget

from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupProgress, RatchetCatchupRequest
from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.settings.secondary_identifier_visibility import ProfileAddressVisibility, SecondaryIdentifierVisibility
from src.gui.common.status_icons import StatusIconFactory
from src.gui.common.theme.colors import ACCENT
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_anchored_popover, show_top_left_anchored_popover
from src.gui.common.widgets.chrome import Page
from src.gui.common.widgets.dialogs import AboutPopover, ChangeMasterPasswordPopover, InfoDialog
from src.gui.common.widgets.gateway_info import gateway_security_notice
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.backend_and_state.display_models import MessageDisplay
from src.gui.receiver.common import CONTACT_OFFLINE_COLOR, CONTACT_ONLINE_COLOR, SYSTEM_LOG_UID
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.printed_psk_import_view import ReceiverPrintedPSKImportView
from src.gui.receiver.contact_management.key_exchange.pre_shared_key_exchange.psk_import_flow import ReceiverPSKImportFlow
from src.gui.receiver.main_window.conversation_pane.conversation_pane import ReceiverConversationPane
from src.gui.receiver.main_window.conversation_pane.conversation_selection import ReceiverConversationSelectionMixin
from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log import EphemeralMsgLog
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer import ReceiverEphemeralMsgLogMixin
from src.gui.receiver.main_window.conversation_pane.file_transfers_view import ReceiverFileReceptionMixin
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover
from src.gui.receiver.main_window.conversation_pane.message_style import ReceiverMessageStyleMixin
from src.gui.receiver.main_window.conversation_pane.ratchet_catchup_popover import RatchetCatchupPopover
from src.gui.receiver.main_window.conversation_pane.system_log_view import ReceiverSystemLogViewMixin
from src.gui.receiver.main_window.header_bar import HeaderBar
from src.gui.receiver.main_window.main_menu import ReceiverHamburgerMenu
from src.gui.receiver.main_window.managed_notice import ManagedNoticeLabel, ManagedNoticeOverlay
from src.gui.receiver.main_window.navigation_pane.contact_status_icons import ContactStatusMixin
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList
from src.gui.receiver.main_window.navigation_pane.navigation_pane import ReceiverNavigationPane
from src.gui.receiver.main_window.navigation_pane.system_windows import SystemLogIndicator
from src.gui.transmitter.main_window.wipe_confirmation_popover import WipeConfirmationPopover


class ReceiverMainWindow(ReceiverPSKImportFlow,
                         ReceiverMessageStyleMixin,
                         ReceiverEphemeralMsgLogMixin,
                         ReceiverConversationSelectionMixin,
                         ReceiverSystemLogViewMixin,
                         ReceiverFileReceptionMixin,
                         ContactStatusMixin,
                         Page):
    """Primary Receiver page containing navigation and conversation content."""

    lock_requested                   = Signal()
    change_master_password_requested = Signal(str, str)
    change_master_password_canceled  = Signal()
    connection_view_requested        = Signal()
    message_preview_requested        = Signal(str)
    system_alert_requested           = Signal(str, str)
    wipe_requested                   = Signal()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the main conversation page."""
        super().__init__()

        # Retain backend-confirmed content and replicated display preferences.
        self._conversation_state                = ReceiverConversationState()
        self._accent_color                      = ACCENT
        self._show_truncated_profile_address_in = ProfileAddressVisibility.PROFILE_LIST
        self._show_truncated_contact_address_in = SecondaryIdentifierVisibility.BOTH_VIEWS
        self._show_group_id_in                  = SecondaryIdentifierVisibility.BOTH_VIEWS

        self._backend                         : O[ReceiverBackend] = None
        self._applied_message_style_signature : O[tuple[int, str]] = None

        # Keep one reference to each modeless surface whose lifetime spans callbacks.
        self._message_history_notice_popover : O[MessageHistoryNotFoundPopover] = None
        self._info_dialog                    : O[InfoDialog]                    = None
        self._about_popover                  : O[AboutPopover]                  = None
        self._main_menu                      : O[QMenu]                         = None
        self._change_master_password_popover : O[ChangeMasterPasswordPopover]   = None

        self._message_search_handle    = AnchoredPopoverHandle(self, partial(show_top_left_anchored_popover, self))
        self._ratchet_catchup_handle   = AnchoredPopoverHandle(self)
        self._wipe_confirmation_handle = AnchoredPopoverHandle(self)

        # Prepare trusted contact-state icons before conversation rows are populated.
        self._offline_icon : QIcon = StatusIconFactory.status_icon(CONTACT_OFFLINE_COLOR)
        self._online_icon  : QIcon = StatusIconFactory.status_icon(CONTACT_ONLINE_COLOR)

        # Declare the long-lived page graph created before __init__ returns.
        self._header_bar           : HeaderBar
        self._header_logo          : QLabel
        self._info_button          : QWidget
        self._main_menu_button     : QWidget
        self._system_log_indicator : SystemLogIndicator
        self._profiles             : ReceiverProfileList
        self._conversations        : ReceiverConversationList
        self._conversation_pane    : ReceiverConversationPane
        self._conversation_header  : QWidget
        self._conversation_title   : ManagedNoticeLabel
        self._conversation_meta    : QLabel
        self._printed_psk_import   : ReceiverPrintedPSKImportView
        self._messages             : EphemeralMsgLog
        self._messages_viewport    : QWidget
        self._managed_notice       : ManagedNoticeOverlay

        self._create_header_bar()
        self._create_receiver_workspace()
        self._connect_managed_notice_requests()
        self._update_special_window_indicators()

    @property
    def system_log_indicator(self) -> SystemLogIndicator:
        """Return the System Log control used by unread alert presentation."""
        return self._system_log_indicator

    def _create_header_bar(self) -> None:
        """Create the Receiver identity header and connect its global actions."""
        self._header_bar = HeaderBar()
        self._header_bar.about_requested.connect(self._toggle_about)
        self._header_bar.lock_requested.connect(self.lock_requested.emit)
        self._header_bar.connection_requested.connect(self.connection_view_requested.emit)
        self._header_bar.menu_requested.connect(self._open_main_menu)
        self._header_logo      = self._header_bar.logo_label
        self._info_button      = self._header_bar.connection_button
        self._main_menu_button = self._header_bar.menu_button
        self._page_layout.addWidget(self._header_bar)

    def show_message_search_results(self,
                                    query    : str,
                                    messages : list[MessageDisplay],
                                    ) -> None:
        """Replace Receiver results below the searched conversation's title."""
        popover = self._message_search_handle.open(ReceiverMessageSearchPopover(self, query, messages),
                                                  self._conversation_title)
        if isinstance(popover, ReceiverMessageSearchPopover):
            popover.message_selected.connect(self.jump_to_search_message)

    def close_message_search(self) -> None:
        """Close results before leaving or clearing their conversation."""
        self._message_search_handle.close()

    def prune_message_search_results(self, now: int) -> None:
        """Discard the open result snapshot when one of its messages expires."""
        popover = self._message_search_handle.popover
        if isinstance(popover, ReceiverMessageSearchPopover):
            popover.prune_expired_messages(now)

    def _create_receiver_workspace(self) -> None:
        """Create and register the navigation and conversation panes."""
        body = QSplitter(Qt.Orientation.Horizontal)
        body.setChildrenCollapsible(False)

        navigation_pane = ReceiverNavigationPane()
        self._bind_navigation_pane(navigation_pane)

        conversation_pane = ReceiverConversationPane()
        self._bind_conversation_pane(conversation_pane)

        body.addWidget(navigation_pane)
        body.addWidget(conversation_pane)
        body.setSizes([300, 760])
        self._page_layout.addWidget(body, stretch=1)

    def _bind_navigation_pane(self, navigation_pane: ReceiverNavigationPane) -> None:
        """Retain navigation controls whose state is updated by Receiver events."""
        self._system_log_indicator = navigation_pane.system_log_indicator
        self._profiles = navigation_pane.profile_list
        self._conversations = navigation_pane.conversation_list
        self._conversations.currentItemChanged.connect(self._select_conversation)

    def _bind_conversation_pane(self, conversation_pane: ReceiverConversationPane) -> None:
        """Retain conversation controls shared by rendering and PSK workflows."""
        conversation_title = conversation_pane.conversation_title

        self._conversation_pane   = conversation_pane
        self._conversation_header = conversation_pane.conversation_header
        self._conversation_title  = conversation_title
        self._conversation_meta   = conversation_pane.conversation_meta
        self._printed_psk_import  = conversation_pane.printed_psk_import
        self._messages            = conversation_pane.messages

        self._messages.revisions_requested.connect(self.show_message_revisions)
        self._messages.file_decision_requested.connect(self._decide_contact_file)

        self._initialize_psk_import_flow()
        self._messages_viewport = self._messages.viewport()
        self._messages_viewport.setMouseTracking(True)
        self._messages_viewport.installEventFilter(self)
        conversation_title.managed_notice_requested.connect(self._show_managed_notice)
        self.apply_message_text_contrast()

    def _decide_contact_file(self, file_id: bytes, accept: bool) -> None:
        """Forward a decision on a file displayed for the active contact."""
        if self._backend is None:
            return
        try:
            self._backend.decide_contact_file(file_id, accept)
        except (OSError, ValueError):
            self.system_alert_requested.emit('File reception', 'Unable to send the file decision to Receiver.')

    def _connect_managed_notice_requests(self) -> None:
        """Explain controls whose state is owned by authenticated Source commands."""
        self._managed_notice = ManagedNoticeOverlay(self)
        self._system_log_indicator.managed_notice_requested.connect(self._show_managed_notice)
        self._profiles.managed_notice_requested.connect(self._show_managed_notice)
        self._conversations.managed_notice_requested.connect(self._show_managed_notice)

    def _show_managed_notice(self, anchor: QWidget, anchor_point: QPoint) -> None:
        """Explain why a passive Receiver control cannot change local state."""
        self._managed_notice.show_for(anchor, anchor_point)

    def set_backend(self, backend: ReceiverBackend) -> None:
        """Attach backend and load conversations."""
        self._backend = backend
        self._header_bar.connection_button.enable_packet_tracking()
        self.apply_message_text_contrast()
        self.refresh_conversations()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def set_connection_packet_warning(self, active: bool, blink_on: bool = False) -> None:
        """Apply blocked-packet caution state to the connection button."""
        self._header_bar.connection_button.set_packet_warning(active, blink_on)

    def set_contact_address_scope(self, scope: str) -> None:
        """Apply the Transmitter-selected contact-account display scope."""
        visibility = SecondaryIdentifierVisibility(scope)

        if self._show_truncated_contact_address_in is visibility:
            return
        self._show_truncated_contact_address_in = visibility
        self.refresh_conversations(preserve_scroll=True)

    def set_profile_address_scope(self, scope: str) -> None:
        """Apply the Transmitter-selected profile-account display scope."""
        visibility = ProfileAddressVisibility(scope)

        if self._show_truncated_profile_address_in is visibility:
            return
        self._show_truncated_profile_address_in = visibility
        self._profiles.set_show_truncated_address(visibility.shows_profile_list())
        self.refresh_conversations(preserve_scroll=True)

    def set_group_id_scope(self, scope: str) -> None:
        """Apply the Transmitter-selected group-ID display scope."""
        visibility = SecondaryIdentifierVisibility(scope)

        if self._show_group_id_in is visibility:
            return
        self._show_group_id_in = visibility
        self.refresh_conversations(preserve_scroll=True)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_ratchet_catchup_event(self,
                                   event   : RatchetCatchupRequest | RatchetCatchupProgress,
                                   backend : ReceiverBackend,
                                   ) -> None:
        """Anchor the request over the conversation and route its user decisions."""
        if isinstance(event, RatchetCatchupRequest):
            popover = RatchetCatchupPopover(self, event)
            popover.confirmed.connect(partial(self._confirm_ratchet_catchup, event, backend))
            popover.rejected .connect(partial(backend.reply_to_ratchet_catchup, event.request_id, False))
            self._ratchet_catchup_handle.open(popover, self._conversation_title)
            return

        active = self._ratchet_catchup_handle.popover
        if isinstance(active, RatchetCatchupPopover) and active.request_id == event.request_id:
            if event.percent is None:
                active.dismiss()
            else:
                active.set_progress(event.percent)

    def _confirm_ratchet_catchup(self, request: RatchetCatchupRequest, backend: ReceiverBackend) -> None:
        """Show the affected conversation and release the packet for processing."""
        self.set_active_window(request.window_uid)
        backend.reply_to_ratchet_catchup(request.request_id, True)

    def close_session_overlays(self) -> None:
        """Dismiss owned surfaces before the shell hides authenticated content."""
        self._ratchet_catchup_handle.close()
        self._wipe_confirmation_handle.close()
        for popover in (self._about_popover, self._change_master_password_popover,
                        self._psk_import_popover, self._message_history_notice_popover):
            if popover is not None:
                popover.dismiss()
        if self._main_menu is not None:
            self._main_menu.close()

    def _open_main_menu(self) -> None:
        """Open the main Receiver menu."""
        menu = ReceiverHamburgerMenu(self, self.open_change_master_password_popover,
                                     lambda: self._clear_main_menu(menu), self._confirm_wipe)
        self._main_menu = menu
        menu.popup_below_right(self._main_menu_button)

    def _confirm_wipe(self) -> None:
        """Confirm wiping only Receiver data from Destination Computer."""
        if self._wipe_confirmation_handle.is_open():
            self._wipe_confirmation_handle.position()
            return

        popover = WipeConfirmationPopover(self, receiver_only=True)
        popover.accepted.connect(self.wipe_requested.emit)
        self._wipe_confirmation_handle.open(popover, self._main_menu_button)

    def _clear_main_menu(self, menu: QMenu) -> None:
        """Release the main-menu reference after the menu closes."""
        if self._main_menu is menu:
            self._main_menu = None

    def open_change_master_password_popover(self) -> None:
        """Open the change-master-password popover."""
        if self._change_master_password_popover is not None:
            self._position_change_master_password_popover()
            self._change_master_password_popover.raise_()
            return

        popover = ChangeMasterPasswordPopover(self)
        self._change_master_password_popover = popover
        popover.submitted.connect(self.change_master_password_requested.emit)
        popover.rejected.connect(self.change_master_password_canceled.emit)
        popover.finished.connect(
            lambda _result, password_popover=popover: self._clear_change_master_password_popover(password_popover))
        self._position_change_master_password_popover()

    def show_master_password_change_error(self, message: str) -> None:
        """Keep the password popover open and display a validation error."""
        if self._change_master_password_popover is None:
            return
        self._change_master_password_popover.show_caution(message)
        self._position_change_master_password_popover()

    def show_master_password_change_progress(self, message: str) -> None:
        """Show muted password derivation or database-rekey progress."""
        if self._change_master_password_popover is None:
            return
        self._change_master_password_popover.show_progress(message)
        self._position_change_master_password_popover()

    def show_master_password_change_success(self) -> None:
        """Show successful completion before dismissing the password popover."""
        if self._change_master_password_popover is not None:
            self._change_master_password_popover.show_success()
            self._position_change_master_password_popover()

    def _clear_change_master_password_popover(self, popover: ChangeMasterPasswordPopover) -> None:
        """Release the change-master-password popover reference."""
        if self._change_master_password_popover is popover:
            self._change_master_password_popover = None

    def _position_change_master_password_popover(self) -> None:
        """Keep the change-master-password popover anchored to the hamburger button."""
        if self._change_master_password_popover is None:
            return

        show_anchored_popover(self, self._change_master_password_popover, self._main_menu_button)

    def _open_about(self) -> None:
        """Open about popover."""
        if self._about_popover is None:
            notice = (gateway_security_notice(self._backend.gateway)
                      if self._backend is not None else None)
            about_popover       = AboutPopover(self, self._accent_color, notice)
            self._about_popover = about_popover
            about_popover.finished.connect(
                lambda _result, surface=about_popover: self._clear_about_popover(surface))
        else:
            about_popover = self._about_popover
            about_popover.set_accent_color(self._accent_color)

        self._position_about_popover()

    def _toggle_about(self) -> None:
        """Toggle about popover."""
        if self._about_popover is None:
            self._open_about()
        else:
            self._about_popover.close()

    def _clear_about_popover(self, popover: AboutPopover) -> None:
        """Release the about popover reference."""
        if self._about_popover is popover:
            self._about_popover = None

    def _position_about_popover(self) -> None:
        """Keep the about popover anchored to the program logo."""
        if self._about_popover is None:
            return

        show_top_left_anchored_popover(self, self._about_popover, self._header_logo)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Route transcript file-link gestures while leaving other Qt events unchanged."""
        if watched is self._messages_viewport and isinstance(event, QContextMenuEvent):
            qubes = self._backend is not None and bool(self._backend.gateway.settings.qubes)
            if self._show_received_file_menu(event, qubes=qubes):
                return True
        if self._handle_transcript_mouse_event(watched, event):
            return True
        return super().eventFilter(watched, event)

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep modeless Receiver notices anchored while the page resizes."""
        super().resizeEvent(event)

        # Reposition each visible surface against the page's new geometry.
        self._position_about_popover()
        self._position_psk_import_popover()
        self._position_change_master_password_popover()
        self._position_message_history_notice_popover()
        self._message_search_handle.position()
        self._ratchet_catchup_handle.position()
        self._wipe_confirmation_handle.position()

    def showEvent(self, event: QShowEvent) -> None:
        """Mark system alerts read when their selected log becomes visible again."""
        super().showEvent(event)
        if self._conversation_state.active_uid == SYSTEM_LOG_UID:
            self._system_log_indicator.clear_unread_alerts()
