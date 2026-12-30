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

import sys

from collections.abc import Iterable
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import cast, Optional as O, TypeAlias

from PySide6.QtCore import QPoint, Qt, QTimer, QUrl
from PySide6.QtGui import QCloseEvent, QCursor, QDesktopServices, QResizeEvent
from PySide6.QtWidgets import (
    QApplication,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QScrollArea,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from src.backend.relay.entities import (
    RelayContactCircuits,
    RelayContactRequest,
    RelayContactUpdate,
    RelayDeletedPublicKey,
    RelayFingerprintExport,
    RelayGroupEvent,
    RelayLogEvent,
    RelayMigrationRequest,
    RelayMigrationResponse,
    RelayPartialPublicKey,
    RelayPartialTFCAddress,
    RelayPublicKey,
)
from src.backend.relay.relay_program import RelayProgram
from src.common.exceptions import CheckInputError, ValidationError
from src.common.launch_args import LaunchArgumentsRelay, process_arguments_relay
from src.common.process import configure_multiprocessing_start_method
from src.common.statics import FieldLength, ProgramID, ProgramName, PublicKeyEncoding, QueueSignal, RelayLimits
from src.common.utils.io import setup_working_dir
from src.common.utils.security import shred_databases
from src.gui.common.accent_settings import load_cached_accent_color, RELAY_GUI_SETTINGS_PATH, save_cached_accent_color
from src.gui.common.data_diode_page import DataDiodePage
from src.gui.common.fp_paper_printing import write_temporary_fingerprint_pdf
from src.gui.common.launch_test import run_launch_test
from src.gui.common.packet_tracking.page import PacketTrackingPage
from src.gui.common.serial_interface import SerialInterfaceMonitor
from src.gui.common.theme.colors import BG_0_CANVAS
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.widgets.anchoring import AnchoredPopoverHandle, show_top_left_anchored_popover
from src.gui.common.widgets.buttons import IconButton
from src.gui.common.widgets.chrome import Panel
from src.gui.common.widgets.dialogs import AboutPopover, InfoDialog
from src.gui.common.widgets.gateway_info import gateway_info_lines, gateway_security_notice, InfoLine
from src.gui.common.widgets.icons import application_icon, configure_application_identity
from src.gui.relay.application_shell.runtime import RelayRuntimeMixin
from src.gui.relay.main_window.address_panel import RelayAddressPanel, RelayProfileTabBar
from src.gui.relay.main_window.classify_file import ClassifyFilePrompt
from src.gui.relay.main_window.header_bar import HeaderBar
from src.gui.relay.main_window.onion_service_status import OnionServiceStatusDialog, popover_onion_service_status, setup_status_percent
from src.gui.relay.main_window.tabs.contact_requests_tab import (
    contact_request_key,
    ContactRequestCard,
    ContactRequestDeletePopover,
    ContactRequestListArea,
    ManualContactRequestCard,
    filter_tfc_address,
    shift_is_held,
)
from src.gui.relay.main_window.tabs.fingerprints_tab import (
    fingerprint_export_key,
    FingerprintExportCard,
    ordered_fingerprint_entries,
)
from src.gui.relay.main_window.tabs.groups_tab import GroupsPage
from src.gui.relay.main_window.tabs.log_tab import RelayLogView
from src.gui.relay.main_window.tabs.migration_requests_tab import MigrationRequestsPage
from src.gui.relay.main_window.tabs.migration_responses_tab import MigrationResponsesPage
from src.gui.relay.main_window.tabs.onion_circuits_tab import OnionCircuitTab
from src.gui.relay.main_window.tabs.public_keys_tab import (
    ensure_public_key_grid,
    partial_public_key_chunks,
    PUBLIC_KEY_CHUNK_SIZE,
    public_key_chunks,
    public_key_for_encoding,
    PublicKeyCardPage,
    PublicKeysPage,
    set_public_key_chunk_feedback,
    truncated_address,
)


# WARNING! Only enable this for development / testing purposes!
ENABLE_PUB_KEY_COPY_BUTTON_IN_HW_ISOLATED_MODE = False


RelayViewIdentity     : TypeAlias = tuple[str, str]
RelayPublicKeyWidgets : TypeAlias = tuple[QLabel, QLabel, QGridLayout, list[QLabel]]
RelayUnreadCounts     : TypeAlias = dict[int, int]


class RelayMainWindow(RelayRuntimeMixin, QMainWindow):
    """Main Relay GUI window."""
    TAB_LOG                 = 0
    TAB_CONTACT_REQUESTS    = 1
    TAB_PUBLIC_KEYS         = 2
    TAB_FINGERPRINTS        = 3
    TAB_GROUPS              = 4
    TAB_TOR_CIRCUIT         = 5
    TAB_MIGRATION_REQUESTS  = 6
    TAB_MIGRATION_RESPONSES = 7

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Relay Pages and Runtime State                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, launch_arguments: LaunchArgumentsRelay) -> None:
        """Create the Relay window."""
        super().__init__()
        self._serial_monitor = SerialInterfaceMonitor(self)
        self._local_serial_interfaces = (launch_arguments.local_test_input is not None
                                         or launch_arguments.local_test_output is not None)

        # Keep the Relay backend and window settings on the shell.
        self._launch_arguments : LaunchArgumentsRelay = launch_arguments
        self._accent_color     : str                  = load_cached_accent_color(RELAY_GUI_SETTINGS_PATH)

        # Track unread counts by tab ID and, for profile tabs, by profile.
        self._unread_by_tab: RelayUnreadCounts = {
            self.TAB_LOG                 : 0,
            self.TAB_CONTACT_REQUESTS    : 0,
            self.TAB_GROUPS              : 0,
            self.TAB_PUBLIC_KEYS         : 0,
            self.TAB_FINGERPRINTS        : 0,
            self.TAB_TOR_CIRCUIT         : 0,
            self.TAB_MIGRATION_REQUESTS  : 0,
            self.TAB_MIGRATION_RESPONSES : 0,
        }
        self._unread_by_profile: dict[str, RelayUnreadCounts] = {}
        self._tab_titles: dict[int, str] = {
            self.TAB_LOG                 : 'Log',
            self.TAB_CONTACT_REQUESTS    : 'Contact Requests',
            self.TAB_GROUPS              : 'Groups',
            self.TAB_PUBLIC_KEYS         : 'Public Keys',
            self.TAB_FINGERPRINTS        : 'Fingerprints',
            self.TAB_TOR_CIRCUIT         : 'Onion Circuits',
            self.TAB_MIGRATION_REQUESTS  : 'Migration Requests',
            self.TAB_MIGRATION_RESPONSES : 'Migration Responses',
        }
        self._scoped_tab_indices: dict[int, int] = {
            self.TAB_TOR_CIRCUIT         : 0,
            self.TAB_CONTACT_REQUESTS    : 1,
            self.TAB_PUBLIC_KEYS         : 2,
            self.TAB_GROUPS              : 3,
            self.TAB_MIGRATION_REQUESTS  : 4,
            self.TAB_MIGRATION_RESPONSES : 5,
        }
        self._tab_ids_by_scoped_index: dict[int, int] = {
            nested_index: tab_id for tab_id, nested_index in self._scoped_tab_indices.items()
        }
        self._global_stack_indices : dict[int, int] = {
            self.TAB_LOG          : RelayProfileTabBar.LOG_INDEX,
            self.TAB_FINGERPRINTS : RelayProfileTabBar.FINGERPRINTS_INDEX,
        }

        # Retain profile-scoped content by its explicit owner and contact identity.
        self._public_key_widgets_by_address          : dict[RelayViewIdentity, RelayPublicKeyWidgets] = {}
        self._public_key_scroll_by_address           : dict[RelayViewIdentity, QScrollArea]           = {}
        self._public_key_by_address                  : dict[RelayViewIdentity, str]                   = {}
        self._partial_public_key_by_address          : dict[RelayViewIdentity, str]                   = {}
        self._partial_public_key_encoding_by_address : dict[RelayViewIdentity, bytes]                 = {}

        self._fingerprint_exports_by_key   : dict[str, RelayFingerprintExport] = {}
        self._fingerprint_cards_by_key     : dict[str, FingerprintExportCard]  = {}
        self._fingerprint_pdf_paths_by_key : dict[str, list[str]]              = {}

        self._contact_request_cards_by_address : dict[RelayViewIdentity, ContactRequestCard] = {}
        self._manual_contact_request_cards     : list[ManualContactRequestCard]              = []

        # Keep deletion workflow state separate for received and manually entered requests.
        self._contact_request_delete_handle : AnchoredPopoverHandle = AnchoredPopoverHandle(
            self, self._place_contact_request_delete_popover, self._clear_contact_request_delete_popover)
        self._manual_delete_handle          : AnchoredPopoverHandle = AnchoredPopoverHandle(
            self, self._place_contact_request_delete_popover, self._clear_manual_delete_popover)

        self._contact_request_delete_address   : O[RelayViewIdentity]        = None
        self._manual_delete_card               : O[ManualContactRequestCard] = None
        self._selected_contact_request_address : O[RelayViewIdentity]        = None
        self._known_contact_addresses          : set[RelayViewIdentity]      = set()
        self._partial_tfc_address_by_profile   : dict[str, str]              = {}

        # Keep one reference to each modeless surface whose lifetime spans callbacks.
        self._onion_status_dialog : O[OnionServiceStatusDialog] = None
        self._info_dialog         : O[InfoDialog]               = None
        self._about_popover       : O[AboutPopover]             = None

        # Declare the long-lived page graph populated before __init__ returns.
        self._central_stack               : QStackedWidget
        self._packet_tracking_page        : PacketTrackingPage
        self._data_diode_page             : DataDiodePage
        self._classify_prompt             : ClassifyFilePrompt
        self._header                      : HeaderBar
        self._profile_tabs                : RelayProfileTabBar
        self._workspace_content_panel     : Panel
        self._workspace_stack             : QStackedWidget
        self._profile_workspace           : QWidget
        self._address_panel               : RelayAddressPanel
        self._tabs                        : QTabWidget
        self._log                         : RelayLogView
        self._fingerprints_page           : QWidget
        self._fingerprint_placeholder     : QLabel
        self._fingerprint_card_area       : QScrollArea
        self._fingerprint_card_layout     : QVBoxLayout
        self._circuit_page                : OnionCircuitTab
        self._contact_request_helper      : QLabel
        self._add_contact_request_button  : IconButton
        self._contact_request_scroll      : QScrollArea
        self._contact_request_container   : ContactRequestListArea
        self._contact_request_layout      : QVBoxLayout
        self._contact_request_placeholder : QLabel
        self._public_keys_page            : PublicKeysPage
        self._public_key_placeholder      : QLabel
        self._public_key_tabs             : QTabWidget
        self._groups_page                 : GroupsPage
        self._migration_requests_page     : MigrationRequestsPage
        self._migration_responses_page    : MigrationResponsesPage
        self._poll_timer                  : QTimer
        self._packet_warning_blink_timer  : QTimer

        # Track warning acknowledgement separately from the packet rows themselves.
        self._packet_warning_active            : bool     = False
        self._packet_warning_blink_on          : bool     = False
        self._acknowledged_packet_warning_keys : set[str] = set()

        self._configure_window()
        self._create_page_stack()
        self._create_polling_timers()
        apply_dark_theme(self, self._accent_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                   Backend connection: runtime projection                  │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def launch_arguments(self) -> LaunchArgumentsRelay:
        """Return the validated arguments used to create the Relay backend."""
        return self._launch_arguments

    @property
    def backend(self) -> O[RelayProgram]:
        """Return the active Relay backend, if startup has completed."""
        return self._backend

    @property
    def backend_starting(self) -> bool:
        """Return whether asynchronous backend startup is in progress."""
        return self._backend_starting

    def stop_runtime_timers(self) -> None:
        """Stop every Relay timer that may access runtime state."""
        self._poll_timer.stop()
        self._packet_warning_blink_timer.stop()

    def activate_backend(self, backend: RelayProgram) -> None:
        """Publish a started backend and enable runtime-backed window controls."""
        self._backend = backend
        gateway = backend.gateway
        configured_interfaces = (self._local_serial_interfaces if gateway.settings.local_testing_mode
                                 else bool(gateway.settings.serial_interfaces))
        self._serial_monitor.watch(gateway, configured_interfaces=configured_interfaces)
        self._header.enable_packet_tracking()
        self._packet_tracking_page.load_persisted_rows(backend.gateway.settings.program_id)
        self._refresh_packet_warning()
        self._poll_timer.start()

    def report_backend_start_failure(self, message: str) -> None:
        """Append a backend startup failure to the Relay log."""
        self._append_log_events([RelayLogEvent(datetime.now(), f'Relay backend startup failed: {message}')])

    def refresh_packet_tracking(self, backend: RelayProgram) -> None:
        """Apply connection status and packet-history changes."""
        # Apply setting status before interpreting packet rows that depend on it.
        backend.drain_status_messages()
        self._packet_tracking_page.apply_events(backend.drain_packet_tracking_events())
        if backend.drain_packet_tracking_history_clear():
            self._packet_tracking_page.clear_history()
        self._refresh_packet_warning()

    def refresh_profile_state(self, backend: RelayProgram) -> None:
        """Apply profile, Onion Service, circuit, and address changes in dependency order."""
        if backend.drain_profiles():
            self._sync_profile_tabs()
            self._update_address()
            self._sync_profile_filtered_views()
        if backend.drain_profile_statuses():
            self._sync_profile_tabs()
            self._sync_onion_status_dialog()
        if backend.drain_onion_circuits():
            self._sync_onion_circuit_tab()

        # Profile observations and shared Tor progress use independent queues.
        # Apply the shared status last so the final 100% setup event remains
        # visible instead of being replaced by an initial "profile online".
        self._handle_onion_status_events(backend.drain_tor_status())
        if backend.drain_address():
            self._update_address()
        if backend.drain_relay_setup_completed():
            self._present_relay_setup_confirmation()
        if backend.drain_confirmation_code_consumed():
            self._hide_confirmation_code()

    def refresh_relay_content(self, backend: RelayProgram) -> None:
        """Apply log, contact, key, and fingerprint events in queue order."""
        token = backend.next_classify_prompt()
        if token is not None:
            self._classify_prompt.open(token)

        # Preserve the established cross-queue presentation order for one polling tick.
        self._append_log_events                          (backend.drain_log_events())
        self._append_log_events                          (backend.drain_process_failures())

        had_buffer_key = backend.buffer_key is not None
        self._append_public_keys(backend.drain_buffer_key())
        if not had_buffer_key and backend.buffer_key is not None:
            self._packet_tracking_page.load_persisted_rows(backend.gateway.settings.program_id, backend.buffer_key)
            color = load_cached_accent_color(RELAY_GUI_SETTINGS_PATH, buffer_key=backend.buffer_key)
            self.apply_accent_colors([color])
        # Source sends its accent during setup. Keep it queued until it can be saved.
        if backend.buffer_key is not None:
            self.apply_accent_colors(backend.drain_accent_colors())

        self._apply_contact_updates                      (backend.drain_contact_updates())
        self._append_contact_requests                    (backend.drain_contact_requests())
        self._append_migration_requests                  (backend.drain_migration_requests())
        self._append_migration_responses                 (backend.drain_migration_responses())
        for request_command in backend.drain_migration_request_closures():
            self._close_migration_request(request_command.profile_pub_key.onion_address,
                                         request_command.contact_pub_key.onion_address)
        for command in backend.drain_migration_response_closures():
            self._close_migration_response(command.profile_pub_key.onion_address,
                                           command.contact_pub_key.onion_address,
                                           completed=True)
        self._append_partial_tfc_addresses               (backend.drain_partial_tfc_addresses())
        self._migration_requests_page.apply_address_input(backend.drain_partial_address_changes())
        self._append_public_keys                         (backend.drain_public_keys(), activate=True)
        self._delete_public_keys                         (backend.drain_deleted_public_keys())
        self._append_partial_public_keys                 (backend.drain_partial_public_keys())
        self._append_fingerprints                        (backend.drain_fingerprints())

    def _classify_file_selected(self, token: bytes, path: O[Path]) -> None:
        """Submit the prompt outcome and catch file failures at the Qt boundary."""
        if self._backend is None:
            return
        try:
            self._backend.classify_file(token, path)
        except (OSError, RuntimeError, ValidationError) as error:
            self._backend.classify_file(token, None)
            self.statusBar().showMessage(f'Unable to classify file: {error}')

    def _append_migration_requests(self, requests: list[RelayMigrationRequest]) -> None:
        """Display received migrations and count unread notices for their profiles."""
        self._migration_requests_page.apply_requests(requests)
        for request in requests:
            self._bump_profile_unread(request.profile_address, self.TAB_MIGRATION_REQUESTS)

    def _append_migration_responses(self, responses: list[RelayMigrationResponse]) -> None:
        """Display accepted responses and count new notices for their receiving profiles."""
        for response in self._migration_responses_page.apply_responses(responses):
            self._bump_profile_unread(response.profile_address, self.TAB_MIGRATION_RESPONSES)

    def _close_migration_request(self,
                                 profile_address  : str,
                                 existing_address : str,
                                 ) -> None:
        """Persist a confirmed dismissal before removing the request card."""
        if self._backend is None:
            return
        try:
            self._backend.remove_cached_migration_request(existing_address, profile_address)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Could not close migration request: {error}')])
            return
        if (profile_address == self._active_relay_profile_address()
                and self._is_tab_active(self.TAB_MIGRATION_REQUESTS)):
            self._activate_scoped_tab(self.TAB_CONTACT_REQUESTS)
        self._migration_requests_page.remove_request((profile_address, existing_address))

    def _close_migration_response(self,
                                  profile_address : str,
                                  contact_address : str,
                                  *,
                                  completed       : bool = False,
                                  ) -> None:
        """Persist a confirmed dismissal before removing the response card."""
        if self._backend is None:
            return
        try:
            self._backend.remove_cached_migration_response(contact_address, profile_address, completed=completed)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Could not close migration response: {error}')])
            return
        self._migration_responses_page.remove_response((profile_address, contact_address))

    def refresh_group_state(self, backend: RelayProgram) -> None:
        """Apply group changes and attribute unread state to their owning profiles."""
        group_events         = backend.drain_group_events()
        group_refresh_events = backend.drain_group_refresh_events()

        self._groups_page.apply_events(group_events)
        self._groups_page.apply_refresh_events(group_refresh_events)
        for event in group_events:
            if isinstance(event, RelayGroupEvent):
                self._bump_profile_unread(event.profile_address, self.TAB_GROUPS)

    def apply_accent_colors(self, accent_colors: list[str]) -> None:
        """Apply the latest Transmitter-selected accent to every Relay surface."""
        if not accent_colors:
            return

        # Persist only the newest queued selection before repainting every shared surface.
        buffer_key = self._backend.buffer_key if self._backend is not None else None
        self._accent_color = save_cached_accent_color(RELAY_GUI_SETTINGS_PATH, accent_colors[-1],
                                                     buffer_key=buffer_key)
        apply_dark_theme(self, self._accent_color)
        if self._onion_status_dialog is not None:
            self._onion_status_dialog.set_accent_color(self._accent_color)
        if self._about_popover is not None:
            self._about_popover.set_accent_color(self._accent_color)
        self._packet_tracking_page                .set_accent_color(self._accent_color)
        self._groups_page                         .set_accent_color(self._accent_color)
        self._migration_requests_page             .set_accent_color(self._accent_color)
        self._refresh_contact_request_card_accents()
        self._circuit_page                        .set_accent_color(self._accent_color)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                              Relay Log Events                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_log_tab(self) -> None:
        """Register the global Relay log view in the workspace stack."""
        self._log = RelayLogView()
        self._workspace_stack.addWidget(self._log)

    def _append_log_events(self, events: list[RelayLogEvent]) -> None:
        """Render Relay events and address for their global unread state."""
        if not events:
            return

        self._log.append_events(events)
        self._bump_unread(self.TAB_LOG, len(events))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction: profile navigation                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_onion_circuit_tab(self) -> None:
        """Build the leftmost profile-scoped Tor circuit tab."""
        self._circuit_page = OnionCircuitTab(self._accent_color)
        self._tabs.addTab(self._circuit_page, self._tab_titles[self.TAB_TOR_CIRCUIT])

    def _sync_onion_circuit_tab(self) -> None:
        """Show circuit pairs belonging to the selected Relay profile."""
        if self._backend is None:
            self._circuit_page.set_circuits('', {})
            return

        profile_address = self._backend.active_profile_address

        circuits = {
            contact_address: pair
            for (owner_address, contact_address), pair in self._backend.contact_circuits.items()
            if owner_address == profile_address
        }

        known_contacts = {
            contact_address
            for owner_address, contact_address in self._known_contact_addresses
            if owner_address == profile_address
        }
        for contact_address in known_contacts:
            circuits.setdefault(contact_address, RelayContactCircuits(profile_address, contact_address))

        self._circuit_page.set_circuits(profile_address, circuits)

    def _update_address(self) -> None:
        """Update address/profile presentation without opening or closing popovers."""
        if self._backend is None:
            return

        self._address_panel.set_address(self._backend.address)
        self._groups_page.set_own_address(self._backend.address)
        self._sync_onion_status_dialog()

    def _sync_profile_tabs(self) -> None:
        """Refresh Relay profile tabs without receiving trusted profile names."""
        if self._backend is None:
            return

        profiles        = self._backend.profiles
        known_addresses = {profile.address for profile in profiles}

        self._unread_by_profile = {address: counts
                                   for address, counts in self._unread_by_profile.items()
                                   if address in known_addresses}

        unread_by_address = {address: sum(counts.get(tab_id, 0) for tab_id in self._scoped_tab_indices)
                             for address, counts in self._unread_by_profile.items()}

        global_unread = (self._unread_by_tab[self.TAB_LOG], self._unread_by_tab[self.TAB_FINGERPRINTS])

        self._profile_tabs.set_profiles(profiles,
                                        self._backend.active_profile_address,
                                        unread_by_address,
                                        global_unread)

    def _select_profile_tab(self, index: int) -> None:
        """Switch address/status presentation to the selected Relay profile."""
        if index < 0:
            return
        if index == RelayProfileTabBar.LOG_INDEX:
            self._activate_global_tab(self.TAB_LOG)
            self._sync_onion_status_dialog()
            return
        if index == RelayProfileTabBar.FINGERPRINTS_INDEX:
            self._activate_global_tab(self.TAB_FINGERPRINTS)
            self._sync_onion_status_dialog()
            return
        if self._backend is None:
            return

        address = self._profile_tabs.tabData(index)
        if isinstance(address, str) and self._backend.select_profile(address):
            self._address_panel.hide_address()
            self._workspace_stack.setCurrentWidget(self._profile_workspace)
            self._clear_active_profile_tab_unread()
            self._update_address()
            self._sync_profile_filtered_views()

    def _clear_active_profile_tab_unread(self) -> None:
        """Clear the selected profile's count for the currently visible scoped tab."""
        if self._backend is None:
            return

        active_address = self._backend.active_profile_address
        active_tab_id  = self._current_scoped_tab_id()
        counts         = self._unread_by_profile.get(active_address)
        if counts is not None:
            counts.pop(active_tab_id, None)
            if not counts:
                self._unread_by_profile.pop(active_address, None)

        self._sync_profile_tabs()
        self._update_tab_title(active_tab_id)

    def _sync_profile_filtered_views(self) -> None:
        """Refresh Relay views whose events carry explicit local-profile ownership."""
        self._sync_onion_circuit_tab()
        known_profiles = ({profile.address for profile in self._backend.profiles}
                          if self._backend is not None else set())
        self._filter_contact_requests_by_profile(known_profiles)
        self._filter_public_keys_by_profile(known_profiles)
        if self._backend is not None:
            self._groups_page.prune_profiles(known_profiles)
            self._migration_requests_page.prune_profiles(known_profiles)
            self._migration_responses_page.prune_profiles(known_profiles)
        self._groups_page.set_profile(self._active_relay_profile_address())
        self._migration_requests_page.set_profile(self._active_relay_profile_address())
        self._migration_responses_page.set_profile(self._active_relay_profile_address())
        for tab_id in self._scoped_tab_indices:
            self._update_tab_title(tab_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Relay Public Key Events                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_public_keys_tab(self) -> None:
        """Build the profile-filtered Public Keys tab."""
        self._public_keys_page       = PublicKeysPage()
        self._public_key_placeholder = self._public_keys_page.placeholder
        self._public_key_tabs        = self._public_keys_page.tabs
        self._tabs.addTab(self._public_keys_page, self._tab_titles[self.TAB_PUBLIC_KEYS])

    def _append_public_keys(self, public_keys: list[RelayPublicKey], *, activate: bool = False) -> None:
        """Apply public-key events and update their profile-owned unread state."""
        if not public_keys:
            return

        for public_key in public_keys:
            self._upsert_public_key(public_key)

            event_is_visible = self._profile_event_is_visible(public_key.profile_address)
            if activate and event_is_visible:
                self._activate_public_key_tab(public_key.address, public_key.profile_address)
            else:
                self._bump_profile_unread(public_key.profile_address, self.TAB_PUBLIC_KEYS)

    def _upsert_public_key(self, public_key: RelayPublicKey) -> None:
        """Render the newest public key for one profile-owned contact."""
        identity = self._public_key_identity(public_key.address, public_key.profile_address)
        if identity not in self._public_key_widgets_by_address:
            self._add_public_key_tab(public_key)

        received_label, instruction_label, _key_grid, _chunk_labels = self._public_key_widgets_by_address[identity]
        received_label.setText(f'{public_key.timestamp.strftime("%H:%M:%S")} - '
                               f'Received public key from {truncated_address(public_key.address)}')
        received_label.setToolTip(public_key.address)
        instruction_label.setText(public_key.instruction)
        instruction_label.setVisible(bool(public_key.instruction))
        self._public_key_scroll_by_address[identity].setVisible(bool(public_key.public_key))

        # Update the key shown in the GUI while preserving partially entered text.
        if public_key.public_key:
            self._public_key_by_address[identity] = public_key.public_key
        else:
            self._public_key_by_address.pop(identity, None)
        self._render_public_key_feedback(identity)

        if identity in self._partial_public_key_by_address:
            self._activate_public_key_tab(public_key.address, public_key.profile_address)

    def _append_partial_public_keys(self, partial_keys: list[RelayPartialPublicKey]) -> None:
        """Apply Transmitter public-key input as profile-bound Relay feedback."""
        for partial_key in partial_keys:
            identity = self._public_key_identity(partial_key.address, partial_key.profile_address)
            previous_partial_key = self._partial_public_key_by_address.get(identity, '')
            self._partial_public_key_encoding_by_address[identity] = partial_key.encoding

            # Clearing input retains the selected encoding and restores unmarked key chunks.
            if partial_key.partial_key == '':
                self._partial_public_key_by_address.pop(identity, None)
                self._render_public_key_feedback(identity)
                if identity in self._public_key_by_address:
                    self._activate_public_key_tab(partial_key.address, partial_key.profile_address)
                continue

            self._partial_public_key_by_address[identity] = partial_key.partial_key
            self._render_public_key_feedback(identity)
            self._activate_public_key_tab(partial_key.address, partial_key.profile_address)
            self._follow_partial_public_key_input(identity, previous_partial_key, partial_key.partial_key)

    def _activate_public_key_tab(self, address: str, profile_address: str) -> None:
        """Show the Public Keys tab and select one visible contact key."""
        self._activate_scoped_tab(self.TAB_PUBLIC_KEYS)
        tab_index = self._public_key_tab_index(self._public_key_identity(address, profile_address))
        if tab_index >= 0 and self._public_key_tabs.isTabVisible(tab_index):
            self._public_key_tabs.setCurrentIndex(tab_index)

    def _delete_public_keys(self, deleted_public_keys: list[RelayDeletedPublicKey]) -> None:
        """Remove public-key tabs after completed MLKEM1024-X448 exchanges."""
        for deleted_public_key in deleted_public_keys:
            identity = self._public_key_identity(deleted_public_key.address, deleted_public_key.profile_address)
            self._remove_public_key_tab(identity)

    def _remove_public_key_tab(self, identity: RelayViewIdentity, *, refresh: bool = True) -> None:
        """Remove one public-key tab and all related feedback state."""
        self._public_key_widgets_by_address.pop(identity,          None)
        self._public_key_scroll_by_address.pop(identity,           None)
        self._public_key_by_address.pop(identity,                  None)
        self._partial_public_key_by_address.pop(identity,          None)
        self._partial_public_key_encoding_by_address.pop(identity, None)

        tab_index = self._public_key_tab_index(identity)
        if tab_index >= 0:
            page = self._public_key_tabs.widget(tab_index)
            self._public_key_tabs.removeTab(tab_index)
            cast(QWidget, page).deleteLater()

        if refresh:
            self._filter_public_keys_by_profile()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Public Key Feedback                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _add_public_key_tab(self, public_key: RelayPublicKey) -> None:
        """Create a contact public-key card and register its identity-bound widgets."""
        identity = self._public_key_identity(public_key.address, public_key.profile_address)
        show_copy_action = bool(self._launch_arguments.local_test
                                or self._launch_arguments.qubes
                                or ENABLE_PUB_KEY_COPY_BUTTON_IN_HW_ISOLATED_MODE)
        page = PublicKeyCardPage(public_key, show_copy_action=show_copy_action)
        page.copy_requested.connect(partial(self._copy_public_key, identity))

        tab_index = self._public_key_tabs.addTab(page, truncated_address(public_key.address))
        self._public_key_tabs.setTabToolTip(tab_index, public_key.address)
        self._public_key_widgets_by_address[identity] = (page.received_label,
                                                         page.instruction_label,
                                                         page.key_grid,
                                                         page.chunk_labels)
        self._public_key_scroll_by_address[identity] = page.key_scroll

        self._public_key_placeholder.setVisible(False)
        self._filter_public_keys_by_profile()
        if self._public_key_tabs.count() == 1:
            self._public_key_tabs.setCurrentIndex(0)

    def _render_public_key_feedback(self, identity: RelayViewIdentity) -> None:
        """Render public-key chunks with optional partial-input feedback."""
        widgets = self._public_key_widgets_by_address.get(identity)
        if widgets is None:
            return

        _received_label, _instruction_label, key_grid, chunk_labels = widgets
        encoded_public_key = self._public_key_by_address.get(identity)
        if encoded_public_key is None:
            ensure_public_key_grid(key_grid, chunk_labels, 0)
            return

        # Re-encode using the profile and contact from the backend event.
        encoding = self._partial_public_key_encoding_by_address.get(identity, bytes(PublicKeyEncoding.BASE58))
        profile_address, contact_address = identity
        display_key = public_key_for_encoding(encoded_public_key, encoding, contact_address, profile_address)

        key_chunks = public_key_chunks(display_key)
        ensure_public_key_grid(key_grid, chunk_labels, len(key_chunks))
        partial_key    = self._partial_public_key_by_address.get(identity, '')
        partial_chunks = partial_public_key_chunks(partial_key, len(key_chunks))
        has_feedback   = identity in self._partial_public_key_by_address

        for index, chunk_label in enumerate(chunk_labels):
            set_public_key_chunk_feedback(chunk_label, key_chunks[index], partial_chunks[index], has_feedback)

    def _follow_partial_public_key_input(self,
                                         identity             : RelayViewIdentity,
                                         previous_partial_key : str,
                                         partial_key          : str,
                                         ) -> None:
        """Scroll Relay feedback to the chunk changed by the latest keystroke."""
        widgets    = self._public_key_widgets_by_address.get(identity)
        key_scroll = self._public_key_scroll_by_address.get(identity)
        if widgets is None or key_scroll is None:
            return

        chunk_labels = widgets[3]
        if not chunk_labels:
            return

        # Locate the final edited character so pasting and deletion follow the visible edit.
        comparison_length = max(len(previous_partial_key), len(partial_key))
        changed_positions = [index for index in range(comparison_length)
                             if previous_partial_key[index:index + 1] != partial_key[index:index + 1]]
        position    = changed_positions[-1] if changed_positions else max(len(partial_key.rstrip()) - 1, 0)
        chunk_index = min(position // PUBLIC_KEY_CHUNK_SIZE, len(chunk_labels) - 1)
        QTimer.singleShot(0, self, partial(self._ensure_partial_public_key_chunk_visible, identity, chunk_index))

    def _ensure_partial_public_key_chunk_visible(self, identity: RelayViewIdentity, chunk_index: int) -> None:
        """Bring one feedback chunk into view if its identity still exists."""
        widgets    = self._public_key_widgets_by_address.get(identity)
        key_scroll = self._public_key_scroll_by_address.get(identity)
        if widgets is None or key_scroll is None:
            return

        chunk_labels = widgets[3]
        if 0 <= chunk_index < len(chunk_labels):
            key_scroll.ensureWidgetVisible(chunk_labels[chunk_index], 8, 12)

    def _copy_public_key(self, identity: RelayViewIdentity) -> None:
        """Copy the selected encoded Relay public key to the clipboard."""
        encoded_public_key = self._public_key_by_address.get(identity)
        if encoded_public_key is None:
            return

        encoding = self._partial_public_key_encoding_by_address.get(identity, bytes(PublicKeyEncoding.BASE58))
        profile_address, contact_address = identity
        display_key = public_key_for_encoding(encoded_public_key, encoding, contact_address, profile_address)
        QApplication.clipboard().setText(''.join(display_key.split()))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Public Key Profile Scope                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def _public_key_identity(address: str, profile_address: str) -> RelayViewIdentity:
        """Return the Relay GUI identity for one profile-scoped public key."""
        return str(profile_address), str(address)

    def _public_key_tab_index(self, identity: RelayViewIdentity) -> int:
        """Find an inner public-key tab by explicit profile/contact ownership."""
        profile_address, contact_address = identity
        for tab_index in range(self._public_key_tabs.count()):
            page = cast(QWidget, self._public_key_tabs.widget(tab_index))
            if (page.property('profileAddress') == profile_address
                    and page.property('contactAddress') == contact_address):
                return tab_index
        return -1

    def _filter_public_keys_by_profile(self, known_profiles: O[set[str]] = None) -> None:
        """Prune stale key state and show keys owned by the selected profile."""
        if known_profiles is not None:
            # Feedback may arrive before its public-key card; prune those identities too.
            identities = (self._public_key_widgets_by_address.keys()
                          | self._partial_public_key_encoding_by_address.keys())
            for identity in identities:
                if identity[0] not in known_profiles:
                    self._remove_public_key_tab(identity, refresh=False)
        self._apply_public_key_profile_visibility()

    def _apply_public_key_profile_visibility(self) -> None:
        """Apply selected-profile visibility after stale-profile pruning."""
        has_visible = False
        for tab_index in range(self._public_key_tabs.count()):
            page = cast(QWidget, self._public_key_tabs.widget(tab_index))

            visible = self._profile_event_is_visible(str(page.property('profileAddress') or ''))
            self._public_key_tabs.setTabVisible(tab_index, visible)
            has_visible = has_visible or visible

        self._public_key_tabs.setVisible(has_visible)
        self._public_key_placeholder.setVisible(not has_visible)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Relay Group Requests                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_groups_tab(self) -> None:
        """Build the Groups tab and connect its application requests."""
        self._groups_page = GroupsPage(self._accent_color)
        self._groups_page.add_as_contact_requested.connect(self._add_unknown_group_address)
        self._groups_page.whois_requested         .connect(self._request_group_member_whois)
        self._groups_page.group_id_whois_requested.connect(self._request_group_id_whois)
        self._groups_page.group_deletion_requested.connect(self._request_group_deletion)
        self._groups_page.refresh_requested       .connect(self._request_group_member_refresh)
        self._tabs.addTab(self._groups_page, self._tab_titles[self.TAB_GROUPS])

    def _request_group_member_whois(self, address: str, profile_address: str = '') -> None:
        """Ask Receiver Program to resolve an existing contact's nickname."""
        if self._backend is None:
            return

        owner = profile_address or self._backend.active_profile_address
        self._backend.request_group_member_whois(address, owner)

    def _request_group_member_refresh(self, group_id: str, addresses: Iterable[object]) -> None:
        """Ask Relay client processes to refresh one group from known contacts."""
        if self._backend is None:
            return

        addresses_to_refresh = tuple(address for address in addresses if isinstance(address, str))
        self._backend.request_group_member_refresh(group_id, addresses_to_refresh, self._backend.active_profile_address)

    def _request_group_id_whois(self, group_id: str, profile_address: str) -> None:
        """Ask Receiver Program to resolve the clicked group's name."""
        if self._backend is None:
            return

        try:
            self._backend.request_group_id_whois(group_id, profile_address)
        except (CheckInputError, ValidationError, ValueError) as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Could not look up group name: {error}')])

    def _request_group_deletion(self, group_id: str, profile_address: str) -> None:
        """Forward confirmed deletion for the group row's owning profile."""
        if self._backend is None:
            return

        try:
            self._backend.request_group_deletion(group_id, profile_address)
        except (CheckInputError, OSError, ValidationError, ValueError) as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Could not delete group tab: {error}')])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Relay Fingerprint Exports                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_fingerprints_tab(self) -> None:
        """Build the Fingerprints tab."""
        # Create the global empty state before the export-card surface.
        fingerprints_page   = QWidget()
        fingerprints_layout = QVBoxLayout(fingerprints_page)
        fingerprints_layout.setContentsMargins(0, 0, 0, 0)
        fingerprints_layout.setSpacing(10)

        self._fingerprint_placeholder = QLabel('Exported fingerprints will appear here.')
        self._fingerprint_placeholder.setObjectName('mutedLabel')
        self._fingerprint_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        fingerprints_layout.addWidget(self._fingerprint_placeholder, stretch=1)

        # Keep every address-free export card in one vertically scrolling list.
        self._fingerprint_card_area = QScrollArea()
        self._fingerprint_card_area.setObjectName('fingerprintExportArea')
        self._fingerprint_card_area.setWidgetResizable(True)
        self._fingerprint_card_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self._fingerprint_card_area.setVisible(False)
        self._fingerprint_card_area.setStyleSheet(f'''
            QScrollArea#fingerprintExportArea {{
                background: {BG_0_CANVAS};
                border: none;
                border-radius: 8px;
            }}
            QScrollArea#fingerprintExportArea > QWidget > QWidget {{
                background: {BG_0_CANVAS};
            }}
        ''')

        fingerprint_cards = QWidget()
        self._fingerprint_card_layout = QVBoxLayout(fingerprint_cards)
        self._fingerprint_card_layout.setContentsMargins(16, 16, 16, 16)
        self._fingerprint_card_layout.setSpacing(12)
        self._fingerprint_card_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self._fingerprint_card_area.setWidget(fingerprint_cards)
        fingerprints_layout.addWidget(self._fingerprint_card_area, stretch=1)

        self._fingerprints_page = fingerprints_page
        self._workspace_stack.addWidget(fingerprints_page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Fingerprint Export State                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _append_fingerprints(self, fingerprint_exports: list[RelayFingerprintExport]) -> None:
        """Append exported fingerprints to the fingerprint tab."""
        if not fingerprint_exports:
            return

        # Replace matching exports without creating duplicate cards.
        for fingerprint_export in fingerprint_exports:
            self._upsert_fingerprint_export(fingerprint_export)

        self._bump_unread(self.TAB_FINGERPRINTS, len(fingerprint_exports))

    def _upsert_fingerprint_export(self, fingerprint_export: RelayFingerprintExport) -> None:
        """Show the latest event for one matching address-free fingerprint pair."""
        export_key = fingerprint_export_key(fingerprint_export)
        self._fingerprint_exports_by_key[export_key] = fingerprint_export

        card = self._fingerprint_cards_by_key.get(export_key)
        if card is None:
            self._add_fingerprint_card(fingerprint_export, export_key)
        else:
            card.set_export(fingerprint_export)

    def _add_fingerprint_card(self,
                              fingerprint_export : RelayFingerprintExport,
                              export_key         : str
                              ) -> None:
        """Add a printable card for one address-free fingerprint pair."""
        card = FingerprintExportCard(fingerprint_export)
        card.print_requested .connect(partial(self._print_fingerprint_export, export_key))
        card.delete_requested.connect(partial(self._remove_fingerprint_export, export_key))

        self._fingerprint_card_layout.addWidget(card, alignment=Qt.AlignmentFlag.AlignTop)
        self._fingerprint_cards_by_key[export_key] = card

        self._fingerprint_placeholder.setVisible(False)
        self._fingerprint_card_area  .setVisible(True)
        self._profile_tabs.set_fingerprints_available(True)

    def _remove_fingerprint_export(self, export_key: str) -> None:
        """Remove one exported fingerprint card without confirmation."""
        self._remove_fingerprint_pdfs(export_key)
        self._fingerprint_exports_by_key.pop(export_key, None)
        card = self._fingerprint_cards_by_key.pop(export_key, None)
        if card is not None:
            self._fingerprint_card_layout.removeWidget(card)
            card.deleteLater()

        # Hide the global selector and clear stale unread state after the final export.
        if not self._fingerprint_cards_by_key:
            self._fingerprint_card_area .setVisible(False)
            self._fingerprint_placeholder.setVisible(True)
            self._unread_by_tab[self.TAB_FINGERPRINTS] = 0
            self._update_tab_title(self.TAB_FINGERPRINTS)
            self._profile_tabs.set_fingerprints_available(False)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                        Fingerprint Export Printing                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _print_fingerprint_export(self, export_key: str) -> None:
        """Open an exported fingerprint PDF with the system's default reader."""
        fingerprint_export = self._fingerprint_exports_by_key.get(export_key)
        if fingerprint_export is None:
            return

        # Preserve handwritten address placeholders from the backend export value.
        try:
            pdf_path = write_temporary_fingerprint_pdf(ordered_fingerprint_entries(fingerprint_export),
                                                       directory         = '/dev/shm',
                                                       truncate_addresses= False)
        except (OSError, RuntimeError, ValueError) as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Fingerprint PDF export failed: {error}')])
            return

        # Retain every print until its card is removed or Relay shuts down.
        # tmpfs can use swap; preventing that is the host's memory-storage policy.
        self._fingerprint_pdf_paths_by_key.setdefault(export_key, []).append(pdf_path)

        # Record whether the operating system accepted the generated PDF.
        if QDesktopServices.openUrl(QUrl.fromLocalFile(pdf_path)):
            self._append_log_events([RelayLogEvent(datetime.now(),
                                                   'Opened fingerprint PDF with OS services.')])
        else:
            self._append_log_events([RelayLogEvent(datetime.now(),
                                                   f'Fingerprint PDF was written to {pdf_path}')])

    def _remove_fingerprint_pdfs(self, export_key: str) -> None:
        """Remove a card's PDFs and retain failed removals for a shutdown retry."""
        paths = self._fingerprint_pdf_paths_by_key.get(export_key, [])
        for pdf_path in paths[:]:
            try:
                Path(pdf_path).unlink(missing_ok=True)
            except OSError as error:
                self._append_log_events([RelayLogEvent(datetime.now(), f'Fingerprint PDF cleanup failed: {error}')])
            else:
                paths.remove(pdf_path)

        if not paths:
            self._fingerprint_pdf_paths_by_key.pop(export_key, None)

    def remove_temporary_fingerprint_pdfs(self) -> None:
        """Remove all PDFs owned by this Relay window before shutdown."""
        for export_key in list(self._fingerprint_pdf_paths_by_key):
            self._remove_fingerprint_pdfs(export_key)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Relay Contact Requests                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _build_contact_requests_tab(self) -> None:
        """Build the Contact Requests tab."""
        # Create the page header with contextual guidance and manual-entry action.
        contact_requests_page   = QWidget()
        contact_requests_layout = QVBoxLayout(contact_requests_page)
        contact_requests_layout.setContentsMargins(0, 0, 0, 0)
        contact_requests_layout.setSpacing(10)

        contact_requests_header        = QWidget()
        contact_requests_header_layout = QHBoxLayout(contact_requests_header)
        contact_requests_header_layout.setContentsMargins(10, 10, 10, 0)
        contact_requests_header_layout.setSpacing(8)

        self._contact_request_helper = QLabel()
        self._contact_request_helper.setObjectName('mutedLabel')
        self._contact_request_helper.hide()
        contact_requests_header_layout.addWidget(self._contact_request_helper)
        contact_requests_header_layout.addStretch(1)

        self._add_contact_request_button = IconButton('+', 'Add TFC Address Manually')
        self._add_contact_request_button.clicked.connect(self._add_manual_contact_request)
        contact_requests_header_layout.addWidget(self._add_contact_request_button)
        contact_requests_layout.addWidget(contact_requests_header)

        # Create the scrolling card surface and keep modeless confirmations anchored.
        self._contact_request_scroll = QScrollArea()
        self._contact_request_scroll.setWidgetResizable(True)
        self._contact_request_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self._contact_request_scroll.verticalScrollBar().valueChanged.connect(self._contact_request_scroll_moved)

        self._contact_request_container = ContactRequestListArea()
        self._contact_request_container.background_clicked.connect(self._clear_contact_request_selection)
        self._contact_request_layout = QVBoxLayout(self._contact_request_container)
        self._contact_request_layout.setContentsMargins(10, 0, 10, 10)
        self._contact_request_layout.setSpacing(10)

        self._contact_request_placeholder = QLabel('Contact requests will appear here.')
        self._contact_request_placeholder.setObjectName('mutedLabel')
        self._contact_request_placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._contact_request_placeholder.setStyleSheet('background: transparent;')
        self._contact_request_layout.addWidget(self._contact_request_placeholder, stretch=1)
        self._contact_request_layout.addStretch(0)

        self._contact_request_scroll.setWidget(self._contact_request_container)
        contact_requests_layout.addWidget(self._contact_request_scroll, stretch=1)

        self._tabs.addTab(contact_requests_page, self._tab_titles[self.TAB_CONTACT_REQUESTS])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Received Contact Request State                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _refresh_contact_request_card_accents(self) -> None:
        """Refresh accent-sensitive Contact Requests card styling."""
        for card in self._contact_request_cards_by_address.values():
            card.set_accent_color(self._accent_color)

    def _append_contact_requests(self, requests: list[RelayContactRequest]) -> None:
        """Append contact requests to the contact-request tab."""
        if not requests:
            return

        # Attribute each new card and its unread count to the event's explicit owner.
        for request in requests:
            inserted = self._upsert_contact_request(request.address,
                                                    request.timestamp,
                                                    profile_address       = request.profile_address,
                                                    source_address        = request.source_address,
                                                    show_identity_warning = bool(request.source_address))
            if inserted:
                self._bump_profile_unread(request.profile_address, self.TAB_CONTACT_REQUESTS)

    def _apply_contact_updates(self, updates: list[RelayContactUpdate]) -> None:
        """Apply Relay contact changes to group coloring and contact-request cards."""
        # Keep group presentation synchronized with the same backend contact batch.
        self._groups_page.apply_contact_updates(updates)

        # Retain shared-account warnings only while the referenced address remains known.
        for update in updates:
            filtered_address = filter_tfc_address(update.address)
            identity = contact_request_key(filtered_address, update.profile_address)
            if update.command == QueueSignal.RP_ADD_CONTACT_HEADER:
                self._known_contact_addresses.add(identity)
                card = self._contact_request_cards_by_address.get(identity)
                if card is None or not card.is_existing_contact_notice:
                    self._delete_contact_request(identity)
            elif update.command == QueueSignal.RP_REMOVE_CONTACT_HEADER:
                self._known_contact_addresses.discard(identity)
                card = self._contact_request_cards_by_address.get(identity)
                if card is not None and card.is_existing_contact_notice:
                    self._delete_contact_request(identity)
        self._sync_onion_circuit_tab()

    def _delete_contact_request(self, identity: tuple[str, str]) -> None:
        """Dismiss a request from the cache and remove its displayed card."""
        if identity not in self._contact_request_cards_by_address:
            return

        # Preserve the request for retry if its persistent dismissal fails.
        try:
            self._remove_contact_request_from_cache(identity)
        except OSError as error:
            self._append_log_events([RelayLogEvent(datetime.now(), f'Could not delete contact request: {error}')])
            return
        self._remove_contact_request_card(identity)

    def _remove_contact_request_card(self, identity: tuple[str, str]) -> None:
        """Remove a displayed request and its transient state without changing the cache."""
        card = self._contact_request_cards_by_address.pop(identity)

        # Close card-owned transient state before removing the visible request.
        if self._contact_request_delete_address == identity:
            self._contact_request_delete_address = None
            self._contact_request_delete_handle.close()

        if self._selected_contact_request_address == identity:
            self._selected_contact_request_address = None
            self._partial_tfc_address_by_profile.pop(identity[0], None)

        self._contact_request_layout.removeWidget(card)
        card.deleteLater()

        self._update_contact_request_placeholder()

    def _remove_contact_request_from_cache(self, identity: tuple[str, str]) -> None:
        """Permanently dismiss one received request from Relay's disk cache."""
        if self._backend is None:
            return
        profile_address, address = identity
        self._backend.remove_cached_contact_request(address, profile_address)

    def _request_delete_contact_request(self, identity: tuple[str, str]) -> None:
        """Delete a contact request after confirmation unless Shift is held."""
        if shift_is_held():
            self._delete_contact_request(identity)
            return

        card = self._contact_request_cards_by_address.get(identity)
        if card is None:
            return

        # Only one deletion confirmation may be active in the shared list surface.
        if self._manual_delete_handle.is_open():
            self._manual_delete_handle.close()

        if self._contact_request_delete_handle.is_open():
            if self._contact_request_delete_address == identity:
                self._contact_request_delete_handle.close()
                return
            self._contact_request_delete_handle.close()

        popover = ContactRequestDeletePopover(self,
                                              'Delete Contact Request',
                                              f'Delete contact request for {card.address[:FieldLength.ONION_ADDRESS_TRUNC]}?')

        self._contact_request_delete_address = identity
        popover.deletion_confirmed.connect(partial(self._delete_contact_request, identity))
        self._contact_request_delete_handle.open(popover, card.delete_button)

    def _upsert_contact_request(self,
                                address               : str,
                                timestamp             : O[datetime] = None,
                                title                 : O[str]      = None,
                                profile_address       : str         = '',
                                source_address        : str         = '',
                                show_identity_warning : bool        = False,
                                ) -> bool:
        """Add a contact-request or existing-contact card."""
        filtered_address = filter_tfc_address(address)
        identity = contact_request_key(filtered_address, profile_address)
        if len(filtered_address) != FieldLength.ONION_ADDRESS:
            return False

        if identity in self._contact_request_cards_by_address:
            return False

        # Ordinary requests for known contacts are stale; shared requests remain as warnings.
        existing_contact_notice = identity in self._known_contact_addresses
        if existing_contact_notice and not show_identity_warning:
            self._remove_contact_request_from_cache(identity)
            return False

        # Bound each profile independently, using insertion order to evict its oldest card.
        profile_requests = [key for key in self._contact_request_cards_by_address if key[0] == profile_address]
        if len(profile_requests) >= RelayLimits.CONTACT_REQUEST_CACHE_SIZE:
            self._remove_contact_request_card(profile_requests[0])

        # Bind the card to its event owner before exposing selection and WHOIS actions.
        card = ContactRequestCard(filtered_address,
                                  timestamp,
                                  show_copy_button        = bool(self._launch_arguments.local_test or self._launch_arguments.qubes),
                                  title_text              = title,
                                  accent_color            = self._accent_color,
                                  profile_address         = profile_address,
                                  source_address          = source_address,
                                  show_identity_warning   = show_identity_warning and not existing_contact_notice,
                                  existing_contact_notice = existing_contact_notice)

        if not existing_contact_notice:
            card.setToolTip(filtered_address)
        card.clicked.connect(partial(self._select_contact_request, identity))
        card.delete_requested.connect(partial(self._request_delete_contact_request, identity))
        card.whois_requested.connect(partial(self._request_group_member_whois, profile_address=profile_address))

        insert_index = max(0, self._contact_request_layout.count() - 1)
        self._contact_request_layout.insertWidget(insert_index, card)
        self._contact_request_cards_by_address[identity] = card
        card.setVisible(self._profile_event_is_visible(profile_address))
        self._update_contact_request_placeholder()
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Contact Request Selection                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _append_partial_tfc_addresses(self, partial_addresses: list[RelayPartialTFCAddress]) -> None:
        """Apply partial Transmitter TFC-account input to Relay feedback."""
        for partial_address in partial_addresses:
            profile_address      = partial_address.profile_address
            partial_address_text = filter_tfc_address(partial_address.partial_address)

            self._partial_tfc_address_by_profile[profile_address] = partial_address_text
            if (self._selected_contact_request_address is not None
                    and self._selected_contact_request_address[0] == profile_address):
                self._contact_request_cards_by_address[self._selected_contact_request_address].render_feedback(
                    partial_address_text)

    def _select_contact_request(self, identity: tuple[str, str]) -> None:
        """Select the contact request currently being typed on Transmitter."""
        if identity not in self._contact_request_cards_by_address:
            return

        if self._contact_request_cards_by_address[identity].is_existing_contact_notice:
            return

        selected_identity = self._selected_contact_request_address
        if selected_identity is not None and selected_identity in self._contact_request_cards_by_address:
            previous_card = self._contact_request_cards_by_address[selected_identity]
            previous_card.set_selected(False)
            previous_card.render_feedback('')

        self._selected_contact_request_address = identity
        card = self._contact_request_cards_by_address[identity]
        card.set_selected(True)
        card.render_feedback(self._partial_tfc_address_by_profile.get(identity[0], ''))

    def _clear_contact_request_selection(self) -> None:
        """Clear the selected contact request."""
        selected_identity = self._selected_contact_request_address
        if selected_identity is not None and selected_identity in self._contact_request_cards_by_address:
            selected_card = self._contact_request_cards_by_address[selected_identity]
            selected_card.set_selected(False)
            selected_card.render_feedback('')

        self._selected_contact_request_address = None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Manual Contact Request Entries                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _add_manual_contact_request(self) -> None:
        """Add a manually entered TFC address to the contact-request feedback view."""
        empty_card = next(
            (card for card in self._manual_contact_request_cards
             if card.is_empty and self._profile_event_is_visible(card.profile_address)),
            None,
        )
        if empty_card is not None:
            self._schedule_manual_contact_request_focus(empty_card)
            return

        # Create at most one empty entry per visible profile and focus it after layout.
        own_address     = self._backend.address if self._backend is not None else ''
        profile_address = self._active_relay_profile_address()
        card            = ManualContactRequestCard(own_address, profile_address)
        card.address_ready.connect(partial(self._manual_contact_request_ready, card))
        card.delete_requested.connect(partial(self._request_delete_manual_contact_request, card))

        insert_index = max(0, self._contact_request_layout.count() - 1)
        self._contact_request_layout.insertWidget(insert_index, card)
        self._manual_contact_request_cards.append(card)
        card.setVisible(self._profile_event_is_visible(profile_address))
        self._update_contact_request_placeholder()
        self._schedule_manual_contact_request_focus(card)

    def _schedule_manual_contact_request_focus(self, card: ManualContactRequestCard) -> None:
        """Scroll to a manual-entry card and activate its address field."""
        QTimer.singleShot(0, card, partial(self._focus_manual_contact_request_card, card))

    def _focus_manual_contact_request_card(self, card: ManualContactRequestCard) -> None:
        """Focus a still-visible manual-entry card."""
        if card not in self._manual_contact_request_cards or card.isHidden():
            return

        self._contact_request_scroll.ensureWidgetVisible(card, 8, 12)
        card.focus_address_input()

    def _add_unknown_group_address(self, address: str) -> None:
        """Copy an unknown graph address into the manual contact-request view."""
        self._upsert_contact_request(address, profile_address=self._active_relay_profile_address())
        self._activate_scoped_tab(self.TAB_CONTACT_REQUESTS)

    def _manual_contact_request_ready(self, card: ManualContactRequestCard, address: str) -> None:
        """Turn a valid manual address input into a normal contact-request card."""
        filtered_address = filter_tfc_address(address)
        identity = contact_request_key(filtered_address, card.profile_address)
        if identity in self._known_contact_addresses:
            card.set_status('This address is already in your Relay contact list.', error=True)
            return
        if identity in self._contact_request_cards_by_address:
            card.set_status('This address is already in Contact Requests.', error=True)
            return

        # address_ready emits only validated addresses; duplicates were checked above.
        self._upsert_contact_request(filtered_address, profile_address=card.profile_address)
        self._remove_manual_contact_request_card(card)
        self._select_contact_request(identity)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Contact Request Deletion                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _clear_contact_request_delete_popover(self, _popover: QWidget) -> None:
        """Release the received contact-request delete popover reference."""
        self._contact_request_delete_address = None

    def _position_contact_request_delete_popover(self) -> None:
        """Keep the received contact-request delete popover anchored to its X button."""
        if not self._contact_request_delete_handle.is_open() or self._contact_request_delete_address is None:
            return

        self._contact_request_delete_handle.position()

    def _request_delete_manual_contact_request(self, card: ManualContactRequestCard) -> None:
        """Close empty entries directly and confirm deletion of entered addresses."""
        if card.is_empty or shift_is_held():
            self._remove_manual_contact_request_card(card)
            return

        # Replace any received-request confirmation before opening the manual one.
        if self._contact_request_delete_handle.is_open():
            self._contact_request_delete_handle.close()

        if self._manual_delete_handle.is_open():
            if self._manual_delete_card is card:
                self._manual_delete_handle.close()
                return
            self._manual_delete_handle.close()

        popover = ContactRequestDeletePopover(self,
                                              'Delete Manual Address Entry',
                                              'Delete this manual address-entry card?')
        self._manual_delete_card = card
        popover.deletion_confirmed.connect(partial(self._remove_manual_contact_request_card, card))
        self._manual_delete_handle.open(popover, card.delete_button)

    def _remove_manual_contact_request_card(self, card: ManualContactRequestCard) -> None:
        """Remove an inline manual address-entry card."""
        if card not in self._manual_contact_request_cards:
            return

        if self._manual_delete_card is card:
            self._manual_delete_card = None
            self._manual_delete_handle.close()

        self._manual_contact_request_cards.remove(card)
        self._contact_request_layout.removeWidget(card)
        card.deleteLater()
        self._update_contact_request_placeholder()

    def _clear_manual_delete_popover(self, _popover: QWidget) -> None:
        """Release the manual-delete popover reference."""
        self._manual_delete_card = None

    def _position_manual_delete_popover(self) -> None:
        """Keep the manual-delete popover anchored to its card X button."""
        if not self._manual_delete_handle.is_open() or self._manual_delete_card is None:
            return

        self._manual_delete_handle.position()

    def _position_contact_request_popovers(self) -> None:
        """Keep contact-request delete popovers anchored while the list moves."""
        self._position_contact_request_delete_popover()
        self._position_manual_delete_popover()

    def _contact_request_scroll_moved(self, _value: int) -> None:
        """Reposition delete popovers after the request list scrolls."""
        self._position_contact_request_popovers()

    def _position_contact_request_delete_popover_at(self,
                                                    popover : QWidget,
                                                    anchor  : QWidget,
                                                    ) -> None:
        """Position a contact-request delete popover below its X button."""
        # Both deletion handles construct only ContactRequestDeletePopover instances.
        popover = cast(ContactRequestDeletePopover, popover)
        popover.adjustSize()

        overlay_width  = popover.width()
        overlay_height = popover.height()
        anchor_tip     = self.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height())))
        arrow_x        = overlay_width - popover.ARROW_MARGIN

        x = anchor_tip.x() - arrow_x
        y = anchor_tip.y()

        x = max(8, min(x, self.width()  - overlay_width  - 8))
        y = max(8, min(y, self.height() - overlay_height - 8))

        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.move(x, y)
        popover.show()
        popover.raise_()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       Contact Request Profile Scope                       │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _update_contact_request_placeholder(self) -> None:
        """Update the contact-request tab helper text."""
        visible_requests = any(
            self._profile_event_is_visible(card.profile_address)
            and not card.is_existing_contact_notice
            for card in self._contact_request_cards_by_address.values()
        )
        visible_received_cards = any(self._profile_event_is_visible(card.profile_address) for card in self._contact_request_cards_by_address.values())
        visible_manual         = any(self._profile_event_is_visible(card.profile_address) for card in self._manual_contact_request_cards)

        if visible_requests: self._contact_request_helper     .setText('Select the address currently being typed.')
        elif visible_manual: self._contact_request_helper     .setText('Enter a TFC address manually.')
        else:                self._contact_request_placeholder.setText('Contact requests will appear here.')

        has_visible_cards = visible_received_cards or visible_manual
        self._contact_request_helper.setVisible(visible_requests or visible_manual)
        self._contact_request_placeholder.setVisible(not has_visible_cards)
        self._contact_request_layout.setStretch(self._contact_request_layout.count() - 1,
                                                1 if has_visible_cards else 0,)

    def _active_relay_profile_address(self) -> str:
        """Return the selected Relay address without deriving event ownership from it."""
        if self._backend is None:
            return ''
        return self._backend.active_profile_address

    def _profile_event_is_visible(self, profile_address: str) -> bool:
        """Show events explicitly owned by the selected profile."""
        active = self._active_relay_profile_address()
        return bool(active and profile_address == active)

    def _filter_contact_requests_by_profile(self, known_profiles: O[set[str]] = None) -> None:
        """Apply selected-profile visibility to already attributed request cards."""
        # Prune state whose owning profile no longer exists before applying visibility.
        if known_profiles is not None:

            for identity in tuple(self._contact_request_cards_by_address):
                if identity[0] not in known_profiles:
                    self._delete_contact_request(identity)
            self._known_contact_addresses = {
                identity for identity in self._known_contact_addresses
                if identity[0] in known_profiles
            }

            for manual_card in tuple(self._manual_contact_request_cards):
                if manual_card.profile_address not in known_profiles:
                    self._remove_manual_contact_request_card(manual_card)
            self._partial_tfc_address_by_profile = {owner: partial_address
                                                    for owner, partial_address in self._partial_tfc_address_by_profile.items()
                                                    if owner in known_profiles}

        for (profile_address, _address), card in self._contact_request_cards_by_address.items():
            card.setVisible(self._profile_event_is_visible(profile_address))
        for manual_card in self._manual_contact_request_cards:
            manual_card.setVisible(self._profile_event_is_visible(manual_card.profile_address))
        if (self._selected_contact_request_address is not None
                and self._selected_contact_request_address in self._contact_request_cards_by_address
                and self._contact_request_cards_by_address[self._selected_contact_request_address].isHidden()):
            self._clear_contact_request_selection()
        self._update_contact_request_placeholder()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Relay Onion Service Status                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _handle_onion_status_events(self, events: list[RelayLogEvent]) -> None:
        """Refresh status and open the popover while Tor setup is in progress."""
        if self._backend is None:
            return

        # Refresh an already visible popover before reacting to new progress events.
        self._sync_onion_status_dialog()
        for event in events:
            percent = setup_status_percent(event.message)
            if percent is not None and 0 < percent < 100:
                self._open_onion_status_dialog()

    def _present_relay_setup_confirmation(self) -> None:
        """Present confirmation only for an explicit completed Relay Setup batch."""
        if self._backend is None:
            return

        # Display the received address before exposing its confirmation code.
        self._update_address()
        if self._backend.confirmation_code:
            self._open_onion_status_dialog()
        else:
            self._hide_confirmation_code()

    def _open_onion_status_dialog(self) -> None:
        """Open and anchor the Onion Service status popover."""
        dialog = self._onion_status_dialog
        if dialog is None:
            dialog = OnionServiceStatusDialog(self, self._accent_color)
            dialog.reconnect_requested.connect(self._reconnect_onion_service)
            dialog.finished.connect(self._clear_onion_status_dialog)
            self._onion_status_dialog = dialog
        else:
            dialog.set_accent_color(self._accent_color)

        # Synchronize backend-owned status before calculating the popover geometry.
        self._sync_onion_status_dialog()
        QTimer.singleShot(0, self, self._position_onion_status_dialog)
        self._position_onion_status_dialog()

    def _toggle_onion_status_dialog(self) -> None:
        """Toggle the Onion Service status popover from the header action."""
        if self._onion_status_dialog is None:
            self._open_onion_status_dialog()
        else:
            self._onion_status_dialog.reject()

    def _reconnect_onion_service(self) -> None:
        """Request a shared Tor reconnect and refresh the visible status."""
        if self._backend is None:
            return

        self._backend.reconnect_onion_service()
        self._sync_onion_status_dialog()

    def _sync_onion_status_dialog(self) -> None:
        """Refresh the Onion Service status popover when it is open."""
        backend = self._backend
        dialog  = self._onion_status_dialog
        if backend is None or dialog is None:
            return

        # Summarize shared completion without attributing it to an arbitrary profile.
        profiles       = tuple(backend.profiles)
        status         = popover_onion_service_status(backend.tor_status, profiles)
        layout_changed = dialog.update_status(status, backend.confirmation_code)
        dialog.set_reconnect_all(len(profiles) > 1)

        if layout_changed:
            QTimer.singleShot(0, self, self._position_onion_status_dialog)

    def _position_onion_status_dialog(self) -> None:
        """Place the Onion Service popover below-left of its header action."""
        dialog = self._onion_status_dialog
        if dialog is None:
            return

        # Size current content before constraining the popover to the window bounds.
        size_hint = dialog.sizeHint()
        size_hint.setWidth(max(size_hint.width(), dialog.minimumWidth()))
        dialog.resize(size_hint)
        overlay_width  = dialog.width()
        overlay_height = dialog.height()

        # Align the arrow with the center-bottom of the public header control.
        onion_button       = self._header.onion_status_button
        button_tip: QPoint = self.mapFromGlobal(onion_button.mapToGlobal(QPoint(onion_button.width() // 2, onion_button.height())))

        arrow_x = overlay_width - dialog.ARROW_MARGIN
        x       = button_tip.x() - arrow_x
        y       = button_tip.y() + 2

        x = max(8, min(x, self.width()  - overlay_width  - 8))
        y = max(8, min(y, self.height() - overlay_height - 8))

        dialog.set_arrow_tip_x(button_tip.x() - x)
        dialog.move(x, y)
        dialog.show()
        dialog.raise_()

    def _close_onion_status_dialog(self) -> None:
        """Close the Onion Service status popover as accepted."""
        if self._onion_status_dialog is not None:
            self._onion_status_dialog.accept()

    def _clear_onion_status_dialog(self, *_args: object) -> None:
        """Release the Onion Service status popover reference."""
        self._onion_status_dialog = None

    def _hide_confirmation_code(self) -> None:
        """Hide the confirmation code after the Transmitter consumes it."""
        self._close_onion_status_dialog()
        self._sync_onion_status_dialog()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Relay Header Popovers                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _open_about(self) -> None:
        """Open the Relay about popover."""
        popover = self._about_popover
        if popover is None:
            notice = (gateway_security_notice(self._backend.gateway)
                      if self._backend is not None else None)
            popover = AboutPopover(self, self._accent_color, notice, copy_links=True)
            popover.finished.connect(self._clear_about_popover)
            self._about_popover = popover
        else:
            popover.set_accent_color(self._accent_color)

        self._position_about_popover()

    def _toggle_about(self) -> None:
        """Toggle the Relay about popover."""
        if self._about_popover is None:
            self._open_about()
        else:
            self._about_popover.close()

    def _clear_about_popover(self, *_args: object) -> None:
        """Release the Relay about-popover reference."""
        self._about_popover = None

    def _position_about_popover(self) -> None:
        """Keep the about popover anchored to the program logo."""
        if self._about_popover is not None:
            show_top_left_anchored_popover(self, self._about_popover, self._header.logo_label)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                Styling / presentation: window construction                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _configure_window(self) -> None:
        """Configure Relay window identity and initial geometry."""
        self.setWindowTitle('TFC - Relay')
        self.setWindowIcon(application_icon())
        self.resize(1120, 720)

    def _create_page_stack(self) -> None:
        """Create the Relay main page and packet-tracking page stack."""
        # Create packet history as a peer of the primary Relay workspace.
        self._central_stack        = QStackedWidget()
        self._packet_tracking_page = PacketTrackingPage.for_relay()
        self._data_diode_page      = DataDiodePage(ProgramName.RELAY, local_testing=bool(self._launch_arguments.local_test))
        self._packet_tracking_page.close_requested.connect(self._close_packet_tracking_page)
        self._packet_tracking_page.configure_diode_requested.connect(self._show_data_diode_page)
        self._data_diode_page.back_requested.connect(self._show_packet_tracking_page)

        # Create the main Relay surface and its two persistent regions.
        relay_page = QWidget()
        relay_page.setObjectName('relayRoot')
        relay_layout = QVBoxLayout(relay_page)
        relay_layout.setContentsMargins(32, 28, 32, 28)
        relay_layout.setSpacing(16)

        self._create_header(relay_layout)
        self._create_workspace(relay_layout)

        # Install the complete pages under one shell-owned transition stack.
        self._central_stack.addWidget(relay_page)
        self._central_stack.addWidget(self._packet_tracking_page)
        self._central_stack.addWidget(self._data_diode_page)
        if self._launch_arguments.qubes:
            # Keep dense Relay views reachable while allowing tiled windows.
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setWidget(self._central_stack)
            self.setCentralWidget(scroll)

            screen    = QApplication.screenAt(QCursor.pos()) or self.screen()
            available = screen.availableGeometry()
            # Reserve the 30px Qubes panel and this window's 25px title bar.
            height = screen.geometry().height() - 25 - 30
            self.resize(available.width() * 7 // 16 - 2, height - 2)
        else:
            self.setCentralWidget(self._central_stack)

    def _create_header(self, relay_layout: QVBoxLayout) -> None:
        """Create Relay identity and modeless-status controls."""
        self._header = HeaderBar()
        self._classify_prompt = ClassifyFilePrompt(self, self._header.onion_status_button, self._classify_file_selected)
        self._header.about_requested.connect(self._toggle_about)
        self._header.onion_status_requested.connect(self._toggle_onion_status_dialog)
        self._header.connection_requested.connect(self._show_packet_tracking_page)
        relay_layout.addWidget(self._header)

    def _create_workspace(self, relay_layout: QVBoxLayout) -> None:
        """Create global views and the profile-scoped Relay workspace."""
        workspace = QWidget()
        workspace.setProperty('role', 'relayWorkspace')
        workspace_layout = QVBoxLayout(workspace)
        workspace_layout.setContentsMargins(0, 0, 0, 0)
        workspace_layout.setSpacing(0)

        # Create the top rail that switches between global views and Relay profiles.
        self._profile_tabs = RelayProfileTabBar()
        self._profile_tabs.setObjectName('relayProfileTabs')
        self._profile_tabs.setExpanding(False)
        self._profile_tabs.setDrawBase(False)
        self._profile_tabs.currentChanged.connect(self._select_profile_tab)
        workspace_layout.addWidget(self._profile_tabs)

        # Keep all selected content inside one consistently styled panel.
        self._workspace_content_panel = Panel()
        self._workspace_content_panel.setObjectName('relayWorkspaceContentPanel')
        workspace_content_layout = QVBoxLayout(self._workspace_content_panel)
        workspace_content_layout.setContentsMargins(14, 14, 14, 14)
        workspace_content_layout.setSpacing(0)
        self._workspace_stack = QStackedWidget()
        workspace_content_layout.addWidget(self._workspace_stack)
        workspace_layout.addWidget(self._workspace_content_panel, stretch=1)

        # Register global views before the profile workspace to preserve stack indices.
        self._build_log_tab()
        self._build_fingerprints_tab()
        self._create_profile_workspace()

        relay_layout.addWidget(workspace, stretch=1)

    def _create_profile_workspace(self) -> None:
        """Create the address controls and profile-scoped Relay tabs."""
        self._profile_workspace = QWidget()
        self._profile_workspace.setProperty('role', 'panelFill')
        profile_workspace_layout = QVBoxLayout(self._profile_workspace)
        profile_workspace_layout.setContentsMargins(0, 0, 0, 0)
        profile_workspace_layout.setSpacing(10)

        self._create_address_controls(profile_workspace_layout)

        # Add the profile tabs in the order expected by the tab ID lookup.
        self._tabs = QTabWidget()
        self._tabs.currentChanged.connect(self._tab_changed)

        self._build_onion_circuit_tab()
        self._build_contact_requests_tab()
        self._build_public_keys_tab()
        self._build_groups_tab()
        self._migration_requests_page = MigrationRequestsPage(self._accent_color,
                                                              show_copy_button=bool(self._launch_arguments.local_test or self._launch_arguments.qubes))
        self._tabs.addTab(self._migration_requests_page, self._tab_titles[self.TAB_MIGRATION_REQUESTS])
        migration_tab_index = self._scoped_tab_indices[self.TAB_MIGRATION_REQUESTS]
        self._tabs.setTabVisible(migration_tab_index, False)
        self._migration_requests_page.requests_available.connect(partial(self._tabs.setTabVisible, migration_tab_index))
        self._migration_requests_page.close_requested.connect(self._close_migration_request)

        self._migration_responses_page = MigrationResponsesPage()
        self._tabs.addTab(self._migration_responses_page, self._tab_titles[self.TAB_MIGRATION_RESPONSES])
        response_tab_index = self._scoped_tab_indices[self.TAB_MIGRATION_RESPONSES]
        self._tabs.setTabVisible(response_tab_index, False)
        self._migration_responses_page.responses_available.connect(partial(self._tabs.setTabVisible, response_tab_index))
        self._migration_responses_page.close_requested.connect(self._close_migration_response)

        self._tabs.setCurrentIndex(self._scoped_tab_indices[self.TAB_CONTACT_REQUESTS])
        profile_workspace_layout.addWidget(self._tabs, stretch=1)

        self._workspace_stack.addWidget(self._profile_workspace)
        self._workspace_stack.setCurrentIndex(RelayProfileTabBar.LOG_INDEX)

    def _create_address_controls(self, profile_workspace_layout: QVBoxLayout) -> None:
        """Create Relay address display and clipboard controls."""
        self._address_panel = RelayAddressPanel()
        profile_workspace_layout.addWidget(self._address_panel)

    def _create_polling_timers(self) -> None:
        """Create timers that poll Relay workers and animate warning state."""
        # Poll worker queues independently from the packet-warning animation.
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(250)
        self._poll_timer.timeout.connect(self._poll_backend)

        self._packet_warning_blink_timer = QTimer(self)
        self._packet_warning_blink_timer.setInterval(650)
        self._packet_warning_blink_timer.timeout.connect(self._toggle_packet_warning_blink)

    def _place_contact_request_delete_popover(self, popover: QWidget, anchor: QWidget) -> QWidget:
        """Place a contact-request popover and return it for the shared anchor contract."""
        self._position_contact_request_delete_popover_at(popover, anchor)
        return popover

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep header popovers anchored while the Relay window resizes."""
        super().resizeEvent(event)
        self._position_about_popover()
        self._position_onion_status_dialog()
        self._position_contact_request_popovers()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop Relay timers and worker processes when the window closes."""
        self._serial_monitor.stop()
        self.stop_runtime_timers()
        self.stop_backend()
        self.remove_temporary_fingerprint_pdfs()
        event.accept()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Relay Packet Tracking                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _show_packet_tracking_page(self) -> None:
        """Show the Relay packet tracking page."""
        # Reveal packet history and focus the first resend that blocks progress.
        self._central_stack.setCurrentWidget(self._packet_tracking_page)
        if self._packet_tracking_page.has_blocking_packets():
            QTimer.singleShot(0, self._packet_tracking_page, self._packet_tracking_page.focus_first_blocking_packet)

        # Follow incoming packets and acknowledge blockers already shown to the user.
        self._packet_tracking_page.activate_auto_scroll()
        self._acknowledge_packet_warning()

    def _refresh_packet_warning(self) -> None:
        """Warn about packet errors the user has yet to acknowledge."""
        if self._backend is None:
            return

        blocking_keys = self._packet_tracking_page.blocking_packet_keys()
        self._acknowledged_packet_warning_keys.intersection_update(blocking_keys)
        self._set_packet_warning_active(bool(blocking_keys - self._acknowledged_packet_warning_keys))

    def _acknowledge_packet_warning(self) -> None:
        """Suppress the current Relay packet warning until a new blocker appears."""
        self._acknowledged_packet_warning_keys.update(self._packet_tracking_page.blocking_packet_keys())
        self._set_packet_warning_active(False)

    def _set_packet_warning_active(self, active: bool) -> None:
        """Start or stop the Relay connection-button blocked-packet warning."""
        if self._packet_warning_active == active:
            return

        self._packet_warning_active = active
        if active:
            self._packet_warning_blink_on = True
            self._apply_packet_warning_blink_state()
            self._packet_warning_blink_timer.start()
            return

        self._packet_warning_blink_timer.stop()
        self._packet_warning_blink_on = False
        self._apply_packet_warning_blink_state()

    def _toggle_packet_warning_blink(self) -> None:
        """Alternate the Relay connection-button caution blink."""
        if not self._packet_warning_active:
            return

        self._packet_warning_blink_on = not self._packet_warning_blink_on
        self._apply_packet_warning_blink_state()

    def _apply_packet_warning_blink_state(self) -> None:
        """Apply the current Relay packet-warning visual state."""
        self._header.set_packet_warning(self._packet_warning_active, self._packet_warning_blink_on)

    def _close_packet_tracking_page(self) -> None:
        """Return from packet tracking to the main Relay page."""
        self._packet_tracking_page.deactivate_auto_scroll()
        self._central_stack.setCurrentIndex(0)

    def _show_data_diode_page(self) -> None:
        """Show data diode configuration with current connection details."""
        if self._backend is None:
            return

        self._data_diode_page.set_settings(self._backend.gateway.settings)
        # Present Relay settings before the shared gateway connection details.
        relay_lines = [InfoLine(label, value) for label, value in self._backend.relay_setting_lines()]
        relay_lines.append(InfoLine('', ''))
        self._data_diode_page.set_connection_details(
            relay_lines + gateway_info_lines(self._backend.gateway))
        self._packet_tracking_page.deactivate_auto_scroll()
        self._central_stack.setCurrentWidget(self._data_diode_page)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Relay Tab Navigation                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _tab_changed(self, index: int) -> None:
        """Clear unread count for the active nested profile tab."""
        tab_id = self._tab_ids_by_scoped_index.get(index)
        if tab_id is None:
            return

        self._unread_by_tab[tab_id] = 0
        self._clear_active_profile_tab_unread()
        self._update_tab_title(tab_id)

    def _current_scoped_tab_id(self) -> int:
        """Return the ID of the profile tab at the current tab index."""
        nested_index = self._tabs.currentIndex()
        return self._tab_ids_by_scoped_index[nested_index]

    def _activate_global_tab(self, tab_id: int) -> None:
        """Show and acknowledge one global Relay view."""
        stack_index = self._global_stack_indices[tab_id]
        self._workspace_stack.setCurrentIndex(stack_index)
        self._unread_by_tab[tab_id] = 0
        self._update_tab_title(tab_id)

    def _activate_scoped_tab(self, tab_id: int) -> None:
        """Show the active profile workspace and one of its nested tabs."""
        nested_index = self._scoped_tab_indices[tab_id]
        self._tabs.setCurrentIndex(nested_index)
        if self._backend is None:
            return
        profile_index = self._profile_tabs.profile_index(self._backend.active_profile_address)
        if profile_index >= 0:
            self._profile_tabs.setCurrentIndex(profile_index)
        self._workspace_stack.setCurrentWidget(self._profile_workspace)

    def _is_tab_active(self, tab_id: int) -> bool:
        """Check whether the requested global or profile tab is visible."""
        top_index = int(self._profile_tabs.currentIndex())
        if tab_id == self.TAB_LOG:
            return top_index == self._global_stack_indices[self.TAB_LOG]
        if tab_id == self.TAB_FINGERPRINTS:
            return top_index == self._global_stack_indices[self.TAB_FINGERPRINTS]
        return (top_index >= len(self._global_stack_indices)
                and self._current_scoped_tab_id() == tab_id)

    def _bump_unread(self, index: int, count: int) -> None:
        """Increment unread count for inactive tabs."""
        if self._is_tab_active(index):
            return

        self._unread_by_tab[index] += count
        self._update_tab_title(index)

    def _bump_profile_unread(self, profile_address: str, index: int, count: int = 1) -> None:
        """Increment one explicitly attributed Relay profile/tab counter."""
        if not profile_address:
            self._bump_unread(index, count)
            return
        if (self._backend is not None
                and profile_address == self._backend.active_profile_address
                and self._is_tab_active(index)):
            return
        counts = self._unread_by_profile.setdefault(profile_address, {})
        counts[index] = counts.get(index, 0) + count
        if self._profile_tabs.count() > len(self._global_stack_indices):
            self._sync_profile_tabs()
        if (self._backend is not None
                and profile_address == self._backend.active_profile_address):
            self._update_tab_title(index)

    def _update_tab_title(self, index: int) -> None:
        """Render a tab title with unread count."""
        title  = self._tab_titles[index]
        unread = self._unread_by_tab[index]
        if index in (self.TAB_LOG, self.TAB_FINGERPRINTS):
            self._profile_tabs.set_global_unread(self._unread_by_tab[self.TAB_LOG],
                                                 self._unread_by_tab[self.TAB_FINGERPRINTS])
            return
        if self._backend is not None:
            unread += self._unread_by_profile.get(
                self._backend.active_profile_address, {}).get(index, 0)
        nested_index = self._scoped_tab_indices[index]
        self._tabs.setTabText(nested_index, f'{title} ({unread})' if unread else title)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Relay GUI Composition Root                        │
# └───────────────────────────────────────────────────────────────────────────┘

def run_relay_program() -> int:
    """Run the Relay Program."""
    launch_arguments = process_arguments_relay()
    setup_working_dir(launch_arguments.local_test_profile)
    configure_multiprocessing_start_method()

    app = QApplication([sys.argv[0]])
    configure_application_identity(app,
                                   'tfc-relay-qubes' if launch_arguments.qubes else 'tfc-relay',
                                   None              if launch_arguments.qubes else 'tfc-relay-tails')
    apply_dark_theme(app, load_cached_accent_color(RELAY_GUI_SETTINGS_PATH))

    window = RelayMainWindow(launch_arguments)
    window.show()
    if launch_arguments.launch_test:
        return run_launch_test(app, window)
    QTimer.singleShot(0, window, window.start_backend)

    wipe_requested = False

    def record_wipe_request() -> None:
        """Retain confirmed wipe intent before Qt releases the closed window."""
        nonlocal wipe_requested
        wipe_requested = window.wipe_requested

    app.aboutToQuit.connect(record_wipe_request)

    try:
        exit_code = app.exec()
    finally:
        app.aboutToQuit.disconnect(record_wipe_request)
        window.remove_temporary_fingerprint_pdfs()

    # The window has stopped its workers before the application quits.
    if wipe_requested:
        # noinspection unreachable-code
        backend = window.backend
        if backend is not None and any(process.is_alive() for process in backend.process_list):
            raise RuntimeError('Wipe failed: Relay workers are still running.')
        shred_databases(ProgramID.RP)

    return exit_code
