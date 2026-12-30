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

from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import cast, Optional as O, TYPE_CHECKING

from PySide6.QtCore import QPoint, QTimer, Qt

from src.common.entities.group_id import GroupID
from src.common.exceptions import SoftError, ValidationError
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from src.gui.transmitter.traffic_masking.traffic_masking_popovers import TrafficMaskingPopover

if TYPE_CHECKING:
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: TrafficMaskingMixin) -> TransmitterMainWindow:
    """Return the concrete window that composes traffic-masking controls."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class TrafficMaskingMixin:
    """Traffic-masking recipient lock and confirmation-popover workflow."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create GUI-side traffic-masking lock and popover state."""
        super().__init__()

        self._traffic_masking_recipient      : O[str | GroupID]      = None
        self._traffic_masking_recipient_name : str                   = ''
        self._traffic_masking_popover        : TrafficMaskingPopover = TrafficMaskingPopover()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def traffic_masking_target_name(self) -> str:
        """Return the current visible name for the traffic-masking target."""
        window = _as_transmitter_window(self)
        # Prefer the backend's authoritative target, then fall back to GUI caches
        # retained while contacts and groups are being refreshed.
        backend = window.backend
        backend_target_name = backend.traffic_masking_target_name if backend is not None else ''
        if backend_target_name:
            return backend_target_name

        recipient = self._traffic_masking_recipient
        if recipient is None:
            return self._traffic_masking_recipient_name

        if isinstance(recipient, GroupID):
            group = window.groups_by_id.get(recipient.hr_value)
            if group is not None:
                return group.name
        else:
            contact = window.contacts_by_address.get(recipient)
            if contact is not None:
                return contact.nick

        return self._traffic_masking_recipient_name or str(recipient)

    def traffic_masking_block_message(self) -> str:
        """Return the composer/status message for a traffic-masking recipient lock."""
        target_name = self.traffic_masking_target_name() or 'the selected conversation'
        return (f'Traffic Masking is enabled for {target_name}, '
                'messaging to other contacts/group is disabled.')

    def set_traffic_masking_button_visible(self, visible: bool) -> None:
        """Refresh the traffic-masking toggle for the selected conversation."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        active  = self.traffic_masking_enabled()

        # Keep the toggle available when masking is enabled without an assigned target.
        locked_elsewhere = (visible and active and backend is not None
                            and backend.traffic_masking_target_uid is not None
                            and self.traffic_masking_blocks_recipient(window.selected_backend_recipient()))
        enabled = visible and not locked_elsewhere
        if not enabled:
            self.dismiss_traffic_masking_confirmation_popover()

        button = window.conversation_pane.traffic_masking_button
        button.setVisible(visible)
        button.setEnabled(enabled)
        if locked_elsewhere:
            tooltip = 'Traffic Masking is enabled in another conversation'
        else:
            tooltip = 'Disable Traffic Masking' if active else 'Enable Traffic Masking'
        button.setToolTip(tooltip)
        window.set_widget_property(button, 'trafficMaskingActive', 'true' if active and not locked_elsewhere else 'false')
        self.refresh_traffic_masking_indicators()

    def refresh_traffic_masking_indicators(self) -> None:
        """Mark the backend-confirmed masking conversation and its owning profile."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        active  = self.traffic_masking_enabled()

        for row in range(window.contacts_widget.count()):
            item     = window.contacts_widget.item(row)
            selector = str(item.data(Qt.ItemDataRole.UserRole))
            masked   = (active and backend is not None and not window.is_special_window_address(selector)
                        and backend.traffic_masking_allows_recipient(window.backend_recipient(selector)))
            item.setData(RecipientListDelegate.TRAFFIC_MASKING_ROLE, masked)

        profile_id = backend.traffic_masking_target_profile if active and backend is not None else None
        for row in range(window.profiles_widget.count()):
            item = window.profiles_widget.item(row)
            item.setData(RecipientListDelegate.TRAFFIC_MASKING_ROLE,
                         profile_id is not None and item.data(Qt.ItemDataRole.UserRole) == profile_id)

    def position_traffic_masking_confirmation_popover(self) -> None:
        """Place the traffic-masking confirmation popover under its button."""
        window  = _as_transmitter_window(self)
        popover = self._traffic_masking_popover.confirmation_popover
        if popover is None:
            return

        anchor = window.conversation_pane.traffic_masking_button
        if not anchor.isVisible():
            self.dismiss_traffic_masking_confirmation_popover()
            return

        popover.adjustSize()
        overlay_width  = popover.width()
        overlay_height = popover.height()
        anchor_tip     = QPoint(window.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor.height()))))

        x = anchor_tip.x() - (overlay_width // 2) - 10
        y = anchor_tip.y() + 2

        # Clamp the bubble to the page, then recompute its arrow against the
        # unclamped anchor point so the pointer still lands on the button.
        x = max(8, min(x, window.width()  - overlay_width  - 8))
        y = max(8, min(y, window.height() - overlay_height - 8))

        popover.set_arrow_tip_x(anchor_tip.x() - x)
        popover.move(x, y)
        popover.show()
        popover.raise_()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _clear_traffic_masking_recipient(self) -> None:
        """Clear the GUI-side traffic-masking target."""
        self._traffic_masking_recipient      = None
        self._traffic_masking_recipient_name = ''

    def toggle_traffic_masking(self) -> None:
        """Enable or disable traffic masking for the current contact or group."""
        window = _as_transmitter_window(self)
        if window.backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if self.traffic_masking_enabled():
            self._open_traffic_masking_disable_popover()
            return

        if not self.current_selection_allows_traffic_masking():
            window.set_status('Select a contact or group before enabling traffic masking.')
            window.update_conversation_state()
            return

        recipient      = cast(str | GroupID, window.selected_backend_recipient())
        recipient_name = window.selected_recipient_name() or str(recipient)

        # Capture both values now; the visible selection may change before the
        # modeless confirmation emits its accepted signal.
        self._open_traffic_masking_enable_popover(recipient, recipient_name)

    def _open_traffic_masking_disable_popover(self) -> None:
        """Open the traffic-masking disable confirmation popover."""
        window = _as_transmitter_window(self)
        self._open_traffic_masking_confirmation_popover(
            title          = 'Disable Traffic Masking',
            body           = ("Disabling traffic masking for this window means Transmitter Program no longer "
                              'hides quantity, schedule, and type of output data.'),
            action_text    = 'Disable',
            action_role    = 'neutralAction',
            action_variant = 'danger',
            accepted       = self._disable_traffic_masking,
            rejected       = partial(window.set_status, 'Traffic masking remains enabled.'))

    def _open_traffic_masking_enable_popover(self,
                                             recipient      : str | GroupID,
                                             recipient_name : str,
                                             ) -> None:
        """Open the traffic-masking enable confirmation popover."""
        window = _as_transmitter_window(self)
        self._open_traffic_masking_confirmation_popover(
            title       = 'Enable Traffic Masking',
            body        = (f'Traffic masking will hide when, how much, and what type of data you send to '
                           f'{recipient_name}. It will block messaging to other contacts/groups and considerably '
                           'slow file transfers.'),
            action_text = 'Enable',
            action_role = 'neutralAction',
            accepted    = partial(self._enable_traffic_masking, recipient, recipient_name),
            rejected    = partial(window.set_status, 'Traffic masking not enabled.'))

    def _open_traffic_masking_confirmation_popover(self,
                                                   *,
                                                   title          : str,
                                                   body           : str,
                                                   action_text    : str,
                                                   action_role    : str,
                                                   action_variant : O[str] = None,
                                                   accepted       : Callable[[], None],
                                                   rejected       : Callable[[], None],
                                                   ) -> None:
        """Authenticate a masking change or show its ordinary confirmation."""
        window = _as_transmitter_window(self)
        if self._traffic_masking_popover.confirmation_popover is not None:
            self.position_traffic_masking_confirmation_popover()
            return

        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        profile_pub_key = backend.onion_service.profiles.active_profile_pub_key

        def change_masking() -> None:
            """Apply the captured masking choice only within its original profile."""
            current_backend: O[TransmitterBackend] = window.backend
            if current_backend is None:
                window.set_status('Transmitter backend is not ready')
                return

            active_backend: TransmitterBackend = current_backend
            if (active_backend is not backend
                    or active_backend.onion_service.profiles.active_profile_pub_key != profile_pub_key):
                window.set_status('Traffic masking change canceled: the active profile changed.')
                return
            accepted()

        if backend.settings.auth_traffic_masking:
            window.open_action_authentication(owner            = window,
                                              anchor           = window.conversation_pane.traffic_masking_button,
                                              on_authenticated = change_masking,
                                              arrow_edge       = 'top',
                                              arrow_alignment  = 'right',
                                              description      = f'{title}. {body}',
                                              on_rejected      = rejected)
            return

        popover = self._traffic_masking_popover.open_confirmation(window,
                                                                 title,
                                                                 body,
                                                                 action_text,
                                                                 action_role,
                                                                 action_variant)
        popover.accepted.connect(change_masking)
        popover.rejected.connect(rejected)

        # Position once for immediate feedback and again after Qt completes the
        # new popover's layout pass.
        self.position_traffic_masking_confirmation_popover()
        QTimer.singleShot(0, window, self.position_traffic_masking_confirmation_popover)

    def dismiss_traffic_masking_confirmation_popover(self) -> None:
        """Dismiss pending masking confirmation or authentication without feedback."""
        self._traffic_masking_popover.dismiss()
        window = _as_transmitter_window(self)
        window.dismiss_action_authentication_for_owner(window.conversation_pane.traffic_masking_button)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def traffic_masking_enabled(self) -> bool:
        """Return True when backend traffic masking is enabled."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        return bool(backend is not None and backend.settings.traffic_masking)

    def traffic_masking_blocks_recipient(self, recipient: O[str | GroupID]) -> bool:
        """Return True when traffic masking blocks writing to recipient."""
        window = _as_transmitter_window(self)
        if not self.traffic_masking_enabled():
            return False
        if recipient is None:
            return True
        return not cast('TransmitterBackend', window.backend).traffic_masking_allows_recipient(recipient)

    def traffic_masking_allows_write_to_recipient(self, recipient: str | GroupID) -> bool:
        """Return True when traffic masking permits writing to recipient."""
        window = _as_transmitter_window(self)
        if not self.traffic_masking_enabled():
            return True

        # An existing backend lock wins over the visible selection. Otherwise,
        # the first permitted write binds the unassigned masking session.
        backend = cast('TransmitterBackend', window.backend)
        if backend.traffic_masking_target_uid is not None:
            self._traffic_masking_recipient_name = backend.traffic_masking_target_name
        else:
            try:
                if not self._bind_traffic_masking_to_current_selection():
                    window.set_status('Traffic masking enabled; select a contact or group to bind masking.')
                    window.update_conversation_state()
                    return False
            except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
                window.set_status(str(error))
                window.update_conversation_state()
                return False

        if self.traffic_masking_blocks_recipient(recipient):
            window.set_status(self.traffic_masking_block_message())
            window.update_conversation_state()
            return False

        return True

    @staticmethod
    def queue_receiver_selection_for_recipient(recipient: str) -> O[bool]:
        """Return whether selecting recipient should also select it on Receiver."""
        _ = recipient
        # Window browsing is an allowed encrypted Receiver command even while
        # traffic masking remains globally locked to another conversation.
        return None

    def current_selection_allows_traffic_masking(self) -> bool:
        """Return True when the active conversation can be traffic-masking target."""
        window = _as_transmitter_window(self)
        # Embedded workflows and empty groups cannot provide a stable recipient
        # for the lifetime of a traffic-masking session.
        return (window.backend is not None
                and window.selected_backend_recipient() is not None
                and window.selected_contact_ready
                and window.active_add_contact_dialog  is None
                and window.active_key_exchange_dialog is None
                and not window.selected_group_is_empty())

    def _bind_traffic_masking_to_current_selection(self) -> bool:
        """Bind the active traffic-masking sender to the current conversation."""
        window = _as_transmitter_window(self)
        if not self.traffic_masking_enabled():
            return False
        if not self.current_selection_allows_traffic_masking():
            return False

        recipient      = cast(str | GroupID, window.selected_backend_recipient())
        recipient_name = window.selected_recipient_name() or str(recipient)

        # Queue the backend lock before exposing it in GUI state so a failed
        # command cannot leave the composer appearing bound locally.
        cast('TransmitterBackend', window.backend).queue_traffic_masking_recipient(recipient, queue_receiver=True)
        self._traffic_masking_recipient      = recipient
        self._traffic_masking_recipient_name = recipient_name
        return True

    def ensure_traffic_masking_lock(self) -> None:
        """Keep the GUI-side traffic-masking target aligned with backend setting state."""
        window = _as_transmitter_window(self)
        if not self.traffic_masking_enabled():
            self._clear_traffic_masking_recipient()
            return

        if self._traffic_masking_recipient is not None:
            return

        backend = cast('TransmitterBackend', window.backend)
        if backend.traffic_masking_target_uid is not None:
            # The empty sentinel records a backend-owned lock whose recipient may
            # not yet be present in the freshly loaded GUI contact maps.
            self._traffic_masking_recipient      = ''
            self._traffic_masking_recipient_name = backend.traffic_masking_target_name
            return

        try:
            if self._bind_traffic_masking_to_current_selection():
                window.set_status(f'Traffic masking enabled for {self.traffic_masking_target_name()}')
        except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            window.set_status(str(error))

    def _disable_traffic_masking(self) -> None:
        """Disable traffic masking after user confirmation."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        try:
            # Backend state changes first; local state remains intact when the
            # disable command fails and traffic masking is still active.
            backend.set_traffic_masking(self._traffic_masking_recipient or '', False)
        except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            window.set_status(str(error))
            window.update_conversation_state()
            return

        self._clear_traffic_masking_recipient()
        if not self._sync_current_selection_after_traffic_masking_disabled():
            window.update_conversation_state()
            return
        window.set_status('Traffic masking disabled')
        window.update_conversation_state()

    def _enable_traffic_masking(self,
                                recipient      : str | GroupID,
                                recipient_name : str,
                                ) -> None:
        """Enable traffic masking for the recipient captured by the confirmation."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            window.set_status('Transmitter backend is not ready')
            return

        if self.traffic_masking_enabled():
            window.set_status(f'Traffic masking already enabled for {self.traffic_masking_target_name()}')
            window.update_conversation_state()
            return

        try:
            # Use the recipient captured by the confirmation instead of a
            # possibly changed current selection.
            backend.set_traffic_masking(recipient, True)
        except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            window.set_status(str(error))
            window.update_conversation_state()
            return

        self._traffic_masking_recipient      = recipient
        self._traffic_masking_recipient_name = recipient_name
        window.set_status(f'Traffic masking enabled for {self.traffic_masking_target_name()}')
        window.update_conversation_state()

    def _sync_current_selection_after_traffic_masking_disabled(self) -> bool:
        """Reselect the visible conversation after leaving traffic masking mode."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None or not self.current_selection_allows_traffic_masking():
            return True
        recipient = cast(str | GroupID, window.selected_backend_recipient())
        try:
            # Disabling traffic masking lifts the backend selection lock, so make
            # Receiver follow the conversation that remains visible in the GUI.
            if isinstance(recipient, GroupID):
                backend.select_group(recipient)
            else:
                backend.select_contact(recipient)
        except (KeyError, OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            window.set_status(str(error))
            return False
        return True
