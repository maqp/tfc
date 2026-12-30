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

from collections.abc import Callable
from typing import cast, Literal, Optional as O, TYPE_CHECKING, TypeAlias

from PySide6.QtCore import QPoint, Qt, Signal
from PySide6.QtWidgets import QGridLayout, QHBoxLayout, QLabel, QLineEdit, QScrollArea, QVBoxLayout, QWidget

from src.common.exceptions import SoftError
from src.common.statics import MAX_PASSWORD_INPUT_LENGTH
from src.gui.common.theme.colors import (
    BG_NESTED_PANEL,
    CARD_INPUT,
    CARD_OUTLINE,
    DISABLED_BACKGROUND,
    POPOVER_BACKGROUND,
    TEXT_CAUTION,
    TEXT_NORMAL,
    TEXT_SECONDARY,
    WHITE,
)
from src.gui.common.widgets.buttons import ActionButton, ButtonStyle
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.settings.settings_models import SettingChangePreview

if TYPE_CHECKING:
    from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


ArrowAlignment : TypeAlias = Literal['left', 'center', 'right']
ArrowEdge      : TypeAlias = Literal['top', 'bottom']


class ActionAuthenticationPopover(PopoverBase):
    """Current-master-password prompt anchored to a sensitive action control."""

    submitted = Signal(str)

    ARROW_HEIGHT = 12
    ARROW_WIDTH  = 22
    ARROW_MARGIN = 42

    BORDER_RADIUS   = 8
    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH = 420

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent          : QWidget,
                 *,
                 arrow_edge      : ArrowEdge,
                 arrow_alignment : ArrowAlignment,
                 description     : str = '',
                 changes         : tuple[SettingChangePreview, ...] = (),
                 background      : str = POPOVER_BACKGROUND,
                 ) -> None:
        """Create a configurable action authentication popover."""
        self.ARROW_EDGE        = arrow_edge
        self.BUBBLE_BACKGROUND = background

        self.arrow_alignment: ArrowAlignment = arrow_alignment

        arrow_tip_x = self._preferred_arrow_x(self.POPOVER_WIDTH)
        super().__init__(parent,
                         title       = 'Authenticate action',
                         object_name = 'actionAuthenticationPopover',
                         arrow_tip_x = arrow_tip_x)

        # Preserve public preview/control attributes used by action-specific callers and tests.
        self.change_names    : list[QLabel] = []
        self.previous_values : list[QLabel] = []
        self.new_values      : list[QLabel] = []

        self.password_input : QLineEdit = QLineEdit()
        self.status_label   : QLabel    = QLabel('')

        self.cancel_button       : ActionButton = ActionButton('Cancel')
        self.authenticate_button : ActionButton = ActionButton('Authenticate')

        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(self._style_sheet())
        self._create_content(description, changes)
        self.password_input.setFocus()

    @staticmethod
    def _style_sheet() -> str:
        """Return styling for authentication text, previews, and password input."""
        return f'''
            QWidget#actionAuthenticationPopover,
            QWidget#actionAuthenticationPopover QWidget[role="actionAuthenticationActions"],
            QWidget#actionAuthenticationPopover QWidget[role="actionAuthenticationChange"] {{
                background: transparent;
            }}
            QWidget#actionAuthenticationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#actionAuthenticationPopover QLabel#mutedLabel,
            QWidget#actionAuthenticationPopover QLabel[role="previousValue"] {{
                color: {TEXT_SECONDARY};
            }}
            QWidget#actionAuthenticationPopover QLabel[role="changeArrow"] {{
                color: {TEXT_SECONDARY};
                font-size: 18px;
            }}
            QWidget#actionAuthenticationPopover QScrollArea,
            QWidget#actionAuthenticationPopover QScrollArea > QWidget,
            QWidget#actionAuthenticationPopover QScrollArea > QWidget > QWidget {{
                background: transparent;
                border: 0;
            }}
            QWidget#actionAuthenticationPopover QLineEdit {{
                background: {BG_NESTED_PANEL};
                border: 1px solid {DISABLED_BACKGROUND};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                min-height: 34px;
                padding: 4px 10px;
                selection-background-color: {CARD_INPUT};
                selection-color: {WHITE};
            }}
        '''

    def _create_content(self,
                        description : str,
                        changes     : tuple[SettingChangePreview, ...],
                        ) -> None:
        """Create the title, optional context, password prompt, and actions."""
        # Reserve space only on the edge where the bubble arrow joins the surface.
        top_margin    = self.ARROW_HEIGHT + 20 if self.ARROW_EDGE == 'top' else 20
        bottom_margin = self.ARROW_HEIGHT + 20 if self.ARROW_EDGE == 'bottom' else 20

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, top_margin, 22, bottom_margin)
        layout.setSpacing(12)

        title = QLabel('Authenticate action')
        title.setObjectName('pageTitle')
        layout.addWidget(title)

        if description:
            description_label = QLabel(description)
            description_label.setTextFormat(Qt.TextFormat.PlainText)
            description_label.setObjectName('mutedLabel')
            description_label.setWordWrap(True)
            layout.addWidget(description_label)

        if changes:
            layout.addWidget(self._create_change_summary(changes))

        self._create_password_prompt(layout)
        self._create_actions(layout)

    def _create_change_summary(self, changes: tuple[SettingChangePreview, ...]) -> QScrollArea:
        """Create a bounded scroll area containing protected value changes."""
        changes_container = QWidget()
        changes_container.setProperty('role', 'actionAuthenticationChange')
        changes_layout = QVBoxLayout(changes_container)
        changes_layout.setContentsMargins(0, 0, 0, 0)
        changes_layout.setSpacing(8)

        for change in changes:
            changes_layout.addWidget(self._create_change_preview(change))

        # Bound large change sets while retaining every row in scroll content.
        changes_container.adjustSize()
        changes_scroll = QScrollArea()
        changes_scroll.setWidgetResizable(True)
        changes_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        changes_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        changes_scroll.setFixedHeight(min(changes_container.sizeHint().height() + 2, 180))
        changes_scroll.setWidget(changes_container)
        return changes_scroll

    def _create_change_preview(self, change: SettingChangePreview) -> QWidget:
        """Create one named previous-to-new value comparison."""
        change_widget = QWidget()
        change_widget.setProperty('role', 'actionAuthenticationChange')
        change_layout = QGridLayout(change_widget)
        change_layout.setContentsMargins(0, 0, 0, 2)
        change_layout.setHorizontalSpacing(12)
        change_layout.setVerticalSpacing(4)

        name = QLabel(change.name)
        name.setTextFormat(Qt.TextFormat.PlainText)
        change_layout.addWidget(name, 0, 0, 1, 3)

        previous = QLabel(change.previous)
        previous.setTextFormat(Qt.TextFormat.PlainText)
        previous.setProperty('role', 'previousValue')
        previous.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        change_layout.addWidget(previous, 1, 0)

        arrow = QLabel('→')
        arrow.setProperty('role', 'changeArrow')
        arrow.setAlignment(Qt.AlignmentFlag.AlignCenter)
        change_layout.addWidget(arrow, 1, 1)

        new = QLabel(change.new)
        new.setTextFormat(Qt.TextFormat.PlainText)
        change_layout.addWidget(new, 1, 2)

        # Give old and new values equal expansion around the fixed center arrow.
        change_layout.setColumnStretch(0, 1)
        change_layout.setColumnStretch(2, 1)

        # Retain label references for action-specific inspection and live updates.
        self.change_names.append(name)
        self.previous_values.append(previous)
        self.new_values.append(new)
        return change_widget

    def _create_password_prompt(self, layout: QVBoxLayout) -> None:
        """Configure the current-password input and hidden status line."""
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_input.setPlaceholderText('Current master password')
        self.password_input.returnPressed.connect(self._submit)
        layout.addWidget(self.password_input)

        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.TextFormat.PlainText)
        self.status_label.hide()
        layout.addWidget(self.status_label)

    def _create_actions(self, layout: QVBoxLayout) -> None:
        """Create cancellation and authentication actions."""
        actions = QWidget()
        actions.setProperty('role', 'actionAuthenticationActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)
        self.authenticate_button.clicked.connect(self._submit)
        actions_layout.addWidget(self.authenticate_button)
        layout.addWidget(actions)

    def preferred_arrow_x(self) -> int:
        """Return the requested arrow location for the current width."""
        return self._preferred_arrow_x(self.width())

    def _preferred_arrow_x(self, width: int) -> int:
        """Return the local arrow location for the configured alignment."""
        if self.arrow_alignment == 'left':
            return self.ARROW_MARGIN
        if self.arrow_alignment == 'center':
            return width // 2
        return width - self.ARROW_MARGIN

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                       GUI submission and retry feedback                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def show_error(self, message: str) -> None:
        """Show an authentication error without closing the popover."""
        self.status_label.setText(message)
        self.status_label.setStyleSheet(f'background: transparent; color: {TEXT_CAUTION};')
        self.status_label.show()
        self.password_input.selectAll()
        self.password_input.setFocus()
        self.adjustSize()

    def _submit(self) -> None:
        """Reject oversized credentials before requesting authentication."""
        if len(self.password_input.text()) > MAX_PASSWORD_INPUT_LENGTH:
            self.show_error(f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
            return

        self.submitted.emit(self.password_input.text())


class ActionConfirmationPopover(PopoverBase):
    """Two-button fallback used when an action does not require a password."""

    confirm_requested = Signal()

    ARROW_HEIGHT = 12
    ARROW_WIDTH  = 22
    ARROW_MARGIN = 42

    BORDER_RADIUS   = 8
    BUBBLE_BORDER   = CARD_OUTLINE
    DRAW_ARROW_JOIN = True

    EMIT_REJECTED_ON_CLOSE = True
    POPOVER_WIDTH = 420

    def __init__(self,
                 parent          : QWidget,
                 *,
                 title           : str,
                 description     : str,
                 confirm_text    : str,
                 arrow_edge      : ArrowEdge,
                 arrow_alignment : ArrowAlignment,
                 background      : str = POPOVER_BACKGROUND,
                 ) -> None:
        """Create an anchored action confirmation with Cancel and confirm options."""
        self.ARROW_EDGE = arrow_edge
        self.BUBBLE_BACKGROUND = background
        self.arrow_alignment: ArrowAlignment = arrow_alignment
        super().__init__(parent,
                         title       = title,
                         object_name = 'actionConfirmationPopover',
                         arrow_tip_x = self._preferred_arrow_x(self.POPOVER_WIDTH))

        self.cancel_button  : ActionButton = ActionButton('Cancel')
        self.confirm_button : ActionButton = ActionButton(confirm_text, ButtonStyle.DESTRUCTIVE)

        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setFixedWidth(self.POPOVER_WIDTH)
        self.setStyleSheet(self._style_sheet())
        self._create_content(title, description)

    @staticmethod
    def _style_sheet() -> str:
        """Return styling for confirmation text and actions."""
        return f'''
            QWidget#actionConfirmationPopover,
            QWidget#actionConfirmationPopover QWidget[role="actionConfirmationActions"] {{
                background: transparent;
            }}
            QWidget#actionConfirmationPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#actionConfirmationPopover QLabel#mutedLabel {{
                color: {TEXT_SECONDARY};
            }}
        '''

    def _create_content(self,
                        title       : str,
                        description : str,
                        ) -> None:
        """Create confirmation context and the two dialog actions."""
        top_margin    = self.ARROW_HEIGHT + 20 if self.ARROW_EDGE == 'top' else 20
        bottom_margin = self.ARROW_HEIGHT + 20 if self.ARROW_EDGE == 'bottom' else 20

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, top_margin, 22, bottom_margin)
        layout.setSpacing(12)

        title_label = QLabel(title)
        title_label.setTextFormat(Qt.TextFormat.PlainText)
        title_label.setObjectName('pageTitle')
        layout.addWidget(title_label)
        description_label = QLabel(description)
        description_label.setTextFormat(Qt.TextFormat.PlainText)
        description_label.setObjectName('mutedLabel')
        description_label.setWordWrap(True)
        layout.addWidget(description_label)

        self._create_actions(layout)

    def _create_actions(self, layout: QVBoxLayout) -> None:
        """Create cancellation and destructive confirmation actions."""
        actions = QWidget()
        actions.setProperty('role', 'actionConfirmationActions')
        actions_layout = QHBoxLayout(actions)
        actions_layout.setContentsMargins(0, 4, 0, 0)
        actions_layout.setSpacing(10)
        actions_layout.addStretch(1)
        self.cancel_button.clicked.connect(self.reject)
        actions_layout.addWidget(self.cancel_button)
        self.confirm_button.clicked.connect(self.confirm_requested.emit)
        actions_layout.addWidget(self.confirm_button)
        layout.addWidget(actions)

    def preferred_arrow_x(self) -> int:
        """Return the requested arrow location for the current width."""
        return self._preferred_arrow_x(self.width())

    def _preferred_arrow_x(self, width: int) -> int:
        """Return the local arrow location for the configured alignment."""
        if self.arrow_alignment == 'left':
            return self.ARROW_MARGIN
        if self.arrow_alignment == 'center':
            return width // 2
        return width - self.ARROW_MARGIN


def position_action_authentication_popover(owner   : QWidget,
                                           popover : PopoverBase,
                                           anchor  : QWidget,
                                           ) -> None:
    """Position a bounded arrow popover exactly against its action control."""
    # Measure at the bounded width so wrapped content contributes the correct height.
    popover.adjustSize()
    width = min(popover.POPOVER_WIDTH, max(300, owner.width() - 16))
    popover.setFixedWidth(width)
    popover.adjustSize()
    height = popover.height()

    # Translate the anchor edge into owner coordinates before applying local arrow alignment.
    anchor_y = anchor.height() if popover.ARROW_EDGE == 'top' else 0
    anchor_tip = owner.mapFromGlobal(anchor.mapToGlobal(QPoint(anchor.width() // 2, anchor_y)))
    x = anchor_tip.x() - popover.preferred_arrow_x()
    x = max(8, min(x, max(8, owner.width() - width - 8)))
    y = anchor_tip.y() if popover.ARROW_EDGE == 'top' else anchor_tip.y() - height

    # Recalculate the local arrow tip after horizontal clamping moves the bubble.
    popover.move(x, y)
    popover.set_arrow_tip_x(anchor_tip.x() - x)
    if popover.isVisible():
        popover.raise_()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                 Backend authentication and pending action ownership       │
# └───────────────────────────────────────────────────────────────────────────┘

class ActionAuthenticationMixin:
    """Open and track one sensitive-action authentication popover."""

    def __init__(self) -> None:
        """Create empty authentication and confirmation popover state."""
        super().__init__()

        self._action_authentication_popover       : O[ActionAuthenticationPopover] = None
        self._action_authentication_owner         : O[QWidget]                     = None
        self._action_authentication_anchor        : O[QWidget]                     = None
        self._action_authentication_blocked_widget: O[QWidget]                     = None

        self._action_confirmation_popover        : O[ActionConfirmationPopover] = None
        self._action_confirmation_owner          : O[QWidget]                   = None
        self._action_confirmation_anchor         : O[QWidget]                   = None
        self._action_confirmation_blocked_widget : O[QWidget]                   = None

    def open_action_authentication(self,
                                   *,
                                   owner           : QWidget,
                                   anchor          : QWidget,
                                   on_authenticated: Callable[[], None],
                                   arrow_edge      : ArrowEdge,
                                   arrow_alignment : ArrowAlignment,
                                   description     : str                              = '',
                                   changes         : tuple[SettingChangePreview, ...] = (),
                                   background      : str                              = POPOVER_BACKGROUND,
                                   blocked_widget  : O[QWidget]                       = None,
                                   on_rejected     : O[Callable[[], None]]            = None,
                                   ) -> O[ActionAuthenticationPopover]:
        """Authenticate the current master password before invoking an action."""
        backend = cast('TransmitterMainWindow', cast(object, self)).backend
        if backend is None:
            return None
        authenticated_backend: TransmitterBackend = backend

        # Replace either prompt type so only one sensitive action remains pending.
        current = self._action_authentication_popover
        if current is not None:
            current.reject()
        current_confirmation = self._action_confirmation_popover
        if current_confirmation is not None:
            current_confirmation.reject()

        # Capture the owner, anchor, and blocked control as one active authentication request.
        popover = ActionAuthenticationPopover(owner,
                                               arrow_edge      = arrow_edge,
                                               arrow_alignment = arrow_alignment,
                                               description     = description,
                                               changes         = changes,
                                               background      = background)
        self._action_authentication_popover = popover
        self._action_authentication_owner = owner
        self._action_authentication_anchor = anchor
        self._action_authentication_blocked_widget = blocked_widget
        if blocked_widget is not None:
            blocked_widget.setEnabled(False)

        def authenticate(password: str) -> None:
            """Verify the password and invoke the captured action once."""
            if self._action_authentication_popover is not popover:
                return

            try:
                authenticated = authenticated_backend.authenticate_master_password(password)
            except (RuntimeError, SoftError) as error:
                popover.show_error(str(error))
                self.reposition_action_authentication_popover()
                return

            if not authenticated:
                popover.show_error('Invalid master password.')
                self.reposition_action_authentication_popover()
                return

            popover.accept()
            on_authenticated()

        def clear_closed_popover(_result: int) -> None:
            """Release this popover only if it remains the active prompt."""
            self._clear_action_authentication_popover(popover)

        # Bind callbacks to this exact popover so late signals cannot affect its replacement.
        popover.submitted.connect(authenticate)
        if on_rejected is not None:
            popover.rejected.connect(on_rejected)
        popover.finished.connect(clear_closed_popover)
        popover.show()
        self.reposition_action_authentication_popover()
        popover.raise_()
        return popover

    def open_action_confirmation(self,
                                 *,
                                 owner          : QWidget,
                                 anchor         : QWidget,
                                 on_confirmed   : Callable[[], None],
                                 title          : str,
                                 description    : str,
                                 confirm_text   : str,
                                 arrow_edge     : ArrowEdge,
                                 arrow_alignment: ArrowAlignment,
                                 background     : str                   = POPOVER_BACKGROUND,
                                 blocked_widget : O[QWidget]            = None,
                                 on_rejected    : O[Callable[[], None]] = None,
                                 ) -> ActionConfirmationPopover:
        """Open the non-password fallback confirmation for a sensitive action."""
        # Replace either prompt type so only one sensitive action remains pending.
        current = self._action_confirmation_popover
        if current is not None:
            current.reject()
        current_authentication = self._action_authentication_popover
        if current_authentication is not None:
            current_authentication.reject()

        # Track confirmation geometry and caller-owned disabled state just like authentication.
        popover = ActionConfirmationPopover(owner,
                                             title           = title,
                                             description     = description,
                                             confirm_text    = confirm_text,
                                             arrow_edge      = arrow_edge,
                                             arrow_alignment = arrow_alignment,
                                             background      = background)
        self._action_confirmation_popover = popover
        self._action_confirmation_owner = owner
        self._action_confirmation_anchor = anchor
        self._action_confirmation_blocked_widget = blocked_widget
        if blocked_widget is not None:
            blocked_widget.setEnabled(False)

        def confirm() -> None:
            """Close the confirmation before invoking the captured action."""
            if self._action_confirmation_popover is not popover:
                return

            popover.accept()
            on_confirmed()

        def clear_closed_popover(_result: int) -> None:
            """Release this popover only if it remains the active prompt."""
            self._clear_action_confirmation_popover(popover)

        # Bind callbacks to this exact popover so late signals cannot affect its replacement.
        popover.confirm_requested.connect(confirm)
        if on_rejected is not None:
            popover.rejected.connect(on_rejected)
        popover.finished.connect(clear_closed_popover)
        popover.show()
        self.reposition_action_confirmation_popover()
        popover.raise_()
        return popover

    def reposition_action_authentication_popover(self) -> None:
        """Keep the active authentication popover attached to its action control."""
        popover = self._action_authentication_popover
        owner   = self._action_authentication_owner
        anchor  = self._action_authentication_anchor
        if popover is None or owner is None or anchor is None:
            return
        position_action_authentication_popover(owner, popover, anchor)

    def reposition_action_confirmation_popover(self) -> None:
        """Keep the active fallback confirmation attached to its action control."""
        popover = self._action_confirmation_popover
        owner   = self._action_confirmation_owner
        anchor  = self._action_confirmation_anchor
        if popover is None or owner is None or anchor is None:
            return
        position_action_authentication_popover(owner, popover, anchor)

    def _clear_action_authentication_popover(self, popover: ActionAuthenticationPopover) -> None:
        """Release the active action authentication popover."""
        # Ignore a delayed finished signal from a prompt that has already been replaced.
        if self._action_authentication_popover is popover:
            self._action_authentication_popover = None
            self._action_authentication_owner   = None
            self._action_authentication_anchor  = None

            blocked_widget = self._action_authentication_blocked_widget
            self._action_authentication_blocked_widget = None
            if blocked_widget is not None:
                # Restore the caller's surface unless Qt deleted it with its owning dialog.
                try:
                    blocked_widget.setEnabled(True)
                except RuntimeError:
                    # Qt may already have deleted a blocked child with its owning surface.
                    pass

    def _clear_action_confirmation_popover(self, popover: ActionConfirmationPopover) -> None:
        """Release the active fallback confirmation popover."""
        # Ignore a delayed finished signal from a prompt that has already been replaced.
        if self._action_confirmation_popover is popover:
            self._action_confirmation_popover = None
            self._action_confirmation_owner   = None
            self._action_confirmation_anchor  = None

            blocked_widget = self._action_confirmation_blocked_widget
            self._action_confirmation_blocked_widget = None
            if blocked_widget is not None:
                # Restore the caller's surface unless Qt deleted it with its owning dialog.
                try:
                    blocked_widget.setEnabled(True)
                except RuntimeError:
                    # Qt may already have deleted a blocked child with its owning surface.
                    pass

    def dismiss_action_authentication_for_owner(self, owner: QWidget) -> None:
        """Dismiss action protection when its owning contact/settings surface closes."""
        anchor = self._action_authentication_anchor
        if anchor is owner or (anchor is not None and owner.isAncestorOf(anchor)):
            # Anchors are assigned and cleared together with their active prompt.
            cast(ActionAuthenticationPopover, self._action_authentication_popover).dismiss()

        confirmation_anchor = self._action_confirmation_anchor
        if (confirmation_anchor is owner
                or (confirmation_anchor is not None and owner.isAncestorOf(confirmation_anchor))):
            cast(ActionConfirmationPopover, self._action_confirmation_popover).dismiss()
