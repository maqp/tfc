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

from typing import cast, Literal, Optional as O, TYPE_CHECKING, TypeAlias

from PySide6.QtCore import QEvent, QModelIndex, QObject, QPersistentModelIndex, QStringListModel, Qt
from PySide6.QtGui import QTextCursor, QKeyEvent, QMouseEvent
from PySide6.QtWidgets import QAbstractItemView, QCompleter

from src.common.exceptions import SoftError, ValidationError
from src.common.statics import TxCommand
from src.gui.transmitter.main_window.conversation_pane.contact_setting_state import (
    contact_setting_enabled,
    FILE_RECEPTION_COMMAND_MODES,
    contact_setting_values,
)
from src.gui.transmitter.statics import COMPOSER_COMMAND_IDENTIFIERS, COMPOSER_COMMANDS_WITH_ARGUMENT_SPACE, TM_CANCEL_LINK_PREFIX

if TYPE_CHECKING:
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


CompletionContext: TypeAlias = Literal[
    'commands', 'message_recipients', 'remove_logs_recipients', 'remove_recipients'
]


def _as_transmitter_window(mixin: 'ComposerCompletionMixin') -> 'TransmitterMainWindow':
    """Narrow the completion mixin to its concrete Transmitter window host."""
    return cast('TransmitterMainWindow', cast(object, mixin))


class ComposerCompleter(QCompleter):
    """Complete recipient commands using addresses and group IDs."""

    def __init__(self,
                 model  : QStringListModel,
                 parent : QObject,
                 ) -> None:
        """Initialize the native completer and its recipient command bindings."""
        super().__init__(model, parent)
        self.recipient_commands: dict[str, str] = {}

    # noinspection PyPep8Naming
    def pathFromIndex(self, index: QModelIndex | QPersistentModelIndex) -> str:
        """Return the command text to insert on keyboard or mouse selection."""
        completion = super().pathFromIndex(index)
        return self.recipient_commands.get(completion, completion)


class ComposerCompletionMixin:
    """Composer completion data and completion-popup keyboard handling."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Completion Vocabulary                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Initialize completion lists before recipient data becomes available."""
        super().__init__()
        self._command_completions               : list[str]            = []
        self._message_recipient_completions     : list[str]            = []
        self._remove_recipient_completions      : list[str]            = []
        self._remove_logs_recipient_completions : list[str]            = []
        self._message_completion_context        : O[CompletionContext] = None

    def refresh_message_completions(self) -> None:
        """Refresh composer command completions."""
        window = _as_transmitter_window(self)

        # Build the fixed command vocabulary independently of recipient state.
        command_completions = [self._format_command_completion(identifier)
                               for identifier in COMPOSER_COMMAND_IDENTIFIERS]
        command_completions += ['//',
                                f'/{TxCommand.PASSWD} tx',
                                f'/{TxCommand.PASSWD} rx']

        message_recipient_completions     : list[str] = []
        remove_recipient_completions      : list[str] = []
        remove_logs_recipient_completions : list[str] = []

        selected_address = window.selected_address
        selected_contact = window.contacts_by_address.get(selected_address) if selected_address is not None else None

        for command_name in (TxCommand.LOGGING, TxCommand.STORE, TxCommand.NOTIFY):
            values = contact_setting_values(command_name,
                                            window.contacts_by_address.values(),
                                            window.groups_by_id.values())

            if command_name == TxCommand.STORE:
                selected_mode = contact_setting_enabled(command_name, selected_contact) if selected_contact is not None else None
                for state, mode in FILE_RECEPTION_COMMAND_MODES.items():
                    if selected_mode is not None and selected_mode != mode:
                        command_completions.append(f'/{command_name} {state}')
                    if values and any(value != mode for value in values):
                        command_completions.append(f'/{command_name} {state} all')
                continue

            if selected_contact is not None:
                state = 'off' if contact_setting_enabled(command_name, selected_contact) else 'on'
                command_completions.append(f'/{command_name} {state}')

            if values and not all(values):
                command_completions.append(f'/{command_name} on all')
            if values and any(values):
                command_completions.append(f'/{command_name} off all')

        prefix_counts: dict[str, int] = {}
        for contact in window.contacts_by_address.values():
            prefix = contact.address[:5]
            prefix_counts[prefix] = prefix_counts.get(prefix, 0) + 1

        # Map each visible recipient label to an address or group ID.
        recipients: dict[str, str] = {}
        for contact in sorted(window.contacts_by_address.values(), key=lambda row: row.nick.casefold()):
            recipients[f'{contact.nick} ({contact.address})'] = contact.address

            prefix = contact.address[:5]
            if prefix_counts[prefix] == 1:
                recipients[f'{prefix} ({contact.nick}, {contact.address})'] = contact.address

        for group in sorted(window.groups_by_id.values(), key=lambda row: row.name.casefold()):
            recipients[f'{group.name} (group {group.group_id})'] = window.group_selector(group.group_id)

        completion_commands: dict[str, str] = {}
        for command, suffix, completions in ((TxCommand.MSG,    ' ', message_recipient_completions),
                                             (TxCommand.RM,     '',  remove_recipient_completions),
                                             (TxCommand.RMLOGS, '',  remove_logs_recipient_completions)):
            for label, recipient in recipients.items():
                completion = f'/{command} {label}{suffix}'
                completions.append(completion)
                completion_commands[completion] = f'/{command} {recipient}{suffix}'

        self._command_completions               = command_completions
        self._message_recipient_completions     = message_recipient_completions
        self._remove_recipient_completions      = remove_recipient_completions
        self._remove_logs_recipient_completions = remove_logs_recipient_completions
        self._message_completion_context        = None

        window.message_completer.recipient_commands = completion_commands
        self.update_message_completion_context(window.message_input.toPlainText())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Completion Context                                │
    # └───────────────────────────────────────────────────────────────────────────┘

    def update_message_completion_context(self, text: str) -> None:
        """Show command-specific recipients only after a complete command prefix."""
        window = _as_transmitter_window(self)
        if window.message_input.is_forwarding_message:
            window.message_completion_model.setStringList([])
            cast(QAbstractItemView, window.message_completer.popup()).hide()
            self._message_completion_context = None
            return

        if text.startswith(f'/{TxCommand.MSG} '):
            context     = 'message_recipients'  # type: CompletionContext
            completions = self._message_recipient_completions
        elif text.startswith(f'/{TxCommand.RMLOGS} '):
            context     = 'remove_logs_recipients'
            completions = self._remove_logs_recipient_completions
        elif text.startswith(f'/{TxCommand.RM} '):
            context     = 'remove_recipients'
            completions = self._remove_recipient_completions
        else:
            context     = 'commands'
            completions = self._command_completions

        if self._message_completion_context != context:
            window.message_completion_model.setStringList(completions)
            self._message_completion_context = context

        completer     = window.message_completer
        message_input = window.message_input

        # Hide the recipient suggestions once a complete command has been entered.
        if not message_input.document().isModified() and text in completer.recipient_commands.values():
            return

        popup = cast(QAbstractItemView, completer.popup())
        completer.setCompletionPrefix(text)
        if (text.startswith('/')
                and '\n' not in text
                and text not in completions
                and text not in completer.recipient_commands.values()
                and message_input.hasFocus()):
            # Widen the caret rectangle because Qt uses the anchor's width for the popup.
            anchor     = message_input.cursorRect().translated(message_input.viewport().pos())
            rows_width = popup.sizeHintForColumn(0) + popup.verticalScrollBar().sizeHint().width() + 2 * popup.frameWidth()

            anchor.moveLeft(0)
            anchor.setWidth(max(message_input.width(), rows_width))
            completer.complete(anchor)
        else:
            popup.hide()

    @staticmethod
    def _format_command_completion(command_identifier: str) -> str:
        """Return a slash-prefixed composer command completion."""
        suffix = ' ' if command_identifier in COMPOSER_COMMANDS_WITH_ARGUMENT_SPACE else ''
        return f'/{command_identifier}{suffix}'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Composer Event Handling                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    # noinspection PyPep8Naming
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        """Accept highlighted composer completions without sending them."""
        window = _as_transmitter_window(self)
        if self._handle_transcript_mouse_event(watched, event):
            return True

        try:
            message_completer = window.message_completer
            message_input     = window.message_input
            completion_popup  = cast(QAbstractItemView, message_completer.popup())
        except RuntimeError:
            return QObject.eventFilter(window, watched, event)

        if (watched in (completion_popup, message_input)
                and event.type() == QEvent.Type.KeyPress
                and completion_popup.isVisible()
                and cast(QKeyEvent, event).key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)):
            completion = self._current_message_completion()
            if completion:
                self._insert_message_completion(completion)
                event.accept()
                return True

        return QObject.eventFilter(window, watched, event)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Transcript Link Handling                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _handle_transcript_mouse_event(self, watched: QObject, event: QEvent) -> bool:
        """Show link affordance and handle clicked transcript controls."""
        window   = _as_transmitter_window(self)
        viewport = window.messages_viewport
        if watched is not viewport:
            return False

        if event.type() == QEvent.Type.Leave:
            viewport.unsetCursor()
            return False

        if event.type() not in (QEvent.Type.MouseMove, QEvent.Type.MouseButtonRelease):
            return False
        mouse_event = cast(QMouseEvent, event)
        if (event.type() == QEvent.Type.MouseButtonRelease
                and mouse_event.button() != Qt.MouseButton.LeftButton):
            return False
        try:
            position = mouse_event.position().toPoint()
            anchor   = window.message_view.anchorAt(position)
        except RuntimeError:
            return False

        if event.type() == QEvent.Type.MouseMove:
            if anchor.startswith(TM_CANCEL_LINK_PREFIX):
                viewport.setCursor(Qt.CursorShape.PointingHandCursor)
            else:
                viewport.unsetCursor()
            return False

        if not anchor:
            return False
        try:
            handled = window.handle_message_anchor(anchor)
        except (OSError, RuntimeError, SoftError, ValidationError, ValueError) as error:
            window.set_status(str(error))
            event.accept()
            return True
        if not handled:
            return False

        event.accept()
        return True

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Completion Insertion                              │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _current_message_completion(self) -> str:
        """Return the highlighted row or Qt's current completion."""
        message_completer = _as_transmitter_window(self).message_completer
        popup             = cast(QAbstractItemView, message_completer.popup())
        current_index     = popup.currentIndex()
        if current_index.isValid():
            return str(current_index.data(Qt.ItemDataRole.DisplayRole))
        return message_completer.currentCompletion()

    def _insert_message_completion(self, completion: str) -> None:
        """Insert the command text already resolved for the displayed name."""
        window = _as_transmitter_window(self)
        popup  = cast(QAbstractItemView, window.message_completer.popup())

        completion = window.message_completer.recipient_commands.get(completion, completion)
        popup.hide()
        window.message_input.setPlainText(completion)
        window.message_input.moveCursor(QTextCursor.MoveOperation.End)
