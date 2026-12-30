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

from dataclasses import dataclass, replace
from typing import cast, Optional as O, Protocol, runtime_checkable, Self, TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QAbstractItemView, QMainWindow, QMenu, QWidget

from src.common.statics import KexStatus
from src.gui.common.theme.colors import (
    accent_palette,
    BG_1_PANEL,
    BG_INPUT_FIELD,
    CARD_OUTLINE,
    contrast_color,
    CONTROL_BACKGROUND,
    CONTROL_PRESSED,
    grayscale_contrast_color,
    TEXT_MUTED,
    TEXT_NORMAL,
    WHITE,
)
from src.gui.common.theme.dark_theme import apply_dark_theme
from src.gui.common.theme.qss import scrollbar_qss
from src.gui.transmitter.common import configure_round_help_button
from src.gui.transmitter.settings.settings_models import GuiDisplaySettings
from src.gui.transmitter.statics import DEFAULT_MESSAGE_TEXT_CONTRAST, MESSAGE_TEXT_BACKGROUND_GRAY

if TYPE_CHECKING:
    from src.database.db_settings import Settings
    from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow


def _as_transmitter_window(mixin: 'AppearanceMixin') -> 'TransmitterMainWindow':
    """Resolve the concrete owner of the widgets refreshed by this mixin."""
    return cast('TransmitterMainWindow', cast(object, mixin))


@runtime_checkable
class AccentColorAware(Protocol):
    """Widget contract for embedded workflows that can refresh their accent."""

    def set_accent_color(self, accent_color: str) -> None:
        """Apply a new accent color to the workflow."""


@dataclass(frozen=True, slots=True)
class DisplaySettingChanges:
    """Display-setting fields whose values differ from the active snapshot."""
    accent                 : bool
    profile_address_scope  : bool
    contact_address_scope  : bool
    group_identifier_scope : bool

    @classmethod
    def between(cls,
                previous : GuiDisplaySettings,
                current  : GuiDisplaySettings,
                ) -> Self:
        """Compare two display-setting snapshots."""
        return cls(accent                 = previous.accent_color                      != current.accent_color,
                   profile_address_scope  = previous.show_truncated_profile_address_in != current.show_truncated_profile_address_in,
                   contact_address_scope  = previous.show_truncated_address_in         != current.show_truncated_address_in,
                   group_identifier_scope = previous.show_group_id_in                  != current.show_group_id_in)


class AppearanceMixin:
    """Display settings, accent theme, and local style helpers."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      GUI state and display snapshots                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self) -> None:
        """Create the explicit boundary for controls constructed by the host."""
        super().__init__()

        self._display_settings                : GuiDisplaySettings = GuiDisplaySettings()
        self._appearance_controls_ready       : bool               = False
        self._message_input_placeholder_muted : bool               = False

    def mark_appearance_controls_ready(self) -> None:
        """Allow accent refreshes after the host has created its full widget graph."""
        self._appearance_controls_ready = True

    def set_display_settings(self, display_settings: GuiDisplaySettings) -> None:
        """Replace the authenticated GUI display preferences owned by this mixin."""
        self._display_settings = display_settings

    @staticmethod
    def load_display_settings(settings: Settings) -> GuiDisplaySettings:
        """Load display settings from the authenticated settings database."""
        return GuiDisplaySettings.from_settings(settings)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_accent_theme(self, accent_color: str) -> None:
        """Apply the selected GUI accent color to the Transmitter widget tree."""
        local_root = cast(QWidget, cast(object, self))
        theme_root = self._theme_root()

        # Theme the outer application shell, then the embedded page when they are distinct roots.
        apply_dark_theme(theme_root, accent_color)
        if theme_root is not local_root:
            apply_dark_theme(local_root, accent_color)
        self._refresh_accent_sensitive_controls()

    def _theme_root(self) -> QWidget:
        """Return the embedded Transmitter root, not the local-test wrapper."""
        local_root = cast(QWidget, cast(object, self))
        widget: O[QWidget] = local_root
        while widget is not None:
            if isinstance(widget, QMainWindow):
                return widget
            widget = widget.parentWidget()
        return local_root

    def active_accent_color(self) -> str:
        """Return the active GUI accent color."""
        return accent_palette(self._display_settings.accent_color)[0]

    def _accent_highlight_color(self) -> str:
        """Return the active GUI accent highlight color."""
        return accent_palette(self._display_settings.accent_color)[1]

    def accent_muted_color(self) -> str:
        """Return the active GUI muted accent color."""
        return accent_palette(self._display_settings.accent_color)[2]

    def _refresh_accent_sensitive_controls(self) -> None:
        """Refresh local and dynamic styles that depend on the active accent."""
        window = _as_transmitter_window(self)
        if not self._appearance_controls_ready:
            return

        # Refresh text contrast and custom-painted transcript colors before repolishing controls.
        self.apply_message_text_contrast()

        # Dynamic-property and locally styled controls need an explicit Qt style repolish.
        for widget in (
                *window.appearance_header_controls,
                window.main_menu_button,
                window.system_log_button,
                window.add_menu_button,
                window.conversation_pane.psk_disclaimer_go_back_button,
                window.conversation_pane.psk_disclaimer_proceed_button,
                window.conversation_pane.add_contact_cancel_button,
                window.conversation_pane.add_contact_ok_button,
                window.conversation_pane.group_cancel_button,
                window.conversation_pane.group_submit_button,
                window.conversation_pane.key_exchange_ok_button,
                window.conversation_pane.return_button,
                window.verification_button,
                window.conversation_pane.traffic_masking_button,
                window.file_button,
                window.send_button,
                window.contacts_widget,
        ):
            self._refresh_widget_style(widget)

        # Existing popup windows do not inherit a later root stylesheet update automatically.
        for menu in window.appearance_popup_menus:
            if menu is not None:
                self.apply_popup_menu_theme(menu)

        # Repaint viewports and the completer after their owners and delegates have new colors.
        window.contacts_widget.viewport().update()
        window.message_view.viewport().update()
        self.apply_completion_popup_theme()

    def apply_completion_popup_theme(self) -> None:
        """Apply current accent styling to the composer completion popup."""
        window           = _as_transmitter_window(self)
        completion_popup = cast(QAbstractItemView, window.message_completer.popup())
        accent           = self.active_accent_color()
        accent_highlight = self._accent_highlight_color()
        accent_muted     = self.accent_muted_color()

        # Keep keyboard selection subdued while hover and press expose stronger accent states.
        completion_popup.setStyleSheet(f'''
            QAbstractItemView {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 6px;
                color: {TEXT_NORMAL};
                selection-background-color: {accent_muted};
                selection-color: {WHITE};
            }}
            QAbstractItemView::item {{
                min-height: 30px;
                padding: 6px 10px;
            }}
            QAbstractItemView::item:selected {{
                background: {accent_muted};
                color: {WHITE};
            }}
            QAbstractItemView::item:hover,
            QAbstractItemView::item:selected:hover {{
                background: {accent};
                color: {WHITE};
            }}
            QAbstractItemView::item:pressed,
            QAbstractItemView::item:selected:pressed {{
                background: {accent_highlight};
                color: {WHITE};
            }}
        ''')
        self._refresh_widget_style(completion_popup)
        completion_popup.viewport().update()

    def apply_popup_menu_theme(self, menu: QMenu) -> None:
        """Apply current accent styling to a native popup menu and its rows."""
        apply_dark_theme(menu, self._display_settings.accent_color)
        self._refresh_widget_style(menu)

        # Native popup children may already have polished against the previous application theme.
        for child in menu.findChildren(QWidget):
            self._refresh_widget_style(child)

    def _refresh_round_help_button_accents(self) -> None:
        """Refresh compact help buttons that use local round styling."""
        window = _as_transmitter_window(self)
        configure_round_help_button(window.conversation_pane.add_contact_help_button,
                                    'addContactHelpButton',
                                    self._display_settings.accent_color)
        configure_round_help_button(window.conversation_pane.key_exchange_help_button,
                                    'keyExchangeHelpButton',
                                    self._display_settings.accent_color)

    def _message_text_contrast(self) -> int:
        """Return the saved transcript/composer contrast."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is None:
            return DEFAULT_MESSAGE_TEXT_CONTRAST

        return int(backend.settings.message_text_contrast)

    def message_text_color(self) -> str:
        """Return the current transcript/composer text color."""
        return grayscale_contrast_color(self._message_text_contrast(), MESSAGE_TEXT_BACKGROUND_GRAY)

    def message_timestamp_color(self) -> str:
        """Return transcript timestamp color, capped below full message contrast."""
        return grayscale_contrast_color(min(self._message_text_contrast(), 50), MESSAGE_TEXT_BACKGROUND_GRAY)

    def message_bubble_text_color(self, background: str) -> str:
        """Return message text contrast relative to its actual bubble background."""
        return contrast_color(self._message_text_contrast(), background)

    def message_bubble_timestamp_color(self, background: str) -> str:
        """Return capped metadata contrast relative to its actual bubble background."""
        return contrast_color(min(self._message_text_contrast(), 50), background)

    def _message_selection_text_color(self) -> str:
        """Return selected message text color with the same contrast over accent."""
        return contrast_color(self._message_text_contrast(), self.active_accent_color())

    def message_html(self, html_fragment: str) -> str:
        """Wrap transcript HTML with the current contrast color."""
        return f'<div style="color:{self.message_text_color()};">{html_fragment}</div>'

    @staticmethod
    def no_conversation_selected_html() -> str:
        """Return the muted no-selection transcript placeholder."""
        return f'<span style="color:{TEXT_MUTED};">No conversation selected.</span>'

    def apply_message_text_contrast(self) -> None:
        """Apply saved text contrast to transcript and composer widgets."""
        window = _as_transmitter_window(self)
        window.message_view.set_emoji_contrast(self._message_text_contrast())

        color            = self.message_text_color()
        selection_color  = self._message_selection_text_color()
        accent           = self.active_accent_color()
        accent_highlight = self._accent_highlight_color()
        selection_style  = f'selection-background-color: {accent}; selection-color: {selection_color};'
        window.message_view.setStyleSheet(f'''
            QTextEdit {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 6px;
                color: {color};
                padding: 8px;
                {selection_style}
            }}
            QTextEdit:focus {{
                border: 1px solid {accent_highlight};
            }}
            {scrollbar_qss('QTextEdit', self._display_settings.accent_color)}
        ''')
        self._apply_message_input_style()

    def _apply_message_input_style(self) -> None:
        """Apply composer text and placeholder colors."""
        window            = _as_transmitter_window(self)
        color             = self.message_text_color()
        selection_color   = self._message_selection_text_color()
        selection_style   = f'selection-background-color: {self.active_accent_color()}; selection-color: {selection_color};'
        placeholder_color = TEXT_MUTED if self._message_input_placeholder_muted else color
        window.message_input.setStyleSheet(f'''
            QPlainTextEdit {{
                background: {BG_INPUT_FIELD};
                border: 1px solid {CARD_OUTLINE};
                border-radius: 6px;
                color: {color};
                min-height: 36px;
                padding: 4px 10px;
                placeholder-text-color: {placeholder_color};
                {selection_style}
            }}
            QPlainTextEdit:focus {{
                border: 1px solid {self._accent_highlight_color()};
            }}
        ''')

    def set_message_input_placeholder(self,
                                      text  : str,
                                      muted : bool = False,
                                      ) -> None:
        """Set the composer placeholder and refresh its placeholder color."""
        window = _as_transmitter_window(self)
        self._message_input_placeholder_muted = muted
        window.message_input.setPlaceholderText(text)
        self._apply_message_input_style()

    def set_verification_button_style(self, text_color: str) -> None:
        """Apply neutral interaction colors while preserving trust-level text color."""
        window = _as_transmitter_window(self)
        window.verification_button.setStyleSheet(f'''
            QPushButton#keyVerificationButton {{
                background: {BG_INPUT_FIELD};
                border: 0;
                border-radius: 6px;
                color: {text_color};
                font-size: 20px;
                font-weight: 700;
                max-width: 36px;
                min-height: 34px;
                min-width: 36px;
                padding: 0;
            }}
            QPushButton#keyVerificationButton:hover {{
                background: {CONTROL_BACKGROUND};
                color: {text_color};
            }}
            QPushButton#keyVerificationButton:pressed {{
                background: {CONTROL_PRESSED};
                color: {text_color};
            }}
            QPushButton#keyVerificationButton:disabled {{
                background: {BG_1_PANEL};
                color: {TEXT_MUTED};
            }}
        ''')

    @staticmethod
    def _refresh_widget_style(widget: QWidget) -> None:
        """Repolish a widget after an ancestor stylesheet changes."""
        widget.style().unpolish(widget)
        widget.style().polish(widget)
        widget.update()

    @staticmethod
    def set_widget_property(widget : QWidget,
                            name   : str,
                            value  : str
                            ) -> None:
        """Set a dynamic Qt property and refresh stylesheet matching."""
        if widget.property(name) == value:
            return

        widget.setProperty(name, value)
        AppearanceMixin._refresh_widget_style(widget)

    def set_contacts_property(self, name: str, value: str) -> None:
        """Set a dynamic contact-list property and repaint the item viewport."""
        window = _as_transmitter_window(self)
        self.set_widget_property(window.contacts_widget, name, value)
        window.contacts_widget.viewport().update()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def apply_display_settings(self, display_settings: GuiDisplaySettings) -> None:
        """Persist and apply Transmitter presentation settings."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if self._display_settings == display_settings:
            return

        # Traffic masking freezes accent changes that would alter observable UI traffic.
        if (self._display_settings.accent_color != display_settings.accent_color
                and backend is not None
                and backend.settings.traffic_masking):
            display_settings = replace(
                display_settings, accent_color=self._display_settings.accent_color)

        changes = DisplaySettingChanges.between(self._display_settings, display_settings)

        # Store every presentation preference in the encrypted Settings object.
        if backend is not None:
            persisted_values = (
                ('show_truncated_profile_address_in', display_settings.show_truncated_profile_address_in.value),
                ('show_truncated_address_in',         display_settings.show_truncated_address_in.value),
                ('show_group_id_in',                  display_settings.show_group_id_in.value),
                ('double_space_action',               display_settings.double_space_action),
                ('accent_color',                      display_settings.accent_color),
            )
            for key, value in persisted_values:
                if str(backend.settings.get_setting_value(key)) != value:
                    backend.change_system_setting(key, value)

        # Save the display settings before updating the widgets that use them.
        self._display_settings = display_settings

        self._apply_display_setting_changes(changes, display_settings)
        self._refresh_recipient_row_displays()
        self._refresh_selected_recipient_display()

    def _apply_display_setting_changes(self,
                                       changes          : DisplaySettingChanges,
                                       display_settings : GuiDisplaySettings,
                                       ) -> None:
        """Apply new visibility settings and accent color to the backend and widgets."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        # Profile visibility has a separate navigation model that must be rebuilt immediately.
        if changes.profile_address_scope:
            if backend is not None:
                backend.set_profile_address_scope(display_settings.show_truncated_profile_address_in)
            window.refresh_profiles()

        # Contact and group scope changes feed the shared recipient-row rebuild below.
        if changes.contact_address_scope and backend is not None:
            backend.set_contact_address_scope(display_settings.show_truncated_address_in)
        if changes.group_identifier_scope and backend is not None:
            backend.set_group_id_scope(display_settings.show_group_id_in)

        # Apply the new accent to the window and any open overlays.
        if changes.accent:
            self._apply_accent_color(display_settings.accent_color)

    def _apply_accent_color(self, accent_color: str) -> None:
        """Apply one accepted accent color to all live accent-aware surfaces."""
        window  = _as_transmitter_window(self)
        backend = window.backend
        if backend is not None:
            backend.set_accent_color(accent_color)

        # Refresh the root theme before repainting locally styled controls and overlays.
        self.apply_accent_theme(accent_color)
        window.accent_color_changed.emit(accent_color)
        self._refresh_round_help_button_accents()

        # Concrete embedded workflows expose accent refresh only when they own local styling.
        for dialog in (window.active_add_contact_dialog, window.active_profile_selection_dialog,
                       window.active_key_exchange_dialog, window.active_group_dialog):
            if isinstance(dialog, AccentColorAware):
                dialog.set_accent_color(accent_color)

        window.onion_service_restart.set_accent_color(accent_color)
        window.set_key_verification_accent(accent_color)

        # Detached overlays retain their own stylesheet and must be updated individually.
        for overlay in window.appearance_overlays:
            overlay.set_accent_color(accent_color)

    def _refresh_recipient_row_displays(self) -> None:
        """Rebuild contact-list titles and metadata from the active display settings."""
        window = _as_transmitter_window(self)
        for row in range(window.contacts_widget.count()):
            item     = window.contacts_widget.item(row)
            selector = str(item.data(Qt.ItemDataRole.UserRole))

            # Pseudo-contact, group, and contact rows derive metadata from different sources.
            if window.is_add_contact_placeholder_address(selector):
                window.set_add_contact_placeholder_item_display(item)
                continue
            if window.is_group_selector(selector):
                window.set_group_item_display(item, window.groups_by_id[window.group_id_from_selector(selector)])
                continue
            window.set_contact_item_display(item, window.contacts_by_address[selector])

        window.contacts_widget.viewport().update()

    def _refresh_selected_recipient_display(self) -> None:
        """Rerender the active conversation header after display-setting changes."""
        window           = _as_transmitter_window(self)
        selected_address = window.selected_address
        if selected_address is not None and not window.is_special_window_address(selected_address):
            # Groups have no key-exchange state and can render directly from their cached display.
            if window.is_group_selector(selected_address):
                window.render_selected_group(window.groups_by_id[window.group_id_from_selector(selected_address)])
                return
            selected_contact = window.contacts_by_address[selected_address]
            # Preserve the key-exchange header while its embedded workflow is still active.
            if window.active_key_exchange_dialog is not None and selected_contact.kex_status == KexStatus.PUB_KEY_PENDING:
                window.render_key_exchange_header(selected_contact)
            else:
                window.render_selected_contact(selected_contact)
