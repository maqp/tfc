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

from contextlib import ExitStack
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Callable
from unittest.mock import patch

from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest

from src.gui.local_testing.data_diode_sim import (
    DIODE_SETTINGS_FILE_NAME,
    DataDiodeBridge,
    DataDiodePanel,
    DataDiodeSettingsDialog,
    DataDiodeSimulatorSettings,
)
from tests.end_to_end.settings.data_diode_steps import (
    add_interface,
    click_button,
    close_diode_page,
    open_diode_page,
    remove_interface,
    wait_for_diode,
)


if TYPE_CHECKING:
    from tests.end_to_end.infrastructure.redundant_serial_steps import RedundantSerialJourney


# noinspection PyProtectedMember
def select_diode(panel: DataDiodePanel, index: int) -> None:
    """Click a numbered diode and check its name, device identity, count, and selected controls."""
    button = panel._diode_buttons.button(index)
    if button is None:
        raise AssertionError('The requested diode has no selection button')
    wait_for_diode('diode selection button to appear', button.isVisible)
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    interface = panel._interfaces[index]
    expected  = interface.name + ('' if interface.enabled else ' (disabled)')
    if (not button.isChecked() or panel._selected_diode != index
            or panel._interface_label.text() != expected
            or panel._interface_label.toolTip() != interface.serial_interface
            or button.toolTip() != interface.serial_interface
            or panel._diode_count.text() != f'{len(panel._interfaces)} diodes'):
        raise AssertionError(f'Diode selection mismatch: checked={button.isChecked()}, '
                             f'selected={panel._selected_diode}, name={panel._interface_label.text()!r}, '
                             f'expected={expected!r}, path={panel._interface_label.toolTip()!r}, '
                             f'device={interface.serial_interface!r}, button={button.toolTip()!r}, '
                             f'count={panel._diode_count.text()!r}')
    if panel._drop_button.isEnabled() != interface.enabled or panel._settings_button.isEnabled() != interface.enabled:
        raise AssertionError('The selected diode controls did not follow its enabled state')


# noinspection PyProtectedMember
def edit_fault_settings(panel    : DataDiodePanel,
                         settings : DataDiodeSimulatorSettings,
                         *,
                         save     : bool,
                         ) -> None:
    """Type all six fault controls in the real settings dialog and save or cancel the edit."""
    errors: list[Exception] = []

    # A nested Qt dialog must close even when its scheduled test callback fails.
    # noinspection PyProtectedMember
    def edit() -> None:
        """Fill the visible dialog inside its modal event loop."""
        dialogs = [dialog for dialog in panel.findChildren(DataDiodeSettingsDialog) if dialog.isVisible()]
        if len(dialogs) != 1:
            errors.append(AssertionError('Expected one visible diode settings dialog'))
            return
        dialog = dialogs[0]
        try:
            controls = (dialog._packet_drop_rate, dialog._error_rate,
                        dialog._min_error_bytes, dialog._max_error_bytes,
                        dialog._min_error_chunk_bytes, dialog._max_error_chunk_bytes)
            values = (settings.packet_drop_rate, settings.error_rate,
                      settings.min_error_bytes, settings.max_error_bytes,
                      settings.min_error_chunk_bytes, settings.max_error_chunk_bytes)
            for control, value in zip(controls, values, strict=True):
                control.setFocus()
                control.selectAll()
                QTest.keyClicks(control, str(value))
                QTest.keyClick(control, Qt.Key.Key_Tab)
            if dialog.settings() != settings or not dialog._save_button.isEnabled():
                raise AssertionError('The diode settings editor did not accept the entered values')
            click_button(dialog, 'Save' if save else 'Cancel')
        except Exception as error:
            errors.append(error)
            dialog.reject()

    QTimer.singleShot(0, edit)
    QTest.mouseClick(panel._settings_button, Qt.MouseButton.LeftButton)
    if errors:
        raise errors[0]


def record_simulator_copy(prepare : Callable[[bytes], tuple[str, bytes, bool]],
                           records : list[tuple[bytes, str, bytes, bool]],
                           packet  : bytes,
                           ) -> tuple[str, bytes, bool]:
    """Observe the simulator's actual decision and wire bytes without replacing its fault logic."""
    action, wire, manual = prepare(packet)
    records.append((packet, action, wire, manual))
    return action, wire, manual


# noinspection PyProtectedMember
def exercise_selected_faults(journey : 'RedundantSerialJourney',
                              *,
                              manual  : bool,
                              ) -> None:
    """Apply faults on every selected lane in both real transport directions while the other lanes carry chat."""
    for panel in journey.window._diode_panels:
        for index in range(3):
            for fault in ('drop', 'malform'):
                select_diode(panel, index)
                settings = DataDiodeSimulatorSettings(packet_drop_rate      = 100.0 if fault == 'drop' and not manual else 0.0,
                                                      error_rate            = 100.0 if fault == 'malform' and not manual else 0.0,
                                                      min_error_bytes       = 6,
                                                      max_error_bytes       = 6,
                                                      min_error_chunk_bytes = 6,
                                                      max_error_chunk_bytes = 6)
                edit_fault_settings(panel, settings, save=True)
                other = (index + 1) % 3
                if manual:
                    button = panel._drop_button if fault == 'drop' else panel._malform_button
                    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                    select_diode(panel, other)
                    if panel._drop_button.text() != 'Drop Packet' or panel._malform_button.text() != 'Malform Packet':
                        raise AssertionError('A one-shot fault appeared armed on a different diode')
                    select_diode(panel, index)
                    if button.text() != ('Drop Armed' if fault == 'drop' else 'Malform Armed'):
                        raise AssertionError("Switching diodes lost the selected lane's armed fault")
                    select_diode(panel, other)
                copies: dict[tuple[str, str], list[tuple[bytes, str, bytes, bool]]] = {}
                with ExitStack() as observations:
                    for observed_panel in journey.window._diode_panels:
                        bridges: dict[str, DataDiodeBridge] = observed_panel._bridges
                        for device, bridge in bridges.items():
                            records: list[tuple[bytes, str, bytes, bool]] = []
                            copies[(observed_panel._key, device)] = records
                            observations.enter_context(patch.object(bridge, '_prepare_packet',
                                                                     side_effect=partial(record_simulator_copy,
                                                                                         bridge._prepare_packet, records)))
                    text = f'{panel._key} diode {index + 1} {fault} {"once" if manual else "rate"}'
                    journey.queue_message(text)
                    wait_for_diode('real wire copies on all simulated lanes', lambda: all(copies.values()))
                    QTest.qWait(500)
                for (direction, device), records in copies.items():
                    selected = direction == panel._key and device == f'/dev/ttyUSB{index}'
                    actions = [action for _packet, action, _wire, _manual in records]
                    expected_action = 'Dropped' if fault == 'drop' else 'Malformed'
                    if selected:
                        expected_count = 1 if manual else len(actions)
                        if actions.count(expected_action) != expected_count:
                            raise AssertionError('The selected lane did not apply the requested fault to the expected copies')
                    elif any(action != 'Data flow' for action in actions):
                        raise AssertionError('The selected fault changed traffic on another diode')
                    for packet, action, wire, one_shot in records:
                        if action == 'Malformed':
                            changed = [position for position, pair in enumerate(zip(packet, wire, strict=True))
                                       if pair[0] != pair[1]]
                            if len(changed) != 6 or changed != list(range(changed[0], changed[0] + 6)):
                                raise AssertionError('Malform did not use the selected six-byte contiguous error range')
                        elif wire != packet:
                            raise AssertionError('A clean or dropped packet unexpectedly changed its bytes')
                        if one_shot != (manual and action != 'Data flow'):
                            raise AssertionError('Random faults and manual one-shot faults shared the wrong armed state')
                select_diode(panel, index)
                if panel._drop_button.text() != 'Drop Packet' or panel._malform_button.text() != 'Malform Packet':
                    raise AssertionError('The one-shot control did not reset after its packet')
                edit_fault_settings(panel, DataDiodeSimulatorSettings(), save=True)


# noinspection PyProtectedMember
def check_simulator_settings_after_diode_changes(journey: 'RedundantSerialJourney') -> None:
    """Keep independent lane settings across selection, cancellation, disabling, removal, and re-addition."""
    path   = Path(DIODE_SETTINGS_FILE_NAME)
    before = path.read_bytes() if path.exists() else None
    for panel in journey.window._diode_panels:
        shell = journey.window.relay if panel._key == 'relay_to_destination' else journey.window.transmitter
        select_diode(panel, 1)
        settings = DataDiodeSimulatorSettings(packet_drop_rate=100.0, min_error_bytes=2, max_error_bytes=4,
                                              min_error_chunk_bytes=1, max_error_chunk_bytes=2)
        edit_fault_settings(panel, settings, save=True)
        edit_fault_settings(panel, DataDiodeSimulatorSettings(error_rate=100.0), save=False)
        if panel._settings != settings:
            raise AssertionError("Cancel changed the selected diode's saved fault settings")
        select_diode(panel, 2)
        if panel._settings != DataDiodeSimulatorSettings():
            raise AssertionError("Editing one lane changed another lane's settings")
        select_diode(panel, 1)
        if panel._settings != settings:
            raise AssertionError('Switching back to a diode lost its settings')
        page = open_diode_page(shell)
        QTest.mouseClick(page._interface_cards[1]._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        close_diode_page(shell)
        wait_for_diode('disabled diode bridge to stop', lambda: len(panel._bridges) == 2)
        select_diode(panel, 1)
        if panel._malform_button.isEnabled():
            raise AssertionError('A disabled diode still allowed a manual fault')
        page = open_diode_page(shell)
        QTest.mouseClick(page._interface_cards[1]._enabled, Qt.MouseButton.LeftButton)
        click_button(page, 'Save')
        close_diode_page(shell)
        wait_for_diode('re-enabled diode bridge', lambda: len(panel._bridges) == 3)
        select_diode(panel, 1)
        if panel._settings != settings:
            raise AssertionError('Re-enabling a diode lost its session fault settings')
        select_diode(panel, 2)
        page = open_diode_page(shell)
        remove_interface(page, page._interface_cards[2], cancel=False)
        click_button(page, 'Save')
        close_diode_page(shell)
        wait_for_diode('removed diode bridge', lambda: len(panel._bridges) == 2)
        if panel._selected_diode != 0 or panel._diode_count.text() != '2 diodes':
            raise AssertionError('Removing the selected diode did not select an available lane')
        page = open_diode_page(shell)
        card = add_interface(page)
        QTest.keyClicks(card._name, 'Replacement diode')
        click_button(page, 'Save')
        close_diode_page(shell)
        wait_for_diode('re-added diode bridge', lambda: len(panel._bridges) == 3)
        select_diode(panel, 2)
        if panel._interface_label.text() != 'Replacement diode' or panel._settings != DataDiodeSimulatorSettings():
            raise AssertionError("Re-adding a clean lane lost its name or inherited another lane's faults")
        select_diode(panel, 1)
        edit_fault_settings(panel, DataDiodeSimulatorSettings(), save=True)
    if (path.read_bytes() if path.exists() else None) != before:
        raise AssertionError('Session-only multi-lane settings overwrote the persistent legacy simulator settings')
