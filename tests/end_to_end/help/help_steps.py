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

from pathlib import Path
from typing import TYPE_CHECKING, cast, Optional as O

from PySide6.QtCore import QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import QImage, QPixmap, QTextCursor, QTextDocument, QTextFormat, QTextObjectInterface, QWheelEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton, QSplitter

from src.common.statics import KexMethod
from src.gui.local_testing.local_testing import LocalTestMainWindow
from src.gui.transmitter.help.image_viewer import HelpImageViewer
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover
from src.gui.transmitter.main_window.main_menu import HamburgerMenu
from src.gui.transmitter.main_window.navigation_pane.add_menu import AddContactProfileOrGroupMenu


if TYPE_CHECKING:
    from tests.end_to_end.common.prepared_users_steps import PreparedUsersJourney


def close_help(help_popover: TransmitterHelpPopover) -> None:
    """Return to the underlying workflow through Help's visible Close button."""
    buttons = [button for button in help_popover.findChildren(QPushButton)
               if button.text() == 'Close' and button.isVisible()]
    if len(buttons) != 1:
        raise AssertionError('Help did not provide one visible Close button')
    QTest.mouseClick(buttons[0], Qt.MouseButton.LeftButton)
    if help_popover.isVisible():
        raise AssertionError('Close left Help covering the underlying workflow')


# noinspection PyProtectedMember
def check_help_page(help_popover: TransmitterHelpPopover, page: str) -> None:
    """Require the visible article, title, and sidebar to identify the same page."""
    QApplication.processEvents()
    item = help_popover._toc.currentItem()
    if (not help_popover.isVisible() or help_popover.current_page != page or item is None
            or item.data(0, Qt.ItemDataRole.UserRole) != page):
        raise AssertionError(f'Help did not display and select {page}')
    if help_popover._window_title.text() != f'TFC Help - {item.text(0)}':
        raise AssertionError('The Help title did not follow the selected article')
    text = help_popover._help_text.toPlainText()
    if not text.strip() or 'Help page unavailable' in text or '<btn' in text:
        raise AssertionError('The article was empty, unavailable, or contained unrendered buttons')


# noinspection PyProtectedMember
def choose_article(help_popover: TransmitterHelpPopover, page: str) -> None:
    """Click an article in the expanded table of contents."""
    toc  = help_popover._toc
    item = toc._items_by_path[page]
    toc.scrollToItem(item)
    QApplication.processEvents()
    rect = toc.visualItemRect(item).intersected(toc.viewport().rect())
    if rect.isEmpty():
        raise AssertionError('The selected Help article was outside its visible sidebar')
    QTest.mouseClick(toc.viewport(), Qt.MouseButton.LeftButton, pos=rect.center())
    check_help_page(help_popover, page)


# noinspection PyProtectedMember
def follow_article_link(help_popover : TransmitterHelpPopover,
                        label        : str,
                        page         : str,
                        heading      : str = '',
                        ) -> None:
    """Click rendered link text and, when requested, read the heading reached by its anchor."""
    pane     = help_popover._help_text
    document = pane.document()
    match    = document.find(label)
    while not match.isNull():
        cursor = QTextCursor(match)
        cursor.setPosition(match.selectionStart() + 1)
        if cursor.charFormat().anchorHref():
            break
        match = document.find(label, match)
    else:
        raise AssertionError(f'The article omitted the link {label!r}')

    pane.setTextCursor(cursor)
    pane.ensureCursorVisible()
    QApplication.processEvents()
    # Center the link's line so wrapped text near the bottom is fully clickable.
    pane.verticalScrollBar().setValue(pane.verticalScrollBar().value()
                                      + pane.cursorRect(cursor).center().y() - pane.viewport().height() // 2)
    position = pane.cursorRect(cursor).center() + QPoint(2, 0)
    if not pane.anchorAt(position):
        raise AssertionError(f'The visible text {label!r} was not a clickable link at {position}; '
                             f'viewport={pane.viewport().rect()}, href={cursor.charFormat().anchorHref()!r}')
    QTest.mouseClick(pane.viewport(), Qt.MouseButton.LeftButton, pos=position)
    check_help_page(help_popover, page)
    if heading:
        target = pane.document().find(heading)
        if target.isNull() or target.blockFormat().headingLevel() == 0:
            raise AssertionError('The destination article omitted its linked heading')
        target.setPosition(target.selectionStart())
        rect = pane.cursorRect(target)
        if not pane.viewport().rect().intersects(rect) or pane.verticalScrollBar().value() == 0:
            raise AssertionError(f'Following the heading link did not reveal {heading!r}: '
                                 f'heading={rect}, viewport={pane.viewport().rect()}, '
                                 f'scroll={pane.verticalScrollBar().value()}')


# noinspection PyProtectedMember
def check_help_images(help_popover: TransmitterHelpPopover) -> list[float]:
    """Read loaded image resources and their actual layout sizes in the visible article."""
    pane     = help_popover._help_text
    document = pane.document()
    layout   = document.documentLayout()
    handler  = cast(O[QTextObjectInterface], layout.handlerForObject(QTextFormat.ObjectTypes.ImageObject))
    if handler is None:
        raise AssertionError('Help did not install its image renderer')
    widths: list[float] = []
    block = document.begin()
    while block.isValid():
        iterator = block.begin()
        while not iterator.atEnd():
            fragment = iterator.fragment()
            image    = fragment.charFormat().toImageFormat()
            if image.isValid():
                resource = document.resource(QTextDocument.ResourceType.ImageResource, QUrl(image.name()))
                if isinstance(resource, QPixmap):
                    resource = resource.toImage()
                if not isinstance(resource, QImage) or resource.isNull():
                    raise AssertionError('An article illustration failed to load')
                size = handler.intrinsicSize(document, fragment.position(), image)
                if size.width() <= 0 or size.height() <= 0:
                    raise AssertionError('An article illustration had no visible size')
                if abs(size.width() / size.height() - resource.width() / resource.height()) > 0.05:
                    raise AssertionError('Help stretched an illustration out of proportion')
                if size.width() > pane.viewport().width():
                    raise AssertionError('An article image overflowed the available reading width')
                cursor = QTextCursor(document)
                cursor.setPosition(fragment.position())
                pane.setTextCursor(cursor)
                pane.ensureCursorVisible()
                if pane.viewport().grab().isNull():
                    raise AssertionError('The visible article illustration could not be painted')
                widths.append(size.width())
            iterator += 1
        block = block.next()
    if not widths:
        raise AssertionError('The article omitted its expected illustrations')
    return widths


# noinspection PyProtectedMember
def browse_help(journey: 'PreparedUsersJourney') -> None:
    """Browse illustrated Help and section links, then send the draft retained underneath."""
    window: LocalTestMainWindow = journey.window
    tx = window.transmitter._conversation_page
    QTest.keyClicks(tx.message_input, journey.expected_text)
    QTest.mouseClick(tx.main_menu_button, Qt.MouseButton.LeftButton)
    menu = tx._main_menu
    if not isinstance(menu, HamburgerMenu):
        raise AssertionError('The Transmitter menu did not open')
    QTest.mouseClick(menu.help_item, Qt.MouseButton.LeftButton)
    help_popover = tx._help_popover
    if help_popover is None:
        raise AssertionError('The menu did not open Help')
    if journey.expected_method == 'installed-wiki':
        browse_installed_wiki(help_popover)
    else:
        browse_wiki_overview(help_popover)
    close_help(help_popover)
    if tx.message_input.toPlainText() != journey.expected_text or tx.selected_address != journey.peer_address:
        raise AssertionError('Browsing Help changed the draft or its recipient')
    QTest.keyClick(tx.message_input, Qt.Key.Key_Return)
    journey.authenticate_message_send(journey.password_old)
    journey.wait('retained Help draft sent', lambda: not tx.message_input.toPlainText(), journey.finish_command)


def browse_wiki_overview(help_popover: TransmitterHelpPopover) -> None:
    """Resize overview illustrations and follow links to article sections."""
    check_help_page(help_popover, 'Help.md')
    wide     = check_help_images(help_popover)
    splitter = help_popover.findChild(QSplitter, 'transmitterHelpContent')
    if splitter is None:
        raise AssertionError('Help did not provide its resizable reading panes')
    handle = splitter.handle(1)
    start  = handle.rect().center()
    QTest.mousePress(handle, Qt.MouseButton.LeftButton, pos=start)
    QTest.mouseMove(handle, start + QPoint(140, 0), delay=20)
    QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, pos=start + QPoint(140, 0))
    narrow = check_help_images(help_popover)
    if len(wide) != len(narrow) or not any(after < before for before, after in zip(wide, narrow, strict=True)):
        raise AssertionError('Article images did not shrink when the reading pane became narrower')
    start = handle.rect().center()
    QTest.mousePress(handle, Qt.MouseButton.LeftButton, pos=start)
    QTest.mouseMove(handle, start - QPoint(140, 0), delay=20)
    QTest.mouseRelease(handle, Qt.MouseButton.LeftButton, pos=start - QPoint(140, 0))
    choose_article(help_popover, '2_local_key_1_setup.md')
    check_help_images(help_popover)
    choose_article(help_popover, 'Help.md')
    follow_article_link(help_popover, 'Address-based exfiltration', '0_threat_model_3_attacks.md',
                        'Address-based key exfiltration')
    choose_article(help_popover, 'Help.md')
    follow_article_link(help_popover, 'Message-based exfiltration', '0_threat_model_3_attacks.md',
                        'Message-based exfiltration')


def browse_installed_wiki(help_popover: TransmitterHelpPopover) -> None:
    """Follow installed security design, PSK, migration, and data diode links."""
    choose_article(help_popover, '0_threat_model_1_overview.md')
    follow_article_link(help_popover, 'Attacks Against TFC', '0_threat_model_3_attacks.md')
    choose_article(help_popover, '15_security_design_1_security_design.md')
    follow_article_link(help_popover, 'Split TCB architecture', '15_security_design_2_the_issue_of_endpoint_security.md',
                        'Split TCB architecture')

    choose_article(help_popover, '15_security_design_1_security_design.md')
    follow_article_link(help_popover, 'Pre-shared keys', '15_security_design_10_psk.md')
    choose_article(help_popover, '7_psk_4_exchange.md')
    follow_article_link(help_popover, 'PSK overview', '7_psk_1_overview.md', 'Fetching The PSK Can Be Dangerous')

    choose_article(help_popover, '18_other_4_update_log.md')
    follow_article_link(help_popover, 'issuing a migration request to contacts',
                        '11_profile_migration_1_migrate_contacts.md')

    choose_article(help_popover, '14_tfc_settings_1_transmitter_settings.md')
    page = '14_tfc_settings_2_data_diode_configuration.md'
    follow_article_link(help_popover, 'Data diode configuration', page)
    zoom_help_illustration(help_popover)
    check_help_page(help_popover, page)


# noinspection PyProtectedMember
def zoom_help_illustration(help_popover: TransmitterHelpPopover) -> None:
    """Open and pan the serial interface illustration, then resume at the same scroll position."""
    pane     = help_popover._help_text
    document = pane.document()
    match    = document.find('\ufffc')
    while not match.isNull():
        image = match.charFormat().toImageFormat()
        if Path(image.name()).stem.partition('_')[2] == 'add_second_interface':
            break
        match = document.find('\ufffc', match)
    else:
        raise AssertionError('Data diode configuration omitted the illustration for adding a second interface')

    # Click inside the painted illustration, keeping the article scrolled away from its start.
    match.setPosition(match.selectionStart())
    pane.setTextCursor(match)
    pane.ensureCursorVisible()
    illustration = pane.cursorRect(match)
    position     = QPoint(illustration.right() + 20, illustration.center().y())
    if not pane.viewport().rect().contains(position):
        raise AssertionError('The serial interface illustration was outside the reading pane')
    scroll = pane.verticalScrollBar().value()
    if scroll <= 0:
        raise AssertionError('The article must be scrolled before opening the illustration')
    QTest.mouseClick(pane.viewport(), Qt.MouseButton.LeftButton, pos=position)
    viewer = pane.findChild(HelpImageViewer)
    if viewer is None or not viewer.isVisible() or not viewer.isFullScreen():
        raise AssertionError('Clicking the illustration did not open it full screen')

    center = viewer.rect().center()
    fitted = viewer.grab().toImage()
    wheel  = QWheelEvent(QPointF(center), QPointF(viewer.mapToGlobal(center)), QPoint(), QPoint(0, 600),
                         Qt.MouseButton.NoButton, Qt.KeyboardModifier.ControlModifier,
                         Qt.ScrollPhase.NoScrollPhase, False)
    QApplication.sendEvent(viewer, wheel)
    zoomed = viewer.grab().toImage()
    if zoomed == fitted:
        raise AssertionError('Ctrl-scroll did not change the displayed illustration')

    target = center + QPoint(80, 55)
    QTest.mousePress(viewer, Qt.MouseButton.LeftButton, pos=center)
    QTest.mouseMove(viewer, target)
    QTest.mouseRelease(viewer, Qt.MouseButton.LeftButton, pos=target)
    if not viewer.isVisible() or viewer.grab().toImage() == zoomed:
        raise AssertionError('Dragging did not pan the illustration and leave it open')

    QTest.mouseClick(viewer, Qt.MouseButton.LeftButton, pos=center)
    if any(dialog.isVisible() for dialog in pane.findChildren(HelpImageViewer)):
        raise AssertionError('Clicking the enlarged illustration did not dismiss it')
    if pane.verticalScrollBar().value() != scroll:
        raise AssertionError('Dismissing the illustration changed the article scroll position')


# noinspection PyProtectedMember
def migration_help(journey: 'PreparedUsersJourney') -> None:
    """Keep the chosen contact and new profile name while reading migration guidance."""
    window: LocalTestMainWindow = journey.window
    tx = window.transmitter._conversation_page
    backend = tx.backend
    if backend is None:
        raise AssertionError('Migration Help requires an unlocked Transmitter')
    profiles = backend.list_profiles()
    contacts = backend.list_contacts()
    view     = journey.open_profile_migration()

    item = next(view.contact_list.item(row) for row in range(view.contact_list.count())
                if view.contact_list.item(row).data(Qt.ItemDataRole.UserRole) == journey.peer_address)
    QTest.mouseClick(view.contact_list.viewport(), Qt.MouseButton.LeftButton,
                     pos=view.contact_list.visualItemRect(item).center())
    if not item.isSelected() or not view.ok_button.isEnabled():
        raise AssertionError('The selected contact did not enable migration destination selection')
    QTest.mouseClick(view.ok_button, Qt.MouseButton.LeftButton)
    if backend.settings.auth_create_profile:
        auth = tx._action_authentication_popover
        if auth is None or not auth.isVisible():
            raise AssertionError('Opening the migration destination chooser did not request the master password')
        QTest.keyClicks(auth.password_input, journey.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

    selection = view._profile_selection
    if selection is None:
        raise AssertionError('Choosing migration contacts did not open the destination form')
    QTest.mouseClick(selection.new_radio, Qt.MouseButton.LeftButton)
    QTest.keyClicks(selection.name_input, 'Friends after moving')
    choice   = view.profile_choice
    selected = view.selected_contacts
    QTest.mouseClick(view.help_button, Qt.MouseButton.LeftButton)
    help_popover = tx._help_popover
    if help_popover is None:
        raise AssertionError('Migration did not open Help')
    check_help_page(help_popover, '11_profile_migration_1_migrate_contacts.md')
    check_help_images(help_popover)
    choose_article(help_popover, '11_profile_migration_2_change_address.md')
    check_help_images(help_popover)
    close_help(help_popover)
    if (view.profile_choice != choice or view.selected_contacts != selected or not view.ok_button.isEnabled()
            or selection.name_input.text() != 'Friends after moving'):
        raise AssertionError('Reading migration Help changed the selected contact or profile draft')
    QTest.mouseClick(view.cancel_button, Qt.MouseButton.LeftButton)
    if backend.list_profiles() != profiles or backend.list_contacts() != contacts:
        raise AssertionError('Reading Help created a migration or changed a contact')
    journey.finish_command()


# noinspection PyProtectedMember
def psk_help(journey: 'PreparedUsersJourney') -> None:
    """Read both PSK import guides while retaining an unfinished PSK contact form."""
    window: LocalTestMainWindow = journey.window
    tx = window.transmitter._conversation_page
    backend = tx.backend
    if backend is None:
        raise AssertionError('PSK Help requires an unlocked Transmitter')
    contacts = backend.list_contacts()
    QTest.mouseClick(tx.add_menu_button, Qt.MouseButton.LeftButton)
    menu = tx._add_menu
    if not isinstance(menu, AddContactProfileOrGroupMenu):
        raise AssertionError('The Add menu did not open')
    QTest.mouseClick(menu.add_contact_button, Qt.MouseButton.LeftButton)
    # noinspection PyProtectedMember
    def authenticate() -> None:
        """Answer the password prompt after the Add menu's click feedback finishes."""
        auth = tx._action_authentication_popover
        if auth is None:
            raise AssertionError('Starting the PSK contact draft did not request authentication')
        QTest.keyClicks(auth.password_input, journey.password_old)
        QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)
        journey.wait('profile chooser before reading PSK Help',
                      lambda: tx._profile_selection_dialog is not None, fill_form)

    # noinspection PyProtectedMember
    def fill_form() -> None:
        """Choose PSK without submitting an account or exporting any keys."""
        selection = tx._profile_selection_dialog
        if selection is None:
            raise AssertionError('The contact profile chooser disappeared')
        QTest.mouseClick(selection.existing_radio, Qt.MouseButton.LeftButton)
        selection.profile_combo.setCurrentIndex(1)
        QTest.mouseClick(tx.conversation_pane.add_contact_ok_button, Qt.MouseButton.LeftButton)
        form = tx._add_contact_dialog
        if form is None:
            raise AssertionError('The contact form did not open')
        QTest.keyClicks(form._nick, 'Friend using paper keys')
        QTest.keyClicks(form._address._fields[0], 'abcd')
        form._kex_type.setCurrentText(KexMethod.PSK)
        address = form._address._fields[0].text()
        QTest.mouseClick(tx.conversation_pane.add_contact_help_button, Qt.MouseButton.LeftButton)
        help_popover = tx._help_popover
        if help_popover is None:
            raise AssertionError('The unfinished contact form did not open Help')
        check_help_page(help_popover, '5_contacts_1_add_contact.md')
        choose_article(help_popover, '7_psk_4_exchange.md')
        follow_article_link(help_popover, 'PSK overview', '7_psk_1_overview.md', 'Fetching The PSK Can Be Dangerous')
        choose_article(help_popover, '7_psk_5_import_printouts.md')
        check_help_images(help_popover)
        choose_article(help_popover, '7_psk_6_import_thumbdrive.md')
        check_help_images(help_popover)
        close_help(help_popover)
        if (tx._add_contact_dialog is not form or form._nick.text() != 'Friend using paper keys'
                or form._address._fields[0].text() != address or form._kex_type.currentText() != KexMethod.PSK):
            raise AssertionError('Reading PSK Help changed the unfinished address, nickname, or exchange method')
        QTest.mouseClick(tx.conversation_pane.add_contact_cancel_button, Qt.MouseButton.LeftButton)
        if backend.list_contacts() != contacts or tx.active_key_exchange_dialog is not None:
            raise AssertionError('Reading PSK Help started an exchange or created a contact')
        journey.finish_command()

    journey.wait('authentication before reading PSK Help',
                  lambda: tx._action_authentication_popover is not None, authenticate)


# noinspection PyProtectedMember
def local_key_help(journey: 'PreparedUsersJourney') -> None:
    """Browse local-key Help without sending a key or changing the setup controls."""
    window: LocalTestMainWindow = journey.window
    tx = window.transmitter
    conversation = tx._conversation_page
    QTest.mouseClick(conversation.main_menu_button, Qt.MouseButton.LeftButton)
    menu = conversation._main_menu
    if not isinstance(menu, HamburgerMenu):
        raise AssertionError('The Transmitter menu did not open')
    QTest.mouseClick(menu.new_local_key_item, Qt.MouseButton.LeftButton)
    auth = conversation._action_authentication_popover
    if auth is None:
        raise AssertionError('New Local Key did not request authentication')
    QTest.keyClicks(auth.password_input, journey.password_old)
    QTest.mouseClick(auth.authenticate_button, Qt.MouseButton.LeftButton)

    # noinspection PyProtectedMember
    def read_setup_help() -> None:
        """Return to the same unsent key setup and cancel it through its visible button."""
        page = tx._local_key_page
        QTest.keyClick(page._contrast_slider, Qt.Key.Key_End)
        contrast = page._contrast_slider.value()
        labels   = tuple(label.text() for label in page._key_display._chunk_labels)
        enabled  = page._resend_button.isEnabled()
        QTest.mouseClick(page._help_button, Qt.MouseButton.LeftButton)
        help_popover = page._help_popover
        if help_popover is None:
            raise AssertionError('Local-key setup did not open its Help overlay')
        check_help_page(help_popover, '2_local_key_1_setup.md')
        check_help_images(help_popover)
        choose_article(help_popover, 'Help.md')
        choose_article(help_popover, '2_local_key_1_setup.md')
        close_help(help_popover)
        if (tx._stack.currentWidget() is not page or page._contrast_slider.value() != contrast
                or tuple(label.text() for label in page._key_display._chunk_labels) != labels
                or page._resend_button.isEnabled() != enabled):
            raise AssertionError('Reading local-key Help changed the pending setup')
        QTest.mouseClick(page._cancel_button, Qt.MouseButton.LeftButton)
        journey.wait('conversation after canceling local-key Help',
                      lambda: tx._stack.currentWidget() is conversation, journey.finish_command)

    journey.wait('local-key setup before reading Help',
                  lambda: tx._stack.currentWidget() is tx._local_key_page, read_setup_help)


# noinspection PyProtectedMember
def declassification_help(journey: 'PreparedUsersJourney') -> None:
    """Keep the selected file warning and unsent chat draft while browsing export guidance."""
    window: LocalTestMainWindow = journey.window
    tx = window.transmitter._conversation_page
    warning = tx._action_confirmation_popover
    if warning is None or not warning.isVisible():
        raise AssertionError('The selected file did not have a pending export warning')
    button = warning.findChild(QPushButton, 'declassifyHelpButton')
    if button is None:
        raise AssertionError('The export warning omitted Help')
    draft = journey.expected_text
    if not draft or tx.message_input.toPlainText() != draft:
        raise AssertionError('The selected export warning lost the underlying chat draft')
    QTest.mouseClick(button, Qt.MouseButton.LeftButton)
    help_popover = tx._help_popover
    if help_popover is None:
        raise AssertionError('The file warning did not open Help')
    check_help_page(help_popover, '12_data_transport_1_declassify.md')
    check_help_images(help_popover)
    choose_article(help_popover, 'Help.md')
    follow_article_link(help_popover, 'Declassify feature', '12_data_transport_1_declassify.md')
    close_help(help_popover)
    if (tx._action_confirmation_popover is not warning or not warning.isVisible()
            or tx.message_input.toPlainText() != draft or not warning.confirm_button.isEnabled()):
        raise AssertionError('Reading export Help changed the file warning or underlying draft')
    QTest.mouseClick(warning.cancel_button, Qt.MouseButton.LeftButton)
    QTest.mouseClick(tx.send_button, Qt.MouseButton.LeftButton)
    journey.authenticate_message_send(journey.password_old)
    journey.wait('retained export Help draft sent', lambda: not tx.message_input.toPlainText(), journey.finish_command)
