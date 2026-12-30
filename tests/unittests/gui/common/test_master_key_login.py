"""Test master-key login identity, validation, worker failures, and thread cleanup.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from dataclasses import replace
from threading import Event
from typing import cast, ClassVar
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QEventLoop, QObject, Qt, QThread, QTimer, SignalInstance
from PySide6.QtGui import QPixmap
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QLineEdit

from src.common.crypto.password import Password
from src.common.exceptions import InvalidPassword
from src.common.launch_args import LaunchArgumentsTCB
from src.common.statics import MAX_PASSWORD_INPUT_LENGTH, ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes
from src.database.db_masterkey import MasterKey
from src.gui.common.master_key_login import MasterKeyLoginPageBase, MasterKeyLoginWorker
from src.gui.common.registration_popovers import EmptyPasswordPopover, GeneratedPasswordPopover
from src.gui.common.widgets.chrome import ClickableLabel


ARGUMENTS = LaunchArgumentsTCB(ProgramName.TRANSMITTER, ProgramID.TX,
                               BoolLocalTest(False), BoolDataDiodeSockets(False), BoolQubes(False))


class TestMasterKeyLogin(unittest.TestCase):
    """Mock the cryptographic/database boundary while retaining Qt objects and signal delivery."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive for responsive pages and worker result delivery."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Own pages and ensure a running thread cannot outlive its parent."""
        self.pages    : list[MasterKeyLoginPageBase] = []
        self.releases : list[Event]                  = []
        self.addCleanup(self.cleanup_pages)

    def cleanup_pages(self) -> None:
        """Release controlled backend waits and stop threads before deleting pages."""
        for release in self.releases:
            release.set()
        for page in self.pages:
            thread = page._login_thread
            if thread is not None:
                thread.quit()
                self.assertTrue(thread.wait(2000))
        self.app.processEvents()
        for page in self.pages:
            page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def page(self, *, new_install: bool = True, local: bool = False) -> MasterKeyLoginPageBase:
        """Construct the shared source page without reading or writing any real login database."""
        arguments = replace(ARGUMENTS, local_test=BoolLocalTest(local))
        with patch('src.gui.common.master_key_login.MasterKey.login_database_exists', return_value=not new_install):
            page = MasterKeyLoginPageBase(arguments, 'Transmitter Program')
        self.pages.append(page)
        page.resize(600, 700)
        page.show()
        self.app.processEvents()
        return page

    def wait_for_signal(self, signal: SignalInstance, spy: QSignalSpy) -> None:
        """Wait through a Qt event loop that permits Python worker threads to acquire the GIL."""
        loop = QEventLoop()
        timer = QTimer()
        timer.setSingleShot(True)
        timer.timeout.connect(loop.quit)
        connection = signal.connect(loop.quit)
        timer.start(2000)
        if spy.count() == 0:
            loop.exec()
        timer.stop()
        # The event loop may already have processed the sender's deferred deletion.
        QObject.disconnect(connection)
        self.assertGreater(spy.count(), 0, 'Timed out waiting for the worker result')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_startup_mode_controls_confirmation_and_hidden_password_text(self) -> None:
        """Only first installation requests confirmation; both inputs hide even the password length."""
        for new_install in (True, False):
            with self.subTest(new_install=new_install):
                page = self.page(new_install=new_install)
                self.assertEqual(page._password.echoMode(), QLineEdit.EchoMode.NoEcho)
                self.assertEqual(page._password_confirm.echoMode(), QLineEdit.EchoMode.NoEcho)
                self.assertEqual(page._password_confirm.isVisible(), new_install)
                self.assertEqual(page._unlock_button.text(), 'Create Account' if new_install else 'Unlock')
                self.assertEqual(page.findChildren(QLabel, 'pageSubtitle')[0].text(), 'Transmitter Program')
                about = QSignalSpy(page.about_requested)
                QTest.mouseClick(page._logo, Qt.MouseButton.LeftButton)
                self.assertEqual(about.count(), 1)

    def test_resizing_uses_original_logo_and_local_mode_stays_compact(self) -> None:
        """Normal and compact sizes can alternate without resampling the previously scaled logo."""
        page = self.page()
        self.assertEqual(page._logo.width(), 96)
        page.resize(600, 450)
        self.app.processEvents()
        self.assertEqual(page._logo.width(), 80)
        self.assertEqual(page._panel_layout.spacing(), 10)
        page.resize(600, 700)
        self.app.processEvents()
        self.assertEqual(page._logo.width(), 96)
        self.assertEqual(page._panel_layout.spacing(), 16)
        local = self.page(local=True)
        self.assertEqual(local._logo.width(), 80)
        # An unavailable logo is a realistic installation/resource failure.
        logo = ClickableLabel()
        logo.setPixmap(QPixmap())
        with patch('src.gui.common.master_key_login.logo_label', return_value=logo):
            missing = self.page()
        missing.resize(600, 450)
        self.app.processEvents()
        self.assertTrue(missing._logo.pixmap().isNull())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_return_focus_and_mismatch_do_not_start_backend_work(self) -> None:
        """First Return requests confirmation; mismatched passwords cannot start a worker."""
        page = self.page()
        page._password.setText('first secret')
        with patch.object(page, '_start_login_worker') as start:
            QTest.keyClick(page._password, Qt.Key.Key_Return)
            self.assertIs(page.focusWidget(), page._password_confirm)
            start.assert_not_called()
            page._password_confirm.setText('wrong secret')
            QTest.keyClick(page._password_confirm, Qt.Key.Key_Return)
            self.assertEqual(page._status.text(), 'Master passwords do not match.')
            self.assertEqual(page._password_confirm.selectedText(), 'wrong secret')
            start.assert_not_called()
            page._password_confirm.setText('first secret')
            QTest.keyClick(page._password, Qt.Key.Key_Return)
            start.assert_called_once_with()
        self.assertEqual(page._status.text(), 'Deriving master key…')
        self.assertFalse(page._unlock_button.isEnabled())

    def test_oversized_password_fields_prevent_backend_work(self) -> None:
        """Reject either oversized input before starting password derivation."""
        for new_install, confirmation in ((False, False), (True, False), (True, True)):
            with self.subTest(new_install=new_install, confirmation=confirmation):
                page = self.page(new_install=new_install)
                page._password.setText('secret')
                page._password_confirm.setText('secret')
                field = page._password_confirm if confirmation else page._password
                oversized = 'x' * (MAX_PASSWORD_INPUT_LENGTH + 1)
                field.setText(oversized)
                with patch.object(MasterKeyLoginPageBase, '_start_login_worker') as start:
                    page._unlock()
                start.assert_not_called()
                self.assertEqual(page._status.text(),
                                 f'Master passwords must be at most {MAX_PASSWORD_INPUT_LENGTH:,} characters.')
                self.assertEqual(field.selectedText(), oversized)
                self.assertIs(page.focusWidget(), field)
                self.assertTrue(page._unlock_button.isEnabled())

    def test_editing_clears_feedback_and_startup_failure_restores_locked_identity(self) -> None:
        """A backend startup failure permits retry without confusing a different master key."""
        page = self.page(new_install=False)
        page.set_status('An old error')
        QTest.keyClicks(page._password, 'typed')
        self.assertEqual(page._status.text(), '')
        alice, bob = Mock(spec=MasterKey), Mock(spec=MasterKey)
        page.lock(alice)
        self.assertIs(page._locked_master_key, alice)
        page.lock(bob)
        self.app.processEvents()
        self.assertIs(page._locked_master_key, bob)
        self.assertEqual(page._password.text(), '')
        self.assertEqual(page._password_confirm.text(), '')
        self.assertEqual(page._status.text(), 'Locked')
        self.assertTrue(page._unlock_button.isEnabled())
        page.recover_from_backend_startup_failure('Backend unavailable')
        self.assertEqual(page._status.text(), 'Backend unavailable')
        self.assertIs(page._locked_master_key, bob)
        self.assertTrue(page._password.isEnabled())
        page._cleanup_login_worker()

    def test_rejected_login_only_allows_retry_after_worker_cleanup(self) -> None:
        """Keep the form busy until a failed attempt releases its login thread."""
        page = self.page(new_install=False)
        page._prepare_login_attempt()
        page._login_thread = QThread(page)

        page._show_login_failure('Invalid master password.')
        self.assertEqual(page._status.text(), 'Deriving master key…')
        self.assertFalse(page._password.isEnabled())
        self.assertFalse(page._unlock_button.isEnabled())

        page._cleanup_login_worker()
        self.assertIsNone(page._login_thread)
        self.assertEqual(page._status.text(), 'Invalid master password.')
        self.assertTrue(page._password.isEnabled())
        with patch.object(page, '_start_login_worker') as start:
            QTest.keyClicks(page._password, 'correct secret')
            page._unlock_button.click()
            start.assert_called_once_with()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_about_can_be_closed_reopened_and_hidden_with_the_login_page(self) -> None:
        """Keep About anchored to the logo and close it when leaving login."""
        page = self.page()
        page.toggle_about('#4288aa', None)
        popover = page._about_popover
        assert popover is not None
        self.assertTrue(popover.isVisible())
        page.resize(700, 720)
        self.app.processEvents()
        self.assertEqual(popover.y(), page._logo.mapTo(page, page._logo.rect().bottomLeft()).y() + 1)
        page.toggle_about('#4288aa', None)
        self.assertIsNone(page._about_popover)
        page.toggle_about('#4288aa', None)
        page.hide()
        self.assertIsNone(page._about_popover)
        page.show()
        page.hide()

    def test_empty_password_requires_a_decision_before_registration(self) -> None:
        """Cancel restores the form; accepting starts one registration attempt."""
        page = self.page()
        with patch.object(page, '_start_login_worker') as start:
            page._unlock_button.click()
            popover = page._registration_popover
            assert isinstance(popover, EmptyPasswordPopover)
            self.assertFalse(page._password.isEnabled())
            page._unlock()
            start.assert_not_called()
            popover.reject()
            self.assertIsNone(page._registration_popover)
            self.assertTrue(page._password.isEnabled())
            page._unlock_button.click()
            popover = page._registration_popover
            assert isinstance(popover, EmptyPasswordPopover)
            popover.accept()
            start.assert_called_once_with()

    def test_generated_password_can_be_replaced_cancelled_and_accepted(self) -> None:
        """Copy each generated password to both fields and clear it on cancellation."""
        page = self.page()
        with patch('src.gui.common.master_key_login.Password.generate',
                   side_effect=[Password('first secret'), Password('second secret'), Password('third secret')]), \
                patch.object(page, '_start_login_worker') as start:
            page._generate_password_button.click()
            popover = page._registration_popover
            assert isinstance(popover, GeneratedPasswordPopover)
            self.assertEqual(page._password.text(), 'first secret')
            self.assertEqual(page._password_confirm.text(), 'first secret')
            self.assertEqual(popover._password_display.toPlainText(), 'first secret')
            popover._contrast_slider.setValue(1)
            popover.new_password_button.click()
            self.assertEqual(page._password.text(), 'second secret')
            self.assertEqual(page._password_confirm.text(), 'second secret')
            self.assertEqual(popover._password_display.toPlainText(), 'second secret')
            popover.accept()
            start.assert_not_called()
            self.assertIs(page._registration_popover, popover)
            page.resize(800, 740)
            self.app.processEvents()
            self.assertLessEqual(popover.width(), page.width())
            popover.close()
            self.assertEqual(page._password.text(), '')
            self.assertEqual(page._password_confirm.text(), '')
            self.assertTrue(page._generate_password_button.isEnabled())
            start.assert_not_called()
            page._generate_password_button.click()
            popover = page._registration_popover
            assert isinstance(popover, GeneratedPasswordPopover)
            popover._contrast_slider.setValue(1)
            popover._contrast_slider.setValue(0)
            popover.accept()
            start.assert_called_once_with()
            self.assertEqual(page._password.text(), 'third secret')

    def test_password_generation_failure_restores_the_form_and_reports_the_error(self) -> None:
        """A missing word list cancels the choice and permits a new attempt."""
        page = self.page()
        with patch('src.gui.common.master_key_login.Password.generate', side_effect=OSError('Word list missing')):
            page._generate_password_button.click()
            self.assertIsNone(page._registration_popover)
            self.assertTrue(page._password.isEnabled())
            self.assertEqual(page._password.text(), '')
            self.assertEqual(page._status.text(), 'Password generation failed: Word list missing')
            page._generate_password()
            self.assertEqual(page._status.text(), 'Password generation failed: Word list missing')
        with patch('src.gui.common.master_key_login.Password.generate', return_value=Password('secret')):
            page._generate_password()
        self.assertEqual(page._password.text(), 'secret')
        self.assertEqual(page._password_confirm.text(), 'secret')

    def test_accepted_registration_keeps_the_form_disabled_while_the_worker_runs(self) -> None:
        """Closing the accepted prompt must not allow another derivation in flight."""
        page = self.page()
        key = Mock(spec=MasterKey)
        release = Event()
        self.releases.append(release)

        def create_key(*_args: object, **_kwargs: object) -> MasterKey:
            """Hold key derivation until the prompt has closed."""
            if not release.wait(2):
                raise RuntimeError('Test backend was not released')
            return cast(MasterKey, key)

        with patch('src.gui.common.master_key_login.MasterKey', side_effect=create_key):
            page._unlock_button.click()
            popover = page._registration_popover
            assert isinstance(popover, EmptyPasswordPopover)
            unlocked = QSignalSpy(page.unlocked)
            popover.accept()
            self.assertIsNone(page._registration_popover)
            self.assertIsNotNone(page._login_thread)
            self.assertFalse(page._unlock_button.isEnabled())
            release.set()
            self.wait_for_signal(page.unlocked, unlocked)
        self.assertEqual(unlocked.count(), 1)

    def test_worker_reports_time_and_memory_cost_trials(self) -> None:
        """Present derivation trials in readable units through the progress signal."""
        worker = MasterKeyLoginWorker(ARGUMENTS, 'secret')
        progress = QSignalSpy(worker.progress)
        worker._report_cost_progress('time', 3)
        worker._report_cost_progress('memory', 1024)
        self.assertEqual(progress.at(0), ['Trying time cost 3…'])
        self.assertEqual(progress.at(1), ['Trying mem cost 1.0MiB…'])

    def test_worker_creates_key_using_exact_launch_arguments_and_password_provider(self) -> None:
        """New login forwards the selected profile and the entered Unicode password unchanged."""
        worker = MasterKeyLoginWorker(ARGUMENTS, 'pässword snowman ☃')
        finished, failed = QSignalSpy(worker.finished), QSignalSpy(worker.failed)
        key = Mock(spec=MasterKey)
        with patch('src.gui.common.master_key_login.MasterKey', return_value=key) as create:
            worker.run()
        self.assertEqual(failed.count(), 0)
        self.assertEqual(finished.count(), 1)
        self.assertIs(finished.at(0)[0], key)
        self.assertIs(create.call_args.args[0], ARGUMENTS)
        self.assertEqual(create.call_count, 1)
        provider = create.call_args.kwargs['password_provider']
        self.assertEqual(provider('create').password, 'pässword snowman ☃')

    def test_worker_authenticates_only_supplied_key_and_reports_realistic_failures(self) -> None:
        """Authentication cannot return Alice's key while checking Bob's credentials."""
        alice, bob = Mock(spec=MasterKey), Mock(spec=MasterKey)
        bob.authenticate_password.return_value = True
        worker = MasterKeyLoginWorker(ARGUMENTS, 'bob secret', bob)
        finished = QSignalSpy(worker.finished)
        worker.run()
        bob.authenticate_password.assert_called_once_with('bob secret')
        alice.authenticate_password.assert_not_called()
        self.assertIs(finished.at(0)[0], bob)
        for error, expected in ((InvalidPassword(), 'Invalid master password.'),
                                (SystemExit(7), 'Login failed with exit code 7.'),
                                (OSError('Cannot read login database'), 'Cannot read login database')):
            with self.subTest(error=type(error).__name__):
                bob.authenticate_password.side_effect = error
                attempt = MasterKeyLoginWorker(ARGUMENTS, 'bob secret', bob)
                failed, succeeded = QSignalSpy(attempt.failed), QSignalSpy(attempt.finished)
                attempt.run()
                self.assertEqual(failed.count(), 1)
                self.assertEqual(failed.at(0), [expected])
                self.assertEqual(succeeded.count(), 0)
        bob.authenticate_password.side_effect = None
        bob.authenticate_password.return_value = False
        attempt = MasterKeyLoginWorker(ARGUMENTS, 'wrong secret', bob)
        failed = QSignalSpy(attempt.failed)
        attempt.run()
        self.assertEqual(failed.at(0), ['Invalid master password.'])

    def test_real_thread_emits_only_after_cleanup_and_blocks_duplicate_submission(self) -> None:
        """An in-flight attempt cannot submit twice or unlock before the worker has stopped."""
        page = self.page(new_install=False)
        key = Mock(spec=MasterKey)
        page.lock(key)
        page._password.setText('correct secret')
        release = Event()
        self.releases.append(release)
        executing_threads = []
        def authenticate(password: str) -> bool:
            """Pause the real worker at the backend boundary until GUI assertions finish."""
            executing_threads.append(QThread.currentThread())
            if not release.wait(2):
                raise RuntimeError('Test backend was not released')
            return password == 'correct secret'
        key.authenticate_password.side_effect = authenticate
        unlocked = QSignalSpy(page.unlocked)
        states = []
        page.unlocked.connect(lambda result: states.append((result, page._login_thread, page._login_worker)))
        page._unlock_button.click()
        thread = cast(QThread, page._login_thread)
        worker = cast(MasterKeyLoginWorker, page._login_worker)
        stopped = QSignalSpy(thread.finished)
        destroyed = QSignalSpy(worker.destroyed)
        page._unlock()
        page._clear_status()
        self.assertEqual(page._status.text(), 'Authenticating…')
        self.assertFalse(page._password.isEnabled())
        self.assertEqual(unlocked.count(), 0)
        release.set()
        self.wait_for_signal(page.unlocked, unlocked)
        self.assertEqual(unlocked.count(), 1)
        key.authenticate_password.assert_called_once_with('correct secret')
        self.assertEqual(executing_threads, [thread])
        self.assertEqual(stopped.count(), 1)
        self.assertEqual(destroyed.count(), 1)
        self.assertEqual(states, [(key, None, None)])
        self.assertIsNone(page._locked_master_key)
        self.assertIsNone(page._authenticated_master_key)
        self.assertEqual(page._password.text(), '')
        self.assertEqual(page._password_confirm.text(), '')
        self.assertEqual(page._status.text(), 'Unlocked')
        self.assertTrue(page._password_confirm.isHidden())
        page._emit_authenticated_master_key()
        self.assertEqual(unlocked.count(), 1)

    def test_startup_login_clears_a_rejected_password(self) -> None:
        """Clear the startup password and keep the error visible after rejection."""
        page = self.page(new_install=False)
        page._password.setText('wrong')
        with patch('src.gui.common.master_key_login.MasterKey', side_effect=InvalidPassword):
            page._unlock_button.click()
            thread          = cast(QThread, page._login_thread)
            thread_finished = QSignalSpy(thread.finished)
            self.wait_for_signal(thread.finished, thread_finished)
        self.app.processEvents()
        self.assertEqual(page._status.text(), 'Invalid master password.')
        self.assertEqual(page._password.text(), '')
        self.assertIs(page.focusWidget(), page._password)

    def test_real_worker_failure_restores_form_and_allows_a_successful_retry(self) -> None:
        """Failure leaves the locked key in place; retry checks that same key exactly once more."""
        page = self.page(new_install=False)
        key = Mock(spec=MasterKey)
        key.authenticate_password.return_value = False
        page.lock(key)
        unlocked = QSignalSpy(page.unlocked)
        page._password.setText('wrong')
        page._unlock_button.click()
        thread = cast(QThread, page._login_thread)
        thread_finished = QSignalSpy(thread.finished)
        self.wait_for_signal(thread.finished, thread_finished)
        self.app.processEvents()
        self.assertEqual(page._status.text(), 'Invalid master password.')
        self.assertEqual(page._password.text(), '')
        self.assertTrue(page._password.isEnabled())
        self.assertEqual(unlocked.count(), 0)
        self.assertIs(page._locked_master_key, key)
        self.assertIsNone(page._login_thread)
        key.authenticate_password.return_value = True
        QTest.keyClicks(page._password, 'right')
        QTest.keyClick(page._password, Qt.Key.Key_Return)
        self.wait_for_signal(page.unlocked, unlocked)
        self.assertEqual(unlocked.count(), 1)
        self.assertEqual([call.args[0] for call in key.authenticate_password.call_args_list], ['wrong', 'right'])


if __name__ == '__main__':
    unittest.main()
