"""Test Receiver password-change ordering, key identity, and failure recovery.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import threading
import unittest

from typing import cast
from unittest.mock import call, Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QObject, QThread, Slot
from PySide6.QtTest import QSignalSpy

from src.database.db_masterkey import MasterKey
from src.database.rekeying import RekeyingError
from src.gui.receiver.application_shell.password_change import ReceiverMasterPasswordChangeFlow
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend


class CompletionObserver(QObject):
    """Record the actual GUI-thread delivery of a background result."""

    def __init__(self, flow: ReceiverMasterPasswordChangeFlow) -> None:
        """Retain the flow until the delivered result is explicitly handled."""
        super().__init__()
        self.flow = flow
        self.results = []
        self.delivery_threads = []

    @Slot(object, object)
    def complete(self, key: MasterKey, backend: ReceiverBackend) -> None:
        """Record result identity and finish only after delivery to this object's thread."""
        self.results.append((key, backend))
        self.delivery_threads.append(QThread.currentThread())
        self.flow.finish()


class TestReceiverPasswordChange(unittest.TestCase):
    """Use real signals and a real thread, mocking only Receiver database operations."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep a Qt event queue for worker results."""
        cls.app = QCoreApplication.instance() or QCoreApplication([])

    def setUp(self) -> None:
        """Create distinct old/replacement keys and record backend calls in their actual order."""
        self.old_key = Mock(spec=MasterKey)
        self.new_key = Mock(spec=MasterKey)
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.master_key = self.old_key
        self.flow = ReceiverMasterPasswordChangeFlow()
        self.progress = QSignalSpy(self.flow.progress)
        self.completed = QSignalSpy(self.flow.completed)
        self.failed = QSignalSpy(self.flow.failed)

    def run_change(self) -> None:
        """Run the production worker synchronously when testing backend ordering and failures."""
        self.flow._change_receiver_master_password_in_background(self.backend, 'old secret', 'new secret')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_success_pauses_reloads_rekeys_and_resumes_same_backend_in_order(self) -> None:
        """Completion uses the replacement key and emits only after Receiver output has resumed."""
        def rekey(current: str, replacement: str, progress) -> None:
            """Emulate a completed rekey and its detailed progress without real database writes."""
            self.assertEqual((current, replacement), ('old secret', 'new secret'))
            self.backend.master_key = self.new_key
            progress('rekey complete')
        self.backend.change_receiver_master_password.side_effect = rekey
        self.run_change()
        calls = self.backend.method_calls
        self.assertEqual([invocation[0] for invocation in calls],
                         ['pause_receiver_output', 'reload_database_state', 'change_receiver_master_password',
                          'resume_receiver_output'])
        self.assertEqual(calls[1], call.reload_database_state(include_local_key=True))
        self.assertEqual([self.progress.at(i)[0] for i in range(self.progress.count())],
                         ['Pausing Receiver database worker...', 'Loading latest Receiver database state...',
                          'rekey complete', 'Resuming Receiver database worker...'])
        self.assertEqual(self.completed.count(), 1)
        self.assertIs(self.completed.at(0)[0], self.new_key)
        self.assertIs(self.completed.at(0)[1], self.backend)
        self.assertIsNot(self.completed.at(0)[0], self.old_key)
        self.assertEqual(self.failed.count(), 0)

    def test_failure_before_pause_keeps_backend_and_does_not_resume_unpaused_output(self) -> None:
        """A pause failure reports the existing key and cannot begin any database rekey."""
        self.backend.pause_receiver_output.side_effect = OSError('Worker unavailable')
        self.run_change()
        self.backend.resume_receiver_output.assert_not_called()
        self.backend.reload_database_state.assert_not_called()
        self.backend.change_receiver_master_password.assert_not_called()
        self.assertEqual(self.failed.count(), 1)
        failure = self.failed.at(0)[0]
        self.assertEqual(failure.message, 'OSError: Worker unavailable')
        self.assertIs(failure.master_key, self.old_key)
        self.assertIs(failure.backend, self.backend)
        self.assertEqual(self.completed.count(), 0)

    def test_failure_after_pause_resumes_and_preserves_the_current_key(self) -> None:
        """Recovery uses the backend's current key even if replacement had already occurred."""
        for error in (OSError('Read failed'), RuntimeError('Invalid password'), ValueError('Bad state'), SystemExit()):
            with self.subTest(error=type(error).__name__):
                self.backend.reset_mock()
                self.backend.master_key = self.new_key
                self.backend.change_receiver_master_password.side_effect = error
                before = self.failed.count()
                self.run_change()
                self.backend.resume_receiver_output.assert_called_once_with()
                self.assertEqual(self.failed.count(), before + 1)
                failure = self.failed.at(before)[0]
                expected = f'{type(error).__name__}: {error}' if str(error) else type(error).__name__
                self.assertEqual(failure.message, expected)
                self.assertIs(failure.master_key, self.new_key)
                self.assertIs(failure.backend, self.backend)
                self.assertEqual(self.completed.count(), 0)

    def test_rekeying_failure_stops_processes_and_marks_backend_unavailable(self) -> None:
        """Stop the backend after a rekeying failure without resuming inconsistent databases."""
        self.backend.change_receiver_master_password.side_effect = RekeyingError('Rekey failed')
        self.run_change()
        self.backend.stop_processes.assert_called_once_with()
        self.backend.resume_receiver_output.assert_not_called()
        self.assertEqual(self.failed.count(), 1)
        failure = self.failed.at(0)[0]
        self.assertEqual(failure.message, 'RekeyingError: Rekey failed')
        self.assertIs(failure.master_key, self.old_key)
        self.assertIsNone(failure.backend)
        self.assertEqual(self.completed.count(), 0)

    def test_reload_failure_skips_rekey_and_resume_failure_marks_backend_unavailable(self) -> None:
        """A failed recovery must not expose a backend whose output worker remains stopped."""
        self.backend.reload_database_state.side_effect = ValueError('Could not reload')
        self.backend.resume_receiver_output.side_effect = OSError('Resume unavailable')
        self.run_change()
        self.backend.change_receiver_master_password.assert_not_called()
        self.backend.resume_receiver_output.assert_called_once_with()
        self.assertEqual(self.failed.count(), 1)
        failure = self.failed.at(0)[0]
        self.assertEqual(failure.message, 'ValueError: Could not reload; output resume failed: OSError: Resume unavailable')
        self.assertIs(failure.master_key, self.old_key)
        self.assertIsNone(failure.backend)
        self.assertEqual(self.completed.count(), 0)

    def test_failed_normal_resume_is_retried_before_result_is_reported(self) -> None:
        """One failed resume can recover on retry, without falsely reporting overall success."""
        self.backend.resume_receiver_output.side_effect = [RuntimeError('First resume failed'), None]
        self.backend.master_key = self.new_key
        self.run_change()
        self.assertEqual(self.backend.resume_receiver_output.call_args_list, [call(), call()])
        failure = self.failed.at(0)[0]
        self.assertEqual(failure.message, 'RuntimeError: First resume failed')
        self.assertIs(failure.backend, self.backend)
        self.assertIs(failure.master_key, self.new_key)
        self.assertEqual(self.completed.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                    GUI interaction / state transitions                    │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_thread_is_busy_until_gui_handles_result_and_rejects_other_backend(self) -> None:
        """A second request cannot rekey another backend while the first result awaits GUI delivery."""
        release = threading.Event()
        worker_threads = []
        def pause() -> None:
            """Hold work at the backend boundary while the busy state is checked."""
            worker_threads.append(threading.current_thread())
            if not release.wait(2):
                raise RuntimeError('Test backend was not released')
        self.backend.pause_receiver_output.side_effect = pause
        observer = CompletionObserver(self.flow)
        self.flow.completed.connect(observer.complete)
        other_backend = Mock(spec=ReceiverBackend)
        self.assertFalse(self.flow.running)
        self.assertTrue(self.flow.start(self.backend, 'old secret', 'new secret'))
        worker = cast(threading.Thread, self.flow._thread)
        self.addCleanup(worker.join, 2)
        self.addCleanup(release.set)
        self.assertTrue(self.flow.running)
        self.assertFalse(self.flow.start(other_backend, 'other secret', 'other replacement'))
        other_backend.pause_receiver_output.assert_not_called()
        release.set()
        worker.join(2)
        self.assertFalse(worker.is_alive())
        self.assertTrue(worker.daemon)
        self.assertEqual(worker_threads, [worker])
        self.assertTrue(self.flow.running)
        self.assertEqual(observer.results, [])
        self.app.processEvents()
        self.assertEqual(observer.results, [(self.old_key, self.backend)])
        self.assertEqual(observer.delivery_threads, [self.app.thread()])
        self.assertFalse(self.flow.running)
        self.backend.pause_receiver_output.side_effect = None
        self.assertTrue(self.flow.start(self.backend, 'retry old', 'retry new'))
        retry = cast(threading.Thread, self.flow._thread)
        retry.join(2)
        self.assertFalse(retry.is_alive())
        self.app.processEvents()
        self.assertFalse(self.flow.running)
        self.assertEqual(len(observer.results), 2)


if __name__ == '__main__':
    unittest.main()
