"""Test Receiver worker setup, start and stop behavior, and stdin fallback.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import io
import os
import tempfile
import unittest

from multiprocessing import Process
from typing import cast
from unittest.mock import call, Mock, patch

from src.backend.receiver.process_gateway_dispatcher_rx import process_dispatcher
from src.backend.receiver.process_output import process_output
from src.common.gateway.gateway import Gateway
from src.common.launch_args import LaunchArgumentsTCB
from src.common.process import process_gateway_reader, process_serial_gateway_reader
from src.common.queues import RxQueue
from src.common.statics import ProgramID, ProgramName
from src.common.types_custom import BoolDataDiodeSockets, BoolLocalTest, BoolQubes, BoolUnitTesting, IntStdInFD
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_keys import KeyStore
from src.database.db_local_key import LocalKeyDB
from src.database.db_logs import MessageLog
from src.database.db_masterkey import MasterKey
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.gui.receiver.backend_and_state.process_runtime import ReceiverProcessRuntime


class TestReceiverProcessRuntime(unittest.TestCase):
    """Mock hardware/process launch boundaries without running the infinite Receiver workers."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_runtime_binds_each_worker_to_exact_current_dependencies_and_gui_queues(self) -> None:
        """Output must receive the current key, profile directory and both correct GUI queues."""
        arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(True),
                                       BoolDataDiodeSockets(False), BoolQubes(False))
        settings = Mock(spec=Settings, autoreplay_times=3)
        contacts = Mock(spec=ContactList)
        keys = Mock(spec=KeyStore)
        local_key = Mock(spec=LocalKeyDB)
        groups = Mock(spec=GroupList)
        master_key = Mock(spec=MasterKey)
        message_log = Mock(spec=MessageLog)
        profiles = Mock(spec=ProfileDirectory)
        queues = Mock(spec=RxQueue)
        queues.serial_replay_count = Mock(value=0)
        queues.receiver_system_messages = Mock(name='system_messages')
        queues.receiver_gui_messages = Mock(name='gui_messages')
        gateway = Mock(spec=Gateway)
        gateway.settings = Mock(serial_interfaces=['ttyUSB0'])
        workers = [Mock(spec=Process, name=name) for name in ('reader', 'dispatcher', 'output')]
        with (patch('src.gui.receiver.backend_and_state.process_runtime.RxQueue', return_value=queues) as queue_factory,
              patch('src.gui.receiver.backend_and_state.process_runtime.Gateway', return_value=gateway) as gateway_factory,
              patch('src.gui.receiver.backend_and_state.process_runtime.Process', side_effect=workers) as process_factory,
              patch.object(ReceiverProcessRuntime, '_stdin_fd', return_value=IntStdInFD(17)) as stdin_fd):
            runtime = ReceiverProcessRuntime._create_process_runtime(arguments, settings, contacts, keys, local_key,
                                                                      groups, master_key, message_log, profiles)
        queue_factory.assert_called_once_with()
        gateway_factory.assert_called_once_with(arguments)
        gateway.configure_serial_notifications.assert_called_once_with(settings)
        self.assertEqual(queues.serial_replay_count.value, 3)
        stdin_fd.assert_called_once_with()
        self.assertEqual(process_factory.call_args_list,
                         [call(target=process_gateway_reader, args=(queues, gateway)),
                          call(target=process_dispatcher, args=(queues, gateway)),
                          call(target=process_output, args=(queues, gateway, settings, contacts, keys, local_key,
                                                            groups, master_key, message_log, profiles, IntStdInFD(17),
                                                            BoolUnitTesting(False), queues.receiver_system_messages,
                                                            queues.receiver_gui_messages))])
        self.assertIs(runtime.queues, queues)
        self.assertIs(runtime.gateway, gateway)
        self.assertEqual(runtime.process_list, workers)
        for worker in workers:
            worker.start.assert_not_called()

        serial_arguments = LaunchArgumentsTCB(ProgramName.RECEIVER, ProgramID.RX, BoolLocalTest(False),
                                              BoolDataDiodeSockets(False), BoolQubes(False))
        with (patch('src.gui.receiver.backend_and_state.process_runtime.RxQueue', return_value=queues),
              patch('src.gui.receiver.backend_and_state.process_runtime.Gateway', return_value=gateway),
              patch('src.gui.receiver.backend_and_state.process_runtime.Process', side_effect=workers) as process_factory,
              patch.object(ReceiverProcessRuntime, '_stdin_fd', return_value=IntStdInFD(17))):
            runtime = ReceiverProcessRuntime._create_process_runtime(serial_arguments, settings, contacts, keys, local_key,
                                                                      groups, master_key, message_log, profiles)
        self.assertEqual(process_factory.call_args_list[0],
                         call(name='serial_gateway_reader', target=process_serial_gateway_reader, args=(queues, gateway)))
        self.assertEqual(runtime.process_list, workers)

    def test_start_runs_only_unstarted_workers_and_does_not_restart_completed_workers(self) -> None:
        """Repeated startup cannot duplicate live output processing or restart a finished process."""
        unstarted, alive, finished = (Mock(spec=Process) for _ in range(3))
        unstarted.pid, alive.pid, finished.pid = None, 17, 18
        unstarted.start.side_effect = lambda: setattr(unstarted, 'pid', 19)
        runtime = ReceiverProcessRuntime()
        runtime.process_list = [unstarted, alive, finished]
        runtime.start_processes()
        runtime.start_processes()
        unstarted.start.assert_called_once_with()
        alive.start.assert_not_called()
        finished.start.assert_not_called()

    def test_stop_terminates_all_live_workers_before_reaping_started_workers(self) -> None:
        """A slow join cannot delay termination of other workers; never join an unstarted process."""
        first, finished, unstarted, last = (Mock(spec=Process) for _ in range(4))
        first.pid, finished.pid, unstarted.pid, last.pid = 17, 18, None, 19
        first.name, finished.name, unstarted.name, last.name = 'serial_gateway_reader', 'dispatcher', 'unused', 'output'
        first.is_alive.return_value = last.is_alive.return_value = True
        finished.is_alive.return_value = unstarted.is_alive.return_value = False
        timeline = Mock()
        for name, worker in (('first', first), ('finished', finished), ('unstarted', unstarted), ('last', last)):
            timeline.attach_mock(worker, name)
        runtime = ReceiverProcessRuntime()
        runtime.process_list = [first, finished, unstarted, last]
        runtime.stop_processes()
        self.assertEqual(timeline.mock_calls,
                         [call.first.is_alive(), call.first.terminate(), call.finished.is_alive(),
                          call.unstarted.is_alive(), call.last.is_alive(), call.last.terminate(),
                          call.first.join(timeout=10.0), call.finished.join(timeout=1.0), call.last.join(timeout=1.0)])

    def test_dead_worker_prevents_successful_start_and_identifies_failed_process(self) -> None:
        """Reject an exited worker even when it has a PID and must not be restarted."""
        for failed_index in range(3):
            with self.subTest(failed_index=failed_index):
                workers = [Mock(spec=Process) for _ in range(3)]
                for index, worker in enumerate(workers):
                    worker.pid      = 17 + index
                    worker.name     = f'receiver-worker-{index}'
                    worker.exitcode = -15 if index == failed_index else None
                    worker.is_alive.return_value = index != failed_index

                runtime = ReceiverProcessRuntime()
                runtime.process_list = cast(list[Process], workers)
                with self.assertRaisesRegex(RuntimeError,
                                            rf'Receiver worker receiver-worker-{failed_index} is not running '
                                            r'\(exit code: -15\)\.'):
                    runtime.start_processes()

                for index, worker in enumerate(workers):
                    worker.start.assert_not_called()
                    if index <= failed_index:
                        worker.is_alive.assert_called_once_with()
                    else:
                        worker.is_alive.assert_not_called()

    def test_partial_start_failure_can_be_cleaned_up_without_starting_remaining_worker(self) -> None:
        """The shell can stop an already-started reader after dispatcher startup fails."""
        reader, dispatcher, output = (Mock(spec=Process) for _ in range(3))
        reader.pid = dispatcher.pid = output.pid = None
        reader.start.side_effect = lambda: setattr(reader, 'pid', 17)
        reader.is_alive.side_effect = lambda: reader.pid is not None
        dispatcher.start.side_effect = OSError('process unavailable')
        dispatcher.is_alive.return_value = output.is_alive.return_value = False
        runtime = ReceiverProcessRuntime()
        runtime.process_list = [reader, dispatcher, output]
        with self.assertRaisesRegex(OSError, 'process unavailable'):
            runtime.start_processes()
        runtime.stop_processes()
        reader.terminate.assert_called_once_with()
        reader.join.assert_called_once_with(timeout=1.0)
        dispatcher.join.assert_not_called()
        output.start.assert_not_called()
        output.join.assert_not_called()

    def test_real_stdin_descriptor_is_retained_without_opening_devnull(self) -> None:
        """A usable inherited stream reaches output unchanged and remains owned by its caller."""
        with (tempfile.TemporaryFile() as stream,
              patch('src.gui.receiver.backend_and_state.process_runtime.sys.stdin', stream),
              patch('src.gui.receiver.backend_and_state.process_runtime.os.open') as open_fd):
            self.assertEqual(ReceiverProcessRuntime._stdin_fd(), stream.fileno())
            self.assertFalse(stream.closed)
            open_fd.assert_not_called()

    def test_unavailable_stdin_uses_real_readable_devnull_descriptor(self) -> None:
        """Captured stdin and a closed stream both yield EOF rather than an invalid worker descriptor."""
        with tempfile.TemporaryFile() as closed_stream:
            pass
        for stream in (io.StringIO('captured stdin'), closed_stream):
            with self.subTest(stream=type(stream).__name__):
                with patch('src.gui.receiver.backend_and_state.process_runtime.sys.stdin', stream):
                    descriptor = ReceiverProcessRuntime._stdin_fd()
                try:
                    self.assertEqual(os.read(descriptor, 1), b'')
                finally:
                    os.close(descriptor)


if __name__ == '__main__':
    unittest.main()
