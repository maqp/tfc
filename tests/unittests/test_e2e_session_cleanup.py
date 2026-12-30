"""Verify that E2E workers do not strand their backend children."""

import json
import os
import select
import signal
import subprocess
import sys
import time
import unittest

from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TextIO
from unittest.mock import Mock, patch

from tests.end_to_end.common.e2e_settings import E2E_INTERACTIVE_ENV
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import User
from tests.end_to_end.common.worker_processes import stop_worker


class TestSessionCleanup(unittest.TestCase):
    """Check cleanup of worker process groups."""

    def test_prepared_user_build_keeps_the_runner_display_preference(self) -> None:
        """Pass headless mode to the builder while clearing the enclosing test's fault."""
        self.enterContext(patch('tests.end_to_end.common.session.stop_worker'))
        session = FunctionalitySession((User.Alice,), build_users=True)
        self.addCleanup(session.cleanup)
        session.profiles[User.Alice] = 1

        with patch.dict(os.environ, {E2E_INTERACTIVE_ENV: '0', 'TFC_E2E_RATCHET_CATCHUP': '1'}), \
                patch('tests.end_to_end.common.session.launch_worker') as start:
            session.launch(User.Alice)

        worker_env = start.call_args.args[2]
        self.assertEqual(worker_env[E2E_INTERACTIVE_ENV], '0')
        self.assertNotIn('TFC_E2E_RATCHET_CATCHUP', worker_env)

    def test_prepared_startup_retries_one_silent_worker_from_a_fresh_copy(self) -> None:
        """Retire the stalled worker and surface its replacement's stage if it also stalls."""
        for recovered in (True, False):
            with self.subTest(recovered=recovered), TemporaryDirectory() as directory:
                cache = Path(directory)
                (cache / User.Alice).mkdir()
                (cache / 'handoff').mkdir()
                (cache / User.Alice / 'state').write_text('saved')
                for kind in ('address', 'local_key_digest'):
                    (cache / 'handoff' / f'alice.{kind}.json').write_text('{}')

                session = FunctionalitySession((User.Alice,), prepared_users=cache)
                workers: list[Mock] = []

                def launch(arguments : list[str],
                           cwd       : Path,
                           env       : dict[str, str],
                           log       : TextIO,
                           ) -> subprocess.Popen[str]:
                    """Simulate a live worker that stalls before writing its ready file."""
                    _ = cwd, log
                    state = Path(arguments[4]) / 'state'
                    self.assertEqual(state.read_text(), 'saved')
                    self.assertEqual(env['TFC_E2E_LOAD_USERS'], '1')
                    self.assertEqual(env['TFC_E2E_RESUME'], '1')
                    worker = Mock(spec=subprocess.Popen)
                    worker.poll.return_value = None
                    workers.append(worker)
                    state.write_text('changed in worker')
                    (session.shared / 'alice.stage.json').write_text(f'login attempt {len(workers)}')
                    if recovered and len(workers) == 2:
                        (session.shared / 'alice.ready.json').write_text('{}')
                    return worker

                with patch('tests.end_to_end.common.session.PREPARED_STARTUP_TIMEOUT_SECONDS', 0), \
                        patch('tests.end_to_end.common.session.launch_worker', side_effect=launch) as start, \
                        patch('tests.end_to_end.common.session.stop_worker') as stop:
                    if recovered:
                        try:
                            self.assertIs(session.__enter__(), session)
                            stop.assert_called_once_with(workers[0])
                        finally:
                            session.cleanup()
                    else:
                        with self.assertRaisesRegex(AssertionError, r'alice: prepared user .*login attempt 2'):
                            session.__enter__()
                    self.assertEqual(start.call_count, 2)
                    first, second = (call.args[0] for call in start.call_args_list)
                    self.assertNotEqual(first[4], second[4])  # Working directory
                    self.assertNotEqual(first[5], second[5])  # Local test profile

    def test_prepared_restart_reports_the_stalled_worker_without_retrying(self) -> None:
        """Bound a silent relaunch and identify the participant that never became ready."""
        self.enterContext(patch('tests.end_to_end.common.session.stop_worker'))
        session = FunctionalitySession((User.Alice, User.David), prepared_users=Path('unused'))
        self.addCleanup(session.cleanup)
        session.working_dirs = {side: session.root / side for side in session.sides}

        def launch(side             : User,
                   *,
                   resume           : bool,
                   password_changed : bool,
                   ) -> None:
            """Publish readiness for Alice and leave David in resumed login."""
            self.assertTrue(resume)
            self.assertFalse(password_changed)
            worker = Mock(spec=subprocess.Popen)
            worker.poll.return_value = None
            session.processes[side] = worker
            if side == User.Alice:
                (session.shared / 'alice.ready.json').write_text('{}')
            else:
                (session.shared / 'david.stage.json').write_text('resumed login')

        with patch.object(session, 'close'), \
                patch.object(session, 'launch', side_effect=launch) as start, \
                patch('tests.end_to_end.common.session.PREPARED_STARTUP_TIMEOUT_SECONDS', 0):
            with self.assertRaisesRegex(AssertionError, r'login after restart.*\ndavid: resumed login$'):
                session.restart()
            self.assertEqual(start.call_count, 2)

    def test_close_stops_children_after_gui_worker_exits(self) -> None:
        session = FunctionalitySession((User.Alice,))
        self.addCleanup(session.cleanup)
        process = subprocess.Popen(
            [sys.executable, '-c',
             'import subprocess, sys; '
             'child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]); '
             'print(child.pid, flush=True)'],
            stdout=subprocess.PIPE, text=True, start_new_session=True)
        session.processes[User.Alice] = process
        self.addCleanup(stop_worker, process)
        stdout = process.stdout
        assert stdout is not None
        self.addCleanup(stdout.close)
        child_pid = int(stdout.readline())
        self.assertEqual(process.wait(timeout=5), 0)
        child_stat = Path(f'/proc/{child_pid}/stat')
        self.assertTrue(child_stat.exists(), 'The backend must outlive its GUI for this regression')

        session.close(check_exit=True)

        deadline = time.monotonic() + 2
        state = None
        while time.monotonic() < deadline:
            try:
                state = child_stat.read_text().rsplit(')', 1)[1].split()[0]
            except FileNotFoundError:
                state = None
            if state in (None, 'Z'):
                break
            time.sleep(0.01)
        self.assertIn(state, (None, 'Z'),
                      'A backend from the retired worker group is still running')

    def test_teardown_does_not_repeat_a_worker_failure_reported_during_the_test(self) -> None:
        """Preserve the worker traceback as the failure when unittest invokes context cleanup."""
        session = FunctionalitySession((User.Alice,))
        self.addCleanup(session.cleanup)
        with subprocess.Popen([sys.executable, '-c', 'raise SystemExit(1)'],
                              text=True, start_new_session=True) as process:
            session.processes[User.Alice] = process
            error_file = session.shared / 'alice.error.json'
            error_file.write_text(json.dumps({'stage': 'opening the picker', 'traceback': 'the original error'}))
            self.assertEqual(process.wait(timeout=5), 1)

            with self.assertRaisesRegex(AssertionError, 'opening the picker:\nthe original error'):
                session.check_workers()
            with self.assertRaisesRegex(AssertionError, 'opening the picker:\nthe original error'):
                session.close(check_exit=True)
            session.__exit__(None, None, None)

        self.assertFalse(session.root.exists())

    def test_teardown_reports_a_worker_failure_first_seen_during_shutdown(self) -> None:
        """Report a distinct shutdown traceback even if the worker exits with status zero."""
        session = FunctionalitySession((User.Alice,))
        self.addCleanup(session.cleanup)
        with subprocess.Popen([sys.executable, '-c', 'raise SystemExit(0)'],
                              text=True, start_new_session=True) as process:
            session.processes[User.Alice] = process
            error_file = session.shared / 'alice.error.json'
            self.assertEqual(process.wait(timeout=5), 0)

            error_file.write_text(json.dumps({'stage': 'opening the picker', 'traceback': 'the original error'}))
            with self.assertRaisesRegex(AssertionError, 'opening the picker:\nthe original error'):
                session.check_workers()
            error_file.write_text(json.dumps({'stage': 'closing the picker', 'traceback': 'an independent error'}))
            with self.assertRaisesRegex(AssertionError, 'closing the picker:\nan independent error'):
                session.__exit__(None, None, None)

    def test_teardown_reports_an_exit_without_a_worker_traceback(self) -> None:
        """Keep the exit status when a crash prevents the worker from publishing a traceback."""
        session = FunctionalitySession((User.Alice,))
        self.addCleanup(session.cleanup)
        with subprocess.Popen([sys.executable, '-c', 'raise SystemExit(2)'],
                              text=True, start_new_session=True) as process:
            session.processes[User.Alice] = process
            self.assertEqual(process.wait(timeout=5), 2)

            (session.shared / 'alice.stage.json').write_text('refreshing groups')
            with self.assertRaisesRegex(AssertionError, r'alice: worker exited with code 2 .*refreshing groups'):
                session.__exit__(None, None, None)

    def test_shutdown_timeout_includes_the_last_worker_stage(self) -> None:
        """Identify the worker's last known stage when it stops processing commands."""
        session = FunctionalitySession((User.Alice,))
        self.addCleanup(session.cleanup)
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],
                                   text=True, start_new_session=True)
        session.processes[User.Alice] = process
        (session.shared / 'alice.stage.json').write_text(json.dumps({'stage': 'closing Relay'}))

        with patch('tests.end_to_end.common.session.PROCESS_SHUTDOWN_TIMEOUT_SECONDS', 0), \
                self.assertRaisesRegex(AssertionError, 'alice did not close.*closing Relay'):
            session.close(check_exit=True)

        session.__exit__(None, None, None)

    def test_worker_group_stops_when_controller_or_worker_exits(self) -> None:
        """Stop a live backend even when an abrupt exit skips Python cleanup."""
        worker_code = """
import faulthandler
import os
import subprocess
import sys
import time

assert faulthandler.is_enabled()
backend = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
print(os.getpid(), backend.pid, flush=True)
time.sleep(60)
"""
        controller_code = """
import os
import sys
import time
from pathlib import Path
from tests.end_to_end.common.worker_processes import launch_worker

launch_worker(['-c', sys.argv[1]], Path.cwd(), os.environ.copy(), sys.stdout)
time.sleep(60)
"""
        root = Path(__file__).resolve().parents[2]
        for exited in ('controller', 'worker'):
            with self.subTest(exited=exited), subprocess.Popen(
                    [sys.executable, '-c', controller_code, worker_code],
                    cwd=root, stdout=subprocess.PIPE, text=True) as controller:
                worker_pid = None
                try:
                    stdout = controller.stdout
                    assert stdout is not None
                    self.assertTrue(select.select([stdout], [], [], 10)[0], 'Worker did not report its backend')
                    worker_pid, backend_pid = map(int, stdout.readline().split())

                    poller = select.poll()
                    backend_fd = os.pidfd_open(backend_pid)
                    try:
                        poller.register(backend_fd, select.POLLIN)
                        target = controller.pid if exited == 'controller' else worker_pid
                        os.kill(target, signal.SIGKILL)
                        self.assertTrue(poller.poll(5_000), f'Backend survived the {exited} exit')
                    finally:
                        os.close(backend_fd)
                finally:
                    if worker_pid is not None:
                        with suppress(ProcessLookupError):
                            os.killpg(worker_pid, signal.SIGKILL)
                    controller.kill()
