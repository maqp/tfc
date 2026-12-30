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


import sys

from types import TracebackType
from typing import Optional as O

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMainWindow


def run_launch_test(app: QApplication, window: QMainWindow) -> int:
    """Exercise initial GUI events and fail on exceptions raised in Qt callbacks.

    Keep the unauthenticated window alive long enough to paint and run its
    initial timers. Do not create profiles, log in, or start network workers.
    """
    failed = False

    previous_hook = sys.excepthook

    def report_failure(exception_type : type[BaseException],
                       exception      : BaseException,
                       traceback      : O[TracebackType],
                       ) -> None:
        """Print callback failures and return a failing process status."""
        nonlocal failed
        failed = True
        previous_hook(exception_type, exception, traceback)
        app.exit(1)

    timer = QTimer(window)
    timer.setSingleShot(True)
    timer.timeout.connect(window.close)

    sys.excepthook = report_failure
    try:
        timer.start(1000)
        exit_code = app.exec()
    finally:
        timer.stop()
        window.close()
        sys.excepthook = previous_hook

    return 1 if failed else exit_code
