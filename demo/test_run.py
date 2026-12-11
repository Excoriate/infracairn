import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from run import registry_process


class RegistryProcessTest(unittest.TestCase):
    def test_interrupt_during_spawn_reaps_child(self):
        launch = subprocess.Popen
        for interruption, exception in ((signal.SIGINT, KeyboardInterrupt),
                                        (signal.SIGTERM, SystemExit)):
            with self.subTest(interruption=interruption), tempfile.TemporaryFile() as logs:
                children = []

                def interrupt_after_spawn(*args, **kwargs):
                    child = launch(*args, **kwargs)
                    children.append(child)
                    os.kill(os.getpid(), interruption)
                    return child

                try:
                    with patch.object(subprocess, "Popen", interrupt_after_spawn):
                        with self.assertRaises(exception) as result:
                            with registry_process([sys.executable, "-c", "import time; time.sleep(60)"],
                                                  cwd=None, env=None, logs=logs):
                                self.fail("startup continued despite an interruption")
                    self.assertEqual(len(children), 1)
                    self.assertIsNotNone(children[0].poll())
                    if interruption == signal.SIGTERM:
                        self.assertEqual(result.exception.code, 143)
                finally:
                    for child in children:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=5)
