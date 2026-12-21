# Unit checks for windows/active-response/nixguard-harden.py, the launcher Wazuh runs as nixguard-harden.exe: it passes
# only checked words to nixguard-harden.ps1, as separate arguments, and reports when the script cannot run at all.
# subprocess.run is replaced by a fake; nothing runs PowerShell. The script itself: tests/windows-harden.test.ps1.
# Run: python3 -m unittest discover -s tests -p "test_*.py"
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULT_LINE = re.compile(r"^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} active-response/bin/nixguard-harden: (\{.*\})$")
RUN = "ngr-0123456789abcdef0123"


def load():
    spec = importlib.util.spec_from_file_location("nixguard_harden", os.path.join(ROOT, "windows", "active-response", "nixguard-harden.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Launcher(unittest.TestCase):
    def setUp(self):
        self.module = load()
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.module.LOG_FILE = os.path.join(self.dir, "active-responses.log")
        self.script = os.path.join(self.dir, "nixguard-harden.ps1")
        with open(self.script, "w") as f:
            f.write("# fake\n")
        self.calls = []

    def run_launcher(self, extra_args, run=None, script=True):
        if not script:
            os.unlink(self.script)

        def fake_run(argv, **kwargs):
            self.calls.append((argv, kwargs))
            if run:
                return run(argv, **kwargs)
            return mock.Mock(returncode=0, stdout=b"", stderr=b"")
        stdin = io.StringIO(json.dumps({"version": 1, "command": "add", "parameters": {"extra_args": extra_args}}) + "\n")
        with mock.patch.object(self.module.subprocess, "run", fake_run), mock.patch.object(self.module, "script_path", lambda: self.script):
            code = self.module.main(stdin)
        results = []
        if os.path.exists(self.module.LOG_FILE):
            with open(self.module.LOG_FILE) as f:
                results = [json.loads(m.group(1)) for m in map(RESULT_LINE.match, f.read().splitlines()) if m]
        return code, (results[-1] if results else None)

    def test_passes_the_three_words_as_separate_arguments(self):
        code, result = self.run_launcher(["apply", "win-screen-lock", RUN])
        self.assertEqual(code, 0)
        self.assertIsNone(result)  # the script writes its own result line
        argv, kwargs = self.calls[0]
        self.assertTrue(argv[0].lower().endswith("powershell.exe"))
        self.assertEqual(argv[1:], ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", self.script,
                                    "-Op", "apply", "-Fix", "win-screen-lock", "-Run", RUN])
        self.assertNotIn("shell", kwargs)
        self.assertIn("timeout", kwargs)

    def test_undo(self):
        self.run_launcher(["undo", "win-autoplay-off", RUN])
        self.assertEqual(self.calls[0][0][-6:], ["-Op", "undo", "-Fix", "win-autoplay-off", "-Run", RUN])

    def test_refuses_an_operation_it_does_not_know(self):
        code, result = self.run_launcher(["-Command", "win-screen-lock", RUN])
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, [])
        self.assertEqual((result["nixguard"]["result"], result["nixguard"]["reason"], result["nixguard"]["target"]), ("failure", "invalid-operation", ""))

    def test_refuses_a_fix_id_that_is_not_a_plain_word(self):
        for fix in ("win-screen-lock; calc", "-Op", "WIN", "", "x" * 60, "a b"):
            self.calls.clear()
            code, result = self.run_launcher(["apply", fix, RUN])
            self.assertEqual(code, 1, fix)
            self.assertEqual(self.calls, [], fix)
            self.assertEqual(result["nixguard"]["reason"], "unknown-fix", fix)
            self.assertEqual(result["nixguard"]["target"], "", fix)

    def test_drops_a_run_id_of_the_wrong_shape(self):
        self.run_launcher(["apply", "win-screen-lock", 'ngr-x" -Op undo'])
        self.assertEqual(self.calls[0][0][-1], "")

    def test_missing_script_is_reported(self):
        code, result = self.run_launcher(["apply", "win-screen-lock", RUN], script=False)
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, [])
        self.assertEqual(result["nixguard"], {"action": "harden", "target": "win-screen-lock", "run": RUN, "result": "failure", "reason": "unknown-fix"})

    def test_timeout_is_reported(self):
        def slow(argv, **kwargs):
            raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))
        code, result = self.run_launcher(["undo", "win-screen-lock", RUN], run=slow)
        self.assertEqual(code, 1)
        self.assertEqual((result["command"], result["nixguard"]["action"], result["nixguard"]["reason"]), ("delete", "unharden", "timed-out"))

    def test_bad_input_is_refused(self):
        code = self.module.main(io.StringIO("not json\n"))
        self.assertEqual(code, 1)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
