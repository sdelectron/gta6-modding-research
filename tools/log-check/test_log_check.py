"""Synthetic logs only."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import log_check

BOUND = "bound          demo.exe: 2 hle, 3 host, 1 title, 0 missing\n"
COMPANION = "bound          helper.dll: 1 hle, 4 host, 0 title, 0 missing\n"
STDERR = (
    "2026-01-01T00:00:01Z  WARN larp::demo: something worth reading\n"
    "2026-01-01T00:00:05Z  INFO larp_gpu::host: times between presents over 150 frames\n"
)
RECREATED = ("2026-01-01T00:01:30Z  WARN larp_gpu::host: swap chain: its window "
             "was destroyed; making it again for the title's current window\n")


class LogCheck(unittest.TestCase):
    def run_tool(self, stdout, stderr=STDERR, extra=()):
        tmp = Path(tempfile.mkdtemp())
        (tmp / "out.log").write_text(stdout)
        (tmp / "err.log").write_text(stderr)
        return log_check.main(
            ["--stdout", str(tmp / "out.log"), "--stderr", str(tmp / "err.log"), *extra]
        )

    def test_clean_pair_of_images(self):
        self.assertEqual(self.run_tool(BOUND + COMPANION), 0)

    def test_mixed_runs_are_unreadable(self):
        self.assertEqual(self.run_tool(BOUND + BOUND), 2)

    def test_malformed_binding_is_unreadable(self):
        self.assertEqual(self.run_tool("bound demo.exe: 0 missing\n"), 2)

    def test_no_bindings_is_unreadable(self):
        self.assertEqual(self.run_tool("starting up\n"), 2)

    def test_missing_fails_unless_allowed(self):
        stdout = BOUND.replace("0 missing", "2 missing")
        self.assertEqual(self.run_tool(stdout), 1)
        self.assertEqual(self.run_tool(stdout, extra=("--allow-missing",)), 0)

    def test_window_recreation_only_fails_when_strict(self):
        self.assertEqual(self.run_tool(BOUND, STDERR + RECREATED), 0)
        self.assertEqual(
            self.run_tool(BOUND, STDERR + RECREATED, ("--strict-shutdown",)), 1
        )

    def test_ansi_colours_do_not_hide_warnings(self):
        lines = log_check.ANSI.sub("", "\x1b[33m2026  WARN x: y\x1b[0m").splitlines()
        self.assertEqual(len(log_check.diagnostics(lines)), 1)


if __name__ == "__main__":
    unittest.main()
