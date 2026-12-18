"""Synthetic tests. No title, no runtime, nothing launched."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import first_entry
import summarize_runs
import verify_instrumentation

SOURCE = '''pub extern "system" fn DemoAlloc(size: usize) -> usize {
    size
}

pub unsafe extern "system" fn DemoFree(p: *mut u8) {}
'''


def make_tree(root: Path, text: str = SOURCE) -> Path:
    modules = root / "crates/larp-hle/src/modules"
    modules.mkdir(parents=True)
    (modules / "demo.rs").write_bytes(text.encode())
    (root / "crates/larp-hle/src/lib.rs").write_bytes(b"// untouched\n")
    return root


class Instrumentation(unittest.TestCase):
    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source = make_tree(tmp / "src")
            out = tmp / "copy"
            self.assertEqual(
                first_entry.main(
                    ["--source", str(source), "--out", str(out),
                     "--target", "demo:DemoAlloc", "--target", "demo:DemoFree"]
                ),
                0,
            )
            changed = verify_instrumentation.verify(source, out)
            self.assertEqual(list(changed.values()), [["DemoAlloc", "DemoFree"]])

    def test_extra_edit_is_caught(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            source = make_tree(tmp / "src")
            out = tmp / "copy"
            first_entry.main(["--source", str(source), "--out", str(out),
                              "--target", "demo:DemoAlloc"])
            path = out / "crates/larp-hle/src/modules/demo.rs"
            path.write_bytes(path.read_bytes().replace(b"    size\n", b"    size + 1\n"))
            with self.assertRaises(SystemExit):
                verify_instrumentation.verify(source, out)

    def test_missing_and_ambiguous_targets_refuse(self):
        with self.assertRaises(SystemExit):
            first_entry.instrument(SOURCE, "NoSuchHandler")
        with self.assertRaises(SystemExit):
            first_entry.instrument(SOURCE + SOURCE, "DemoAlloc")


def write_run(root: Path, stderr: str) -> Path:
    root.mkdir(parents=True)
    (root / "stderr.log").write_text(stderr)
    return root


WINDOW = ("2026-01-01T00:00:05Z  INFO larp_gpu::host: times between presents "
          "over 150 frames: shortest 30.0 ms, median 33.3, 95th percentile 33.8\n")


class Summaries(unittest.TestCase):
    def test_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            reference = write_run(tmp / "ref", WINDOW)
            observer = write_run(
                tmp / "obs",
                "2026-01-01T00:00:01Z  INFO FIRST_ENTRY DemoAlloc\n" + WINDOW,
            )
            out = tmp / "out"
            self.assertEqual(
                summarize_runs.main(
                    ["--reference", str(reference), "--observer", str(observer),
                     "--target", "demo:DemoAlloc", "--target", "demo:DemoFree",
                     "--out", str(out)]
                ),
                0,
            )
            table = (out / "observation.tsv").read_text()
            self.assertIn("DemoFree\tnot_observed\tunverified", table)

    def test_swapped_runs_refuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            marked = write_run(tmp / "a", "2026-01-01T00:00:01Z  INFO FIRST_ENTRY DemoAlloc\n")
            plain = write_run(tmp / "b", WINDOW)
            with self.assertRaises(SystemExit):
                summarize_runs.main(
                    ["--reference", str(marked), "--observer", str(plain),
                     "--target", "demo:DemoAlloc", "--out", str(tmp / "o")]
                )

    def test_double_first_entry_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = write_run(Path(tmp) / "r", "t  INFO FIRST_ENTRY DemoAlloc\n" * 2)
            with self.assertRaises(SystemExit):
                summarize_runs.summarize(run)


if __name__ == "__main__":
    unittest.main()
