"""A synthetic checkout with every registration form the parser knows."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import registry_snapshot as rs

MOD = """
pub(crate) fn modules() -> Vec<HleModule> {
    vec![
        alpha::module(),
        beta::module(),
    ]
}
"""

ALPHA = '''
const MANGLED: &str = "?_Demo@std@@YAXXZ";

pub(crate) fn module() -> HleModule {
    let mut module = HleModule {
        name: "alpha",
        dlls: &["kernel32.dll", "api-ms-win-core-*"],
        exports: vec![
            hle_export!(CreateFileW),
            HleExport { name: "LiteralName", address: 0 },
            HleExport {
                name: MANGLED,
                address: 0,
            },
        ],
    };
    if extents::enabled() {
        module.exports.extend([hle_export!(CloseHandle)]);
    }
    module
}
'''

BETA = '''
pub(crate) fn module() -> HleModule {
    HleModule {
        name: "beta",
        dlls: &["gameinput.dll"],
        exports: vec![ordinal("#1")],
    }
}
'''


def checkout(root: Path) -> Path:
    modules = root / "crates/larp-hle/src/modules"
    modules.mkdir(parents=True)
    (modules / "mod.rs").write_text(MOD)
    (modules / "alpha.rs").write_text(ALPHA)
    (modules / "beta.rs").write_text(BETA)
    return root


class Registry(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.registry = rs.read_registry(checkout(Path(self.tmp.name)))

    def tearDown(self):
        self.tmp.cleanup()

    def test_forms_and_order(self):
        self.assertEqual([e["module"] for e in self.registry], ["alpha", "beta"])
        self.assertEqual(
            set(self.registry[0]["symbols"]),
            {"CreateFileW", "LiteralName", "?_Demo@std@@YAXXZ", "CloseHandle"},
        )
        self.assertEqual(set(self.registry[1]["symbols"]), {"#1"})

    def test_conditional_stays_conditional(self):
        self.assertTrue(self.registry[0]["symbols"]["CloseHandle"])
        self.assertFalse(self.registry[0]["symbols"]["CreateFileW"])
        self.assertEqual(
            rs.route(self.registry, "kernel32.dll", "CloseHandle", False), "unregistered"
        )
        self.assertEqual(
            rs.route(self.registry, "kernel32.dll", "CloseHandle", True), "alpha"
        )

    def test_prefix_and_ordinal(self):
        self.assertEqual(
            rs.route(self.registry, "api-ms-win-core-file-l1.dll", "CreateFileW", False),
            "alpha",
        )
        self.assertEqual(rs.route(self.registry, "gameinput.dll", "#1", False), "beta")
        self.assertEqual(
            rs.route(self.registry, "gameinput.dll", "1", False), "unregistered"
        )

    def test_unknown_idiom_refuses_rather_than_skipping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = checkout(Path(tmp))
            path = root / "crates/larp-hle/src/modules/beta.rs"
            path.write_text(BETA.replace('vec![ordinal("#1")]', "exports_from_macro!()"))
            with self.assertRaises(SystemExit):
                rs.read_registry(root)


if __name__ == "__main__":
    unittest.main()
