import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("ap", Path(__file__).with_name("assemble-plugins.py"))
ap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ap)

UMBRELLA = Path(__file__).resolve().parent.parent
SIBLING_PLUGIN = UMBRELLA.parent / "embarch-api" / "plugin"


def fake_plugin(root: Path) -> Path:
    plugin = root / "plugin"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / "rules").mkdir()
    (plugin / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "embarch-api", "version": "0.1.0"}))
    (plugin / "rules" / "r.md").write_text("---\nname: r\n---\nm\n")
    return plugin


class Assemble(unittest.TestCase):
    def test_the_bench_plugin_is_copied_at_the_suite_version_and_listed_first(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            root = ap.assemble(fake_plugin(t), UMBRELLA / ".claude-plugin" / "marketplace.json", "2.3.4", t / "dist")
            self.assertEqual(json.loads((root / "embarch-api" / ".claude-plugin" / "plugin.json").read_text())["version"], "2.3.4")
            self.assertTrue((root / "embarch-api" / "rules" / "r.md").is_file())
            market = json.loads((root / ".claude-plugin" / "marketplace.json").read_text())
            self.assertEqual(market["name"], "embarch")
            self.assertEqual(market["plugins"][0]["name"], "embarch-api")
            self.assertEqual(market["plugins"][0]["source"], "./embarch-api")
            others = {p["name"]: p["source"] for p in market["plugins"][1:]}
            self.assertIn("embarch-desk", others)
            self.assertEqual(others["embarch-desk"]["source"], "git-subdir")
            self.assertNotIn("embarch-api", others)

    def test_a_second_run_replaces_the_folder(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            plugin = fake_plugin(t)
            ap.assemble(plugin, UMBRELLA / ".claude-plugin" / "marketplace.json", "1.0.0", t / "dist")
            (plugin / "rules" / "r.md").unlink()
            root = ap.assemble(plugin, UMBRELLA / ".claude-plugin" / "marketplace.json", "1.0.1", t / "dist")
            self.assertFalse((root / "embarch-api" / "rules" / "r.md").exists())

    def test_a_folder_that_is_not_the_bench_plugin_is_refused(self):
        with tempfile.TemporaryDirectory() as t:
            t = Path(t)
            with self.assertRaises(SystemExit):
                ap.assemble(t, UMBRELLA / ".claude-plugin" / "marketplace.json", "1.0.0", t / "dist")
            plugin = fake_plugin(t)
            (plugin / ".claude-plugin" / "plugin.json").write_text(json.dumps({"name": "other"}))
            with self.assertRaises(SystemExit):
                ap.assemble(plugin, UMBRELLA / ".claude-plugin" / "marketplace.json", "1.0.0", t / "dist2")

    @unittest.skipUnless(SIBLING_PLUGIN.is_dir(), "no embarch-api checkout beside this one")
    def test_the_real_bench_plugin_assembles(self):
        with tempfile.TemporaryDirectory() as t:
            root = ap.assemble(SIBLING_PLUGIN, UMBRELLA / ".claude-plugin" / "marketplace.json", "9.9.9", Path(t))
            self.assertTrue((root / "embarch-api" / "hooks" / "hooks.json").is_file())
            self.assertTrue((root / "embarch-api" / "policy.md").is_file())


if __name__ == "__main__":
    unittest.main()
