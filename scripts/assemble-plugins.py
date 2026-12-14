import argparse
import json
import shutil
import sys
from pathlib import Path

BENCH = "embarch-api"
MARKETPLACE_DIR = ".claude-plugin"
MANIFEST = "plugin.json"
MARKETPLACE = "marketplace.json"


def stamp_version(plugin_dir: Path, version: str) -> None:
    manifest = plugin_dir / MARKETPLACE_DIR / MANIFEST
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data.get("name") != BENCH:
        raise SystemExit(f"{manifest} names {data.get('name')!r}, not {BENCH!r}")
    data["version"] = version
    manifest.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def catalog(source_marketplace: dict, bench_description: str) -> dict:
    others = [p for p in source_marketplace.get("plugins", []) if p.get("name") != BENCH]
    return {
        "name": source_marketplace["name"],
        "description": source_marketplace.get("description", ""),
        "owner": source_marketplace.get("owner", {}),
        "plugins": [{"name": BENCH, "source": f"./{BENCH}", "description": bench_description}] + others,
    }


def assemble(api_plugin: Path, marketplace: Path, version: str, out: Path) -> Path:
    if not (api_plugin / MARKETPLACE_DIR / MANIFEST).is_file():
        raise SystemExit(f"{api_plugin} is not a plugin folder (no {MARKETPLACE_DIR}/{MANIFEST})")
    root = out / "plugins"
    if root.exists():
        shutil.rmtree(root)
    shutil.copytree(api_plugin, root / BENCH)
    stamp_version(root / BENCH, version)
    source = json.loads(marketplace.read_text(encoding="utf-8"))
    bench = next((p for p in source.get("plugins", []) if p.get("name") == BENCH), {})
    (root / MARKETPLACE_DIR).mkdir(parents=True)
    (root / MARKETPLACE_DIR / MARKETPLACE).write_text(
        json.dumps(catalog(source, bench.get("description", "")), indent=2) + "\n", encoding="utf-8"
    )
    return root


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(
        description="Build the suite release's plugins/ folder: the bench plugin at the suite version, "
        "and a directory marketplace that lists it beside the umbrella marketplace's other plugins."
    )
    p.add_argument("--api-plugin", type=Path, required=True, help="embarch-api's plugin/ folder at the release's api tag")
    p.add_argument("--marketplace", type=Path, required=True, help="the umbrella's .claude-plugin/marketplace.json")
    p.add_argument("--version", required=True, help="the suite version, stamped into the bench plugin's plugin.json")
    p.add_argument("--out", type=Path, required=True, help="the unpacked release folder; plugins/ is written inside it")
    a = p.parse_args(argv)
    root = assemble(a.api_plugin, a.marketplace, a.version, a.out)
    print(f"assembled {root}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
