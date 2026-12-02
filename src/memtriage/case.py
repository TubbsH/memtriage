"""The case folder: everything one analysis produces, so the UI never re-runs Volatility.

Layout::

    case/
      manifest.json      image details, memtriage version, per-plugin status
      raw/<key>.json     unmodified Volatility JSON output
      dumps/             regions dumped by plugins such as malfind --dump
      logs/              plugin stderr
      snapshot.json      everything parsed into memtriage's model (memtriage parse)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from memtriage import __version__


class Case:
    def __init__(self, root: Path):
        self.root = Path(root)

    @property
    def raw_dir(self) -> Path:
        return self.root / "raw"

    @property
    def dump_dir(self) -> Path:
        return self.root / "dumps"

    @property
    def log_dir(self) -> Path:
        return self.root / "logs"

    @property
    def manifest_path(self) -> Path:
        return self.root / "manifest.json"

    def exists(self) -> bool:
        return self.manifest_path.exists()

    def create(self, image: Path) -> dict:
        for d in (self.root, self.raw_dir, self.dump_dir, self.log_dir):
            d.mkdir(parents=True, exist_ok=True)
        manifest = {
            "memtriage_version": __version__,
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "image": {"path": str(image.resolve()), "size_bytes": image.stat().st_size},
            "plugins": [],
        }
        self.write_manifest(manifest)
        return manifest

    def read_manifest(self) -> dict:
        return json.loads(self.manifest_path.read_text(encoding="utf-8"))

    def write_manifest(self, manifest: dict) -> None:
        self.manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    def write_json(self, name: str, data) -> Path:
        path = self.root / name
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return path
