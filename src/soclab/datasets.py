"""Download the public attack captures and read their events."""

from __future__ import annotations

import io
import json
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import yaml

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG = ROOT / "datasets.yaml"
DEFAULT_RAW_DIR = ROOT / "data" / "raw"


@dataclass
class Dataset:
    id: str
    path: str
    scenario: str
    expected: list[str] = field(default_factory=list)
    split: str = "dev"

    @property
    def expected_upper(self) -> set[str]:
        return {t.upper() for t in self.expected}


def load_catalog(path: Path = DEFAULT_CATALOG) -> tuple[str, list[Dataset]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    datasets = [Dataset(**d, split="dev") for d in data.get("datasets", [])]
    datasets += [Dataset(**d, split="holdout") for d in data.get("holdout", [])]
    return data["base_url"].rstrip("/"), datasets


def fetch(catalog: Path = DEFAULT_CATALOG, raw_dir: Path = DEFAULT_RAW_DIR, force: bool = False) -> list[Path]:
    """Download each dataset zip once; skip files that are already present."""
    base_url, datasets = load_catalog(catalog)
    raw_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for ds in datasets:
        target = raw_dir / f"{ds.id}.zip"
        if force or not target.exists():
            url = f"{base_url}/{ds.path}"
            print(f"downloading {ds.id}")
            with urllib.request.urlopen(url, timeout=120) as resp:
                target.write_bytes(resp.read())
        paths.append(target)
    return paths


def iter_events(zip_path: Path) -> Iterator[dict]:
    """Yield one dict per event from the JSON-lines file inside a dataset zip."""
    with zipfile.ZipFile(zip_path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json"):
                continue
            with zf.open(name) as raw:
                for line in io.TextIOWrapper(raw, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(event, dict):
                        yield event
