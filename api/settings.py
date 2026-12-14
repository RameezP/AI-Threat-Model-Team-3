"""Where the backend reads and writes. Defaults are the same folders the terminal scripts use."""

from __future__ import annotations

import json
import pathlib
import sys
from dataclasses import dataclass, field

TEAM3 = pathlib.Path(__file__).resolve().parents[1]


@dataclass
class Settings:
    root: pathlib.Path = TEAM3                                   # scripts run with this as cwd
    config: pathlib.Path = TEAM3 / "sources.json"
    output_dir: pathlib.Path = TEAM3 / "output"                  # "output/..." in /api/files
    reviews_dir: pathlib.Path = TEAM3 / "reviews"                # "reviews/..." in /api/files
    python: str = field(default_factory=lambda: sys.executable)

    def cfg(self) -> dict:
        return json.loads(self.config.read_text(encoding="utf-8-sig"))

    @property
    def product(self) -> str:
        return self.cfg().get("product", "product")

    @property
    def usecases(self) -> list[str]:
        return list(self.cfg()["usecases"])

    @property
    def input_root(self) -> pathlib.Path:
        return self.config.resolve().parent / self.cfg()["output_root"]

    @property
    def out_root(self) -> pathlib.Path:
        return self.output_dir / self.product

    @property
    def review_root(self) -> pathlib.Path:
        return self.reviews_dir / self.product

    @property
    def jobs_dir(self) -> pathlib.Path:
        return self.output_dir / "jobs"

    @property
    def contract_dir(self) -> pathlib.Path:
        return self.output_dir / "contract_check"
