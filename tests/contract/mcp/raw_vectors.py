"""Stdlib-only loader for independent raw MCP JSON vectors."""

from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

VECTORS = Path(__file__).resolve().parent / "vectors"


def _load(document: str) -> Any:
    return json.loads((VECTORS / document).read_text(encoding="utf-8"))


def request_vector(name: str) -> tuple[dict[str, Any], dict[str, str]]:
    vector = _load("request_vectors.json")[name]
    return deepcopy(vector["request"]), deepcopy(vector["headers"])


def result_vector(name: str) -> dict[str, Any]:
    return deepcopy(_load("result_vectors.json")[name])


def header_vectors(kind: str) -> list[dict[str, str]]:
    return deepcopy(_load("header_vectors.json")[kind])


def regression_vector(group: str, name: str) -> Any:
    return deepcopy(_load("protocol_regressions.json")[group][name])
