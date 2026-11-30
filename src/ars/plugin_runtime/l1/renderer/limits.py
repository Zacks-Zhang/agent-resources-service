from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any

MAX_WALL_SECONDS = 2.0
MAX_YAML_BYTES = 256 * 1024
MAX_YAML_DEPTH = 32
MAX_YAML_NODES = 10_000
MAX_YAML_ALIASES = 128
MAX_YAML_EXPANDED_NODES = 50_000
MAX_TEMPLATE_BYTES = 64 * 1024
MAX_AST_NODES = 2_000
MAX_INPUT_BYTES = 1024 * 1024
MAX_INPUT_DEPTH = 32
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_CPU_SECONDS = 1
MAX_ADDRESS_SPACE_BYTES = 128 * 1024 * 1024
MAX_FILE_BYTES = 1024 * 1024
MAX_OPEN_FILES = 16
MAX_IPC_BYTES = 1024 * 1024
MAX_QUEUE_CAPACITY = 64
MAX_QUEUE_WAIT_SECONDS = 2.0


def _positive_int(name: str, value: object, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}")
    return value


@dataclass(frozen=True, slots=True)
class RendererLimits:
    wall_time_seconds: float = MAX_WALL_SECONDS
    yaml_bytes: int = MAX_YAML_BYTES
    yaml_depth: int = MAX_YAML_DEPTH
    yaml_nodes: int = MAX_YAML_NODES
    yaml_aliases: int = MAX_YAML_ALIASES
    yaml_expanded_nodes: int = MAX_YAML_EXPANDED_NODES
    template_bytes: int = MAX_TEMPLATE_BYTES
    ast_nodes: int = MAX_AST_NODES
    input_bytes: int = MAX_INPUT_BYTES
    input_depth: int = MAX_INPUT_DEPTH
    output_bytes: int = MAX_OUTPUT_BYTES
    cpu_seconds: int = MAX_CPU_SECONDS
    address_space_bytes: int = MAX_ADDRESS_SPACE_BYTES
    file_bytes: int = MAX_FILE_BYTES
    open_files: int = MAX_OPEN_FILES
    ipc_bytes: int = MAX_IPC_BYTES
    queue_capacity: int = MAX_QUEUE_CAPACITY
    queue_wait_seconds: float = MAX_QUEUE_WAIT_SECONDS

    def __post_init__(self) -> None:
        if (
            isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, (int, float))
            or not math.isfinite(self.wall_time_seconds)
            or not 0 < self.wall_time_seconds <= MAX_WALL_SECONDS
        ):
            raise ValueError("wall_time_seconds must be finite and at most 2 seconds")
        integer_bounds = {
            "yaml_bytes": MAX_YAML_BYTES,
            "yaml_depth": MAX_YAML_DEPTH,
            "yaml_nodes": MAX_YAML_NODES,
            "yaml_aliases": MAX_YAML_ALIASES,
            "yaml_expanded_nodes": MAX_YAML_EXPANDED_NODES,
            "template_bytes": MAX_TEMPLATE_BYTES,
            "ast_nodes": MAX_AST_NODES,
            "input_bytes": MAX_INPUT_BYTES,
            "input_depth": MAX_INPUT_DEPTH,
            "output_bytes": MAX_OUTPUT_BYTES,
            "cpu_seconds": MAX_CPU_SECONDS,
            "address_space_bytes": MAX_ADDRESS_SPACE_BYTES,
            "file_bytes": MAX_FILE_BYTES,
            "open_files": MAX_OPEN_FILES,
            "ipc_bytes": MAX_IPC_BYTES,
            "queue_capacity": MAX_QUEUE_CAPACITY,
        }
        for name, maximum in integer_bounds.items():
            _positive_int(name, getattr(self, name), maximum)
        if (
            isinstance(self.queue_wait_seconds, bool)
            or not isinstance(self.queue_wait_seconds, (int, float))
            or not math.isfinite(self.queue_wait_seconds)
            or not 0 < self.queue_wait_seconds <= MAX_QUEUE_WAIT_SECONDS
        ):
            raise ValueError("queue_wait_seconds must be finite and at most 2 seconds")

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: object) -> RendererLimits:
        if not isinstance(value, dict) or set(value) != set(cls.__dataclass_fields__):
            raise ValueError("limits have an invalid shape")
        return cls(**value)
