from __future__ import annotations

import asyncio
import json
import os
import platform
import sys
from pathlib import Path

import pytest
from integration.l1_renderer.ci_adapter import install_github_actions_pid1_adapter

from ars.plugin_runtime.l1.renderer.limits import RendererLimits
from ars.plugin_runtime.l1.renderer.request import RendererRequest, write_request
from ars.plugin_runtime.l1.renderer.supervisor import L1Renderer

ONE_MIB_INTEGER_ARRAY = [0] * 524_287
MAX_HEARTBEAT_GAP_MS = 80.0
MAX_PARTS = 130
MAX_PAYLOAD_BYTES = 8192


def stats_collection_only() -> bool:
    """Report whether mutmut stats collection is recording every trampoline hit."""
    return os.environ.get("MUTANT_UNDER_TEST") == "stats"


class CountingWriter:
    def __init__(self) -> None:
        self.bytes = 0
        self.parts = 0
        self.drains = 0
        self.max_payload = 0

    def write(self, data: bytes, /) -> None:
        self.bytes += len(data)
        if data[:2] in {b"S ", b"I "}:
            self.parts += 1
            size = int(data.split(b"\n", 1)[0].split(b" ", 1)[1])
            self.max_payload = max(self.max_payload, size)

    async def drain(self) -> None:
        self.drains += 1

    def close(self) -> None:
        pass


def high_water_kib() -> int | None:
    try:
        status = Path("/proc/self/status").read_text(encoding="ascii")
    except OSError:
        return None
    for line in status.splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1])
    return None


async def measure() -> dict[str, object]:
    writers = [CountingWriter() for _ in range(8)]
    loop = asyncio.get_running_loop()
    ticks: list[float] = []
    stop = asyncio.Event()

    async def heartbeat() -> None:
        while not stop.is_set():
            ticks.append(loop.time())
            await asyncio.sleep(0.001)

    beat = asyncio.create_task(heartbeat())
    started = loop.time()
    await asyncio.gather(
        *(
            write_request(
                writer,
                RendererRequest(
                    "render",
                    source="{{ input | length }}",
                    input_value=ONE_MIB_INTEGER_ARRAY,
                ),
                RendererLimits(),
            )
            for writer in writers
        )
    )
    write_seconds = loop.time() - started
    stop.set()
    await beat
    gaps = [right - left for left, right in zip(ticks, ticks[1:], strict=False)]
    max_gap_ms = round(max(gaps) * 1000, 3)
    assert max(writer.drains for writer in writers) <= MAX_PARTS
    assert max(writer.max_payload for writer in writers) <= MAX_PAYLOAD_BYTES
    if not stats_collection_only():
        assert max_gap_ms < MAX_HEARTBEAT_GAP_MS

    renderer = L1Renderer()
    render_started = loop.time()
    async with renderer:
        compiled = await renderer.compile("{{ input | length }}")
        result = await renderer.render(compiled, ONE_MIB_INTEGER_ARRAY)
    render_seconds = loop.time() - render_started
    assert result == "524287"

    return {
        "python": sys.version.replace("\n", " "),
        "platform": platform.platform(),
        "pidfd_open": callable(getattr(os, "pidfd_open", None)),
        "memfd_create": callable(getattr(os, "memfd_create", None)),
        "writers": len(writers),
        "items_each": len(ONE_MIB_INTEGER_ARRAY),
        "write_seconds": round(write_seconds, 6),
        "render_seconds": round(render_seconds, 6),
        "result": result,
        "max_heartbeat_gap_ms": max_gap_ms,
        "heartbeat_ticks": len(ticks),
        "parts_per_writer": [writer.parts for writer in writers],
        "drains_per_writer": [writer.drains for writer in writers],
        "wire_bytes": [writer.bytes for writer in writers],
        "max_payload_bytes": max(writer.max_payload for writer in writers),
        "vm_hwm_kib": high_water_kib(),
    }


def main() -> None:
    monkeypatch = pytest.MonkeyPatch()
    try:
        install_github_actions_pid1_adapter(monkeypatch)
        print(json.dumps(asyncio.run(measure()), sort_keys=True))
    finally:
        monkeypatch.undo()


if __name__ == "__main__":
    main()
