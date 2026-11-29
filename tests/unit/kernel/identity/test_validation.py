from collections.abc import Callable
from datetime import datetime

import pytest

from ars.kernel.identity._validation import (
    aware_utc,
    ensure_digest,
    mapping_value,
    parse_timestamp,
    positive_integer,
    string_tuple,
    timestamp,
)

EXPECTED_FRACTION_MICROSECONDS = 125_000


@pytest.mark.parametrize(
    "call",
    [
        lambda: string_tuple((), "scope"),
        lambda: string_tuple(("a", "a"), "scope"),
        lambda: ensure_digest("bad", "digest"),
        lambda: timestamp(datetime(2026, 11, 25)),
        lambda: parse_timestamp("2026-11-25T03:00:00+00:00", "time"),
        lambda: parse_timestamp("not-a-timeZ", "time"),
        lambda: aware_utc(datetime(2026, 11, 25), "time"),
        lambda: positive_integer(0, "revision", allow_zero=False),
        lambda: mapping_value([], "value"),
        lambda: mapping_value({1: "x"}, "value"),
    ],
)
def test_validation_rejects_malformed_values(call: Callable[[], object]) -> None:
    with pytest.raises(ValueError):
        call()


@pytest.mark.parametrize(
    "value",
    [
        "2026-11-25t03:00:00Z",
        "2026-11-25 03:00:00Z",
        "2026-11-25T03:00Z",
        "2026-11-25T03:00:00+00:00",
        "2026-02-30T03:00:00Z",
    ],
)
def test_f02_timestamp_shape_is_strict(value: str) -> None:
    with pytest.raises(ValueError):
        parse_timestamp(value, "time")


def test_fractional_utc_timestamp_is_accepted() -> None:
    parsed = parse_timestamp("2026-11-25T03:00:00.125Z", "time")
    assert parsed.microsecond == EXPECTED_FRACTION_MICROSECONDS
