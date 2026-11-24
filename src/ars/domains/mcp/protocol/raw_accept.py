"""Pure-stdlib parsing for the MCP Streamable HTTP Accept header."""

from __future__ import annotations

import re
from email.message import Message

_ACCEPT_MEDIA_TYPES = frozenset({"application/json", "text/event-stream"})
_QVALUE_PATTERN = re.compile(r"(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?)\Z")
_TOKEN = r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+"
_VALUE = rf'(?:{_TOKEN}|"(?:[\t !#-\[\]-~]|\\[\t !-~])*")'
_OWS = r"[ \t]*"
_MEMBER = rf"{_OWS}(?:{_TOKEN}/{_TOKEN})(?:{_OWS};{_OWS}{_TOKEN}{_OWS}={_OWS}{_VALUE})*{_OWS}"
_HEADER_PATTERN = re.compile(rf"{_MEMBER}(?:,{_MEMBER})*\Z")
_QUOTED_PARAMETER_PATTERN = re.compile(r'"(?:\\[\t !-~]|[\t !#-\[\]-~])*"')
_Q_PATTERN = re.compile(rf";{_OWS}q{_OWS}={_OWS}([^; \t]+)", re.IGNORECASE)


class AcceptError(ValueError):
    """An Accept syntax or content-negotiation failure."""


def _parse_member(member: str) -> tuple[str, float]:
    media_type = member.split(";", 1)[0].strip(" \t").lower()
    top_level, subtype = media_type.split("/", 1)
    if top_level == "*" and subtype != "*":
        raise AcceptError("Accept contains a malformed wildcard media type")
    message = Message()
    message["Accept"] = member
    parameter_names = [
        name.lower() for name, _ in message.get_params(header="accept", failobj=[])[1:]
    ]
    if len(parameter_names) != len(set(parameter_names)):
        raise AcceptError("Accept contains a duplicate parameter")
    unquoted = _QUOTED_PARAMETER_PATTERN.sub("xx", member)
    qualities = list(_Q_PATTERN.finditer(unquoted))
    quality_value = qualities[0].group(1) if qualities else "1"
    if not _QVALUE_PATTERN.fullmatch(quality_value):
        raise AcceptError("Accept contains an invalid quality value")
    return media_type, float(quality_value)


def parse_accept(value: str) -> dict[str, float]:
    """Validate one Accept header and return the two available media qualities."""
    if not isinstance(value, str):
        raise AcceptError("Accept must be a string")
    if _HEADER_PATTERN.fullmatch(value) is None:
        raise AcceptError("Accept contains malformed media types")
    qualities: dict[str, float] = {}
    for match in re.finditer(_MEMBER, value):
        media_type, quality = _parse_member(match.group().strip(" \t"))
        if media_type not in _ACCEPT_MEDIA_TYPES:
            continue
        if media_type in qualities:
            raise AcceptError("Accept contains a duplicate supported media range")
        qualities[media_type] = quality
    missing = _ACCEPT_MEDIA_TYPES.difference(qualities)
    if missing or 0 in qualities.values():
        raise AcceptError("Accept must make both media types available")
    return qualities
