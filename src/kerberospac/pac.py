"""Kerberos PAC parsing and structural verification.

The module covers the service side of a PAC: header and buffer table checks,
client info and UPN/DNS decoding, checksum buffer validation with the server
signature required before the KDC signature, and the identity extraction that
the ticket cache consumes.
"""

from __future__ import annotations

import struct

VERSION = 0x00000010
MIN_BUFFERS = 1
MAX_BUFFERS = 64
_ALIGN = 8
_CHECKSUM_LENGTHS = {16: 16, 23: 12}
_ATTRIBUTE_FLAGS = 0x1

KIND_LOGON_NAME = 1
KIND_SERVER_CHECKSUM = 6
KIND_PRIVSVR_CHECKSUM = 7
KIND_UPN_DNS_INFO = 12
KIND_ATTRIBUTES = 19

STAGES = ("header", "buffers", "signature", "client-info", "upn", "attributes", "emit")


class _Reject(ValueError):
    """ValueError carrying the pipeline stage and a stable reason name."""

    def __init__(self, stage, message=""):
        super().__init__(message or stage)
        self.stage = stage
        self.reason = stage


def _bad(stage, message=""):
    return _Reject(stage, message)


def _payload(pac, kind):
    for buffer in pac["buffers"]:
        if buffer["type"] == kind:
            start = buffer["offset"]
            return pac["data"][start : start + buffer["size"]]
    raise _bad("buffers", "buffer is missing")


def parse_pac(data):
    """Parse the PAC header and its buffer table."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("pac must be bytes")
    raw = bytes(data)
    if len(raw) < 12:
        raise _bad("header", "pac header is truncated")
    count, version = struct.unpack_from("<II", raw, 0)
    if version != VERSION:
        raise _bad("header", "unsupported pac version")
    if count < MIN_BUFFERS or count > MAX_BUFFERS:
        raise _bad("header", "buffer count is out of range")
    table_end = 12 + count * 16
    if len(raw) < table_end:
        raise _bad("header", "buffer table is truncated")
    buffers = []
    seen_types = set()
    previous_offset = None
    previous_end = None
    for index in range(count):
        kind, size, offset = struct.unpack_from("<IIQ", raw, 12 + index * 16)
        if size == 0:
            raise _bad("buffers", "buffer is empty")
        if offset % _ALIGN:
            raise _bad("buffers", "buffer is not aligned")
        end = offset + size
        if offset < table_end or end > len(raw):
            raise _bad("buffers", "buffer is out of bounds")
        if kind in seen_types:
            raise _bad("buffers", "buffer type is duplicated")
        if previous_offset is not None and offset <= previous_offset:
            raise _bad("buffers", "buffers are not ordered by offset")
        if previous_end is not None and offset < previous_end:
            raise _bad("buffers", "buffers overlap")
        seen_types.add(kind)
        previous_offset = offset
        previous_end = end
        buffers.append({"type": kind, "size": size, "offset": offset})
    return {"version": version, "buffers": buffers, "data": raw}


def find_buffer(pac, kind):
    """Return the buffer table entry of one type, or raise when absent."""
    if not isinstance(pac, dict):
        raise ValueError("pac must be a mapping")
    for buffer in pac.get("buffers", []):
        if buffer["type"] == kind:
            return buffer
    raise _bad("buffers", "buffer is missing")


def parse_client_info(blob):
    """Decode a PAC logon name buffer."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError("client info must be bytes")
    raw = bytes(blob)
    if len(raw) < 10:
        raise _bad("client-info", "client info is truncated")
    logon_time = struct.unpack_from("<Q", raw, 0)[0]
    length = struct.unpack_from("<H", raw, 8)[0]
    if length % 2:
        raise _bad("client-info", "name length must be even")
    if 10 + length != len(raw):
        raise _bad("client-info", "name length does not match the buffer")
    try:
        name = raw[10 : 10 + length].decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise _bad("client-info", "name is not utf-16") from exc
    return {"logon_time": logon_time, "name": name}


def parse_upn_dns_info(blob):
    """Decode a PAC UPN and DNS domain buffer."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError("upn buffer must be bytes")
    raw = bytes(blob)
    if len(raw) < 12:
        raise _bad("upn", "upn info is truncated")
    upn_length, upn_offset, dns_length, dns_offset = struct.unpack_from("<HHHH", raw, 0)
    for label, length, offset in (
        ("upn", upn_length, upn_offset),
        ("domain", dns_length, dns_offset),
    ):
        if length % 2:
            raise _bad("upn", f"{label} length must be even")
        if offset < 12 or offset + length > len(raw):
            raise _bad("upn", f"{label} is out of bounds")
    try:
        upn = raw[upn_offset : upn_offset + upn_length].decode("utf-16-le")
        domain = raw[dns_offset : dns_offset + dns_length].decode("utf-16-le")
    except UnicodeDecodeError as exc:
        raise _bad("upn", "upn text is not utf-16") from exc
    return {"upn": upn, "domain": domain}


def parse_signature(blob):
    """Decode a checksum buffer and check its length against its type."""
    if not isinstance(blob, (bytes, bytearray)):
        raise ValueError("signature buffer must be bytes")
    raw = bytes(blob)
    if len(raw) < 4:
        raise _bad("signature", "signature buffer is truncated")
    kind = struct.unpack_from("<I", raw, 0)[0]
    if kind not in _CHECKSUM_LENGTHS:
        raise _bad("signature", "unsupported checksum type")
    if len(raw) != 4 + _CHECKSUM_LENGTHS[kind]:
        raise _bad("signature", "checksum length does not match its type")
    signature = raw[4:]
    return {"type": kind, "signature": signature}


def _fail(stage, reason):
    return {"ok": False, "reason": reason, "stage": stage, "identity": None}


def verify_pac(pac, policy=None):
    """Run the ordered PAC pipeline and report the first failure."""
    policy = policy or {}
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    try:
        parsed = parse_pac(pac) if isinstance(pac, (bytes, bytearray)) else pac
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "header"), getattr(exc, "reason", "malformed"))
    if not isinstance(parsed, dict):
        return _fail("header", "malformed")
    kinds = {buffer["type"] for buffer in parsed.get("buffers", [])}
    if KIND_SERVER_CHECKSUM not in kinds:
        return _fail("signature", "server-signature-missing")
    if KIND_PRIVSVR_CHECKSUM not in kinds:
        return _fail("signature", "kdc-signature-missing")
    try:
        server = parse_signature(_payload(parsed, KIND_SERVER_CHECKSUM))
        kdc = parse_signature(_payload(parsed, KIND_PRIVSVR_CHECKSUM))
    except ValueError as exc:
        return _fail("signature", getattr(exc, "reason", "malformed"))
    if server["type"] == kdc["type"]:
        return _fail("signature", "checksum types must differ")
    if KIND_LOGON_NAME not in kinds:
        return _fail("client-info", "missing")
    try:
        info = parse_client_info(_payload(parsed, KIND_LOGON_NAME))
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "client-info"), getattr(exc, "reason", "malformed"))
    if not info["name"]:
        return _fail("client-info", "name is empty")
    if KIND_UPN_DNS_INFO not in kinds:
        return _fail("upn", "missing")
    try:
        upn_info = parse_upn_dns_info(_payload(parsed, KIND_UPN_DNS_INFO))
    except ValueError as exc:
        return _fail(getattr(exc, "stage", "upn"), getattr(exc, "reason", "malformed"))
    if not upn_info["upn"]:
        return _fail("upn", "upn is empty")
    if KIND_ATTRIBUTES in kinds:
        attributes = _payload(parsed, KIND_ATTRIBUTES)
        if len(attributes) < 4:
            return _fail("attributes", "malformed")
        flags = struct.unpack_from("<I", attributes, 0)[0]
        if flags & ~_ATTRIBUTE_FLAGS:
            return _fail("attributes", "unsupported attribute flag")
    return {
        "ok": True,
        "reason": None,
        "stage": "emit",
        "identity": {
            "name": info["name"],
            "logon_time": info["logon_time"],
            "upn": upn_info["upn"],
            "domain": upn_info["domain"],
        },
        "checksums": {"server": server["type"], "kdc": kdc["type"]},
    }


def extract_identity(pac):
    """Pull the identity out of a parsed PAC without signature policy."""
    try:
        parsed = parse_pac(pac) if isinstance(pac, (bytes, bytearray)) else pac
        info = parse_client_info(_payload(parsed, KIND_LOGON_NAME))
        upn_info = parse_upn_dns_info(_payload(parsed, KIND_UPN_DNS_INFO))
    except ValueError as exc:
        raise _bad(getattr(exc, "stage", "client-info"), getattr(exc, "reason", "malformed")) from exc
    return {"name": info["name"], "upn": upn_info["upn"], "domain": upn_info["domain"]}