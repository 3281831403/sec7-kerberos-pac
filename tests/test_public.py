"""Public smoke tests for PAC parsing."""

from __future__ import annotations

import struct

import pytest

from kerberospac import (
    extract_identity,
    find_buffer,
    parse_client_info,
    parse_pac,
    parse_signature,
    parse_upn_dns_info,
    verify_pac,
)

LOGON_TIME = 0x01D0000000000000


def client_info(name, *, declared=None, extra=b""):
    raw = name.encode("utf-16-le")
    length = len(raw) if declared is None else declared
    return struct.pack("<QH", LOGON_TIME, length) + raw + extra


def upn_dns(upn, domain, *, upn_offset=None, dns_offset=None):
    upn_raw = upn.encode("utf-16-le")
    dns_raw = domain.encode("utf-16-le")
    upn_at = 12 if upn_offset is None else upn_offset
    dns_at = 12 + len(upn_raw) if dns_offset is None else dns_offset
    header = struct.pack("<HHHHI", len(upn_raw), upn_at, len(dns_raw), dns_at, 0)
    return header + upn_raw + dns_raw


def checksum(kind, *, length=None, fill=b"\x01"):
    size = {16: 16, 23: 12}[kind] if length is None else length
    return struct.pack("<I", kind) + (fill * size)[:size]


def build_pac(buffers, *, version=0x10, count=None):
    cursor = 12 + len(buffers) * 16
    entries = []
    body = b""
    for kind, payload in buffers:
        if cursor % 8:
            pad = 8 - cursor % 8
            body += b"\x00" * pad
            cursor += pad
        entries.append((kind, len(payload), cursor))
        body += payload
        cursor += len(payload)
    header = struct.pack("<II", len(buffers) if count is None else count, version) + b"\x00" * 4
    table = b"".join(struct.pack("<IIQ", *entry) for entry in entries)
    return header + table + body


def rows_pac(rows, body=b"", *, version=0x10):
    table = b"".join(struct.pack("<IIQ", kind, size, offset) for kind, size, offset in rows)
    return struct.pack("<II", len(rows), version) + b"\x00" * 4 + table + body


def full_pac():
    return build_pac(
        [
            (6, checksum(16, fill=b"a" * 16)),
            (7, checksum(23, fill=b"b" * 12)),
            (1, client_info("Ada")),
            (12, upn_dns("ada@example.com", "EXAMPLE")),
        ]
    )


def test_header_and_buffer_table_are_checked():
    pac = parse_pac(full_pac())
    assert pac["version"] == 0x10
    assert [buffer["type"] for buffer in pac["buffers"]] == [6, 7, 1, 12]
    assert find_buffer(pac, 1)["offset"] % 8 == 0

    with pytest.raises(ValueError):
        parse_pac(build_pac([(1, client_info("Ada"))], version=0x20))
    with pytest.raises(ValueError):
        parse_pac(build_pac([(1, client_info("Ada"))], count=0))
    with pytest.raises(ValueError):
        parse_pac(struct.pack("<II", 3, 0x10) + b"\x00" * 4)


def test_buffers_must_be_inside_unique_and_ordered():
    body = b"\x00" * 64

    with pytest.raises(ValueError):
        parse_pac(rows_pac([(1, 4, 16)], body=b"\x00" * 8))
    with pytest.raises(ValueError):
        parse_pac(rows_pac([(1, 100, 32)], body=b"\x00" * 8))
    with pytest.raises(ValueError):
        parse_pac(rows_pac([(1, 16, 32), (6, 16, 40)], body=body))
    with pytest.raises(ValueError):
        parse_pac(rows_pac([(1, 8, 40), (6, 8, 32)], body=body))
    with pytest.raises(ValueError):
        parse_pac(rows_pac([(1, 8, 32), (1, 8, 40)], body=body))

    assert len(parse_pac(rows_pac([(1, 8, 32)], body=body))["buffers"]) == 1


def test_client_info_and_upn_decode():
    info = parse_client_info(client_info("Ada"))
    assert info == {"logon_time": LOGON_TIME, "name": "Ada"}

    upn = parse_upn_dns_info(upn_dns("ada@example.com", "EXAMPLE"))
    assert upn == {"upn": "ada@example.com", "domain": "EXAMPLE"}

    with pytest.raises(ValueError):
        parse_client_info(client_info("Ada", extra=b"xx"))
    with pytest.raises(ValueError):
        parse_client_info(b"\x00" * 4)
    with pytest.raises(ValueError):
        parse_upn_dns_info(upn_dns("ada", "EXAMPLE", upn_offset=99))


def test_checksum_lengths_follow_their_types():
    assert parse_signature(checksum(16))["type"] == 16
    assert parse_signature(checksum(23))["type"] == 23
    assert len(parse_signature(checksum(16))["signature"]) == 16

    for bad in (checksum(16, length=8), checksum(23, length=16), checksum(99, length=4), b"\x10"):
        with pytest.raises(ValueError):
            parse_signature(bad)


def test_verification_requires_both_signatures_and_reports_identity():
    result = verify_pac(full_pac())

    assert result["ok"] is True
    assert result["stage"] == "emit"
    assert result["identity"] == {
        "name": "Ada",
        "logon_time": LOGON_TIME,
        "upn": "ada@example.com",
        "domain": "EXAMPLE",
    }
    assert result["checksums"] == {"server": 16, "kdc": 23}

    without_server = build_pac(
        [
            (7, checksum(23, fill=b"b" * 12)),
            (1, client_info("Ada")),
            (12, upn_dns("ada@example.com", "EXAMPLE")),
        ]
    )
    refused = verify_pac(without_server)
    assert refused["ok"] is False
    assert refused["reason"] == "server-signature-missing"

    assert extract_identity(full_pac())["name"] == "Ada"