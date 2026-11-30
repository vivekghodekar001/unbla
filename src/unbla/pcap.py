"""PCAP/PCAPNG counter: drop DNS answer-flood packets.

BLA floods captures with DNS responses carrying thousands of answers;
tshark prints them in full and REA's fixed 8 MiB field-pass cap fails.
Filtering packets whose DNS answer count is absurd restores the pass
while keeping ordinary traffic untouched. Supports classic PCAP
(Ethernet, Linux cooked, raw IP linktypes) and PCAPNG enhanced packet
blocks.
"""

from __future__ import annotations

import struct

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113


class PcapError(ValueError):
    pass


def _dns_answer_count_from_ip(packet: bytes, offset: int) -> int | None:
    if len(packet) < offset + 20:
        return None
    version = packet[offset] >> 4
    if version == 4:
        ihl = (packet[offset] & 0x0F) * 4
        if packet[offset + 9] != 17:
            return None
        udp = offset + ihl
    elif version == 6:
        if packet[offset + 6] != 17:
            return None
        udp = offset + 40
    else:
        return None
    if len(packet) < udp + 8:
        return None
    src_port, dst_port = struct.unpack_from(">HH", packet, udp)
    if 53 not in (src_port, dst_port):
        return None
    dns = udp + 8
    if len(packet) < dns + 12:
        return None
    return struct.unpack_from(">H", packet, dns + 6)[0]


def _dns_answer_count(packet: bytes, linktype: int) -> int | None:
    if linktype == LINKTYPE_ETHERNET:
        if len(packet) < 14:
            return None
        ethertype = struct.unpack_from(">H", packet, 12)[0]
        offset = 14
        if ethertype == 0x8100:
            ethertype = struct.unpack_from(">H", packet, 16)[0]
            offset = 18
        if ethertype not in (0x0800, 0x86DD):
            return None
        return _dns_answer_count_from_ip(packet, offset)
    if linktype == LINKTYPE_LINUX_SLL:
        if len(packet) < 16:
            return None
        return _dns_answer_count_from_ip(packet, 16)
    if linktype in (LINKTYPE_RAW, 12, 14):
        return _dns_answer_count_from_ip(packet, 0)
    return None


def _filter_pcap(data: bytes, max_answers: int) -> tuple[bytes, dict]:
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise PcapError("not a PCAP file")
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    out = bytearray(data[:24])
    pos = 24
    report = {"format": "pcap", "linktype": linktype, "packets_before": 0,
              "packets_after": 0, "flood_packets_dropped": 0}
    while pos + 16 <= len(data):
        _ts_sec, _ts_usec, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, pos)
        if pos + 16 + incl_len > len(data):
            raise PcapError("truncated PCAP packet record")
        packet = data[pos + 16:pos + 16 + incl_len]
        report["packets_before"] += 1
        answers = _dns_answer_count(packet, linktype)
        if answers is not None and answers > max_answers:
            report["flood_packets_dropped"] += 1
        else:
            out += data[pos:pos + 16 + incl_len]
            report["packets_after"] += 1
        pos += 16 + incl_len
    return bytes(out), report


def _filter_pcapng(data: bytes, max_answers: int) -> tuple[bytes, dict]:
    if len(data) < 28:
        raise PcapError("file too small to be PCAPNG")
    byte_order = struct.unpack_from("<I", data, 8)[0]
    endian = "<" if byte_order == 0x1A2B3C4D else ">"
    out = bytearray()
    pos = 0
    linktype = LINKTYPE_ETHERNET
    report = {"format": "pcapng", "linktype": linktype, "packets_before": 0,
              "packets_after": 0, "flood_packets_dropped": 0}
    while pos + 12 <= len(data):
        block_type, block_len = struct.unpack_from(endian + "II", data, pos)
        if block_len < 12 or pos + block_len > len(data):
            raise PcapError("invalid PCAPNG block length")
        block = data[pos:pos + block_len]
        keep = True
        if block_type == 0x00000001:  # Interface Description Block
            linktype = struct.unpack_from(endian + "H", block, 8)[0]
            report["linktype"] = linktype
        elif block_type == 0x00000006:  # Enhanced Packet Block
            cap_len = struct.unpack_from(endian + "I", block, 20)[0]
            packet = block[28:28 + cap_len]
            report["packets_before"] += 1
            answers = _dns_answer_count(packet, linktype)
            if answers is not None and answers > max_answers:
                report["flood_packets_dropped"] += 1
                keep = False
            else:
                report["packets_after"] += 1
        if keep:
            out += block
        pos += block_len
    return bytes(out), report


def filter_pcap(data: bytes, max_answers: int = 100) -> tuple[bytes, dict]:
    if len(data) < 24:
        raise PcapError("file too small to be a capture")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _filter_pcapng(data, max_answers)
    return _filter_pcap(data, max_answers)
