"""Small deterministic packet builders shared by tests and offline evaluation."""

import socket
import struct
from pathlib import Path

MAC_A = b"\x02\x00\x00\x00\x00\x0a"
MAC_B = b"\x02\x00\x00\x00\x00\x0b"
MAC_C = b"\x02\x00\x00\x00\x00\x0c"


def ip4(address):
    return socket.inet_aton(address)


def eth(destination_mac, source_mac, ethertype, payload):
    return destination_mac + source_mac + struct.pack("!H", ethertype) + payload


def ipv4(source_ip, destination_ip, protocol, payload):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        0,
        0,
        64,
        protocol,
        0,
        ip4(source_ip),
        ip4(destination_ip),
    )
    return header + payload


def tcp(source_port, destination_port, flags):
    return struct.pack(
        "!HHIIBBHHH",
        source_port,
        destination_port,
        0,
        0,
        0x50,
        flags,
        1024,
        0,
        0,
    )


def tcp_frame(source_ip, destination_ip, destination_port, flags):
    return eth(
        MAC_B,
        MAC_A,
        0x0800,
        ipv4(
            source_ip,
            destination_ip,
            6,
            tcp(40000, destination_port, flags),
        ),
    )


def dns_frame(
    name,
    response=False,
    *,
    source_ip="10.0.0.9",
    destination_ip="10.0.0.2",
    source_port=5353,
    destination_port=53,
):
    flags = 0x8180 if response else 0x0100
    qname = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    qname += b"\x00"
    dns = (
        struct.pack("!HHHHHH", 1, flags, 1, 0, 0, 0)
        + qname
        + struct.pack("!HH", 1, 1)
    )
    udp = (
        struct.pack(
            "!HHHH",
            source_port,
            destination_port,
            8 + len(dns),
            0,
        )
        + dns
    )
    return eth(
        MAC_B,
        MAC_A,
        0x0800,
        ipv4(source_ip, destination_ip, 17, udp),
    )


def arp_reply(ip_address, mac_address, target_ip="10.0.0.5"):
    body = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
        + mac_address
        + ip4(ip_address)
        + MAC_B
        + ip4(target_ip)
    )
    return eth(MAC_B, mac_address, 0x0806, body)


def icmp_frame(source_ip, destination_ip, icmp_type=8, code=0):
    icmp = struct.pack("!BBHI", icmp_type, code, 0, 1)
    return eth(
        MAC_B,
        MAC_A,
        0x0800,
        ipv4(source_ip, destination_ip, 1, icmp),
    )


def build_pcap(frames):
    output = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        output.extend(
            struct.pack("<IIII", 1000 + index, 0, len(frame), len(frame))
        )
        output.extend(frame)
    return bytes(output)


def write_pcap(path, frames):
    Path(path).write_bytes(build_pcap(frames))


def build_pcapng(frames):
    section_header = struct.pack(
        "<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28
    )
    interface_description = struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    output = bytearray(section_header + interface_description)
    for index, frame in enumerate(frames):
        padding = (-len(frame)) % 4
        block_length = 32 + len(frame) + padding
        output.extend(
            struct.pack(
                "<IIIIIII",
                6,
                block_length,
                0,
                0,
                1_000_000 * index,
                len(frame),
                len(frame),
            )
        )
        output.extend(frame)
        output.extend(b"\x00" * padding)
        output.extend(struct.pack("<I", block_length))
    return bytes(output)


def write_pcapng(path, frames):
    Path(path).write_bytes(build_pcapng(frames))
