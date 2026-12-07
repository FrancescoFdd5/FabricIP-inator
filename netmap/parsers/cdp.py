"""Parser di CDP.

Formato principale: `show cdp neighbors detail`, a blocchi separati da una
riga di trattini.  Le differenze fra piattaforme sono piccole ma vanno
gestite tutte:

    IOS     Device ID: SW-ACC-01.corp.local
            Entry address(es):
              IP address: 10.1.1.2
    NX-OS   Device ID:SW-NX-01(FOC1234X5YZ)
            Interface address(es):
                IPv4 Address: 10.1.1.2

Sugli apparati CBS/SG il comando "detail" puo' non esistere: in quel caso si
ricade sulla tabella di `show cdp neighbors`, che per disegnare la topologia
basta (porta locale, nome del vicino, porta remota).
"""

from __future__ import annotations

import re

from netmap import interfaces, roles
from netmap.model import Neighbor
from netmap.parsers import tables

_BLOCK_SEP = re.compile(r"^\s*-{4,}\s*$", re.M)

# Gli apparati small business scrivono "Device-ID" col trattino.
_DEVICE_ID = re.compile(r"^[ \t]*Device[-_ ]?ID[ \t]*:[ \t]*(.*)$", re.M | re.I)

# Gli indirizzi compaiono in tre forme diverse a seconda della piattaforma:
#   IOS      "  IP address: 10.0.0.1"
#   NX-OS    "    IPv4 Address: 10.0.0.1"
#   C1300    "          IP 10.10.10.191"   (senza due punti)
#            "Primary Management Address: IP 10.10.10.191"
# Si accetta qualunque riga che nomini IP e finisca con un indirizzo v4.
_IPV4_LINE = re.compile(
    r"^[^\n]*?\bIP(?:v4)?\b[^\n]*?(\d{1,3}(?:\.\d{1,3}){3})[ \t]*$", re.M | re.I
)
_PLATFORM_LINE = re.compile(r"^[ \t]*Platform[ \t]*:[ \t]*(.*)$", re.M | re.I)
_CAPS_SPLIT = re.compile(r",?\s*Capabilit(?:y|ies)\s*:\s*", re.I)
# Sul C1300 le capabilities stanno su una riga tutta loro.
_CAPS_LINE = re.compile(r"^[ \t]*Capabilit(?:y|ies)[ \t]*:[ \t]*(.*)$", re.M | re.I)
_LINK_LINE = re.compile(
    r"^[ \t]*Interface[ \t]*:[ \t]*(.+?)[ \t]*,[ \t]*"
    r"Port ID \(outgoing port\)[ \t]*:[ \t]*(.*)$",
    re.M | re.I,
)
_LOCAL_ONLY = re.compile(r"^[ \t]*Interface[ \t]*:[ \t]*([^,\n]+)", re.M | re.I)
_PORT_ONLY = re.compile(r"Port ID \(outgoing port\)[ \t]*:[ \t]*(.*)", re.I)
_VERSION_LINE = re.compile(r"^[ \t]*Version[ \t]*:[ \t]*(.*)$", re.M | re.I)
_NATIVE_VLAN = re.compile(r"^[ \t]*Native VLAN[ \t]*:[ \t]*(\d+)", re.M | re.I)
_NAME_WITH_SERIAL = re.compile(r"^(.*?)\(([A-Za-z0-9\-]{5,})\)\s*$")

_PLACEHOLDERS = {"", "not advertised", "null", "n/a", "none", "unknown", "-"}


def _clean(value: str | None) -> str:
    raw = (value or "").strip()
    return "" if raw.lower() in _PLACEHOLDERS else raw


def _clean_platform(value: str) -> str:
    """`"cisco WS-C2960X-48FPD-L"` -> `"WS-C2960X-48FPD-L"`."""
    return re.sub(r"^cisco\s+", "", _clean(value), flags=re.I)


def _split_name(raw: str) -> tuple[str, str]:
    """Separa il seriale che NX-OS infila fra parentesi nel device id."""
    name = _clean(raw)
    match = _NAME_WITH_SERIAL.match(name)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return name, ""


def _version_text(block: str) -> str:
    """Prima riga utile della sezione Version, che puo' essere multiriga.

    Si scende alla riga successiva solo se dopo i due punti non c'era
    niente, altrimenti si finirebbe per leggere il campo dopo.
    """
    match = _VERSION_LINE.search(block)
    if not match:
        return ""
    raw = match.group(1).strip()
    if raw:
        return _clean(raw)
    for line in block[match.end():].splitlines():
        if line.strip():
            return line.strip()
    return ""


def _parse_block(block: str) -> Neighbor | None:
    device_match = _DEVICE_ID.search(block)
    if not device_match:
        return None

    name, serial = _split_name(device_match.group(1))

    link = _LINK_LINE.search(block)
    if link:
        local_raw, remote_raw = link.group(1), link.group(2)
    else:
        local_match = _LOCAL_ONLY.search(block)
        port_match = _PORT_ONLY.search(block)
        if not local_match:
            return None
        local_raw = local_match.group(1)
        remote_raw = port_match.group(1) if port_match else ""

    platform = ""
    capabilities: list[str] = []
    platform_match = _PLATFORM_LINE.search(block)
    if platform_match:
        parts = _CAPS_SPLIT.split(platform_match.group(1), maxsplit=1)
        platform = _clean_platform(parts[0].rstrip(", \t"))
        if len(parts) > 1:
            capabilities = roles.parse_cdp_capabilities(parts[1])
    if not capabilities:
        caps_match = _CAPS_LINE.search(block)
        if caps_match:
            capabilities = roles.parse_cdp_capabilities(caps_match.group(1))

    ips: list[str] = []
    for ip in _IPV4_LINE.findall(block):
        if ip not in ips and not ip.startswith(("0.", "127.")):
            ips.append(ip)

    vlan_match = _NATIVE_VLAN.search(block)

    return Neighbor(
        local_interface=interfaces.canonical(local_raw),
        remote_name=name,
        remote_interface=interfaces.canonical(remote_raw),
        protocol="cdp",
        remote_platform=platform,
        remote_version=_version_text(block),
        remote_mgmt_ips=ips,
        remote_capabilities=capabilities,
        remote_serial=serial,
        native_vlan=vlan_match.group(1) if vlan_match else "",
    )


def parse_detail(text: str) -> list[Neighbor]:
    """Legge `show cdp neighbors detail`."""
    found: list[Neighbor] = []
    for block in _BLOCK_SEP.split(text or ""):
        if not block.strip():
            continue
        neighbor = _parse_block(block)
        if neighbor and neighbor.local_interface and neighbor.remote_name:
            found.append(neighbor)
    return found


def parse_brief(text: str) -> list[Neighbor]:
    """Legge la tabella di `show cdp neighbors` (fallback per CBS/SG).

    Rispetto al "detail" si perdono versione e indirizzi di management, ma
    porta locale, nome del vicino e porta remota ci sono tutti.
    """
    rows = tables.parse_table(
        text,
        ["device id", "port id"],
        stop_markers=("total cdp entries", "total entries"),
    )
    found: list[Neighbor] = []
    for row in rows:
        local = tables.pick(row, "local intrfce", "local interface", "local intf", "local port")
        remote_port = tables.pick(row, "port id")
        name, serial = _split_name(tables.pick(row, "device id"))
        if not (local and name):
            continue
        found.append(
            Neighbor(
                local_interface=interfaces.canonical(local),
                remote_name=name,
                remote_interface=interfaces.canonical(remote_port),
                protocol="cdp",
                remote_platform=_clean_platform(tables.pick(row, "platform")),
                remote_capabilities=roles.parse_cdp_codes(
                    tables.pick(row, "capability", "capabilities")
                ),
                remote_serial=serial,
            )
        )
    return found


def parse(text: str) -> list[Neighbor]:
    """Sceglie il parser in base alla forma dell'output."""
    body = text or ""
    if "outgoing port" in body.lower():
        return parse_detail(body)
    detailed = parse_detail(body)
    return detailed or parse_brief(body)
