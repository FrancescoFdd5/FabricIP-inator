"""Parser dei comandi di contesto.

Non servono per trovare i link, ma per renderli leggibili:

  * `show version`              -> hostname, modello, versione, seriale.
    L'hostname e' fondamentale: e' il nome con cui l'apparato compare nei
    CDP/LLDP degli altri, quindi e' il perno della risoluzione d'identita'.
  * `show inventory`            -> seriale e codice prodotto dei pezzi.
    Serve dove `show version` non li riporta, tipicamente sugli access
    point, e per sapere che ottica c'e' infilata in una porta.
  * `show interfaces status`    -> descrizione e velocita' delle porte, che
    finiscono come etichetta sui link.
  * `show etherchannel summary` -> membri dei port-channel, per collassare
    quattro cavi in un unico arco.
  * `show spanning-tree root`   -> chi e' il root bridge e da quale porta si
    raggiunge, usato per capire chi sta al centro della rete.
"""

from __future__ import annotations

import re

from netmap import interfaces, platforms
from netmap.model import DeviceFacts, InterfaceState, InventoryItem
from netmap.parsers import tables

# ---------------------------------------------------------------- show version
#
# Dopo i due punti si cercano spazi e tab, mai `\s`: con `\s*` un campo
# vuoto ("System Name:" senza niente) prendeva la prima parola della riga
# dopo, e l'hostname diventava "Model".  L'hostname e' il perno
# dell'identita': uno sbagliato fonde apparati diversi.

_HOSTNAME_PATTERNS = (
    # I campi espliciti vengono prima: su NX-OS la riga di uptime e'
    # "Kernel uptime is ...", che altrimenti darebbe "Kernel" come hostname.
    re.compile(r"^\s*Device name\s*:[ \t]*(\S+)", re.M | re.I),
    re.compile(r"^\s*System Name\s*:[ \t]*(\S+)", re.M | re.I),
    re.compile(r"^\s*hostname\s+(\S+)", re.M | re.I),
    re.compile(r"^(?!Kernel\b)([A-Za-z0-9][\w.\-]*)\s+uptime is\b", re.M),
)

_VERSION_PATTERNS = {
    platforms.NXOS: (
        re.compile(r"^\s*(?:NXOS|system|kickstart)\s*:[ \t]*version\s+(\S+)", re.M | re.I),
    ),
    platforms.IOSXR: (
        re.compile(r"Cisco IOS XR Software,\s*Version\s+(\S+?)[,\s]", re.I),
    ),
    platforms.SMB: (
        re.compile(r"^\s*SW version\s+(\S+)", re.M | re.I),
        re.compile(r"^\s*Software Version\s*:[ \t]*(\S+)", re.M | re.I),
        # C1300 e CBS recenti: la versione sta sotto "Active-image:".
        re.compile(r"^\s*Version\s*:[ \t]*(\S+)", re.M | re.I),
    ),
}

# La versione va cercata su righe che parlano di software, non ovunque: il
# `show version` di un access point comincia con pagine di licenze GPL, e un
# "License, version 2" generico verrebbe preso per la versione del firmware.
_VERSION_FALLBACK = (
    re.compile(r"^.*\bSoftware\b.*?\bVersion:?\s+([0-9][\w.()\-]*)", re.M | re.I),
    re.compile(
        r"^\s*(?:AP Running Image|Software Version|System Version)\s*:?\s*([0-9][\w.()\-]*)",
        re.M | re.I,
    ),
    re.compile(r"^\s*Version\s*:?\s+([0-9][\w.()\-]*)", re.M | re.I),
)

_MODEL_PATTERNS = (
    # Gli access point scrivono "Product/Model Number".
    re.compile(r"^\s*(?:Product/)?Model [Nn]umber\s*:[ \t]*(\S+)", re.M),
    re.compile(r"^\s*Model\s*:[ \t]*(\S+)", re.M),
    re.compile(r"^\s*cisco\s+(\S+)\s*\([^)]*\)\s*processor", re.M | re.I),
    re.compile(r"^\s*cisco\s+(\S+)\s+\S+\s+[Pp]rocessor", re.M),
    re.compile(r"^\s*cisco\s+(.+?)\s+[Cc]hassis", re.M),
    re.compile(r"^\s*cisco\s+(\S+)\s+Series", re.M | re.I),
    re.compile(r"^\s*Hardware\s*:[ \t]*(\S+)", re.M | re.I),
    re.compile(r"^\s*System Description\s*:[ \t]*(\S+)", re.M | re.I),
)

_SERIAL_PATTERNS = (
    re.compile(r"^\s*System [Ss]erial [Nn]umber\s*:[ \t]*(\S+)", re.M),
    re.compile(r"^\s*Processor [Bb]oard ID\s+(\S+)", re.M),
    re.compile(r"^\s*Serial [Nn]umber\s*:[ \t]*(\S+)", re.M | re.I),
)


def detect_family(text: str) -> str:
    """Riconosce la famiglia software dall'output di `show version`."""
    low = (text or "").lower()
    if "nx-os" in low or "nexus operating system" in low:
        return platforms.NXOS
    if "ios xr" in low or "ios-xr" in low:
        return platforms.IOSXR
    # SG e CBS datati stampano "SW version"; C1300 e CBS recenti elencano
    # invece le immagini attiva e inattiva.
    if re.search(r"^\s*(?:sw|boot|hw) version\s", low, re.M):
        return platforms.SMB
    if re.search(r"^\s*(?:in)?active-image\s*:", low, re.M):
        return platforms.SMB
    if "cisco ios" in low or "cisco adaptive" in low:
        return platforms.IOS
    return ""


def _search_first(text: str, patterns) -> str:
    for pattern in patterns:
        match = pattern.search(text or "")
        if match and match.group(1).strip():
            return match.group(1).strip()
    return ""


def parse_version(text: str, family: str = "") -> DeviceFacts:
    """Estrae l'identita' dell'apparato da `show version` (o `show system`)."""
    detected = detect_family(text) or platforms.resolve_family(family)
    if detected == platforms.AUTO:
        detected = ""

    version = ""
    if detected in _VERSION_PATTERNS:
        version = _search_first(text, _VERSION_PATTERNS[detected])
    if not version:
        version = _search_first(text, _VERSION_FALLBACK)

    hostname = _search_first(text, _HOSTNAME_PATTERNS)
    platform = _search_first(text, _MODEL_PATTERNS)
    if not platform and detected == platforms.SMB:
        platform = _search_first(
            text, (re.compile(r"^\s*\d+\s+((?:CBS|SG|SF|SX)\S+)", re.M | re.I),)
        )

    return DeviceFacts(
        hostname=hostname,
        platform=platform,
        os=detected,
        version=version,
        serial=_search_first(text, _SERIAL_PATTERNS),
    )


# -------------------------------------------------------------- show inventory

# Una voce occupa due righe:
#
#     NAME: "Chassis", DESCR: "Cisco Aironet 1832I Access Point"
#     PID: AIR-AP1832I-E-K9 , VID: V01, SN: FGL0000A003
#
# Gli spazi attorno alle virgole cambiano da piattaforma a piattaforma, e
# un campo puo' essere vuoto: le ottiche di terze parti spesso non hanno
# PID.  Da qui `[ \t]*` invece di `\s*` (un `\s*` su un campo vuoto si
# mangerebbe l'a capo e prenderebbe il valore della riga dopo) e un
# carattere di classe che si ferma alla virgola.
_INVENTORY_ENTRY = re.compile(
    r'NAME:[ \t]*"?([^",\n]*)"?[ \t]*,[ \t]*DESCR:[ \t]*"?([^"\n]*?)"?[ \t]*\n'
    r'[^\n]*?PID:[ \t]*([^\s,]*)[^\n]*?SN:[ \t]*([^\s,]*)',
    re.I,
)

#: Voci che rappresentano l'apparato stesso, non un modulo infilato dentro.
_CHASSIS_HINT = re.compile(r"\bchassis\b|^switch\s*\d*$|^\d+$|\bsystem\b", re.I)


def parse_inventory(text: str) -> list[InventoryItem]:
    """Elenca i pezzi dichiarati da `show inventory`."""
    found: list[InventoryItem] = []
    for name, description, pid, serial in _INVENTORY_ENTRY.findall(text or ""):
        item = InventoryItem(
            name=name.strip(),
            description=description.strip(),
            pid=pid.strip(),
            serial=serial.strip(),
        )
        if item.name or item.pid or item.serial:
            found.append(item)
    return found


def chassis_item(items: list[InventoryItem]) -> InventoryItem | None:
    """La voce che descrive l'apparato, non un modulo.

    Su uno stack il primo elemento e' il master, che e' esattamente il
    seriale che si vuole vedere in mappa.  Se nessun nome somiglia a uno
    chassis si ripiega sulla prima voce con un seriale: meglio il seriale di
    un modulo che nessun seriale.
    """
    with_serial = [item for item in items if item.serial]
    if not with_serial:
        return None
    for item in with_serial:
        if _CHASSIS_HINT.search(item.name):
            return item
    return with_serial[0]


# ------------------------------------------------------- show interfaces status

_STATUS_ANCHORS = (
    ["port", "status"],
    ["interface", "status"],
    ["port", "speed"],
    ["port", "name"],
)


def parse_interface_status(text: str) -> dict[str, InterfaceState]:
    """Legge `show interfaces status` / `show interface status` / XR descriptions.

    Il dizionario e' indicizzato per `interfaces.match_key`, cosi' si puo'
    incrociare con le porte annunciate da CDP e LLDP.
    """
    rows: list[dict[str, str]] = []
    for anchors in _STATUS_ANCHORS:
        rows = tables.parse_table(text, anchors)
        if rows:
            break
    if not rows:
        return {}

    found: dict[str, InterfaceState] = {}
    for row in rows:
        name = tables.pick(row, "port", "interface", "intf")
        if not name or name.lower() in {"port", "interface"}:
            continue
        key = interfaces.match_key(name)
        if not key:
            continue
        found[key] = InterfaceState(
            name=interfaces.canonical(name),
            description=tables.pick(row, "name", "description", "descr"),
            status=tables.pick(row, "status", "link state", "state"),
            vlan=tables.pick(row, "vlan"),
            speed=tables.pick(row, "speed"),
            media=tables.pick(row, "type"),
        )
    return found


# ------------------------------------------------------------ port-channel / LAG

_PO_START = re.compile(
    r"^\s*(?:\d+\s+)?((?:Po|Port-channel|port-channel)\s*\d+)\s*(?:\(([^)]*)\))?",
    re.I,
)
_MEMBER_FLAGGED = re.compile(r"\b([A-Za-z][A-Za-z\-]*\d[\d/\.]*)\((\w)\)")
_MEMBER_PLAIN = re.compile(r"\b([A-Za-z]{2,}[\s]?\d+(?:/\d+)*)\b")


def parse_aggregates(text: str) -> dict[str, list[str]]:
    """Mappa port-channel -> porte membro (come `interfaces.match_key`).

    Copre `show etherchannel summary` (IOS), `show port-channel summary`
    (NX-OS) e `show interfaces port-channel` (CBS/SG), che hanno tre forme
    diverse ma lo stesso contenuto.

    Su IOS-XR `show bundle brief` non elenca i membri, quindi i bundle non
    vengono collassati: meglio nessun dato che un dato inventato.
    """
    groups: dict[str, list[str]] = {}
    current: str | None = None
    for line in (text or "").splitlines():
        if not line.strip():
            continue
        start = _PO_START.match(line)
        if start:
            current = interfaces.canonical(start.group(1).replace(" ", ""))
            groups.setdefault(current, [])
        if current is None:
            continue

        members = [name for name, _flag in _MEMBER_FLAGGED.findall(line)]
        if not members and re.search(r"\b(?:in)?active\s*:", line, re.I):
            tail = re.split(r"\b(?:in)?active\s*:", line, flags=re.I)[-1]
            members = _MEMBER_PLAIN.findall(tail)
        for member in members:
            key = interfaces.match_key(member)
            if key and not interfaces.is_aggregate(member) and key not in groups[current]:
                groups[current].append(key)

    return {name: members for name, members in groups.items() if members}


# ----------------------------------------------------- show spanning-tree root


def parse_stp_root(text: str) -> tuple[int, list[str]]:
    """Restituisce (numero di VLAN per cui siamo root, porte verso il root).

    In `show spanning-tree root` la colonna "Root Port" e' vuota quando
    l'apparato stesso e' il root bridge di quella VLAN.  Molte VLAN senza
    root port significa "sono il centro della rete", ed e' uno degli indizi
    usati per mettere i nodi sui livelli giusti del disegno.
    """
    rows = tables.parse_table(text, ["vlan", "root id"])
    if not rows:
        return 0, []

    root_vlans = 0
    root_ports: list[str] = []
    for row in rows:
        port = tables.pick(row, "root port")
        if not port:
            root_vlans += 1
            continue
        key = interfaces.match_key(port)
        if key and key not in root_ports:
            root_ports.append(key)
    return root_vlans, root_ports
