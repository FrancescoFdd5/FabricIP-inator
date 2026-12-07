"""Parser di LLDP.

I blocchi di `show lldp neighbors detail` cambiano parecchio fra piattaforme,
soprattutto nel nome del campo che indica la porta locale e nella presenza
dei separatori:

    IOS     Local Intf: Gi1/0/49      (blocchi separati da trattini)
    NX-OS   Local Port id: Eth1/1     (nessun separatore, i blocchi iniziano
                                       con "Chassis id:")
    IOS-XR  Local Interface: TenGigE0/0/0/1

Su CBS/SG `show lldp neighbors` stampa una tabella, gestita a parte.

C'e' un caso peggiore: diverse versioni IOS non stampano **affatto** la riga
della porta locale nei blocchi di `show lldp neighbors detail` (visto su
2960 con 12.2(50)SE4 e 12.2(55)SE7, dove i blocchi cominciano direttamente
da "Chassis id:").  Senza la porta locale il link non si puo' disegnare, e
sparirebbero tutti i vicini che si annunciano solo in LLDP, per esempio i
firewall Meraki.  La porta si recupera dalla tabella di
`show lldp neighbors`, che quella colonna ce l'ha sempre: vedi `parse`.

Attenzione al "Chassis id": su IOS e' spesso il management IP, su NX-OS e'
un MAC.  Entrambi servono come alias per riconoscere lo stesso apparato
visto da piu' vicini, quindi vengono conservati separatamente.
"""

from __future__ import annotations

import re
from dataclasses import replace

from netmap import interfaces, roles
from netmap.model import Neighbor
from netmap.parsers import tables

_BLOCK_SEP = re.compile(r"^\s*-{4,}\s*$", re.M)
_CHASSIS_START = re.compile(r"^[ \t]*Chassis id[ \t]*:", re.M | re.I)

_LOCAL_INTF = re.compile(
    r"^[ \t]*Local (?:Intf|Interface|Port id)[ \t]*:[ \t]*(.*)$", re.M | re.I
)
_CHASSIS_ID = re.compile(r"^[ \t]*Chassis id[ \t]*:[ \t]*(.*)$", re.M | re.I)
_PORT_ID = re.compile(r"^[ \t]*Port id[ \t]*:[ \t]*(.*)$", re.M | re.I)
_PORT_DESC = re.compile(r"^[ \t]*Port Description[ \t]*:[ \t]*(.*)$", re.M | re.I)
_SYSTEM_NAME = re.compile(r"^[ \t]*System Name[ \t]*:[ \t]*(.*)$", re.M | re.I)
_SYSTEM_DESC = re.compile(r"^[ \t]*System Description[ \t]*:[ \t]*(.*)$", re.M | re.I)
_SYSTEM_CAPS = re.compile(r"^[ \t]*System Capabilities[ \t]*:[ \t]*(.*)$", re.M | re.I)
_ENABLED_CAPS = re.compile(r"^[ \t]*Enabled Capabilities[ \t]*:[ \t]*(.*)$", re.M | re.I)
_MGMT_INLINE = re.compile(
    r"^[ \t]*Management Address(?:es)?(?: IPV4)?[ \t]*:[ \t]*(\d{1,3}(?:\.\d{1,3}){3})",
    re.M | re.I,
)
_IPV4_LINE = re.compile(
    r"^[ \t]*(?:IPv4|IP)[A-Za-z ]*:[ \t]*(\d{1,3}(?:\.\d{1,3}){3})[ \t]*$", re.M | re.I
)
_VLAN_ID = re.compile(r"^[ \t]*Vlan ID[ \t]*:[ \t]*(\d+)", re.M | re.I)

_PLACEHOLDERS = {"", "not advertised", "null", "n/a", "none", "unknown", "-", "0"}


def _clean(value: str | None) -> str:
    raw = (value or "").strip()
    return "" if raw.lower() in _PLACEHOLDERS else raw


def _first_line_after(block: str, match: re.Match[str] | None) -> str:
    """Valore di un campo che puo' stare sulla riga stessa o su quella dopo.

    Si guarda la riga successiva solo se dopo i due punti non c'era *niente*.
    Se c'era un segnaposto ("not advertised", "null") quello e' il valore, e
    va reso vuoto: proseguire alla riga dopo prenderebbe il campo seguente,
    facendo diventare la descrizione di una porta il nome di sistema.
    """
    if not match:
        return ""
    raw = match.group(1).strip()
    if raw:
        return _clean(raw)
    for line in block[match.end():].splitlines():
        if line.strip():
            return line.strip()
    return ""


def _split_blocks(text: str) -> list[str]:
    """Spezza l'output nei singoli record.

    Prima si prova con i separatori di trattini (IOS, IOS-XR).  Se un pezzo
    contiene piu' di un "Chassis id:" significa che la piattaforma non li
    stampa (NX-OS) e si taglia su quel marcatore.
    """
    blocks: list[str] = []
    for chunk in _BLOCK_SEP.split(text or ""):
        if not chunk.strip():
            continue
        if len(_CHASSIS_START.findall(chunk)) > 1:
            blocks.extend(
                part
                for part in re.split(r"(?=^[ \t]*Chassis id[ \t]*:)", chunk, flags=re.M | re.I)
                if part.strip()
            )
        else:
            blocks.append(chunk)
    return blocks


def _parse_block(block: str) -> Neighbor | None:
    # La porta locale puo' mancare del tutto (vedi il docstring del
    # modulo): il blocco si tiene comunque, con `local_interface` vuoto, e
    # chi chiama decide se completarlo dalla tabella o scartarlo.  Il
    # blocco si butta solo se non si capisce chi sia il vicino.
    local_match = _LOCAL_INTF.search(block)
    local = _clean(local_match.group(1)) if local_match else ""

    chassis_match = _CHASSIS_ID.search(block)
    chassis_raw = _clean(chassis_match.group(1)) if chassis_match else ""
    chassis_mac = interfaces.normalize_mac(chassis_raw)

    port_match = _PORT_ID.search(block)
    remote_port = _clean(port_match.group(1)) if port_match else ""

    name_match = _SYSTEM_NAME.search(block)
    name = _clean(name_match.group(1)) if name_match else ""
    if not name:
        # Nessun system name annunciato: il chassis id e' l'unica identita'.
        name = chassis_raw
    if not name:
        return None

    caps_raw = ""
    enabled = _ENABLED_CAPS.search(block)
    if enabled:
        caps_raw = _clean(enabled.group(1))
    if not caps_raw:
        system = _SYSTEM_CAPS.search(block)
        caps_raw = _clean(system.group(1)) if system else ""

    ips: list[str] = []
    for ip in _MGMT_INLINE.findall(block) + _IPV4_LINE.findall(block):
        if ip not in ips and not ip.startswith(("0.", "127.")):
            ips.append(ip)
    if not ips and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", chassis_raw or ""):
        ips.append(chassis_raw)

    vlan = _VLAN_ID.search(block)

    return Neighbor(
        local_interface=interfaces.canonical(local),
        remote_name=name,
        remote_interface=interfaces.canonical(remote_port),
        protocol="lldp",
        remote_version=_first_line_after(block, _SYSTEM_DESC.search(block)),
        remote_mgmt_ips=ips,
        remote_capabilities=roles.parse_lldp_capabilities(caps_raw),
        remote_chassis_mac=chassis_mac,
        remote_port_description=_first_line_after(block, _PORT_DESC.search(block)),
        native_vlan=vlan.group(1) if vlan else "",
    )


def _parse_all(text: str) -> list[Neighbor]:
    """Tutti i blocchi leggibili, compresi quelli senza porta locale."""
    found: list[Neighbor] = []
    for block in _split_blocks(text):
        neighbor = _parse_block(block)
        if neighbor:
            found.append(neighbor)
    return found


def parse_detail(text: str) -> list[Neighbor]:
    """Legge `show lldp neighbors detail`.

    Restituisce solo i vicini di cui si sa la porta locale: un link senza
    il capo da cui parte non si puo' mettere in mappa.  Quando l'output non
    la stampa, la si recupera dalla tabella passando da `parse`.
    """
    return [found for found in _parse_all(text) if found.local_interface]


def missing_local_ports(text: str) -> bool:
    """Vero se l'output `detail` elenca vicini senza dire la porta locale.

    E' la domanda che si fa il collector per decidere se vale la pena
    mandare anche `show lldp neighbors`: su un apparato che stampa
    "Local Intf" quel comando in piu' non serve a niente.
    """
    return any(not found.local_interface for found in _parse_all(text or ""))


def _same_name(one: str, other: str) -> bool:
    """Confronto fra il nome nel blocco e quello nella tabella.

    Nella tabella il nome puo' essere tagliato dalla larghezza della
    colonna, quindi non sempre e' identico: basta che uno sia l'inizio
    dell'altro.
    """
    return bool(one) and bool(other) and (one.startswith(other) or other.startswith(one))


def _complete(detailed: list[Neighbor], table: list[Neighbor]) -> list[Neighbor]:
    """Rimette la porta locale ai vicini a cui l'output `detail` non la dava.

    L'appaiamento e' su nome annunciato *e* porta remota: la porta remota
    da sola non basta, perche' due apparati uguali (due firewall in
    cluster) annunciano entrambi "Port id: 1".  Se il confronto esatto non
    trova niente si riprova ammettendo un nome tagliato, ma solo quando
    resta una sola candidata: davanti a due possibilita' e' meglio perdere
    un link che disegnarlo sulla porta sbagliata.

    Ogni riga della tabella si usa una volta sola.  Due vicini identici
    (due host "raspberrypi" su "eth0") prendevano entrambi la porta della
    prima riga, e il secondo cavo spariva dalla mappa.
    """
    rows = [row for row in table if row.local_interface]
    exact: dict[tuple[str, str], list[int]] = {}
    for index, row in enumerate(rows):
        key = (row.remote_name.lower(), row.remote_interface.lower())
        exact.setdefault(key, []).append(index)
    used: set[int] = set()

    completed: list[Neighbor] = []
    for found in detailed:
        if found.local_interface:
            completed.append(found)
            continue

        name = found.remote_name.lower()
        port = found.remote_interface.lower()
        free = [index for index in exact.get((name, port), []) if index not in used]
        chosen = free[0] if free else None
        if chosen is None:
            candidates = {
                rows[index].local_interface: index
                for index in range(len(rows))
                if index not in used
                and rows[index].remote_interface.lower() == port
                and _same_name(name, rows[index].remote_name.lower())
            }
            chosen = next(iter(candidates.values())) if len(candidates) == 1 else None
        if chosen is not None:
            used.add(chosen)
            completed.append(replace(found, local_interface=rows[chosen].local_interface))
    return completed


def parse_brief(text: str) -> list[Neighbor]:
    """Legge la tabella di `show lldp neighbors`.

    Su CBS/SG la colonna "Device ID" contiene il MAC del chassis e il nome
    sta in "System Name"; su IOS c'e' solo "Device ID" con il nome.  Si
    prende il nome quando c'e', altrimenti il MAC fa da identita'.
    """
    rows = tables.parse_table(
        text,
        ["device id", "port id"],
        stop_markers=("total entries",),
    )
    found: list[Neighbor] = []
    for row in rows:
        local = tables.pick(row, "local intf", "local interface", "local port", "port")
        device_id = tables.pick(row, "device id")
        name = tables.pick(row, "system name") or device_id
        remote_port = tables.pick(row, "port id")
        if not (local and name):
            continue
        found.append(
            Neighbor(
                local_interface=interfaces.canonical(local),
                remote_name=_clean(name),
                remote_interface=interfaces.canonical(remote_port),
                protocol="lldp",
                remote_capabilities=roles.parse_lldp_capabilities(
                    tables.pick(row, "capability", "capabilities")
                ),
                remote_chassis_mac=interfaces.normalize_mac(device_id),
            )
        )
    return [n for n in found if n.remote_name]


def parse(text: str, brief: str = "") -> list[Neighbor]:
    """Sceglie il parser in base alla forma dell'output.

    `brief` e' l'output di `show lldp neighbors` raccolto a parte, e serve
    soltanto quando il formato "detail" non dice la porta locale.  Se
    nemmeno appaiando le due cose si cava un link, si ripiega sulla
    tabella: meno dettagli, ma almeno gli apparati ci sono.
    """
    body = text or ""
    table = parse_brief(brief or body)
    detailed = _complete(_parse_all(body), table)
    return detailed or table
