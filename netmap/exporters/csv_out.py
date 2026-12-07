"""Export CSV della tabella dei link e dell'inventario.

Il separatore di default e' il punto e virgola e la codifica e' UTF-8 con
BOM, che e' quello che Excel in locale italiano apre direttamente in colonne
senza passare dalla procedura di importazione.
"""

from __future__ import annotations

import csv
from pathlib import Path

from netmap import interfaces
from netmap.model import Topology

LINK_HEADERS = [
    "apparato_a",
    "porta_a",
    "apparato_b",
    "porta_b",
    "protocolli",
    "confermato_da_entrambi",
    "port_channel",
    "porte_fisiche_a",
    "porte_fisiche_b",
    "velocita",
    "descrizione",
]

DEVICE_HEADERS = [
    "apparato",
    "ruolo",
    "livello",
    "modello",
    "software",
    "versione",
    "seriale",
    "ip_management",
    "interrogato",
    "raggiungibile",
    "collegamenti",
    "note",
]


# Excel tratta come formula ogni cella che comincia con uno di questi.
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _safe(value) -> str:
    """Impedisce a Excel di leggere una descrizione come formula.

    Non e' un caso di laboratorio: `description === UPLINK AL CORE ===` e'
    uno stile diffuso sulle porte, e in foglio quella cella diventa
    `#NAME?`.  L'apostrofo iniziale impedisce la formula, ma aprendo il CSV
    con un doppio clic Excel lo mostra come carattere (resta nascosto solo
    quando lo si digita a mano): e' il prezzo per non eseguire quello che
    l'apparato ha scritto nella descrizione.
    """
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_START) else text


def _write(path: Path, headers: list[str], rows: list[list[str]], delimiter: str) -> None:
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle, delimiter=delimiter, quoting=csv.QUOTE_MINIMAL)
        writer.writerow(headers)
        writer.writerows([[_safe(cell) for cell in row] for row in rows])


def write_links(topology: Topology, path: Path, delimiter: str = ";") -> Path:
    rows: list[list[str]] = []
    for edge in sorted(topology.edges, key=lambda e: (e.a.lower(), e.a_port, e.b.lower())):
        rows.append(
            [
                edge.a,
                interfaces.short(edge.a_port),
                edge.b,
                interfaces.short(edge.b_port),
                "+".join(sorted(edge.protocols)),
                "si" if edge.confirmed else "no",
                interfaces.short(edge.port_channel) if edge.port_channel else "",
                " ".join(interfaces.short(port) for port in edge.member_ports(edge.a)),
                " ".join(interfaces.short(port) for port in edge.member_ports(edge.b)),
                edge.speed,
                edge.description,
            ]
        )
    _write(path, LINK_HEADERS, rows, delimiter)
    return path


def write_devices(topology: Topology, path: Path, delimiter: str = ";") -> Path:
    degree: dict[str, int] = {node_id: 0 for node_id in topology.nodes}
    for edge in topology.edges:
        degree[edge.a] = degree.get(edge.a, 0) + 1
        degree[edge.b] = degree.get(edge.b, 0) + 1

    rows: list[list[str]] = []
    for node in sorted(topology.nodes.values(), key=lambda n: (n.tier, n.label.lower())):
        rows.append(
            [
                node.label,
                node.role,
                str(node.tier),
                node.platform,
                node.os,
                node.version,
                node.serial,
                node.mgmt_ip,
                "si" if node.polled else "no",
                "si" if node.reachable else "no",
                str(degree.get(node.id, 0)),
                "; ".join(node.notes + ([node.error] if node.error else [])),
            ]
        )
    _write(path, DEVICE_HEADERS, rows, delimiter)
    return path
