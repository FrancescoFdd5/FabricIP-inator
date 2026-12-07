"""Export in formato draw.io / diagrams.net.

Il file e' XML non compresso, quindi diagrams.net lo apre direttamente e
ogni elemento resta modificabile: la mappa generata diventa la bozza dello
schema di documentazione, non un'immagine da rifare a mano.

Le posizioni sono calcolate per livelli, con un riordino a baricentro che
riduce gli incroci: ogni nodo si sposta sopra la media dei nodi a cui e'
collegato nel livello precedente.  E' l'euristica classica dei disegni a
strati, costa niente e la differenza fra un disegno leggibile e un groviglio
la fa quasi tutta lei.
"""

from __future__ import annotations

import re
from collections import defaultdict
from html import escape as escape_html
from pathlib import Path
from xml.sax.saxutils import quoteattr

from netmap import APP_NAME, __version__, interfaces, roles
from netmap.model import Topology

# L'XML 1.0 non ammette i caratteri di controllo, tranne tab e a capo: uno
# solo dentro un nome annunciato e draw.io rifiutava il file intero.
_NOT_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f￾￿]")


def _attr(text: str) -> str:
    """Un attributo XML con le virgolette, senza caratteri che l'XML rifiuta."""
    return quoteattr(_NOT_XML.sub("", text))


def _label_attr(text: str) -> str:
    """Un'etichetta: stili con `html=1`, quindi draw.io la legge come HTML.

    Un hostname come `SW<core>` perdeva il pezzo fra le parentesi angolari,
    e l'etichetta non era piu' il nome configurato sull'apparato.  Si
    scappa prima come HTML e poi come XML; gli a capo restano a capo.
    """
    return _attr(escape_html(text, quote=False))

_NODE_WIDTH = 78
_NODE_HEIGHT = 53
_COLUMN = 210
_ROW = 180

_BASE = (
    "sketch=0;html=1;pointerEvents=1;dashed=0;shadow=0;outlineConnect=0;"
    "align=center;verticalLabelPosition=bottom;verticalAlign=top;"
    "labelBackgroundColor=none;fontSize=11;"
)

# Stencil della libreria Cisco di draw.io.  Per i ruoli senza uno stencil di
# cui si e' certi si usa un rettangolo arrotondato: viene disegnato sempre
# correttamente, mentre un nome di shape sbagliato darebbe un riquadro vuoto.
_SHAPES = {
    roles.SWITCH: "shape=mxgraph.cisco.switches.workgroup_switch;fillColor=#036897;strokeColor=none;",
    roles.L3_SWITCH: "shape=mxgraph.cisco.switches.layer_3_switch;fillColor=#005073;strokeColor=none;",
    roles.ROUTER: "shape=mxgraph.cisco.routers.router;fillColor=#036897;strokeColor=none;",
    roles.FIREWALL: "shape=mxgraph.cisco.security.firewall;fillColor=#b02a2a;strokeColor=none;",
    roles.AP: "shape=mxgraph.cisco.wireless.wireless_access_point;fillColor=#6a4c9c;strokeColor=none;",
    roles.PHONE: "shape=mxgraph.cisco.modems_and_phones.ip_phone;fillColor=#6b7280;strokeColor=none;",
    roles.SERVER: "shape=mxgraph.cisco.servers.standard_host;fillColor=#2f7d46;strokeColor=none;",
    roles.HOST: "shape=mxgraph.cisco.computers_and_peripherals.pc;fillColor=#6b7280;strokeColor=none;",
}

_FALLBACK_COLORS = {
    roles.WLC: "#6a4c9c",
    roles.PRINTER: "#6b7280",
    roles.CAMERA: "#6b7280",
    roles.UPS: "#6b7280",
    roles.UNKNOWN: "#8a8a8a",
}


def _node_style(role: str, reachable: bool) -> str:
    shape = _SHAPES.get(role)
    if shape:
        style = _BASE + shape
    else:
        color = _FALLBACK_COLORS.get(role, "#8a8a8a")
        style = (
            "rounded=1;whiteSpace=wrap;html=1;shadow=0;fontSize=11;"
            f"fillColor={color};strokeColor=none;fontColor=#ffffff;"
        )
    if not reachable:
        style += "opacity=50;"
    return style


def _edge_style(confirmed: bool, aggregated: bool) -> str:
    style = (
        "edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;jettySize=auto;"
        "orthogonalLoop=1;endArrow=none;startArrow=none;fontSize=9;"
        "labelBackgroundColor=#ffffff;"
    )
    style += "strokeWidth=3;strokeColor=#036897;" if aggregated else "strokeWidth=1.5;strokeColor=#5b6b7a;"
    if not confirmed:
        style += "dashed=1;dashPattern=6 4;strokeColor=#b08900;"
    return style


def _order_by_tier(topology: Topology) -> dict[int, list[str]]:
    """Dispone i nodi per livello riducendo gli incroci."""
    tiers: dict[int, list[str]] = defaultdict(list)
    for node in topology.nodes.values():
        tiers[node.tier].append(node.id)

    adjacency: dict[str, set[str]] = defaultdict(set)
    for edge in topology.edges:
        adjacency[edge.a].add(edge.b)
        adjacency[edge.b].add(edge.a)

    ordered: dict[int, list[str]] = {}
    previous_index: dict[str, int] = {}
    for tier in sorted(tiers):
        members = sorted(tiers[tier], key=lambda node_id: topology.nodes[node_id].label.lower())
        if previous_index:
            def barycenter(node_id: str) -> tuple[float, str]:
                positions = [
                    previous_index[other]
                    for other in adjacency[node_id]
                    if other in previous_index
                ]
                average = sum(positions) / len(positions) if positions else 1e6
                return average, topology.nodes[node_id].label.lower()

            members.sort(key=barycenter)
        ordered[tier] = members
        previous_index = {node_id: index for index, node_id in enumerate(members)}
    return ordered


def _label(node) -> str:
    """Testo del riquadro, su piu' righe.

    Torna il testo grezzo: a codificarlo ci pensa `_label_attr` al momento di
    scriverlo nell'attributo, a capo compreso.  Scappare qui solo `&`, `<` e
    `>` lasciava passare le virgolette, e un apparato che annuncia un nome
    con una virgoletta dentro chiudeva l'attributo `value` in anticipo:
    l'etichetta risultava troncata e il resto finiva nell'XML come roba che
    non avevamo scritto noi.
    """
    parts = [node.label]
    if node.platform:
        parts.append(node.platform)
    if not node.reachable:
        parts.append("NON RAGGIUNGIBILE")
    return "\n".join(parts)


def render(topology: Topology, *, title: str = "Mappa di rete", port_labels: bool = True) -> str:
    """Produce il contenuto del file .drawio."""
    ordered = _order_by_tier(topology)
    widest = max((len(members) for members in ordered.values()), default=1)
    canvas = max(widest, 1) * _COLUMN

    positions: dict[str, tuple[int, int]] = {}
    for tier, members in ordered.items():
        span = len(members) * _COLUMN
        offset = (canvas - span) // 2 + 40
        for index, node_id in enumerate(members):
            positions[node_id] = (offset + index * _COLUMN, 40 + tier * _ROW)

    cell_ids = {node_id: f"n{index}" for index, node_id in enumerate(topology.nodes)}

    parts: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<mxfile host="{APP_NAME}" agent="{APP_NAME} {__version__}" type="device">',
        f"  <diagram id=\"{APP_NAME}\" name={_attr(title)}>",
        '    <mxGraphModel dx="1400" dy="900" grid="1" gridSize="10" guides="1"'
        ' tooltips="1" connect="1" arrows="0" fold="1" page="1" pageScale="1"'
        ' pageWidth="1654" pageHeight="1169" math="0" shadow="0">',
        "      <root>",
        '        <mxCell id="0" />',
        '        <mxCell id="1" parent="0" />',
    ]

    for node_id, node in topology.nodes.items():
        x, y = positions.get(node_id, (40, 40))
        tooltip = "; ".join(
            value
            for value in [
                f"ruolo: {node.role}",
                f"IP: {node.mgmt_ip}" if node.mgmt_ip else "",
                f"versione: {node.version}" if node.version else "",
                f"seriale: {node.serial}" if node.serial else "",
                *node.notes,
                node.error,
            ]
            if value
        )
        parts.append(
            f'        <mxCell id="{cell_ids[node_id]}" value={_label_attr(_label(node))}'
            f" style={quoteattr(_node_style(node.role, node.reachable))}"
            f" tooltip={_attr(tooltip)} vertex=\"1\" parent=\"1\">"
        )
        parts.append(
            f'          <mxGeometry x="{x}" y="{y}" width="{_NODE_WIDTH}"'
            f' height="{_NODE_HEIGHT}" as="geometry" />'
        )
        parts.append("        </mxCell>")

    for index, edge in enumerate(topology.edges):
        source = cell_ids.get(edge.a)
        target = cell_ids.get(edge.b)
        if not source or not target:
            continue
        edge_id = f"e{index}"
        aggregated = bool(edge.port_channel) or len(edge.members) > 1
        value = ""
        if edge.port_channel:
            value = f"{interfaces.short(edge.port_channel)} x{len(edge.members)}"
        parts.append(
            f'        <mxCell id="{edge_id}" value={_label_attr(value)}'
            f" style={quoteattr(_edge_style(edge.confirmed, aggregated))}"
            f' edge="1" parent="1" source="{source}" target="{target}">'
        )
        parts.append('          <mxGeometry relative="1" as="geometry" />')
        parts.append("        </mxCell>")

        if not port_labels:
            continue
        for position, port, node in (
            (-0.65, edge.a_port, edge.a),
            (0.65, edge.b_port, edge.b),
        ):
            if not port:
                continue
            testo = interfaces.short(port)
            membri = [interfaces.short(member) for member in edge.member_ports(node)]
            if membri:
                # Le porte fisiche dell'aggregato, su una seconda riga: "Po1"
                # da solo non dice quali cavi lo compongono, e i due capi
                # usano numerazioni diverse.  L'a capo e' un vero newline:
                # a codificarlo come &#10; ci pensa quoteattr, mentre
                # scriverlo a mano verrebbe ri-escapato e si vedrebbe.
                testo = f"{testo}\n{' '.join(membri)}"
            parts.append(
                f'        <mxCell id="{edge_id}l{1 if position > 0 else 0}"'
                f" value={_label_attr(testo)}"
                ' style="edgeLabel;html=1;align=center;verticalAlign=middle;'
                'resizable=0;points=[];fontSize=9;labelBackgroundColor=#ffffff;"'
                f' vertex="1" connectable="0" parent="{edge_id}">'
            )
            parts.append(
                f'          <mxGeometry x="{position}" relative="1" as="geometry">'
                '<mxPoint as="offset" /></mxGeometry>'
            )
            parts.append("        </mxCell>")

    parts += ["      </root>", "    </mxGraphModel>", "  </diagram>", "</mxfile>", ""]
    return "\n".join(parts)


def write(topology: Topology, path: Path, *, title: str = "Mappa di rete", port_labels: bool = True) -> Path:
    path.write_text(render(topology, title=title, port_labels=port_labels), encoding="utf-8")
    return path
