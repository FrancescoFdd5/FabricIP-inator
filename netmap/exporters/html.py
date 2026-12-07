"""Export della mappa interattiva in un singolo file HTML.

I dati finiscono dentro la pagina come JSON, quindi il file si apre con un
doppio clic, si manda via mail e non ha bisogno di nessun server.

La mappa non e' un'immagine: CDP e LLDP dicono chi e' attaccato a chi, non
come va disegnata una rete.  Chi guarda il report sa cose che i protocolli
non annunciano -- quale firewall e' il master, quale switch sta davvero in
cima, quali telefoni non interessano.  Quindi la pagina permette di
nascondere apparati, togliere un ramo intero e rifare la gerarchia a mano,
tutto nel browser e senza rigenerare il file.

Il disegno usa vis-network.  Per default viene caricato da CDN; con
`embed_js` si passa il percorso di una copia locale di `vis-network.min.js`
che viene inclusa nella pagina, cosi' la mappa funziona anche su una
postazione senza accesso a internet (il caso tipico di una jump host in sala
macchine).
"""

from __future__ import annotations

import json
import re
from html import escape as escape_html
from pathlib import Path

from netmap import APP_NAME, __version__, interfaces, roles
from netmap.model import Topology

VIS_CDN = "https://cdn.jsdelivr.net/npm/vis-network@9.1.9/standalone/umd/vis-network.min.js"

_ROLE_LABELS = {
    roles.SWITCH: "Switch",
    roles.L3_SWITCH: "Switch L3",
    roles.ROUTER: "Router",
    roles.FIREWALL: "Firewall",
    roles.WLC: "Wireless controller",
    roles.AP: "Access point",
    roles.PHONE: "Telefono IP",
    roles.SERVER: "Server",
    roles.PRINTER: "Stampante",
    roles.CAMERA: "Telecamera",
    roles.UPS: "UPS",
    roles.HOST: "Host",
    roles.UNKNOWN: "Non classificato",
}

# Usato nelle bolle che raccolgono le foglie ("16 telefoni"): il singolare
# del filtro per ruolo li' suonerebbe sbagliato.
_ROLE_PLURALS = {
    roles.SWITCH: "switch",
    roles.L3_SWITCH: "switch L3",
    roles.ROUTER: "router",
    roles.FIREWALL: "firewall",
    roles.WLC: "wireless controller",
    roles.AP: "access point",
    roles.PHONE: "telefoni",
    roles.SERVER: "server",
    roles.PRINTER: "stampanti",
    roles.CAMERA: "telecamere",
    roles.UPS: "UPS",
    roles.HOST: "host",
    roles.UNKNOWN: "non classificati",
}


def _build_data(topology: Topology, title: str) -> dict:
    degree: dict[str, int] = {node_id: 0 for node_id in topology.nodes}
    for edge in topology.edges:
        degree[edge.a] = degree.get(edge.a, 0) + 1
        degree[edge.b] = degree.get(edge.b, 0) + 1

    polled = {node.id for node in topology.nodes.values() if node.polled}

    nodes = []
    for node in topology.nodes.values():
        nodes.append(
            {
                "id": node.id,
                "label": node.label,
                "role": node.role,
                "tier": node.tier,
                "platform": node.platform,
                "os": node.os,
                "version": node.version,
                "serial": node.serial,
                "ip": node.mgmt_ip,
                "polled": node.polled,
                "reachable": node.reachable,
                "error": node.error,
                "notes": node.notes,
                "degree": degree.get(node.id, 0),
            }
        )

    edges = []
    for index, edge in enumerate(topology.edges):
        edges.append(
            {
                "id": index,
                "a": edge.a,
                "b": edge.b,
                "aPort": interfaces.short(edge.a_port),
                "bPort": interfaces.short(edge.b_port),
                "protocols": sorted(edge.protocols),
                "confirmed": edge.confirmed,
                # Un telefono o un access point non annuncia il vicino: il
                # link resta a un lato solo per forza, e segnalarlo sarebbe
                # rumore.  Vale la pena guardare solo i link fra due
                # apparati che abbiamo interrogato entrambi: li' il silenzio
                # di un lato vuol dire CDP spento o cablaggio diverso da
                # quello che si crede.
                "oneSided": (
                    not edge.confirmed and edge.a in polled and edge.b in polled
                ),
                "lag": interfaces.short(edge.port_channel) if edge.port_channel else "",
                "count": len(edge.members),
                "aMembers": [interfaces.short(port) for port in edge.member_ports(edge.a)],
                "bMembers": [interfaces.short(port) for port in edge.member_ports(edge.b)],
                "speed": edge.speed,
                "description": edge.description,
            }
        )

    warnings = list(topology.identity_conflicts)

    return {
        "title": title,
        "app": APP_NAME,
        "version": __version__,
        "generatedAt": topology.generated_at,
        "interrupted": topology.interrupted,
        "nodes": sorted(nodes, key=lambda item: (item["tier"], item["label"].lower())),
        "edges": edges,
        "warnings": warnings,
        # Tutti i ruoli, non solo quelli trovati: nella pagina si puo'
        # riclassificare un apparato, anche in un ruolo che questa
        # scansione non aveva incontrato.
        "roleLabels": dict(_ROLE_LABELS),
        "rolePlurals": dict(_ROLE_PLURALS),
        # I tipi che si possono assegnare a mano, nell'ordine del menu.
        "roleChoices": [
            roles.SWITCH,
            roles.L3_SWITCH,
            roles.FIREWALL,
            roles.AP,
            roles.PHONE,
            roles.HOST,
            roles.UNKNOWN,
        ],
        "stats": {
            "devices": len(nodes),
            "polled": sum(1 for node in nodes if node["polled"]),
            "links": len(edges),
            "unconfirmed": sum(1 for edge in edges if edge["oneSided"]),
            "unreachable": len(topology.unreachable),
            "incomplete": len(topology.incomplete),
        },
    }


def render(
    topology: Topology,
    *,
    title: str = "Mappa di rete",
    embed_js: str | Path | None = None,
    vis_url: str = VIS_CDN,
) -> str:
    """Produce il contenuto della pagina HTML."""
    payload = json.dumps(_build_data(topology, title), ensure_ascii=False)
    # Impedisce che una stringa nei dati chiuda il tag <script> in anticipo.
    # `<` chiuderebbe il tag <script> in anticipo; U+2028 e U+2029 sono
    # fine riga per JavaScript ma non per JSON, e spezzerebbero il letterale.
    payload = (
        payload.replace("<", "\\u003c")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )

    if embed_js:
        library = Path(embed_js).read_text(encoding="utf-8")
        script_tag = f"<script>{library}</script>"
    else:
        script_tag = f'<script src="{vis_url}"></script>'

    # Un passaggio solo, non tre replace() in fila: i dati contengono nomi
    # scelti dagli apparati, e un vicino che si chiamava "__VIS__" veniva
    # sostituito dentro il JSON dal tag della libreria, e la pagina non si
    # apriva piu'.  Il titolo lo scrive chi lancia la scansione, ma finisce
    # dentro <title> e <h1>: va sfuggito come tutto il resto.
    values = {"TITLE": escape_html(title), "DATA": payload, "VIS": script_tag}
    return re.sub(r"__(TITLE|DATA|VIS)__", lambda found: values[found.group(1)], _TEMPLATE)


def write(
    topology: Topology,
    path: Path,
    *,
    title: str = "Mappa di rete",
    embed_js: str | Path | None = None,
    vis_url: str = VIS_CDN,
) -> Path:
    path.write_text(
        render(topology, title=title, embed_js=embed_js, vis_url=vis_url), encoding="utf-8"
    )
    return path


_TEMPLATE = """<!doctype html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  --bg: #f4f6f8;
  --panel: #ffffff;
  --border: #d8dee5;
  --text: #16202a;
  --muted: #5c6b7a;
  --accent: #1f7ab0;
  --warn: #9a6700;
  --bad: #b02a2a;
  --shadow: rgba(16, 32, 48, .16);
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #11161b;
    --panel: #1a2128;
    --border: #2c3742;
    --text: #e6edf3;
    --muted: #9aa8b5;
    --accent: #4aa8e0;
    --warn: #d9a93b;
    --bad: #e06c6c;
    --shadow: rgba(0, 0, 0, .5);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 14px/1.45 "Segoe UI", system-ui, -apple-system, sans-serif;
  height: 100vh;
  display: flex;
  flex-direction: column;
}
header {
  display: flex; flex-wrap: wrap; gap: 16px; align-items: baseline;
  justify-content: space-between;
  padding: 12px 16px; background: var(--panel);
  border-bottom: 1px solid var(--border);
}
h1 { font-size: 17px; margin: 0; font-weight: 600; }
.meta { margin: 2px 0 0; color: var(--muted); font-size: 12px; }
.stats { display: flex; gap: 18px; flex-wrap: wrap; }
.stat b { display: block; font-size: 18px; font-weight: 600; }
.stat span { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; }
.stat.bad b { color: var(--bad); }
.stat.warn b { color: var(--warn); }
.toolbar {
  display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center;
  padding: 9px 16px; background: var(--panel); border-bottom: 1px solid var(--border);
}
.toolbar .sep { width: 1px; height: 20px; background: var(--border); }
input[type=search], input[type=text] {
  padding: 6px 10px; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg); color: var(--text); min-width: 220px; font-size: 13px;
}
button {
  padding: 6px 12px; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg); color: var(--text); cursor: pointer; font-size: 13px;
}
button:hover { border-color: var(--accent); }
button[hidden] { display: none; }
.chips { display: flex; gap: 6px; flex-wrap: wrap; }
.chip {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 4px 10px; border: 1px solid var(--border); border-radius: 999px;
  cursor: pointer; font-size: 12px; user-select: none; background: var(--bg);
}
.chip.off { opacity: .4; }
.chip i { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
label.toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); }
select {
  padding: 4px 6px; border: 1px solid var(--border); border-radius: 6px;
  background: var(--bg); color: var(--text); font-size: 12px;
}
.pill {
  display: inline-block; min-width: 17px; text-align: center;
  font-size: 11px; background: var(--accent); color: #fff;
  border-radius: 999px; padding: 0 5px; margin-left: 5px;
}
main { flex: 1; display: flex; min-height: 0; overflow: hidden; }
/* min-height:0 e' indispensabile: senza, il contenitore flex non puo'
   scendere sotto l'altezza del canvas, il canvas cresce per riempire il
   contenitore e il disegno si allunga all'infinito. */
#graph { flex: 1 1 auto; min-width: 0; min-height: 0; overflow: hidden; }
aside {
  width: 340px; flex: 0 0 340px; border-left: 1px solid var(--border);
  background: var(--panel); overflow-y: auto; padding: 14px 16px;
}
aside h2 { font-size: 15px; margin: 0 0 4px; word-break: break-word; }
aside .role {
  color: var(--muted); font-size: 12px; margin: 0 0 12px;
  display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
}
aside .role button { font-size: 12px; padding: 3px 8px; }
aside h2 input {
  font: inherit; width: 65%; padding: 2px 6px; border-radius: 6px;
  border: 1px solid var(--accent); background: var(--bg); color: var(--text);
}
aside h2 button { font-size: 12px; padding: 3px 8px; vertical-align: middle; }
.actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; margin: 0 0 14px; }
.actions button { font-size: 12px; padding: 4px 9px; }
.stepper {
  display: inline-flex; align-items: center; gap: 2px; font-size: 12px;
  border: 1px solid var(--border); border-radius: 6px; padding: 1px 4px 1px 8px;
  color: var(--muted);
}
.stepper b { min-width: 16px; text-align: center; color: var(--text); font-size: 13px; }
.stepper button { border: none; background: none; padding: 3px 6px; font-size: 13px; line-height: 1; }
.stepper button:hover { color: var(--accent); }
dl { display: grid; grid-template-columns: auto 1fr; gap: 4px 10px; margin: 0 0 14px; font-size: 13px; }
dt { color: var(--muted); }
dd { margin: 0; word-break: break-word; }
.copy {
  color: var(--accent); text-decoration: none; cursor: pointer;
  border-bottom: 1px dashed var(--accent);
}
.copy:hover { border-bottom-style: solid; }
h3 { font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); margin: 14px 0 6px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { text-align: left; padding: 4px 6px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 500; }
tr.unconfirmed td { color: var(--warn); }
td a, .role a { color: var(--accent); }
.members { color: var(--muted); font-size: 11px; }
.note { font-size: 12px; color: var(--warn); margin: 2px 0; }
.error { font-size: 12px; color: var(--bad); margin: 2px 0; }
.empty { color: var(--muted); font-size: 13px; }
.hint { color: var(--muted); font-size: 12px; margin: 10px 0 0; }
.hint kbd {
  font: inherit; background: var(--bg); border: 1px solid var(--border);
  border-radius: 4px; padding: 0 4px;
}
#menu {
  position: fixed; z-index: 30; min-width: 215px; padding: 4px;
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 8px; box-shadow: 0 10px 26px var(--shadow);
}
#menu[hidden] { display: none; }
#menu .head {
  padding: 5px 10px 6px; color: var(--muted); font-size: 11px;
  text-transform: uppercase; letter-spacing: .04em;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
#menu button {
  display: block; width: 100%; text-align: left; border: none;
  background: none; padding: 6px 10px; border-radius: 5px; font-size: 13px;
}
#menu button:hover { background: var(--bg); }
#menu hr { border: none; border-top: 1px solid var(--border); margin: 4px 0; }
#toast {
  position: fixed; left: 50%; bottom: 26px; transform: translateX(-50%);
  z-index: 40; padding: 8px 14px; font-size: 13px; max-width: 80vw;
  background: var(--panel); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  box-shadow: 0 10px 26px var(--shadow);
}
#toast[hidden] { display: none; }
footer {
  padding: 8px 16px; background: var(--panel); border-top: 1px solid var(--border);
  font-size: 12px; color: var(--muted); display: flex; gap: 16px; flex-wrap: wrap;
}
footer .key { display: inline-flex; align-items: center; gap: 6px; }
footer .line { width: 26px; height: 0; border-top: 2px solid var(--muted); }
footer .line.dash { border-top-style: dashed; border-color: var(--warn); }
footer .line.thick { border-top-width: 4px; border-color: var(--accent); }
footer .line.hand { border-top-style: dotted; border-color: #2f7d46; }
#notice {
  padding: 8px 16px; background: var(--panel); color: var(--warn);
  border-bottom: 2px solid var(--warn); font-size: 13px; font-weight: 600;
}
#notice[hidden] { display: none; }
#warnings { padding: 8px 16px; background: var(--panel); border-top: 1px solid var(--border); font-size: 12px; }
#warnings ul { margin: 4px 0 0; padding-left: 18px; color: var(--warn); }
@media (max-width: 900px) {
  main { flex-direction: column; overflow: auto; }
  #graph { flex: none; height: 60vh; }
  aside { width: auto; flex: none; border-left: none; border-top: 1px solid var(--border); max-height: 40vh; }
}
</style>
</head>
<body>
<header>
  <div>
    <h1>__TITLE__</h1>
    <p class="meta" id="meta"></p>
  </div>
  <div class="stats" id="stats"></div>
</header>
<div id="notice" hidden></div>

<div class="toolbar">
  <input type="search" id="search" placeholder="Cerca nome, IP, modello, porta...">
  <div class="chips" id="roleFilters"></div>
  <span class="sep"></span>
  <label class="toggle"><input type="checkbox" id="groupLeaves" checked> raggruppa le foglie</label>
  <label class="toggle"><input type="checkbox" id="portLabels" checked> etichette porte</label>
  <label class="toggle"><input type="checkbox" id="showIps"> indirizzi IP</label>
  <label class="toggle"><input type="checkbox" id="hierarchy" checked> layout gerarchico</label>
  <label class="toggle"><input type="checkbox" id="onlyUnconfirmed"> solo link da verificare</label>
  <label class="toggle">spaziatura
    <select id="spacing">
      <option value="compatta" selected>compatta</option>
      <option value="normale">normale</option>
      <option value="larga">larga</option>
    </select>
  </label>
  <span class="sep"></span>
  <button id="fit">Adatta</button>
  <button id="png">Salva PNG</button>
  <button id="showAll" hidden>Mostra tutto<span class="pill" id="hiddenCount">0</span></button>
  <button id="resetLevels" hidden>Livelli originali</button>
</div>

<main>
  <div id="graph"></div>
  <aside id="panel"></aside>
</main>

<div id="menu" hidden></div>
<div id="toast" hidden></div>
<div id="warnings" hidden></div>

<footer>
  <span class="key"><span class="line"></span> collegamento</span>
  <span class="key"><span class="line dash"></span> da verificare: visto da un lato solo fra apparati interrogati</span>
  <span class="key"><span class="line thick"></span> port-channel</span>
  <span class="key"><span class="line hand"></span> aggiunto a mano</span>
  <span class="key" id="legendRoles"></span>
</footer>

<script>window.NETMAP = __DATA__;</script>
__VIS__
<script>
(function () {
  "use strict";
  var data = window.NETMAP;
  if (typeof vis === "undefined") {
    document.getElementById("graph").innerHTML =
      '<p style="padding:24px">Libreria di disegno non caricata. ' +
      'Rigenera la mappa con <code>--embed-js vis-network.min.js</code> ' +
      'per includerla nel file e funzionare anche senza internet.</p>';
    return;
  }

  var ROLE_STYLE = {
    switch:   { color: "#1f7ab0", shape: "box" },
    l3switch: { color: "#0e5a86", shape: "box" },
    router:   { color: "#2b8a9b", shape: "ellipse" },
    firewall: { color: "#b02a2a", shape: "diamond" },
    wlc:      { color: "#6a4c9c", shape: "hexagon" },
    ap:       { color: "#8f6fc0", shape: "triangle" },
    phone:    { color: "#7a8795", shape: "dot" },
    server:   { color: "#2f7d46", shape: "square" },
    printer:  { color: "#7a8795", shape: "dot" },
    camera:   { color: "#7a8795", shape: "dot" },
    ups:      { color: "#7a8795", shape: "dot" },
    host:     { color: "#7a8795", shape: "dot" },
    unknown:  { color: "#9aa4ae", shape: "dot" }
  };

  /* Ruoli che reggono la rete: non vengono mai raccolti in una bolla,
     anche quando hanno un solo collegamento.  Un firewall con un cavo e'
     comunque la cosa piu' importante del disegno. */
  var CORE_ROLES = { switch: 1, l3switch: 1, router: 1, firewall: 1, wlc: 1 };
  var MIN_GROUP = 3;
  var MAX_LEVEL = 40;

  /* Quanto respiro dare al disegno.  Su una sede con qualche decina di
     apparati la spaziatura larga di vis-network sparpaglia tutto su
     migliaia di pixel e costringe a zoomare fuori finche' i nomi non si
     leggono piu': si parte stretti, e chi vuole aria la aggiunge. */
  var SPACING = {
    // Il passo orizzontale deve stare sopra la larghezza di un riquadro
    // (118 piu' i margini), altrimenti due nomi lunghi si toccano.
    compatta: { level: 110, node: 140, tree: 155 },
    normale: { level: 155, node: 185, tree: 215 },
    larga: { level: 205, node: 250, tree: 300 }
  };

  var dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  var fontColor = dark ? "#e6edf3" : "#16202a";
  var strokeColor = dark ? "#11161b" : "#ffffff";

  var byId = {};
  data.nodes.forEach(function (node) { byId[node.id] = node; });

  var linksByNode = {};
  var neighbours = {};
  data.edges.forEach(function (edge) {
    (linksByNode[edge.a] = linksByNode[edge.a] || []).push({
      edge: edge, local: edge.aPort, other: edge.b, remote: edge.bPort,
      localMembers: edge.aMembers, remoteMembers: edge.bMembers
    });
    (linksByNode[edge.b] = linksByNode[edge.b] || []).push({
      edge: edge, local: edge.bPort, other: edge.a, remote: edge.aPort,
      localMembers: edge.bMembers, remoteMembers: edge.aMembers
    });
    if (edge.a === edge.b) { return; }
    (neighbours[edge.a] = neighbours[edge.a] || []).push(edge.b);
    (neighbours[edge.b] = neighbours[edge.b] || []).push(edge.a);
  });

  /* --- stato della vista -------------------------------------------------
     Tutto quello che l'utente cambia guardando la mappa vive qui: non
     torna nel file, ma non serve rigenerare niente per provare un altro
     disegno. */
  var hidden = {};          /* id -> true per gli apparati messi via */
  var level = {};           /* id -> livello nel disegno gerarchico */
  var openGroups = {};      /* bolle aperte a mano */
  var groups = {};          /* bolle attive adesso, per id */
  var groupIds = [];        /* quelle presenti nel DataSet */
  var shownEdges = [];      /* link reali disegnati: serve alle etichette */
  var manual = [];          /* collegamenti aggiunti a mano */
  var manualSeq = 0;
  var renamed = {};         /* id -> nome corretto a mano */
  var retyped = {};         /* id -> tipo corretto a mano */
  var levelsTouched = false;
  var groupLeaves = true;
  var hierarchical = true;
  var showPortLabels = true;
  var showIps = false;
  var spacing = "compatta";

  data.nodes.forEach(function (node) { level[node.id] = node.tier; });

  function esc(value) {
    /* Anche le virgolette, non solo i segni di maggiore e minore: quasi
       tutte queste stringhe finiscono dentro un attributo
       (data-goto="..."), e il nome lo annuncia l'apparato dall'altro capo
       del cavo.  Un nome con una virgoletta dentro chiudeva l'attributo e
       faceva comparire nella pagina un attributo che non avevamo scritto
       noi, oltre a rompere il collegamento al vicino. */
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  /* --- copiare un indirizzo --------------------------------------------- */
  /* Da qui si passa per collegarsi: si guarda la mappa, si trova lo switch
     e si vuole il suo IP nel terminale senza ribatterlo a mano, perche' un
     indirizzo ribattuto storto porta a bussare a un apparato di un'altra
     sede. */

  function oldStyleCopy(text) {
    /* La pagina si apre con un doppio clic, quindi gira su file://, dove
       navigator.clipboard su qualche browser non c'e' o rifiuta.  Questa
       strada - campo nascosto, selezione, execCommand - e' deprecata ma
       funziona anche la', ed e' l'unica rete di sicurezza che abbiamo. */
    var field = document.createElement("textarea");
    field.value = text;
    field.setAttribute("readonly", "");
    field.style.position = "fixed";
    field.style.top = "-1000px";
    document.body.appendChild(field);
    var done = false;
    try {
      field.select();
      field.setSelectionRange(0, text.length);
      done = document.execCommand("copy");
    } catch (err) {
      done = false;
    }
    document.body.removeChild(field);
    return done;
  }

  function copyText(text, then) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        navigator.clipboard.writeText(text).then(
          function () { then(true); },
          function () { then(oldStyleCopy(text)); }
        );
        return;
      } catch (err) { /* niente permesso: si ripiega sotto */ }
    }
    then(oldStyleCopy(text));
  }

  var toastBox = document.getElementById("toast");
  var toastTimer = null;

  function toast(message) {
    toastBox.textContent = message;
    toastBox.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastBox.hidden = true; }, 2000);
  }

  function copyIp(ip) {
    if (!ip) { return; }
    copyText(ip, function (done) {
      // Anche il fallimento si dice: senza, si incolla quello che c'era
      // prima negli appunti e si finisce su un altro apparato.
      toast(done ? ip + " copiato" : "non riesco a copiare " + ip +
            ": selezionalo a mano nel pannello");
    });
  }

  function ipOf(id) {
    return (byId[id] && byId[id].ip) || "";
  }

  function neighboursOf(id) {
    /* I collegamenti aggiunti a mano contano come gli altri: se si disegna
       l'uplink che CDP non vedeva, la gerarchia e i rami devono seguirlo,
       altrimenti il disegno corretto resta solo apparenza. */
    var found = (neighbours[id] || []).slice();
    manual.forEach(function (link) {
      if (link.a === id) { found.push(link.b); }
      if (link.b === id) { found.push(link.a); }
    });
    return found;
  }

  /* Nome e tipo si correggono dalla pagina: CDP e LLDP sbagliano spesso
     la classificazione, e un apparato muto arriva senza nome.  Da qui in
     poi si passa sempre da queste due, mai da node.label / node.role. */
  function labelFor(node) {
    return renamed[node.id] || node.label;
  }

  function roleFor(node) {
    return retyped[node.id] || node.role;
  }

  /* Quello che si disegna nel riquadro: il nome, e sotto l'IP se si e'
     chiesto di vederlo.  Il tooltip l'IP lo dice sempre, ma non si stampa e
     non si vede in una mappa mandata via mail. */
  function drawnLabel(node) {
    var name = labelFor(node);
    return showIps && node.ip ? name + "\\n" + node.ip : name;
  }

  function isLeaf(node) {
    return !!node && !node.polled && !CORE_ROLES[roleFor(node)] &&
      neighboursOf(node.id).length === 1;
  }

  /* L'etichetta di un nodo e' il suo hostname, per intero.  Accorciarlo
     per far stare piu' stretto il disegno non si puo': il nome e' il dato,
     e una mappa che scrive un nome diverso da quello configurato
     sull'apparato non serve a documentare niente.  Il disegno si stringe
     con la spaziatura e con le bolle, non con i nomi. */

  /* --- intestazione ------------------------------------------------------ */
  document.getElementById("meta").textContent =
    data.app + " " + data.version + " - generata il " + data.generatedAt +
    " - " + data.stats.polled + " apparati interrogati su " +
    data.stats.devices + " in mappa";

  /* Una mappa di una scansione interrotta si salva lo stesso, ma deve dire
     di essere parziale: altrimenti, mandata via mail, passa per completa. */
  if (data.interrupted) {
    var notice = document.getElementById("notice");
    notice.hidden = false;
    notice.textContent = "Scansione interrotta: la mappa contiene solo quello raccolto " +
      "prima dell'interruzione, e apparati e collegamenti possono mancare.";
  }

  var statDefs = [
    { key: "devices", label: "apparati", cls: "" },
    { key: "links", label: "collegamenti", cls: "" },
    { key: "unconfirmed", label: "da verificare", cls: "warn" },
    { key: "unreachable", label: "non raggiungibili", cls: "bad" },
    { key: "incomplete", label: "raccolta incompleta", cls: "warn" }
  ];
  document.getElementById("stats").innerHTML = statDefs.map(function (def) {
    var value = data.stats[def.key] || 0;
    var cls = value > 0 ? def.cls : "";
    return '<div class="stat ' + cls + '"><b>' + value + "</b><span>" + def.label + "</span></div>";
  }).join("");

  if (data.warnings && data.warnings.length) {
    var box = document.getElementById("warnings");
    box.hidden = false;
    box.innerHTML = "<strong>Identita' non risolte</strong><ul>" +
      data.warnings.map(function (text) { return "<li>" + esc(text) + "</li>"; }).join("") + "</ul>";
  }

  /* --- filtri per ruolo -------------------------------------------------- */
  /* Si ricostruiscono a ogni riclassificazione: se un apparato "non
     classificato" diventa uno switch, il conteggio delle pasticche deve
     seguirlo, e puo' comparire un ruolo che la scansione non aveva visto. */
  var activeRoles = {};
  var filterBox = document.getElementById("roleFilters");
  var legendBox = document.getElementById("legendRoles");

  function roleName(role) {
    return data.roleLabels[role] || role;
  }

  function currentRoles() {
    var found = [];
    data.nodes.forEach(function (node) {
      var role = roleFor(node);
      if (found.indexOf(role) === -1) { found.push(role); }
    });
    return found.sort();
  }

  function drawFilters() {
    var present = currentRoles();
    present.forEach(function (role) {
      if (activeRoles[role] === undefined) { activeRoles[role] = true; }
    });
    filterBox.innerHTML = present.map(function (role) {
      var style = ROLE_STYLE[role] || ROLE_STYLE.unknown;
      var count = data.nodes.filter(function (n) { return roleFor(n) === role; }).length;
      return '<span class="chip' + (activeRoles[role] ? "" : " off") +
        '" data-role="' + esc(role) + '">' +
        '<i style="background:' + style.color + '"></i>' +
        esc(roleName(role)) + " (" + count + ")</span>";
    }).join("");
    legendBox.innerHTML = present.map(function (role) {
      var style = ROLE_STYLE[role] || ROLE_STYLE.unknown;
      return '<span style="display:inline-flex;align-items:center;gap:4px;margin-right:10px">' +
        '<i style="width:10px;height:10px;border-radius:3px;background:' + style.color + '"></i>' +
        esc(roleName(role)) + "</span>";
    }).join("");
  }

  filterBox.addEventListener("click", function (event) {
    var chip = event.target.closest(".chip");
    if (!chip) { return; }
    var role = chip.getAttribute("data-role");
    activeRoles[role] = !activeRoles[role];
    refresh();
  });

  /* --- oggetti per il disegno ------------------------------------------- */
  function nodeObject(node) {
    var style = ROLE_STYLE[roleFor(node)] || ROLE_STYLE.unknown;
    var border = node.polled ? style.color : "#9aa4ae";
    return {
      id: node.id,
      label: drawnLabel(node),
      level: level[node.id],
      shape: style.shape,
      size: node.polled ? 18 : 13,
      borderWidth: node.polled ? 2 : 1,
      shapeProperties: { borderDashes: node.polled ? false : [4, 3] },
      color: {
        background: node.reachable ? style.color : "#8a8a8a",
        border: node.reachable ? border : "#b02a2a",
        highlight: { background: style.color, border: "#f0a30a" }
      },
      font: { color: fontColor, size: 13, strokeWidth: 3, strokeColor: strokeColor },
      title: nodeTooltip(node)
    };
  }

  function nodeTooltip(node) {
    var rows = [labelFor(node), roleName(roleFor(node))];
    if (node.platform) { rows.push(node.platform); }
    if (node.ip) { rows.push("IP " + node.ip); }
    if (node.version) { rows.push("ver. " + node.version); }
    if (!node.polled) { rows.push("non interrogato"); }
    if (!node.reachable) { rows.push("NON RAGGIUNGIBILE"); }
    return rows.join("\\n");
  }

  function groupName(group) {
    // La bolla degli avanzi non ha un ruolo solo: dirlo e' piu' onesto che
    // inventarsi un nome per un misto di telefoni e roba non classificata.
    return group.members.length + " " +
      (group.role ? (data.rolePlurals[group.role] || group.role) : "altri");
  }

  function groupObject(group) {
    var style = ROLE_STYLE[group.role] || ROLE_STYLE.unknown;
    return {
      id: group.id,
      label: groupName(group),
      level: (level[group.parent] || 0) + 1,
      shape: "box",
      borderWidth: 1,
      shapeProperties: { borderDashes: [4, 3] },
      color: {
        background: dark ? "#222c35" : "#eef2f6",
        border: style.color,
        highlight: { background: dark ? "#2b3744" : "#e2e9f0", border: "#f0a30a" }
      },
      font: { color: fontColor, size: 12, strokeWidth: 3, strokeColor: strokeColor },
      title: groupName(group) +
        " su " + labelOf(group.parent) +
        "\\nclic per l'elenco, doppio clic per aprirli"
    };
  }

  function memberText(ports) {
    if (!ports || !ports.length) { return ""; }
    if (ports.length <= 3) { return ports.join("  "); }
    return ports.slice(0, 3).join("  ") + "  +" + (ports.length - 3);
  }

  function edgeLabel(edge) {
    // Al centro dell'arco resta solo il moltiplicatore di un aggregato: i
    // nomi delle porte li disegniamo accanto al rispettivo apparato, dove
    // si capisce di chi sono.
    if (!showPortLabels) { return ""; }
    return (edge.lag || edge.count > 1) ? "\\u00d7" + edge.count : "";
  }

  function edgeObject(edge) {
    var aggregated = !!edge.lag || edge.count > 1;
    return {
      id: edge.id,
      from: edge.a,
      to: edge.b,
      label: edgeLabel(edge),
      width: aggregated ? 4 : 1.6,
      dashes: edge.oneSided ? [6, 4] : false,
      color: {
        color: edge.oneSided ? "#c79100" : (aggregated ? "#1f7ab0" : "#7d8c9a"),
        highlight: "#f0a30a"
      },
      font: { size: 10, color: fontColor, strokeWidth: 3, strokeColor: strokeColor, align: "horizontal" },
      title: edgeTooltip(edge)
    };
  }

  function groupEdge(group) {
    return {
      id: "e-" + group.id,
      from: group.parent,
      to: group.id,
      label: showPortLabels ? "\\u00d7" + group.members.length : "",
      width: 1.6,
      dashes: [2, 3],
      color: { color: "#9aa4ae", highlight: "#f0a30a" },
      font: { size: 10, color: fontColor, strokeWidth: 3, strokeColor: strokeColor, align: "horizontal" },
      title: group.members.length + " apparati raccolti in una bolla"
    };
  }

  function labelOf(id) {
    return byId[id] ? labelFor(byId[id]) : id;
  }

  function manualObject(link) {
    return {
      id: link.id,
      from: link.a,
      to: link.b,
      label: "",
      width: 2,
      dashes: [1, 4],
      color: { color: "#2f7d46", highlight: "#f0a30a" },
      font: { size: 10, color: fontColor, strokeWidth: 3, strokeColor: strokeColor, align: "horizontal" },
      title: "aggiunto a mano\\n" + labelOf(link.a) + "  <->  " + labelOf(link.b) +
        "\\ntasto destro sulla linea per toglierlo"
    };
  }

  function alreadyLinked(first, second) {
    var joined = data.edges.some(function (edge) {
      return (edge.a === first && edge.b === second) || (edge.a === second && edge.b === first);
    });
    return joined || manual.some(function (link) {
      return (link.a === first && link.b === second) || (link.a === second && link.b === first);
    });
  }

  function addManual(ids) {
    /* CDP e LLDP non vedono quello che sta dietro a un apparato muto: un
       media converter, uno switch non gestito, una fibra verso un'altra
       sede.  Qui si disegna il cavo che c'e' davvero. */
    var pair = realNodes(ids);
    if (pair.length !== 2 || pair[0] === pair[1]) { return; }
    if (alreadyLinked(pair[0], pair[1])) { return; }
    var link = { id: "man-" + (manualSeq += 1), a: pair[0], b: pair[1] };
    manual.push(link);
    refresh();
    showSelection();
  }

  function setRole(id, role) {
    if (!byId[id] || !role) { return; }
    if (role === byId[id].role) { delete retyped[id]; } else { retyped[id] = role; }
    refresh();
    showSelection();
  }

  function setName(id, value) {
    var node = byId[id];
    if (!node) { return; }
    var clean = String(value || "").trim();
    // Un campo svuotato rimette il nome annunciato, che e' sempre meglio
    // di un riquadro senza etichetta.
    if (!clean || clean === node.label) { delete renamed[id]; } else { renamed[id] = clean; }
    refresh();
    showSelection();
  }

  function startRename(id) {
    var node = byId[id];
    var head = panel.querySelector("h2");
    if (!node || !head) { return; }
    head.innerHTML = '<input id="newName" type="text" value="' + esc(labelFor(node)) +
      '"> <button data-act="rename-ok">OK</button>';
    var field = document.getElementById("newName");
    field.focus();
    field.select();
  }

  function dropManual(id) {
    manual = manual.filter(function (link) { return link.id !== id; });
    edgeSet.remove(id);
    refresh();
    showSelection();
  }

  function edgeTooltip(edge) {
    var rows = [
      labelOf(edge.a) + " " + (edge.aPort || "?") + "  <->  " +
        labelOf(edge.b) + " " + (edge.bPort || "?"),
      "protocolli: " + (edge.protocols.join(" + ") || "-"),
      edge.confirmed ? "confermato dai due lati" : "annunciato da un lato solo"
    ];
    if (edge.lag) {
      rows.push("port-channel " + edge.lag + ", " + edge.count + " porte");
      rows.push("  " + labelOf(edge.a) + ": " + edge.aMembers.join(", "));
      rows.push("  " + labelOf(edge.b) + ": " + edge.bMembers.join(", "));
    }
    if (edge.speed) { rows.push("velocita': " + edge.speed); }
    if (edge.description) { rows.push(edge.description); }
    return rows.join("\\n");
  }

  var nodeSet = new vis.DataSet(data.nodes.map(nodeObject));
  var edgeSet = new vis.DataSet(data.edges.map(edgeObject));
  var container = document.getElementById("graph");
  var network = new vis.Network(container, { nodes: nodeSet, edges: edgeSet }, buildOptions(true));

  function buildOptions(useHierarchy) {
    var gap = SPACING[spacing] || SPACING.compatta;
    return {
      layout: useHierarchy
        ? { hierarchical: { enabled: true, direction: "UD", sortMethod: "directed",
                            levelSeparation: gap.level, nodeSpacing: gap.node,
                            treeSpacing: gap.tree, shakeTowards: "roots",
                            blockShifting: true, edgeMinimization: true, parentCentralization: true } }
        : { hierarchical: { enabled: false }, improvedLayout: true },
      physics: useHierarchy
        ? { enabled: false }
        : { solver: "forceAtlas2Based",
            forceAtlas2Based: { gravitationalConstant: -60, springLength: 140, springConstant: 0.08 },
            stabilization: { iterations: 400 } },
      interaction: { hover: true, tooltipDelay: 120, multiselect: true, navigationButtons: false },
      nodes: { margin: 6, widthConstraint: { maximum: 118 } },
      edges: {
        smooth: useHierarchy
          ? { enabled: true, type: "cubicBezier", forceDirection: "vertical", roundness: 0.45 }
          : { enabled: true, type: "dynamic" },
        selectionWidth: 2
      }
    };
  }

  /* --- che cosa si vede -------------------------------------------------- */
  function matches(node, needle) {
    if (!needle) { return true; }
    var haystack = [labelFor(node), node.ip, node.platform, node.version,
                    node.serial, roleName(roleFor(node))].join(" ").toLowerCase();
    if (haystack.indexOf(needle) !== -1) { return true; }
    // Cerca anche fra le porte: "Gi1/0/49" deve trovare i due apparati.
    return (linksByNode[node.id] || []).some(function (link) {
      return (link.local + " " + link.remote).toLowerCase().indexOf(needle) !== -1;
    });
  }

  function hasOneSided(node) {
    return (linksByNode[node.id] || []).some(function (link) { return link.edge.oneSided; });
  }

  function buildGroups(visible) {
    /* Un negozio ha decine di telefoni, access point e casse appesi allo
       stesso switch: disegnarli tutti riempie la pagina di pallini e
       seppellisce la dorsale, che e' l'unica cosa che si guarda davvero.
       Li raccogliamo per (switch, ruolo) in una bolla apribile. */
    var perParent = {};
    data.nodes.forEach(function (node) {
      if (!visible[node.id] || !isLeaf(node)) { return; }
      var parent = neighboursOf(node.id)[0];
      if (!visible[parent] || isLeaf(byId[parent])) { return; }
      (perParent[parent] = perParent[parent] || []).push(node);
    });

    var found = {};
    Object.keys(perParent).forEach(function (parent) {
      var leaves = perParent[parent];
      if (leaves.length < MIN_GROUP) { return; }

      var byRole = {};
      leaves.forEach(function (node) {
        (byRole[roleFor(node)] = byRole[roleFor(node)] || []).push(node.id);
      });

      var leftovers = [];
      Object.keys(byRole).forEach(function (role) {
        var key = "grp:" + parent + "|" + role;
        if (openGroups[key]) { return; }
        if (byRole[role].length >= MIN_GROUP) {
          found[key] = { id: key, parent: parent, role: role, members: byRole[role] };
        } else {
          leftovers = leftovers.concat(byRole[role]);
        }
      });

      // Quello che avanza non merita una bolla per tipo, ma nemmeno una
      // fila di pallini sciolti sotto lo switch: una bolla sola.  Se ne
      // avanza uno solo resta in chiaro, che e' piu' utile di una bolla da
      // un elemento.
      var mixed = "grp:" + parent + "|*";
      if (leftovers.length >= 2 && !openGroups[mixed]) {
        found[mixed] = { id: mixed, parent: parent, role: "", members: leftovers };
      }
    });
    return found;
  }

  function refresh() {
    var needle = searchBox.value.trim().toLowerCase();
    var oneSidedOnly = onlyUnconfirmed.checked;

    var visible = {};
    data.nodes.forEach(function (node) {
      visible[node.id] = !hidden[node.id] && activeRoles[roleFor(node)] !== false &&
        (!oneSidedOnly || hasOneSided(node));
    });

    groups = groupLeaves ? buildGroups(visible) : {};
    var inGroup = {};
    Object.keys(groups).forEach(function (key) {
      groups[key].members.forEach(function (id) { inGroup[id] = key; });
    });

    // Si ricostruisce l'oggetto intero invece di aggiornare due campi:
    // dopo una riclassificazione cambiano forma, colore, nome e tooltip,
    // e tenerne l'elenco aggiornato a mano e' solo un modo per
    // dimenticarsene uno.
    var updates = data.nodes.map(function (node) {
      var shown = visible[node.id] && !inGroup[node.id];
      var item = nodeObject(node);
      item.hidden = !shown;
      item.opacity = needle && shown && !matches(node, needle) ? 0.25 : 1;
      return item;
    });

    // Le bolle entrano e escono dal DataSet: tenerle dentro nascoste
    // vorrebbe dire ricalcolarne comunque il livello a ogni giro.
    var wanted = Object.keys(groups);
    var stale = groupIds.filter(function (id) { return wanted.indexOf(id) === -1; });
    if (stale.length) {
      nodeSet.remove(stale);
      edgeSet.remove(stale.map(function (id) { return "e-" + id; }));
    }
    groupIds = wanted;

    // Un solo aggiornamento per i nodi, bolle comprese: ogni chiamata a
    // nodeSet.update fa ricalcolare a vis-network tutto il layout
    // gerarchico, una trentina di millisecondi che non dipendono da quanti
    // nodi si passano.  Due chiamate costano il doppio per niente.
    nodeSet.update(updates.concat(wanted.map(function (key) {
      // Un apparato cercato che sta dentro una bolla non si vede: si
      // accende la bolla che lo contiene e si spengono le altre, come si
      // fa con i nodi.  Prima la ricerca spegneva tutto e non trovava
      // niente.
      var item = groupObject(groups[key]);
      var found = !needle || groups[key].members.some(function (id) {
        return matches(byId[id], needle);
      });
      item.opacity = found ? 1 : 0.25;
      return item;
    })));

    shownEdges = [];
    var lines = data.edges.map(function (edge) {
      var show = visible[edge.a] && visible[edge.b] &&
        !inGroup[edge.a] && !inGroup[edge.b] &&
        (!oneSidedOnly || edge.oneSided);
      if (show) { shownEdges.push(edge); }
      // Anche il tooltip: contiene i nomi dei due capi, che si possono
      // correggere a mano, e restava quello di prima della rinomina.
      return { id: edge.id, hidden: !show, label: edgeLabel(edge), title: edgeTooltip(edge) };
    });
    wanted.forEach(function (key) { lines.push(groupEdge(groups[key])); });
    manual.forEach(function (link) {
      // Ricostruito intero, non solo "hidden": nel titolo ci sono i nomi
      // dei due capi, che si possono correggere a mano.
      var item = manualObject(link);
      item.hidden = !(visible[link.a] && visible[link.b] &&
        !inGroup[link.a] && !inGroup[link.b] && !oneSidedOnly);
      lines.push(item);
    });
    edgeSet.update(lines);

    drawFilters();

    var away = 0;
    data.nodes.forEach(function (node) { if (hidden[node.id]) { away += 1; } });
    showAllButton.hidden = away === 0;
    document.getElementById("hiddenCount").textContent = away;
    resetLevelsButton.hidden = !levelsTouched;

    // Un apparato selezionato che un filtro o una bolla hanno appena tolto
    // dal disegno non resta nel pannello: i suoi pulsanti agirebbero su
    // qualcosa che non si vede.
    var selected = network.getSelectedNodes();
    var still = selected.filter(function (id) {
      var item = nodeSet.get(id);
      return item && !item.hidden;
    });
    if (still.length !== selected.length) {
      network.selectNodes(still);
      showSelection();
    }
  }

  /* --- etichette delle porte accanto al proprio apparato ---------------- */
  /* vis-network disegna una sola etichetta per arco, al centro: con gli
     apparati incolonnati "Gi0/2 - Gi49" non dice quale porta sia di chi.
     Le disegniamo a mano, una per estremo, vicino al nodo che la possiede. */

  function pointOnEdge(edge, fraction, positions) {
    var internal = network.body.edges[edge.id];
    if (internal && internal.edgeType && typeof internal.edgeType.getPoint === "function") {
      try {
        var point = internal.edgeType.getPoint(fraction);
        if (point && isFinite(point.x) && isFinite(point.y)) { return point; }
      } catch (err) { /* archi curvi non ancora pronti: si ripiega sotto */ }
    }
    var from = positions[edge.a];
    var to = positions[edge.b];
    if (!from || !to) { return null; }
    return {
      x: from.x + (to.x - from.x) * fraction,
      y: from.y + (to.y - from.y) * fraction
    };
  }

  function drawPortLabel(ctx, point, text, extra) {
    if (!point || !text) { return; }
    ctx.strokeText(text, point.x, point.y);
    ctx.fillText(text, point.x, point.y);
    if (!extra) { return; }
    // Le porte fisiche di un aggregato: seconda riga, piu' piccola, perche'
    // "Po1" da solo non dice quali cavi lo compongono.
    ctx.save();
    ctx.font = "9px 'Segoe UI', system-ui, sans-serif";
    ctx.globalAlpha = 0.8;
    ctx.strokeText(extra, point.x, point.y + 11);
    ctx.fillText(extra, point.x, point.y + 11);
    ctx.restore();
  }

  /* Rettangoli gia' occupati nel disegno corrente.  Due archi che partono
     dallo stesso switch sono quasi paralleli per un bel pezzo: senza
     tenerne il conto, "Gi1/0/46" e "Gi1/0/49" finiscono stampati uno
     sull'altro e non si legge nessuno dei due. */
  var taken = [];

  function hits(first, second) {
    return first.x0 < second.x1 && first.x1 > second.x0 &&
           first.y0 < second.y1 && first.y1 > second.y0;
  }

  function nodeBox(nodeId) {
    var node = network.body.nodes[nodeId];
    var box = node && node.shape && node.shape.boundingBox;
    if (!box) { return null; }
    return { x0: box.left, x1: box.right, y0: box.top, y1: box.bottom };
  }

  function occupied(spot) {
    // Contro tutti i riquadri, non solo quello di partenza: un arco lungo
    // passa sopra apparati che non c'entrano niente, e la sua etichetta
    // finiva stampata sul nome di uno di quelli.
    return taken.some(function (other) { return hits(spot, other); });
  }

  function placePortLabel(ctx, edge, positions, ux, uy, atEnd, text, extra) {
    if (!text) { return; }

    var halfWidth = ctx.measureText(text).width / 2 + 4;
    // Di lato rispetto al filo, cosi' la linea non passa in mezzo alle
    // lettere; con la seconda riga ci si sposta di piu', per tenere il
    // blocco intero da una parte sola.
    var nx = -uy;
    var ny = ux;
    if (ny > 0) { nx = -nx; ny = -ny; }
    var push = 9 + (extra ? 11 : 0) * Math.abs(ny);

    /* Non si calcola una frazione dell'arco: il parametro di una curva di
       Bezier non e' proporzionale alla distanza percorsa, e con
       forceDirection verticale il primo 10% del parametro si sposta di
       pochi pixel, lasciando l'etichetta dentro al riquadro.  Si cammina
       lungo l'arco e ci si ferma al primo punto libero. */
    for (var step = 4; step <= 46; step += 2) {
      var found = pointOnEdge(edge, atEnd ? 1 - step / 100 : step / 100, positions);
      if (!found) { return; }
      var point = { x: found.x + nx * push, y: found.y + ny * push };
      var spot = {
        x0: point.x - halfWidth, x1: point.x + halfWidth,
        y0: point.y - 7, y1: point.y + (extra ? 18 : 7)
      };
      if (occupied(spot)) { continue; }
      taken.push(spot);
      drawPortLabel(ctx, point, text, extra);
      return;
    }
    // Nessuno spazio libero da qui a meta' arco: meglio un'etichetta in
    // meno che un grumo di lettere sovrapposte.
  }

  network.on("afterDrawing", function (ctx) {
    // Da lontano si sovrapporrebbero: meglio niente che un grumo illeggibile.
    if (!showPortLabels || network.getScale() < 0.45) { return; }

    var positions = network.getPositions();
    // I riquadri degli apparati sono il primo ingombro da schivare: si
    // mettono fra gli spazi occupati, e il resto viene da se'.
    taken.length = 0;
    network.body.nodeIndices.forEach(function (nodeId) {
      var box = nodeBox(nodeId);
      if (box) { taken.push(box); }
    });
    ctx.save();
    ctx.font = "10px 'Segoe UI', system-ui, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.lineWidth = 3;
    ctx.lineJoin = "round";
    ctx.strokeStyle = strokeColor;
    ctx.fillStyle = fontColor;

    shownEdges.forEach(function (edge) {
      if (edge.a === edge.b) { return; }
      var from = positions[edge.a];
      var to = positions[edge.b];
      if (!from || !to) { return; }

      var span = Math.sqrt(Math.pow(to.x - from.x, 2) + Math.pow(to.y - from.y, 2)) || 1;
      var ux = (to.x - from.x) / span;
      var uy = (to.y - from.y) / span;

      placePortLabel(ctx, edge, positions, ux, uy, false,
                     edge.aPort, memberText(edge.aMembers));
      placePortLabel(ctx, edge, positions, -ux, -uy, true,
                     edge.bPort, memberText(edge.bMembers));
    });
    ctx.restore();
  });

  /* --- gerarchia a mano -------------------------------------------------- */
  function realNodes(ids) {
    return (ids || []).filter(function (id) { return !!byId[id]; });
  }

  function applyLevels() {
    // I livelli valgono solo nel layout gerarchico, ma vale la pena
    // tenerli comunque: tornando al layout gerarchico si ritrova il
    // disegno che si era sistemato.
    levelsTouched = true;
    refresh();
    if (hierarchical) { network.setOptions(buildOptions(true)); }
    // Il numero nel pannello deve seguire: altrimenti dopo "stesso livello"
    // resta il trattino che diceva "livelli diversi".
    showSelection();
  }

  function shiftLevel(ids, delta) {
    var targets = realNodes(ids);
    if (!targets.length) { return; }
    var blocked = targets.some(function (id) {
      var next = level[id] + delta;
      return next < 0 || next > MAX_LEVEL;
    });
    if (blocked) { return; }
    targets.forEach(function (id) { level[id] += delta; });
    applyLevels();
  }

  function alignLevels(ids) {
    var targets = realNodes(ids);
    if (targets.length < 2) { return; }
    // Il piu' alto in mappa vince: di solito si seleziona l'apparato che
    // sta dove serve piu' quello da tirargli accanto.
    var top = Math.min.apply(null, targets.map(function (id) { return level[id]; }));
    targets.forEach(function (id) { level[id] = top; });
    applyLevels();
  }

  function rootFrom(start) {
    /* Rifa' tutta la gerarchia contando gli hop da questo apparato.  Il
       livello calcolato in fase di scansione parte dal root bridge dello
       spanning tree, che non e' sempre il punto di vista giusto: in una
       sede con due firewall in cima si vuole vedere la rete da li'. */
    if (!byId[start]) { return; }
    var depth = {};
    depth[start] = 0;
    var queue = [start];
    while (queue.length) {
      var current = queue.shift();
      neighboursOf(current).forEach(function (other) {
        if (depth[other] === undefined) {
          depth[other] = depth[current] + 1;
          queue.push(other);
        }
      });
    }
    var deepest = 0;
    Object.keys(depth).forEach(function (id) { deepest = Math.max(deepest, depth[id]); });
    data.nodes.forEach(function (node) {
      // Chi non si raggiunge dal nuovo punto di vista va in fondo: non ha
      // una distanza, ma deve stare da qualche parte.
      var value = depth[node.id];
      level[node.id] = Math.min(MAX_LEVEL, value === undefined ? deepest + 1 : value);
    });
    applyLevels();
  }

  function resetLevels() {
    data.nodes.forEach(function (node) { level[node.id] = node.tier; });
    levelsTouched = false;
    refresh();
    if (hierarchical) { network.setOptions(buildOptions(true)); }
    showSelection();
  }

  /* --- nascondere e rimettere ------------------------------------------- */
  function hideIds(ids) {
    (ids || []).forEach(function (id) {
      if (byId[id]) { hidden[id] = true; }
    });
    afterHiding();
  }

  function hideBranch(ids) {
    /* "Nascondi anche quello che ci sta appeso": via l'apparato e tutto
       quello che restava attaccato alla rete solo attraverso di lui.  Su
       uno switch di piano vuol dire togliere in un colpo telefoni, access
       point e casse, senza cercarli a uno a uno. */
    var drop = {};
    realNodes(ids).forEach(function (id) { drop[id] = true; });
    if (!Object.keys(drop).length) { return; }

    var roots = data.nodes.filter(function (node) {
      return !drop[node.id] && !hidden[node.id] && node.polled;
    }).map(function (node) { return node.id; });
    if (!roots.length) {
      // Nessun apparato interrogato rimasto: il ramo non si sa da dove
      // guardarlo, quindi ci si limita a quello che e' stato scelto.
      hideIds(ids);
      return;
    }

    var seen = {};
    roots.forEach(function (id) { seen[id] = true; });
    var queue = roots.slice();
    while (queue.length) {
      var current = queue.shift();
      // Si passa anche attraverso gli apparati gia' nascosti, che restano
      // nascosti: fermarsi li' faceva sparire, insieme al ramo chiesto,
      // anche quello che pendeva da uno switch messo via prima.
      neighboursOf(current).forEach(function (other) {
        if (seen[other] || drop[other]) { return; }
        seen[other] = true;
        queue.push(other);
      });
    }
    data.nodes.forEach(function (node) {
      if (!seen[node.id]) { hidden[node.id] = true; }
    });
    afterHiding();
  }

  function isolate(ids) {
    var keep = {};
    realNodes(ids).forEach(function (id) {
      keep[id] = true;
      neighboursOf(id).forEach(function (other) { keep[other] = true; });
    });
    if (!Object.keys(keep).length) { return; }
    data.nodes.forEach(function (node) { hidden[node.id] = !keep[node.id]; });
    refresh();
    showSelection();
  }

  function afterHiding() {
    network.unselectAll();
    refresh();
    showSelection();
  }

  function showAll() {
    hidden = {};
    openGroups = {};
    refresh();
    showSelection();
  }

  /* --- azioni, comuni al pannello e al menu ----------------------------- */
  function act(name, argument) {
    var ids = network.getSelectedNodes();
    var groupId = (ids.length === 1 && groups[ids[0]]) ? ids[0] : null;
    switch (name) {
      case "copy-ip": copyIp(argument || ipOf(ids[0])); break;
      case "up": shiftLevel(ids, -1); break;
      case "down": shiftLevel(ids, 1); break;
      case "align": alignLevels(ids); break;
      case "root": if (ids.length) { rootFrom(ids[0]); } break;
      case "hide": hideIds(groupId ? groups[groupId].members : ids); break;
      case "branch": hideBranch(ids); break;
      case "isolate": isolate(ids); break;
      case "expand":
        if (groupId) { openGroups[groupId] = true; network.unselectAll(); refresh(); showSelection(); }
        break;
      case "link": addManual(ids); break;
      case "unlink": dropManual(argument); break;
      case "rename": if (ids.length === 1) { startRename(ids[0]); } break;
      case "rename-ok":
        if (ids.length === 1) {
          var field = document.getElementById("newName");
          setName(ids[0], field ? field.value : "");
        }
        break;
      case "revert":
        if (ids.length === 1) {
          delete renamed[ids[0]];
          delete retyped[ids[0]];
          refresh();
          showSelection();
        }
        break;
      case "levels": resetLevels(); break;
      case "all": showAll(); break;
    }
  }

  /* --- menu col tasto destro -------------------------------------------- */
  var menu = document.getElementById("menu");

  function closeMenu() { menu.hidden = true; }

  function openMenu(x, y) {
    var ids = network.getSelectedNodes();
    if (!ids.length) { closeMenu(); return; }
    var groupId = (ids.length === 1 && groups[ids[0]]) ? ids[0] : null;
    var many = ids.length > 1;
    var head = groupId
      ? nodeSet.get(groupId).label
      : (many ? ids.length + " apparati selezionati" : labelOf(ids[0]));

    var items = [];
    if (groupId) {
      items.push(["expand", "Apri la bolla"]);
      items.push(["hide", "Nascondi tutto il gruppo"]);
    } else {
      // Per primo l'indirizzo: e' la voce che si cerca quando si guarda la
      // mappa per collegarsi a un apparato.
      if (!many && ipOf(ids[0])) {
        items.push(["copy-ip", "Copia l'IP " + ipOf(ids[0]), ipOf(ids[0])]);
        items.push(null);
      }
      items.push(["up", "Alza di un livello"]);
      items.push(["down", "Abbassa di un livello"]);
      if (many) { items.push(["align", "Metti tutti sullo stesso livello"]); }
      if (!many) { items.push(["root", "Rifai la gerarchia da qui"]); }
      if (ids.length === 2 && realNodes(ids).length === 2 && !alreadyLinked(ids[0], ids[1])) {
        items.push(null);
        items.push(["link", "Collega questi due"]);
      }
      items.push(null);
      items.push(["hide", many ? "Nascondi i " + ids.length + " apparati" : "Nascondi"]);
      items.push(["branch", "Nascondi anche quello che ci sta appeso"]);
      items.push(["isolate", "Mostra solo questo e i vicini"]);
    }
    items.push(null);
    items.push(["all", "Rimetti tutto in mappa"]);
    if (levelsTouched) { items.push(["levels", "Torna ai livelli originali"]); }

    menu.innerHTML = '<div class="head">' + esc(head) + "</div>" +
      items.map(function (item) {
        if (!item) { return "<hr>"; }
        var argument = item.length > 2 ? ' data-arg="' + esc(item[2]) + '"' : "";
        return '<button data-act="' + item[0] + '"' + argument + ">" +
          esc(item[1]) + "</button>";
      }).join("");

    showMenuAt(x, y);
  }

  function showMenuAt(x, y) {
    menu.hidden = false;
    // Posizione corretta solo dopo che e' visibile: prima non ha dimensioni.
    menu.style.left = Math.max(4, Math.min(x, window.innerWidth - menu.offsetWidth - 6)) + "px";
    menu.style.top = Math.max(4, Math.min(y, window.innerHeight - menu.offsetHeight - 6)) + "px";
  }

  function openLinkMenu(x, y, linkId) {
    menu.innerHTML = '<div class="head">collegamento aggiunto a mano</div>' +
      '<button data-act="unlink" data-arg="' + esc(linkId) + '">Togli il collegamento</button>';
    showMenuAt(x, y);
  }

  menu.addEventListener("click", function (event) {
    var button = event.target.closest("[data-act]");
    if (!button) { return; }
    closeMenu();
    act(button.getAttribute("data-act"), button.getAttribute("data-arg"));
  });

  document.addEventListener("mousedown", function (event) {
    if (!menu.hidden && !menu.contains(event.target)) { closeMenu(); }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") { closeMenu(); return; }
    // Anche la tendina del tipo: dopo averla usata il fuoco resta li', e
    // un Backspace nascondeva l'apparato invece di non fare niente.
    if (/^(INPUT|SELECT|TEXTAREA)$/.test(event.target.tagName)) { return; }
    if (event.key === "Delete" || event.key === "Backspace") {
      var ids = network.getSelectedNodes();
      if (ids.length) { event.preventDefault(); act("hide"); }
    }
  });

  network.on("oncontext", function (params) {
    params.event.preventDefault();
    closeMenu();
    var id = network.getNodeAt(params.pointer.DOM);
    if (!id) {
      // Niente nodo sotto il puntatore: puo' essere una linea aggiunta a
      // mano, l'unica che si puo' anche togliere.
      var edgeId = network.getEdgeAt(params.pointer.DOM);
      if (manual.some(function (link) { return link.id === edgeId; })) {
        openLinkMenu(params.event.clientX, params.event.clientY, edgeId);
      }
      return;
    }
    if (network.getSelectedNodes().indexOf(id) === -1) {
      network.selectNodes([id]);
      showSelection();
    }
    openMenu(params.event.clientX, params.event.clientY);
  });

  /* --- pannello dei dettagli -------------------------------------------- */
  var panel = document.getElementById("panel");
  var searchBox = document.getElementById("search");
  var onlyUnconfirmed = document.getElementById("onlyUnconfirmed");
  var showAllButton = document.getElementById("showAll");
  var resetLevelsButton = document.getElementById("resetLevels");

  function row(term, value) {
    if (!value) { return ""; }
    return "<dt>" + esc(term) + "</dt><dd>" + esc(value) + "</dd>";
  }

  function ipRow(node) {
    /* L'indirizzo si copia da qui, oltre che dal menu col tasto destro: e'
       il campo che si va a cercare quando si vuole aprire una sessione, e
       un clic prende solo l'indirizzo, mentre una selezione a mano si
       porta dietro gli spazi. */
    if (!node.ip) { return ""; }
    return '<dt>IP</dt><dd><a href="#" class="copy" data-act="copy-ip" data-arg="' +
      esc(node.ip) + '" title="clicca per copiare l\\'indirizzo">' +
      esc(node.ip) + "</a></dd>";
  }

  function membersCell(ports) {
    if (!ports || !ports.length) { return ""; }
    return '<br><span class="members">' + esc(ports.join(" ")) + "</span>";
  }

  function stepper(ids) {
    var levels = realNodes(ids).map(function (id) { return level[id]; });
    var same = levels.every(function (value) { return value === levels[0]; });
    return '<span class="stepper">livello' +
      '<button data-act="up" title="alza di un livello">&#9650;</button>' +
      "<b>" + (same ? levels[0] : "-") + "</b>" +
      '<button data-act="down" title="abbassa di un livello">&#9660;</button></span>';
  }

  function linkTable(ids) {
    var rows = [];
    ids.forEach(function (id) {
      (linksByNode[id] || []).forEach(function (link) {
        rows.push({ owner: id, link: link });
      });
    });
    rows.sort(function (left, right) {
      return left.link.local.localeCompare(right.link.local, undefined, { numeric: true });
    });

    var added = [];
    manual.forEach(function (link) {
      ids.forEach(function (id) {
        var other = link.a === id ? link.b : (link.b === id ? link.a : "");
        if (other) { added.push({ link: link, other: other }); }
      });
    });
    if (!rows.length && !added.length) {
      return '<p class="empty">Nessun vicino annunciato.</p>';
    }

    var html = "<table><tr><th>porta</th><th>verso</th><th>porta remota</th><th>proto</th></tr>";
    rows.forEach(function (item) {
      var link = item.link;
      html += '<tr class="' + (link.edge.oneSided ? "unconfirmed" : "") + '">' +
        "<td>" + esc(link.local || "?") + membersCell(link.localMembers) + "</td>" +
        '<td><a href="#" data-goto="' + esc(link.other) + '">' +
        esc(labelOf(link.other)) + "</a></td>" +
        "<td>" + esc(link.remote || "?") + membersCell(link.remoteMembers) + "</td>" +
        "<td>" + esc(link.edge.protocols.join("+")) + "</td></tr>";
    });
    added.forEach(function (item) {
      html += "<tr><td>-</td>" +
        '<td><a href="#" data-goto="' + esc(item.other) + '">' +
        esc(labelOf(item.other)) + "</a></td><td>-</td>" +
        '<td>a mano &middot; <a href="#" data-drop="' + esc(item.link.id) + '">togli</a></td></tr>';
    });
    return html + "</table>";
  }

  function groupTable(group) {
    /* Dentro una bolla il vicino e' sempre lo stesso switch: ripeterlo a
       ogni riga non dice niente.  Quello che si cerca qui e' l'opposto,
       cioe' quale apparato sta su quale porta. */
    var rows = group.members.map(function (id) {
      var link = (linksByNode[id] || [])[0];
      return { node: byId[id], port: link ? link.remote : "" };
    });
    rows.sort(function (left, right) {
      return String(left.port).localeCompare(String(right.port), undefined, { numeric: true });
    });

    var html = "<table><tr><th>porta</th><th>apparato</th><th>modello</th></tr>";
    rows.forEach(function (item) {
      html += "<tr><td>" + esc(item.port || "?") + "</td>" +
        '<td><a href="#" data-goto="' + esc(item.node.id) + '">' +
        esc(labelFor(item.node)) + "</a></td>" +
        "<td>" + esc(item.node.platform || roleName(roleFor(item.node))) + "</td></tr>";
    });
    return html + "</table>";
  }

  function showNothing() {
    panel.innerHTML = '<p class="empty">Clicca un apparato per vederne i dettagli.</p>' +
      '<p class="hint">Tasto destro su un apparato per copiarne l\\'IP, nasconderlo ' +
      'o spostarlo di livello. ' +
      '<kbd>Ctrl</kbd> + clic per selezionarne due: si possono mettere sullo stesso ' +
      'livello o collegare fra loro. <kbd>Canc</kbd> nasconde la selezione.</p>';
  }

  function showGroup(id) {
    var group = groups[id];
    if (!group) { showNothing(); return; }
    panel.innerHTML = "<h2>" + esc(groupName(group)) + "</h2>" +
      '<p class="role">appesi a <a href="#" data-goto="' + esc(group.parent) + '">' +
      esc(labelOf(group.parent)) + "</a></p>" +
      '<div class="actions">' +
      '<button data-act="expand">Apri la bolla</button>' +
      '<button data-act="hide">Nascondi il gruppo</button></div>' +
      "<h3>Contenuto</h3>" + groupTable(group);
  }

  function showMany(ids) {
    var names = realNodes(ids).map(function (id) { return labelFor(byId[id]); });
    panel.innerHTML = "<h2>" + names.length + " apparati</h2>" +
      '<p class="role">' + esc(names.join(", ")) + "</p>" +
      '<div class="actions">' + stepper(ids) +
      '<button data-act="align">Stesso livello</button>' +
      (ids.length === 2 && !alreadyLinked(ids[0], ids[1])
        ? '<button data-act="link">Collega</button>' : "") +
      '<button data-act="hide">Nascondi</button>' +
      '<button data-act="branch">Nascondi il ramo</button>' +
      '<button data-act="isolate">Isola</button></div>';
  }

  function typePicker(node) {
    /* I tipi proposti sono quelli che servono a documentare una rete.  Se
       l'apparato ne ha gia' uno fuori elenco (un router, un controller
       wireless) si aggiunge in coda, altrimenti aprire la tendina gli
       farebbe perdere la classificazione giusta. */
    var role = roleFor(node);
    var choices = data.roleChoices.slice();
    if (choices.indexOf(role) === -1) { choices.push(role); }
    return '<select data-role-for="' + esc(node.id) + '">' +
      choices.map(function (item) {
        return '<option value="' + esc(item) + '"' +
          (item === role ? " selected" : "") + ">" + esc(roleName(item)) + "</option>";
      }).join("") + "</select>";
  }

  function showNode(id) {
    var node = byId[id];
    if (!node) { showNothing(); return; }

    panel.innerHTML = "<h2>" + esc(labelFor(node)) + "</h2>" +
      '<p class="role">' + typePicker(node) +
      '<button data-act="rename">Rinomina</button>' +
      (renamed[id] || retyped[id]
        ? ' <a href="#" data-act="revert">ripristina</a>' : "") +
      (node.polled ? " - interrogato" : " - dedotto dai vicini") + "</p>" +
      '<div class="actions">' + stepper([id]) +
      '<button data-act="root">Radice</button>' +
      '<button data-act="hide">Nascondi</button>' +
      '<button data-act="branch">Nascondi il ramo</button>' +
      '<button data-act="isolate">Isola</button></div>' +
      "<dl>" +
      row("Modello", node.platform) +
      ipRow(node) +
      row("Software", node.os) +
      row("Versione", node.version) +
      row("Seriale", node.serial) +
      row("Collegamenti", node.degree) +
      "</dl>" +
      node.notes.map(function (note) { return '<p class="note">' + esc(note) + "</p>"; }).join("") +
      (node.error ? '<p class="error">' + esc(node.error) + "</p>" : "") +
      "<h3>Collegamenti</h3>" + linkTable([id]);
  }

  function showSelection() {
    var ids = network.getSelectedNodes();
    if (!ids.length) { showNothing(); return; }
    if (ids.length === 1 && groups[ids[0]]) { showGroup(ids[0]); return; }
    var real = realNodes(ids);
    if (!real.length) { showNothing(); return; }
    if (real.length === 1) { showNode(real[0]); return; }
    showMany(real);
  }

  panel.addEventListener("click", function (event) {
    var drop = event.target.closest("[data-drop]");
    if (drop) {
      event.preventDefault();
      dropManual(drop.getAttribute("data-drop"));
      return;
    }
    var jump = event.target.closest("[data-goto]");
    if (jump) {
      event.preventDefault();
      var id = jump.getAttribute("data-goto");
      // Un vicino raccolto in una bolla non e' sul disegno: si apre prima.
      Object.keys(groups).forEach(function (key) {
        if (groups[key].members.indexOf(id) !== -1) { openGroups[key] = true; }
      });
      if (hidden[id]) { delete hidden[id]; }
      // Anche i filtri: un vicino di un tipo spento, o senza link da
      // verificare con quella spunta accesa, restava fuori dal disegno, e
      // il pannello descriveva un apparato che non si vedeva.
      var wanted = byId[id];
      if (wanted && activeRoles[roleFor(wanted)] === false) {
        activeRoles[roleFor(wanted)] = true;
      }
      if (wanted && onlyUnconfirmed.checked && !hasOneSided(wanted)) {
        onlyUnconfirmed.checked = false;
      }
      refresh();
      if (nodeSet.get(id)) {
        network.selectNodes([id]);
        network.focus(id, { scale: 1.1, animation: { duration: 400 } });
      }
      showSelection();
      return;
    }
    var button = event.target.closest("[data-act]");
    if (button) {
      if (button.tagName === "A") { event.preventDefault(); }
      act(button.getAttribute("data-act"), button.getAttribute("data-arg"));
    }
  });

  panel.addEventListener("change", function (event) {
    var picker = event.target.closest("[data-role-for]");
    if (picker) { setRole(picker.getAttribute("data-role-for"), picker.value); }
  });

  panel.addEventListener("keydown", function (event) {
    if (event.target.id !== "newName") { return; }
    if (event.key === "Enter") { event.preventDefault(); act("rename-ok"); }
    if (event.key === "Escape") { event.preventDefault(); showSelection(); }
  });

  network.on("click", function (params) {
    closeMenu();
    if (params.nodes.length) {
      showSelection();
      return;
    }
    if (params.edges.length) {
      var id = params.edges[0];
      // L'arco di una bolla porta alla bolla, gli altri a chi li possiede.
      var group = typeof id === "string" ? groups[String(id).slice(2)] : null;
      if (group) { network.selectNodes([group.id]); showSelection(); return; }
      var hand = manual.filter(function (link) { return link.id === id; })[0];
      if (hand) { network.selectNodes([hand.a]); showSelection(); return; }
      var edge = typeof id === "number" ? data.edges[id] : null;
      if (edge) { network.selectNodes([edge.a]); showSelection(); return; }
    }
    showNothing();
  });

  network.on("doubleClick", function (params) {
    if (params.nodes.length === 1 && groups[params.nodes[0]]) {
      openGroups[params.nodes[0]] = true;
      network.unselectAll();
      refresh();
      showSelection();
    }
  });

  /* --- barra degli strumenti -------------------------------------------- */
  var searchTimer = null;
  searchBox.addEventListener("input", function () {
    // Ogni refresh fa ricalcolare a vis-network l'intero layout: battere
    // sei lettere non deve costare sei ricalcoli da trenta millisecondi.
    clearTimeout(searchTimer);
    searchTimer = setTimeout(refresh, 150);
  });
  onlyUnconfirmed.addEventListener("change", refresh);

  document.getElementById("groupLeaves").addEventListener("change", function (event) {
    groupLeaves = event.target.checked;
    network.unselectAll();
    refresh();
    showSelection();
  });

  document.getElementById("portLabels").addEventListener("change", function (event) {
    showPortLabels = event.target.checked;
    refresh();
    network.redraw();
  });

  document.getElementById("showIps").addEventListener("change", function (event) {
    showIps = event.target.checked;
    refresh();
  });

  document.getElementById("hierarchy").addEventListener("change", function (event) {
    hierarchical = event.target.checked;
    network.setOptions(buildOptions(hierarchical));
  });

  document.getElementById("spacing").addEventListener("change", function (event) {
    spacing = event.target.value;
    network.setOptions(buildOptions(hierarchical));
    network.fit({ animation: { duration: 300 } });
  });

  document.getElementById("fit").addEventListener("click", function () {
    network.fit({ animation: { duration: 400 } });
  });

  document.getElementById("png").addEventListener("click", function () {
    var canvas = network.canvas && network.canvas.frame && network.canvas.frame.canvas;
    if (!canvas) { return; }
    // Il canvas e' trasparente e il testo ha i colori del tema del browser:
    // col tema scuro i nomi chiari, incollati in un documento bianco, non
    // si leggevano.  Sotto ci va lo sfondo della pagina.
    var copy = document.createElement("canvas");
    copy.width = canvas.width;
    copy.height = canvas.height;
    var paint = copy.getContext("2d");
    paint.fillStyle = getComputedStyle(document.body).backgroundColor || "#ffffff";
    paint.fillRect(0, 0, copy.width, copy.height);
    paint.drawImage(canvas, 0, 0);
    var link = document.createElement("a");
    link.download = "mappa-di-rete.png";
    link.href = copy.toDataURL("image/png");
    link.click();
  });

  showAllButton.addEventListener("click", showAll);
  resetLevelsButton.addEventListener("click", resetLevels);

  /* --- avvio ------------------------------------------------------------- */
  if (!data.stats.unconfirmed) {
    // Spuntarlo svuoterebbe la mappa senza spiegare perche'.
    onlyUnconfirmed.disabled = true;
    onlyUnconfirmed.parentNode.title =
      "Nessun link da verificare: fra gli apparati interrogati i due lati si confermano tutti";
  }
  refresh();
  showNothing();
  // Nel layout gerarchico la fisica e' spenta, quindi
  // "stabilizationIterationsDone" non arriva mai: l'inquadratura iniziale
  // va fatta al primo disegno.  Fuori dal gestore, o si rientra nel
  // disegno da cui siamo stati chiamati.
  network.once("afterDrawing", function () {
    setTimeout(function () { network.fit(); }, 0);
  });
  network.on("stabilizationIterationsDone", function () { network.fit(); });
})();
</script>
</body>
</html>
"""
