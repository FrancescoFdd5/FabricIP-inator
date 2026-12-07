"""Costruzione del grafo a partire dai dati raccolti.

Qui si risolvono i tre problemi che fanno la differenza fra una mappa giusta
e una mappa sbagliata.

**1. Identita'.**  Lo stesso switch si presenta con nomi diversi a seconda di
chi lo guarda: il suo `show version` dice `SW-ACC-01`, il CDP del vicino dice
`SW-ACC-01.corp.local`, l'LLDP di un altro dice solo il MAC del chassis, e il
management IP e' `10.1.1.2`.  Si raccolgono tutti gli alias (nome, IP, MAC,
seriale), ognuno con il proprio prefisso per non confondere un nome con un
indirizzo, e si fondono con una union-find: ogni componente connessa e' un
apparato fisico.

Il modo tipico in cui questo approccio fallisce e' la fusione a valanga: un
alias spurio (un IP `0.0.0.0`, dieci switch tutti chiamati `Switch`) unisce
mezza rete in un unico nodo.  Per questo gli alias inutili sono in lista
nera, i nomi generici diventano nodi anonimi distinti, e una fusione che
unirebbe due apparati con seriali diversi viene rifiutata e segnalata.

**2. Duplicazione dei link.**  Un cavo fra A e B viene annunciato fino a
quattro volte (CDP e LLDP, da entrambi i lati).  La chiave canonica e' la
coppia ordinata (nodo, porta): cosi' le quattro osservazioni collassano in un
arco solo, che pero' si ricorda da quali lati e' stato visto.  Un link visto
da un lato solo viene disegnato tratteggiato, perche' spesso significa che il
vicino non e' stato interrogato.

**3. Livelli.**  Senza gerarchia il disegno e' un gomitolo.  I core si
riconoscono da root bridge STP, modello hardware e numero di collegamenti;
gli altri nodi prendono il livello dalla distanza in hop dal core.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

from netmap import interfaces, platforms, roles
from netmap.model import Edge, Neighbor, Node, PolledDevice, Topology

# Nomi che non identificano nulla: sono i default di fabbrica o i segnaposto.
GENERIC_NAMES = {"switch", "router", "ap", "host", "cisco", "unknown", "unnamed", "n/a", "none"}

NOTE_NOT_POLLED = "non interrogato: dati dedotti dagli annunci dei vicini"
NOTE_UNREACHABLE = "non raggiungibile: in mappa solo per quello che annunciano i vicini"

_BAD_IPS = ("0.", "127.", "169.254.")
_BAD_MACS = {"000000000000", "ffffffffffff"}
_BAD_SERIALS = {"", "unknown", "n/a", "none", "unspecified"}


def _norm_name(value: str) -> str:
    """Nome confrontabile: minuscolo e senza dominio."""
    raw = (value or "").strip().strip(".")
    if not raw:
        return ""
    # Un FQDN va ridotto al primo label, ma un nome che e' solo un indirizzo
    # IP va lasciato intero.  Lo stesso per un MAC nella forma Cisco
    # (88ae.dd00.1010): tagliato al primo punto diventava "88ae", e tutti
    # gli apparati annunciati col solo MAC dello stesso produttore si
    # fondevano in un nodo solo.
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw):
        return raw
    if interfaces.normalize_mac(raw):
        return raw.lower()
    return raw.split(".")[0].lower()


def _alias_name(value: str) -> str:
    name = _norm_name(value)
    return f"name:{name}" if name and name not in GENERIC_NAMES else ""


def _alias_ip(value: str) -> str:
    ip = (value or "").strip()
    if not ip or ip.startswith(_BAD_IPS):
        return ""
    return f"ip:{ip}"


def _alias_mac(value: str) -> str:
    # Solo quello che ha davvero la forma di un MAC: togliere i caratteri
    # non esadecimali da qualunque stringa faceva di "192.168.100.100" il
    # MAC 192168100100, buono per fondersi con l'apparato sbagliato.
    mac = interfaces.normalize_mac(value)
    if not mac or mac in _BAD_MACS:
        return ""
    return f"mac:{mac}"


def _normalize_serial(value: str) -> str:
    serial = (value or "").strip().upper()
    if serial.lower() in _BAD_SERIALS or len(serial) < 5:
        return ""
    return serial


def _alias_serial(value: str) -> str:
    serial = _normalize_serial(value)
    return f"serial:{serial}" if serial else ""


class IdentityResolver:
    """Union-find sugli alias, con guardia contro le fusioni sbagliate."""

    def __init__(self) -> None:
        self._parent: dict[str, str] = {}
        self._size: dict[str, int] = {}
        self._serials: dict[str, set[str]] = {}
        self.conflicts: list[str] = []

    def add(self, alias: str) -> str:
        if alias not in self._parent:
            self._parent[alias] = alias
            self._size[alias] = 1
            self._serials[alias] = set()
        return alias

    def find(self, alias: str) -> str:
        self.add(alias)
        root = alias
        while self._parent[root] != root:
            root = self._parent[root]
        # Compressione del percorso.
        while self._parent[alias] != root:
            self._parent[alias], alias = root, self._parent[alias]
        return root

    def claim_serial(self, alias: str, serial: str) -> None:
        """Lega un seriale alla componente: e' l'identita' piu' forte che c'e'."""
        clean = _normalize_serial(serial)
        if clean:
            self._serials[self.find(alias)].add(clean)

    def serials_of(self, alias: str) -> set[str]:
        """Seriali noti dell'apparato a cui questo alias appartiene."""
        return set(self._serials[self.find(alias)])

    def union(self, left: str, right: str, *, guarded: bool = False) -> bool:
        """Fonde due alias.  Con `guarded` rifiuta le fusioni incoerenti.

        Se le due componenti hanno seriali noti e diversi stiamo per unire
        due apparati fisici distinti: e' quasi sempre colpa di un alias
        ambiguo, quindi la fusione si annulla e si registra il conflitto.
        """
        root_left, root_right = self.find(left), self.find(right)
        if root_left == root_right:
            return True

        serials_left = self._serials[root_left]
        serials_right = self._serials[root_right]
        if guarded and serials_left and serials_right and serials_left.isdisjoint(serials_right):
            self.conflicts.append(
                f"{left} e {right} non sono stati uniti: seriali diversi "
                f"({'/'.join(sorted(serials_left))} contro {'/'.join(sorted(serials_right))})"
            )
            return False

        if self._size[root_left] < self._size[root_right]:
            root_left, root_right = root_right, root_left
        self._parent[root_right] = root_left
        self._size[root_left] += self._size[root_right]
        self._serials[root_left] |= self._serials.pop(root_right, set())
        return True

    def union_all(self, aliases: list[str], *, guarded: bool = False) -> None:
        useful = [alias for alias in aliases if alias]
        for other in useful[1:]:
            self.union(useful[0], other, guarded=guarded)

    def components(self) -> dict[str, list[str]]:
        groups: dict[str, list[str]] = defaultdict(list)
        for alias in list(self._parent):
            groups[self.find(alias)].append(alias)
        return groups


@dataclass
class BuildOptions:
    """Filtri e opzioni di costruzione del grafo."""

    include_roles: set[str] | None = None
    """Ruoli da tenere.  I nodi interrogati restano sempre."""

    exclude_patterns: list[str] = field(default_factory=list)
    """Regex sui nomi: chi matcha viene escluso dalla mappa."""

    collapse_lag: bool = True
    """Collassa i link appartenenti allo stesso port-channel."""


@dataclass
class _Observation:
    """Un vicino annunciato, con il riferimento a chi l'ha visto."""

    observer: PolledDevice
    neighbor: Neighbor
    aliases: list[str]
    primary: str
    observer_primary: str = ""
    """Alias principale di chi ha fatto l'osservazione, gia' calcolato."""


def _device_aliases(device: PolledDevice) -> list[str]:
    """Alias di un apparato interrogato, dal piu' forte al piu' debole.

    Il seriale viene per primo perche' e' l'unica identita' che non si
    ripete.  L'ordine conta: le fusioni si ancorano al primo alias, e se ci
    si ancorasse al nome, due switch clonati con lo stesso hostname si
    porterebbero dietro a vicenda anche indirizzi e porte.
    """
    found = [
        _alias_serial(device.facts.serial),
        _alias_name(device.facts.hostname),
        _alias_ip(device.host),
    ]
    found += [_alias_ip(ip) for ip in device.facts.mgmt_ips]
    # L'host di connessione puo' essere un nome DNS, non un indirizzo.
    if not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", device.host.strip()):
        found.append(_alias_name(device.host))
    return [alias for alias in found if alias]


def _neighbor_aliases(neighbor: Neighbor) -> list[str]:
    found = [
        _alias_name(neighbor.remote_name),
        _alias_mac(neighbor.remote_name),
        _alias_mac(neighbor.remote_chassis_mac),
        _alias_serial(neighbor.remote_serial),
    ]
    found += [_alias_ip(ip) for ip in neighbor.remote_mgmt_ips]
    return [alias for alias in found if alias]


def _collect(resolver: IdentityResolver, devices: list[PolledDevice]) -> list[_Observation]:
    """Registra tutti gli alias e restituisce le osservazioni dei vicini."""
    # Prima gli apparati interrogati: sono la verita' di riferimento.  Il
    # seriale si lega al proprio alias *prima* di qualunque fusione, perche'
    # e' cosi' che la guardia riesce ad accorgersi che due apparati
    # interrogati rispondono allo stesso hostname ma non sono lo stesso
    # apparato: senza, si fondevano in silenzio e uno dei due spariva.
    for device in devices:
        aliases = _device_aliases(device)
        if not aliases:
            aliases = [f"host:{device.host}"]
        resolver.claim_serial(aliases[0], device.facts.serial)
        resolver.union_all(aliases, guarded=True)

    observations: list[_Observation] = []
    for device in devices:
        observer_primary = (_device_aliases(device) or [f"host:{device.host}"])[0]
        for neighbor in device.neighbors:
            aliases = _neighbor_aliases(neighbor)
            if not aliases:
                # Nome generico e nessun altro riferimento: resta un nodo
                # anonimo, distinto per cavo, per non fondere fra loro tutti
                # gli apparati ancora chiamati "Switch".
                anon = f"anon:{observer_primary}:{interfaces.match_key(neighbor.local_interface)}"
                aliases = [anon]
            aliases = _drop_contradicted_aliases(resolver, device, neighbor, aliases)
            resolver.union_all(aliases, guarded=True)
            resolver.claim_serial(aliases[0], neighbor.remote_serial)
            observations.append(
                _Observation(
                    observer=device,
                    neighbor=neighbor,
                    aliases=aliases,
                    primary=aliases[0],
                    observer_primary=observer_primary,
                )
            )
    return observations


def _drop_contradicted_aliases(
    resolver: IdentityResolver,
    observer: PolledDevice,
    neighbor: Neighbor,
    aliases: list[str],
) -> list[str]:
    """Scarta gli alias che contraddicono il seriale annunciato.

    Il caso vero e' due apparati diversi che rispondono allo stesso nome:
    hostname di fabbrica mai cambiato, configurazione clonata, uno switch
    sostituito e il vecchio ancora in giro.  Se il vicino annuncia un
    seriale e quel nome risulta gia' di un apparato con seriale diverso, si
    crede al seriale (e' l'identita' piu' forte) e il nome viene tenuto
    fuori dalla fusione, cosi' i due nodi restano separati.

    Senza questo controllo i due apparati diventerebbero un nodo solo, e la
    mappa sbaglierebbe senza dirlo.
    """
    serial = _normalize_serial(neighbor.remote_serial)
    if not serial:
        return aliases

    kept = list(aliases)
    for alias in aliases:
        if alias.startswith("serial:"):
            continue
        known = resolver.serials_of(alias)
        if known and serial not in known:
            resolver.conflicts.append(
                f"'{neighbor.remote_name}' annunciato da {observer.name} su "
                f"{interfaces.short(neighbor.local_interface)} ha seriale {serial}, "
                f"ma {alias} appartiene a {'/'.join(sorted(known))}: tenuti separati"
            )
            kept.remove(alias)
    return kept or [f"serial:{serial}"]


def _most_common(values: list[str]) -> str:
    useful = [value for value in values if value]
    if not useful:
        return ""
    return Counter(useful).most_common(1)[0][0]


def _unique_id(preferred: str, taken: set[str]) -> str:
    candidate = preferred or "node"
    if candidate not in taken:
        taken.add(candidate)
        return candidate
    index = 2
    while f"{candidate}#{index}" in taken:
        index += 1
    final = f"{candidate}#{index}"
    taken.add(final)
    return final


def _build_nodes(
    resolver: IdentityResolver,
    devices: list[PolledDevice],
    observations: list[_Observation],
) -> tuple[dict[str, Node], dict[str, str]]:
    """Crea un nodo per componente e la mappa alias -> id del nodo."""
    # Piu' apparati sullo stesso nodo non dovrebbe succedere, ma se succede
    # (due switch con lo stesso hostname e nessun seriale da cui distinguerli)
    # va detto, invece di tenere l'ultimo e perdere gli altri in silenzio.
    polled_by_root: dict[str, list[PolledDevice]] = defaultdict(list)
    for device in devices:
        aliases = _device_aliases(device) or [f"host:{device.host}"]
        polled_by_root[resolver.find(aliases[0])].append(device)

    seen_by_root: dict[str, list[Neighbor]] = defaultdict(list)
    for observation in observations:
        seen_by_root[resolver.find(observation.primary)].append(observation.neighbor)

    nodes: dict[str, Node] = {}
    root_to_id: dict[str, str] = {}
    taken: set[str] = set()

    for root, aliases in resolver.components().items():
        polled_here = polled_by_root.get(root, [])
        device = polled_here[0] if polled_here else None
        seen = seen_by_root.get(root, [])

        names = [alias[5:] for alias in aliases if alias.startswith("name:")]
        ips = [alias[3:] for alias in aliases if alias.startswith("ip:")]
        macs = [alias[4:] for alias in aliases if alias.startswith("mac:")]

        if device and device.facts.hostname:
            label = device.facts.hostname
        elif seen:
            label = _most_common([n.remote_name for n in seen]) or (names[0] if names else "")
        else:
            label = names[0] if names else ""
        if not label:
            label = ips[0] if ips else (macs[0] if macs else root)

        platform = (device.facts.platform if device else "") or _most_common(
            [n.remote_platform for n in seen]
        )
        version = (device.facts.version if device else "") or _most_common(
            [n.remote_version for n in seen]
        )
        serial = (device.facts.serial if device else "") or _most_common(
            [n.remote_serial for n in seen]
        )

        capabilities: list[str] = []
        for neighbor in seen:
            capabilities.extend(neighbor.remote_capabilities)
        # Quando la platform non e' annunciata il nome e' l'unico indizio che
        # resta: una stampante si presenta spesso come "HP LaserJet M507" in
        # system name e con il campo platform vuoto.
        role = roles.classify(capabilities, platform or label, version)
        if device and role == roles.UNKNOWN:
            # Ci siamo collegati via SSH e ha risposto ai comandi show: e'
            # un apparato di rete, non un terminale.
            role = roles.SWITCH

        node_id = _unique_id(label, taken)
        node = Node(
            id=node_id,
            label=label,
            role=role,
            platform=platform,
            os=(device.facts.os if device else ""),
            version=version,
            serial=serial,
            mgmt_ip=(device.host if device else "") or (ips[0] if ips else ""),
            polled=device is not None,
            reachable=device.reachable if device else True,
            error=device.error if device else "",
            aliases=set(aliases),
        )
        if not device:
            node.notes.append(NOTE_NOT_POLLED)
        if len(polled_here) > 1:
            node.notes.append(
                "piu' apparati interrogati sono finiti su questo nodo: "
                + ", ".join(sorted(other.host for other in polled_here))
            )
        if any(alias.startswith("anon:") for alias in aliases):
            node.notes.append("nome non annunciato o generico")
        nodes[node_id] = node
        root_to_id[root] = node_id

    return nodes, root_to_id


def _link_speed(device: PolledDevice, port: str) -> tuple[str, str]:
    state = device.interfaces.get(interfaces.match_key(port))
    if not state:
        return "", ""
    return state.speed, state.description


@dataclass
class _HalfLink:
    """Quello che un apparato dice di una sua porta: un lato del cavo."""

    observer: str
    local_port: str
    remote: str
    remote_port: str = ""
    protocols: set[str] = field(default_factory=set)
    speed: str = ""
    description: str = ""


def _better_port(current: str, candidate: str) -> str:
    """Fra due nomi per la stessa porta remota tiene il piu' utile.

    CDP e LLDP non chiamano le cose allo stesso modo: lo stesso telefono
    annuncia la propria porta come `Port 1` in CDP e come
    `2C5741001027:P1` in LLDP.  Si preferisce un nome riconoscibile come
    interfaccia e, a parita', il primo visto.
    """
    if not candidate:
        return current
    if not current:
        return candidate
    if interfaces.is_known(candidate) and not interfaces.is_known(current):
        return candidate
    return current


def _edge_between(
    node_a: str, port_a: str, node_b: str, port_b: str,
    protocols: set[str], sides: set[str], speed: str, description: str,
) -> Edge:
    """Costruisce l'arco con i due estremi in ordine stabile."""
    if (node_b, interfaces.match_key(port_b)) < (node_a, interfaces.match_key(port_a)):
        node_a, port_a, node_b, port_b = node_b, port_b, node_a, port_a
    return Edge(
        a=node_a, a_port=port_a, b=node_b, b_port=port_b,
        protocols=set(protocols), sides=set(sides),
        speed=speed, description=description,
    )


def _one_sided(half: _HalfLink) -> Edge:
    return _edge_between(
        half.observer, half.local_port, half.remote, half.remote_port,
        half.protocols, {half.observer}, half.speed, half.description,
    )


def _joined(left: _HalfLink, right: _HalfLink) -> Edge:
    return _edge_between(
        left.observer, left.local_port, right.observer, right.local_port,
        left.protocols | right.protocols,
        {left.observer, right.observer},
        left.speed or right.speed,
        left.description or right.description,
    )


def _match_half(half: _HalfLink, candidates: list[_HalfLink], taken: set[int], alone: bool) -> int | None:
    """Trova, fra i mezzi link dell'altro apparato, quello dello stesso cavo."""
    for index, other in enumerate(candidates):
        if index in taken:
            continue
        if half.remote_port and interfaces.match_key(half.remote_port) == interfaces.match_key(
            other.local_port
        ):
            return index
        if other.remote_port and interfaces.match_key(other.remote_port) == interfaces.match_key(
            half.local_port
        ):
            return index
    # Nessuno dei due ha annunciato la porta dell'altro: se fra i due
    # apparati c'e' un solo collegamento per lato, e' per forza quello.
    if alone and candidates and 0 not in taken:
        if not half.remote_port or not candidates[0].remote_port:
            return 0
    return None


def _build_edges(
    resolver: IdentityResolver,
    observations: list[_Observation],
    root_to_id: dict[str, str],
) -> list[Edge]:
    """Deduplica le osservazioni in archi.

    Prima si riduce ogni *porta* a un mezzo link: tutto quello che un
    apparato annuncia sulla stessa porta verso lo stesso vicino e' lo stesso
    cavo, anche se CDP e LLDP danno alla porta remota due nomi diversi.  Su
    una porta c'e' un cavo solo, quindi raggruppare per (chi guarda, porta
    locale, chi si vede) e' sempre corretto.

    Poi si accoppiano i mezzi link dei due lati: quello di A verso B si
    sposa con quello di B la cui porta locale e' la porta che A diceva di
    vedere.  Chi resta spaiato e' un link visto da un lato solo, e in mappa
    si vede tratteggiato.
    """
    halves: dict[tuple[str, str, str], _HalfLink] = {}
    for observation in observations:
        neighbor = observation.neighbor
        device = observation.observer
        node_a = root_to_id.get(resolver.find(observation.observer_primary))
        node_b = root_to_id.get(resolver.find(observation.primary))
        if not node_a or not node_b:
            continue

        key = (node_a, interfaces.match_key(neighbor.local_interface), node_b)
        half = halves.get(key)
        if half is None:
            half = _HalfLink(
                observer=node_a, local_port=neighbor.local_interface, remote=node_b
            )
            halves[key] = half
        half.remote_port = _better_port(half.remote_port, neighbor.remote_interface)
        half.protocols.add(neighbor.protocol)

        speed, description = _link_speed(device, neighbor.local_interface)
        half.speed = half.speed or speed
        half.description = half.description or description or neighbor.remote_port_description

    by_pair: dict[tuple[str, ...], list[_HalfLink]] = defaultdict(list)
    for half in halves.values():
        by_pair[tuple(sorted({half.observer, half.remote}))].append(half)

    edges: list[Edge] = []
    for pair, group in by_pair.items():
        if len(pair) < 2:
            edges.extend(_one_sided(half) for half in group)
            continue

        left_id, right_id = pair
        left = [half for half in group if half.observer == left_id]
        right = [half for half in group if half.observer == right_id]
        alone = len(left) == 1 and len(right) == 1
        taken: set[int] = set()
        for half in left:
            index = _match_half(half, right, taken, alone)
            if index is None:
                edges.append(_one_sided(half))
                continue
            taken.add(index)
            edges.append(_joined(half, right[index]))
        edges.extend(
            _one_sided(half) for index, half in enumerate(right) if index not in taken
        )

    return edges


def _collapse_lag(
    edges: list[Edge],
    devices: list[PolledDevice],
    resolver: IdentityResolver,
    root_to_id: dict[str, str],
) -> list[Edge]:
    """Unisce in un solo arco i link che stanno nello stesso port-channel."""
    # porta (nodo, match_key) -> nome del port-channel
    member_of: dict[tuple[str, str], str] = {}
    for device in devices:
        aliases = _device_aliases(device) or [f"host:{device.host}"]
        node_id = root_to_id.get(resolver.find(aliases[0]))
        if not node_id:
            continue
        for channel, members in device.port_channels.items():
            for member in members:
                member_of[(node_id, member)] = channel

    grouped: dict[tuple, list[Edge]] = defaultdict(list)
    singles: list[Edge] = []
    for edge in edges:
        channel_a = member_of.get((edge.a, interfaces.match_key(edge.a_port)), "")
        channel_b = member_of.get((edge.b, interfaces.match_key(edge.b_port)), "")
        if not channel_a and not channel_b:
            singles.append(edge)
            continue
        grouped[(edge.a, channel_a, edge.b, channel_b)].append(edge)

    collapsed: list[Edge] = list(singles)
    for (node_a, channel_a, node_b, channel_b), members in grouped.items():
        if len(members) < 2:
            collapsed.extend(members)
            continue
        protocols: set[str] = set()
        sides: set[str] = set()
        for member in members:
            protocols |= member.protocols
            sides |= member.sides
        label = channel_a or channel_b
        collapsed.append(
            Edge(
                a=node_a,
                a_port=channel_a or f"{len(members)} porte",
                b=node_b,
                b_port=channel_b or f"{len(members)} porte",
                protocols=protocols,
                sides=sides,
                port_channel=label,
                members=members,
                speed=members[0].speed,
                description=members[0].description,
            )
        )
    return collapsed


def _assign_tiers(nodes: dict[str, Node], edges: list[Edge], devices_by_node: dict[str, PolledDevice]) -> None:
    """Mette i nodi su livelli: core in alto, terminali in basso.

    Il core si riconosce, in ordine: livello forzato nell'inventario, root
    bridge STP, modello hardware da datacenter/campus, e in mancanza d'altro
    il nodo con piu' collegamenti.  Gli altri nodi di rete prendono il
    livello dalla distanza in hop dal core, che e' la gerarchia vera e non
    una supposizione sul modello.
    """
    infra = {node_id for node_id, node in nodes.items() if roles.is_infrastructure(node.role)}
    if not infra:
        infra = set(nodes)

    adjacency: dict[str, set[str]] = defaultdict(set)
    degree: Counter[str] = Counter()
    for edge in edges:
        degree[edge.a] += 1
        degree[edge.b] += 1
        if edge.a in infra and edge.b in infra and edge.a != edge.b:
            adjacency[edge.a].add(edge.b)
            adjacency[edge.b].add(edge.a)

    forced: dict[str, int] = {}
    core: set[str] = set()
    for node_id, node in nodes.items():
        device = devices_by_node.get(node_id)
        if device is not None and device.tier_hint is not None:
            forced[node_id] = device.tier_hint
            if device.tier_hint == 0:
                core.add(node_id)
            continue
        if node_id not in infra:
            continue
        if device is not None and device.stp_root_vlans > 0:
            core.add(node_id)
        elif platforms.tier_hint(node.platform) == 0:
            core.add(node_id)

    if not core and infra:
        best = max((degree[node_id] for node_id in infra), default=0)
        core = {node_id for node_id in infra if degree[node_id] == best and best > 0}
    if not core:
        core = set(list(infra)[:1])

    distance: dict[str, int] = {node_id: 0 for node_id in core}
    queue = deque(core)
    while queue:
        current = queue.popleft()
        for neighbor in adjacency[current]:
            if neighbor not in distance:
                distance[neighbor] = distance[current] + 1
                queue.append(neighbor)

    max_infra = max(distance.values(), default=0)
    for node_id, node in nodes.items():
        if node_id in forced:
            node.tier = max(0, forced[node_id])
            continue
        if node_id in infra:
            if node_id in distance:
                node.tier = distance[node_id]
            else:
                hint = platforms.tier_hint(node.platform)
                node.tier = hint if hint is not None else max_infra
        else:
            node.tier = max_infra + 1


def _prune(nodes: dict[str, Node], edges: list[Edge], options: BuildOptions) -> tuple[dict[str, Node], list[Edge]]:
    """Applica i filtri per ruolo e per nome."""
    patterns = [re.compile(pattern, re.I) for pattern in options.exclude_patterns]

    keep: dict[str, Node] = {}
    for node_id, node in nodes.items():
        if any(pattern.search(node.label) for pattern in patterns):
            continue
        if options.include_roles is not None and not node.polled:
            if node.role not in options.include_roles:
                continue
        keep[node_id] = node

    kept_edges = [edge for edge in edges if edge.a in keep and edge.b in keep]
    return keep, kept_edges


def build(devices: list[PolledDevice], options: BuildOptions | None = None) -> Topology:
    """Trasforma i dati raccolti in un grafo pronto da disegnare."""
    options = options or BuildOptions()
    reachable = [device for device in devices if device.reachable]

    resolver = IdentityResolver()
    observations = _collect(resolver, reachable)
    nodes, root_to_id = _build_nodes(resolver, reachable, observations)
    edges = _build_edges(resolver, observations, root_to_id)

    if options.collapse_lag:
        edges = _collapse_lag(edges, reachable, resolver, root_to_id)

    devices_by_node: dict[str, PolledDevice] = {}
    for device in reachable:
        aliases = _device_aliases(device) or [f"host:{device.host}"]
        node_id = root_to_id.get(resolver.find(aliases[0]))
        if node_id:
            devices_by_node[node_id] = device

    nodes, edges = _prune(nodes, edges, options)
    _assign_tiers(nodes, edges, devices_by_node)

    note = "visto solo dal lato opposto del cavo"
    for edge in edges:
        if edge.confirmed:
            continue
        # L'estremo non interrogato puo' stare da una parte o dall'altra:
        # gli archi sono ordinati per nome del nodo, non per chi ha parlato.
        for end in (edge.a, edge.b):
            node = nodes.get(end)
            if node and not node.polled and note not in node.notes:
                node.notes.append(note)

    # Gli apparati non raggiungibili restano in mappa: sapere che esistono e
    # che non hanno risposto vale piu' che vederli sparire.
    #
    # Quasi sempre pero' un vicino li ha gia' annunciati, e quel nodo c'e'
    # gia' con modello, versione e collegamenti.  Creargliene accanto un
    # secondo con l'indirizzo come nome sdoppierebbe lo stesso apparato: si
    # cerca prima per indirizzo e per nome, e si segna quello esistente.
    unreachable = [device for device in devices if not device.reachable]
    if unreachable:
        bottom = max((node.tier for node in nodes.values()), default=0)
        # Gli id assegnati qui vanno ricordati fra un giro e l'altro: con un
        # insieme ricostruito a ogni iterazione, due apparati non
        # raggiungibili con lo stesso nome ricevevano lo stesso id e il
        # secondo sovrascriveva il primo, sparendo in silenzio.
        taken = set(nodes)
        for device in unreachable:
            label = device.facts.hostname or device.host
            wanted = {
                alias
                for alias in (_alias_ip(device.host), _alias_name(label), _alias_name(device.name))
                if alias
            }
            existing = next(
                (node for node in nodes.values() if wanted & node.aliases), None
            )
            if existing is not None:
                existing.polled = True
                existing.reachable = False
                existing.error = device.error
                existing.mgmt_ip = existing.mgmt_ip or device.host
                if NOTE_NOT_POLLED in existing.notes:
                    existing.notes.remove(NOTE_NOT_POLLED)
                if NOTE_UNREACHABLE not in existing.notes:
                    existing.notes.append(NOTE_UNREACHABLE)
                continue

            node_id = _unique_id(label, taken)
            nodes[node_id] = Node(
                id=node_id,
                label=label,
                role=roles.UNKNOWN,
                tier=bottom,
                mgmt_ip=device.host,
                polled=True,
                reachable=False,
                error=device.error,
                aliases=wanted,
                notes=["non raggiungibile: nessun dato raccolto"],
            )

    return Topology(
        nodes=nodes,
        edges=edges,
        devices=devices,
        generated_at=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
        identity_conflicts=resolver.conflicts,
    )
