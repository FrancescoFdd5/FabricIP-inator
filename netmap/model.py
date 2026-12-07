"""Modello dati della topologia.

Il flusso e' sempre lo stesso:

    PolledDevice  ->  (risoluzione identita')  ->  Node
    Neighbor      ->  (deduplica)              ->  Edge

`PolledDevice` e `Neighbor` sono il dato grezzo per apparato, cosi' come e'
stato letto dalla CLI.  `Node` e `Edge` sono il grafo finale, dove ogni
apparato fisico compare una volta sola.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Neighbor:
    """Un vicino annunciato da un apparato via CDP o LLDP."""

    local_interface: str
    """Porta locale, in forma canonica (vedi `interfaces.canonical`)."""

    remote_name: str
    """Nome annunciato dal vicino: hostname, FQDN, MAC o seriale."""

    remote_interface: str
    """Porta remota, in forma canonica."""

    protocol: str
    """"cdp" oppure "lldp"."""

    remote_platform: str = ""
    remote_version: str = ""
    remote_mgmt_ips: list[str] = field(default_factory=list)
    remote_capabilities: list[str] = field(default_factory=list)
    remote_chassis_mac: str = ""
    remote_serial: str = ""
    remote_port_description: str = ""
    native_vlan: str = ""


@dataclass
class InterfaceState:
    """Riga di `show interfaces status`, usata per arricchire i link."""

    name: str
    description: str = ""
    status: str = ""
    vlan: str = ""
    speed: str = ""
    media: str = ""


@dataclass
class InventoryItem:
    """Una riga di `show inventory`: un pezzo fisico con il suo seriale."""

    name: str = ""
    """Posizione, es. "Chassis", "Switch 1", "GigabitEthernet1/0/49"."""

    description: str = ""
    pid: str = ""
    """Codice prodotto, es. "C1000-48P-4G-L" o "GLC-LH-SMD"."""

    serial: str = ""


@dataclass
class DeviceFacts:
    """Identita' dichiarata dall'apparato stesso (`show version`)."""

    hostname: str = ""
    platform: str = ""
    """Modello hardware, es. "WS-C2960X-48FPD-L"."""

    os: str = ""
    """Famiglia software: "ios", "nxos", "iosxr", "smb"."""

    version: str = ""
    serial: str = ""
    mgmt_ips: list[str] = field(default_factory=list)


@dataclass
class PolledDevice:
    """Tutto quello che abbiamo raccolto da un singolo apparato via SSH."""

    host: str
    """Indirizzo o nome usato per la connessione SSH."""

    facts: DeviceFacts = field(default_factory=DeviceFacts)
    neighbors: list[Neighbor] = field(default_factory=list)

    interfaces: dict[str, InterfaceState] = field(default_factory=dict)
    """Chiave = `interfaces.match_key` della porta."""

    port_channels: dict[str, list[str]] = field(default_factory=dict)
    """Nome del port-channel -> match_key delle porte membro."""

    inventory: list[InventoryItem] = field(default_factory=list)
    """Pezzi elencati da `show inventory`: chassis, moduli, ottiche."""

    stp_root_vlans: int = 0
    """Numero di VLAN per cui questo apparato e' root bridge."""

    stp_root_ports: list[str] = field(default_factory=list)
    """match_key delle porte che puntano verso il root bridge."""

    reachable: bool = True
    error: str = ""
    depth: int = 0
    """Distanza in hop dal seed da cui e' stato scoperto (0 = seed)."""

    tier_hint: int | None = None
    """Livello forzato dall'inventario, se presente."""

    @property
    def name(self) -> str:
        return self.facts.hostname or self.host


@dataclass
class Node:
    """Un apparato fisico nel grafo finale."""

    id: str
    label: str
    role: str = "unknown"
    tier: int = 2
    platform: str = ""
    os: str = ""
    version: str = ""
    serial: str = ""
    mgmt_ip: str = ""
    polled: bool = False
    reachable: bool = True
    error: str = ""
    aliases: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)


@dataclass
class Edge:
    """Un collegamento fra due nodi, gia' deduplicato."""

    a: str
    a_port: str
    b: str
    b_port: str
    protocols: set[str] = field(default_factory=set)

    sides: set[str] = field(default_factory=set)
    """Id dei nodi che hanno annunciato il link.  Due = confermato da entrambi."""

    port_channel: str = ""
    """Nome del port-channel se il link e' un aggregato collassato."""

    members: list[Edge] = field(default_factory=list)
    """Link fisici che compongono un aggregato."""

    speed: str = ""
    description: str = ""

    @property
    def confirmed(self) -> bool:
        """True se entrambi i lati del cavo hanno visto il vicino."""
        return len(self.sides) >= 2

    def member_ports(self, node: str) -> list[str]:
        """Porte fisiche dell'aggregato viste dal lato di `node`.

        Su un port-channel il nome `Po1` non dice quali cavi lo compongono,
        e i due capi usano numerazioni diverse: serve l'elenco del lato
        giusto, non un misto dei due.
        """
        found: list[str] = []
        for member in self.members:
            port = member.a_port if member.a == node else member.b_port
            if port:
                found.append(port)
        return found


@dataclass
class Topology:
    """Risultato completo di una scansione."""

    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    devices: list[PolledDevice] = field(default_factory=list)
    generated_at: str = ""

    identity_conflicts: list[str] = field(default_factory=list)
    """Fusioni di identita' rifiutate perche' incoerenti: vanno riportate."""

    interrupted: bool = False
    """Scansione fermata a meta': la mappa ha solo quello raccolto prima."""

    @property
    def unreachable(self) -> list[PolledDevice]:
        return [d for d in self.devices if not d.reachable]

    @property
    def incomplete(self) -> list[PolledDevice]:
        """Raggiunti, ma con la raccolta andata storta a meta'.

        Sessione caduta, comandi in timeout, enable rifiutato: non sono
        "non raggiungibili", e contarli solo li' li nascondeva in un
        riepilogo che diceva zero problemi.
        """
        return [d for d in self.devices if d.reachable and d.error]
