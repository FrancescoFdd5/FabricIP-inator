"""Inventario, credenziali e perimetro.

Le password non stanno nel file di inventario: il file indica il *nome*
della variabile d'ambiente da cui leggerle (`password_env`).  Cosi'
l'inventario si puo' tenere in git senza portarsi dietro i segreti.

Le credenziali sono una lista ordinata, non una sola: su un sito reale
convivono apparati con password diverse, e provarne due o tre in sequenza
e' piu' pratico che preparare un inventario per gruppo.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from netmap import platforms, roles


@dataclass
class Credential:
    """Un insieme di credenziali da provare."""

    username: str = ""
    password: str = ""
    secret: str = ""
    label: str = ""
    """Etichetta per i log: la password non viene mai scritta da nessuna parte."""

    def describe(self) -> str:
        return self.label or self.username or "senza utente"

    @property
    def usable(self) -> bool:
        return bool(self.username or self.password)


@dataclass
class DeviceTarget:
    """Un apparato da interrogare."""

    host: str
    name: str = ""
    os: str = platforms.AUTO

    transports: tuple[str, ...] = platforms.TRANSPORTS
    """Protocolli da provare, in ordine."""

    port: int | None = None
    """None = la porta standard del trasporto (22 per SSH, 23 per telnet)."""

    credentials: list[Credential] = field(default_factory=list)
    """Credenziali proprie di questo apparato; vuoto = si usano quelle globali."""

    tier: int | None = None
    depth: int = 0


@dataclass
class DiscoveryConfig:
    """Come e quanto allargare la scansione oltre i seed."""

    crawl: bool = False
    max_depth: int = 2
    allowed_subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list
    )
    exclude_hosts: set[str] = field(default_factory=set)
    exclude_name_patterns: list[str] = field(default_factory=list)
    workers: int = 8
    timeout: int = 20
    read_timeout: int = 60
    collect_interfaces: bool = True
    collect_stp: bool = True

    poll_access_points: bool = False
    """Se seguire anche gli access point quando si allarga la scansione.

    Di norma il crawl si ferma all'ossatura della rete: un access point non
    annuncia vicini utili e collegarsi a decine di radio allunga la
    scansione per niente.  Si accende quando servono i dati d'inventario
    (seriale, modello, versione) che CDP non riporta.
    """

    def follows(self, role: str) -> bool:
        """True se un vicino con questo ruolo va interrogato a sua volta."""
        if roles.is_infrastructure(role):
            return True
        return role == roles.AP and self.poll_access_points

    def allows(self, address: str) -> bool:
        """True se l'indirizzo e' nel perimetro autorizzato.

        Senza reti dichiarate non si entra da nessuna parte: la scansione
        ricorsiva deve essere esplicitamente circoscritta, altrimenti un
        vicino sbagliato porta a tentare connessioni fuori perimetro.
        """
        if not self.allowed_subnets:
            return False
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(parsed in subnet for subnet in self.allowed_subnets)

    def excluded(self, address: str, name: str = "") -> bool:
        if address in self.exclude_hosts or name in self.exclude_hosts:
            return True
        return any(
            re.search(pattern, name or "", re.I) for pattern in self.exclude_name_patterns
        )


@dataclass
class Inventory:
    devices: list[DeviceTarget] = field(default_factory=list)
    discovery: DiscoveryConfig = field(default_factory=DiscoveryConfig)
    credentials: list[Credential] = field(default_factory=list)
    include_roles: list[str] = field(default_factory=list)
    exclude_name_patterns: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _as_int(value, fallback: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _resolve_plain(entry: dict, defaults: dict, key: str) -> str:
    """Legge un valore non segreto, con eventuale indirezione su ambiente."""
    env_name = entry.get(f"{key}_env") or defaults.get(f"{key}_env")
    if env_name:
        return os.environ.get(str(env_name), "")
    return str(entry.get(key) or defaults.get(key) or "")


def _resolve_secret(entry: dict, defaults: dict, key: str, warnings: list[str]) -> str:
    """Legge un segreto dalla variabile d'ambiente indicata nell'inventario."""
    env_name = entry.get(f"{key}_env") or defaults.get(f"{key}_env")
    if env_name:
        value = os.environ.get(str(env_name), "")
        if not value:
            warnings.append(f"la variabile d'ambiente {env_name} non e' impostata")
        return value
    literal = entry.get(key) or defaults.get(key) or ""
    if literal:
        warnings.append(
            f"'{key}' e' scritto in chiaro nell'inventario: meglio usare "
            f"'{key}_env' e una variabile d'ambiente"
        )
    return str(literal)


def _credential(entry: dict, defaults: dict, warnings: list[str]) -> Credential:
    return Credential(
        username=_resolve_plain(entry, defaults, "username"),
        password=_resolve_secret(entry, defaults, "password", warnings),
        secret=_resolve_secret(entry, defaults, "secret", warnings),
        label=str(entry.get("label") or "").strip(),
    )


def _parse_subnets(values, warnings: list[str]):
    subnets = []
    for value in values or []:
        try:
            subnets.append(ipaddress.ip_network(str(value), strict=False))
        except ValueError:
            warnings.append(f"subnet non valida, ignorata: {value}")
    return subnets


def _transports_of(entry: dict, defaults: dict) -> tuple[str, ...]:
    raw = entry.get("transports", entry.get("transport"))
    if raw is None:
        raw = defaults.get("transports", defaults.get("transport"))
    return platforms.resolve_transports(raw)


def load(path: str | Path) -> Inventory:
    """Legge il file di inventario YAML."""
    text = Path(path).read_text(encoding="utf-8")
    raw = yaml.safe_load(text) or {}
    if not isinstance(raw, dict):
        raise ValueError("il file di inventario deve contenere una mappa YAML")

    warnings: list[str] = []
    defaults = raw.get("defaults") or {}
    discovery_raw = raw.get("discovery") or {}
    filters_raw = raw.get("filters") or {}

    discovery = DiscoveryConfig(
        crawl=bool(discovery_raw.get("crawl", False)),
        max_depth=_as_int(discovery_raw.get("max_depth"), 2),
        allowed_subnets=_parse_subnets(discovery_raw.get("allowed_subnets"), warnings),
        exclude_hosts={str(host) for host in discovery_raw.get("exclude_hosts") or []},
        exclude_name_patterns=[str(p) for p in discovery_raw.get("exclude_name_patterns") or []],
        workers=_as_int(discovery_raw.get("workers"), 8),
        timeout=_as_int(defaults.get("timeout"), 20),
        read_timeout=_as_int(defaults.get("read_timeout"), 60),
        collect_interfaces=bool(defaults.get("collect_interfaces", True)),
        collect_stp=bool(defaults.get("collect_stp", True)),
        poll_access_points=bool(discovery_raw.get("poll_access_points", False)),
    )

    # Credenziali globali: la sezione dedicata, oppure quella implicita nei
    # defaults, per gli inventari scritti prima che ne esistesse una lista.
    credentials: list[Credential] = []
    for entry in raw.get("credentials") or []:
        if not isinstance(entry, dict):
            warnings.append(f"voce di 'credentials' non valida, ignorata: {entry!r}")
            continue
        candidate = _credential(entry, {}, warnings)
        if candidate.usable:
            credentials.append(candidate)
    if not credentials:
        implicit = _credential({}, defaults, warnings)
        if implicit.usable:
            credentials.append(implicit)

    entries = raw.get("devices") or []
    if not isinstance(entries, list):
        raise ValueError("'devices' deve essere una lista")

    devices: list[DeviceTarget] = []
    telnet_in_uso = False
    for entry in entries:
        if isinstance(entry, str):
            entry = {"host": entry}
        if not isinstance(entry, dict) or not entry.get("host"):
            warnings.append(f"voce di inventario senza 'host', ignorata: {entry!r}")
            continue

        transports = _transports_of(entry, defaults)
        # Si avvisa per chi ha messo il telnet davanti, da solo o come primo
        # della lista: li' una connessione in chiaro ci sara'.  Con 'auto' il
        # telnet e' un ripiego che spesso non viene nemmeno tentato, e un
        # avviso che compare sempre smette di essere letto.  Quando una
        # connessione in chiaro avviene davvero lo dice il collector.
        telnet_in_uso = telnet_in_uso or transports[0] == platforms.TELNET
        tier = entry.get("tier", defaults.get("tier"))
        port = entry.get("port", defaults.get("port"))

        own: list[Credential] = []
        if any(key in entry for key in ("username", "username_env", "password", "password_env")):
            candidate = _credential(entry, {}, warnings)
            if candidate.usable:
                own.append(candidate)

        devices.append(
            DeviceTarget(
                host=str(entry["host"]).strip(),
                name=str(entry.get("name") or "").strip(),
                os=platforms.resolve_family(entry.get("os") or defaults.get("os")),
                transports=transports,
                port=None if port is None else _as_int(port, platforms.default_port(transports[0])),
                credentials=own,
                tier=None if tier is None else _as_int(tier, 0),
            )
        )

    if telnet_in_uso:
        warnings.append(
            "ci sono apparati su cui il telnet si prova per primo: su quelle "
            "connessioni utente e password viaggiano in chiaro sulla rete"
        )

    return Inventory(
        devices=devices,
        discovery=discovery,
        credentials=credentials,
        include_roles=[str(role) for role in filters_raw.get("include_roles") or []],
        exclude_name_patterns=[str(p) for p in filters_raw.get("exclude_name_patterns") or []],
        warnings=sorted(set(warnings)),
    )
