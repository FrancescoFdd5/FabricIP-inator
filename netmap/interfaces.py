"""Normalizzazione dei nomi di interfaccia.

E' il pezzo che fa funzionare la deduplica dei link.  Lo stesso cavo viene
annunciato con nomi diversi a seconda del protocollo e della piattaforma:

    CDP su IOS      GigabitEthernet1/0/49
    LLDP su IOS     Gi1/0/49
    NX-OS           Ethernet1/1  /  Eth1/1
    IOS-XR          TenGigE0/0/0/1  /  Te0/0/0/1
    CBS/SG          gi1  /  te1/0/1

Se non si riportano tutti alla stessa forma, il link visto da A e il link
visto da B diventano due archi distinti e la mappa raddoppia.
"""

from __future__ import annotations

import re

# (prefisso riconosciuto, sigla breve, nome canonico)
_FAMILIES: tuple[tuple[str, str, str], ...] = (
    ("fourhundredgigabitethernet", "FH", "FourHundredGigE"),
    ("fourhundredgige", "FH", "FourHundredGigE"),
    ("twentyfivegigabitethernet", "Twe", "TwentyFiveGigE"),
    ("twentyfivegige", "Twe", "TwentyFiveGigE"),
    ("hundredgigabitethernet", "Hu", "HundredGigE"),
    ("hundredgige", "Hu", "HundredGigE"),
    ("fortygigabitethernet", "Fo", "FortyGigabitEthernet"),
    ("fortygige", "Fo", "FortyGigabitEthernet"),
    ("tengigabitethernet", "Te", "TenGigabitEthernet"),
    ("tengige", "Te", "TenGigabitEthernet"),
    ("twogigabitethernet", "Tw", "TwoGigabitEthernet"),
    ("fiftygigabitethernet", "Fi", "FiftyGigE"),
    ("fiftygige", "Fi", "FiftyGigE"),
    ("appgigabitethernet", "Ap", "AppGigabitEthernet"),
    ("gigabitethernet", "Gi", "GigabitEthernet"),
    ("fastethernet", "Fa", "FastEthernet"),
    ("bundle-ether", "BE", "Bundle-Ether"),
    ("port-channel", "Po", "Port-channel"),
    ("portchannel", "Po", "Port-channel"),
    ("ethernet", "Eth", "Ethernet"),
    ("management", "Ma", "Management"),
    ("loopback", "Lo", "Loopback"),
    ("tunnel", "Tu", "Tunnel"),
    ("serial", "Se", "Serial"),
    ("vlan", "Vl", "Vlan"),
    ("mgmt", "Ma", "Management"),
)

# Le sigle abbreviate vanno riconosciute per intero, non come prefisso:
# "te" non deve matchare dentro "tengige" (gia' coperto sopra).
_SHORT: dict[str, tuple[str, str]] = {
    "fa": ("Fa", "FastEthernet"),
    "gi": ("Gi", "GigabitEthernet"),
    "ge": ("Gi", "GigabitEthernet"),
    "g": ("Gi", "GigabitEthernet"),
    "te": ("Te", "TenGigabitEthernet"),
    "xe": ("Te", "TenGigabitEthernet"),
    "tw": ("Tw", "TwoGigabitEthernet"),
    "twe": ("Twe", "TwentyFiveGigE"),
    "fo": ("Fo", "FortyGigabitEthernet"),
    "fi": ("Fi", "FiftyGigE"),
    "hu": ("Hu", "HundredGigE"),
    "fh": ("FH", "FourHundredGigE"),
    "eth": ("Eth", "Ethernet"),
    "et": ("Eth", "Ethernet"),
    "e": ("Eth", "Ethernet"),
    "po": ("Po", "Port-channel"),
    "pc": ("Po", "Port-channel"),
    "be": ("BE", "Bundle-Ether"),
    "ma": ("Ma", "Management"),
    "mgmt": ("Ma", "Management"),
    "vl": ("Vl", "Vlan"),
    "lo": ("Lo", "Loopback"),
    "tu": ("Tu", "Tunnel"),
    "se": ("Se", "Serial"),
}

# Abbreviazioni a tre lettere usate da `show cdp neighbors` in forma breve
# ("Gig 1/0/49", "Ten 1/1/1", "Fas 0/24").  Sono elencate una per una e non
# dedotte per prefisso: "Port" sarebbe un prefisso di "Port-channel", ma un
# telefono IP annuncia la propria porta proprio come "Port 1" e trasformarla
# in un port-channel inventerebbe un aggregato che non esiste.
_SHORT3: dict[str, tuple[str, str]] = {
    "fas": ("Fa", "FastEthernet"),
    "gig": ("Gi", "GigabitEthernet"),
    "ten": ("Te", "TenGigabitEthernet"),
    "two": ("Tw", "TwoGigabitEthernet"),
    "twe": ("Twe", "TwentyFiveGigE"),
    "for": ("Fo", "FortyGigabitEthernet"),
    "fif": ("Fi", "FiftyGigE"),
    "hun": ("Hu", "HundredGigE"),
    "eth": ("Eth", "Ethernet"),
    "vla": ("Vl", "Vlan"),
    "loo": ("Lo", "Loopback"),
    "tun": ("Tu", "Tunnel"),
    "ser": ("Se", "Serial"),
    "man": ("Ma", "Management"),
    "mgm": ("Ma", "Management"),
}

# I prefissi lunghi vanno provati dal piu' lungo al piu' corto.
_FAMILIES_SORTED = tuple(sorted(_FAMILIES, key=lambda f: -len(f[0])))

_SPLIT = re.compile(r"^([A-Za-z][A-Za-z\-/ ]*?)\s*([0-9].*)$")
_MAC = re.compile(r"^(?:[0-9a-f]{2}[:.\-]?){5}[0-9a-f]{2}$", re.I)

_AGGREGATE_FAMILIES = {"Port-channel", "Bundle-Ether"}


def _split(name: str) -> tuple[str, str]:
    """Separa la parte alfabetica dal numero di porta.

    Un MAC non ha una parte alfabetica: molti host LLDP lo annunciano come
    porta, e quelli che cominciano con una lettera seguita da una cifra
    ("e8ba.70c1.2345", "fa12...") venivano letti come Ethernet o
    FastEthernet, con un nome di porta inventato in mappa.
    """
    name = name.strip()
    if _MAC.match(name):
        return name, ""
    match = _SPLIT.match(name)
    if match:
        return match.group(1).strip(), match.group(2).strip()
    return name, ""


def _lookup(prefix: str) -> tuple[str, str] | None:
    """Risolve un prefisso nella coppia (sigla breve, nome canonico)."""
    key = prefix.lower().replace(" ", "")
    if not key:
        return None

    short = _SHORT.get(key) or _SHORT3.get(key)
    if short:
        return short

    # "GigabitEthernet" ma anche "Gigabitethernet0" senza separatore, o le
    # varianti con il trattino mancante ("portchannel").
    for candidate, abbrev, canonical in _FAMILIES_SORTED:
        if key == candidate or key.replace("-", "") == candidate.replace("-", ""):
            return abbrev, canonical
    for candidate, abbrev, canonical in _FAMILIES_SORTED:
        if key.startswith(candidate):
            return abbrev, canonical
    return None


def canonical(name: str) -> str:
    """Forma lunga e canonica: `Gi1/0/49` -> `GigabitEthernet1/0/49`.

    Se il nome non e' riconoscibile come interfaccia (per esempio un MAC
    annunciato da un host LLDP) viene restituito ripulito ma intatto: meglio
    un'etichetta strana che un dato inventato.
    """
    raw = (name or "").strip()
    if not raw:
        return ""
    prefix, number = _split(raw)
    resolved = _lookup(prefix)
    if not resolved:
        return raw
    return f"{resolved[1]}{number}"


def short(name: str) -> str:
    """Forma breve per le etichette del disegno: `Gi1/0/49`."""
    raw = (name or "").strip()
    if not raw:
        return ""
    prefix, number = _split(raw)
    resolved = _lookup(prefix)
    if not resolved:
        return raw
    return f"{resolved[0]}{number}"


def match_key(name: str) -> str:
    """Chiave di confronto fra nomi di porta.

    Serve solo a decidere se due stringhe indicano la stessa porta, quindi
    appiattisce tutto: `GigabitEthernet1/0/49`, `Gi1/0/49` e `gi 1/0/49`
    danno tutti `gi1/0/49`.
    """
    raw = (name or "").strip()
    if not raw:
        return ""
    if _MAC.match(raw):
        return raw.lower().replace(":", "").replace(".", "").replace("-", "")
    prefix, number = _split(raw)
    resolved = _lookup(prefix)
    if not resolved:
        return raw.lower().replace(" ", "")
    return f"{resolved[0]}{number}".lower().replace(" ", "")


def is_known(name: str) -> bool:
    """True se il nome e' riconoscibile come interfaccia di rete.

    Serve a scegliere fra due nomi per la stessa porta: `GigabitEthernet0`
    e' un'interfaccia, `2C5741001027:P1` e' quello che un telefono chiama
    porta in LLDP.
    """
    prefix, _ = _split(name or "")
    return _lookup(prefix) is not None


def is_aggregate(name: str) -> bool:
    """True per Port-channel e Bundle-Ether."""
    prefix, _ = _split(name or "")
    resolved = _lookup(prefix)
    return bool(resolved) and resolved[1] in _AGGREGATE_FAMILIES


def normalize_mac(value: str) -> str:
    """Riduce un MAC a 12 cifre esadecimali, o stringa vuota se non e' un MAC."""
    raw = (value or "").strip()
    if not _MAC.match(raw):
        return ""
    return re.sub(r"[^0-9a-f]", "", raw.lower())
