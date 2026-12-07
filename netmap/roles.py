"""Classificazione del ruolo di un apparato.

CDP e LLDP tirano dentro tutto quello che e' attaccato alla rete: telefoni
IP, access point, host ESXi, stampanti, UPS, telecamere.  Una mappa con 400
nodi non si legge, quindi ogni nodo viene classificato e poi filtrato.

Il ruolo si deduce da due fonti, nell'ordine:
  1. le capabilities annunciate (CDP: "Switch Router IGMP"; LLDP: "B,R")
  2. la stringa di platform, che e' spesso piu' precisa delle capabilities
     (un Catalyst 9800 annuncia "Router" ma e' un wireless controller)
"""

from __future__ import annotations

import re

# Ordine di priorita' dei ruoli: il primo che matcha vince.
SWITCH = "switch"
L3_SWITCH = "l3switch"
ROUTER = "router"
FIREWALL = "firewall"
WLC = "wlc"
AP = "ap"
PHONE = "phone"
SERVER = "server"
PRINTER = "printer"
CAMERA = "camera"
UPS = "ups"
HOST = "host"
UNKNOWN = "unknown"

#: Ruoli che costituiscono l'ossatura della rete.
INFRASTRUCTURE = (SWITCH, L3_SWITCH, ROUTER, FIREWALL, WLC)

#: Ruoli terminali: vanno sempre sull'ultimo livello del disegno.
ENDPOINTS = (AP, PHONE, SERVER, PRINTER, CAMERA, UPS, HOST)

ALL_ROLES = INFRASTRUCTURE + ENDPOINTS + (UNKNOWN,)

# Lettere delle capabilities LLDP (IEEE 802.1AB).
_LLDP_CAPS = {
    "o": "Other",
    "p": "Repeater",
    "b": "Bridge",
    "w": "WLAN-AP",
    "r": "Router",
    "t": "Telephone",
    "c": "DOCSIS",
    "s": "Station",
}

# Match sulla platform, valutati in ordine.
#
# I modelli hanno il numero attaccato al nome ("ASA5525", "C9120AXI-E"),
# quindi il confine di parola si mette solo all'inizio: metterlo anche alla
# fine fa fallire ogni regola che prova a riconoscere una famiglia dal
# prefisso del modello.
_PLATFORM_RULES: tuple[tuple[str, str | None], ...] = (
    (r"\b(?:asa\d|asa\b|fpr|firepower|ftd\b|meraki\s*mx)", FIREWALL),
    (r"\b(?:air-ct|c98\d\d|ct\d{4}|vwlc|wism)", WLC),
    # La serie Catalyst 9100 e' la linea access point; gli switch partono da 9200.
    # "Cisco AP Software" e le immagini ap1g4 / ap1g8 servono perche' in LLDP
    # il campo platform e' vuoto e resta solo la descrizione di sistema: senza
    # questi un access point passa per switch e il crawl ci si collega.
    (r"\b(?:air-|aironet|c91\d\d|cw9\d{3}|meraki\s*mr|cisco\s+ap\s+software|ap[1-9]g\d)", AP),
    (r"\b(?:cp-\d|ip\s*phone|dp-\d|ata\d)", PHONE),
    (r"\b(?:n[1-9]k|nexus)", L3_SWITCH),
    # Catalyst, ASR, ISR: apparato di rete, ma switch o router lo dicono le
    # capabilities, non il modello.
    (r"\b(?:c9[2-6]\d\d|ws-c\d|cat\d{4}|asr\d|isr\d|c8\d{3}|csr\d|ie\d{4})", None),
    (r"\b(?:ucs|vmware|esx|hyper-?v|poweredge|proliant|synology|qnap)", SERVER),
    (r"\b(?:jetdirect|laserjet|officejet|kyocera|lexmark|ricoh|xerox)", PRINTER),
    (r"\b(?:axis|hikvision|dahua|ipcam)", CAMERA),
    (r"\b(?:apc|smart-?ups|eaton|riello|galaxy)", UPS),
)


def parse_cdp_capabilities(raw: str) -> list[str]:
    """`"Switch IGMP Trans-Bridge"` -> `["Switch", "IGMP", "Trans-Bridge"]`."""
    return [token for token in re.split(r"[,\s]+", (raw or "").strip()) if token]


# Codici della tabella `show cdp neighbors`.  Contano le maiuscole ("R"
# router, "r" repeater) e non sono quelli dell'LLDP: qui "S" e' Switch, la'
# e' Station.  Passati cosi' com'erano, uno switch "S I" diventava un host.
_CDP_CODES = {
    "R": "Router",
    "T": "Trans-Bridge",
    "B": "Source-Route-Bridge",
    "S": "Switch",
    "H": "Host",
    "I": "IGMP",
    "r": "Repeater",
    "P": "Phone",
}


def parse_cdp_codes(raw: str) -> list[str]:
    """`"R S I"` -> `["Router", "Switch", "IGMP"]`; le parole intere restano."""
    return [_CDP_CODES.get(token, token) for token in parse_cdp_capabilities(raw)]


def parse_lldp_capabilities(raw: str) -> list[str]:
    """`"B,R"` -> `["Bridge", "Router"]`.

    Alcune piattaforme scrivono le lettere, altre il nome per esteso: si
    accettano entrambe le forme.
    """
    out: list[str] = []
    for token in re.split(r"[,\s]+", (raw or "").strip()):
        if not token:
            continue
        if len(token) == 1:
            out.append(_LLDP_CAPS.get(token.lower(), token))
        else:
            out.append(token)
    return out


def classify(capabilities: list[str] | None, platform: str = "", version: str = "") -> str:
    """Determina il ruolo a partire da capabilities, platform e versione."""
    caps = {c.lower() for c in (capabilities or [])}
    text = f"{platform} {version}".lower()

    # La platform e' piu' affidabile per gli apparati "speciali": un WLC o un
    # firewall si annunciano come router, un AP come bridge.
    for pattern, role in _PLATFORM_RULES:
        if re.search(pattern, text):
            if role is not None:
                return role
            break  # e' un Catalyst/ASR/ISR: lascia decidere alle capabilities

    is_bridge = bool(caps & {"switch", "bridge", "trans-bridge", "source-route-bridge", "b"})
    is_router = bool(caps & {"router", "r"})
    # Telefoni e access point annunciano anche "Bridge" (inoltrano il PC o
    # la rete radio): guardarli dopo il bridge faceva di un telefono non
    # Cisco ("B,T") uno switch, e il crawl ci si collegava.
    if not is_router and caps & {"telephone", "phone", "t"}:
        return PHONE
    if not is_router and caps & {"wlan-ap", "w"}:
        return AP
    if is_bridge and is_router:
        return L3_SWITCH
    if is_bridge:
        return SWITCH
    if is_router:
        return ROUTER
    if caps & {"host", "station", "s"}:
        return SERVER if re.search(r"vmware|esx|ucs|server", text) else HOST

    # Nessuna capability utile: ultimo tentativo sulla sola platform.
    if re.search(r"c9[2-6]\d\d|ws-c|cat\d{4}|catalyst|cbs\d|sg\d{2,3}|sf\d{2,3}", text):
        return SWITCH
    if re.search(r"asr\d|isr\d|c8\d{3}|csr\d|router", text):
        return ROUTER
    return UNKNOWN


def is_infrastructure(role: str) -> bool:
    return role in INFRASTRUCTURE
