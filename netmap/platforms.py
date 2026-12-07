"""Comandi e driver per famiglia software Cisco.

Ogni slot e' una tupla di comandi candidati: il collector li prova in ordine
e si fermano al primo che non torna un errore di sintassi.  Serve perche' le
stesse informazioni hanno nomi diversi fra piattaforme (`show interfaces
status` su IOS e' `show interface status` su NX-OS) e perche' sugli apparati
small business alcuni comandi "detail" semplicemente non esistono.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

IOS = "ios"
NXOS = "nxos"
IOSXR = "iosxr"
SMB = "smb"
AUTO = "auto"

OS_FAMILIES = (IOS, NXOS, IOSXR, SMB)

SSH = "ssh"
TELNET = "telnet"
TRANSPORT_AUTO = "auto"
TRANSPORT_TELNET_FIRST = "telnet-ssh"
TRANSPORTS = (SSH, TELNET)

#: L'ordine inverso, da chiedere apparato per apparato.
#:
#: Serve dove SSH e' aperto ma non autentica: sui 2960 di un negozio la
#: porta 22 risponde e rifiuta tutte le credenziali, e solo il telnet
#: funziona.  Provando prima SSH si spendono tre autenticazioni fallite per
#: apparato, che sono tempo perso e, dove c'e' un AAA che conta i
#: tentativi, un modo di farsi bloccare l'utenza.
TRANSPORTS_TELNET_FIRST = (TELNET, SSH)

#: Mappa verso i driver netmiko, per trasporto.
NETMIKO_DEVICE_TYPE = {
    IOS: "cisco_ios",
    NXOS: "cisco_nxos",
    IOSXR: "cisco_xr",
    SMB: "cisco_s300",
}

NETMIKO_TELNET_DEVICE_TYPE = {
    IOS: "cisco_ios_telnet",
    NXOS: "cisco_nxos_telnet",
    IOSXR: "cisco_xr_telnet",
    SMB: "cisco_s300_telnet",
}

DEFAULT_PORT = {SSH: 22, TELNET: 23}


@dataclass(frozen=True)
class CommandSet:
    """I comandi read-only da eseguire su un apparato."""

    cdp: tuple[str, ...]
    lldp: tuple[str, ...]
    version: tuple[str, ...]

    lldp_brief: tuple[str, ...] = ()
    """Tabella di `show lldp neighbors`, letta solo quando serve.

    Diverse versioni IOS stampano i blocchi di `show lldp neighbors detail`
    senza la riga "Local Intf", cioe' senza dire su quale porta si trova il
    vicino: visto su 2960 con 12.2(50)SE4 e 12.2(55)SE7.  La tabella quella
    colonna ce l'ha sempre, e serve a rimetterla.
    """

    interfaces: tuple[str, ...] = ()
    aggregates: tuple[str, ...] = ()
    stp_root: tuple[str, ...] = ()
    inventory: tuple[str, ...] = ()


COMMANDS: dict[str, CommandSet] = {
    IOS: CommandSet(
        cdp=("show cdp neighbors detail",),
        lldp=("show lldp neighbors detail",),
        lldp_brief=("show lldp neighbors",),
        version=("show version",),
        interfaces=("show interfaces status",),
        aggregates=("show etherchannel summary",),
        stp_root=("show spanning-tree root",),
        inventory=("show inventory",),
    ),
    NXOS: CommandSet(
        cdp=("show cdp neighbors detail",),
        lldp=("show lldp neighbors detail",),
        lldp_brief=("show lldp neighbors",),
        version=("show version",),
        interfaces=("show interface status",),
        aggregates=("show port-channel summary",),
        stp_root=("show spanning-tree root",),
        inventory=("show inventory",),
    ),
    IOSXR: CommandSet(
        cdp=("show cdp neighbors detail",),
        lldp=("show lldp neighbors detail",),
        lldp_brief=("show lldp neighbors",),
        version=("show version",),
        interfaces=("show interfaces description",),
        aggregates=("show bundle brief",),
        stp_root=(),
        inventory=("show inventory",),
    ),
    SMB: CommandSet(
        # Su CBS/SG il "detail" non e' sempre implementato: si ricade sulla
        # tabella, che per la topologia e' comunque sufficiente.
        cdp=("show cdp neighbors detail", "show cdp neighbors"),
        lldp=("show lldp neighbors detail", "show lldp neighbors"),
        lldp_brief=("show lldp neighbors",),
        version=("show version", "show system"),
        interfaces=("show interfaces status",),
        aggregates=("show interfaces port-channel",),
        stp_root=(),
        inventory=("show inventory",),
    ),
}

#: Guardia di sicurezza: nessun comando fuori da questo elenco viene inviato.
ALLOWED_COMMAND_PREFIXES = ("show ",)

# Messaggi d'errore che non cominciano con '%'.  Quelli che cominciano con
# '%' sono gia' coperti dalla regola generale in `looks_like_error`.
_ERROR_MARKERS = (
    "invalid input",
    "incomplete command",
    "ambiguous command",
    "unknown command",
    "unrecognized command",
    "invalid command",
    "permission denied",
    "authorization failed",
    "syntax error",
    "command not found",
    "no such command",
    "wrong number of parameters",
    "error: ",
    "cdp is not enabled",
    "lldp is not enabled",
)

_TIER_HINTS: tuple[tuple[str, int], ...] = (
    (r"c9[56]\d\d|n9k|n7k|nexus\s*9|nexus\s*7|asr\s*9|ws-c6[58]|c6[58]\d\d", 0),
    (r"c9[34]\d\d|ws-c45|ws-c3[78]5|c38\d\d|n[35]k|nexus\s*[35]|asr\s*1|isr\s*4|c8[23]\d\d", 1),
    (r"c92\d\d|ws-c29|ws-c35|ws-c2[49]|cbs\d|sg\d{2,3}|sf\d{2,3}|c10[01]0|ie\d{4}", 2),
)


def resolve_family(value: str | None) -> str:
    """Normalizza il nome di famiglia indicato nell'inventario."""
    raw = str(value or AUTO).strip().lower()
    aliases = {
        "ios-xe": IOS,
        "iosxe": IOS,
        "xe": IOS,
        "catalyst": IOS,
        "nx-os": NXOS,
        "nx": NXOS,
        "nexus": NXOS,
        "ios-xr": IOSXR,
        "xr": IOSXR,
        "cbs": SMB,
        "sg": SMB,
        "small-business": SMB,
    }
    raw = aliases.get(raw, raw)
    if raw in OS_FAMILIES or raw == AUTO:
        return raw
    return AUTO


def resolve_transport(value: str | None) -> str:
    """Normalizza il nome di un singolo trasporto.

    `str()` perche' dall'inventario puo' arrivare un numero: `transport: 23`
    e' YAML valido, e diventava un traceback invece del telnet.
    """
    raw = str(value or SSH).strip().lower()
    return TELNET if raw in {TELNET, "tn", "23"} else SSH


def resolve_transports(value) -> tuple[str, ...]:
    """Ordine in cui provare i protocolli su un apparato.

    `ssh` o `telnet` restringono a quello solo; `telnet-ssh` prova prima il
    telnet e tiene SSH come ripiego; `auto` (il default) e i valori non
    riconosciuti danno entrambi, SSH per primo.  Un elenco (`[telnet, ssh]`
    nell'inventario) vale come scritto, ed e' la forma piu' esplicita.

    Provarli tutti e' quello che serve su un sito reale, dove convivono
    switch vecchi raggiungibili solo in telnet e apparati nuovi che hanno
    solo SSH, e nessuno si ricorda quale sia quale.  Quale dei due provare
    per primo, invece, non si indovina: dipende dal sito, e chi lo conosce
    lo dice (vedi `TRANSPORTS_TELNET_FIRST`).
    """
    if isinstance(value, (list, tuple, set)):
        found = tuple(dict.fromkeys(resolve_transport(item) for item in value))
        return found or TRANSPORTS
    raw = str(value or TRANSPORT_AUTO).strip().lower()
    if raw in {SSH, "22"}:
        return (SSH,)
    if raw in {TELNET, "tn", "23"}:
        return (TELNET,)
    # Piu' nomi in una stringa sola: "telnet-ssh" dalla riga di comando,
    # "telnet, ssh" scritto a mano nell'inventario.  Senza questo finivano
    # nel ramo di sotto, che da' sempre SSH per primo: l'ordine chiesto
    # veniva ignorato in silenzio, che e' il peggiore dei modi.
    parts = [part for part in re.split(r"[\s,;+/|-]+", raw) if part]
    if len(parts) > 1:
        found = tuple(dict.fromkeys(resolve_transport(part) for part in parts))
        return found or TRANSPORTS
    return TRANSPORTS


def transports_name(transports) -> str:
    """Il nome con cui si chiede questo ordine: l'inverso di sopra.

    Serve a chi deve riscrivere la scelta (l'inventario esportato dalla
    finestra, la tendina che si riapre su un inventario importato) senza
    tenere da parte una seconda mappa che prima o poi divergera'.
    """
    found = tuple(transports or ())
    if found == (SSH,):
        return SSH
    if found == (TELNET,):
        return TELNET
    if found == TRANSPORTS_TELNET_FIRST:
        return TRANSPORT_TELNET_FIRST
    return TRANSPORT_AUTO


def device_type(family: str, transport: str = SSH) -> str:
    """Driver netmiko per la coppia famiglia/trasporto."""
    if resolve_transport(transport) == TELNET:
        return NETMIKO_TELNET_DEVICE_TYPE.get(family, NETMIKO_TELNET_DEVICE_TYPE[IOS])
    return NETMIKO_DEVICE_TYPE.get(family, NETMIKO_DEVICE_TYPE[IOS])


def default_port(transport: str) -> int:
    return DEFAULT_PORT[resolve_transport(transport)]


def command_set(family: str) -> CommandSet:
    return COMMANDS.get(family, COMMANDS[IOS])


def is_command_allowed(command: str) -> bool:
    """True solo per i comandi di lettura previsti.

    Un a capo dentro il comando ne farebbe due, e il secondo passerebbe
    senza controllo: oggi i comandi sono tutti costanti di questo modulo,
    ma il cancello deve reggere anche il giorno in cui qualcuno ci passa
    un testo costruito.
    """
    if "\n" in command or "\r" in command:
        return False
    return command.strip().lower().startswith(ALLOWED_COMMAND_PREFIXES)


def looks_like_error(output: str | None) -> bool:
    """Riconosce le risposte di errore della CLI.

    Serve per capire se un comando candidato va scartato in favore del
    successivo, senza far fallire l'intera raccolta.  Due accorgimenti, e
    sono tutti e due nati da casi veri:

    * **si guardano solo le prime righe.**  Cisco mette gli errori in testa,
      mentre cercare i marcatori in tutto l'output significa buttare via un
      `show cdp neighbors detail` buono perche' a meta' pagina c'era la
      descrizione di una porta che diceva "link error: controllare il cavo";
    * **una riga che comincia con `%` e' un errore**, qualunque cosa dica.
      L'elenco dei messaggi non si riesce a tenere completo: un C1300
      risponde `% Wrong number of parameters or invalid range`, che non
      somiglia a nessuno degli altri, e senza questa regola il comando
      risultava riuscito e il ripiego non scattava mai.
    """
    if output is None:
        return True
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    if not lines:
        return False  # output vuoto e' legittimo: nessun vicino
    for line in lines[:3]:
        if line.startswith("%"):
            return True
        low = line.lower()
        if any(marker in low for marker in _ERROR_MARKERS):
            return True
    return False


def tier_hint(platform: str) -> int | None:
    """Livello suggerito dal modello hardware, oppure None se sconosciuto."""
    text = (platform or "").lower()
    if not text:
        return None
    for pattern, tier in _TIER_HINTS:
        if re.search(pattern, text):
            return tier
    return None
