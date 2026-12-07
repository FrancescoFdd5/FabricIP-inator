"""Raccolta via SSH o telnet con netmiko.

Due modalita':

  * **inventario fisso** - si interroga solo quello che c'e' nel file;
  * **crawl dai seed** - si parte da uno o piu' apparati e si segue il grafo
    dei vicini, livello per livello, fino a `max_depth`.

Su un sito reale non si sa in anticipo quale apparato parli SSH e quale solo
telnet, ne' quale password sia stata messa su quale switch.  Per questo ogni
apparato viene provato con piu' protocolli e piu' credenziali, ma con due
cautele che contano:

  * **un rifiuto di connessione interrompe i tentativi su quel protocollo.**
    Se la porta e' chiusa, insistere con altre credenziali non cambia nulla
    e allunga solo i tempi;
  * **la credenziale che funziona viene provata per prima sugli apparati
    successivi.**  Oltre a essere piu' veloce, evita di accumulare tentativi
    di autenticazione falliti, che dove c'e' AAA possono bloccare l'utenza.

Il crawl va tenuto al guinzaglio, perche' un vicino annunciato non e' un
invito a collegarsi.  Le regole sono tre e non si aggirano:

  1. si tenta la connessione solo verso indirizzi dentro `allowed_subnets`,
     e senza reti dichiarate il crawl si rifiuta di partire;
  2. si seguono solo i vicini classificati come apparati di rete - mai
     telefoni, host o stampanti - piu' gli access point, ma solo se sono
     stati chiesti esplicitamente (`poll_access_points`), perche' non
     aggiungono topologia e si va a bussare a decine di radio;
  3. si inviano solo comandi `show`, verificati uno per uno prima di
     spedirli.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from netmap import interfaces, platforms, roles
from netmap.inventory import Credential, DeviceTarget, DiscoveryConfig
from netmap.model import PolledDevice
from netmap.parsers import cdp, facts, lldp

Logger = Callable[[str], None]

#: Tipi di errore, perche' si reagisce in modo diverso.
AUTH = "auth"
CONNECT = "connect"
OTHER = "altro"

# Sequenze di escape ANSI: CSI (colori, cancellazione riga), OSC (titolo
# della finestra) e le fughe semplici.
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")


def strip_ansi(text: str) -> str:
    """Toglie le sequenze di escape dall'output.

    Gli apparati small business le emettono anche in sessione non
    interattiva.  netmiko le filtra solo per i driver che le dichiarano, e
    quando si usa il driver sbagliato finiscono nel dato: un `ESC[K`
    attaccato all'hostname si propaga poi nel nome del nodo, nei CSV e nel
    disegno.  Si ripulisce qui, che e' il punto in cui il testo entra.
    """
    return _ANSI.sub("", text or "")


class CollectorError(RuntimeError):
    """Errore di configurazione della raccolta, non di un singolo apparato."""


class DeviceUnreachable(RuntimeError):
    """Nessuna combinazione di protocollo e credenziali ha funzionato."""


def _error_kind(exc: BaseException) -> str:
    """Distingue "credenziali sbagliate" da "non si arriva proprio".

    E' la distinzione che decide se ha senso provare un'altra credenziale
    oppure se il protocollo e' da scartare del tutto.
    """
    name = type(exc).__name__
    if "Authentication" in name:
        return AUTH
    if isinstance(exc, ConnectionRefusedError):
        return CONNECT
    if "Timeout" in name:
        return CONNECT
    text = str(exc).lower()
    if any(marker in text for marker in ("10061", "10060", "10065", "refus", "rifiut",
                                         "unreachable", "irraggiungibile", "timed out",
                                         "no route", "name or service")):
        return CONNECT
    if "password" in text or "authentication" in text or "login" in text:
        return AUTH
    return OTHER


def _short_error(exc: BaseException) -> str:
    """Riduce le eccezioni di netmiko a un messaggio leggibile.

    netmiko scrive diagnosi su piu' righe, spesso con il suggerimento utile
    non sulla prima: si tengono le prime righe piene invece della sola
    intestazione.
    """
    name = type(exc).__name__
    if "Authentication" in name:
        return "autenticazione rifiutata"
    if "Timeout" in name:
        return "timeout di connessione"
    if isinstance(exc, ConnectionRefusedError):
        return "connessione rifiutata"
    lines = [line.strip() for line in str(exc).strip().splitlines() if line.strip()]
    message = re.sub(r"\s+", " ", " ".join(lines[:4]))
    return message[:400] or name


def _short_name(name: str) -> str:
    """Il nome senza dominio, per riconoscere un apparato gia' visto.

    Un MAC (88ae.dd00.1010) o un IP annunciati al posto del nome restano
    interi: tagliati al primo punto diventavano "88ae", e il secondo
    apparato con lo stesso inizio passava per "gia' visto" e non veniva
    interrogato.  E' la stessa regola che usa la mappa.
    """
    raw = (name or "").strip()
    if interfaces.normalize_mac(raw) or re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", raw):
        return raw
    return raw.split(".")[0]


def _redact(text: str, credential: Credential) -> str:
    """Toglie password e secret da un messaggio d'errore del login.

    In telnet un timeout riporta quello che c'era nella sessione, e un
    apparato che fa l'eco di quello che si digita ci mette dentro la
    password: da li' finirebbe nel registro, nell'errore dell'apparato e
    quindi nel report che si manda via mail.
    """
    for value in (credential.password, credential.secret):
        if value:
            text = text.replace(value, "****")
    return text


class CredentialStore:
    """Le credenziali da provare, con memoria di quella che ha funzionato."""

    def __init__(self, credentials: list[Credential] | None = None) -> None:
        self._credentials = [c for c in (credentials or []) if c.usable] or [Credential()]
        self._preferred: Credential | None = None
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._credentials)

    @property
    def all(self) -> list[Credential]:
        return list(self._credentials)

    def ordered(self) -> list[Credential]:
        """Credenziali in ordine di tentativo: prima quella che gia' funziona."""
        with self._lock:
            preferred = self._preferred
        if preferred is None:
            return list(self._credentials)
        return [preferred, *[c for c in self._credentials if c is not preferred]]

    def remember(self, credential: Credential) -> None:
        with self._lock:
            self._preferred = credential


@dataclass
class _Session:
    """Una connessione aperta e come la si e' ottenuta."""

    connection: object
    transport: str
    credential: Credential
    family: str
    driver: str


class Collector:
    """Interroga gli apparati e restituisce il dato grezzo per ognuno."""

    def __init__(
        self,
        credentials: CredentialStore | list[Credential] | Credential,
        discovery: DiscoveryConfig,
        log: Logger | None = None,
        raw_dir: Path | None = None,
        cancel: threading.Event | None = None,
    ) -> None:
        self.cancel = cancel or threading.Event()
        if isinstance(credentials, CredentialStore):
            self.credentials = credentials
        elif isinstance(credentials, Credential):
            self.credentials = CredentialStore([credentials])
        else:
            self.credentials = CredentialStore(credentials)
        self.discovery = discovery
        self.log: Logger = log or (lambda message: None)
        self.raw_dir = Path(raw_dir) if raw_dir else None
        self._live: set = set()
        self._live_lock = threading.Lock()
        self._finished = threading.Event()

    # ------------------------------------------------------------ interruzione

    def _register(self, connection) -> None:
        with self._live_lock:
            self._live.add(connection)

    def _unregister(self, connection) -> None:
        with self._live_lock:
            self._live.discard(connection)

    def _close_live(self) -> None:
        """Chiude le connessioni aperte adesso, senza aspettare i timeout.

        E' quello che rende utile il pulsante di interruzione: i comandi in
        corso hanno un timeout di lettura di decine di secondi, e con otto
        apparati in parallelo l'attesa sarebbe lunga.  Chiudendo il socket
        la lettura fallisce subito e ogni apparato si chiude da solo.
        """
        with self._live_lock:
            connections = list(self._live)
            self._live.clear()
        for connection in connections:
            try:
                connection.disconnect()
            except Exception:
                pass
        if connections:
            self.log(f"Interrotto: chiuse {len(connections)} connessioni aperte.")

    def _watch_cancel(self) -> None:
        while not self._finished.is_set():
            if self.cancel.wait(0.2):
                self._close_live()
                return

    # ------------------------------------------------------------------ output

    def _save_raw(self, host: str, command: str, output: str) -> None:
        """Salva l'output grezzo di un comando.

        Quando un parser sbaglia su un apparato vero, questo e' il testo che
        serve per correggerlo e per trasformare il caso in un test.
        """
        if not self.raw_dir:
            return
        name = re.sub(r"[^\w.\-]+", "_", host)
        suffix = re.sub(r"[^\w]+", "_", command).strip("_")
        # Anche la creazione della cartella sta nel try: fuori, un percorso
        # sbagliato in --save-raw faceva fallire la raccolta di ogni
        # apparato, che finiva in mappa vuoto e con un errore non suo.
        try:
            self.raw_dir.mkdir(parents=True, exist_ok=True)
            (self.raw_dir / f"{name}__{suffix}.txt").write_text(output, encoding="utf-8")
        except OSError as exc:
            self.log(f"  {host}: output di '{command}' non salvato ({exc})")

    # ------------------------------------------------------------- connessione

    def _connect_params(self, target: DeviceTarget, driver: str,
                        transport: str, credential: Credential) -> dict:
        return {
            "device_type": driver,
            "host": target.host,
            "port": target.port or platforms.default_port(transport),
            "username": credential.username,
            "password": credential.password,
            "secret": credential.secret,
            "conn_timeout": self.discovery.timeout,
            "banner_timeout": max(self.discovery.timeout, 15),
            "auth_timeout": max(self.discovery.timeout, 15),
            "fast_cli": False,
        }

    def _credentials_for(self, target: DeviceTarget) -> tuple[list[Credential], bool]:
        """Credenziali da provare, e se vengono dall'elenco globale.

        Una credenziale valida solo per un apparato non deve diventare
        quella da provare per prima su tutti gli altri: la' fallirebbe e
        basta, aggiungendo un tentativo di autenticazione a vuoto.
        """
        own = [c for c in target.credentials if c.usable]
        if own:
            return own, False
        return self.credentials.ordered(), True

    def _open(self, target: DeviceTarget) -> _Session:
        """Apre la connessione provando protocolli e credenziali in ordine."""
        from netmiko import ConnectHandler

        family = platforms.resolve_family(target.os)
        assumed = family if family != platforms.AUTO else platforms.IOS
        failures: list[str] = []
        credentials, globali = self._credentials_for(target)

        for transport in target.transports:
            if self.cancel.is_set():
                break
            driver = platforms.device_type(assumed, transport)
            for credential in credentials:
                if self.cancel.is_set():
                    break
                params = self._connect_params(target, driver, transport, credential)
                try:
                    connection = ConnectHandler(**params)
                except Exception as exc:
                    kind = _error_kind(exc)
                    motivo = _redact(_short_error(exc), credential)
                    failures.append(f"{transport}/{credential.describe()}: {motivo}")
                    if kind == AUTH:
                        self.log(
                            f"  {target.host}: {transport} con "
                            f"{credential.describe()} rifiutato, provo la credenziale dopo"
                        )
                        continue
                    # Porta chiusa o host non raggiungibile: cambiare
                    # credenziale non servirebbe a niente.
                    self.log(f"  {target.host}: {transport} non utilizzabile ({motivo})")
                    break
                if globali:
                    self.credentials.remember(credential)
                # Il telnet si segnala qui, dove e' appena successo davvero,
                # e non in partenza su ogni apparato che ce l'ha fra i
                # ripieghi possibili.
                nota = " - credenziali in chiaro" if transport == platforms.TELNET else ""
                self.log(
                    f"  {target.host}: connesso in {transport} "
                    f"come {credential.describe()}{nota}"
                )
                return _Session(connection, transport, credential, family, driver)

        raise DeviceUnreachable("; ".join(failures)[:500] or "nessun tentativo possibile")

    def _reconnect(self, target: DeviceTarget, session: _Session, driver: str) -> _Session:
        """Riapre la sessione con un driver diverso.

        Serve per gli apparati small business: il comando per disattivare la
        paginazione non e' lo stesso dell'IOS, e con il driver sbagliato
        l'output dei comandi lunghi arriva spezzato da `--More--`.
        """
        from netmiko import ConnectHandler

        try:
            session.connection.disconnect()
        except Exception:
            pass
        params = self._connect_params(target, driver, session.transport, session.credential)
        connection = ConnectHandler(**params)
        return _Session(connection, session.transport, session.credential, session.family, driver)

    def _enable(self, session: _Session, host: str) -> str:
        """Passa in modalita' privilegiata se c'e' una secret.

        Torna il problema da riportare, o una stringa vuota.  Va richiamata
        anche dopo ogni riconnessione: la sessione nuova riparte non
        privilegiata, e i comandi che servono il livello 15 venivano
        rifiutati senza che si capisse perche'.
        """
        if not session.credential.secret:
            return ""
        try:
            session.connection.enable()
        except Exception as exc:
            problem = f"enable non riuscito ({_redact(_short_error(exc), session.credential)})"
            self.log(f"  {host}: {problem}")
            return problem
        return ""

    def _run(
        self, connection, candidates: tuple[str, ...], host: str,
        problems: list[str] | None = None,
    ) -> str:
        """Esegue il primo comando della lista che la CLI accetta.

        Un comando rifiutato dalla CLI vuol dire "qui non esiste" e si passa
        al successivo.  Uno che non arriva in fondo (timeout, sessione
        caduta) e' un'altra cosa: il dato c'era e manca, e se nessun
        candidato risponde lo si aggiunge a `problems`, che finisce
        nell'errore dell'apparato invece che solo nel registro.
        """
        failed: list[str] = []
        for command in candidates:
            if self.cancel.is_set():
                return ""
            if not platforms.is_command_allowed(command):
                self.log(f"  {host}: comando non consentito, salto '{command}'")
                continue
            try:
                output = connection.send_command(
                    command, read_timeout=self.discovery.read_timeout
                )
            except Exception as exc:
                message = f"'{command}' non eseguito ({_short_error(exc)})"
                self.log(f"  {host}: {message}")
                failed.append(message)
                continue
            output = strip_ansi(output)
            if not platforms.looks_like_error(output):
                self._save_raw(host, command, output or "")
                return output or ""
            # Si salva anche quello rifiutato: quando un comando viene
            # scartato a torto, e' l'unico modo per accorgersene rileggendo.
            self._save_raw(host, command + " (scartato)", output or "")
            self.log(f"  {host}: '{command}' non supportato, provo l'alternativa")
        if problems is not None:
            problems.extend(failed)
        return ""

    # --------------------------------------------------------------- un singolo

    def poll(self, target: DeviceTarget) -> PolledDevice:
        """Raccoglie tutto il raccoglibile da un apparato."""
        device = PolledDevice(host=target.host, depth=target.depth, tier_hint=target.tier)
        if self.cancel.is_set():
            device.reachable = False
            device.error = "scansione interrotta prima di interrogarlo"
            return device
        try:
            session = self._open(target)
        except DeviceUnreachable as exc:
            device.reachable = False
            device.error = str(exc)
            self.log(f"  {target.host}: NON raggiungibile ({device.error})")
            return device
        except Exception as exc:
            device.reachable = False
            device.error = _short_error(exc)
            self.log(f"  {target.host}: NON raggiungibile ({device.error})")
            return device

        # L'interruzione puo' arrivare mentre la connessione si apriva.
        if self.cancel.is_set():
            try:
                session.connection.disconnect()
            except Exception:
                pass
            device.reachable = False
            device.error = "scansione interrotta"
            return device

        family = session.family if session.family != platforms.AUTO else platforms.IOS
        connection = session.connection
        self._register(connection)
        ha_risposto = False
        problems: list[str] = []
        try:
            problems.append(self._enable(session, target.host))

            commands = platforms.command_set(family)
            version_output = self._run(connection, commands.version, target.host, problems)
            automatica = platforms.resolve_family(target.os) == platforms.AUTO

            # Il driver assunto puo' essere cosi' sbagliato da non far
            # passare nemmeno `show version`: sugli apparati small business
            # il comando per togliere la paginazione e' un altro, la
            # sessione resta disallineata e tutto va in timeout.  Prima di
            # arrendersi si riprova con quel driver, che e' l'unico caso in
            # cui la differenza conta davvero.
            if not version_output and automatica:
                alternativo = platforms.device_type(platforms.SMB, session.transport)
                if alternativo != session.driver:
                    self.log(
                        f"  {target.host}: nessuna risposta con {session.driver}, "
                        f"riprovo come small business"
                    )
                    try:
                        self._unregister(connection)
                        session = self._reconnect(target, session, alternativo)
                    except Exception as exc:
                        # La sessione di prima e' gia' chiusa: continuare
                        # voleva dire far fallire ogni comando uno per uno,
                        # con un errore diverso per ciascuno.
                        raise RuntimeError(
                            "riconnessione come small business non riuscita "
                            f"({_short_error(exc)})"
                        ) from exc
                    connection = session.connection
                    self._register(connection)
                    # Quello che e' andato storto nella sessione di prima
                    # (il timeout di `show version`, per cominciare) non
                    # riguarda questa: se adesso risponde, e' tutto a posto.
                    problems.clear()
                    problems.append(self._enable(session, target.host))
                    family = platforms.SMB
                    commands = platforms.command_set(family)
                    version_output = self._run(connection, commands.version, target.host, problems)

            # Riconoscimento della piattaforma dall'output, non da una
            # connessione in piu': funziona anche in telnet, dove non
            # esisterebbe altro modo di indovinarla.
            if automatica:
                detected = facts.detect_family(version_output)
                if detected and detected != family:
                    self.log(f"  {target.host}: piattaforma riconosciuta, {detected}")
                    wanted = platforms.device_type(detected, session.transport)
                    family = detected
                    commands = platforms.command_set(family)
                    if wanted != session.driver:
                        # `show version` e' gia' letto: se la riconnessione
                        # fallisce, l'apparato resta almeno con modello,
                        # seriale e versione invece che vuoto.
                        device.facts = facts.parse_version(version_output, family)
                        self._unregister(connection)
                        session = self._reconnect(target, session, wanted)
                        connection = session.connection
                        self._register(connection)
                        problems.clear()
                        problems.append(self._enable(session, target.host))
                        version_output = self._run(connection, commands.version, target.host, problems)

            device.facts = facts.parse_version(version_output, family)
            device.facts.os = device.facts.os or family
            if not device.facts.hostname:
                device.facts.hostname = self._prompt_hostname(connection)
            if target.name and not device.facts.hostname:
                device.facts.hostname = target.name
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", target.host.strip()):
                device.facts.mgmt_ips = [target.host.strip()]

            cdp_output = self._run(connection, commands.cdp, target.host, problems)
            lldp_output = self._run(connection, commands.lldp, target.host, problems)

            # Se il "detail" elenca vicini senza dire su che porta stanno,
            # da solo e' inutilizzabile: si chiede anche la tabella, che la
            # porta locale la stampa sempre.  Senza questo, su quegli
            # apparati l'intero LLDP va perso, e con lui i vicini che il
            # CDP non vede (i firewall Meraki, per dirne uno).
            lldp_table = ""
            if commands.lldp_brief and lldp.missing_local_ports(lldp_output):
                self.log(
                    f"  {target.host}: l'LLDP non dice la porta locale, "
                    "leggo anche la tabella"
                )
                lldp_table = self._run(connection, commands.lldp_brief, target.host, problems)

            device.neighbors = cdp.parse(cdp_output) + lldp.parse(lldp_output, lldp_table)
            ha_risposto = bool(version_output or cdp_output or lldp_output)

            if self.discovery.collect_interfaces and commands.interfaces:
                device.interfaces = facts.parse_interface_status(
                    self._run(connection, commands.interfaces, target.host, problems)
                )
            if commands.aggregates:
                device.port_channels = facts.parse_aggregates(
                    self._run(connection, commands.aggregates, target.host, problems)
                )
            if commands.inventory:
                device.inventory = facts.parse_inventory(
                    self._run(connection, commands.inventory, target.host, problems)
                )
                # Riempie solo i buchi: `show version` resta la fonte
                # principale, ma su un access point non dice il seriale,
                # che e' poi il motivo per cui ci si collega.
                chassis = facts.chassis_item(device.inventory)
                if chassis:
                    device.facts.serial = device.facts.serial or chassis.serial
                    device.facts.platform = device.facts.platform or chassis.pid

            if self.discovery.collect_stp and commands.stp_root:
                device.stp_root_vlans, device.stp_root_ports = facts.parse_stp_root(
                    self._run(connection, commands.stp_root, target.host, problems)
                )
        except Exception as exc:
            device.error = _short_error(exc)
            self.log(f"  {target.host}: raccolta interrotta ({device.error})")
        finally:
            self._unregister(connection)
            try:
                session.connection.disconnect()
            except Exception:
                pass

        # Connesso ma muto: capita quando il driver non e' quello giusto per
        # la CLI dell'apparato.  Senza dirlo, in mappa comparirebbe un nodo
        # "interrogato" indistinguibile da uno andato bene.
        #
        # Se invece qualcosa ha risposto, un comando andato in timeout non e'
        # un comando che non esiste: i vicini o le porte che doveva dare
        # mancano davvero, e senza dirlo l'apparato sembrerebbe a posto,
        # solo con meno collegamenti.
        problems = [problem for problem in problems if problem]
        if not device.error:
            if not ha_risposto:
                device.error = "connesso, ma nessun comando ha dato risposta"
            elif problems:
                device.error = "; ".join(problems)

        protocols = {neighbor.protocol for neighbor in device.neighbors}
        self.log(
            f"  {device.name}: {len(device.neighbors)} vicini"
            f" ({'+'.join(sorted(protocols)) or 'nessun protocollo'})"
            + (f" - {device.error}" if device.error else "")
        )
        return device

    @staticmethod
    def _prompt_hostname(connection) -> str:
        """Il prompt e' l'ultima rete di sicurezza per l'hostname.

        Su CBS/SG `show version` non riporta il nome dell'apparato, e senza
        hostname la risoluzione d'identita' non ha il suo perno principale.
        """
        try:
            prompt = strip_ansi(connection.find_prompt())
        except Exception:
            return ""
        return prompt.strip().rstrip("#>$").strip().split("(")[0]

    # ------------------------------------------------------------------ insieme

    def _poll_many(self, targets: list[DeviceTarget]) -> list[PolledDevice]:
        if not targets:
            return []
        workers = max(1, min(self.discovery.workers, len(targets)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(self.poll, targets))

    def _identity_keys(self, device: PolledDevice) -> set[str]:
        keys = {device.host.strip().lower()}
        if device.facts.hostname:
            keys.add(_short_name(device.facts.hostname).lower())
        keys |= {ip for ip in device.facts.mgmt_ips}
        return {key for key in keys if key}

    def _crawl_candidates(
        self, device: PolledDevice, visited: set[str], parent: DeviceTarget
    ) -> list[DeviceTarget]:
        """Vicini che vale la pena interrogare, dentro le regole di perimetro.

        Ogni vicino scartato viene contato: quando a fine scansione manca un
        apparato che si sapeva esserci, la domanda e' sempre "perche' non
        l'ha seguito", e la risposta deve essere nel registro.
        """
        found: list[DeviceTarget] = []
        terminali = 0
        senza_indirizzo = 0
        fuori_perimetro: list[str] = []
        filtrati = 0
        gia_visti = 0

        for neighbor in device.neighbors:
            name = _short_name(neighbor.remote_name)
            role = roles.classify(
                neighbor.remote_capabilities, neighbor.remote_platform, neighbor.remote_version
            )
            if not self.discovery.follows(role):
                terminali += 1
                continue
            if self.discovery.excluded("", name):
                filtrati += 1
                continue

            address = next(
                (ip for ip in neighbor.remote_mgmt_ips if self.discovery.allows(ip)), ""
            )
            if not address:
                if neighbor.remote_mgmt_ips:
                    fuori_perimetro.append(
                        f"{name or 'senza nome'} ({'/'.join(neighbor.remote_mgmt_ips)})"
                    )
                else:
                    senza_indirizzo += 1
                continue
            if self.discovery.excluded(address, name):
                filtrati += 1
                continue
            if address.lower() in visited or name.lower() in visited:
                gia_visti += 1
                continue

            visited.add(address.lower())
            if name:
                visited.add(name.lower())
            # Ordine dei protocolli e porta seguono l'apparato che ha
            # annunciato il vicino: sono scelte di sito (--transport,
            # --port).  Le sue credenziali proprie no: valgono per lui solo,
            # e copiarle voleva dire provare la password di un firewall su
            # ogni switch del perimetro, senza mai provare quelle globali.
            found.append(
                DeviceTarget(
                    host=address,
                    name=name,
                    os=platforms.AUTO,
                    transports=parent.transports,
                    port=parent.port,
                    depth=device.depth + 1,
                )
            )

        scartati = [
            f"{len(found)} da interrogare",
            f"{gia_visti} gia' visti" if gia_visti else "",
            f"{terminali} terminali" if terminali else "",
            f"{senza_indirizzo} senza indirizzo di management" if senza_indirizzo else "",
            f"{filtrati} esclusi da filtro" if filtrati else "",
            f"{len(fuori_perimetro)} fuori perimetro" if fuori_perimetro else "",
        ]
        self.log(f"  {device.name}: {', '.join(part for part in scartati if part)}")
        for descrizione in fuori_perimetro:
            self.log(f"    fuori dalle reti consentite: {descrizione}")
        return found

    def collect(self, targets: list[DeviceTarget]) -> list[PolledDevice]:
        """Interroga i seed e, se richiesto, allarga ai vicini."""
        if not targets:
            raise CollectorError("nessun apparato da interrogare")
        if self.discovery.crawl and not self.discovery.allowed_subnets:
            raise CollectorError(
                "il crawl richiede 'allowed_subnets' nell'inventario (oppure --allow): "
                "senza un perimetro dichiarato non si tentano connessioni verso "
                "indirizzi scoperti"
            )

        # Lo stesso indirizzo scritto due volte (due -s uguali, un seed che
        # e' anche nell'inventario) apriva due sessioni in parallelo sullo
        # stesso apparato: autenticazioni doppie e due copie dello stesso
        # dato.  Vale la prima voce, che con -i e -s insieme e' quella
        # dell'inventario, la piu' completa.
        seeds: list[DeviceTarget] = []
        visited: set[str] = set()
        for target in targets:
            host = target.host.strip().lower()
            if host in visited:
                self.log(f"  {target.host}: indicato piu' volte, lo interrogo una volta sola")
                continue
            visited.add(host)
            seeds.append(target)
        for target in seeds:
            if target.name:
                visited.add(target.name.strip().lower())

        # Sorveglia la richiesta di interruzione e chiude i socket aperti,
        # cosi' il pulsante ha effetto subito invece che al prossimo timeout.
        self._finished.clear()
        watcher = threading.Thread(target=self._watch_cancel, daemon=True)
        watcher.start()

        try:
            return self._collect_levels(seeds, visited)
        finally:
            self._finished.set()

    def _collect_levels(
        self, targets: list[DeviceTarget], visited: set[str]
    ) -> list[PolledDevice]:
        collected: list[PolledDevice] = []
        level = targets
        depth = 0
        while level:
            self.log(f"Livello {depth}: {len(level)} apparati")
            polled = self._poll_many(level)
            collected.extend(polled)
            for device in polled:
                visited |= self._identity_keys(device)

            if not self.discovery.crawl or depth >= self.discovery.max_depth:
                break
            if self.cancel.is_set():
                self.log("Scansione interrotta: non si scende ad altri livelli.")
                break
            # Ogni apparato passa le sue scelte ai vicini che annuncia, non
            # quelle del primo del livello: con due seed diversi, i vicini
            # del secondo si collegavano come il primo.  `pool.map` tiene
            # l'ordine, quindi target e risultato vanno a coppie.
            next_level: list[DeviceTarget] = []
            for target, device in zip(level, polled):
                if device.reachable:
                    next_level.extend(self._crawl_candidates(device, visited, target))
            level = next_level
            depth += 1

        return collected
