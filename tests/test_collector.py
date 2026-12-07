"""Logica di connessione: protocolli e credenziali provati in ordine.

Nessuna rete viene toccata: `ConnectHandler` e' sostituito da un finto che
decide l'esito in base alla combinazione richiesta.  Quello che si verifica
e' il comportamento che conta in campo:

  * le credenziali si provano una dopo l'altra finche' una funziona;
  * se la porta e' chiusa si passa subito all'altro protocollo, senza
    riprovare le stesse credenziali (sarebbe inutile, e dove c'e' AAA
    accumulare tentativi falliti blocca l'utenza);
  * la credenziale che ha funzionato viene provata per prima sull'apparato
    successivo.
"""

from __future__ import annotations

import ipaddress
import tempfile
import threading
import unittest
from unittest import mock

from pathlib import Path

from netmap import platforms
from netmap.collector import (
    AUTH,
    CONNECT,
    Collector,
    CredentialStore,
    DeviceUnreachable,
    _error_kind,
    strip_ansi,
)
from netmap.demo import cdp_neighbor
from netmap.inventory import Credential, DeviceTarget, DiscoveryConfig
from netmap.model import DeviceFacts, PolledDevice

SAMPLES = Path(__file__).parent / "samples"


class AuthenticationFailed(Exception):
    """Il classificatore guarda il nome del tipo, come fa con netmiko."""


class FakeConnection:
    def __init__(self, **params):
        self.params = params
        self.disconnected = False

    def disconnect(self):
        self.disconnected = True


class FakeHandler:
    """Finto ConnectHandler: registra i tentativi e decide l'esito."""

    def __init__(self, outcomes: dict[tuple[str, str], str]):
        self.outcomes = outcomes
        self.attempts: list[tuple[str, str]] = []

    def __call__(self, **params):
        transport = platforms.TELNET if params["port"] == 23 else platforms.SSH
        username = params["username"]
        self.attempts.append((transport, username))
        verdict = self.outcomes.get((transport, username), "ok")
        if verdict == "auth":
            raise AuthenticationFailed("Authentication to device failed")
        if verdict == "refused":
            raise ConnectionRefusedError(
                "[WinError 10061] Rifiuto persistente del computer di destinazione"
            )
        return FakeConnection(**params)


def build(outcomes, credentials, transports=platforms.TRANSPORTS):
    handler = FakeHandler(outcomes)
    collector = Collector(CredentialStore(credentials), DiscoveryConfig())
    target = DeviceTarget(host="10.10.10.11", transports=transports)
    return handler, collector, target


UNO = Credential("uno", "aaa", label="uno")
DUE = Credential("due", "bbb", label="due")


class TestClassificazioneErrori(unittest.TestCase):
    def test_autenticazione(self):
        self.assertEqual(_error_kind(AuthenticationFailed("no")), AUTH)

    def test_connessione_rifiutata(self):
        self.assertEqual(_error_kind(ConnectionRefusedError("10061")), CONNECT)
        self.assertEqual(_error_kind(OSError("[WinError 10061] rifiuto persistente")), CONNECT)
        self.assertEqual(_error_kind(OSError("connection timed out")), CONNECT)


class TestFallback(unittest.TestCase):
    def test_passa_alla_credenziale_successiva(self):
        handler, collector, target = build({(platforms.SSH, "uno"): "auth"}, [UNO, DUE])
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.credential.username, "due")
        self.assertEqual(handler.attempts, [(platforms.SSH, "uno"), (platforms.SSH, "due")])

    def test_porta_chiusa_cambia_protocollo_senza_riprovare(self):
        """E' il caso dello switch che ha solo telnet: su SSH la porta e'
        chiusa, e insistere con le altre credenziali non servirebbe."""
        outcomes = {
            (platforms.SSH, "uno"): "refused",
            (platforms.SSH, "due"): "refused",
        }
        handler, collector, target = build(outcomes, [UNO, DUE])
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.transport, platforms.TELNET)
        self.assertEqual(
            handler.attempts,
            [(platforms.SSH, "uno"), (platforms.TELNET, "uno")],
            "dopo un rifiuto di connessione non si riprovano le altre credenziali",
        )

    def test_ricorda_la_credenziale_che_funziona(self):
        """Sulla rete vera le credenziali sono quasi sempre le stesse."""
        handler, collector, target = build({(platforms.SSH, "uno"): "auth"}, [UNO, DUE])
        with mock.patch("netmiko.ConnectHandler", handler):
            collector._open(target)
            handler.attempts.clear()
            collector._open(DeviceTarget(host="10.10.10.12"))
        self.assertEqual(
            handler.attempts, [(platforms.SSH, "due")],
            "la seconda volta si parte dalla credenziale gia' valida",
        )

    def test_credenziali_del_singolo_apparato_hanno_la_precedenza(self):
        handler, collector, target = build({}, [UNO])
        target.credentials = [DUE]
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.credential.username, "due")
        self.assertEqual(handler.attempts, [(platforms.SSH, "due")])

    def test_solo_telnet_non_tocca_ssh(self):
        handler, collector, target = build({}, [UNO], transports=(platforms.TELNET,))
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.transport, platforms.TELNET)
        self.assertEqual(handler.attempts, [(platforms.TELNET, "uno")])

    def test_telnet_per_primo_non_tocca_ssh(self):
        """Il caso del negozio: su SSH la porta risponde ma nessuna
        credenziale entra, e si spendono tre autenticazioni fallite per
        apparato prima di arrivare al telnet, che invece funziona."""
        handler, collector, target = build(
            {(platforms.TELNET, "uno"): "auth"}, [UNO, DUE],
            transports=platforms.TRANSPORTS_TELNET_FIRST,
        )
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.transport, platforms.TELNET)
        self.assertEqual(session.credential.username, "due")
        self.assertEqual(
            handler.attempts,
            [(platforms.TELNET, "uno"), (platforms.TELNET, "due")],
            "finche' il telnet entra, SSH non si prova nemmeno",
        )

    def test_telnet_per_primo_resta_un_ordine_non_una_restrizione(self):
        """Sullo stesso sito ci sono anche apparati senza telnet: quelli
        devono continuare a rispondere in SSH."""
        handler, collector, target = build(
            {(platforms.TELNET, "uno"): "refused"}, [UNO],
            transports=platforms.TRANSPORTS_TELNET_FIRST,
        )
        with mock.patch("netmiko.ConnectHandler", handler):
            session = collector._open(target)
        self.assertEqual(session.transport, platforms.SSH)
        self.assertEqual(
            handler.attempts, [(platforms.TELNET, "uno"), (platforms.SSH, "uno")]
        )

    def test_errore_riassume_cosa_si_e_provato(self):
        outcomes = {
            (platforms.SSH, "uno"): "auth",
            (platforms.SSH, "due"): "auth",
            (platforms.TELNET, "uno"): "refused",
        }
        handler, collector, target = build(outcomes, [UNO, DUE])
        with mock.patch("netmiko.ConnectHandler", handler):
            with self.assertRaises(DeviceUnreachable) as caught:
                collector._open(target)
        message = str(caught.exception)
        self.assertIn("ssh/uno", message)
        self.assertIn("telnet/uno", message)
        self.assertIn("autenticazione rifiutata", message)


class TestSequenzeAnsi(unittest.TestCase):
    """Il C1300 emette `ESC[K` anche in sessione non interattiva.

    netmiko le filtra solo per i driver che le dichiarano: col driver IOS
    finiscono nel dato, e un prompt sporco diventa il nome del nodo, poi
    finisce nei CSV e nel disegno.
    """

    def test_prompt(self):
        self.assertEqual(strip_ansi("\x1b[KLAB-101-SW03#"), "LAB-101-SW03#")

    def test_colori_e_titolo_finestra(self):
        self.assertEqual(strip_ansi("\x1b[1;32mUp\x1b[0m"), "Up")
        self.assertEqual(strip_ansi("\x1b]0;titolo\x07testo"), "testo")

    def test_testo_pulito_resta_intatto(self):
        self.assertEqual(strip_ansi("Device-ID: LAB-101-SW04"), "Device-ID: LAB-101-SW04")


class MuteConnection:
    """Driver sbagliato: la sessione resta disallineata e tutto va in timeout."""

    def __init__(self, **params):
        self.params = params

    def send_command(self, command, **kwargs):
        raise TimeoutError("pattern not detected in output")

    def find_prompt(self):
        return "\x1b[KLAB-101-SW03#"

    def disconnect(self):
        pass


class SmbConnection:
    """Driver giusto: risponde con l'output vero dell'apparato."""

    OUTPUTS = {
        "show version": "smb_c1300_version.txt",
        "show cdp neighbors detail": "smb_c1300_cdp_detail.txt",
        "show lldp neighbors": "smb_c1300_lldp_brief.txt",
        "show interfaces status": "smb_c1300_interfaces_status.txt",
    }

    def __init__(self, **params):
        self.params = params
        self.commands: list[str] = []

    def send_command(self, command, **kwargs):
        self.commands.append(command)
        name = self.OUTPUTS.get(command)
        if name:
            return (SAMPLES / name).read_text(encoding="utf-8")
        return "% Unrecognized command"

    def find_prompt(self):
        return "LAB-101-SW03#"

    def disconnect(self):
        pass


class SwitchingHandler:
    """Restituisce la connessione muta finche' non si chiede il driver SMB."""

    def __init__(self):
        self.drivers: list[str] = []
        self.smb: SmbConnection | None = None

    def __call__(self, **params):
        driver = params["device_type"]
        self.drivers.append(driver)
        if driver == "cisco_s300":
            self.smb = SmbConnection(**params)
            return self.smb
        return MuteConnection(**params)


class TestRipiegoSuSmallBusiness(unittest.TestCase):
    """Il caso del C1300 visto in campo.

    Con il driver IOS l'apparato si connette ma non risponde a niente, e il
    riconoscimento della piattaforma non puo' scattare perche' si basa su
    `show version`, che e' proprio il comando andato in timeout.  Senza un
    secondo tentativo l'apparato resta in mappa vuoto, e con lui spariscono
    i vicini che solo lui conosce.
    """

    def _poll(self):
        handler = SwitchingHandler()
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        target = DeviceTarget(host="10.10.10.13", transports=(platforms.SSH,))
        with mock.patch("netmiko.ConnectHandler", handler):
            device = collector.poll(target)
        return handler, device

    def test_riprova_col_driver_small_business(self):
        handler, device = self._poll()
        self.assertEqual(handler.drivers, ["cisco_ios", "cisco_s300"])
        self.assertTrue(device.reachable)

    def test_raccoglie_i_dati_al_secondo_tentativo(self):
        _handler, device = self._poll()
        self.assertEqual(device.facts.os, platforms.SMB)
        self.assertEqual(device.facts.version, "4.1.9.94")
        self.assertEqual(device.facts.hostname, "LAB-101-SW03")
        self.assertEqual(device.error, "")

    def test_hostname_senza_sequenze_di_escape(self):
        _handler, device = self._poll()
        self.assertNotIn("\x1b", device.facts.hostname)
        self.assertFalse(device.facts.hostname.startswith("["))

    def test_trova_i_vicini_che_solo_lui_conosce(self):
        _handler, device = self._poll()
        nomi = {neighbor.remote_name for neighbor in device.neighbors}
        self.assertIn("LAB-101-SW04", nomi, "lo switch che nessun altro annuncia")
        self.assertIn("LAB-101-SW01", nomi)

    def test_usa_i_comandi_della_famiglia_giusta(self):
        handler, _device = self._poll()
        self.assertIsNotNone(handler.smb)
        # Niente spanning-tree: sul small business quel comando non esiste.
        self.assertNotIn("show spanning-tree root", handler.smb.commands)
        self.assertIn("show cdp neighbors detail", handler.smb.commands)


class Ios2960Connection:
    """IOS che nel "detail" dell'LLDP non dice la porta locale.

    Tutto il resto risponde "comando non valido": qui interessa solo la
    strada dell'LLDP.
    """

    OUTPUTS = {
        "show version": "ios_version.txt",
        "show lldp neighbors detail": "ios2960_lldp_detail_no_local_intf.txt",
        "show lldp neighbors": "ios2960_lldp_brief.txt",
    }

    def __init__(self, **params):
        self.params = params
        self.commands: list[str] = []

    def send_command(self, command, **kwargs):
        self.commands.append(command)
        name = self.OUTPUTS.get(command)
        if name:
            return (SAMPLES / name).read_text(encoding="utf-8")
        return "% Invalid input detected at '^' marker."

    def find_prompt(self):
        return "LAB-102-SW03#"

    def disconnect(self):
        pass


class IosNormaleConnection(Ios2960Connection):
    """IOS che la porta locale la stampa, come la maggioranza."""

    OUTPUTS = {
        "show version": "ios_version.txt",
        "show lldp neighbors detail": "ios_lldp_detail.txt",
        "show lldp neighbors": "ios2960_lldp_brief.txt",
    }


class TestLldpSenzaPortaLocale(unittest.TestCase):
    """Il caso visto in campo su due 2960.

    `show lldp neighbors detail` elenca i vicini ma non dice su quale porta
    stanno, e un link senza il capo da cui parte non si puo' disegnare:
    senza leggere anche la tabella l'intero LLDP va perso, e con lui i
    vicini che il CDP non annuncia come i firewall Meraki.
    """

    def _poll(self, driver=Ios2960Connection):
        aperte: list[Ios2960Connection] = []

        def handler(**params):
            aperte.append(driver(**params))
            return aperte[-1]

        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        target = DeviceTarget(
            host="10.10.20.13", os=platforms.IOS, transports=(platforms.SSH,)
        )
        with mock.patch("netmiko.ConnectHandler", handler):
            device = collector.poll(target)
        return aperte[0], device

    def test_chiede_anche_la_tabella(self):
        connessione, _device = self._poll()
        self.assertIn("show lldp neighbors detail", connessione.commands)
        self.assertIn("show lldp neighbors", connessione.commands)

    def test_i_firewall_si_vedono(self):
        _connessione, device = self._poll()
        porte = {n.remote_name: n.local_interface for n in device.neighbors}
        self.assertEqual(porte.get("MX67-01.LAB-102"), "FastEthernet0/2")
        self.assertEqual(porte.get("MX67-02.LAB-102"), "FastEthernet0/3")

    def test_dove_la_porta_locale_c_e_non_manda_il_comando_in_piu(self):
        """Un comando in piu' per apparato, su una rete grande, si sente."""
        connessione, device = self._poll(IosNormaleConnection)
        self.assertIn("show lldp neighbors detail", connessione.commands)
        self.assertNotIn("show lldp neighbors", connessione.commands)
        self.assertTrue(device.neighbors)


class TestConnessoMaMuto(unittest.TestCase):
    def test_segnalato_invece_di_sembrare_riuscito(self):
        """Un apparato che si connette e non risponde a nulla non deve
        comparire indistinguibile da uno andato a buon fine."""
        def only_mute(**params):
            return MuteConnection(**params)

        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        target = DeviceTarget(host="10.10.10.13", os=platforms.IOS,
                              transports=(platforms.SSH,))
        with mock.patch("netmiko.ConnectHandler", only_mute):
            device = collector.poll(target)
        self.assertTrue(device.reachable)
        self.assertIn("nessun comando", device.error)


class TestInterruzione(unittest.TestCase):
    """Il pulsante Interrompi deve avere effetto subito.

    Impedire solo i prossimi apparati non basta: i comandi in corso hanno
    un timeout di lettura di decine di secondi e con otto connessioni in
    parallelo l'attesa e' lunga.  Si chiudono i socket aperti, cosi' le
    letture falliscono e ogni apparato si chiude da solo.
    """

    def test_chiude_le_connessioni_aperte(self):
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        aperta = FakeConnection()
        collector._register(aperta)

        collector._finished.clear()
        watcher = threading.Thread(target=collector._watch_cancel, daemon=True)
        watcher.start()
        collector.cancel.set()
        watcher.join(timeout=5)

        self.assertFalse(watcher.is_alive())
        self.assertTrue(aperta.disconnected)

    def test_non_invia_altri_comandi_dopo_l_interruzione(self):
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        collector.cancel.set()
        connessione = SmbConnection()
        self.assertEqual(collector._run(connessione, ("show version",), "10.0.0.1"), "")
        self.assertEqual(connessione.commands, [])

    def test_il_sorvegliante_si_ferma_a_scansione_finita(self):
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        collector._finished.clear()
        watcher = threading.Thread(target=collector._watch_cancel, daemon=True)
        watcher.start()
        collector._finished.set()
        watcher.join(timeout=5)
        self.assertFalse(watcher.is_alive(), "non deve restare un thread per scansione")


class TestPollInterrotto(unittest.TestCase):
    def test_non_si_collega_se_la_scansione_e_stata_interrotta(self):
        handler, collector, target = build({}, [UNO])
        collector.cancel.set()
        with mock.patch("netmiko.ConnectHandler", handler):
            device = collector.poll(target)
        self.assertFalse(device.reachable)
        self.assertEqual(handler.attempts, [], "non deve aprire nessuna connessione")


def con_vicino(host: str, vicino_ip: str) -> PolledDevice:
    """Un apparato gia' interrogato che annuncia uno switch."""
    device = PolledDevice(host=host, facts=DeviceFacts(hostname=f"SW-{host}"))
    device.neighbors = [
        cdp_neighbor(
            "Gi1/0/1", "VICINO-" + vicino_ip.replace(".", "-"), "Gi0/1",
            remote_capabilities=["switch"], remote_mgmt_ips=[vicino_ip],
        )
    ]
    return device


class TestCrawlEredita(unittest.TestCase):
    """Che cosa passa da un apparato ai vicini che scopre.

    Il crawl prendeva come modello il primo apparato del livello: i vicini
    ereditavano le sue credenziali proprie (quelle di un firewall, magari)
    e il suo protocollo, anche se li aveva annunciati un altro seed.
    """

    def _crawl(self, seeds, polled):
        collector = Collector(
            CredentialStore([UNO]),
            DiscoveryConfig(
                crawl=True, max_depth=1,
                allowed_subnets=[ipaddress.ip_network("10.0.0.0/8")],
            ),
        )
        chiesti: list[DeviceTarget] = []

        def finto_poll(target):
            chiesti.append(target)
            return polled.get(target.host, PolledDevice(host=target.host))

        with mock.patch.object(collector, "poll", finto_poll):
            collector.collect(seeds)
        return {target.host: target for target in chiesti}

    def test_le_credenziali_proprie_non_passano_ai_vicini(self):
        firewall = DeviceTarget(host="10.0.0.1", credentials=[DUE])
        chiesti = self._crawl([firewall], {"10.0.0.1": con_vicino("10.0.0.1", "10.0.0.5")})
        self.assertEqual(chiesti["10.0.0.5"].credentials, [])

    def test_ogni_vicino_eredita_dal_suo_seed(self):
        telnet = DeviceTarget(host="10.0.0.1", transports=(platforms.TELNET,))
        ssh = DeviceTarget(host="10.0.0.2", transports=(platforms.SSH,), port=2222)
        chiesti = self._crawl(
            [telnet, ssh],
            {
                "10.0.0.1": con_vicino("10.0.0.1", "10.0.0.11"),
                "10.0.0.2": con_vicino("10.0.0.2", "10.0.0.22"),
            },
        )
        self.assertEqual(chiesti["10.0.0.11"].transports, (platforms.TELNET,))
        self.assertIsNone(chiesti["10.0.0.11"].port)
        self.assertEqual(chiesti["10.0.0.22"].transports, (platforms.SSH,))
        self.assertEqual(chiesti["10.0.0.22"].port, 2222)

    def test_due_switch_annunciati_col_mac_si_seguono_entrambi(self):
        """Tagliati al primo punto erano entrambi "88ae": il secondo passava
        per gia' visto e non veniva interrogato."""
        seed = PolledDevice(host="10.0.0.1", facts=DeviceFacts(hostname="SW-CORE"))
        seed.neighbors = [
            cdp_neighbor("Gi1/0/1", "88ae.dd00.1019", "Gi0/1",
                         remote_capabilities=["switch"], remote_mgmt_ips=["10.0.0.5"]),
            cdp_neighbor("Gi1/0/2", "88ae.dd00.1010", "Gi0/1",
                         remote_capabilities=["switch"], remote_mgmt_ips=["10.0.0.6"]),
        ]
        chiesti = self._crawl([DeviceTarget(host="10.0.0.1")], {"10.0.0.1": seed})
        self.assertIn("10.0.0.5", chiesti)
        self.assertIn("10.0.0.6", chiesti)

    def test_lo_stesso_seed_scritto_due_volte_si_interroga_una_volta(self):
        """-s ripetuto, o un -s che e' gia' nell'inventario: due sessioni
        parallele sullo stesso apparato e due copie dello stesso dato."""
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        chiesti: list[str] = []

        def finto_poll(target):
            chiesti.append(target.host)
            return PolledDevice(host=target.host)

        with mock.patch.object(collector, "poll", finto_poll):
            raccolti = collector.collect(
                [DeviceTarget(host="10.0.0.1"), DeviceTarget(host="10.0.0.1 ")]
            )
        self.assertEqual(chiesti, ["10.0.0.1"])
        self.assertEqual(len(raccolti), 1)


class ReadTimeout(Exception):
    """Il nome conta: il collector riconosce i timeout di netmiko cosi'."""


class CdpInTimeoutConnection(Ios2960Connection):
    """Risponde a tutto tranne al CDP, che non arriva in fondo."""

    def send_command(self, command, **kwargs):
        if command == "show cdp neighbors detail":
            self.commands.append(command)
            raise ReadTimeout("Pattern not detected")
        return super().send_command(command, **kwargs)


class TestComandiFalliti(unittest.TestCase):
    def test_un_timeout_finisce_nell_errore_dell_apparato(self):
        """Un timeout non e' un "non supportato": i vicini CDP c'erano e
        mancano.  Prima finiva solo nel registro, e in mappa lo switch
        sembrava a posto con meno collegamenti."""
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        target = DeviceTarget(host="10.10.20.13", os=platforms.IOS,
                              transports=(platforms.SSH,))
        with mock.patch("netmiko.ConnectHandler", CdpInTimeoutConnection):
            device = collector.poll(target)
        self.assertTrue(device.reachable)
        self.assertIn("show cdp neighbors detail", device.error)
        self.assertTrue(device.neighbors, "l'LLDP e' arrivato e resta")

    def test_un_comando_rifiutato_non_e_un_errore(self):
        """Ios2960Connection rifiuta quasi tutto con "% Invalid input":
        su quella piattaforma quei comandi non esistono, e non e' un guasto."""
        collector = Collector(CredentialStore([UNO]), DiscoveryConfig())
        target = DeviceTarget(host="10.10.20.13", os=platforms.IOS,
                              transports=(platforms.SSH,))
        with mock.patch("netmiko.ConnectHandler", Ios2960Connection):
            device = collector.poll(target)
        self.assertEqual(device.error, "")

    def test_cartella_raw_sbagliata_non_rompe_la_raccolta(self):
        """Un percorso impossibile in --save-raw faceva fallire ogni
        apparato al primo comando, con un errore che non era suo."""
        with tempfile.TemporaryDirectory() as folder:
            un_file = Path(folder) / "file"
            un_file.write_text("x", encoding="utf-8")
            collector = Collector(
                CredentialStore([UNO]), DiscoveryConfig(), raw_dir=un_file / "raw"
            )
            collector._save_raw("10.0.0.1", "show version", "testo")


class TestPasswordNeiMessaggi(unittest.TestCase):
    def test_la_password_non_finisce_nell_errore(self):
        """In telnet un timeout di login riporta il contenuto della
        sessione: se l'apparato fa l'eco, dentro c'e' la password."""
        segreta = Credential("admin", "S3greto!Lungo", "Enable#Segreta", label="admin")

        def eco(**params):
            raise OSError(
                f"Login fallito. Buffer: Password: {params['password']} "
                f"enable {params['secret']}"
            )

        collector = Collector(CredentialStore([segreta]), DiscoveryConfig())
        messaggi: list[str] = []
        collector.log = messaggi.append
        target = DeviceTarget(host="10.0.0.1", transports=(platforms.TELNET,))
        with mock.patch("netmiko.ConnectHandler", eco):
            with self.assertRaises(DeviceUnreachable) as caught:
                collector._open(target)
        testo = str(caught.exception) + "\n".join(messaggi)
        self.assertNotIn("S3greto!Lungo", testo)
        self.assertNotIn("Enable#Segreta", testo)
        self.assertIn("****", testo)


if __name__ == "__main__":
    unittest.main()
