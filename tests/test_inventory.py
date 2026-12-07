"""Inventario, credenziali e scelta dei protocolli."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netmap import cli, inventory, platforms, roles
from netmap.collector import Collector, CredentialStore
from netmap.inventory import Credential, DeviceTarget, DiscoveryConfig


def write_inventory(text: str) -> Path:
    folder = Path(tempfile.mkdtemp())
    path = folder / "inventory.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def collector() -> Collector:
    return Collector(CredentialStore([Credential("utente", "segreto")]), DiscoveryConfig())


class TestTrasporto(unittest.TestCase):
    def test_default_prova_entrambi(self):
        """Su un sito reale non si sa quale apparato parli quale protocollo."""
        self.assertEqual(platforms.resolve_transports(None), (platforms.SSH, platforms.TELNET))
        self.assertEqual(platforms.resolve_transports("auto"), (platforms.SSH, platforms.TELNET))

    def test_restrizione_a_uno_solo(self):
        self.assertEqual(platforms.resolve_transports("ssh"), (platforms.SSH,))
        self.assertEqual(platforms.resolve_transports("telnet"), (platforms.TELNET,))
        self.assertEqual(platforms.resolve_transports("TELNET"), (platforms.TELNET,))

    def test_lista_mantiene_l_ordine_senza_ripetizioni(self):
        self.assertEqual(
            platforms.resolve_transports(["telnet", "ssh", "telnet"]),
            (platforms.TELNET, platforms.SSH),
        )

    def test_telnet_per_primo_tenendo_ssh_come_ripiego(self):
        """Dove SSH risponde ma non autentica, provarlo per primo costa un
        giro di autenticazioni fallite su ogni apparato."""
        for scritto in ("telnet-ssh", "telnet,ssh", "telnet, ssh", "TELNET-SSH"):
            with self.subTest(scritto=scritto):
                self.assertEqual(
                    platforms.resolve_transports(scritto),
                    (platforms.TELNET, platforms.SSH),
                )
        self.assertEqual(
            platforms.resolve_transports("ssh-telnet"), (platforms.SSH, platforms.TELNET)
        )

    def test_il_trasporto_scritto_come_numero_di_porta(self):
        """`transport: 23` e' YAML valido e arriva come intero: prima era
        un traceback all'apertura dell'inventario."""
        self.assertEqual(platforms.resolve_transports(23), (platforms.TELNET,))
        self.assertEqual(platforms.resolve_transports(22), (platforms.SSH,))
        path = write_inventory(
            """
            devices:
              - host: 10.0.0.1
                transport: 23
            """
        )
        self.assertEqual(inventory.load(path).devices[0].transports, (platforms.TELNET,))

    def test_il_nome_dell_ordine_torna_indietro(self):
        """La finestra riscrive la scelta nell'inventario che esporta: se il
        nome non torna indietro, riaprire quel file cambia l'ordine."""
        for nome in (platforms.TRANSPORT_AUTO, platforms.SSH, platforms.TELNET,
                     platforms.TRANSPORT_TELNET_FIRST):
            with self.subTest(nome=nome):
                self.assertEqual(
                    platforms.transports_name(platforms.resolve_transports(nome)), nome
                )

    def test_driver_per_trasporto(self):
        self.assertEqual(platforms.device_type("ios"), "cisco_ios")
        self.assertEqual(platforms.device_type("ios", "telnet"), "cisco_ios_telnet")
        self.assertEqual(platforms.device_type("nxos", "telnet"), "cisco_nxos_telnet")
        self.assertEqual(platforms.device_type("iosxr", "telnet"), "cisco_xr_telnet")
        self.assertEqual(platforms.device_type("smb", "telnet"), "cisco_s300_telnet")

    def test_porte_standard(self):
        self.assertEqual(platforms.default_port(platforms.SSH), 22)
        self.assertEqual(platforms.default_port(platforms.TELNET), 23)

    def test_la_porta_segue_il_trasporto(self):
        instance = collector()
        credential = Credential("utente", "segreto")
        target = DeviceTarget(host="10.0.0.1")

        ssh = instance._connect_params(target, "cisco_ios", platforms.SSH, credential)
        self.assertEqual(ssh["port"], 22)
        telnet = instance._connect_params(target, "cisco_ios_telnet", platforms.TELNET, credential)
        self.assertEqual(telnet["port"], 23)

    def test_porta_esplicita_vince(self):
        params = collector()._connect_params(
            DeviceTarget(host="10.0.0.1", port=2323),
            "cisco_ios_telnet",
            platforms.TELNET,
            Credential("utente", "segreto"),
        )
        self.assertEqual(params["port"], 2323)


class TestInventario(unittest.TestCase):
    def test_voci_minime_e_forma_breve(self):
        path = write_inventory(
            """
            defaults:
              os: ios
            devices:
              - 10.0.0.1
              - host: 10.0.0.2
                name: SW-DUE
                os: nxos
                tier: 0
            """
        )
        result = inventory.load(path)
        self.assertEqual(len(result.devices), 2)
        self.assertEqual(result.devices[0].host, "10.0.0.1")
        self.assertEqual(result.devices[0].os, platforms.IOS)
        self.assertIsNone(result.devices[0].port, "senza 'port' decide il trasporto")
        self.assertEqual(result.devices[1].os, platforms.NXOS)
        self.assertEqual(result.devices[1].tier, 0)

    def test_trasporto_per_apparato(self):
        """Un sito misto: vecchi switch in telnet, apparati nuovi in SSH."""
        path = write_inventory(
            """
            defaults:
              transport: telnet
            devices:
              - 10.0.0.1
              - host: 10.0.0.2
                transport: ssh
              - host: 10.0.0.3
                transport: auto
            """
        )
        result = inventory.load(path)
        self.assertEqual(result.devices[0].transports, (platforms.TELNET,))
        self.assertEqual(result.devices[1].transports, (platforms.SSH,))
        self.assertEqual(result.devices[2].transports, (platforms.SSH, platforms.TELNET))
        self.assertTrue(
            any("chiaro" in warning for warning in result.warnings),
            "il telnet in chiaro va segnalato",
        )

    def test_ordine_scritto_nell_inventario(self):
        """`telnet-ssh` e la lista sono due modi di dire la stessa cosa, e
        l'avviso scatta: col telnet davanti una connessione in chiaro ci
        sara' di sicuro, non e' piu' un ripiego che spesso non si tenta."""
        path = write_inventory(
            """
            devices:
              - host: 10.0.0.1
                transport: telnet-ssh
              - host: 10.0.0.2
                transports: [telnet, ssh]
            """
        )
        result = inventory.load(path)
        atteso = (platforms.TELNET, platforms.SSH)
        self.assertEqual(result.devices[0].transports, atteso)
        self.assertEqual(result.devices[1].transports, atteso)
        self.assertTrue(any("chiaro" in warning for warning in result.warnings))

    def test_ordine_dei_protocolli_dalla_riga_di_comando(self):
        """Accettare l'opzione non basta: deve arrivare agli apparati."""
        args = cli.build_parser().parse_args(
            ["-s", "10.0.0.1", "--transport", "telnet-ssh"]
        )
        result = cli._build_inventory(args)
        self.assertEqual(
            result.devices[0].transports, (platforms.TELNET, platforms.SSH)
        )
        self.assertTrue(any("chiaro" in warning for warning in result.warnings))

        default = cli._build_inventory(cli.build_parser().parse_args(["-s", "10.0.0.1"]))
        self.assertEqual(
            default.devices[0].transports, (platforms.SSH, platforms.TELNET)
        )
        self.assertFalse(any("chiaro" in warning for warning in default.warnings))

    def test_nessun_avviso_telnet_se_solo_ssh(self):
        path = write_inventory(
            """
            defaults:
              transport: ssh
            devices:
              - 10.0.0.1
            """
        )
        result = inventory.load(path)
        self.assertFalse(any("chiaro" in warning for warning in result.warnings))


class TestCredenziali(unittest.TestCase):
    def test_lista_di_credenziali(self):
        path = write_inventory(
            """
            credentials:
              - username: primo
                password_env: PROVA_UNO
              - username: secondo
                password_env: PROVA_DUE
            devices:
              - 10.0.0.1
            """
        )
        with mock.patch.dict(
            "os.environ", {"PROVA_UNO": "aaa", "PROVA_DUE": "bbb"}, clear=False
        ):
            result = inventory.load(path)
        self.assertEqual([c.username for c in result.credentials], ["primo", "secondo"])
        self.assertEqual([c.password for c in result.credentials], ["aaa", "bbb"])

    def test_credenziale_implicita_dai_defaults(self):
        """Gli inventari scritti prima che esistesse la lista continuano a valere."""
        path = write_inventory(
            """
            defaults:
              username_env: PROVA_UTENTE
              password_env: PROVA_PASSWORD
            devices:
              - 10.0.0.1
            """
        )
        with mock.patch.dict(
            "os.environ", {"PROVA_UTENTE": "svc", "PROVA_PASSWORD": "segreto"}, clear=False
        ):
            result = inventory.load(path)
        self.assertEqual(len(result.credentials), 1)
        self.assertEqual(result.credentials[0].username, "svc")
        self.assertEqual(result.credentials[0].password, "segreto")
        self.assertEqual(result.warnings, [])

    def test_credenziali_del_singolo_apparato(self):
        path = write_inventory(
            """
            credentials:
              - username: globale
                password: comune
            devices:
              - 10.0.0.1
              - host: 10.0.0.2
                username: speciale
                password: suo
            """
        )
        result = inventory.load(path)
        self.assertEqual(result.devices[0].credentials, [])
        self.assertEqual(len(result.devices[1].credentials), 1)
        self.assertEqual(result.devices[1].credentials[0].username, "speciale")

    def test_password_in_chiaro_segnalata(self):
        path = write_inventory(
            """
            devices:
              - host: 10.0.0.1
                password: scrittaqui
            """
        )
        result = inventory.load(path)
        self.assertTrue(any("in chiaro" in warning for warning in result.warnings))

    def test_variabile_mancante_segnalata(self):
        path = write_inventory(
            """
            defaults:
              password_env: PROVA_NON_IMPOSTATA
            devices:
              - 10.0.0.1
            """
        )
        with mock.patch.dict("os.environ", {}, clear=True):
            result = inventory.load(path)
        self.assertTrue(any("PROVA_NON_IMPOSTATA" in warning for warning in result.warnings))


class TestPerimetro(unittest.TestCase):
    def test_senza_reti_dichiarate_non_si_entra_da_nessuna_parte(self):
        self.assertFalse(DiscoveryConfig().allows("10.0.0.1"))

    def test_dentro_e_fuori_perimetro(self):
        path = write_inventory(
            """
            discovery:
              crawl: true
              allowed_subnets:
                - 10.10.10.0/24
              exclude_hosts:
                - 10.10.10.254
              exclude_name_patterns:
                - '^AP-'
            devices:
              - 10.10.10.11
            """
        )
        config = inventory.load(path).discovery
        self.assertTrue(config.allows("10.10.10.12"))
        self.assertFalse(config.allows("10.10.11.1"))
        self.assertFalse(config.allows("non-un-indirizzo"))
        self.assertTrue(config.excluded("10.10.10.254"))
        self.assertTrue(config.excluded("10.10.10.5", "AP-piano-2"))
        self.assertFalse(config.excluded("10.10.10.5", "LAB-101-SW01"))

    def test_subnet_non_valida_segnalata_non_fatale(self):
        path = write_inventory(
            """
            discovery:
              allowed_subnets:
                - 10.0.0.0/8
                - non-una-subnet
            devices:
              - 10.0.0.1
            """
        )
        result = inventory.load(path)
        self.assertEqual(len(result.discovery.allowed_subnets), 1)
        self.assertTrue(any("non valida" in warning for warning in result.warnings))


class TestChiSiSegue(unittest.TestCase):
    """Quali vicini vale la pena interrogare a loro volta."""

    def test_di_norma_solo_l_ossatura(self):
        config = inventory.DiscoveryConfig()
        self.assertTrue(config.follows(roles.SWITCH))
        self.assertTrue(config.follows(roles.FIREWALL))
        self.assertFalse(config.follows(roles.AP))
        self.assertFalse(config.follows(roles.PHONE))

    def test_access_point_su_richiesta(self):
        config = inventory.DiscoveryConfig(poll_access_points=True)
        self.assertTrue(config.follows(roles.AP))
        # L'opzione riguarda gli access point, non tutto il resto: nessuno
        # vuole che la scansione si metta a bussare ai telefoni.
        self.assertFalse(config.follows(roles.PHONE))
        self.assertFalse(config.follows(roles.HOST))
        self.assertFalse(config.follows(roles.UNKNOWN))

    def test_si_legge_dal_file(self):
        path = write_inventory(
            """
            discovery:
              poll_access_points: true
            devices:
              - 10.0.0.1
            """
        )
        self.assertTrue(inventory.load(path).discovery.poll_access_points)


if __name__ == "__main__":
    unittest.main()
