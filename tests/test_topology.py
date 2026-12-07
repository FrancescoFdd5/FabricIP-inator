"""Verifica della costruzione del grafo sulla rete di esempio.

La rete sta in `netmap/demo.py` ed e' la stessa che genera `--demo`:
piccola, ma contiene di proposito tutti i casi che in campo fanno sbagliare
la mappa (nomi FQDN, link annunciati da due lati con due protocolli,
port-channel, vicini mai interrogati, apparati che non rispondono).
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from unittest import mock

from netmap import roles, runner, topology
from netmap.collector import CollectorError, CredentialStore
from netmap.demo import cdp_neighbor, lldp_neighbor, sample_devices
from netmap.exporters import csv_out, drawio, html
from netmap.inventory import DeviceTarget, DiscoveryConfig
from netmap.model import DeviceFacts, Edge, Node, PolledDevice, Topology


def infra_only() -> topology.BuildOptions:
    """Le opzioni che usa la CLI per default: solo l'ossatura della rete."""
    return topology.BuildOptions(include_roles=set(roles.INFRASTRUCTURE))


def _payload(page: str) -> dict:
    """I dati che la pagina si porta dentro, come li legge il browser."""
    data = re.search(r"window\.NETMAP = (\{.*?\});</script>", page, re.S).group(1)
    return json.loads(data.replace("\\u003c", "<"))


class TestIdentita(unittest.TestCase):
    def test_fqdn_e_hostname_sono_lo_stesso_nodo(self):
        """Il core annuncia SW-DIST-01.corp.local, l'apparato si chiama
        SW-DIST-01: un nodo, non due."""
        result = topology.build(sample_devices(), infra_only())
        labels = sorted(node.label for node in result.nodes.values())
        self.assertEqual(
            labels,
            [
                "10.0.9.99",
                "FW-PERIMETRO-01",
                "SW-ACCESS-01",
                "SW-CORE-01",
                "SW-DIST-01",
                "SW-SMB-MAGAZZINO",
            ],
        )

    def test_nessun_conflitto_su_rete_coerente(self):
        result = topology.build(sample_devices())
        self.assertEqual(result.identity_conflicts, [])

    def test_due_apparati_interrogati_con_lo_stesso_nome(self):
        """Configurazione clonata: stesso hostname, seriali diversi.

        Vale anche per gli apparati interrogati, non solo per quelli
        annunciati dai vicini: prima si fondevano in silenzio e uno dei due
        spariva dalla mappa, insieme ai suoi link.
        """
        devices = sample_devices()
        gemello = PolledDevice(
            host="10.0.0.99",
            facts=DeviceFacts(
                hostname="SW-DIST-01",
                platform="C9300-24T",
                os="ios",
                serial="FOC9999GEMELLO",
                mgmt_ips=["10.0.0.99"],
            ),
        )
        result = topology.build([*devices, gemello], infra_only())
        self.assertTrue(result.identity_conflicts)
        indirizzi = {node.mgmt_ip for node in result.nodes.values()}
        self.assertIn("10.0.0.11", indirizzi)
        self.assertIn("10.0.0.99", indirizzi, "il secondo apparato non deve sparire")
        seriali = {node.serial for node in result.nodes.values() if node.serial}
        self.assertIn("FOC2345X6YZ", seriali)
        self.assertIn("FOC9999GEMELLO", seriali)

    def test_alias_ambiguo_non_fonde_apparati_con_seriali_diversi(self):
        """La fusione a valanga e' il modo tipico in cui la risoluzione
        d'identita' fallisce: due switch diversi che rispondono allo stesso
        nome devono restare separati, e la cosa va segnalata."""
        devices = sample_devices()
        devices[2].neighbors.append(
            cdp_neighbor(
                "GigabitEthernet1/0/30",
                "SW-CORE-01",  # stesso nome del core, ma e' un altro apparato
                "GigabitEthernet0/1",
                remote_platform="WS-C2960-8TC-L",
                remote_capabilities=["Switch"],
                remote_serial="FOC9999ZZZZ",
            )
        )
        result = topology.build(devices, infra_only())
        self.assertTrue(result.identity_conflicts)
        self.assertIn("FOC9999ZZZZ", result.identity_conflicts[0])
        labels = [node.label for node in result.nodes.values()]
        self.assertEqual(labels.count("SW-CORE-01"), 2, "devono restare due nodi distinti")


class TestLink(unittest.TestCase):
    def test_link_confermato_dai_due_lati_con_due_protocolli(self):
        result = topology.build(sample_devices())
        edge = next(e for e in result.edges if {e.a, e.b} == {"SW-DIST-01", "SW-ACCESS-01"})
        self.assertEqual(edge.protocols, {"cdp", "lldp"})
        self.assertTrue(edge.confirmed)
        self.assertEqual(edge.speed, "1000")
        # I due capi descrivono lo stesso cavo con parole diverse ("Uplink
        # distribuzione" di qua, "Accesso piano 2" di la'): si tiene quella
        # dell'estremo che viene prima, cosi' il risultato non dipende
        # dall'ordine in cui gli apparati sono stati interrogati.
        self.assertEqual(edge.description, "Uplink distribuzione")

    def test_port_channel_collassato(self):
        result = topology.build(sample_devices())
        between = [e for e in result.edges if {e.a, e.b} == {"SW-CORE-01", "SW-DIST-01"}]
        self.assertEqual(len(between), 1, "i due cavi del Po1 devono dare un arco solo")
        self.assertEqual(between[0].port_channel, "Port-channel1")
        self.assertEqual(len(between[0].members), 2)
        self.assertTrue(between[0].confirmed)

    def test_porte_fisiche_dell_aggregato_per_lato(self):
        """"Po1" non dice quali cavi lo compongono, e i due capi usano
        numerazioni diverse: ogni lato deve elencare le sue."""
        result = topology.build(sample_devices())
        edge = next(e for e in result.edges if {e.a, e.b} == {"SW-CORE-01", "SW-DIST-01"})
        self.assertEqual(
            sorted(edge.member_ports("SW-CORE-01")), ["Ethernet1/1", "Ethernet1/2"]
        )
        self.assertEqual(
            sorted(edge.member_ports("SW-DIST-01")),
            ["TenGigabitEthernet1/1/1", "TenGigabitEthernet1/1/2"],
        )

    def test_un_link_normale_non_ha_porte_fisiche(self):
        result = topology.build(sample_devices())
        edge = next(e for e in result.edges if {e.a, e.b} == {"SW-DIST-01", "SW-ACCESS-01"})
        self.assertEqual(edge.member_ports("SW-DIST-01"), [])

    def test_senza_collapse_restano_due_archi(self):
        result = topology.build(sample_devices(), topology.BuildOptions(collapse_lag=False))
        between = [e for e in result.edges if {e.a, e.b} == {"SW-CORE-01", "SW-DIST-01"}]
        self.assertEqual(len(between), 2)

    def test_link_visto_da_un_lato_solo(self):
        result = topology.build(sample_devices())
        edge = next(e for e in result.edges if "AP-SALA-RIUNIONI" in {e.a, e.b})
        self.assertFalse(edge.confirmed)
        self.assertEqual(edge.sides, {"SW-ACCESS-01"})

    def test_conteggio_archi_infrastruttura(self):
        result = topology.build(sample_devices(), infra_only())
        self.assertEqual(len(result.edges), 4)

    def test_stessa_porta_stesso_vicino_e_un_cavo_solo(self):
        """Visto in campo su un telefono: il CDP chiama la sua porta
        "Port 1", l'LLDP la chiama "2C5741001027:P1".  E' la stessa presa,
        quindi deve restare un arco solo, non due."""
        devices = sample_devices()
        dist = next(device for device in devices if device.host == "10.0.0.11")
        dist.neighbors.append(
            lldp_neighbor(
                "GigabitEthernet1/0/12",
                "SEP00AABBCCDDEE",
                "00AABBCCDDEE:P1",
                remote_capabilities=["Bridge", "Telephone"],
                remote_mgmt_ips=["10.20.0.55"],
            )
        )
        result = topology.build(devices)
        verso_telefono = [e for e in result.edges if "SEP00AABBCCDDEE" in {e.a, e.b}]
        self.assertEqual(len(verso_telefono), 1)
        edge = verso_telefono[0]
        self.assertEqual(edge.protocols, {"cdp", "lldp"})
        porta_telefono = edge.a_port if edge.a == "SEP00AABBCCDDEE" else edge.b_port
        self.assertEqual(
            porta_telefono, "Port 1", "fra i due nomi si tiene quello piu' leggibile"
        )


class TestFiltri(unittest.TestCase):
    def test_solo_infrastruttura_esclude_i_terminali(self):
        result = topology.build(sample_devices(), infra_only())
        for excluded in ("AP-SALA-RIUNIONI", "SEP00AABBCCDDEE", "esx-node-03", "HP LaserJet M507"):
            self.assertNotIn(excluded, result.nodes)

    def test_include_roles_none_tiene_tutto(self):
        result = topology.build(sample_devices())
        self.assertEqual(result.nodes["AP-SALA-RIUNIONI"].role, roles.AP)
        self.assertEqual(result.nodes["SEP00AABBCCDDEE"].role, roles.PHONE)
        self.assertEqual(result.nodes["esx-node-03"].role, roles.SERVER)

    def test_ruolo_dedotto_dal_nome_quando_manca_la_platform(self):
        """La stampante annuncia il modello nel system name e lascia vuoto
        il campo platform: il nome e' l'unico indizio disponibile."""
        result = topology.build(sample_devices())
        self.assertEqual(result.nodes["HP LaserJet M507"].role, roles.PRINTER)

    def test_esclusione_per_nome(self):
        result = topology.build(
            sample_devices(), topology.BuildOptions(exclude_patterns=[r"^AP-", r"^SEP"])
        )
        self.assertNotIn("AP-SALA-RIUNIONI", result.nodes)
        self.assertNotIn("SEP00AABBCCDDEE", result.nodes)
        self.assertIn("SW-ACCESS-01", result.nodes)


class TestRuoliELivelli(unittest.TestCase):
    def test_ruoli(self):
        result = topology.build(sample_devices(), infra_only())
        self.assertEqual(result.nodes["SW-CORE-01"].role, roles.L3_SWITCH)
        self.assertEqual(result.nodes["SW-DIST-01"].role, roles.L3_SWITCH)
        self.assertEqual(result.nodes["SW-ACCESS-01"].role, roles.SWITCH)
        self.assertEqual(result.nodes["SW-SMB-MAGAZZINO"].role, roles.SWITCH)
        self.assertEqual(result.nodes["FW-PERIMETRO-01"].role, roles.FIREWALL)

    def test_livelli_dalla_distanza_dal_root_bridge(self):
        """Il core e' root STP; gli altri prendono il livello dalla distanza
        in hop, che e' la gerarchia vera e non un'ipotesi sul modello."""
        result = topology.build(sample_devices(), infra_only())
        self.assertEqual(result.nodes["SW-CORE-01"].tier, 0)
        self.assertEqual(result.nodes["SW-DIST-01"].tier, 1)
        self.assertEqual(result.nodes["FW-PERIMETRO-01"].tier, 1)
        self.assertEqual(result.nodes["SW-ACCESS-01"].tier, 2)
        self.assertEqual(result.nodes["SW-SMB-MAGAZZINO"].tier, 2)

    def test_livello_forzato_dall_inventario(self):
        devices = sample_devices()
        devices[2].tier_hint = 0
        result = topology.build(devices, infra_only())
        self.assertEqual(result.nodes["SW-ACCESS-01"].tier, 0)

    def test_terminali_in_fondo(self):
        result = topology.build(sample_devices())
        self.assertGreater(
            result.nodes["AP-SALA-RIUNIONI"].tier, result.nodes["SW-ACCESS-01"].tier
        )


class TestNonRaggiungibiliGiaAnnunciati(unittest.TestCase):
    """Il caso visto in campo: l'apparato rifiuta la connessione, ma un
    vicino lo ha gia' annunciato per CDP con modello, versione e indirizzo.

    Sono lo stesso apparato e devono essere un nodo solo, segnato come non
    raggiungibile: due nodi sdoppiano la mappa e fanno contare un apparato
    in piu' di quelli che ci sono.
    """

    def _rete_con_apparato_muto(self):
        devices = sample_devices()
        muto = next(device for device in devices if device.host == "10.0.1.22")
        muto.reachable = False
        muto.error = "connessione rifiutata"
        muto.facts = DeviceFacts()
        muto.neighbors = []
        return devices

    def test_resta_un_nodo_solo(self):
        result = topology.build(self._rete_con_apparato_muto(), infra_only())
        labels = [node.label for node in result.nodes.values()]
        self.assertEqual(labels.count("SW-SMB-MAGAZZINO"), 1)
        self.assertNotIn("10.0.1.22", labels, "l'indirizzo non deve diventare un secondo nodo")

    def test_il_nodo_conserva_quello_che_dicono_i_vicini(self):
        result = topology.build(self._rete_con_apparato_muto(), infra_only())
        node = result.nodes["SW-SMB-MAGAZZINO"]
        self.assertFalse(node.reachable)
        self.assertEqual(node.error, "connessione rifiutata")
        self.assertEqual(node.platform, "CBS350-24T-4G", "il modello lo sapeva gia' il vicino")
        self.assertEqual(node.mgmt_ip, "10.0.1.22")
        self.assertNotIn(topology.NOTE_NOT_POLLED, node.notes)
        self.assertIn(topology.NOTE_UNREACHABLE, node.notes)

    def test_il_collegamento_resta(self):
        result = topology.build(self._rete_con_apparato_muto(), infra_only())
        self.assertTrue(
            any({e.a, e.b} == {"SW-DIST-01", "SW-SMB-MAGAZZINO"} for e in result.edges)
        )


class TestNonRaggiungibili(unittest.TestCase):
    def test_restano_in_mappa_con_l_errore(self):
        result = topology.build(sample_devices(), infra_only())
        node = result.nodes["10.0.9.99"]
        self.assertFalse(node.reachable)
        self.assertEqual(node.error, "timeout di connessione")
        self.assertEqual(len(result.unreachable), 1)

    def test_non_generano_archi(self):
        result = topology.build(sample_devices())
        self.assertFalse(any("10.0.9.99" in {e.a, e.b} for e in result.edges))


class TestIdUnivoci(unittest.TestCase):
    def test_un_id_non_viene_dato_due_volte(self):
        """`_unique_id` registra quello che assegna nell'insieme ricevuto.

        Chi lo chiama in ciclo deve passare sempre lo stesso insieme: con
        uno ricostruito a ogni giro due nodi con la stessa etichetta
        ricevevano lo stesso id e il secondo sovrascriveva il primo.
        """
        taken: set[str] = set()
        assegnati = [topology._unique_id("SW-SPARE", taken) for _ in range(3)]
        self.assertEqual(len(set(assegnati)), 3, assegnati)
        self.assertEqual(assegnati[0], "SW-SPARE")


class TestNonRaggiungibili(unittest.TestCase):
    def test_un_apparato_muto_si_attacca_al_nodo_gia_annunciato(self):
        """Chi non risponde resta in mappa, ma se un vicino l'aveva gia'
        annunciato non se ne crea un secondo accanto."""
        devices = sample_devices()
        result = topology.build(devices, infra_only())
        muti = [node for node in result.nodes.values() if not node.reachable]
        self.assertTrue(muti, "la rete di esempio ne contiene uno")
        for node in muti:
            self.assertTrue(node.polled)
            self.assertIn("non raggiungibile", " ".join(node.notes))


class TestNomiCheSonoMac(unittest.TestCase):
    """Il caso di Sant'Ilario: tre apparati diversi, su tre switch diversi,
    annunciano solo il MAC.  Tagliati al primo punto come un FQDN
    diventavano tutti "88ae", e in mappa restava un nodo con tre cavi."""

    def test_tre_mac_restano_tre_apparati(self):
        switch = []
        for host, porta, mac in (
            ("10.10.20.11", "Fa0/20", "88ae.dd00.1019"),
            ("10.10.20.12", "Fa0/8", "88ae.dd00.1020"),
            ("10.10.20.13", "Fa0/15", "88ae.dd00.1010"),
        ):
            device = PolledDevice(host=host, facts=DeviceFacts(hostname=f"SW-{host[-2:]}"))
            device.neighbors = [lldp_neighbor(porta, mac, mac)]
            switch.append(device)
        result = topology.build(switch)
        etichette = {node.label for node in result.nodes.values()}
        self.assertTrue({"88ae.dd00.1019", "88ae.dd00.1020", "88ae.dd00.1010"} <= etichette)

    def test_un_ip_come_nome_non_diventa_un_mac(self):
        self.assertEqual(topology._alias_mac("192.168.100.100"), "")
        self.assertEqual(topology._alias_mac("0011.2233.4455"), "mac:001122334455")


class TestExport(unittest.TestCase):
    def setUp(self):
        self.result = topology.build(sample_devices(), infra_only())

    def test_html_contiene_i_dati(self):
        page = html.render(self.result, title="Prova")
        self.assertIn("SW-CORE-01", page)
        self.assertIn("window.NETMAP", page)
        self.assertIn("<title>Prova</title>", page)
        # Nessun "<" dei dati deve poter chiudere il tag script in anticipo.
        self.assertEqual(page.count("</script>"), page.count("<script"))

    def test_html_con_libreria_inclusa(self):
        with tempfile.TemporaryDirectory() as folder:
            stub = Path(folder) / "vis.js"
            stub.write_text("/* finta libreria */", encoding="utf-8")
            page = html.render(self.result, embed_js=stub)
        self.assertIn("/* finta libreria */", page)
        self.assertNotIn("cdn.jsdelivr.net", page)

    def test_dalla_pagina_si_copia_l_indirizzo(self):
        """Dalla mappa ci si collega: l'IP deve stare sotto il nome e
        finire negli appunti con un clic.  Ribattuto a mano, prima o poi si
        sbaglia una cifra e si va a bussare a un apparato di un'altra sede.
        """
        page = html.render(self.result, title="Prova")
        self.assertIn('data-act="copy-ip"', page, "la riga IP del pannello")
        self.assertIn('id="showIps"', page, "la spunta per gli IP sui riquadri")
        # Il file si apre con un doppio clic, quindi gira su file://, dove
        # l'API moderna degli appunti puo' non esserci: senza il ripiego la
        # copia fallirebbe in silenzio proprio nell'uso normale.
        self.assertIn("navigator.clipboard", page)
        self.assertIn("execCommand", page)

        indirizzi = {node["label"]: node["ip"] for node in _payload(page)["nodes"]}
        self.assertEqual(indirizzi["SW-CORE-01"], "10.0.0.1")

    def test_drawio_e_xml_valido(self):
        document = ElementTree.fromstring(drawio.render(self.result))
        self.assertEqual(document.tag, "mxfile")
        cells = document.findall(".//mxCell")
        self.assertTrue(any(cell.get("value", "").startswith("SW-CORE-01") for cell in cells))
        self.assertTrue(any(cell.get("edge") == "1" for cell in cells))

    def test_drawio_elenca_le_porte_dell_aggregato(self):
        """Su ogni capo del port-channel le sue porte fisiche, su una riga
        a parte.  L'a capo deve arrivare come tale, non come "&#10;"."""
        document = ElementTree.fromstring(drawio.render(self.result))
        etichette = [cell.get("value", "") for cell in document.findall(".//mxCell")]
        self.assertIn("Po1\nEth1/1 Eth1/2", etichette)
        self.assertIn("Po1\nTe1/1/1 Te1/1/2", etichette)
        self.assertFalse(
            any("&#10;" in valore for valore in etichette),
            "l'a capo non deve restare visibile come entita' di testo",
        )

    def test_nome_con_virgolette_non_rompe_gli_export(self):
        """Il nome lo annuncia l'apparato dall'altro capo del cavo.

        Uno che ne dichiari uno con una virgoletta dentro chiudeva in
        anticipo l'attributo in cui finiva: nel .drawio troncava
        l'etichetta, nella pagina HTML faceva comparire un attributo che
        non avevamo scritto noi.
        """
        cattivo = 'SW" onmouseover="alert(1)'
        grafo = Topology(generated_at="2026-10-27")
        grafo.nodes[cattivo] = Node(id=cattivo, label=cattivo, role=roles.SWITCH, polled=True)
        grafo.nodes["SW02"] = Node(id="SW02", label="SW02", role=roles.SWITCH, polled=True)
        grafo.edges.append(
            Edge(a=cattivo, a_port="Gi1/0/1", b="SW02", b_port="Gi1/0/2", sides={cattivo, "SW02"})
        )

        document = ElementTree.fromstring(drawio.render(grafo))
        etichette = [cell.get("value", "") for cell in document.findall(".//mxCell")]
        self.assertIn(cattivo, etichette, "l'etichetta deve arrivare intera")

        payload = _payload(html.render(grafo))
        self.assertEqual([n["label"] for n in payload["nodes"] if n["id"] == cattivo], [cattivo])

    def test_descrizione_con_uguale_non_diventa_formula(self):
        """`=== UPLINK ===` e' uno stile diffuso sulle descrizioni di porta,
        ed Excel legge come formula ogni cella che comincia con `=`."""
        grafo = Topology(generated_at="2026-10-27")
        for name in ("SW01", "SW02"):
            grafo.nodes[name] = Node(id=name, label=name, role=roles.SWITCH, polled=True)
        grafo.edges.append(
            Edge(
                a="SW01", a_port="Gi1/0/1", b="SW02", b_port="Gi1/0/2",
                sides={"SW01", "SW02"}, description="=== UPLINK AL CORE ===",
            )
        )
        with tempfile.TemporaryDirectory() as folder:
            path = csv_out.write_links(grafo, Path(folder) / "link.csv")
            riga = path.read_text(encoding="utf-8-sig").strip().splitlines()[1]
        self.assertTrue(riga.endswith("'=== UPLINK AL CORE ==="), riga)

    def _grafo(self, *names: str) -> Topology:
        grafo = Topology(generated_at="2026-11-25")
        for name in names:
            grafo.nodes[name] = Node(id=name, label=name, role=roles.SWITCH, polled=True)
        return grafo

    def test_un_nome_uguale_a_un_segnaposto_non_rompe_la_pagina(self):
        """I segnaposto si sostituivano uno dopo l'altro: un vicino che si
        chiamava "__VIS__" riceveva il tag della libreria dentro il JSON,
        e la pagina non si apriva piu'."""
        page = html.render(self._grafo("__VIS__", "__TITLE__"), title="Prova")
        self.assertEqual(page.count("cdn.jsdelivr.net"), 1)
        labels = sorted(node["label"] for node in _payload(page)["nodes"])
        self.assertEqual(labels, ["__TITLE__", "__VIS__"])

    def test_il_titolo_si_sfugge(self):
        page = html.render(self._grafo("SW01"), title="Rossi & Figli <sede>")
        self.assertIn("<title>Rossi &amp; Figli &lt;sede&gt;</title>", page)
        self.assertNotIn("<sede>", page)

    def test_la_scansione_interrotta_si_vede_nella_pagina(self):
        """La mappa parziale si scrive lo stesso, ma non deve passare per
        completa quando la si manda via mail."""
        grafo = self._grafo("SW01")
        grafo.interrupted = True
        grafo.devices = [PolledDevice(host="10.0.0.1", error="sessione caduta")]
        payload = _payload(html.render(grafo))
        self.assertTrue(payload["interrupted"])
        self.assertEqual(payload["stats"]["incomplete"], 1)
        self.assertEqual(payload["stats"]["unreachable"], 0)

    def test_drawio_regge_caratteri_di_controllo_e_parentesi(self):
        """Un byte di controllo in un nome rendeva il file illeggibile, e
        con `html=1` draw.io mangiava quello che stava fra < e >."""
        document = ElementTree.fromstring(drawio.render(self._grafo("SW\x01B", "SW<core>")))
        etichette = [cell.get("value", "") for cell in document.findall(".//mxCell")]
        self.assertIn("SWB", etichette)
        self.assertIn("SW&lt;core&gt;", etichette)

    def test_un_file_bloccato_non_ferma_gli_altri(self):
        """Su Windows un CSV aperto in Excel non si sovrascrive: prima
        l'errore fermava tutto e i dati raccolti andavano persi."""
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "link.csv").mkdir()  # al posto del file: non si scrive
            request = runner.RunRequest(
                targets=[], credentials=CredentialStore([]),
                discovery=DiscoveryConfig(), out_dir=Path(folder),
            )
            written, failed = runner.write_outputs(self.result, request)
            nomi = sorted(path.name for path in written)
        self.assertEqual(nomi, ["apparati.csv", "mappa.drawio", "mappa.html"])
        self.assertEqual(len(failed), 1)
        self.assertIn("link.csv", failed[0])

    def test_espressione_sbagliata_rifiutata_prima_di_collegarsi(self):
        """Un refuso in --exclude-name faceva perdere tutta la scansione."""
        request = runner.RunRequest(
            targets=[DeviceTarget(host="10.0.0.1")], credentials=CredentialStore([]),
            discovery=DiscoveryConfig(), out_dir=Path("non-usata"),
            exclude_patterns=["core("],
        )
        with mock.patch("netmap.runner.Collector") as collector:
            with self.assertRaises(CollectorError):
                runner.run(request)
        collector.assert_not_called()

    def test_la_pagina_sfugge_anche_le_virgolette(self):
        """Gli attributi del pannello li costruisce il JavaScript a mano:
        se `esc` si ferma a `<` e `>` la virgoletta passa e apre un
        attributo in piu'.  Qui si fissa che non ci si fermi li'."""
        self.assertIn('.replace(/"/g, "&quot;")', html._TEMPLATE)

    def test_csv(self):
        with tempfile.TemporaryDirectory() as folder:
            links = csv_out.write_links(self.result, Path(folder) / "link.csv")
            devices = csv_out.write_devices(self.result, Path(folder) / "apparati.csv")
            link_rows = links.read_text(encoding="utf-8-sig").strip().splitlines()
            device_rows = devices.read_text(encoding="utf-8-sig").strip().splitlines()
        self.assertEqual(len(link_rows), 1 + len(self.result.edges))
        self.assertEqual(len(device_rows), 1 + len(self.result.nodes))
        self.assertIn("apparato_a;porta_a", link_rows[0])


if __name__ == "__main__":
    unittest.main()
