"""Verifica dei parser su output reali di apparati.

    python -m unittest discover -s tests -t .
"""

from __future__ import annotations

import unittest
from pathlib import Path

from netmap import interfaces, platforms, roles
from netmap.parsers import cdp, facts, lldp

SAMPLES = Path(__file__).parent / "samples"


def sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


class TestInterfaceNames(unittest.TestCase):
    def test_forma_canonica(self):
        self.assertEqual(interfaces.canonical("Gi1/0/49"), "GigabitEthernet1/0/49")
        self.assertEqual(interfaces.canonical("Eth1/1"), "Ethernet1/1")
        self.assertEqual(interfaces.canonical("TenGigE0/0/0/1"), "TenGigabitEthernet0/0/0/1")
        self.assertEqual(interfaces.canonical("Gig 1/0/1"), "GigabitEthernet1/0/1")

    def test_stessa_chiave_da_nomi_diversi(self):
        """E' la condizione che rende possibile deduplicare i link."""
        for left, right in [
            ("Gi1/0/49", "GigabitEthernet1/0/49"),
            ("Eth1/1", "Ethernet1/1"),
            ("Te0/0/0/1", "TenGigE0/0/0/1"),
            ("Po1", "Port-channel1"),
            ("Gig 1/0/1", "GigabitEthernet1/0/1"),
        ]:
            self.assertEqual(
                interfaces.match_key(left), interfaces.match_key(right), f"{left} != {right}"
            )

    def test_nomi_non_interfacce_restano_intatti(self):
        """Un telefono annuncia "Port 1": non e' un Port-channel."""
        self.assertEqual(interfaces.canonical("Port 1"), "Port 1")
        self.assertFalse(interfaces.is_aggregate("Port 1"))
        self.assertTrue(interfaces.is_aggregate("Po1"))

    def test_mac_normalizzato(self):
        self.assertEqual(interfaces.normalize_mac("0005.73a7.1234"), "000573a71234")
        self.assertEqual(interfaces.normalize_mac("00:05:73:A7:12:34"), "000573a71234")
        self.assertEqual(interfaces.normalize_mac("SW-CORE-01"), "")


class TestCdp(unittest.TestCase):
    def test_ios_detail(self):
        found = cdp.parse(sample("ios_cdp_detail.txt"))
        self.assertEqual(len(found), 3)

        uplink = found[0]
        self.assertEqual(uplink.local_interface, "GigabitEthernet1/0/49")
        self.assertEqual(uplink.remote_name, "SW-DIST-01.corp.local")
        self.assertEqual(uplink.remote_interface, "GigabitEthernet1/0/1")
        self.assertEqual(uplink.remote_platform, "C9300-24T")
        self.assertEqual(uplink.remote_mgmt_ips, ["10.0.0.11"])
        self.assertEqual(uplink.remote_capabilities, ["Router", "Switch", "IGMP"])
        self.assertIn("17.9.4a", uplink.remote_version)
        self.assertEqual(uplink.native_vlan, "1")
        self.assertEqual(uplink.protocol, "cdp")

    def test_ios_detail_telefono_e_ap(self):
        found = {n.local_interface: n for n in cdp.parse(sample("ios_cdp_detail.txt"))}
        phone = found["GigabitEthernet1/0/12"]
        self.assertEqual(phone.remote_interface, "Port 1")
        self.assertEqual(roles.classify(phone.remote_capabilities, phone.remote_platform), roles.PHONE)

        access_point = found["GigabitEthernet1/0/20"]
        self.assertEqual(
            roles.classify(access_point.remote_capabilities, access_point.remote_platform),
            roles.AP,
        )

    def test_nxos_detail_estrae_il_seriale_dal_device_id(self):
        found = cdp.parse(sample("nxos_cdp_detail.txt"))
        self.assertEqual(len(found), 2)
        first = found[0]
        self.assertEqual(first.local_interface, "Ethernet1/1")
        self.assertEqual(first.remote_name, "SW-DIST-01")
        self.assertEqual(first.remote_serial, "FOC2345X6YZ")
        self.assertEqual(first.remote_interface, "TenGigabitEthernet1/1/1")
        self.assertEqual(first.remote_mgmt_ips, ["10.0.0.11"])


class TestLldp(unittest.TestCase):
    def test_ios_detail(self):
        found = lldp.parse(sample("ios_lldp_detail.txt"))
        self.assertEqual(len(found), 2)
        uplink = found[0]
        self.assertEqual(uplink.local_interface, "GigabitEthernet1/0/49")
        self.assertEqual(uplink.remote_name, "SW-DIST-01")
        self.assertEqual(uplink.remote_interface, "GigabitEthernet1/0/1")
        self.assertEqual(uplink.remote_mgmt_ips, ["10.0.0.11"])
        self.assertEqual(uplink.remote_capabilities, ["Bridge", "Router"])
        self.assertEqual(uplink.remote_port_description, "Uplink ad accesso piano 2")

    def test_ios_detail_ignora_i_segnaposto(self):
        esx = lldp.parse(sample("ios_lldp_detail.txt"))[1]
        self.assertEqual(esx.remote_name, "esx-node-03")
        self.assertEqual(esx.remote_port_description, "")
        self.assertEqual(esx.remote_chassis_mac, "005056aabb01")
        self.assertEqual(
            roles.classify(esx.remote_capabilities, esx.remote_version), roles.SERVER
        )

    def test_nxos_detail_senza_separatori(self):
        """NX-OS non stampa i trattini fra i blocchi: si taglia su Chassis id."""
        found = lldp.parse(sample("nxos_lldp_detail.txt"))
        self.assertEqual(len(found), 2)
        self.assertEqual(
            [n.local_interface for n in found], ["Ethernet1/1", "Ethernet1/2"]
        )
        self.assertEqual([n.remote_name for n in found], ["SW-DIST-01", "SW-DIST-02"])
        self.assertEqual(found[0].remote_chassis_mac, "000573a71234")
        self.assertEqual(found[0].remote_mgmt_ips, ["10.0.0.11"])

    def test_iosxr_detail(self):
        found = lldp.parse(sample("iosxr_lldp_detail.txt"))
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0].local_interface, "TenGigabitEthernet0/0/0/1")
        self.assertEqual(found[0].remote_name, "SW-CORE-01")
        self.assertEqual(found[0].remote_mgmt_ips, ["10.0.0.1"])

        firewall = found[1]
        self.assertEqual(firewall.remote_name, "FW-PERIMETRO-01")
        self.assertEqual(
            roles.classify(firewall.remote_capabilities, firewall.remote_version),
            roles.FIREWALL,
        )

    def test_smb_tabella(self):
        """Su CBS/SG il "detail" non esiste: si legge la tabella."""
        found = lldp.parse(sample("smb_lldp_brief.txt"))
        self.assertEqual(len(found), 3)
        first = found[0]
        self.assertEqual(first.local_interface, "GigabitEthernet1")
        self.assertEqual(first.remote_name, "SW-ACCESS-01")
        self.assertEqual(first.remote_interface, "GigabitEthernet1/0/23")
        self.assertEqual(first.remote_chassis_mac, "00aabbccdd11")
        self.assertEqual(first.remote_capabilities, ["Bridge", "Router"])
        self.assertEqual(found[2].remote_name, "HP LaserJet M507")


class TestIos2960SenzaPortaLocale(unittest.TestCase):
    """Output reale di due 2960 (12.2(50)SE4 e 12.2(55)SE7) in cui
    `show lldp neighbors detail` non stampa **affatto** la riga "Local
    Intf": i blocchi cominciano direttamente da "Chassis id:".

    Senza la porta locale il link non si puo' disegnare, quindi tutti i
    vicini LLDP venivano scartati in silenzio.  Nel report di un negozio
    nessuno dei 32 link risultava visto in LLDP, e i due firewall Meraki,
    che in CDP non si annunciano, non comparivano per niente.

    I due campioni sono l'output dello stesso switch (LAB-102-SW03) nella
    stessa scansione, quindi le porte che si verificano qui sono il
    cablaggio vero di quel negozio.
    """

    DETAIL = "ios2960_lldp_detail_no_local_intf.txt"
    BRIEF = "ios2960_lldp_brief.txt"

    def _porte(self, brief: str | None = None) -> dict[str, str]:
        found = lldp.parse(sample(self.DETAIL), brief or sample(self.BRIEF))
        return {item.remote_name: item.local_interface for item in found}

    def _uno(self, nome: str, found: list) -> object:
        return next(item for item in found if item.remote_name == nome)

    def test_da_solo_il_detail_non_basta(self):
        """E non si tira a indovinare: meglio nessun link che uno sbagliato."""
        self.assertEqual(lldp.parse(sample(self.DETAIL)), [])
        self.assertTrue(lldp.missing_local_ports(sample(self.DETAIL)))

    def test_il_formato_normale_non_chiede_la_tabella(self):
        """Dove "Local Intf" c'e', il comando in piu' non serve."""
        self.assertFalse(lldp.missing_local_ports(sample("ios_lldp_detail.txt")))

    def test_la_tabella_rimette_la_porta_locale(self):
        porte = self._porte()
        self.assertEqual(len(porte), 5)
        self.assertEqual(porte["LAB-102-SW01"], "GigabitEthernet0/1")
        self.assertEqual(porte["POS-TERM1"], "FastEthernet0/18")
        self.assertEqual(porte["SEPCC7F75001011"], "FastEthernet0/34")

    def test_due_firewall_sulla_stessa_porta_remota_restano_distinti(self):
        """Entrambi gli MX annunciano "Port id: 1": li distingue il nome."""
        porte = self._porte()
        self.assertEqual(porte["MX67-01.LAB-102"], "FastEthernet0/2")
        self.assertEqual(porte["MX67-02.LAB-102"], "FastEthernet0/3")

    def test_i_dati_del_detail_sopravvivono_all_appaiamento(self):
        """E' il motivo per cui si appaia invece di leggere solo la tabella.

        La descrizione di sistema sta solo nel "detail", e senza quella un
        MX67 in mappa diventa un router qualunque.
        """
        firewall = self._uno(
            "MX67-01.LAB-102", lldp.parse(sample(self.DETAIL), sample(self.BRIEF))
        )
        self.assertIn("Meraki MX67", firewall.remote_version)
        self.assertEqual(
            roles.classify(firewall.remote_capabilities, firewall.remote_version),
            roles.FIREWALL,
        )

        tabella = self._uno("MX67-01", lldp.parse_brief(sample(self.BRIEF)))
        self.assertEqual(
            roles.classify(tabella.remote_capabilities, tabella.remote_version),
            roles.ROUTER,
            "senza la descrizione il firewall si annuncia solo come router",
        )

    def test_nella_tabella_il_nome_arriva_accorciato(self):
        """I due comandi non chiamano lo stesso vicino con lo stesso nome.

        Il "detail" riporta il system name annunciato per intero, la tabella
        ne stampa solo la prima parte: appaiare per nome esatto perderebbe
        proprio gli apparati che si cercano.  Si accetta il prefisso, ma solo
        quando resta un candidato unico.
        """
        nomi = {item.remote_name for item in lldp.parse_brief(sample(self.BRIEF))}
        self.assertIn("MX67-01", nomi)
        self.assertNotIn("MX67-01.LAB-102", nomi)
        self.assertEqual(self._porte()["MX67-01.LAB-102"], "FastEthernet0/2")

    def test_un_vicino_che_la_tabella_non_elenca_viene_scartato(self):
        senza_mx = "\n".join(
            line for line in sample(self.BRIEF).splitlines() if "MX67-01" not in line
        )
        nomi = self._porte(senza_mx)
        self.assertNotIn("MX67-01.LAB-102", nomi)
        self.assertIn("MX67-02.LAB-102", nomi)

    def test_il_comando_della_tabella_e_previsto_su_ios(self):
        """Il parser non serve a niente se nessuno manda il comando."""
        brief = platforms.command_set(platforms.IOS).lldp_brief
        self.assertTrue(brief)
        for command in brief:
            self.assertTrue(platforms.is_command_allowed(command))


class TestSmallBusinessC1300(unittest.TestCase):
    """Output reale di un Cisco C1300, che devia dall'IOS su tre punti:

      * scrive `Device-ID:` col trattino;
      * mette `Capabilities:` su una riga tutta sua;
      * elenca gli indirizzi come `IP 10.10.10.191`, senza due punti.

    Con il parser tarato sull'IOS nessuno di questi blocchi veniva letto, e
    l'apparato spariva dalla mappa insieme ai suoi vicini.
    """

    def test_cdp_legge_i_blocchi(self):
        found = cdp.parse(sample("smb_c1300_cdp_detail.txt"))
        self.assertEqual(len(found), 4)

    def test_cdp_porte_e_nomi(self):
        found = {n.local_interface: n for n in cdp.parse(sample("smb_c1300_cdp_detail.txt"))}
        uplink = found["GigabitEthernet49"]
        self.assertEqual(uplink.remote_name, "LAB-101-SW01")
        self.assertEqual(uplink.remote_interface, "GigabitEthernet0/2")
        self.assertEqual(uplink.remote_platform, "WS-C2960-24TC-S")
        self.assertEqual(uplink.remote_mgmt_ips, ["10.10.10.11"])

    def test_cdp_capabilities_su_riga_propria(self):
        found = {n.local_interface: n for n in cdp.parse(sample("smb_c1300_cdp_detail.txt"))}
        switch = found["GigabitEthernet47"]
        self.assertEqual(switch.remote_capabilities, ["Switch", "IGMP"])
        self.assertEqual(roles.classify(switch.remote_capabilities, switch.remote_platform),
                         roles.SWITCH)

        access_point = found["GigabitEthernet6"]
        self.assertEqual(access_point.remote_capabilities, ["Router", "TransBridge"])
        self.assertEqual(
            roles.classify(access_point.remote_capabilities, access_point.remote_platform),
            roles.AP,
        )

    def test_cdp_indirizzi_senza_due_punti(self):
        found = {n.local_interface: n for n in cdp.parse(sample("smb_c1300_cdp_detail.txt"))}
        self.assertEqual(found["GigabitEthernet47"].remote_mgmt_ips, ["10.10.10.14"])
        # L'indirizzo IPv6 della riga successiva non deve finire fra gli IPv4.
        self.assertEqual(found["GigabitEthernet6"].remote_mgmt_ips, ["10.10.10.191"])

    def test_lldp_tabella(self):
        found = {n.local_interface: n for n in lldp.parse(sample("smb_c1300_lldp_brief.txt"))}
        self.assertEqual(len(found), 6)
        self.assertEqual(found["GigabitEthernet49"].remote_name, "LAB-101-SW01")
        self.assertEqual(found["GigabitEthernet49"].remote_interface, "GigabitEthernet0/2")
        self.assertEqual(found["GigabitEthernet49"].remote_chassis_mac, "04dad2001026")
        # Senza system name resta il device id, che qui e' un nome host.
        self.assertEqual(found["GigabitEthernet26"].remote_name, "PC-USER1")

    def test_version(self):
        result = facts.parse_version(sample("smb_c1300_version.txt"))
        self.assertEqual(result.os, platforms.SMB)
        self.assertEqual(result.version, "4.1.9.94", "la versione e' quella dell'immagine attiva")

    def test_interfaces_status(self):
        result = facts.parse_interface_status(sample("smb_c1300_interfaces_status.txt"))
        self.assertEqual(len(result), 7, "la tabella dei port-channel sotto non va letta")
        self.assertEqual(result["gi49"].status, "Up")
        self.assertEqual(result["gi49"].speed, "1000")
        self.assertEqual(result["gi1"].status, "Down")


class TestFacts(unittest.TestCase):
    def test_version_ios(self):
        result = facts.parse_version(sample("ios_version.txt"))
        self.assertEqual(result.os, platforms.IOS)
        self.assertEqual(result.hostname, "SW-DIST-01")
        self.assertEqual(result.platform, "C9300-24T")
        self.assertEqual(result.version, "17.9.4a")
        self.assertEqual(result.serial, "FOC2345X6YZ")

    def test_version_nxos(self):
        result = facts.parse_version(sample("nxos_version.txt"))
        self.assertEqual(result.os, platforms.NXOS)
        self.assertEqual(result.hostname, "SW-CORE-01")
        self.assertEqual(result.platform, "Nexus9000 C93180YC-EX")
        self.assertEqual(result.version, "9.3(10)")
        self.assertEqual(result.serial, "FDO21120U5D")

    def test_interfaces_status(self):
        result = facts.parse_interface_status(sample("ios_interfaces_status.txt"))
        self.assertEqual(len(result), 8)

        uplink = result["te1/1/1"]
        self.assertEqual(uplink.name, "TenGigabitEthernet1/1/1")
        self.assertEqual(uplink.description, "Verso SW-CORE-01")
        self.assertEqual(uplink.status, "connected")
        self.assertEqual(uplink.vlan, "trunk")
        self.assertEqual(uplink.speed, "10G")
        self.assertEqual(uplink.media, "SFP-10GBase-SR")

    def test_interfaces_status_colonne_allineate_a_destra(self):
        """"a-1000" comincia una colonna prima dell'intestazione "Speed"."""
        phone_port = facts.parse_interface_status(sample("ios_interfaces_status.txt"))["gi1/0/12"]
        self.assertEqual(phone_port.speed, "a-1000")
        self.assertEqual(phone_port.vlan, "220")
        self.assertEqual(phone_port.description, "Telefono reception")

    def test_etherchannel(self):
        result = facts.parse_aggregates(sample("ios_etherchannel_summary.txt"))
        self.assertEqual(result["Port-channel1"], ["te1/1/1", "te1/1/2"])
        self.assertEqual(result["Port-channel2"], ["gi1/0/47"])

    def test_spanning_tree_root(self):
        root_vlans, root_ports = facts.parse_stp_root(sample("ios_spanning_tree_root.txt"))
        self.assertEqual(root_vlans, 1)
        self.assertEqual(root_ports, ["po1"])

    def test_detect_family(self):
        self.assertEqual(facts.detect_family(sample("ios_version.txt")), platforms.IOS)
        self.assertEqual(facts.detect_family(sample("nxos_version.txt")), platforms.NXOS)
        self.assertEqual(facts.detect_family("Cisco IOS XR Software, Version 7.3.2"), platforms.IOSXR)
        self.assertEqual(facts.detect_family("SW version    3.1.0.57"), platforms.SMB)


class TestAccessPoint(unittest.TestCase):
    """`show version` di un access point, preso in campo.

    Comincia con pagine di licenze GPL, e un "License, version 2" generico
    finiva per essere letto come versione del firmware.
    """

    def test_versione_non_presa_dalle_licenze(self):
        result = facts.parse_version(sample("ap1832_version.txt"))
        self.assertEqual(result.version, "17.12.6.28")
        self.assertNotIn('"', result.version)

    def test_modello_e_hostname(self):
        result = facts.parse_version(sample("ap1832_version.txt"))
        self.assertEqual(result.platform, "AIR-AP1832I-E-K9")
        self.assertEqual(result.hostname, "500101-AP02")

    def test_riconosciuto_come_access_point_anche_senza_platform(self):
        """In LLDP il campo platform e' vuoto: resta la descrizione di
        sistema.  Senza riconoscerla, un access point passa per switch e il
        crawl ci prova a entrare."""
        self.assertEqual(
            roles.classify(["Bridge"], "", "Cisco AP Software, ap1g4-k9w8 Version: 17.12.6.28"),
            roles.AP,
        )
        self.assertFalse(roles.is_infrastructure(roles.AP))

    def test_lo_switch_resta_uno_switch(self):
        self.assertEqual(
            roles.classify(
                ["Bridge"],
                "",
                "Cisco IOS Software, C2960 Software (C2960-LANLITEK9-M), Version 12.2(55)SE5",
            ),
            roles.SWITCH,
        )


class TestErroriCli(unittest.TestCase):
    def test_riconosce_i_comandi_non_supportati(self):
        self.assertTrue(platforms.looks_like_error("% Invalid input detected at '^' marker."))
        self.assertTrue(platforms.looks_like_error("% CDP is not enabled"))
        self.assertTrue(platforms.looks_like_error("ERROR: Invalid command"))
        self.assertFalse(platforms.looks_like_error(""))
        self.assertFalse(platforms.looks_like_error("Device ID: SW-01"))

    def test_messaggio_del_c1300(self):
        """Non somiglia a nessun altro, ma comincia con '%'.

        Senza riconoscerlo il comando risultava riuscito, il ripiego sulla
        tabella non scattava e l'LLDP di quell'apparato restava fuori mappa.
        """
        self.assertTrue(
            platforms.looks_like_error(
                "\n% Wrong number of parameters or invalid range, size or characters entered"
            )
        )

    def test_una_descrizione_non_fa_scartare_l_output(self):
        """I marcatori si cercano solo in testa: a meta' di un output buono
        puo' esserci la descrizione di una porta che dice "error"."""
        output = "\n".join(
            [
                "-------------------------",
                "Device ID: SW-ACCESS-01",
                "Platform: cisco WS-C2960X,  Capabilities: Switch IGMP",
                "Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): Gi0/1",
            ]
            + ["Port Description: link error: controllare il cavo"] * 3
        )
        self.assertFalse(platforms.looks_like_error(output))
        self.assertEqual(len(cdp.parse(output)), 1)

    def test_solo_comandi_show(self):
        self.assertTrue(platforms.is_command_allowed("show cdp neighbors detail"))
        self.assertFalse(platforms.is_command_allowed("configure terminal"))
        self.assertFalse(platforms.is_command_allowed("reload"))

    def test_un_a_capo_non_fa_passare_un_secondo_comando(self):
        """`show version` seguito da un a capo sono due comandi, e il
        secondo arriverebbe alla CLI senza essere controllato."""
        self.assertFalse(platforms.is_command_allowed("show version\nreload"))
        self.assertFalse(platforms.is_command_allowed("show version\r\nconfigure terminal"))


class TestInventario(unittest.TestCase):
    """`show inventory`: il seriale dove `show version` non lo dice."""

    OUTPUT = "\n".join(
        [
            'NAME: "Chassis", DESCR: "Cisco Aironet 1832I Access Point"',
            "PID: AIR-AP1832I-E-K9 , VID: V01, SN: FGL0000A003",
            "",
            'NAME: "GigabitEthernet0", DESCR: "1000BaseT"',
            "PID:                   , VID:     , SN: AVD0000A004",
            "",
            'NAME: "TenGigabitEthernet1/1/8", DESCR: "SFP+ 10GBASE-SR"',
            "PID: SFP-10G-SR         , VID: V03  , SN:",
        ]
    )

    def test_legge_le_voci(self):
        items = facts.parse_inventory(self.OUTPUT)
        self.assertEqual([item.name for item in items][0], "Chassis")
        self.assertEqual(items[0].pid, "AIR-AP1832I-E-K9")
        self.assertEqual(items[0].serial, "FGL0000A003")

    def test_campo_vuoto_non_si_mangia_la_riga_dopo(self):
        """Un PID vuoto non deve prendersi il valore della voce seguente:
        le ottiche di terze parti spesso non hanno codice prodotto."""
        items = facts.parse_inventory(self.OUTPUT)
        self.assertEqual(items[1].pid, "")
        self.assertEqual(items[1].serial, "AVD0000A004")
        self.assertEqual(items[2].serial, "")

    def test_lo_chassis_viene_prima_dei_moduli(self):
        chassis = facts.chassis_item(facts.parse_inventory(self.OUTPUT))
        self.assertEqual(chassis.serial, "FGL0000A003")

    def test_senza_seriali_non_inventa_niente(self):
        self.assertIsNone(facts.chassis_item([]))
        self.assertIsNone(
            facts.chassis_item(facts.parse_inventory('NAME: "x", DESCR: "y"\nPID: A, VID: 1, SN:'))
        )

    def test_senza_voci_di_chassis_ripiega_sul_primo_seriale(self):
        items = facts.parse_inventory(
            'NAME: "GigabitEthernet1/0/1", DESCR: "SFP"\nPID: GLC-LH-SMD, VID: V01, SN: ABC123'
        )
        self.assertEqual(facts.chassis_item(items).serial, "ABC123")


class TestReviewParser(unittest.TestCase):
    """Difetti trovati dalla revisione della 1.1.0, uno per test."""

    def test_telefono_e_ap_non_cisco_non_sono_switch(self):
        """Annunciano anche "Bridge": guardato per primo, faceva di un
        telefono Yealink uno switch, e il crawl ci si collegava."""
        telefono = roles.parse_lldp_capabilities("B,T")
        radio = roles.parse_lldp_capabilities("B,W")
        self.assertEqual(roles.classify(telefono, "", "Yealink SIP-T46S"), roles.PHONE)
        self.assertEqual(roles.classify(radio, "", "Ubiquiti UAP-AC-Pro"), roles.AP)
        self.assertEqual(roles.classify(roles.parse_lldp_capabilities("B,R")), roles.L3_SWITCH)

    def test_tabella_con_nomi_e_porte_corti(self):
        """Con nomi e porte corti lo spazio dentro "Device ID" o "Local Intf"
        restava libero e la parola diventava una colonna: righe scartate,
        o la porta remota presa per quella locale."""
        tabella = (
            "Device ID           Local Intf     Hold-time  Capability      Port ID\n"
            "R1                  Gi0/0          120        R               Gi0/1\n"
            "SW2                 Gi0/1          120        B               eth0\n"
        )
        trovati = [(n.remote_name, n.local_interface, n.remote_interface)
                   for n in lldp.parse_brief(tabella)]
        self.assertEqual(trovati, [
            ("R1", "GigabitEthernet0/0", "GigabitEthernet0/1"),
            ("SW2", "GigabitEthernet0/1", "Ethernet0"),
        ])

    def test_codici_della_tabella_cdp(self):
        """"S I" e' uno switch, non un host: i codici CDP non sono quelli
        LLDP, e contano le maiuscole."""
        tabella = (
            "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\n"
            "SW-ACCESS-02     Gig 1/0/1         150          S I       WS-C2960X Gig 0/1\n"
        )
        vicino = cdp.parse_brief(tabella)[0]
        self.assertEqual(vicino.remote_capabilities, ["Switch", "IGMP"])
        self.assertEqual(roles.classify(vicino.remote_capabilities), roles.SWITCH)

    def test_un_mac_come_porta_resta_un_mac(self):
        """"e8ba.70c1.2345" diventava Ethernet8ba.70c1.2345: un nome di
        porta inventato, e preferito a quello vero arrivato dal CDP."""
        for mac in ("e8ba.70c1.2345", "fa12.3456.789a", "be12.3456.789a"):
            with self.subTest(mac=mac):
                self.assertEqual(interfaces.canonical(mac), mac)
                self.assertFalse(interfaces.is_known(mac))
        self.assertEqual(interfaces.canonical("Gi1/0/1"), "GigabitEthernet1/0/1")

    def test_due_vicini_identici_prendono_due_porte(self):
        """Ogni riga della tabella si usa una volta: prima il secondo
        "raspberrypi / eth0" prendeva la porta del primo e il suo cavo
        spariva."""
        # "ens192" e non "eth0": una porta piu' corta di "Port ID" spezzava
        # l'intestazione, e il ripiego sulla tabella nascondeva il difetto.
        detail = (
            "------------------------------------------------\n"
            "Chassis id: 0050.5600.0001\nPort id: ens192\nSystem Name: vm-linux\n\n"
            "------------------------------------------------\n"
            "Chassis id: 0050.5600.0002\nPort id: ens192\nSystem Name: vm-linux\n"
        )
        tabella = (
            "Device ID           Local Intf     Hold-time  Capability      Port ID\n"
            "vm-linux            Gi1/0/1        120                        ens192\n"
            "vm-linux            Gi1/0/2        120                        ens192\n"
        )
        porte = sorted(n.local_interface for n in lldp.parse(detail, tabella))
        self.assertEqual(porte, ["GigabitEthernet1/0/1", "GigabitEthernet1/0/2"])

    def test_un_campo_vuoto_non_prende_la_riga_dopo(self):
        """"System Name:" vuoto dava hostname "Model", il perno
        dell'identita' sbagliato."""
        parsed = facts.parse_version(
            "System Name:\nModel Number: WS-C2960X\nSystem serial number: FOC1234\n", "ios"
        )
        self.assertEqual(parsed.hostname, "")
        self.assertEqual(parsed.platform, "WS-C2960X")


if __name__ == "__main__":
    unittest.main()
