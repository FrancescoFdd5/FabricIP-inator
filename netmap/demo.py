"""Rete di esempio per `--demo`.

Serve a due cose: vedere che output produce il programma senza avere ancora
credenziali su apparati veri, e dare ai test una rete che contiene di
proposito tutti i casi che in campo fanno sbagliare la mappa.

  * il core vede SW-DIST-01 come `SW-DIST-01.corp.local` mentre l'apparato
    si chiama `SW-DIST-01`: deve restare un nodo solo;
  * il link fra distribuzione e accesso e' annunciato da entrambi i lati e
    con due protocolli diversi: deve diventare un arco solo;
  * fra core e distribuzione ci sono due cavi nello stesso port-channel:
    devono collassare;
  * l'access point e il telefono sono annunciati da un lato solo e nessuno
    li interroga;
  * un apparato dell'inventario non risponde.
"""

from __future__ import annotations

from netmap.model import DeviceFacts, InterfaceState, Neighbor, PolledDevice


def cdp_neighbor(local: str, name: str, remote: str, **kwargs) -> Neighbor:
    return Neighbor(
        local_interface=local, remote_name=name, remote_interface=remote, protocol="cdp", **kwargs
    )


def lldp_neighbor(local: str, name: str, remote: str, **kwargs) -> Neighbor:
    return Neighbor(
        local_interface=local, remote_name=name, remote_interface=remote, protocol="lldp", **kwargs
    )


def sample_devices() -> list[PolledDevice]:
    """Il dato grezzo come se fosse appena stato raccolto dagli apparati."""
    core = PolledDevice(
        host="10.0.0.1",
        facts=DeviceFacts(
            hostname="SW-CORE-01",
            platform="Nexus9000 C93180YC-EX",
            os="nxos",
            version="9.3(10)",
            serial="FDO21120U5D",
            mgmt_ips=["10.0.0.1"],
        ),
    )
    core.stp_root_vlans = 20
    core.port_channels = {"Port-channel1": ["eth1/1", "eth1/2"]}
    core.interfaces = {
        "eth1/1": InterfaceState(name="Ethernet1/1", description="Po1 verso SW-DIST-01", speed="10G"),
        "eth1/2": InterfaceState(name="Ethernet1/2", description="Po1 verso SW-DIST-01", speed="10G"),
        "eth1/5": InterfaceState(name="Ethernet1/5", description="Firewall perimetrale", speed="10G"),
    }
    core.neighbors = [
        cdp_neighbor(
            "Ethernet1/1",
            "SW-DIST-01.corp.local",
            "TenGigabitEthernet1/1/1",
            remote_platform="C9300-24T",
            remote_capabilities=["Router", "Switch", "IGMP"],
            remote_mgmt_ips=["10.0.0.11"],
            remote_version="Cisco IOS XE Software, Version 17.9.4a",
        ),
        cdp_neighbor(
            "Ethernet1/2",
            "SW-DIST-01.corp.local",
            "TenGigabitEthernet1/1/2",
            remote_platform="C9300-24T",
            remote_capabilities=["Router", "Switch", "IGMP"],
            remote_mgmt_ips=["10.0.0.11"],
            remote_version="Cisco IOS XE Software, Version 17.9.4a",
        ),
        lldp_neighbor(
            "Ethernet1/5",
            "FW-PERIMETRO-01",
            "GigabitEthernet0/0/1",
            remote_capabilities=["Router"],
            remote_mgmt_ips=["10.0.0.250"],
            remote_version="Cisco Firepower Threat Defense 7.2.5",
        ),
    ]

    dist = PolledDevice(
        host="10.0.0.11",
        facts=DeviceFacts(
            hostname="SW-DIST-01",
            platform="C9300-24T",
            os="ios",
            version="17.9.4a",
            serial="FOC2345X6YZ",
            mgmt_ips=["10.0.0.11"],
        ),
    )
    dist.stp_root_ports = ["po1"]
    dist.port_channels = {"Port-channel1": ["te1/1/1", "te1/1/2"]}
    dist.interfaces = {
        "gi1/0/1": InterfaceState(
            name="GigabitEthernet1/0/1",
            description="Accesso piano 2",
            status="connected",
            speed="1000",
        ),
        "gi1/0/2": InterfaceState(
            name="GigabitEthernet1/0/2",
            description="Accesso magazzino",
            status="connected",
            speed="1000",
        ),
        "gi1/0/12": InterfaceState(
            name="GigabitEthernet1/0/12",
            description="Telefono reception",
            status="connected",
            speed="a-1000",
        ),
    }
    dist.neighbors = [
        lldp_neighbor(
            "TenGigabitEthernet1/1/1",
            "SW-CORE-01",
            "Ethernet1/1",
            remote_capabilities=["Bridge", "Router"],
            remote_mgmt_ips=["10.0.0.1"],
        ),
        lldp_neighbor(
            "TenGigabitEthernet1/1/2",
            "SW-CORE-01",
            "Ethernet1/2",
            remote_capabilities=["Bridge", "Router"],
            remote_mgmt_ips=["10.0.0.1"],
        ),
        cdp_neighbor(
            "GigabitEthernet1/0/1",
            "SW-ACCESS-01",
            "GigabitEthernet1/0/49",
            remote_platform="WS-C2960X-48FPD-L",
            remote_capabilities=["Switch", "IGMP"],
            remote_mgmt_ips=["10.0.1.21"],
            remote_version="Cisco IOS Software, Version 15.2(7)E3",
        ),
        cdp_neighbor(
            "GigabitEthernet1/0/2",
            "SW-SMB-MAGAZZINO",
            "GigabitEthernet1",
            remote_platform="CBS350-24T-4G",
            remote_capabilities=["Switch"],
            remote_mgmt_ips=["10.0.1.22"],
        ),
        cdp_neighbor(
            "GigabitEthernet1/0/12",
            "SEP00AABBCCDDEE",
            "Port 1",
            remote_platform="IP Phone 8841",
            remote_capabilities=["Host", "Phone"],
            remote_mgmt_ips=["10.20.0.55"],
        ),
    ]

    access = PolledDevice(
        host="10.0.1.21",
        facts=DeviceFacts(
            hostname="SW-ACCESS-01",
            platform="WS-C2960X-48FPD-L",
            os="ios",
            version="15.2(7)E3",
            serial="FOC1234X5YZ",
            mgmt_ips=["10.0.1.21"],
        ),
    )
    access.stp_root_ports = ["gi1/0/49"]
    access.interfaces = {
        "gi1/0/49": InterfaceState(
            name="GigabitEthernet1/0/49", description="Uplink distribuzione", speed="1000"
        ),
        "gi1/0/20": InterfaceState(
            name="GigabitEthernet1/0/20", description="AP sala riunioni", speed="a-1000"
        ),
        "gi1/0/24": InterfaceState(
            name="GigabitEthernet1/0/24", description="esx-node-03 vmnic4", speed="1000"
        ),
    }
    access.neighbors = [
        lldp_neighbor(
            "GigabitEthernet1/0/49",
            "SW-DIST-01",
            "GigabitEthernet1/0/1",
            remote_capabilities=["Bridge", "Router"],
            remote_mgmt_ips=["10.0.0.11"],
        ),
        cdp_neighbor(
            "GigabitEthernet1/0/20",
            "AP-SALA-RIUNIONI",
            "GigabitEthernet0",
            remote_platform="C9120AXI-E",
            remote_capabilities=["Trans-Bridge"],
            remote_mgmt_ips=["10.30.0.14"],
        ),
        lldp_neighbor(
            "GigabitEthernet1/0/24",
            "esx-node-03",
            "vmnic4",
            remote_capabilities=["Station"],
            remote_mgmt_ips=["10.40.0.23"],
            remote_chassis_mac="005056aabb01",
            remote_version="VMware ESXi 8.0.2 build-23305546",
        ),
    ]

    smb = PolledDevice(
        host="10.0.1.22",
        facts=DeviceFacts(
            hostname="SW-SMB-MAGAZZINO",
            platform="CBS350-24T-4G",
            os="smb",
            version="3.1.0.57",
            mgmt_ips=["10.0.1.22"],
        ),
    )
    smb.neighbors = [
        lldp_neighbor(
            "GigabitEthernet1",
            "SW-DIST-01",
            "GigabitEthernet1/0/2",
            remote_capabilities=["Bridge", "Router"],
            remote_mgmt_ips=["10.0.0.11"],
        ),
        lldp_neighbor(
            "GigabitEthernet14",
            "HP LaserJet M507",
            "1",
            remote_capabilities=["Station"],
            remote_chassis_mac="001122334455",
        ),
    ]

    down = PolledDevice(host="10.0.9.99", reachable=False, error="timeout di connessione")

    return [core, dist, access, smb, down]
