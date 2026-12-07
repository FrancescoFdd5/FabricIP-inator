"""Interfaccia a riga di comando.

    python -m netmap -i inventory.yaml -o out
    python -m netmap -s 10.0.0.1 --crawl --allow 10.0.0.0/8 -u admin -o out
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import os
import sys
from pathlib import Path

from netmap import APP_NAME, __version__, demo, platforms, roles, runner
from netmap.collector import CollectorError, CredentialStore
from netmap.inventory import Credential, DeviceTarget, DiscoveryConfig, Inventory, load

ENV_USERNAME = "NETMAP_USERNAME"
ENV_PASSWORD = "NETMAP_PASSWORD"
ENV_SECRET = "NETMAP_SECRET"

DEFAULT_ROLES = ",".join(roles.INFRASTRUCTURE)
ALL_FORMATS = runner.ALL_FORMATS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description=(
            f"{APP_NAME} {__version__} - costruisce la mappa di una rete Cisco "
            "leggendo CDP e LLDP via SSH o telnet."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Esempi:\n"
            "  python -m netmap -i inventory.yaml -o out\n"
            "  python -m netmap -s 10.0.0.1 -s 10.0.0.2 -u admin -o out\n"
            "  python -m netmap -s 10.0.0.1 --crawl --depth 3 --allow 10.0.0.0/8 -u admin\n"
            "  python -m netmap -s 10.0.0.1 --telnet --os ios -u admin\n"
            "  python -m netmap -i inventory.yaml --transport telnet-ssh -u admin\n"
            "\nLa password si passa con --ask-pass (richiesta a schermo) oppure\n"
            f"nella variabile d'ambiente {ENV_PASSWORD}.  Mai sulla riga di comando.\n"
            "In telnet le credenziali viaggiano comunque in chiaro sulla rete.\n"
        ),
    )

    source = parser.add_argument_group("apparati")
    source.add_argument("-i", "--inventory", help="file di inventario YAML")
    source.add_argument(
        "-s", "--seed", action="append", default=[], metavar="HOST",
        help="apparato da cui partire (ripetibile); alternativo all'inventario",
    )
    source.add_argument(
        "--os", default=None, choices=[*platforms.OS_FAMILIES, platforms.AUTO],
        help="famiglia software dei seed (default: auto, rilevata via SSH)",
    )
    source.add_argument(
        "--transport", default=None,
        choices=[
            platforms.TRANSPORT_AUTO, platforms.SSH, platforms.TELNET,
            platforms.TRANSPORT_TELNET_FIRST,
        ],
        help="protocolli da provare su ogni apparato, in ordine (default: auto, "
             "prima SSH poi telnet; 'telnet-ssh' prova prima il telnet)",
    )
    source.add_argument(
        "--telnet", action="store_true", help="scorciatoia per --transport telnet",
    )
    source.add_argument(
        "--port", type=int, default=None,
        help="porta di connessione (default: 22 per SSH, 23 per telnet)",
    )
    source.add_argument(
        "--demo", action="store_true",
        help="genera la mappa dalla rete di esempio, senza collegarsi a niente "
             "(serve a vedere che output aspettarsi)",
    )

    auth = parser.add_argument_group("credenziali")
    auth.add_argument("-u", "--user", default=None, help=f"utente (default: ${ENV_USERNAME})")
    auth.add_argument("--ask-pass", action="store_true", help="chiede la password a schermo")
    auth.add_argument("--ask-secret", action="store_true", help="chiede la enable secret a schermo")

    crawl = parser.add_argument_group("scoperta ricorsiva")
    crawl.add_argument("--crawl", action="store_true", help="segui i vicini oltre i seed")
    crawl.add_argument("--depth", type=int, default=None, help="profondita' massima (default 2)")
    crawl.add_argument(
        "--allow", action="append", default=[], metavar="CIDR",
        help="rete in cui e' consentito tentare SSH (ripetibile, obbligatoria con --crawl)",
    )
    crawl.add_argument(
        "--exclude", action="append", default=[], metavar="HOST",
        help="indirizzo o nome da non interrogare (ripetibile)",
    )
    crawl.add_argument(
        "--exclude-name", action="append", default=[], metavar="REGEX",
        help="esclude gli apparati il cui nome corrisponde (ripetibile)",
    )
    crawl.add_argument(
        "--poll-aps", action="store_true",
        help="interroga anche gli access point, per seriale e modello da show inventory",
    )
    crawl.add_argument("--workers", type=int, default=None, help="connessioni in parallelo (default 8)")
    crawl.add_argument("--timeout", type=int, default=None, help="timeout di connessione in secondi")
    crawl.add_argument("--read-timeout", type=int, default=None, help="timeout di lettura dei comandi")
    crawl.add_argument("--no-stp", action="store_true", help="salta show spanning-tree root")
    crawl.add_argument("--no-interfaces", action="store_true", help="salta show interfaces status")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--out", default="out", help="cartella di destinazione (default: out)")
    output.add_argument("--title", default="Mappa di rete", help="titolo della mappa")
    output.add_argument(
        "--formats", default=",".join(ALL_FORMATS),
        help=f"formati da generare fra {','.join(ALL_FORMATS)} (default: tutti)",
    )
    output.add_argument(
        "--roles", default=None,
        help="ruoli da includere, oppure 'all' per tenere anche telefoni, AP e host "
             f"(default: quelli dell'inventario, altrimenti {DEFAULT_ROLES})",
    )
    output.add_argument("--no-collapse-lag", action="store_true", help="non unire i link di un port-channel")
    output.add_argument("--no-port-labels", action="store_true", help="niente nomi di porta sui link del draw.io")
    output.add_argument(
        "--embed-js", metavar="PATH",
        help="include una copia locale di vis-network.min.js nella pagina HTML "
             "(per postazioni senza internet)",
    )
    output.add_argument("--delimiter", default=";", help="separatore dei CSV (default ';', per Excel italiano)")
    output.add_argument(
        "--save-raw", metavar="DIR",
        help="salva l'output grezzo di ogni comando: serve per correggere un "
             "parser che sbaglia e per trasformare il caso in un test",
    )

    parser.add_argument(
        "--gui", action="store_true",
        help="apre la finestra invece di lavorare da riga di comando",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="meno messaggi")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    return parser


def _resolve_roles(value: str) -> set[str] | None:
    if value.strip().lower() in {"all", "tutti", "*"}:
        return None
    wanted = {role.strip().lower() for role in value.split(",") if role.strip()}
    unknown = wanted - set(roles.ALL_ROLES)
    if unknown:
        raise SystemExit(
            f"ruoli non riconosciuti: {', '.join(sorted(unknown))}.\n"
            f"Disponibili: {', '.join(roles.ALL_ROLES)}, oppure 'all'."
        )
    return wanted


def _resolve_formats(value: str) -> list[str]:
    wanted = [item.strip().lower() for item in value.split(",") if item.strip()]
    unknown = set(wanted) - set(ALL_FORMATS)
    if unknown:
        raise SystemExit(f"formati non riconosciuti: {', '.join(sorted(unknown))}")
    return wanted or list(ALL_FORMATS)


def _build_inventory(args: argparse.Namespace) -> Inventory:
    if args.inventory:
        inventory = load(args.inventory)
        if args.seed:
            inventory.devices.extend(
                DeviceTarget(host=host, os=platforms.resolve_family(args.os)) for host in args.seed
            )
    elif args.seed:
        inventory = Inventory(
            devices=[
                DeviceTarget(host=host, os=platforms.resolve_family(args.os))
                for host in args.seed
            ],
            discovery=DiscoveryConfig(),
        )
    else:
        raise SystemExit("serve almeno un apparato: usa --inventory oppure --seed")

    if not inventory.devices:
        raise SystemExit("l'inventario non contiene apparati")

    discovery = inventory.discovery
    if args.crawl:
        discovery.crawl = True
    if args.depth is not None:
        discovery.max_depth = args.depth
    if args.workers is not None:
        discovery.workers = max(1, args.workers)
    if args.timeout is not None:
        discovery.timeout = args.timeout
    if args.read_timeout is not None:
        discovery.read_timeout = args.read_timeout
    if args.no_stp:
        discovery.collect_stp = False
    if args.no_interfaces:
        discovery.collect_interfaces = False
    if args.poll_aps:
        discovery.poll_access_points = True
    for cidr in args.allow:
        try:
            discovery.allowed_subnets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            raise SystemExit(f"--allow: '{cidr}' non e' una rete valida")
    discovery.exclude_hosts |= set(args.exclude)
    discovery.exclude_name_patterns.extend(args.exclude_name)

    transports: tuple[str, ...] | None = None
    if args.telnet:
        transports = (platforms.TELNET,)
    elif args.transport:
        transports = platforms.resolve_transports(args.transport)
    if transports:
        for device in inventory.devices:
            device.transports = transports
    # Si avvisa anche per 'telnet-ssh', non solo per il telnet da solo: se il
    # telnet e' il primo della lista verra' tentato su ogni apparato, quindi
    # le credenziali in chiaro passeranno davvero.  Con 'auto' resta un
    # ripiego che su molti apparati non si tenta nemmeno, e un avviso che
    # compare sempre smette di essere letto.
    if transports and transports[0] == platforms.TELNET:
        inventory.warnings.append(
            "telnet richiesto da riga di comando come primo protocollo: utente "
            "e password viaggiano in chiaro sulla rete"
        )
    if args.port is not None:
        for device in inventory.devices:
            device.port = args.port
    if args.os is not None:
        family = platforms.resolve_family(args.os)
        for device in inventory.devices:
            device.os = family

    # Gli errori di configurazione vanno segnalati prima di chiedere le
    # credenziali: far digitare una password per poi dire "manca --allow"
    # e' il modo piu' rapido di far perdere tempo a chi usa il programma.
    if discovery.crawl and not discovery.allowed_subnets:
        raise SystemExit(
            "errore: --crawl richiede almeno una rete autorizzata.\n"
            "Usa --allow 10.0.0.0/8 oppure 'allowed_subnets' nell'inventario: senza un\n"
            "perimetro dichiarato non si tenta SSH verso indirizzi scoperti dai vicini."
        )

    return inventory


def _ask(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise SystemExit(
            "servono delle credenziali: usa --user e --ask-pass, le variabili "
            f"d'ambiente {ENV_USERNAME} e {ENV_PASSWORD}, oppure la sezione "
            "'credentials' dell'inventario"
        )
    return input(prompt).strip()


def _resolve_credentials(args: argparse.Namespace, inventory: Inventory) -> CredentialStore:
    """Mette insieme le credenziali da provare, in ordine di priorita'.

    Riga di comando, poi variabili d'ambiente (anche numerate, per averne
    piu' di una), poi quelle dell'inventario.  Vengono provate in
    quest'ordine finche' una funziona.
    """
    found: list[Credential] = []

    if args.user or args.ask_pass or args.ask_secret:
        username = args.user or os.environ.get(ENV_USERNAME, "") or _ask("Utente: ")
        password = os.environ.get(ENV_PASSWORD, "")
        if args.ask_pass or not password:
            if not sys.stdin.isatty():
                raise SystemExit(
                    f"nessuna password: usa --ask-pass oppure {ENV_PASSWORD}"
                )
            password = getpass.getpass(f"Password per {username}: ")
        secret = os.environ.get(ENV_SECRET, "")
        if args.ask_secret:
            secret = getpass.getpass("Enable secret (vuoto se non serve): ")
        found.append(Credential(username, password, secret, label=username))

    # Piu' credenziali dall'ambiente: NETMAP_USERNAME, _2, _3.
    for suffix in ("", "_2", "_3"):
        username = os.environ.get(ENV_USERNAME + suffix, "")
        password = os.environ.get(ENV_PASSWORD + suffix, "")
        if username or password:
            found.append(
                Credential(
                    username,
                    password,
                    os.environ.get(ENV_SECRET + suffix, ""),
                    label=username or f"${ENV_USERNAME}{suffix}",
                )
            )

    found.extend(inventory.credentials)

    unique: list[Credential] = []
    seen: set[tuple[str, str, str]] = set()
    for candidate in found:
        key = (candidate.username, candidate.password, candidate.secret)
        if candidate.usable and key not in seen:
            seen.add(key)
            unique.append(candidate)

    if not unique:
        username = _ask("Utente: ")
        password = getpass.getpass(f"Password per {username}: ")
        unique = [Credential(username, password, label=username)]

    return CredentialStore(unique)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.gui:
        from netmap import gui

        return gui.main()

    formats = _resolve_formats(args.formats)
    # Validato subito, prima di collegarsi a qualcosa: un refuso in --roles
    # non deve venir fuori a raccolta finita.
    include_roles = _resolve_roles(args.roles) if args.roles is not None else None

    def log(message: str) -> None:
        if not args.quiet:
            print(message, flush=True)

    if args.demo:
        inventory = Inventory(discovery=DiscoveryConfig())
        credentials = CredentialStore([])
        log("Modalita' dimostrativa: nessuna connessione, rete di esempio.")
    else:
        inventory = _build_inventory(args)
        # Anche questo prima della password, come gli altri errori di
        # configurazione: un refuso in --exclude-name non deve costare una
        # password digitata per niente.
        try:
            runner.check_patterns(
                [*inventory.exclude_name_patterns, *inventory.discovery.exclude_name_patterns]
            )
        except CollectorError as exc:
            raise SystemExit(f"errore: {exc}")
        credentials = _resolve_credentials(args, inventory)
        for warning in inventory.warnings:
            print(f"attenzione: {warning}", file=sys.stderr)
        # Nell'ordine in cui verranno provati, non in ordine alfabetico:
        # ormai l'ordine si puo' scegliere, ed e' quello che si vuole
        # rileggere per sapere che cosa si e' chiesto.
        protocolli = sorted({"/".join(d.transports) for d in inventory.devices})
        log(
            f"{len(inventory.devices)} apparati, protocolli {', '.join(protocolli)}, "
            f"{len(credentials)} credenziali da provare"
        )

    # La riga di comando vince sull'inventario, che vince sul default.
    if args.roles is None:
        include_roles = _resolve_roles(
            ",".join(inventory.include_roles) if inventory.include_roles else DEFAULT_ROLES
        )

    request = runner.RunRequest(
        targets=inventory.devices,
        credentials=credentials,
        discovery=inventory.discovery,
        out_dir=Path(args.out),
        formats=formats,
        include_roles=include_roles,
        exclude_patterns=[*inventory.exclude_name_patterns, *args.exclude_name],
        collapse_lag=not args.no_collapse_lag,
        port_labels=not args.no_port_labels,
        title=args.title,
        embed_js=args.embed_js,
        delimiter=args.delimiter,
        raw_dir=Path(args.save_raw) if args.save_raw else None,
    )

    try:
        if args.demo:
            devices = demo.sample_devices()
            result = runner.build_only(devices, request)
            written, failed = runner.write_outputs(result, request)
        else:
            outcome = runner.run(request, log=log)
            devices, result = outcome.topology.devices, outcome.topology
            written, failed = outcome.written, outcome.failed
    except CollectorError as exc:
        raise SystemExit(f"errore: {exc}")

    unconfirmed = sum(1 for edge in result.edges if not edge.confirmed)
    print()
    print(f"Apparati in mappa : {len(result.nodes)} ({len(devices)} interrogati)")
    print(f"Collegamenti      : {len(result.edges)} ({unconfirmed} visti da un solo lato)")
    if result.unreachable:
        print(f"Non raggiungibili : {len(result.unreachable)}")
        for device in result.unreachable:
            print(f"  - {device.host}: {device.error}")
    if result.incomplete:
        print(f"Raccolta incompleta: {len(result.incomplete)}")
        for device in result.incomplete:
            print(f"  - {device.name}: {device.error}")
    for conflict in result.identity_conflicts:
        print(f"Identita' ambigua : {conflict}")
    print()
    for path in written:
        print(f"scritto {path}")
    for problem in failed:
        print(f"NON scritto {problem}", file=sys.stderr)
    return 1 if failed else 0
