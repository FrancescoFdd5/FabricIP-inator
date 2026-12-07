"""Finestra per lanciare una scansione senza riga di comando.

E' solo una facciata: raccolta, grafo ed export sono gli stessi della CLI,
passando per `netmap.runner`.  Cosi' le due strade non divergono.

La scansione gira su un thread suo e comunica con la finestra tramite una
coda: tkinter non e' thread-safe, quindi i widget vengono toccati soltanto
dal ciclo principale, che svuota la coda a intervalli regolari.

Le password restano in memoria: non vengono scritte nell'inventario salvato,
non finiscono nel log e non vengono mostrate a schermo.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import sys
import threading
import traceback
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# Eseguito come file (`python netmap/gui.py`) invece che come modulo
# (`python -m netmap --gui`), nel path finisce la cartella dello script e
# non quella che contiene il pacchetto, quindi `import netmap` fallirebbe.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netmap import (
    APP_NAME,
    __version__,
    demo,
    inventory as inventory_module,
    platforms,
    roles,
    runner,
)
from netmap.collector import CredentialStore
from netmap.inventory import Credential, DeviceTarget, DiscoveryConfig

PLATFORM_CHOICES = {
    "riconosci da sola": platforms.AUTO,
    "IOS / IOS-XE": platforms.IOS,
    "NX-OS": platforms.NXOS,
    "IOS-XR": platforms.IOSXR,
    "CBS / SG": platforms.SMB,
}

TRANSPORT_CHOICES = {
    "SSH, poi telnet": platforms.TRANSPORT_AUTO,
    "telnet, poi SSH": platforms.TRANSPORT_TELNET_FIRST,
    "solo SSH": platforms.SSH,
    "solo telnet": platforms.TELNET,
}

ROLE_CHOICES = {
    "solo apparati di rete": set(roles.INFRASTRUCTURE),
    "tutto, anche telefoni e host": None,
}


def _number(value, fallback: int, minimo: int, massimo: int) -> int:
    """Legge un campo numerico senza far saltare la scansione.

    Gli Spinbox si possono anche scrivere a mano: un `int()` diretto su
    quello che c'e' dentro fa esplodere il click su "Avvia" con un
    traceback, invece di partire con un valore sensato.
    """
    try:
        numero = int(str(value).strip())
    except (TypeError, ValueError):
        return fallback
    return max(minimo, min(massimo, numero))


def _reverse(mapping: dict, value):
    for label, candidate in mapping.items():
        if candidate == value:
            return label
    return next(iter(mapping))


class NetmapApp(ttk.Frame):
    """La finestra principale."""

    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=10)
        self.master.title(f"{APP_NAME} {__version__} - mappa di rete da CDP e LLDP")
        self.grid(sticky="nsew")
        master.columnconfigure(0, weight=1)
        master.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        self._queue: queue.Queue = queue.Queue()
        self._cancel = threading.Event()
        self._worker: threading.Thread | None = None
        self._last_output: Path | None = None
        self._last_map: Path | None = None

        # Quello che un inventario importato dice e la finestra non ha un
        # campo per mostrare: esclusioni, timeout di lettura, e porta,
        # livello e credenziali del singolo apparato.  Si tiene da parte e
        # si usa: prima andava perso, e un apparato che il file escludeva
        # veniva interrogato lo stesso.
        self._imported: dict[str, DeviceTarget] = {}
        self._exclude_hosts: set[str] = set()
        self._exclude_names: list[str] = []
        self._hide_names: list[str] = []
        self._read_timeout = DiscoveryConfig().read_timeout

        self._build_devices(row=0)
        self._build_credentials(row=1)
        self._build_options(row=2)
        self._build_actions(row=3)
        self._build_log(row=4)
        self.rowconfigure(4, weight=1)

        self.after(120, self._drain)

    # ------------------------------------------------------------- apparati

    def _build_devices(self, row: int) -> None:
        box = ttk.LabelFrame(self, text="Apparati", padding=8)
        box.grid(row=row, column=0, sticky="nsew", pady=(0, 8))
        box.columnconfigure(0, weight=1)

        entry = ttk.Frame(box)
        entry.grid(row=0, column=0, sticky="ew")
        for index in (1, 3):
            entry.columnconfigure(index, weight=1)

        self.var_host = tk.StringVar()
        self.var_name = tk.StringVar()
        self.var_platform = tk.StringVar(value=next(iter(PLATFORM_CHOICES)))
        self.var_transport = tk.StringVar(value=next(iter(TRANSPORT_CHOICES)))

        ttk.Label(entry, text="Indirizzo").grid(row=0, column=0, padx=(0, 6))
        host_entry = ttk.Entry(entry, textvariable=self.var_host, width=18)
        host_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        host_entry.bind("<Return>", lambda _event: self._add_device())

        ttk.Label(entry, text="Nome").grid(row=0, column=2, padx=(0, 6))
        ttk.Entry(entry, textvariable=self.var_name, width=16).grid(
            row=0, column=3, sticky="ew", padx=(0, 10)
        )

        ttk.Label(entry, text="Piattaforma").grid(row=0, column=4, padx=(0, 6))
        ttk.Combobox(
            entry, textvariable=self.var_platform, values=list(PLATFORM_CHOICES),
            state="readonly", width=17,
        ).grid(row=0, column=5, padx=(0, 10))

        ttk.Label(entry, text="Protocollo").grid(row=0, column=6, padx=(0, 6))
        ttk.Combobox(
            entry, textvariable=self.var_transport, values=list(TRANSPORT_CHOICES),
            state="readonly", width=15,
        ).grid(row=0, column=7, padx=(0, 10))

        ttk.Button(entry, text="Aggiungi", command=self._add_device).grid(row=0, column=8)

        self.tree = ttk.Treeview(
            box, columns=("host", "name", "platform", "transport"), show="headings", height=6
        )
        for column, title, width in (
            ("host", "Indirizzo", 150),
            ("name", "Nome", 180),
            ("platform", "Piattaforma", 160),
            ("transport", "Protocollo", 140),
        ):
            self.tree.heading(column, text=title)
            self.tree.column(column, width=width, anchor="w")
        self.tree.grid(row=1, column=0, sticky="nsew", pady=(8, 6))
        box.rowconfigure(1, weight=1)

        scroll = ttk.Scrollbar(box, orient="vertical", command=self.tree.yview)
        scroll.grid(row=1, column=1, sticky="ns", pady=(8, 6))
        self.tree.configure(yscrollcommand=scroll.set)

        buttons = ttk.Frame(box)
        buttons.grid(row=2, column=0, sticky="w")
        ttk.Button(buttons, text="Rimuovi selezionati", command=self._remove_devices).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(buttons, text="Importa inventario...", command=self._import_inventory).pack(
            side="left", padx=(0, 6)
        )
        ttk.Button(buttons, text="Salva inventario...", command=self._export_inventory).pack(
            side="left"
        )

    def _add_device(self) -> None:
        host = self.var_host.get().strip()
        if not host:
            return
        existing = {self.tree.set(item, "host") for item in self.tree.get_children()}
        if host in existing:
            self._log(f"{host} è già in elenco.")
            return
        self.tree.insert(
            "", "end",
            values=(host, self.var_name.get().strip(), self.var_platform.get(),
                    self.var_transport.get()),
        )
        self.var_host.set("")
        self.var_name.set("")

    def _remove_devices(self) -> None:
        for item in self.tree.selection():
            self.tree.delete(item)

    def _targets(self) -> list[DeviceTarget]:
        found: list[DeviceTarget] = []
        for item in self.tree.get_children():
            values = self.tree.set(item)
            # Nome, piattaforma e protocollo li decide la riga, che si puo'
            # cambiare a mano; il resto viene dall'inventario importato.
            imported = self._imported.get(values["host"].strip().lower())
            found.append(
                DeviceTarget(
                    host=values["host"],
                    name=values["name"],
                    os=PLATFORM_CHOICES.get(values["platform"], platforms.AUTO),
                    transports=platforms.resolve_transports(
                        TRANSPORT_CHOICES.get(values["transport"], platforms.TRANSPORT_AUTO)
                    ),
                    port=imported.port if imported else None,
                    credentials=list(imported.credentials) if imported else [],
                    tier=imported.tier if imported else None,
                )
            )
        return found

    def _import_inventory(self) -> None:
        path = filedialog.askopenfilename(
            title="Apri inventario",
            filetypes=[("Inventario YAML", "*.yaml *.yml"), ("Tutti i file", "*.*")],
        )
        if not path:
            return
        try:
            loaded = inventory_module.load(path)
        except Exception as exc:
            messagebox.showerror("Inventario", f"Non si riesce a leggere il file:\n{exc}")
            return

        # Gli apparati gia' in elenco non si aggiungono una seconda volta:
        # importare due volte lo stesso file raddoppiava le righe, e la
        # scansione apriva due sessioni sullo stesso apparato.
        existing = {self.tree.set(item, "host").strip().lower() for item in self.tree.get_children()}
        added = 0
        for device in loaded.devices:
            key = device.host.strip().lower()
            self._imported[key] = device
            if key in existing:
                continue
            existing.add(key)
            added += 1
            self.tree.insert(
                "", "end",
                values=(
                    device.host,
                    device.name,
                    _reverse(PLATFORM_CHOICES, device.os),
                    _reverse(
                        TRANSPORT_CHOICES, platforms.transports_name(device.transports)
                    ),
                ),
            )

        discovery = loaded.discovery
        # "Segui i vicini" con profondita' 0 vuol dire solo i seed, ma il
        # campo della finestra parte da 1: si spegne la spunta, invece di
        # scendere di un livello che il file non chiedeva.
        self.var_crawl.set(discovery.crawl and discovery.max_depth >= 1)
        self.var_depth.set(str(max(discovery.max_depth, 1)))
        self.var_workers.set(str(discovery.workers))
        self.var_timeout.set(str(discovery.timeout))
        self.var_aps.set(discovery.poll_access_points)
        self._exclude_hosts |= discovery.exclude_hosts
        self._exclude_names += discovery.exclude_name_patterns
        self._hide_names += loaded.exclude_name_patterns
        self._read_timeout = discovery.read_timeout
        if self._exclude_hosts or self._exclude_names or self._hide_names:
            self._log(
                "Esclusioni dell'inventario attive (la finestra non le mostra): "
                f"{len(self._exclude_hosts)} indirizzi o nomi, "
                f"{len(self._exclude_names) + len(self._hide_names)} espressioni sui nomi."
            )
        if discovery.allowed_subnets:
            self.var_subnets.set(", ".join(str(net) for net in discovery.allowed_subnets))
        # Tk chiama `command` solo quando e' l'utente a cliccare: scrivendo
        # la variabile da qui i campi del crawl restavano grigi anche con
        # l'opzione accesa, e non si riusciva a correggere la profondita'
        # o le reti appena importate.
        self._toggle_crawl()
        for index, credential in enumerate(loaded.credentials[:3]):
            self.cred_vars[index][0].set(credential.username)
            self.cred_vars[index][1].set(credential.password)
            self.cred_vars[index][2].set(credential.secret)
        for warning in loaded.warnings:
            self._log(f"attenzione: {warning}")
        doppi = len(loaded.devices) - added
        self._log(
            f"Importati {added} apparati da {path}."
            + (f" {doppi} erano gia' in elenco." if doppi else "")
        )

    def _export_inventory(self) -> None:
        targets = self._targets()
        if not targets:
            messagebox.showinfo("Inventario", "Non c'è niente da salvare.")
            return
        path = filedialog.asksaveasfilename(
            title="Salva inventario",
            defaultextension=".yaml",
            filetypes=[("Inventario YAML", "*.yaml")],
        )
        if not path:
            return

        # I testi scritti a mano vanno fra virgolette: un nome come "core #1"
        # in YAML nudo diventava "core" piu' un commento.  Una stringa JSON
        # e' anche una stringa YAML valida.
        def text(value) -> str:
            return json.dumps(str(value), ensure_ascii=False)

        lines = [
            f"# Generato dalla finestra di {APP_NAME} {__version__}.",
            "# Le password non vengono salvate: si indicano le variabili d'ambiente.",
            "",
            "defaults:",
            "  username_env: NETMAP_USERNAME",
            "  password_env: NETMAP_PASSWORD",
            f"  timeout: {_number(self.var_timeout.get(), 20, 5, 120)}",
            f"  read_timeout: {self._read_timeout}",
            "",
            "discovery:",
            f"  crawl: {'true' if self.var_crawl.get() else 'false'}",
            f"  max_depth: {self.var_depth.get()}",
            f"  workers: {self.var_workers.get()}",
            f"  poll_access_points: {'true' if self.var_aps.get() else 'false'}",
            "  allowed_subnets:",
        ]
        for subnet in self._subnets(quiet=True):
            lines.append(f"    - {subnet}")
        if self._exclude_hosts:
            lines.append("  exclude_hosts:")
            lines += [f"    - {text(host)}" for host in sorted(self._exclude_hosts)]
        if self._exclude_names:
            lines.append("  exclude_name_patterns:")
            lines += [f"    - {text(pattern)}" for pattern in self._exclude_names]
        if self._hide_names:
            lines += ["", "filters:", "  exclude_name_patterns:"]
            lines += [f"    - {text(pattern)}" for pattern in self._hide_names]
        lines += ["", "devices:"]
        own_credentials = 0
        for target in targets:
            lines.append(f"  - host: {text(target.host)}")
            if target.name:
                lines.append(f"    name: {text(target.name)}")
            if target.os != platforms.AUTO:
                lines.append(f"    os: {target.os}")
            # L'ordine scelto va riscritto per intero, non solo quando e' un
            # protocollo solo: un inventario esportato con "telnet, poi SSH"
            # e riaperto deve ripartire come lo si era lasciato.
            protocolli = platforms.transports_name(target.transports)
            if protocolli != platforms.TRANSPORT_AUTO:
                lines.append(f"    transport: {protocolli}")
            if target.port is not None:
                lines.append(f"    port: {target.port}")
            if target.tier is not None:
                lines.append(f"    tier: {target.tier}")
            own_credentials += bool(target.credentials)
        try:
            Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")
        except OSError as exc:
            messagebox.showerror("Inventario", f"Non si riesce a scrivere il file:\n{exc}")
            return
        self._log(f"Inventario salvato in {path} (senza password).")
        if own_credentials:
            # Le password non si scrivono, e le credenziali proprie di un
            # apparato senza password non servono: va detto che mancano.
            self._log(
                f"attenzione: {own_credentials} apparati avevano credenziali "
                "proprie, che nel file salvato non ci sono."
            )

    # ---------------------------------------------------------- credenziali

    def _build_credentials(self, row: int) -> None:
        box = ttk.LabelFrame(
            self,
            text="Credenziali — provate in quest'ordine finché una funziona",
            padding=8,
        )
        box.grid(row=row, column=0, sticky="ew", pady=(0, 8))
        for index in (1, 2, 3):
            box.columnconfigure(index, weight=1)

        ttk.Label(box, text="Utente").grid(row=0, column=1, sticky="w")
        ttk.Label(box, text="Password").grid(row=0, column=2, sticky="w")
        ttk.Label(box, text="Enable secret").grid(row=0, column=3, sticky="w")

        self.cred_vars: list[tuple[tk.StringVar, tk.StringVar, tk.StringVar]] = []
        for index in range(3):
            username = tk.StringVar()
            password = tk.StringVar()
            secret = tk.StringVar()
            self.cred_vars.append((username, password, secret))
            ttk.Label(box, text=f"{index + 1}.").grid(row=index + 1, column=0, padx=(0, 6))
            ttk.Entry(box, textvariable=username).grid(
                row=index + 1, column=1, sticky="ew", padx=(0, 6), pady=2
            )
            ttk.Entry(box, textvariable=password, show="•").grid(
                row=index + 1, column=2, sticky="ew", padx=(0, 6), pady=2
            )
            ttk.Entry(box, textvariable=secret, show="•").grid(
                row=index + 1, column=3, sticky="ew", pady=2
            )

        # Precompila dalle variabili d'ambiente, se ci sono: evita di
        # ridigitare le credenziali a ogni avvio.
        for index, suffix in enumerate(("", "_2", "_3")):
            self.cred_vars[index][0].set(os.environ.get("NETMAP_USERNAME" + suffix, ""))
            self.cred_vars[index][1].set(os.environ.get("NETMAP_PASSWORD" + suffix, ""))
            self.cred_vars[index][2].set(os.environ.get("NETMAP_SECRET" + suffix, ""))

        ttk.Label(
            box,
            text="Le password restano in memoria: non vengono salvate nell'inventario "
                 "né scritte nel registro.",
            foreground="#666666",
        ).grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))

    def _credentials(self) -> CredentialStore:
        found: list[Credential] = []
        for username, password, secret in self.cred_vars:
            candidate = Credential(
                username.get().strip(), password.get(), secret.get(),
                label=username.get().strip(),
            )
            if candidate.usable:
                found.append(candidate)
        return CredentialStore(found)

    # --------------------------------------------------------------- opzioni

    def _build_options(self, row: int) -> None:
        wrapper = ttk.Frame(self)
        wrapper.grid(row=row, column=0, sticky="ew", pady=(0, 8))
        wrapper.columnconfigure(0, weight=1)
        wrapper.columnconfigure(1, weight=1)

        scan = ttk.LabelFrame(wrapper, text="Scoperta", padding=8)
        scan.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        scan.columnconfigure(1, weight=1)

        self.var_crawl = tk.BooleanVar(value=False)
        self.var_depth = tk.StringVar(value="2")
        self.var_subnets = tk.StringVar()
        self.var_workers = tk.StringVar(value="8")
        self.var_timeout = tk.StringVar(value="20")
        self.var_aps = tk.BooleanVar(value=False)

        ttk.Checkbutton(
            scan, text="Segui i vicini oltre quelli elencati", variable=self.var_crawl,
            command=self._toggle_crawl,
        ).grid(row=0, column=0, columnspan=2, sticky="w")

        ttk.Label(scan, text="Profondità").grid(row=1, column=0, sticky="w", pady=2)
        self.spin_depth = ttk.Spinbox(scan, from_=1, to=10, textvariable=self.var_depth, width=6)
        self.spin_depth.grid(row=1, column=1, sticky="w", pady=2)

        ttk.Label(scan, text="Reti consentite").grid(row=2, column=0, sticky="w", pady=2)
        self.entry_subnets = ttk.Entry(scan, textvariable=self.var_subnets)
        self.entry_subnets.grid(row=2, column=1, sticky="ew", pady=2)

        ttk.Label(
            scan,
            text="Obbligatorie per seguire i vicini: si tenta la connessione\n"
                 "solo dentro queste reti. Esempio: 10.10.10.0/24, 10.0.0.0/8",
            foreground="#666666",
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(0, 4))

        self.chk_aps = ttk.Checkbutton(
            scan,
            text="Collegati anche agli access point (seriale, modello, versione)",
            variable=self.var_aps,
        )
        self.chk_aps.grid(row=6, column=0, columnspan=2, sticky="w", pady=(4, 0))

        ttk.Label(scan, text="Connessioni in parallelo").grid(row=4, column=0, sticky="w", pady=2)
        ttk.Spinbox(scan, from_=1, to=32, textvariable=self.var_workers, width=6).grid(
            row=4, column=1, sticky="w", pady=2
        )
        ttk.Label(scan, text="Timeout (secondi)").grid(row=5, column=0, sticky="w", pady=2)
        ttk.Spinbox(scan, from_=5, to=120, textvariable=self.var_timeout, width=6).grid(
            row=5, column=1, sticky="w", pady=2
        )

        out = ttk.LabelFrame(wrapper, text="Risultato", padding=8)
        out.grid(row=0, column=1, sticky="nsew")
        out.columnconfigure(1, weight=1)

        self.var_out = tk.StringVar(value=str(Path.cwd() / "out"))
        self.var_title = tk.StringVar(value="Mappa di rete")
        self.var_roles = tk.StringVar(value=next(iter(ROLE_CHOICES)))
        self.var_html = tk.BooleanVar(value=True)
        self.var_drawio = tk.BooleanVar(value=True)
        self.var_csv = tk.BooleanVar(value=True)
        self.var_lag = tk.BooleanVar(value=True)
        self.var_raw = tk.BooleanVar(value=False)

        ttk.Label(out, text="Cartella").grid(row=0, column=0, sticky="w", pady=2)
        ttk.Entry(out, textvariable=self.var_out).grid(row=0, column=1, sticky="ew", pady=2)
        ttk.Button(out, text="Sfoglia...", command=self._choose_out).grid(
            row=0, column=2, padx=(6, 0), pady=2
        )

        ttk.Label(out, text="Titolo").grid(row=1, column=0, sticky="w", pady=2)
        ttk.Entry(out, textvariable=self.var_title).grid(
            row=1, column=1, columnspan=2, sticky="ew", pady=2
        )

        ttk.Label(out, text="In mappa").grid(row=2, column=0, sticky="w", pady=2)
        ttk.Combobox(
            out, textvariable=self.var_roles, values=list(ROLE_CHOICES), state="readonly",
        ).grid(row=2, column=1, columnspan=2, sticky="ew", pady=2)

        formats = ttk.Frame(out)
        formats.grid(row=3, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Checkbutton(formats, text="HTML", variable=self.var_html).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(formats, text="draw.io", variable=self.var_drawio).pack(side="left", padx=(0, 10))
        ttk.Checkbutton(formats, text="CSV", variable=self.var_csv).pack(side="left")

        ttk.Checkbutton(
            out, text="Unisci i link dello stesso port-channel", variable=self.var_lag
        ).grid(row=4, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Checkbutton(
            out, text="Salva l'output grezzo dei comandi (per segnalare errori)",
            variable=self.var_raw,
        ).grid(row=5, column=0, columnspan=3, sticky="w")

        self._toggle_crawl()

    def _toggle_crawl(self) -> None:
        state = "normal" if self.var_crawl.get() else "disabled"
        self.spin_depth.configure(state=state)
        self.entry_subnets.configure(state=state)
        # Gli access point si raggiungono solo allargando la scansione: un
        # AP non e' mai un seed scritto a mano nell'elenco.
        self.chk_aps.configure(state=state)

    def _choose_out(self) -> None:
        path = filedialog.askdirectory(title="Cartella di destinazione")
        if path:
            self.var_out.set(path)

    def _subnets(self, quiet: bool = False) -> list[str]:
        found: list[str] = []
        for chunk in self.var_subnets.get().replace(";", ",").split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            try:
                found.append(str(ipaddress.ip_network(chunk, strict=False)))
            except ValueError:
                if not quiet:
                    self._log(f"rete non valida, ignorata: {chunk}")
        return found

    # ---------------------------------------------------------------- azioni

    def _build_actions(self, row: int) -> None:
        bar = ttk.Frame(self)
        bar.grid(row=row, column=0, sticky="ew", pady=(0, 8))
        bar.columnconfigure(3, weight=1)

        self.button_start = ttk.Button(bar, text="Avvia scansione", command=self._start)
        self.button_start.grid(row=0, column=0, padx=(0, 6))
        self.button_stop = ttk.Button(bar, text="Interrompi", command=self._stop, state="disabled")
        self.button_stop.grid(row=0, column=1, padx=(0, 6))
        ttk.Button(bar, text="Mappa di esempio", command=self._start_demo).grid(
            row=0, column=2, padx=(0, 6)
        )

        # Da ferma resta vuota: una barra indeterminata ferma mostra comunque
        # un blocco colorato, che sembra un avanzamento bloccato.
        self.progress = ttk.Progressbar(bar, mode="determinate", maximum=100, value=0)
        self.progress.grid(row=0, column=3, sticky="ew", padx=(6, 6))

        self.button_map = ttk.Button(
            bar, text="Apri la mappa", command=self._open_map, state="disabled"
        )
        self.button_map.grid(row=0, column=4, padx=(0, 6))
        self.button_folder = ttk.Button(
            bar, text="Apri la cartella", command=self._open_folder, state="disabled"
        )
        self.button_folder.grid(row=0, column=5)

    def _build_log(self, row: int) -> None:
        box = ttk.LabelFrame(self, text="Registro", padding=4)
        box.grid(row=row, column=0, sticky="nsew")
        box.columnconfigure(0, weight=1)
        box.rowconfigure(0, weight=1)

        self.log_text = tk.Text(box, height=12, wrap="word", state="disabled")
        self.log_text.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(box, orient="vertical", command=self.log_text.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=scroll.set)

    def _log(self, message: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", message.rstrip() + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    # ------------------------------------------------------------ scansione

    def _request(self, demo_mode: bool) -> runner.RunRequest | None:
        formats = [
            name for name, enabled in (
                ("html", self.var_html.get()),
                ("drawio", self.var_drawio.get()),
                ("csv", self.var_csv.get()),
            ) if enabled
        ]
        if not formats:
            messagebox.showwarning("Risultato", "Scegli almeno un formato da generare.")
            return None

        out_dir = Path(self.var_out.get().strip() or "out")
        targets = [] if demo_mode else self._targets()
        credentials = CredentialStore([]) if demo_mode else self._credentials()

        if not demo_mode:
            if not targets:
                messagebox.showwarning("Apparati", "Aggiungi almeno un apparato.")
                return None
            if not len(credentials.all) or not credentials.all[0].usable:
                messagebox.showwarning("Credenziali", "Inserisci almeno utente e password.")
                return None

        subnets = self._subnets()
        if not demo_mode and self.var_crawl.get() and not subnets:
            messagebox.showwarning(
                "Reti consentite",
                "Per seguire i vicini serve almeno una rete consentita.\n\n"
                "Senza un perimetro dichiarato il programma non tenta "
                "connessioni verso indirizzi scoperti dagli annunci.",
            )
            return None

        discovery = DiscoveryConfig(
            crawl=bool(self.var_crawl.get()),
            max_depth=_number(self.var_depth.get(), 2, 1, 10),
            allowed_subnets=[ipaddress.ip_network(net, strict=False) for net in subnets],
            exclude_hosts=set(self._exclude_hosts),
            exclude_name_patterns=list(self._exclude_names),
            workers=_number(self.var_workers.get(), 8, 1, 32),
            timeout=_number(self.var_timeout.get(), 20, 5, 120),
            read_timeout=self._read_timeout,
            poll_access_points=bool(self.var_aps.get()),
        )

        return runner.RunRequest(
            targets=targets,
            credentials=credentials,
            discovery=discovery,
            out_dir=out_dir,
            formats=formats,
            include_roles=ROLE_CHOICES.get(self.var_roles.get(), set(roles.INFRASTRUCTURE)),
            exclude_patterns=list(self._hide_names),
            collapse_lag=bool(self.var_lag.get()),
            title=self.var_title.get().strip() or "Mappa di rete",
            raw_dir=(out_dir / "raw") if self.var_raw.get() else None,
        )

    def _start(self) -> None:
        self._launch(demo_mode=False)

    def _start_demo(self) -> None:
        self._launch(demo_mode=True)

    def _launch(self, demo_mode: bool) -> None:
        if self._worker and self._worker.is_alive():
            return
        request = self._request(demo_mode)
        if request is None:
            return

        if not demo_mode and any(
            target.transports and target.transports[0] == platforms.TELNET
            for target in request.targets
        ):
            self._log(
                "attenzione: ci sono apparati su cui si prova prima il telnet, "
                "su quelle connessioni le credenziali viaggiano in chiaro."
            )

        self._cancel.clear()
        self.button_start.configure(state="disabled")
        self.button_stop.configure(state="normal" if not demo_mode else "disabled")
        self.button_map.configure(state="disabled")
        self.button_folder.configure(state="disabled")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self._log("")
        self._log("Esempio senza connessioni." if demo_mode else "Scansione avviata.")

        self._worker = threading.Thread(
            target=self._run, args=(request, demo_mode), daemon=True
        )
        self._worker.start()

    def _stop(self) -> None:
        self._cancel.set()
        self.button_stop.configure(state="disabled")
        self._log("Interruzione richiesta: chiudo le connessioni aperte.")

    def _run(self, request: runner.RunRequest, demo_mode: bool) -> None:
        """Gira sul thread di lavoro: parla con la finestra solo via coda."""
        def log(message: str) -> None:
            self._queue.put(("log", message))

        try:
            if demo_mode:
                result = runner.build_only(demo.sample_devices(), request)
                written, failed = runner.write_outputs(result, request)
                outcome = runner.RunResult(topology=result, written=written, failed=failed)
            else:
                outcome = runner.run(request, log=log, cancel=self._cancel)
            self._queue.put(("done", outcome))
        except Exception as exc:
            self._queue.put(("error", (exc, traceback.format_exc())))

    def _drain(self) -> None:
        """Svuota la coda dal ciclo principale: e' l'unico che tocca i widget.

        Il giro successivo si prenota nel `finally`: se un gestore solleva,
        prima il ciclo si fermava, il registro restava muto e "Avvia" non
        tornava piu' attivo.
        """
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "log":
                    self._log(payload)
                elif kind == "done":
                    self._finish(payload)
                elif kind == "error":
                    self._fail(*payload)
        except queue.Empty:
            pass
        finally:
            self.after(120, self._drain)

    def _idle_progress(self) -> None:
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)

    def _finish(self, outcome: runner.RunResult) -> None:
        self._idle_progress()
        self.button_start.configure(state="normal")
        self.button_stop.configure(state="disabled")

        result = outcome.topology
        unconfirmed = sum(1 for edge in result.edges if not edge.confirmed)
        self._log("")
        if result.interrupted:
            self._log("SCANSIONE INTERROTTA: la mappa contiene solo quello raccolto prima.")
        self._log(f"Apparati in mappa : {len(result.nodes)}")
        self._log(f"Collegamenti      : {len(result.edges)} ({unconfirmed} visti da un solo lato)")
        if result.unreachable:
            self._log(f"Non raggiungibili : {len(result.unreachable)}")
            for device in result.unreachable:
                self._log(f"  - {device.host}: {device.error}")
        if result.incomplete:
            self._log(f"Raccolta incompleta: {len(result.incomplete)}")
            for device in result.incomplete:
                self._log(f"  - {device.name}: {device.error}")
        for conflict in result.identity_conflicts:
            self._log(f"Identità ambigua : {conflict}")
        for path in outcome.written:
            self._log(f"scritto {path}")
        for problem in outcome.failed:
            self._log(f"NON scritto {problem}")
        if outcome.failed:
            messagebox.showwarning(
                "Risultato",
                "Alcuni file non si sono potuti scrivere (aperti in un altro "
                "programma?):\n\n" + "\n".join(outcome.failed),
            )

        self._last_output = outcome.written[0].parent if outcome.written else None
        self._last_map = next(
            (path for path in outcome.written if path.suffix == ".html"), None
        )
        self.button_map.configure(state="normal" if self._last_map else "disabled")
        self.button_folder.configure(state="normal" if self._last_output else "disabled")

    def _fail(self, exc: BaseException, detail: str) -> None:
        self._idle_progress()
        self.button_start.configure(state="normal")
        self.button_stop.configure(state="disabled")
        self._log(f"Scansione non riuscita: {exc}")
        for line in detail.strip().splitlines()[-4:]:
            self._log(f"  {line}")
        messagebox.showerror("Scansione", str(exc))

    # ------------------------------------------------------------ apertura

    def _open_map(self) -> None:
        if self._last_map:
            webbrowser.open(self._last_map.resolve().as_uri())

    def _open_folder(self) -> None:
        if not self._last_output:
            return
        folder = self._last_output.resolve()
        try:
            if sys.platform == "win32":
                os.startfile(folder)
            else:
                webbrowser.open(folder.as_uri())
        except OSError as exc:
            self._log(f"Non si riesce ad aprire la cartella: {exc}")


def main() -> int:
    """Apre la finestra."""
    if sys.platform == "win32":
        # Senza questo su schermi ad alta densita' il testo esce sfocato.
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    root = tk.Tk()
    root.minsize(960, 760)
    try:
        ttk.Style().theme_use("vista" if sys.platform == "win32" else "clam")
    except tk.TclError:
        pass
    NetmapApp(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
