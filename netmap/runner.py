"""Esecuzione di una scansione completa.

Raccolta, costruzione del grafo e scrittura degli output in un posto solo,
cosi' la finestra e la riga di comando fanno davvero la stessa cosa invece
di due cose simili che col tempo divergono.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from netmap import topology
from netmap.collector import Collector, CollectorError, CredentialStore
from netmap.exporters import csv_out, drawio, html
from netmap.inventory import DeviceTarget, DiscoveryConfig
from netmap.model import Topology

ALL_FORMATS = ("html", "drawio", "csv")


@dataclass
class RunRequest:
    """Tutto quello che serve per una scansione."""

    targets: list[DeviceTarget]
    credentials: CredentialStore
    discovery: DiscoveryConfig
    out_dir: Path

    formats: list[str] = field(default_factory=lambda: list(ALL_FORMATS))
    include_roles: set[str] | None = None
    exclude_patterns: list[str] = field(default_factory=list)
    collapse_lag: bool = True
    port_labels: bool = True
    title: str = "Mappa di rete"
    embed_js: str | None = None
    delimiter: str = ";"
    raw_dir: Path | None = None


@dataclass
class RunResult:
    topology: Topology
    written: list[Path]
    failed: list[str] = field(default_factory=list)
    """File che non si sono potuti scrivere, ognuno col suo motivo."""


def check_patterns(patterns: list[str]) -> None:
    """Le espressioni di esclusione si controllano prima di collegarsi.

    Usate a scansione in corso, una scritta male (`core(`) faceva perdere
    tutto quello raccolto fino a li', per un refuso.
    """
    for pattern in patterns:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CollectorError(
                f"espressione di esclusione non valida '{pattern}': {exc}"
            ) from exc


def write_outputs(result: Topology, request: RunRequest) -> tuple[list[Path], list[str]]:
    """Scrive i file richiesti: torna quelli scritti e quelli non riusciti.

    Su Windows un CSV aperto in Excel non si puo' sovrascrivere.  Prima
    quell'errore fermava tutto a meta': la mappa nuova finiva accanto al CSV
    della scansione precedente, e i dati raccolti andavano persi.  Ora si
    scrive tutto quello che si puo' e si dice che cosa manca.
    """
    out = request.out_dir
    jobs = []
    if "html" in request.formats:
        jobs.append((out / "mappa.html", lambda path: html.write(
            result, path, title=request.title, embed_js=request.embed_js)))
    if "drawio" in request.formats:
        jobs.append((out / "mappa.drawio", lambda path: drawio.write(
            result, path, title=request.title, port_labels=request.port_labels)))
    if "csv" in request.formats:
        jobs.append((out / "link.csv", lambda path: csv_out.write_links(
            result, path, request.delimiter)))
        jobs.append((out / "apparati.csv", lambda path: csv_out.write_devices(
            result, path, request.delimiter)))

    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return [], [f"{out}: {exc}"]

    written: list[Path] = []
    failed: list[str] = []
    for path, job in jobs:
        try:
            written.append(job(path))
        except OSError as exc:
            failed.append(f"{path}: {exc}")
    return written, failed


def build_only(devices, request: RunRequest) -> Topology:
    """Costruisce il grafo dai dati gia' raccolti."""
    check_patterns(request.exclude_patterns)
    return topology.build(
        devices,
        topology.BuildOptions(
            include_roles=request.include_roles,
            exclude_patterns=request.exclude_patterns,
            collapse_lag=request.collapse_lag,
        ),
    )


def run(request: RunRequest, log=None, cancel=None) -> RunResult:
    """Interroga gli apparati, costruisce il grafo e scrive gli output."""
    check_patterns([*request.exclude_patterns, *request.discovery.exclude_name_patterns])
    collector = Collector(
        request.credentials,
        request.discovery,
        log=log,
        raw_dir=request.raw_dir,
        cancel=cancel,
    )
    devices = collector.collect(request.targets)
    result = build_only(devices, request)
    # La mappa di una scansione interrotta si scrive lo stesso, perche' e'
    # quello che si e' raccolto; ma deve dire di essere parziale, altrimenti
    # prende il posto di quella buona sembrando completa.
    result.interrupted = collector.cancel.is_set()
    written, failed = write_outputs(result, request)
    return RunResult(topology=result, written=written, failed=failed)
