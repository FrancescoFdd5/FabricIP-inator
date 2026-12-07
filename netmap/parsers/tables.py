"""Lettura delle tabelle a colonne fisse della CLI Cisco.

Molti comandi (`show interfaces status`, `show lldp neighbors`,
`show spanning-tree root`, `show cdp neighbors`) stampano colonne allineate
in cui i valori contengono spazi: "Root ID" vale `32769 0011.2233.4455`, la
descrizione di una porta vale `Uplink to core`.  Spezzare per spazi rompe
tutto.

Nemmeno la posizione delle intestazioni basta, perche' le colonne numeriche
sono allineate a destra e cominciano prima della loro intestazione:

    Duplex  Speed Type
    a-full a-1000 10/100/1000BaseTX
           ^ "a-1000" inizia una colonna prima di "Speed"

Il metodo che regge e' quello usato dai lettori di file a larghezza fissa:
si guardano intestazione e righe dati insieme e si cercano le posizioni che
sono *spazio in tutte le righe*.  Quelle sono le grondaie fra le colonne;
tutto il resto e' dato.  Cosi' i confini li detta l'output, non un'ipotesi.
"""

from __future__ import annotations

import re

_DASHES = re.compile(r"^[\s\-]*-{2,}[\s\-]*$")


def _is_separator(line: str) -> bool:
    """Riga di soli trattini sotto l'intestazione."""
    return bool(line.strip()) and bool(_DASHES.match(line))


def _is_plain_separator(line: str) -> bool:
    """Separatore utilizzabile per fissare le colonne (senza `+` o `|`)."""
    return _is_separator(line) and not set(line) & {"+", "|"}


def _infer_runs(lines: list[str]) -> list[tuple[int, int]]:
    """Posizioni delle colonne: i tratti non vuoti in almeno una riga."""
    lines = [line for line in lines if line.strip()]
    if not lines:
        return []
    width = max(len(line) for line in lines)
    occupied = [False] * width
    for line in lines:
        for index, char in enumerate(line):
            if char != " " and char != "\t":
                occupied[index] = True

    runs: list[tuple[int, int]] = []
    start: int | None = None
    for index, taken in enumerate(occupied):
        if taken and start is None:
            start = index
        elif not taken and start is not None:
            runs.append((start, index))
            start = None
    if start is not None:
        runs.append((start, width))
    # L'ultima colonna puo' essere piu' larga di quanto visto finora.
    if runs:
        runs[-1] = (runs[-1][0], max(width, runs[-1][1]) + 200)
    return runs


def _join_header_words(
    spans: list[tuple[int, int]], header: str, body: list[str]
) -> list[tuple[int, int]]:
    """Riunisce le parole di un'intestazione che le grondaie hanno diviso.

    Se nessun dato arriva sotto "ID" di "Device ID" (vicini dai nomi corti:
    R1, SW2) o sotto "Intf" di "Local Intf" (porte come Gi0/1), lo spazio
    fra le due parole e' libero in tutte le righe e la parola diventa una
    colonna a se'.  Le righe allora si leggevano sulle colonne sbagliate:
    niente nome, o la porta remota presa per quella locale.

    Una colonna senza dati, separata dalla precedente da un solo spazio
    nell'intestazione, e' il pezzo di un nome e non una colonna.  Due
    colonne vere sono divise da piu' spazi, oppure hanno dati entrambe
    (come "Speed Type" di `show interfaces status`).
    """
    joined: list[tuple[int, int]] = []
    for start, end in spans:
        if joined:
            previous_start, previous_end = joined[-1]
            gap = header[previous_end:start]
            empty = not any(line[start:end].strip() for line in body)
            if gap == " " and empty:
                joined[-1] = (previous_start, end)
                continue
        joined.append((start, end))
    return joined


def _normalize(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip().lower())


def find_header(lines: list[str], anchors: list[str]) -> int | None:
    """Indice della prima riga che contiene tutte le stringhe di `anchors`."""
    wanted = [anchor.lower() for anchor in anchors]
    for index, line in enumerate(lines):
        low = line.lower()
        if all(anchor in low for anchor in wanted):
            return index
    return None


def _body_lines(lines: list[str], start: int, stop_markers: tuple[str, ...]) -> list[str]:
    """Righe dati: blocco contiguo, si ferma al primo stacco.

    Fermarsi alla riga vuota e' importante: i piedini tipo
    "Total entries displayed: 1" partono da colonna 0 e falserebbero il
    calcolo delle grondaie.
    """
    body: list[str] = []
    seen_data = False
    for line in lines[start:]:
        if not line.strip():
            if seen_data:
                break
            continue
        if _is_separator(line):
            if seen_data:
                break
            continue
        low = line.strip().lower()
        if low.startswith("%") or any(marker in low for marker in stop_markers):
            break
        body.append(line)
        seen_data = True
    return body


def parse_table(
    text: str,
    anchors: list[str],
    *,
    labels: list[str] | None = None,
    stop_markers: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    """Legge una tabella e restituisce un dizionario per riga.

    `anchors` identifica l'intestazione (es. `["device id", "port id"]`).
    `labels` forza i nomi delle colonne; se omesso si usano le intestazioni
    stesse, normalizzate in minuscolo.

    Una riga che riempie solo la prima colonna viene trattata come la
    continuazione di un nome troppo lungo: IOS manda a capo i device id in
    `show cdp neighbors`.
    """
    lines = (text or "").splitlines()
    header_index = find_header(lines, anchors)
    if header_index is None:
        return []

    header_line = lines[header_index]
    body_start = header_index + 1
    separator = ""
    while body_start < len(lines) and not lines[body_start].strip():
        body_start += 1
    if body_start < len(lines) and _is_separator(lines[body_start]):
        separator = lines[body_start]
        body_start += 1

    body = _body_lines(lines, body_start, stop_markers)
    if not body:
        return []

    sample = [header_line, *body]
    if separator and _is_plain_separator(separator):
        sample.insert(1, separator)
    spans = _join_header_words(_infer_runs(sample), header_line, body)
    if len(spans) < 2:
        return []

    if labels:
        names = [_normalize(name) for name in labels]
    else:
        names = [_normalize(header_line[start:end]) for start, end in spans]
        # Intestazione spezzata su due righe: "Root" sopra "Cost", "Hello"
        # sopra "Time".  Si recupera la parola di sopra per dare un nome
        # leggibile alla colonna.
        above = lines[header_index - 1] if header_index > 0 else ""
        if above.strip() and not _is_separator(above) and not above.strip().startswith("%"):
            for index, (start, end) in enumerate(spans):
                extra = _normalize(above[start:end])
                if extra and " " not in extra and extra not in names[index]:
                    names[index] = f"{extra} {names[index]}".strip()
    names = [name or f"col{index}" for index, name in enumerate(names)]
    while len(names) < len(spans):
        names.append(f"col{len(names)}")

    rows: list[dict[str, str]] = []
    pending_first: str | None = None
    for line in body:
        cells = [line[start:end].strip() for start, end in spans]
        if cells[0] and not any(cells[1:]):
            pending_first = cells[0]
            continue
        if pending_first and not cells[0]:
            cells[0] = pending_first
        pending_first = None
        rows.append(dict(zip(names, cells)))
    return rows


def pick(row: dict[str, str], *candidates: str) -> str:
    """Primo valore utile fra piu' nomi di colonna possibili.

    I nomi cambiano fra piattaforme ("Local Intrfce" su IOS, "Local
    Interface" su CBS, "Port" su SG), quindi si prova prima il nome esatto e
    poi per sottostringa.
    """
    for candidate in candidates:
        key = _normalize(candidate)
        if row.get(key):
            return row[key]
    for candidate in candidates:
        key = _normalize(candidate)
        for name, value in row.items():
            if value and key in name:
                return value
    return ""
