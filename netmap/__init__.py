"""FabricIP-inator - mappa di rete costruita da CDP e LLDP di apparati Cisco.

Nome e versione del programma stanno qui perche' li usano la finestra, la
riga di comando e l'intestazione del report.

La versione vive in `version.txt`, accanto al pacchetto, e non dentro al
codice: `compila.bat` e `archivia.bat` leggono quello stesso file per dare
il nome all'exe e alla cartella di `archive/`, cosi' il numero si cambia in
un posto solo e le tre cose non possono divergere.
"""

from __future__ import annotations

import sys
from pathlib import Path

APP_NAME = "FabricIP-inator"
__author__ = "Console di Spilamberto"

# Mostrato solo se version.txt manca: meglio una versione dichiaratamente
# finta che un numero inventato che sembra vero.
FALLBACK_VERSION = "0.0-sviluppo"


def _read_version() -> str:
    """Legge `version.txt` dal progetto o dall'exe.

    PyInstaller scompatta i file aggiunti con `--add-data` in una cartella
    temporanea il cui percorso sta in `sys._MEIPASS`, che da sorgente non
    esiste: si provano entrambe le posizioni, prima quella del bundle.
    """
    roots = [Path(__file__).resolve().parent.parent]
    bundle = getattr(sys, "_MEIPASS", "")
    if bundle:
        roots.insert(0, Path(bundle))

    for root in roots:
        try:
            text = (root / "version.txt").read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            if line.strip():
                return line.strip()
    return FALLBACK_VERSION


__version__ = _read_version()
