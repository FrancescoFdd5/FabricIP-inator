"""Avvio di FabricIP-inator.

E' il file da cui `compila.bat` costruisce l'exe, e funziona anche da
sorgente (`python fabricip_inator.py`).  L'unica differenza rispetto a
`python -m netmap` e' il comportamento senza argomenti: qui si apre la
finestra invece di stampare l'aiuto, perche' chi fa doppio clic sull'exe
si aspetta il programma, non una schermata di istruzioni.

L'exe viene compilato senza console, altrimenti al doppio clic comparirebbe
una finestra nera accanto a quella del programma.  Li' i messaggi della
riga di comando non avrebbero dove andare: per lavorare da terminale si usa
`python -m netmap`, che e' la strada documentata nel README.
"""

from __future__ import annotations

import sys

from netmap.cli import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:] or ["--gui"]))
