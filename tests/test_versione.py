"""Nome e versione del programma stanno in un posto solo.

Il numero compare nel titolo della finestra, in `--version`, in testa al
report, nel nome dell'exe che fa `compila.bat` e nella cartella che fa
`archivia.bat`.  Se il codice e `version.txt` potessero divergere, prima o
poi divergerebbero: qui si verifica che il programma legga quel file e che
quel file sia scritto in modo da poter diventare un nome di file.
"""

from __future__ import annotations

import re
import unittest
import xml.etree.ElementTree as ElementTree
from pathlib import Path

import netmap
from netmap.exporters import drawio, html
from netmap.model import Topology

VERSION_FILE = Path(__file__).resolve().parent.parent / "version.txt"


class TestVersione(unittest.TestCase):
    def test_il_file_della_versione_esiste(self):
        self.assertTrue(VERSION_FILE.is_file(), "la leggono anche i due .bat")

    def test_il_programma_legge_version_txt(self):
        atteso = VERSION_FILE.read_text(encoding="utf-8").strip()
        self.assertEqual(netmap.__version__, atteso)

    def test_la_versione_di_riserva_non_e_in_uso(self):
        """Se si vede 0.0-sviluppo, version.txt non e' stato letto."""
        self.assertNotEqual(netmap.__version__, netmap.FALLBACK_VERSION)

    def test_una_riga_sola_e_buona_per_un_nome_di_file(self):
        testo = VERSION_FILE.read_text(encoding="utf-8")
        self.assertEqual(len(testo.strip().splitlines()), 1)
        # compila.bat la mette nel nome dell'exe e archivia.bat nel nome di
        # una cartella: spazi, barre e due punti romperebbero entrambi.
        self.assertRegex(testo.strip(), r"^[0-9A-Za-z._-]+$")

    def test_il_nome_del_programma(self):
        self.assertEqual(netmap.APP_NAME, "FabricIP-inator")


class TestNomeNegliExport(unittest.TestCase):
    """Chi riceve un report deve vedere da dove arriva e con che versione."""

    def test_la_pagina_html_dichiara_nome_e_versione(self):
        page = html.render(Topology())
        self.assertIn(f'"app": "{netmap.APP_NAME}"', page)
        self.assertIn(f'"version": "{netmap.__version__}"', page)

    def test_il_drawio_dichiara_nome_e_versione(self):
        document = ElementTree.fromstring(drawio.render(Topology()))
        self.assertEqual(document.get("host"), netmap.APP_NAME)
        self.assertRegex(
            document.get("agent") or "",
            rf"^{re.escape(netmap.APP_NAME)} {re.escape(netmap.__version__)}$",
        )
