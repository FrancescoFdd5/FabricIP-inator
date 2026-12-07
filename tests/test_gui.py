"""Costruzione della finestra e passaggio dei dati al motore.

La finestra viene creata nascosta e distrutta subito: non serve guardarla,
serve sapere che si costruisce senza errori e che quello che l'utente
compila arriva intatto a `runner.RunRequest`.  Senza questo, un refuso nella
GUI si scopre solo aprendola a mano.

Se Tk non parte (sessione senza interfaccia grafica) i test vengono saltati.
"""

from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

import tkinter as tk

from netmap import inventory as inventory_module
from netmap import platforms, roles


def make_app():
    from netmap.gui import NetmapApp

    root = tk.Tk()
    root.withdraw()
    app = NetmapApp(root)
    root.update_idletasks()
    return root, app


class GuiTestCase(unittest.TestCase):
    def setUp(self):
        try:
            self.root, self.app = make_app()
        except tk.TclError as exc:
            raise unittest.SkipTest(f"Tk non disponibile: {exc}")

    def tearDown(self):
        try:
            self.root.destroy()
        except tk.TclError:
            pass


class TestFinestra(GuiTestCase):
    def test_si_costruisce(self):
        self.assertTrue(self.app.winfo_exists())
        self.assertEqual(self.app.tree.get_children(), ())

    def test_aggiunta_e_rimozione_apparati(self):
        self.app.var_host.set("10.10.10.11")
        self.app.var_name.set("LAB-101-SW01")
        self.app._add_device()
        self.assertEqual(len(self.app.tree.get_children()), 1)

        # Lo stesso indirizzo non va aggiunto due volte.
        self.app.var_host.set("10.10.10.11")
        self.app._add_device()
        self.assertEqual(len(self.app.tree.get_children()), 1)

        self.app.tree.selection_set(self.app.tree.get_children())
        self.app._remove_devices()
        self.assertEqual(self.app.tree.get_children(), ())

    def test_le_scelte_arrivano_al_motore(self):
        self.app.var_host.set("10.10.10.11")
        self.app.var_platform.set("IOS / IOS-XE")
        self.app.var_transport.set("solo telnet")
        self.app._add_device()

        targets = self.app._targets()
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0].host, "10.10.10.11")
        self.assertEqual(targets[0].os, platforms.IOS)
        self.assertEqual(targets[0].transports, (platforms.TELNET,))

    def test_protocollo_automatico_prova_entrambi(self):
        self.app.var_host.set("10.10.10.12")
        self.app.var_transport.set("SSH, poi telnet")
        self.app._add_device()
        self.assertEqual(
            self.app._targets()[0].transports, (platforms.SSH, platforms.TELNET)
        )

    def test_telnet_per_primo_si_sceglie_dalla_tendina(self):
        """La scelta esiste nella finestra, non solo da riga di comando: chi
        usa il programma sul posto lavora di li'."""
        self.app.var_host.set("10.10.10.13")
        self.app.var_transport.set("telnet, poi SSH")
        self.app._add_device()
        self.assertEqual(
            self.app._targets()[0].transports, (platforms.TELNET, platforms.SSH)
        )

    def test_credenziali_in_ordine(self):
        for index, (username, password) in enumerate([("uno", "a"), ("due", "b")]):
            self.app.cred_vars[index][0].set(username)
            self.app.cred_vars[index][1].set(password)
        self.app.cred_vars[2][0].set("")
        self.app.cred_vars[2][1].set("")

        store = self.app._credentials()
        self.assertEqual([c.username for c in store.all], ["uno", "due"])

    def test_campi_numerici_scritti_a_mano_non_fanno_saltare_tutto(self):
        """Gli Spinbox si possono scrivere: un valore assurdo deve dare un
        default, non un traceback sul click di Avvia."""
        self.app.var_host.set("10.10.10.11")
        self.app._add_device()
        self.app.cred_vars[0][0].set("svc")
        self.app.cred_vars[0][1].set("segreto")
        self.app.var_depth.set("tre")
        self.app.var_workers.set("")
        self.app.var_timeout.set("999999")

        request = self.app._request(demo_mode=False)
        self.assertIsNotNone(request)
        self.assertEqual(request.discovery.max_depth, 2)
        self.assertEqual(request.discovery.workers, 8)
        self.assertEqual(request.discovery.timeout, 120, "limitato al massimo previsto")

    def test_importando_un_inventario_i_campi_del_crawl_si_riattivano(self):
        """Tk chiama il `command` di una spunta solo quando e' l'utente a
        cliccarla: caricando un inventario con il crawl acceso i campi
        restavano grigi e non si riusciva a correggere ne' la profondita'
        ne' le reti appena importate."""
        self.assertEqual(str(self.app.spin_depth.cget("state")), "disabled")

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inv.yaml"
            path.write_text(
                "discovery:\n"
                "  crawl: true\n"
                "  max_depth: 3\n"
                "  poll_access_points: true\n"
                "  allowed_subnets:\n"
                "    - 10.10.10.0/24\n"
                "devices:\n"
                "  - 10.10.10.11\n",
                encoding="utf-8",
            )
            with unittest.mock.patch(
                "tkinter.filedialog.askopenfilename", return_value=str(path)
            ):
                self.app._import_inventory()

        self.assertTrue(self.app.var_crawl.get())
        self.assertTrue(self.app.var_aps.get())
        self.assertEqual(str(self.app.spin_depth.cget("state")), "normal")
        self.assertEqual(str(self.app.entry_subnets.cget("state")), "normal")
        self.assertEqual(str(self.app.chk_aps.cget("state")), "normal")

    def _importa(self, testo: str) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "inv.yaml"
            path.write_text(testo, encoding="utf-8")
            with unittest.mock.patch(
                "tkinter.filedialog.askopenfilename", return_value=str(path)
            ):
                self.app._import_inventory()

    INVENTARIO = (
        "defaults:\n"
        "  read_timeout: 90\n"
        "discovery:\n"
        "  crawl: true\n"
        "  max_depth: 2\n"
        "  allowed_subnets: [10.10.10.0/24]\n"
        "  exclude_hosts: [10.10.10.254]\n"
        "  exclude_name_patterns: ['^AP-']\n"
        "filters:\n"
        "  exclude_name_patterns: ['^SEP']\n"
        "devices:\n"
        "  - host: 10.10.10.11\n"
        "    port: 2222\n"
        "    tier: 0\n"
        "    username: locale\n"
        "    password: segreta\n"
    )

    def test_le_esclusioni_dell_inventario_restano_attive(self):
        """La finestra non ha campi per le esclusioni: prima le buttava, e un
        apparato che il file escludeva veniva interrogato lo stesso."""
        self._importa(self.INVENTARIO)
        self.app.cred_vars[0][0].set("svc")
        self.app.cred_vars[0][1].set("altra")
        request = self.app._request(demo_mode=False)
        self.assertIn("10.10.10.254", request.discovery.exclude_hosts)
        self.assertEqual(request.discovery.exclude_name_patterns, ["^AP-"])
        self.assertEqual(request.exclude_patterns, ["^SEP"])
        self.assertEqual(request.discovery.read_timeout, 90)
        target = request.targets[0]
        self.assertEqual((target.port, target.tier), (2222, 0))
        self.assertEqual([c.username for c in target.credentials], ["locale"])

    def test_importare_due_volte_non_raddoppia_le_righe(self):
        self._importa(self.INVENTARIO)
        self._importa(self.INVENTARIO)
        self.assertEqual(len(self.app.tree.get_children()), 1)

    def test_profondita_zero_spegne_il_crawl(self):
        """Il campo della finestra parte da 1: con "Segui i vicini" acceso
        si sarebbe sceso di un livello che il file non chiedeva."""
        self._importa(self.INVENTARIO.replace("max_depth: 2", "max_depth: 0"))
        self.assertFalse(self.app.var_crawl.get())

    def test_nomi_e_esclusioni_sopravvivono_al_salvataggio(self):
        """"core #1" in YAML senza virgolette diventava "core" e un
        commento; e le esclusioni non venivano scritte affatto."""
        self._importa(self.INVENTARIO)
        riga = self.app.tree.get_children()[0]
        self.app.tree.set(riga, "name", "core #1: piano 2")
        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "salvato.yaml")
            with unittest.mock.patch(
                "tkinter.filedialog.asksaveasfilename", return_value=path
            ):
                self.app._export_inventory()
            salvato = inventory_module.load(path)
            testo = Path(path).read_text(encoding="utf-8")
        self.assertEqual(salvato.devices[0].name, "core #1: piano 2")
        self.assertEqual(salvato.devices[0].port, 2222)
        self.assertIn("10.10.10.254", salvato.discovery.exclude_hosts)
        self.assertEqual(salvato.exclude_name_patterns, ["^SEP"])
        self.assertNotIn("segreta", testo, "le password non si scrivono")

    def test_l_ordine_dei_protocolli_sopravvive_al_giro_per_il_file(self):
        """Si prepara l'elenco una volta, lo si salva e lo si riapre al
        negozio: se l'ordine non torna indietro, al secondo giro si riparte
        da SSH senza che nessuno se ne accorga."""
        self.app.var_host.set("10.10.10.11")
        self.app.var_transport.set("telnet, poi SSH")
        self.app._add_device()

        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "inv.yaml")
            with unittest.mock.patch(
                "tkinter.filedialog.asksaveasfilename", return_value=path
            ):
                self.app._export_inventory()
            # Via la riga scritta a mano: quello che si verifica e' la riga
            # che torna dal file, e l'importazione aggiunge in coda.
            self.app.tree.delete(*self.app.tree.get_children())
            with unittest.mock.patch(
                "tkinter.filedialog.askopenfilename", return_value=path
            ):
                self.app._import_inventory()

        riga = self.app.tree.get_children()[0]
        self.assertEqual(self.app.tree.set(riga, "transport"), "telnet, poi SSH")
        self.assertEqual(
            self.app._targets()[0].transports, (platforms.TELNET, platforms.SSH)
        )

    def test_reti_consentite_scartano_quelle_non_valide(self):
        self.app.var_subnets.set("10.10.10.0/24, non-una-rete; 192.168.0.0/16")
        self.assertEqual(
            self.app._subnets(), ["10.10.10.0/24", "192.168.0.0/16"]
        )


class TestRichiesta(GuiTestCase):
    def _fill(self):
        self.app.var_host.set("10.10.10.11")
        self.app._add_device()
        self.app.cred_vars[0][0].set("svc")
        self.app.cred_vars[0][1].set("segreto")

    def test_richiesta_completa(self):
        self._fill()
        self.app.var_out.set("risultato")
        self.app.var_title.set("Sede di prova")
        request = self.app._request(demo_mode=False)
        self.assertIsNotNone(request)
        self.assertEqual(request.out_dir, Path("risultato"))
        self.assertEqual(request.title, "Sede di prova")
        self.assertEqual(request.include_roles, set(roles.INFRASTRUCTURE))
        self.assertEqual(sorted(request.formats), ["csv", "drawio", "html"])
        self.assertIsNone(request.raw_dir)

    def test_tutti_i_ruoli(self):
        self._fill()
        self.app.var_roles.set("tutto, anche telefoni e host")
        self.assertIsNone(self.app._request(demo_mode=False).include_roles)

    def test_output_grezzo_sotto_la_cartella_scelta(self):
        self._fill()
        self.app.var_out.set("risultato")
        self.app.var_raw.set(True)
        self.assertEqual(self.app._request(demo_mode=False).raw_dir, Path("risultato") / "raw")

    def test_crawl_senza_reti_non_parte(self):
        """La guardia del perimetro deve valere anche dalla finestra."""
        self._fill()
        self.app.var_crawl.set(True)
        self.app.var_subnets.set("")
        with unittest.mock.patch("tkinter.messagebox.showwarning") as warned:
            self.assertIsNone(self.app._request(demo_mode=False))
        self.assertTrue(warned.called)

    def test_senza_credenziali_non_parte(self):
        self.app.var_host.set("10.10.10.11")
        self.app._add_device()
        for username, password, secret in self.app.cred_vars:
            username.set("")
            password.set("")
            secret.set("")
        with unittest.mock.patch("tkinter.messagebox.showwarning") as warned:
            self.assertIsNone(self.app._request(demo_mode=False))
        self.assertTrue(warned.called)

    def test_demo_non_richiede_apparati_ne_credenziali(self):
        request = self.app._request(demo_mode=True)
        self.assertIsNotNone(request)
        self.assertEqual(request.targets, [])


if __name__ == "__main__":
    unittest.main()
