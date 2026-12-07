"""Parser dell'output CLI.

Sono funzioni pure testo -> oggetti: nessuna connessione, nessuno stato.
Cosi' si possono verificare su output di esempio senza avere apparati sotto
mano (vedi `tests/`).
"""

from netmap.parsers import cdp, facts, lldp, tables

__all__ = ["cdp", "lldp", "facts", "tables"]
