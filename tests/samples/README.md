# Output di esempio

Ogni file e' l'output reale di un comando, usato dai test per verificare i
parser senza bisogno di apparati.

Nomi, indirizzi, MAC e seriali sono sostituiti con valori finti della
stessa lunghezza: le colonne restano allineate e la rete del cliente non
finisce nel repository.  Dei MAC resta l'OUI del produttore.

Quando un parser sbaglia su un apparato vero, il modo giusto di sistemarlo e':

1. salvare qui l'output che ha dato problemi, anonimizzato come sopra, con
   un nome che dica famiglia e comando (`nxos_show_interface_status.txt`);
2. aggiungere in `tests/test_parsers.py` un test che asserisca cosa si
   aspetta da quell'output;
3. correggere il parser finche' il test passa.

Cosi' la regressione non torna, e il file resta come documentazione del
formato che quella piattaforma stampa davvero.

Quando due campioni servono insieme -- come `show lldp neighbors detail` e
`show lldp neighbors`, che il collector appaia -- vanno presi dallo stesso
apparato nella stessa scansione: l'output di `--save-raw` e' li' per
questo.  Appaiare due campioni di apparati diversi verifica il codice ma
non dice niente sul formato.
