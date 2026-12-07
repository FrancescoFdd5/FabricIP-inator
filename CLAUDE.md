# CLAUDE.md

Behavioral guidelines to reduce common LLM coding mistakes. Merge with project-specific instructions as needed.

**Tradeoff:** These guidelines bias toward caution over speed. For trivial tasks, use judgment.

## 1. Think Before Coding

**Don't assume. Don't hide confusion. Surface tradeoffs.**

Before implementing:
- State your assumptions explicitly. If uncertain, ask.
- If multiple interpretations exist, present them - don't pick silently.
- If a simpler approach exists, say so. Push back when warranted.
- If something is unclear, stop. Name what's confusing. Ask.

## 2. Simplicity First

**Minimum code that solves the problem. Nothing speculative.**

- No features beyond what was asked.
- No abstractions for single-use code.
- No "flexibility" or "configurability" that wasn't requested.
- No error handling for impossible scenarios.
- If you write 200 lines and it could be 50, rewrite it.

Ask yourself: "Would a senior engineer say this is overcomplicated?" If yes, simplify.

## 3. Surgical Changes

**Touch only what you must. Clean up only your own mess.**

When editing existing code:
- Don't "improve" adjacent code, comments, or formatting.
- Don't refactor things that aren't broken.
- Match existing style, even if you'd do it differently.
- If you notice unrelated dead code, mention it - don't delete it.

When your changes create orphans:
- Remove imports/variables/functions that YOUR changes made unused.
- Don't remove pre-existing dead code unless asked.

The test: Every changed line should trace directly to the user's request.

## 4. Goal-Driven Execution

**Define success criteria. Loop until verified.**

Transform tasks into verifiable goals:
- "Add validation" → "Write tests for invalid inputs, then make them pass"
- "Fix the bug" → "Write a test that reproduces it, then make it pass"
- "Refactor X" → "Ensure tests pass before and after"

For multi-step tasks, state a brief plan:
```
1. [Step] → verify: [check]
2. [Step] → verify: [check]
3. [Step] → verify: [check]
```

Strong success criteria let you loop independently. Weak criteria ("make it work") require constant clarification.

---

**These guidelines are working if:** fewer unnecessary changes in diffs, fewer rewrites due to overcomplication, and clarifying questions come before implementation rather than after mistakes.

---

## FabricIP-inator: regole di questo progetto

Il programma si chiama **FabricIP-inator**. Il pacchetto Python resta `netmap`
(`python -m netmap`) e restano le variabili `NETMAP_*`: non si rinominano.

### Ogni modifica, in quest'ordine

1. `archivia.bat` **prima** di toccare il sorgente: congela in
   `archive/<versione attuale>` il codice di quella versione. Per le
   versioni fino alla 1.1.0 l'archivio e' l'unico modo di ritrovare il
   codice di un exe consegnato: git parte dalla 1.2.0.
2. Si alza il numero in `version.txt`.
3. Si modifica, con i test: `python -m unittest discover -s tests -t .`
4. `archivia.bat` di nuovo, a lavoro finito.

La versione sta **solo** in `version.txt`, su una riga: la leggono il
programma, il report, `compila.bat` (nome dell'exe) e `archivia.bat` (nome
della cartella). Le modifiche a questo CLAUDE.md non alzano la versione.

### Li fa l'utente

- **La build.** `compila.bat` lo lancia l'utente: non eseguire PyInstaller.
- **Le scansioni su apparati veri.** Le credenziali non passano dalla chat:
  la scansione la lancia l'utente, che poi manda il report e l'output di
  `--save-raw`.

### Lingua

Tutto in italiano: commenti, docstring, interfaccia, messaggi del registro,
README, test. Moduli, classi e funzioni del pacchetto hanno nomi inglesi.

### Sicurezza: regole che non si allentano

- Solo comandi `show`, controllati uno per uno da
  `platforms.is_command_allowed` prima di spedirli.
- Il crawl senza `allowed_subnets` / `--allow` non parte.
- Gli access point si interrogano solo se richiesto (`poll_access_points` /
  `--poll-aps`); telefoni, host e non classificati mai.
- Le password non si scrivono da nessuna parte: chat, riga di comando,
  inventario esportato, registro. Arrivano da `--ask-pass`, dalle variabili
  `NETMAP_USERNAME` / `NETMAP_PASSWORD` (anche con `_2` e `_3`, piu'
  `NETMAP_SECRET`) o dai campi della finestra.
- In telnet le credenziali viaggiano in chiaro: lo si scrive nel registro
  quando una connessione telnet riesce davvero.

### Dati del cliente

`out/`, `raw/` e gli inventari veri (`inventory.yaml`, `inventory.*.yaml`)
contengono la rete del cliente: restano fuori da git e da `archivia.bat`.

### Git e GitHub

Il repository e' **pubblico**: https://github.com/FrancescoFdd5/FabricIP-inator.
Quello che entra in un commit resta nella storia anche se poi lo si toglie.

- Nessun riferimento all'utente o all'azienda, nessun dato del cliente.
  Prima di ogni push si cercano nel contenuto in stage nomi di sito, IP,
  MAC e seriali veri (`git grep --cached`). I campioni nuovi in
  `tests/samples/` si anonimizzano come dice il loro README.
- Autore dei commit: "Console di Spilamberto" con l'email noreply di
  GitHub, gia' impostati nella configurazione locale del repository.
- `archive/` resta fuori dal repository: le copie fino alla 1.1.0 hanno
  nei campioni la rete vera del cliente.
- Le release si chiamano `v<versione>` e hanno allegato l'exe che compila
  l'utente. Prima di allegarlo se ne controlla il contenuto con i reader
  di PyInstaller: niente percorsi assoluti, niente nomi personali.

### Quello che arriva dalla rete e' dato ostile

Hostname, descrizioni di porta, modelli, versioni e nomi di VLAN li decide
l'apparato dall'altro capo del cavo. Si neutralizzano nel punto in cui
entrano nel formato di output: `esc()` nella pagina HTML (virgolette
comprese, perche' finiscono dentro attributi), `quoteattr` nel `.drawio`,
`csv_out._safe` nei CSV (una cella che comincia con `=` diventa una formula
in Excel).

### La mappa

Gli hostname si scrivono sempre interi: mai accorciarli, nemmeno per
guadagnare spazio. Il disegno si stringe con spaziatura, bolle e filtri.

### Parser

Un parser che sbaglia su un apparato vero si corregge partendo dall'output
vero di quell'apparato: vedi `tests/samples/README.md`.
