# FabricIP-inator

Mappa di una rete Cisco costruita da CDP e LLDP. Il programma si collega
agli apparati via SSH o telnet, legge quello che i protocolli di vicinato
gia' sanno -- chi e' attaccato a quale porta -- e ne ricava una mappa
interattiva, un diagramma modificabile e l'inventario in CSV.

Autore: **Console di Spilamberto** · Versione: **1.2.1** ·
[Scarica l'exe per Windows](https://github.com/FrancescoFdd5/FabricIP-inator/releases/latest)

Piattaforme coperte: **IOS / IOS-XE**, **NX-OS**, **IOS-XR**, **CBS / SG**
(small business).

## Indice

- [Cosa produce](#cosa-produce)
- [Avvio rapido](#avvio-rapido)
- [Requisiti](#requisiti)
- [La finestra](#la-finestra)
- [Da riga di comando](#da-riga-di-comando)
- [Protocolli e credenziali](#protocolli-e-credenziali)
- [Inventario](#inventario)
- [Tutte le opzioni](#tutte-le-opzioni)
- [Comandi inviati](#comandi-inviati)
- [Sicurezza](#sicurezza)
- [Come funziona](#come-funziona)
- [Sistemare la mappa](#sistemare-la-mappa)
- [Limiti noti](#limiti-noti)
- [Sviluppo](#sviluppo)

## Cosa produce

Dalla stessa scansione escono quattro file:

| file | a cosa serve |
|---|---|
| `mappa.html` | mappa interattiva: zoom, ricerca, filtri, e il disegno si corregge a mano (vedi [Sistemare la mappa](#sistemare-la-mappa)). Un file solo, si apre con un doppio clic |
| `mappa.drawio` | stesso disegno, modificabile in [diagrams.net](https://www.diagrams.net/): la base per la documentazione da consegnare |
| `apparati.csv` | inventario, un apparato per riga: ruolo, livello, modello, software, versione, seriale, IP di management, se e' stato interrogato, se ha risposto, numero di collegamenti e note |
| `link.csv` | collegamenti, uno per riga: i due capi con le porte, i protocolli che li hanno visti, se sono confermati da entrambi i lati, port-channel e porte fisiche, velocita' e descrizione |

I CSV usano il punto e virgola, perche' Excel in italiano li apre cosi' con
un doppio clic (`--delimiter` per cambiarlo).

La cartella [`esempio/`](esempio/) contiene i quattro file generati dalla
rete finta di `--demo`: e' il modo piu' veloce di vedere il risultato.
`mappa.html` va scaricata e aperta nel browser, perche' GitHub ne mostra
solo il sorgente.

## Avvio rapido

### Con l'exe (Windows, senza installare niente)

1. Scarica `FabricIP-inator-1.2.1.exe` dalla pagina
   [Releases](https://github.com/FrancescoFdd5/FabricIP-inator/releases/latest).
   E' un file solo, con dentro Python e tutte le librerie.
2. Doppio clic: si apre la finestra.
3. **Mappa di esempio** genera il risultato da una rete finta, senza
   collegarsi a niente.
4. Per una rete vera: aggiungi gli apparati, una credenziale in sola
   lettura, e **Avvia scansione**.

L'exe non e' firmato digitalmente: al primo avvio Windows SmartScreen puo'
mostrare *Windows ha protetto il PC*. Si prosegue con *Ulteriori
informazioni* e poi *Esegui comunque*.

### Dal sorgente

```bash
git clone https://github.com/FrancescoFdd5/FabricIP-inator.git
cd FabricIP-inator
pip install -r requirements.txt
python -m netmap --gui
```

Su Windows c'e' anche **`FabricIP-inator.bat`**: doppio clic, controlla che
Python ci sia e, se mancano le librerie, si offre di installarle. Il prompt
resta aperto solo se qualcosa va storto, cosi' l'errore si puo' leggere. Per
tenerlo a portata di mano: tasto destro sul .bat, *Crea collegamento*, e
sposta il collegamento sul desktop o sulla barra delle applicazioni.

## Requisiti

**Sul computer**

* per l'exe: Windows, nient'altro;
* per il sorgente: Python 3.10 o superiore, con tkinter per la finestra
  (fa parte dell'installazione standard di Python per Windows). Le
  dipendenze sono in `requirements.txt`: `netmiko`, che si porta dietro
  paramiko, textfsm e ntc-templates, e `PyYAML` per l'inventario;
* un browser per la mappa HTML. La libreria di disegno (vis-network) arriva
  da CDN: senza internet si usa `--embed-js` (vedi [Limiti noti](#limiti-noti)).

**Sulla rete**

* SSH (porta 22) o telnet (porta 23) verso gli apparati da interrogare;
* un utente in **sola lettura**: il programma invia soltanto comandi `show`;
* CDP o LLDP attivi sugli apparati: sono loro la fonte della mappa.

## La finestra

E' il modo normale di usarlo. Dall'alto in basso:

| riquadro | cosa contiene |
|---|---|
| **Apparati** | indirizzo, nome, piattaforma e protocollo di ogni apparato da interrogare. *Importa inventario...* e *Salva inventario...* leggono e scrivono lo stesso YAML della riga di comando |
| **Credenziali** | tre righe utente / password / enable secret, provate in ordine finche' una funziona |
| **Scoperta** | *Segui i vicini oltre quelli elencati*, profondita', reti consentite (obbligatorie per seguire i vicini), *Collegati anche agli access point*, connessioni in parallelo, timeout |
| **Risultato** | cartella, titolo, cosa tenere *in mappa* (*solo apparati di rete* oppure *tutto, anche telefoni e host*), formati, unione dei link dello stesso port-channel, salvataggio dell'output grezzo |
| **Registro** | i messaggi della scansione, mentre gira |

La scansione gira in un thread suo, quindi la finestra resta viva e si puo'
interrompere. Alla fine due pulsanti aprono la mappa e la cartella.

Le password stanno solo in memoria: non vengono salvate nell'inventario
esportato ne' scritte nel registro.

**Mappa di esempio** genera tutto da una rete finta, senza collegarsi a
niente: serve a vedere il risultato prima ancora di avere le credenziali.

Spuntando *Segui i vicini* si abilita anche **Collegati anche agli access
point**: serve quando occorrono seriale, modello e versione delle radio,
che CDP non annuncia e che si leggono solo da `show inventory`.

Dal sorgente la finestra si apre anche con:

```bash
python -m netmap --gui
python netmap\gui.py
```

## Da riga di comando

Stesso motore della finestra, utile per automatizzare. Si usa dal sorgente:
l'exe e' compilato senza console e al doppio clic apre la finestra.

**Senza collegarsi a niente**, per vedere l'output:

```bash
python -m netmap --demo -o esempio
```

**Un elenco di apparati noti** (il caso normale):

```bash
python -m netmap -i inventory.yaml -o out
```

**Qualche apparato al volo**, senza file di inventario:

```bash
python -m netmap -s 10.0.0.1 -s 10.0.0.11 -u svc-netmap --ask-pass -o out
```

**Partendo da un seed e seguendo i vicini** (scoperta ricorsiva):

```bash
python -m netmap -s 10.0.0.1 --crawl --depth 3 --allow 10.0.0.0/8 -u svc-netmap --ask-pass -o out
```

La password non si passa mai sulla riga di comando: o `--ask-pass`, o la
variabile d'ambiente `NETMAP_PASSWORD`.

```powershell
$env:NETMAP_USERNAME = "svc-netmap"
$env:NETMAP_PASSWORD = "..."
python -m netmap -i inventory.yaml -o out
```

## Protocolli e credenziali

Su un sito reale non si sa in anticipo quale switch parli SSH e quale solo
telnet, ne' quale password sia finita su quale apparato. Per questo ogni
apparato viene provato con **piu' protocolli e piu' credenziali**.

Il default e' `auto`: prima SSH, poi telnet. Dove si sa gia', conviene
dirlo, perche' si risparmia un tentativo:

```yaml
devices:
  - host: 10.10.10.12
    transport: telnet         # ha solo telnet
  - host: 10.10.10.13
    transport: ssh
    os: smb
  - host: 10.10.10.14
    transport: telnet-ssh     # prima il telnet, SSH come ripiego
```

I valori sono quattro: `auto`, `telnet-ssh`, `ssh`, `telnet` (nella finestra:
*SSH, poi telnet* / *telnet, poi SSH* / *solo SSH* / *solo telnet*). I primi
due provano entrambi i protocolli e cambiano solo l'ordine; gli altri due
escludono quello che non nominano.

`telnet-ssh` serve a un caso che capita: SSH **risponde** ma non autentica
nessuno, e solo il telnet entra. Li' `auto` non sbaglia la mappa, ma spende
un'autenticazione fallita per credenziale su ogni apparato prima di arrivare
al telnet: tempo perso, e dove c'e' un AAA che conta i tentativi, un modo di
farsi bloccare l'utenza. Il crawl eredita l'ordine del seed da cui parte,
quindi lo si dice una volta sola.

Le credenziali sono una lista ordinata:

```yaml
credentials:
  - username_env: NETMAP_USERNAME
    password_env: NETMAP_PASSWORD
  - username: admin
    password_env: NETMAP_PASSWORD_2
    label: vecchi apparati
```

Nella finestra ci sono tre righe. Da riga di comando si usano
`NETMAP_USERNAME` / `NETMAP_PASSWORD`, con i suffissi `_2` e `_3` per la
seconda e la terza; la enable secret sta in `NETMAP_SECRET`.

Due comportamenti che contano, e che non sono scontati:

* **un rifiuto di connessione interrompe i tentativi su quel protocollo.**
  Se la porta e' chiusa, provare le altre credenziali non cambia nulla:
  allunga i tempi e, dove c'e' AAA, accumula autenticazioni fallite che
  possono bloccare l'utenza;
* **la credenziale che funziona viene provata per prima sugli apparati
  successivi.** Su una rete dove la password e' la stessa ovunque questo
  azzera i tentativi inutili dal secondo apparato in poi.

La piattaforma viene riconosciuta leggendo `show version` dopo essersi
collegati, quindi funziona anche in telnet. Se risulta un apparato small
business, la sessione viene riaperta con il driver giusto, perche' il
comando per togliere la paginazione non e' lo stesso dell'IOS.

La porta di default segue il protocollo: 22 per SSH, 23 per telnet. Con
`--port` si forza qualunque altra.

## Inventario

Vedi [inventory.example.yaml](inventory.example.yaml), commentato: si copia
in `inventory.yaml` e si adatta. In breve:

```yaml
defaults:
  os: auto                    # auto | ios | nxos | iosxr | smb
  username_env: NETMAP_USERNAME
  password_env: NETMAP_PASSWORD

discovery:
  crawl: false
  allowed_subnets: [10.0.0.0/8]

filters:
  include_roles: [switch, l3switch, router, firewall, wlc]

devices:
  - host: 10.0.0.1
    os: nxos
    tier: 0                   # livello forzato: 0 = core
  - 10.0.1.21                 # forma breve
```

Le password non si scrivono nell'inventario: si indica il nome della
variabile d'ambiente da cui leggerle, cosi' il file si puo' versionare.
Indicare `os` esplicitamente evita una connessione in piu' per il
riconoscimento automatico.

I ruoli disponibili per `include_roles` e `--roles` sono `switch`,
`l3switch`, `router`, `firewall`, `wlc`, `ap`, `phone`, `server`,
`printer`, `camera`, `ups`, `host` e `unknown`.

## Tutte le opzioni

`python -m netmap --help` stampa lo stesso elenco.

| opzione | effetto |
|---|---|
| **apparati** | |
| `-i`, `--inventory FILE` | file di inventario YAML |
| `-s`, `--seed HOST` | apparato da cui partire (ripetibile); alternativo all'inventario |
| `--os auto\|ios\|nxos\|iosxr\|smb` | famiglia software dei seed (default `auto`, riconosciuta da `show version`) |
| `--transport auto\|telnet-ssh\|ssh\|telnet` | protocolli da provare, in ordine (default `auto`: prima SSH, poi telnet) |
| `--telnet` | scorciatoia per `--transport telnet` |
| `--port PORTA` | porta di connessione (default 22 per SSH, 23 per telnet) |
| `--demo` | genera la mappa dalla rete di esempio, senza collegarsi a niente |
| **credenziali** | |
| `-u`, `--user UTENTE` | utente (default: `NETMAP_USERNAME`) |
| `--ask-pass` | chiede la password a schermo |
| `--ask-secret` | chiede la enable secret a schermo |
| **scoperta ricorsiva** | |
| `--crawl` | segue i vicini oltre i seed |
| `--depth N` | profondita' massima (default 2) |
| `--allow CIDR` | rete in cui e' consentito tentare la connessione (ripetibile, obbligatoria con `--crawl`) |
| `--exclude HOST` | indirizzo o nome da non interrogare (ripetibile) |
| `--exclude-name REGEX` | esclude gli apparati il cui nome corrisponde, per esempio `'^AP-'` (ripetibile) |
| `--poll-aps` | si collega anche agli access point, per seriale e modello da `show inventory` |
| `--workers N` | connessioni in parallelo (default 8) |
| `--timeout SECONDI` | timeout di connessione |
| `--read-timeout SECONDI` | timeout di lettura dei comandi |
| `--no-stp` | salta `show spanning-tree root`: scansione piu' veloce, mappa meno ricca |
| `--no-interfaces` | salta `show interfaces status`: scansione piu' veloce, mappa meno ricca |
| **output** | |
| `-o`, `--out CARTELLA` | cartella di destinazione (default `out`) |
| `--title TITOLO` | titolo della mappa |
| `--formats html,drawio,csv` | formati da generare (default: tutti) |
| `--roles RUOLI` | ruoli da tenere in mappa, oppure `all` per tenere anche telefoni, AP e host (default: quelli dell'inventario, altrimenti `switch,l3switch,router,firewall,wlc`) |
| `--no-collapse-lag` | disegna i cavi del port-channel uno per uno |
| `--no-port-labels` | niente nomi di porta sui link del draw.io |
| `--embed-js FILE` | include una copia locale di `vis-network.min.js` nella pagina, per postazioni senza internet |
| `--delimiter C` | separatore dei CSV (default `;`, per Excel italiano) |
| `--save-raw CARTELLA` | salva l'output grezzo di ogni comando, per correggere un parser che sbaglia |
| **altro** | |
| `--gui` | apre la finestra invece di lavorare da riga di comando |
| `-q`, `--quiet` | meno messaggi |
| `--version` | stampa nome e versione |

## Comandi inviati

Solo letture. Se un comando non esiste su quella piattaforma si passa al
successivo senza far fallire la raccolta.

| | IOS / IOS-XE | NX-OS | IOS-XR | CBS / SG |
|---|---|---|---|---|
| driver SSH | `cisco_ios` | `cisco_nxos` | `cisco_xr` | `cisco_s300` |
| driver telnet | `cisco_ios_telnet` | `cisco_nxos_telnet` | `cisco_xr_telnet` | `cisco_s300_telnet` |
| vicini | `show cdp neighbors detail`, `show lldp neighbors detail`, e `show lldp neighbors` se serve | idem | idem | `show lldp neighbors` (tabella) |
| identita' | `show version` | `show version` | `show version` | `show version`, `show system` |
| porte | `show interfaces status` | `show interface status` | `show interfaces description` | `show interfaces status` |
| aggregati | `show etherchannel summary` | `show port-channel summary` | `show bundle brief` | `show interfaces port-channel` |
| gerarchia | `show spanning-tree root` | `show spanning-tree root` | - | - |
| pezzi | `show inventory` | `show inventory` | `show inventory` | `show inventory` |

`show inventory` riempie solo i buchi lasciati da `show version`: seriale e
codice prodotto. Serve soprattutto sugli access point, dove `show version`
non riporta il seriale.

La tabella `show lldp neighbors` si chiede **solo quando serve**: diverse
versioni IOS stampano i blocchi del `detail` senza la riga `Local Intf`,
cioe' senza dire su quale porta sta il vicino (visto su 2960 con
12.2(50)SE4 e 12.2(55)SE7). In quel caso il `detail` da solo e'
inutilizzabile — un link senza il capo da cui parte non si disegna — e
spariscono tutti gli apparati che si annunciano solo in LLDP, per esempio i
firewall Meraki. La porta locale si recupera dalla tabella e si rimette ai
blocchi appaiando nome annunciato e porta remota. Dove `Local Intf` c'e', il
comando in piu' non viene inviato.

## Sicurezza

Un programma che si collega da solo agli apparati di una rete deve avere
limiti che non dipendono dall'attenzione di chi lo usa. Questi stanno nel
codice.

### Solo letture

Ogni comando passa da `platforms.is_command_allowed` prima di essere
spedito, e passano solo i `show`. Per questo basta un utente in sola
lettura, e il controllo e' nel codice, non solo nelle intenzioni.

### Il crawl

Un vicino annunciato non e' un invito a collegarsi. Con `--crawl` valgono
tre regole che non si aggirano:

1. si tenta la connessione solo verso indirizzi dentro `allowed_subnets` /
   `--allow`, e **senza reti dichiarate il crawl si rifiuta di partire**;
2. si seguono solo i vicini classificati come apparati di rete: mai
   telefoni, host o stampanti. Gli access point si seguono soltanto se lo
   si chiede, con la spunta *Collegati anche agli access point* o
   `--poll-aps`;
3. si inviano solo comandi `show`, verificati uno per uno prima di spedirli.

Gli apparati che non rispondono restano in mappa con il motivo
dell'errore. Sapere che un apparato esiste e non ha risposto vale piu' che
vederlo sparire.

### Le password

Non si scrivono da nessuna parte: ne' sulla riga di comando, ne'
nell'inventario, ne' nel registro, ne' nei file esportati. Arrivano da
`--ask-pass` / `--ask-secret`, dalle variabili d'ambiente o dai campi della
finestra, e restano in memoria. Nell'inventario si scrive solo il *nome*
della variabile da cui leggerle.

In telnet le credenziali viaggiano in chiaro sulla rete. Il programma lo
scrive nel registro quando una connessione telnet riesce davvero, non come
avviso generico in partenza.

### Quello che arriva dalla rete

Hostname, descrizioni di porta, modelli, versioni e nomi di VLAN li decide
l'apparato dall'altro capo del cavo, e finiscono in file che qualcuno apre.
Vengono neutralizzati nel punto in cui entrano in ciascun formato: sfuggiti
nella pagina HTML (virgolette comprese, perche' finiscono anche dentro
attributi) e nel `.drawio`; nei CSV una cella che comincia con `=`, `+`,
`-` o `@` riceve un apostrofo davanti, cosi' Excel non la esegue come
formula.

### I dati del cliente

`out/`, `raw/` e gli inventari veri (`inventory.yaml`, `inventory.*.yaml`)
contengono la rete del cliente: `.gitignore` li tiene fuori dal
repository. I campioni dei test sono anonimizzati (vedi [Sviluppo](#sviluppo)).

## Come funziona

```
inventario/seed  ->  Collector  ->  Parser  ->  Identita'  ->  Grafo  ->  Export
                     (SSH)         (CDP/LLDP)   (union-find)   (dedup)
```

Leggere CDP e LLDP e' la parte facile. Il lavoro vero sono i cinque modi in
cui una mappa costruita cosi' viene sbagliata.

### 1. Lo stesso apparato con nomi diversi

Un switch si presenta in modo diverso a seconda di chi lo guarda: il suo
`show version` dice `SW-ACC-01`, il CDP del vicino dice
`SW-ACC-01.corp.local`, l'LLDP di un altro riporta solo il MAC del chassis,
e il management IP e' `10.1.1.2`. Senza riconciliazione diventano quattro
nodi.

Si raccolgono tutti gli alias (nome, IP, MAC, seriale), ognuno con il
proprio prefisso per non confondere un nome con un indirizzo, e si fondono
con una **union-find**: ogni componente connessa e' un apparato fisico.

Il modo in cui questo approccio fallisce e' la fusione a valanga: un alias
spurio unisce mezza rete in un nodo solo. Le difese sono tre:

* gli alias inutili (`0.0.0.0`, MAC a zeri, seriali vuoti) sono in lista nera;
* i nomi generici (`Switch`, `Router`: il default di fabbrica mai cambiato)
  non fondono niente, diventano nodi anonimi distinti per cavo;
* se un vicino annuncia un seriale che contraddice l'apparato gia' noto con
  quel nome, **si crede al seriale** e i due nodi restano separati. Il
  conflitto viene riportato a fine scansione, non nascosto.

### 2. I nomi delle interfacce

CDP scrive `GigabitEthernet1/0/49`, LLDP scrive `Gi1/0/49`, NX-OS usa
`Ethernet1/1`, IOS-XR `TenGigE0/0/0/1`, CBS `gi1`. Tutti vengono riportati a
una forma canonica, altrimenti il link visto da un lato e quello visto
dall'altro non si riconoscono.

Con un'eccezione voluta: quello che non e' un'interfaccia resta com'e'. Un
telefono IP annuncia la propria porta come `Port 1`, e trasformarla in
`Port-channel1` inventerebbe un aggregato che non esiste.

### 3. I link duplicati

Un cavo fra A e B viene annunciato fino a quattro volte: CDP e LLDP, da
entrambi i lati. La chiave canonica e' la coppia ordinata (nodo, porta), e
le quattro osservazioni collassano in un arco solo che si ricorda **da quali
lati** e' stato visto.

Un link visto da un lato solo viene disegnato tratteggiato. Di solito
significa che il vicino non e' stato interrogato, ma a volte significa che
qualcosa non torna, e in quel caso si vuole vederlo.

### 4. Il rumore

CDP e LLDP tirano dentro telefoni, access point, host ESXi, stampanti, UPS,
telecamere. Ogni nodo viene classificato per ruolo (da capabilities e
modello) e per default la mappa tiene solo l'ossatura: switch, router,
firewall, wireless controller. Con `--roles all` c'e' tutto.

### 5. Il gomitolo

Un force-directed su cinquanta switch e' illeggibile. I core si riconoscono
da root bridge STP, modello hardware e numero di collegamenti; tutti gli
altri prendono il livello dalla **distanza in hop dal core**, che e' la
gerarchia vera e non una supposizione sul modello. I cavi dello stesso
port-channel collassano in un arco solo, etichettato `Po1 x2`.

## Sistemare la mappa

CDP e LLDP dicono chi e' attaccato a chi, non come va disegnata una rete.
Chi guarda il report sa cose che i protocolli non annunciano: quale
firewall e' il master, che dietro a uno switch muto c'e' un media
converter, che quei venti telefoni non interessano a nessuno. Quindi la
pagina HTML si corregge a mano, nel browser, senza rigenerare il file.

| cosa | come |
|---|---|
| correggere nome e tipo | la tendina del tipo e il pulsante *Rinomina* nel pannello: servono sui tanti apparati che CDP e LLDP lasciano "non classificato" o annunciano col solo MAC. Un apparato riclassificato come switch o firewall smette di finire nelle bolle delle foglie |
| nascondere un apparato | tasto destro, *Nascondi*. Oppure selezione multipla con Ctrl e il tasto Canc |
| togliere un ramo intero | tasto destro, *Nascondi anche quello che ci sta appeso*: via lo switch e tutto cio' che restava attaccato solo tramite lui |
| rimettere tutto | *Mostra tutto* nella barra, che compare con il numero di apparati nascosti |
| cambiare livello | le frecce su/giu' nel pannello, o la voce nel menu |
| mettere due apparati sullo stesso livello | Ctrl + clic su entrambi, poi *Stesso livello*: e' il caso dei due firewall in cima |
| rifare tutta la gerarchia | tasto destro, *Rifai la gerarchia da qui*: i livelli si ricalcolano a distanza di hop da quell'apparato |
| collegare due apparati | Ctrl + clic su entrambi, poi *Collega*. La linea verde punteggiata conta come un collegamento vero: gerarchia e rami la seguono. Tasto destro sulla linea per toglierla |
| stringere il disegno | la tendina *spaziatura* |
| copiare l'IP di un apparato | clic sull'indirizzo nel pannello, oppure tasto destro, *Copia l'IP*: e' il passo che serve per aprirci una sessione |
| vedere gli IP sul disegno | la spunta *indirizzi IP*, che li scrive sotto il nome nei riquadri |

I nomi nei riquadri sono gli hostname per intero: la mappa non li
accorcia mai, nemmeno per far stare piu' stretto il disegno. Si possono
pero' correggere a mano, insieme al tipo: i tipi assegnabili sono switch,
switch L3, firewall, access point, telefono IP, host e non classificato.

Le foglie (telefoni, access point, host non classificati) vengono raccolte
in bolle per switch e per tipo, apribili con un doppio clic: su una sede
con sessanta apparati e' la differenza fra un disegno e un groviglio. Si
disattiva con *raggruppa le foglie*.

Niente di tutto questo torna nel file: e' una vista, non una modifica dei
dati raccolti. Per fissare il risultato si salva il PNG, o si lavora sul
`.drawio`.

## Limiti noti

* **La libreria di disegno arriva da CDN.** Se la postazione non ha
  internet, scarica una volta `vis-network.min.js` e passa `--embed-js`: la
  pagina diventa autosufficiente.
* **Su IOS-XR i bundle non si collassano**: `show bundle brief` non elenca i
  membri, servirebbe un comando per bundle. Meglio nessun dato che un dato
  inventato.
* **Su CBS / SG i vicini hanno meno dettagli**, perche' la tabella di
  `show lldp neighbors` non riporta versione e management address.
* **CDP e LLDP vedono solo il vicino diretto.** Se fra due switch c'e' uno
  switch non gestito, comparira' un collegamento diretto che fisicamente non
  esiste; se su una porta compaiono molti vicini, quasi sempre e' questo il
  motivo.
* **Provato in campo solo in parte.** Su un sito reale ha funzionato un
  crawl di tre livelli, 48 apparati: telnet sugli switch Catalyst 2960, SSH
  sugli access point IOS, deduplica dei link corretta. NX-OS, IOS-XR e gli
  apparati small business non sono ancora stati verificati su hardware
  vero. Per un sito nuovo conviene partire da un apparato solo, senza
  `--crawl`, con `--save-raw`.

## Sviluppo

### Test

```bash
python -m unittest discover -s tests -t .
```

I parser si verificano su output reali salvati in `tests/samples/`,
anonimizzati: nomi, indirizzi, MAC e seriali sono sostituiti con valori
finti della stessa lunghezza, cosi' le colonne restano allineate. Quando un
parser sbaglia su un apparato vero, il modo giusto di sistemarlo e' salvare
li' l'output che ha dato problemi (`--save-raw` lo raccoglie), anonimizzato
allo stesso modo, aggiungere un test che dica cosa ci si aspetta, e poi
correggere. Dettagli in [tests/samples/README.md](tests/samples/README.md).

### Versione, exe e archivio

La versione sta in **`version.txt`**: una riga sola. La leggono il
programma (titolo della finestra, `--version`, intestazione del report) e
i due .bat qui sotto, quindi si cambia in un posto solo e non puo'
succedere che l'exe dica un numero e la finestra un altro.

Doppio clic su **`compila.bat`** e in `build\` compare
**`FabricIP-inator-<versione>.exe`**: un file solo, con dentro Python e le
librerie, da copiare su un computer che Python non lo ha. Al doppio clic
apre la finestra. Non ha console: per lavorare da terminale, con i messaggi
a schermo, resta `python -m netmap`. La prima compilazione scarica
PyInstaller se manca.

**`archivia.bat`** copia il sorgente in `archive\<versione>\`, cosi' di
ogni versione compilata resta il codice esatto con cui e' stata fatta.
Restano fuori gli inventari veri, `out\` e `raw\` (contengono la rete del
cliente) e `build\`. La cartella della versione viene rifatta a ogni copia:
non e' il posto dove tenere appunti o modifiche a mano. `archive\` resta
sul computer di chi sviluppa e non entra nel repository.

### Struttura

```
version.txt             la versione, letta da programma e .bat
FabricIP-inator.bat     avvio dal sorgente (doppio clic)
compila.bat             crea build\FabricIP-inator-<versione>.exe
archivia.bat            copia il sorgente in archive\<versione>\
fabricip_inator.py      punto di ingresso dell'exe
inventory.example.yaml  inventario di esempio, commentato
esempio/                output di --demo
netmap/                 il pacchetto Python
  gui.py                finestra tkinter
  cli.py                riga di comando
  runner.py             la pipeline, condivisa dalle due facciate
  collector.py          SSH e telnet con netmiko, crawl dai seed, perimetro
  parsers/
    cdp.py              show cdp neighbors [detail]
    lldp.py             show lldp neighbors [detail]
    facts.py            version, interfacce, etherchannel, spanning-tree
    tables.py           lettura delle tabelle a colonne fisse
  topology.py           identita', deduplica, port-channel, livelli
  interfaces.py         normalizzazione dei nomi di porta
  roles.py              classificazione switch/router/AP/telefono/...
  platforms.py          comandi e driver per famiglia software
  exporters/            html, drawio, csv
  demo.py               rete di esempio per --demo e per i test
tests/                  test, con i campioni in tests/samples/
```

### Aggiungere una piattaforma

1. una voce in `platforms.COMMANDS` con i comandi di quella famiglia;
2. il driver netmiko in `platforms.NETMIKO_DEVICE_TYPE`;
3. se l'output ha un formato suo, un ramo nel parser interessato;
4. un file di output reale, anonimizzato, in `tests/samples/` e un test.
