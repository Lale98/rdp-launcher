# SSH e Web: design

Data: 2026-12-16. Branch: `feat/ssh-web`. Stato: approvata.

## Intento

Il launcher oggi apre solo connessioni RDP: risorse Passbolt con URI `rdp://` e connessioni locali.
Le stesse persone aprono ogni giorno anche sessioni SSH e pannelli web con le credenziali che stanno
in Passbolt. L'obiettivo è avere un solo elenco da cui partire per tutti e tre i tipi, con lo stesso
comportamento di oggi: cerchi, premi Invio, sei dentro senza digitare la password.

Le risorse web in Passbolt sono quasi tutte le password "normali" (ogni login ha un URI https), quindi
caricarle tutte affollerebbe l'elenco: per questo serve un selettore che sceglie quali tipi mostrare.

## Obiettivi

- Tre tipi di connessione: **RDP** (come oggi), **SSH**, **Web**.
- Passbolt: si leggono le risorse con URI `rdp://`, `ssh://`, `http://` o `https://`.
- Connessioni locali: nuovo campo **Tipo** (RDP / SSH / Web) nel form.
- SSH: login automatico con la password salvata, senza clipboard, in Windows Terminal (o console classica).
- Web: apre l'URL nel browser predefinito e mette la password negli appunti per 30 secondi.
- Selettore dei tipi nella toolbar, con lo stato salvato in `config.toml`.

## Non obiettivi

- Rinominare l'app o il pacchetto npm (`rdp-launcher` resta il nome).
- Autenticazione SSH con chiavi gestite dall'app: chi usa chiavi o agent continua a usarli, l'app non le tocca.
- Autofill nel browser: per quello c'è l'estensione Passbolt.
- Tracciare le sessioni SSH o le pagine web aperte (l'indicatore "sessione aperta" resta solo per RDP).
- Scrivere su Passbolt.

## Anti-obiettivi (sarebbe un fallimento anche se funziona)

- La password in chiaro su riga di comando, su disco o nei log.
- ssh che rimanda la stessa password sbagliata più volte (rischio di blocco dell'account o di fail2ban).
- La password web che resta negli appunti, nella cronologia appunti di Windows (`Win+V`) o nella clipboard cloud.
- Le risorse web che compaiono di default e seppelliscono le connessioni RDP.

## Vincoli

- Windows 10/11 x64; OpenSSH incluso in Windows (verificato 10.2 sul PC dell'autore; serve ≥ 8.4 per `SSH_ASKPASS_REQUIRE`).
- Stesso modello di sicurezza di oggi: i segreti fuori dalla memoria dell'app sono solo blob DPAPI.
- `connections.bin` scritto da questa versione deve restare leggibile da quella precedente (che ignora i campi sconosciuti: una connessione SSH o Web locale le apparirebbe come RDP). Limite accettato (scelta del designer): la versione precedente riscrive il file a ogni salvataggio e perde `kind`, quindi dopo un downgrade le connessioni locali SSH/Web diventano RDP per sempre. Una mappa separata non aiuterebbe (anche i campi sconosciuti di `Store` si perdono); il README lo dice.
- `config.toml` vecchi devono caricarsi (nuovi campi con default serde).
- L'exe è compilato con `windows_subsystem = "windows"`.

## Approcci per la password SSH

OpenSSH non accetta la password da riga di comando; l'unica via automatica è `SSH_ASKPASS`.

1. **Blob DPAPI in una variabile d'ambiente** (scelto). L'app lancia ssh con `SSH_ASKPASS` che punta al proprio exe e una variabile con la password cifrata DPAPI; quando ssh chiede la password, l'exe parte in modalità askpass, decifra e stampa. Stesso livello di protezione del file `.rdp` temporaneo di oggi, circa 30 righe, funziona anche se il launcher viene chiuso.
2. **Named pipe servita dall'app** con un token monouso. Nessun blob nell'ambiente di ssh, ma non protegge di più contro l'unico attaccante realistico (un processo dello stesso utente, che può anche collegarsi per primo alla pipe o leggere la memoria dell'app), costa molto più codice e richiede l'app aperta fino al login.
3. **Exe askpass separato**: un secondo binario da compilare e pubblicare su npm, senza vantaggi sulla 1.

Scelta dell'autore: la 1, perché la 2 aggiunge complessità senza alzare la protezione contro chi conta e la 1 riusa il modello già documentato nel README.

## Decisioni dell'autore

- SSH via `ssh.exe` + askpass (approccio 1).
- SSH in **Windows Terminal** se `wt.exe` è disponibile, altrimenti console classica; opzioni extra di ssh in `config.toml` come `rdp_options`.
- Web: **apri l'URL e copia la password** (appunti svuotati dopo 30 s, esclusi dalla cronologia). Nel menu della riga anche **Copia utente**.
- Web da Passbolt: **tutte** le risorse con URI http(s).
- Selettore: **chip nella toolbar** accanto alla ricerca, stato in `config.toml`, default RDP e SSH accesi, Web spento. Colonna/indicatore Tipo nella lista.
- Connessioni locali con **campo Tipo**.

## Design

### Modello

`Connection` riceve `kind: Kind` con `enum Kind { Rdp, Ssh, Web }`. Il significato di `address` dipende dal tipo:

| Tipo | `address` | Esempio |
|------|-----------|---------|
| Rdp | `host[:port]` | `10.0.0.5:3390` |
| Ssh | `host[:port]` | `srv01.example.com:2222` |
| Web | URL completo `http(s)://...` | `https://grafana.example.com/login` |

Nel `Record` locale `kind` è serializzato in minuscolo con `#[serde(default)]` = `rdp`, così i file esistenti si leggono senza migrazione.

### Passbolt

`parse_rdp_uri` diventa un parser generico `parse_uri(uri) -> Option<(Kind, String)>`:

- `rdp://host[:port]` e `ssh://[user@]host[:port]` → host e porta come oggi (stesse regole di validità). Per SSH l'eventuale `user@` viene tolto dall'indirizzo e usato come username solo se quello della risorsa è vuoto (scelta del designer: il campo username di Passbolt resta la fonte principale).
- `http://...` e `https://...` → l'URI intero, trimmato, come indirizzo.
- Altro (schema mancante o sconosciuto) → nessuna connessione. Gli URI senza schema (es. `grafana.example.com`) restano fuori (decisione dell'autore).

Con più URI (Passbolt v5), una sola connessione per risorsa, scelta per priorità **rdp > ssh > web** (scelta del designer: chi mette un `rdp://` vuole quello). `list_rdp` diventa `list` e non scarta più le risorse http(s). Nessuna richiesta HTTP in più: oggi `/resources.json` già restituisce tutto e i metadati v5 vengono già decifrati per ogni risorsa.

### Lancio

Il worker (`connect`) smista per tipo. Il modulo `rdp.rs` resta per RDP; SSH e Web vanno in un nuovo modulo `launch.rs` (o due funzioni accanto: a scelta del builder).

**SSH**

- Comando: `ssh -o NumberOfPasswordPrompts=1 [-p port] [user@]host` seguito dalle voci di `ssh_options` (nuovo campo in `config.toml`, lista di argomenti passati così come sono, default vuota).
- Con una password: variabili d'ambiente sul processo figlio `SSH_ASKPASS=<percorso dell'exe corrente>`, `SSH_ASKPASS_REQUIRE=force`, `RDP_LAUNCHER_ASKPASS=<blob DPAPI in base64/hex>`. Senza password nessuna di queste: ssh usa chiavi/agent o chiede da solo.
- Terminale: se `wt.exe` si trova nel `PATH`, `wt.exe new-tab --title "<nome>" ssh ...`; altrimenti `ssh.exe` in una nuova console (`CREATE_NEW_CONSOLE`).
- Validazione come per RDP: niente spazi né caratteri di controllo in host e utente; un utente che inizia con `-` viene rifiutato (non deve diventare un'opzione di ssh).

**Modalità askpass** (in `main`, prima di qualsiasi UI)

- Se `RDP_LAUNCHER_ASKPASS` è presente nell'ambiente, l'exe non apre finestre: legge il prompt da `argv[1]`.
- Prompt che chiede una password (contiene `password`, case-insensitive): decifra il blob con DPAPI, scrive la password e `\n` su stdout, esce con 0.
- La password si dà **una sola volta** per processo ssh: lo garantisce `-o NumberOfPasswordPrompts=1` (ssh non ripete la domanda), senza stato nell'askpass.
- Qualsiasi altro prompt (conferma della host key di un host nuovo, codice 2FA tipo `Verification code:`, passphrase di una chiave non caricata nell'agent) va **girato al terminale** (decisione dell'autore): l'askpass si aggancia alla console di ssh (`AttachConsole(ATTACH_PARENT_PROCESS)`), scrive il prompt su `CONOUT$`, legge una riga da `CONIN$` (eco spento, tranne per le domande yes/no) e la stampa su stdout. Così host nuovi, 2FA e chiavi con passphrase funzionano come senza askpass. Se l'aggancio non riesce, esce con 1.
- Mai nulla su stderr che contenga la password.

**Web**

- Accetta solo `http://` e `https://`; apre con `ShellExecuteW("open", url)`.
- Se c'è una password: la copia negli appunti come `CF_UNICODETEXT` insieme ai formati `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` e `CanUploadToCloudClipboard = 0`.
- Dopo 30 s, su un thread, svuota gli appunti solo se `GetClipboardSequenceNumber` è ancora quello lasciato dall'app (non cancella ciò che l'utente ha copiato nel frattempo). Limite noto: se l'app si chiude prima dei 30 s la password resta negli appunti.
- Menu della riga (solo Web): **Copy username** e **Copy password**, con le stesse regole per gli appunti (anche l'utente si cancella dopo 30 s? No: l'utente non è un segreto, va negli appunti normali).
- Status bar: "Opened <nome>, password copied for 30 s".

**Comune**

- `touch` (Recent) per tutti i tipi.
- Il tracciamento delle sessioni (`track`, focus della finestra aperta) resta solo per RDP.

### Interfaccia

- **Chip nella toolbar**, a destra della ricerca: `RDP` `SSH` `Web`, ciascuno attiva/disattiva il proprio tipo. Almeno uno resta acceso (l'ultimo non si spegne). Ogni clic salva `visible_kinds` in `config.toml` (default `["rdp", "ssh"]`).
- Il filtro vale ovunque: elenco, ricerca, Recent e contatori della sidebar. Se il filtro nasconde tutto quello che la ricerca troverebbe, la lista vuota lo dice ("N results hidden by type filter").
- **Colonna Tipo** nella tabella (RDP / SSH / Web, ordinabile), accanto a Source. Il pannello di dettaglio mostra il tipo e, per Web, l'URL.
- **Form locale**: selettore Tipo in alto (RDP preselezionato); l'etichetta e l'hint dell'indirizzo cambiano (`host[:port]` / `https://...`). Validazione: per Web deve iniziare con `http://` o `https://`; per RDP e SSH le regole attuali.
- Invio / doppio clic avvia secondo il tipo.

### Config

```toml
visible_kinds = ["rdp", "ssh"]   # nuovo, default se manca
ssh_options = []                 # nuovo, es. ["-o", "ServerAliveInterval=30"]
```

### README

Sezioni da aggiungere o aggiornare: tipi supportati e URI Passbolt (`ssh://`, `https://`), selettore, comportamento Web e appunti, askpass e il suo modello di sicurezza (blob DPAPI nell'ambiente del processo ssh per tutta la sessione; **non** mettere `RDP_LAUNCHER_ASKPASS` in `SendEnv`), `ssh_options`.

## Rischi da verificare per primi

Il primo task del piano è un controllo pratico, prima di costruire il resto:

1. Una scheda aperta con `wt.exe new-tab` riceve le variabili d'ambiente impostate dal launcher? Se Windows Terminal riusa una finestra già aperta potrebbe usare il proprio ambiente. Se non le riceve: provare `wt.exe -w new`; se nemmeno così, SSH usa sempre la console classica (e lo si dice nel README).
2. ssh legge la password stampata dall'exe in modalità askpass nonostante `windows_subsystem = "windows"` (stdout ereditato tramite pipe)? Se no, serve `AttachConsole`/scrivere sull'handle esplicito, da capire lì.
3. L'askpass riesce ad agganciarsi alla console di ssh (anche dentro Windows Terminal) e a leggere una riga da `CONIN$` mentre ssh aspetta? Se no, ripiego deciso con l'autore: `-o StrictHostKeyChecking=accept-new` e prompt non-password che falliscono (2FA e passphrase non supportate con password salvata), scritto nel README.

## Test

TDD sulla logica non banale, con i test `#[cfg(test)]` già presenti nel progetto:

- `parse_uri`: i tre schemi, porte, casi non validi, priorità con più URI.
- `Record` senza `kind` → `Rdp`; `Config` senza i nuovi campi → default.
- Costruzione degli argomenti ssh (porta, utente, `ssh_options`, utente che inizia con `-` rifiutato).
- Decisione della modalità askpass sul prompt (password → risposta dal blob; host key, 2FA, passphrase → terminale).
- Filtro per tipo in `visible` (insieme a ricerca e Recent).
- Validazione del form per tipo.

Appunti, `ShellExecute`, lancio di `wt`/`ssh`: verifica a mano.

## Lasciato al builder

- Dove mettere il codice di lancio SSH/Web (nuovo modulo o accanto a `rdp.rs`) e come chiamare il tipo nei comandi del worker.
- Codifica del blob nella variabile d'ambiente.
- Aspetto esatto dei chip e della colonna Tipo, seguendo `ui/theme.rs` e i componenti esistenti (`chip`, `icon_button`).
- Icone Lucide per i tre tipi.

