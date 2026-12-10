# RDP Launcher: design

Data: 2026-12-10. Stato: revisione 2 (connessioni locali, Passbolt opzionale, open source), da approvare.

## Intento

Un lanciatore di connessioni Remote Desktop per Windows, **open source su GitHub**. L'utente apre l'app,
cerca un server per nome o indirizzo, preme Invio e parte `mstsc` già autenticato.

Le connessioni arrivano da due fonti:
- **locali**, create e modificate nell'app, con password cifrate sul PC;
- **Passbolt** (opzionale), lette da un'istanza Passbolt self-hosted: risorse con URI `rdp://`.

Perché: non dipendere da programmi terzi (mRemoteNG, Royal TS...) e non avere decine di file `.rdp` o
collegamenti sparsi sul PC. Chi usa Passbolt lo tiene come fonte di verità condivisa col team; chi non lo
usa ha comunque un lanciatore completo.

Utenti: chiunque su Windows; il primo utente è l'autore, che usa entrambe le fonti.

## Obiettivi

- Elenco unico delle connessioni (locali + Passbolt), ricerca istantanea, avvio con un tasto senza digitare credenziali.
- Connessioni locali: aggiungi, modifica, elimina.
- Passbolt attivabile e disattivabile dalle impostazioni; l'app funziona anche senza.
- Protezione delle connessioni locali a scelta dell'utente al primo avvio: **DPAPI di Windows** o **password principale**.
- Nessun segreto in chiaro su disco; nessun file `.rdp` o credenziale che resti dopo l'avvio.
- Progetto pubblicabile: interfaccia, codice, commenti e README in **inglese**; licenza open source.

## Non obiettivi

- Sessioni RDP a schede o integrate nella finestra (si usa `mstsc` in finestre sue).
- Avvio automatico con Windows, icona nella tray, scorciatoia globale.
- Opzioni RDP diverse per connessione (una configurazione per tutte; la struttura deve permetterle in futuro).
- Altri protocolli, altri sistemi operativi.
- Creare o modificare risorse in Passbolt (solo lettura); copiare connessioni tra le due fonti.
- Cambiare il tipo di protezione locale dopo il primo avvio; importare da altri programmi.
- Metodi MFA di Passbolt diversi da TOTP; metadati Passbolt cifrati (v5) testati.
- Traduzioni dell'interfaccia.

## Anti-obiettivi (fallimento anche se "funziona")

- Password, passphrase, password principale, chiave privata, token o cookie in chiaro su disco, nei log o a schermo.
- File `.rdp` temporanei o credenziali `TERMSRV/*` che restano dopo l'avvio della connessione.
- Finestra che si congela mentre Passbolt risponde.
- Dati dell'autore o della sua azienda (URL, IP, nomi di server o utenti) nel repository pubblico, nel codice, nei test o nei documenti.
- Passbolt che diventa obbligatorio, anche solo di fatto (es. app inutilizzabile se il server non risponde).

## Vincoli e fatti verificati

- Windows 10/11; sviluppo su Windows 11 con Rust 1.99.
- Verificato su un Passbolt **5.18.0** self-hosted con un programma di prova (`passbolt-test`, sorgente da riusare):
  - login **GPGAuth** (fingerprint → token cifrato nell'header `X-GPGAuth-User-Auth-Token`, decodifica
    "+ → spazio, %XX, `\ ` → spazio", decifratura, rinvio in `user_token_result`);
  - **MFA TOTP**: dopo il login le API rispondono 403; `POST /mfa/verify/totp.json` con `{"totp": "<codice>"}`
    e header `X-CSRF-Token` preso dal cookie `csrfToken`;
  - `GET /resources.json`: metadati **in chiaro** (`name`, `uri`, `username`) su quel server;
  - `GET /secrets/resource/{id}.json` → `data` cifrato; il segreto decifrato è JSON con `password` oppure la password nuda.
- Verificato con uno script PowerShell: `mstsc` accetta un `.rdp` con `password 51:b:<hex DPAPI>`
  (password UTF-16LE cifrata con DPAPI utente corrente, come `ConvertFrom-SecureString`) e
  `prompt for credentials:i:0`. Compare la finestra di consenso di mstsc per i file non firmati: accettata.
- Librerie: `pgp` 0.22 (rPGP), `reqwest` 0.13 bloccante con cookie jar, `eframe`/`egui`,
  `argon2` + `chacha20poly1305` per la password principale, `windows` per DPAPI e WTS.
- I percorsi lunghi rompono il linker MSVC: il progetto va in `C:\Repositories\rdp-launcher`.

## Approcci considerati

Architettura (decisa in revisione 1):
- **A. Finestra `egui` + un thread di lavoro con canali std (scelto).** UI mai bloccata, codice di rete bloccante riusato dalla prova.
- B. `egui` + `tokio`: più complessità senza richieste parallele da gestire. Scartati: tutto sul thread UI; Tauri + Angular.

Fonti delle connessioni (revisione 2):
- **Enum `Source { Local, Passbolt }` dentro ogni connessione, il worker instrada (scelto).** Due fonti note, nessuna astrazione da estendere.
- Trait `ConnectionSource` con implementazioni: utile solo con molte fonti o plugin, non previsti.

Protezione locale (revisione 2, scelta dell'utente): **entrambe, a scelta al primo avvio** (DPAPI o password principale).

## Design

### Primo avvio

1. Benvenuto e scelta della protezione delle connessioni locali:
   - **Windows account (DPAPI):** nessuna password da ricordare; i dati si aprono solo con questo utente su questo PC.
   - **Master password:** da digitare a ogni avvio; serve una conferma; avviso chiaro che, se la si dimentica, le connessioni locali sono perse.
2. Elenco vuoto, con l'invito ad aggiungere una connessione o a collegare Passbolt dalle impostazioni.

### Avvio normale e sblocco

- La schermata di sblocco chiede solo ciò che serve: la **master password** (se scelta) e/o la **passphrase Passbolt** (se Passbolt è collegato), in un'unica schermata.
- Con DPAPI e senza Passbolt non c'è schermata di sblocco: l'elenco appare subito.
- Se Passbolt non risponde o la passphrase è errata, le connessioni locali restano utilizzabili; un messaggio nella riga di stato spiega l'errore e "Refresh" riprova.
- MFA: se Passbolt la richiede, compare la schermata del codice a 6 cifre; il server viene invitato a ricordare il dispositivo per 30 giorni (cookie salvato con DPAPI).

### Elenco e connessione

- Casella di ricerca con focus; filtro su nome, indirizzo e utente; frecce per scegliere, Invio o doppio clic per connettere.
- Ogni riga mostra nome, indirizzo e la fonte (`Local` / `Passbolt`).
- "Refresh" (e `F5`) ricarica Passbolt.
- Connessione: si ottiene la password dalla fonte, si genera il `.rdp` temporaneo, parte `mstsc`, il file si cancella dopo 10 secondi. L'app resta aperta, la ricerca si svuota, la riga di stato conferma.

### Connessioni locali

- Campi: **Name** (obbligatorio), **Address** (`host` o `host:port`, obbligatorio, senza spazi), **Username** (facoltativo), **Password** (facoltativa; se vuota mstsc la chiede).
- "Add" (anche `Ctrl+N`), "Edit" e "Delete" (con conferma) solo per le connessioni locali; quelle Passbolt sono in sola lettura.
- In modifica, il campo password vuoto significa "lascia invariata"; una casella "Clear password" la rimuove.

### Impostazioni

- **Passbolt:** "Connect Passbolt" (URL, percorso del file `.asc` della chiave privata, passphrase) e "Disconnect Passbolt" (cancella chiave, cookie MFA e impostazioni Passbolt).
  - Alla connessione si salva il fingerprint della chiave del server; se in seguito cambia, l'app rifiuta di collegarsi e avvisa.
  - Dopo la connessione l'app suggerisce di cancellare il file `.asc`.
- Le opzioni RDP si cambiano modificando `config.toml` (documentato nel README); nessuna UI dedicata.

### Blocco automatico

Quando la sessione Windows viene bloccata (`Win+L`, e quindi anche la sospensione), l'app dimentica la master password
(la chiave derivata) e la passphrase Passbolt e torna alla schermata di sblocco, se c'è qualcosa da sbloccare.
La sessione Passbolt (cookie) resta in memoria: allo sblocco la passphrase si verifica in locale, senza nuovo login né MFA.
Chiudere l'app dimentica tutto.

### Configurazione (`%APPDATA%\rdp-launcher\config.toml`)

```toml
local_protection = "dpapi"        # oppure "master"

rdp_options = [                   # righe aggiunte così come sono a ogni .rdp
  "screen mode id:i:2",
  "use multimon:i:0",
  "redirectclipboard:i:1",
]

[passbolt]                        # sezione presente solo se Passbolt è collegato
url = "https://passbolt.example.com"
server_fingerprint = "..."
```

L'app scrive sempre `full address`, `username` (omesso se vuoto), `password 51:b` (omesso se non c'è password),
`prompt for credentials:i:0` (solo se c'è password). Lo username si usa così com'è, nessun dominio predefinito.
Opzioni per connessione in futuro: una seconda lista sovrapposta; oggi non si costruisce.

### Dati a riposo (`%APPDATA%\rdp-launcher\`)

| File | Contenuto | Protezione |
|---|---|---|
| `config.toml` | protezione scelta, opzioni RDP, URL e fingerprint Passbolt | nessuna (non è segreto) |
| `connections.bin` | elenco connessioni locali in JSON, password comprese | tutto il file: DPAPI **oppure** argon2id + XChaCha20-Poly1305 |
| `key.bin` | chiave privata Passbolt armored | DPAPI (la chiave è anche protetta dalla passphrase) |
| `mfa.bin` | cookie "ricorda dispositivo" di Passbolt | DPAPI |

Formato con master password: `"RLV1"` + salt (16 byte) + nonce (24 byte) + testo cifrato; chiave da argon2id con
parametri di default della crate; la password è corretta se la decifratura riesce. Il file viene riscritto a ogni
modifica (scrittura su file temporaneo e rename, per non perdere dati se l'app si chiude a metà).

In memoria: chiave derivata della master password e passphrase Passbolt (solo da sbloccati), sessione HTTP,
elenco connessioni senza password. Le password si leggono solo al momento della connessione o della modifica.

### Struttura interna

- `main.rs` + `ui.rs`: finestra `egui`; schermate *Welcome*, *Unlock*, *Mfa*, *List*, *Editor*, *Settings*; riga di stato.
- `worker.rs`: thread di lavoro; comandi ed eventi; possiede segreti in memoria, sessione Passbolt, archivio locale.
- `local.rs`: archivio delle connessioni locali (lettura, scrittura, aggiunta, modifica, eliminazione) sopra `vault`.
- `vault.rs`: DPAPI, cifratura con master password, file segreti.
- `passbolt.rs`: client Passbolt dalla prova; rifà il login da solo se la sessione scade.
- `rdp.rs`: costruzione del `.rdp`, avvio di `mstsc`, cancellazione.
- `lock.rs`: controllo ogni ~2 secondi della sessione Windows bloccata (API `WTS`).
- `config.rs`: `config.toml`.

### Repository pubblico

- Nome provvisorio `rdp-launcher` (exe, cartella dati, repository); si può cambiare prima della pubblicazione.
- Licenza **MIT OR Apache-2.0** (convenzione dell'ecosistema Rust).
- `README.md` in inglese: cosa fa, build, primo avvio, modello di sicurezza, convenzione `rdp://` per Passbolt, `config.toml`.
- GitHub Actions: `cargo test` e build release su `windows-latest` a ogni push.
- Documenti di design e piano in `docs/`, senza dati dell'autore o della sua azienda (esempi con `example.com` e `10.0.0.x`).
- Il repository GitHub lo crea e lo pubblica l'autore; l'agente non fa push.

## Lasciato a chi costruisce (scelte mie, correggibili)

- **Metadati cifrati v5:** il ramo del test resta, marcato non testato; se fallisce, errore chiaro.
- **MFA "ricorda per 30 giorni":** verificare il nome del campo (probabilmente `remember`) e del cookie; se non funziona, codice a ogni login.
- **Selezione del file `.asc`:** campo di testo per il percorso, senza dialog di sistema.
- **Identificativo delle connessioni locali:** stringa casuale esadecimale di 16 caratteri.
- **Test:** unit test per `.rdp`, parsing di `rdp://`, decodifica del token, filtro di ricerca, archivio locale in entrambe le protezioni, validazione dei campi; Passbolt, MFA e avvio RDP a mano.
- Eseguibile unico senza console (`windows_subsystem = "windows"`).
