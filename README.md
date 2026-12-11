# GPMonitor

<p>
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue.svg">
  <img alt="Python stdlib" src="https://img.shields.io/badge/Python-stdlib%20only-green.svg">
  <img alt="Agentless" src="https://img.shields.io/badge/Architecture-agentless-orange.svg">
  <img alt="On-premise" src="https://img.shields.io/badge/Deployment-on--premise-purple.svg">
  <img alt="Docker" src="https://img.shields.io/badge/Container-Docker-2496ED.svg">
  <img alt="No CDN" src="https://img.shields.io/badge/Dependencies-zero%20external-red.svg">
</p>

> **Host Security Observability Platform — agentless, lightweight, on-premise, stdlib-only.**

Sistema di monitoraggio **agentless** e **100% on-premise** per flotte di server Linux (e Mac),
scritto su misura in **solo Python stdlib** (nessun `pip`, nessun CDN, nessuna telemetria/cloud).

Un collector interroga i server via **SSH** — in qualsiasi contesto: **cloud** (VPS/istanze),
**on-premise** in un datacenter/CED, **LAN** o **VPN** — con una chiave dedicata a **comando
forzato** (che può eseguire SOLO la sonda, in sola lettura).
Raccoglie CPU/RAM, disco, rete, connessioni, container Docker, sicurezza (firewall, SSH, fail2ban)
e — via `nmap` — porte, servizi e CVE. Dashboard web con grafici SVG vanilla, **Security Activity
Dashboard** con SAI (Security Activity Index), report email giornalieri, watchdog di allarme e
auto-ban degli scanner.

## Anteprima

![Dashboard GPMonitor — card per host, Security Activity Dashboard con SAI e Security Changes](docs/preview-dashboard.svg)

<sub>Anteprima dell'interfaccia (dati d'esempio). Card per host con anello CVE e throughput RX/TX,
barra KPI di sicurezza, tabella SAI per server con drill-down e feed Security Changes.</sub>

| | |
|---|---|
| ![Trasferimenti — nuovo invio](docs/screenshots/transfers-new.png) | ![Trasferimenti — dettaglio con destinatari e linea del tempo](docs/screenshots/transfers-detail.png) |
| ![Trasferimenti — analisi](docs/screenshots/transfers-stats.png) | ![Trasferimenti — provider](docs/screenshots/transfers-providers.png) |
| ![Login con MFA obbligatorio](docs/screenshots/login.png) | ![Gestione utenti](docs/screenshots/users.png) |

<sub>Schermate reali dell'applicazione con dati d'esempio (nessun dato di produzione).</sub>

---

## Caratteristiche

- **Agentless**: nessun demone installato sui target — solo una sonda-script eseguita via SSH a
  comando forzato (read-only). Un OS = una sonda-script (`monitor-probe.py` per Linux,
  `monitor-probe-macos.py` per macOS, `monitor-probe-windows.ps1` per Windows), scelta in base al
  sistema. Tutte emettono lo **stesso schema JSON**. Mai un agente compilato.
- **On-premise / stdlib**: l'app è **solo Python stdlib** (nessun `pip`, nessun CDN). Le funzioni
  avanzate usano **binari di sistema** nell'immagine (`nmap`, `git`, `cloc`, `universal-ctags`,
  `trivy`), non pacchetti pip. Nessun traffico verso il cloud, con **due eccezioni opzionali e
  circoscritte**: la correlazione CVE via `vulners` (nmap) e l'aggiornamento del DB CVE di **Trivy**
  per la SBOM/NIS2 — entrambe raggiungono internet solo quando quelle funzioni vengono usate.
- **Dashboard web** (SVG vanilla): card per host (RAM/disco, **throughput di rete realtime** RX/TX
  con colori distinti e **indicatore di trend**), Security Activity Dashboard con SAI e timeline,
  Sankey dei flussi di rete (vista a tutta pagina alternata alla dashboard con l'icona 🌐 in alto a destra:
  zoom con rotella/pizzico, trascinamento, clic su un nastro o un nodo per evidenziarne il percorso
  completo IP → porta → container → server con il dettaglio delle connessioni), dashboard Docker per server in stile Grafana, KPI di sicurezza RAG,
  drawer di scansione nmap con CVE e remediation.
- **Guida integrata**: drawer **❓ Guida** in-app con diagrammi SVG che spiega cos'è la SAI, come si
  calcola, la baseline, gli stati, quali controlli/test vengono fatti e la legenda delle card.
- **Security Activity Dashboard**: SAI (Security Activity Index 0–100), stati NORMAL/ELEVATED/
  ACTIVE_ATTACK/UNKNOWN con hysteresis, timeline SAI per server, Security Changes feed
  deduplicato, correlazione listening vs nmap reachable, drawer di drill-down. Tutto
  collector-side, sonda invariata.
- **Sicurezza**: web in ascolto solo su rete fidata, login con **MFA TOTP obbligatorio per tutti**,
  sessioni revocabili, blocco tentativi, ruoli admin/operatore/sola lettura, registro accessi.
- **Analisi AI della flotta**: pannello affiancato a Sicurezza/Flussi con KPI giornalieri calcolati
  dal collector (disponibilità, interruzioni/MTBF, riavvii, aggiornamenti e riavvii pendenti, salute
  degli aggiornamenti automatici, CVE con exploit, disco e giorni al 90%, resa RAM/CPU) e quattro
  agenti (stabilità, aggiornamenti & automatismi, sicurezza, capacità & resa) più un coordinatore
  che scrive sintesi e azioni prioritarie. LLM opzionale (qualsiasi endpoint OpenAI-compatibile);
  senza LLM gli agenti usano regole deterministiche.
- **Trasferimenti di file grandi**: icona sulla card del server di appoggio che apre un modale centrale con
  drag & drop di file e cartelle (più file → un unico ZIP64 lato server), upload a pezzi riprendibile, provider
  selezionabile (**MinIO/S3**, **Dropbox**, **TransferNow**), password, scadenza, limite di download,
  **destinatari verificati** (sintassi + record MX) con **link personale via mail**, **permanenza** dopo la
  scadenza con cancellazione automatica, storico con tempi, registro dei download (chi, quando, IP, byte) e
  analisi con grafici. I link passano da un **portale pubblico separato** senza funzioni di amministrazione.
- **Riavvio dalla card** (admin): pulsante ⏻ con modale a doppia conferma che mostra prima connessioni attive
  (SSH evidenziate), container in esecuzione, uptime e operazioni in corso; la seconda conferma chiede il nome
  del server e il codice MFA.
- **Report & Avvisi via email**: report giornaliero HTML (tabelle, badge RAG, grafici a barre) e
  watchdog che avvisa su problemi gravi. Destinatario configurabile dalla dashboard.
- **Auto-ban** degli scanner aggressivi (fail2ban) con whitelist blindata.
- **Backup del database**: script di backup **online** SQLite (coerente anche sotto scrittura) con
  rotazione — `collector/tools/db-backup.py`, adatto a un cron giornaliero.
- **Backup & Snapshot dei server** (admin): pulsante **💾 Backup / Snapshot** con drawer in due
  passi (scelta backup-dati / snapshot-completo + selezione server, poi doppia conferma). Motore
  **restic + rclone** (repo cifrato per host, deduplicato, incrementale) verso **Dropbox** o un
  **server con disco capiente**; ogni host fa il backup di sé. Vedi *Backup & Snapshot dei server*.
- **Rilevamento prodotti + drawer di gestione**: se un host "espone" **Docker**, **GitLab**, **Mail**
  (Mailu) o **Kubernetes**, sulla card compare l'**icona-pulsante** del prodotto (solo icona, per non
  occupare spazio) che apre un drawer di gestione dedicato. Kubernetes per ora è solo simbolico.
- **Azioni di controllo** (admin, whitelist a comando forzato — nessuna shell, nessun delete/move):
  riavvia/ferma/avvia **container Docker**, riavvia **servizi GitLab**, riavvia componenti **Mail** /
  svuota la coda, avvia **backup**/**snapshot** dei server. Ogni azione è confermata, eseguita via
  chiave SSH dedicata e **tracciata in audit**.
- **Intelligence progetti GitLab**: per ogni progetto un drawer con **metriche di codice**
  (righe/linguaggi via `cloc`, funzioni/classi/moduli via `ctags`), **README** renderizzato in sola
  lettura e **SBOM/NIS2** — SBOM CycloneDX + vulnerabilità/licenze via **Trivy** (DB CVE aggiornato via
  internet), con verdetto di conformità NIS2 ed export del documento SBOM.
- **Scheduler giornaliero**: metriche codice e SBOM/CVE di ogni progetto si **rigenerano
  automaticamente** (cadenza configurabile, default 24h), oltre al pulsante di generazione manuale.
- **Drawer Mail (Mailu)**: utenti e metriche per utente, flusso 24h (inviate/differite/rimbalzate),
  sospetti spam, stato dei componenti e controlli.
- **Descrizione server modificabile** dalla Config, mostrata sulle card.
- **Installazione da git**: `git clone` + `./install.sh` (o `docker compose up -d --build`) —
  semplice e diretto, come qualsiasi progetto Docker.

---

## Rilevamento prodotti & gestione (drawer)

GPMonitor rileva **agentless** (dalla stessa sonda read-only) i sistemi che un host espone e mostra
sulla card la relativa **icona-pulsante**. Un clic apre un drawer centrale con osservabilità e — per
gli utenti admin — azioni di controllo sicure.

| Prodotto | Rilevato da | Drawer | Azioni di controllo (admin) |
|---|---|---|---|
| 🐳 **Docker** | `docker ps` nella sonda | dashboard container in stile Grafana (CPU/MEM/rete, storico, heatmap, tabella container) | **Riavvia / Ferma / Avvia** container |
| 🦊 **GitLab** | endpoint/health rilevati | Panoramica · **Progetti** · Utenti; per progetto: metriche · README · SBOM/NIS2 | **Riavvia servizi** (puma, sidekiq, nginx, gitaly, …) |
| ✉️ **Mail (Mailu)** | container Mailu rilevati | utenti + metriche, flusso 24h, sospetti spam, componenti | **Riavvia** componente · **svuota coda** |
| ☸️ **Kubernetes** | presenza rilevata | solo icona simbolica (per ora) | — |

Le azioni **non** passano da una shell: una chiave SSH dedicata a **comando forzato** accetta solo una
**whitelist** rigida (nessun `rm`/`mv`, nessun argomento libero), ogni chiamata richiede ruolo **admin**,
viene **confermata** lato UI e **registrata** nell'audit delle azioni.

### Intelligence progetti GitLab

Nel drawer GitLab → **Progetti**, ogni progetto apre un dettaglio a tab:

- **Metriche** — clone shallow read-only, righe di codice per linguaggio (`cloc`) e
  funzioni/classi/moduli (`ctags`).
- **README** — recuperato e renderizzato in HTML (via l'API markdown di GitLab), in sola lettura.
- **SBOM / NIS2** — **Trivy** genera la **SBOM CycloneDX** e analizza **vulnerabilità** e **licenze**:
  componenti, CVE per severità (critiche/alte/medie/basse), licenze a rischio (copyleft/ignote) e un
  **verdetto di conformità NIS2** (Conforme / Attenzione / Azione richiesta) con note che citano gli
  obblighi (art. 21 — gestione vulnerabilità e supply-chain). Il **DB CVE si aggiorna via internet** ad
  ogni scansione e il documento SBOM è **esportabile**.

Metriche e SBOM si **rigenerano da sole ogni giorno** (`MON_METRICS_INTERVAL_H`, default 24h), restano
in cache e sono comunque **rigenerabili a mano** dal pulsante nel drawer.

---

## Architettura

```
                Macchina di monitoraggio (collector)
   ┌──────────────────────────────────────────────────────┐
   │  container gpmon (Docker, network_mode: host)          │
   │   • poller ogni 15s: ssh -> monitor-probe.py  (JSON)   │
   │   • rate calcolati diffando i contatori                │
   │   • SAI engine: baseline + state + event detection     │
   │   • SQLite WAL (retention configurabile, default 48h)  │
   │     + security_events, security_peers, security_ports  │
   │   • nmap (dal container) verso i target                │
   │   • Analisi AI: rollup giornaliero -> KPI -> agenti LLM │
   │   • web http://<MON_BIND>:8888  (solo su rete fidata)   │
   └───────────┬───────────────┬───────────────┬────────────┘
        ssh    │        ssh     │        ssh     │
        srv1   │        srv2    │        srv3    │   (comando forzato, read-only)
     /usr/local/bin/monitor-probe.py  ->  stampa un JSON e termina
```

### Flusso del SAI (Security Activity Index)

```
   Sonda (read-only, SSH forced-command)
     │  JSON: {security:{fw_dropped_pkts, ssh_failed_1h, ssh_invalid_1h,
     │         f2b_banned, f2b_total_failed, listening[]}, flows:{in,out,peers}}
     ▼
   Collector — enrich()           delta/rate dai contatori cumulativi
     │  (gestione reset/wrap/None: None ≠ 0)
     ▼
   Collector — persist()          SQLite metrics + nuove colonne security
     │
     ▼
   Collector — security_analyze()  ◄── collector-side intelligence
     │
     ├── _sai_components()   6 componenti 0..100 vs baseline 1h/6h/24h
     ├── _sai_score()        media pesata + clamp 0..100
     │                       ricalibrazione pesi su metriche disponibili (macOS)
     ├── _classify_state()   NORMAL/ELEVATED/ACTIVE_ATTACK/UNKNOWN
     │                       hysteresis (no oscillazioni ogni 15s)
     │                       ACTIVE ATTACK = SAI alto AND rule composita
     ├── _detect_port_changes()  new/removed listen port → security_events
     ├── _detect_peer_anomalies() new inbound/outbound peer → security_events
     ├── _detect_spikes()        firewall/ssh/fail2ban spike → security_events
     └── _emit_event()           deduplicazione via cooldown
     │
     ▼
   API /api/security/*            overview, history, events, peers, ports
     │
     ▼
   Dashboard (SVG vanilla)        KPI bar + timeline SAI + drawer + Changes feed
```

Componenti (cartella `collector/`):

| File | Ruolo |
|---|---|
| `app.py` | Collector + web server (http.server) + API + scheduler nmap + SAI orchestrator. Single-source di versione/build/autore. |
| `sai_engine.py` | SAI engine — funzioni pure (safe_rate, baseline, normalized_ratio, sai_score, classify_state). Testabile senza DB/SSH. |
| `dashboard.html` | Interfaccia web (SVG vanilla, nessun framework). |
| `login.html` | Pagina di login/registrazione. |
| `monitor-probe.py` | Sonda **Linux** (JSON): RAM (`/proc/meminfo`), disco (`findmnt`), rete (`/proc/net/dev`), conn (`ss`), docker (`docker ps/stats`), sicurezza (drop iptables/ip6tables, SSH da journal, fail2ban, porte). |
| `monitor-probe-macos.py` | Sonda **macOS** (stesso schema JSON): `sysctl`/`vm_stat`, `df`, `netstat`. |
| `monitor-probe-windows.ps1` | Sonda **Windows** (PowerShell, stesso schema JSON): `Win32_OperatingSystem`/`Win32_LogicalDisk`, `Get-NetAdapterStatistics`, `Get-NetTCPConnection`, Event Log 4625 per SSH. |
| `tests/test_security.py` | Test unittest stdlib del SAI engine (52 test). |
| `tools/db-backup.py` | Backup online SQLite con rotazione (percorsi/ritenzione via env). |
| `tools/email-report.py` | Report giornaliero via email (HTML), config SMTP/DB via env. |
| `tools/watchdog.py` | Watchdog di allarme via email su problemi gravi (soglie via env). |
| `Dockerfile`, `docker-compose.yml` | Build ed esecuzione del container. |

Storage SQLite (`data/metrics.db`):

| Tabella | Contenuto |
|---|---|
| `metrics` | Serie storica 48h: RAM, disco, rete, fw_drop_rate, ssh_failed/invalid_1h, f2b_banned/total_failed, in/out_peers, listening_count, **sai**. |
| `scans` | Ultima scansione nmap per host (JSON). |
| `hosts` | Elenco server monitorati. |
| `users` | Utenti dashboard (password pbkdf2). |
| `kv` | Segreto firma cookie, impostazioni (`nmap_vuln`, `report_email`). |
| `security_events` | Eventi security deduplicati (timeline Security Changes). |
| `security_peers` | Peer di rete osservati per host (first_seen, last_seen, max_connections). |
| `security_ports` | Porte in ascolto osservate per host (first_seen, last_seen). |
| `project_metrics` | Metriche di codice per progetto GitLab (righe/linguaggi/funzioni), in cache. |
| `project_sbom` | SBOM/CVE per progetto GitLab (componenti, vulnerabilità, licenze, verdetto NIS2, documento CycloneDX), in cache. |
| `actions` | Audit delle azioni di controllo (chi, host, azione, esito, output). |

---

## Wireframes

### Dashboard principale

```
┌──────────────────────────────────────────────────────────────────────────┐
│  GP monitor                              aggiornato 16:42 · 5s · 4 server │
├──────────────────────────────────────────────────────────────────────────┤
│  [card srv1]  [card srv2]  [card srv3]  [card srv4]  [+]                 │
│  RAM/disco     RAM/disco    RAM/disco    RAM/disco    aggiungi           │
│  Rete ↓↑ RX    Rete ↓↑ RX   Rete ↓↑ RX   Rete ↓↑ RX                     │
│  ● ok          ● ok         ⚠ warn       ● ok                            │
├──────────────────────────────────────────────────────────────────────────┤
│  Sicurezza — Security Activity Dashboard                       REALTIME ●│
│                                                                          │
│  ┌──────────┬──────────┬──────────┬──────────┬──────────┬──────────┐    │
│  │ACTIVE    │SSH FAIL  │INVALID   │FW DROP   │FAIL2BAN  │NEW PORTS │    │
│  │  3       │ 147 /h   │ 39 /h    │ 2.4k/m   │ 17       │ 2        │    │
│  └──────────┴──────────┴──────────┴──────────┴──────────┴──────────┘    │
│                                                                          │
│  Server      Timeline SAI                    SAI  Stato                  │
│  ────────────────────────────────────────────────────────────────────   │
│  web01       ▁▁▂▂▃▅▇████▆▅▃▂▃▄▇███████     91  ● ACTIVE ATTACK         │
│  proxy01     ▁▁▁▁▁▂▁▁▁▁▁▂▁▁▁▁▁▁▁▁▁▁▁       8  ● NORMAL                 │
│  docker01    ▁▁▂▃▃▅▅▃▂▂▃▅▇▆▄▃▂▂▂▁▁▂▂      67  ● ELEVATED               │
│  db01        ▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁▁       —  ○ UNKNOWN                 │
│                                                                          │
│  Security Changes                          [All] [Firewall] [SSH] ...    │
│  ┌──────────────────────────────────────────────────────────────────┐   │
│  │16:42  docker01   NEW PORT          TCP/2375 su 0.0.0.0  ⚠ high   │   │
│  │16:38  web01      SSH SPIKE         41/h (baseline 2)    high      │   │
│  │16:35  web01      INVALID USERS     14/h                  high      │   │
│  │16:31  proxy01    NEW OUT PEER      10.23.7.18:443        medium    │   │
│  │16:22  web02      FAIL2BAN          banned 8              medium    │   │
│  └──────────────────────────────────────────────────────────────────┘   │
├──────────────────────────────────────────────────────────────────────────┤
│  Flussi di rete — chi comunica con chi                                  │
│  [Sankey: server → IP:porta → servizio]                                 │
└──────────────────────────────────────────────────────────────────────────┘
```

### Drawer Security (click su un host)

```
┌──────────────────────────────────────────────────────────────┐
│  🛡 web01 — Security Activity                          ✕     │
├──────────────────────────────────────────────────────────────┤
│  Stato              ● ACTIVE ATTACK                          │
│  SAI                91                                        │
│  Last sample        4 sec ago                                 │
│  Firewall drop      147 /min                                  │
│  SSH failed         41 /h                                     │
│  Invalid users      14 /h                                     │
│  Fail2ban banned    8                                         │
│  Fail2ban total     156                                       │
│  Listening ports    5                                         │
│  New ports (24h)    1                                         │
│  Inbound peers      23                                        │
│  Outbound peers     7                                         │
│  Established conn   42                                        │
├──────────────────────────────────────────────────────────────┤
│  TIMELINE SAI (1h)                                           │
│  ┌──────────────────────────────────────────────────┐        │
│  │     ╱╲      ╱╲╱╲╱╲                              │        │
│  │    ╱  ╲    ╱      ╲    ╱╲                       │        │
│  │ ╱╱     ╲__╱        ╲__╱  ╲___                  │        │
│  │ ─ ─ ─ 40 ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─         │        │
│  │ ─ ─ ─ 75 ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─         │        │
│  └──────────────────────────────────────────────────┘        │
├──────────────────────────────────────────────────────────────┤
│  LISTENING VS NMAP REACHABLE                                 │
│  TCP/22     ssh OpenSSH 9.2     [nmap YES] [sensibile]       │
│  TCP/443    nginx 1.24          [nmap YES]                   │
│  TCP/5432   PostgreSQL 15       [nmap NO]  [sensibile]       │
│  TCP/2375   docker              [nmap YES] [NEW] [sensibile] │
│  TCP/9090   —                   [nmap NO]  [NEW]             │
├──────────────────────────────────────────────────────────────┤
│  NETWORK PEERS                                               │
│  10.0.0.5:443     in     NEW       first seen 2m fa          │
│  185.1.2.3:4444   out    NEW       first seen 5m fa          │
│  10.0.0.6:80      in     RARE      first seen 3h fa          │
│  10.0.0.1:53      out    CONFIRMED first seen 2g fa          │
├──────────────────────────────────────────────────────────────┤
│  EVENTI RECENTI (24h)                                        │
│  16:42  NEW PORT          TCP/2375 su 0.0.0.0     high       │
│  16:38  SSH SPIKE         41/h (baseline 2)       high       │
│  16:35  INVALID USERS     14/h                    high       │
│  16:31  NEW OUT PEER      185.1.2.3:4444          medium     │
└──────────────────────────────────────────────────────────────┘
```

### Drill-down: Fleet → Server → Security Activity → Event → Raw evidence

```
Fleet (KPI globali)
  └─► Server (timeline SAI + stato)
        └─► Security Activity (drawer: metriche, porte, peer)
              └─► Event (Security Changes: spike, new port, new peer)
                    └─► Raw observable evidence (fw_dropped_pkts, ssh journal, ss)
```

---

## Requisiti

- Una macchina Linux con **Docker** (+ compose plugin) che faccia da collector.
- Connettività **SSH** dal collector ai target. Va bene qualsiasi rete raggiungibile:
  cloud, datacenter on-premise/CED, LAN o VPN. Per esporre in sicurezza servizi altrimenti privati,
  una mesh come **Tailscale/WireGuard** è un'ottima opzione (zero-config, cifrata) ma **non è richiesta**.
- Sui target: accesso SSH e la sonda a comando forzato — `python3` su Linux/macOS, **PowerShell**
  su Windows (OpenSSH Server). Nessun altro requisito.

---

## Installazione

Tutto da **git**: clona il repository ed esegui l'installer (installa Docker se manca, genera la
chiave di monitoraggio, fa `docker compose up -d --build`):

```bash
git clone <URL-DEL-REPO> gpmonitor
cd gpmonitor
./install.sh
```

Poi configura: copia `collector/.env.example` in `collector/.env` e personalizza
(`MON_HOSTS`, `MON_BIND`, `MON_REPORT_EMAIL`, …), quindi applica:

```bash
cd collector && cp -n .env.example .env && $EDITOR .env
docker compose up -d
```

> La **configurazione** vive in `collector/.env` (in `.gitignore`, **mai committato**): così il
> codice resta pubblico e la tua config privata. Aggiorni con `git pull` + `docker compose up -d --build`.

Oppure, senza installer:

```bash
cd gpmonitor/collector
mkdir -p ssh data
ssh-keygen -t ed25519 -N "" -f ssh/monitor_ed25519 -C "gpmon@$(hostname)"
cp -n .env.example .env    # poi personalizza .env
docker compose up -d --build
```

Per aggiornare: `git pull` e poi `cd collector && docker compose up -d --build`.

> ⚠ **Aggiornamenti**: i sorgenti sono **incorporati nell'immagine** (`COPY` nel Dockerfile),
> NON montati come volume. Dopo aver modificato `app.py`/`dashboard.html`/sonde serve SEMPRE
> `docker compose up -d --build` (un semplice `restart` NON aggiorna).

### Sonda a comando forzato (su ogni target)

Copia la sonda e vincola la chiave pubblica di monitoraggio in `~/.ssh/authorized_keys`
dell'utente target:

```
# Linux: copia collector/monitor-probe.py in /usr/local/bin/monitor-probe.py (755)
command="/usr/local/bin/monitor-probe.py",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding <CHIAVE_PUBBLICA>
# macOS: usa monitor-probe-macos.py
command="/usr/bin/python3 /percorso/monitor-probe-macos.py",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding <CHIAVE_PUBBLICA>
```

**Windows** (OpenSSH Server + PowerShell): copia `collector/monitor-probe-windows.ps1` sul target
(es. `C:\gpmon\monitor-probe-windows.ps1`) e aggiungi la riga a comando forzato nel file
`authorized_keys` dell'utente di monitoraggio (per un utente admin è
`C:\ProgramData\ssh\administrator_authorized_keys`, altrimenti `%USERPROFILE%\.ssh\authorized_keys`):

```
command="powershell -NoProfile -ExecutionPolicy Bypass -File C:\gpmon\monitor-probe-windows.ps1",no-pty,no-port-forwarding,no-X11-forwarding,no-agent-forwarding <CHIAVE_PUBBLICA>
```

> Requisiti Windows: Windows 8/Server 2012+ e PowerShell 5.1+. Per contare gli SSH falliti serve
> l'accesso al log **Security** (utente admin o nel gruppo *Event Log Readers*); firewall drop e
> fail2ban non esistono su Windows e vengono riportati come `null` (dato non disponibile ≠ 0).

La chiave pubblica è in `collector/ssh/monitor_ed25519.pub` (la stampa anche `install.sh`).
In alternativa, dalla Config si può usare **Installa sonda + aggiungi** (una password bootstrap
usa-e-getta, mai salvata) per l'auto-installazione su Linux.

### Primo accesso

Apri `http://<MON_BIND>`: a DB vuoto si crea l'**amministratore iniziale** e si configura subito l'MFA.
Dopo, la registrazione è chiusa: gli utenti li crea un admin da **👥 Utenti** (password temporanea mostrata una
volta sola; al primo accesso l'utente configura l'MFA e sceglie la sua password).

### Login, MFA e utenti

- **MFA obbligatorio**: TOTP a 6 cifre (Google Authenticator, 1Password, Authy…), QR al primo accesso,
  10 codici di recupero monouso. Senza MFA configurato nessuna sessione è valida. Un codice già usato è rifiutato.
- **Password**: almeno 12 caratteri, non contenenti il nome utente; PBKDF2-SHA256 600k iterazioni
  (le vecchie a 200k vengono ri-hashate al login; quelle sotto policy vanno cambiate al login).
- **Blocco**: 5 tentativi falliti (password o codice) → account bloccato 15 min; 20 fallimenti in 15 min da un IP → IP bloccato.
- **Sessioni**: lato server (token casuale, in DB solo l'hash), max `MON_SESSION_HOURS` (12 h) e
  `MON_SESSION_IDLE_MIN` (120 min) di inattività; cookie `HttpOnly; SameSite=Strict` (+`Secure` dietro HTTPS).
  Elenco e chiusura delle sessioni per utente e per admin.
- **Ruoli**: *amministratore* tutto · *operatore* azioni sulla flotta, notturna, backup, scansioni, analisi ·
  *sola lettura* solo consultazione. Le modifiche agli utenti richiedono una **conferma MFA** (valida 10 min).
- **Gestione utenti** (modale centrale): crea, modifica, ruolo, disattiva/riattiva, elimina, sblocca,
  reset password (temporanea), reset MFA, sessioni attive, **registro accessi** (365 giorni).
- **Emergenza** (admin che ha perso telefono e codici), a monitor fermo:
  `docker compose stop gpmon && docker compose run --rm gpmon python3 /app/app.py reset-mfa <utente> && docker compose up -d`
  (anche `users`, `unlock <utente>`, `reset-password <utente>`).

---

## Configurazione (`collector/.env`)

La config sta in `collector/.env` (copia da `.env.example`); la compose la legge via `${MON_*}`.

| Variabile | Significato |
|---|---|
| `MON_HOSTS` | `nome=utente@host` separati da virgola (host = IP o hostname raggiungibile in SSH). |
| `MON_BIND` | Indirizzo:porta di ascolto della web. Mettilo su **rete fidata** (loopback/VPN); evita `0.0.0.0` su IP pubblici. |
| `MON_INTERVAL` | Secondi tra un poll e l'altro (default 15). |
| `MON_RETENTION_HOURS` | Retention delle metriche in ore (default 48; alza per più storico, es. `360` = 15 giorni). |
| `MON_SECURITY_RETENTION_HOURS` | Retention degli eventi security in ore (default 48). |
| `MON_PRUNE_EVERY_S` | Intervallo minimo tra due prune di retention (default 600s): evita di tenere un write-lock a ogni insert. |
| `MON_NMAP` | Abilita la scansione nmap (porte/servizi/OS). |
| `MON_NMAP_DEEP` | `1` = tutte le 65535 porte (`-p-`); `0` = top-1000. |
| `MON_NMAP_VULN` | `1` = correlazione CVE via NSE `vulners`. ⚠ interroga internet: NON più 100% on-premise (toggle anche in Config, persistito in `kv`). |
| `MON_NMAP_INTERVAL_HOURS` | Ogni quante ore rifare in automatico la scansione di ciascun host (default 6). Modificabile **a caldo** da Config (persistito in `kv`), range 1–168. |
| `MON_NMAP_ERROR_RETRY_S` | Dopo quanti secondi ritentare uno scan **fallito**, senza aspettare l'intervallo pieno (default 900). Modificabile da Config. |
| `MON_REPORT_EMAIL` | Destinatario di report/avvisi (modificabile anche da Config). |
| `MON_GITLAB_URL` | Host del GitLab da cui clonare i progetti per metriche/README/SBOM (vuoto = integrazione GitLab disattivata, es. `gitlab.example.com`). Il token va in `ssh/gitlab_token`. |
| `MON_METRICS_INTERVAL_H` | Cadenza di rigenerazione automatica di metriche codice + SBOM/CVE per progetto (default 24h). |
| `MON_TZ` | Fuso orario dei giorni KPI e dell'ora dell'analisi (default `UTC`, es. `Europe/Rome`). |
| `MON_AI` | `0` disattiva gli agenti LLM (i KPI restano). Default `1`. |
| `MON_AI_HOUR` | Ora locale (`MON_TZ`) dell'analisi giornaliera (default 6). |
| `MON_AI_LLM_URL` | Base URL OpenAI-compatibile, es. `https://llm.example.org/v1` (vuoto = solo regole). |
| `MON_AI_LLM_MODEL` | Nome del modello esposto dall'endpoint. |
| `MON_AI_LLM_KEY` | Chiave API opzionale (inviata come `Authorization: Bearer` e `X-API-Key`). |
| `MON_AI_LLM_VERIFY_SSL` | `0` accetta certificati self-signed (default `1`). |
| `MON_FLEET_RETENTION_DAYS` | Giorni di storico dei riepiloghi giornalieri e dei report (default 400). |
| `MON_TX_HOST` | Nome dell'host sulla cui card compare l'icona Trasferimenti (vuoto = modulo nascosto). |
| `MON_TX_PORTAL_URL` | URL pubblico del portale di download, es. `https://dl.example.com`. |
| `MON_TX_TICKET_KEY` | Chiave (≥ 32 caratteri) per firmare i ticket di download; stessa per collector e portale. |
| `MON_TX_RESERVE_GB` / `MON_TX_PURGE_DAYS` | Spazio libero minimo sul monitor (default 50) e permanenza di default dopo la scadenza (default 7). |
| `MON_TX_MINIO_ENDPOINT` / `_BUCKET` / `_ACCESS_KEY` / `_SECRET_KEY` / `_REGION` | Provider MinIO/S3 (bucket privato, utente con policy limitata al bucket). |
| `MON_TX_DROPBOX_APP_KEY` / `MON_TX_DROPBOX_REFRESH_TOKEN` | Provider Dropbox (app *App folder*, OAuth PKCE offline). |
| `MON_TX_TRANSFERNOW_API_KEY` / `MON_TX_TRANSFERNOW_REGION` | Provider TransferNow (default `eu-west-1`). |
| `MON_DL_QUOTA_GB` | Quota di spazio predefinita per gli utenti del portale invitati (default 50 GB, modificabile per utente). |
| `MON_DL_BIND` / `MON_DL_TRUST_PROXY` | Ascolto del portale pubblico (default `127.0.0.1:8891`) e proxy fidato per `X-Forwarded-For`. |
| `MON_SMTP_HOST` / `_PORT` / `_FROM` / `_USER` / `_PASSWORD` / `_INSECURE` | SMTP per le mail ai destinatari dei trasferimenti (465 = SSL). |
| `MON_SSH_KEY`, `MON_ACTION_KEY`, `MON_DATA_DIR` | Percorsi chiave privata sonda, chiave del canale di controllo (whitelist) e dati nel container. |

La lista host e le impostazioni sono modificabili **a caldo** dalla dashboard (⚙ Config), senza
riavviare.

---

## Sicurezza

- **Esposizione minima**: esponi la web solo su rete fidata (loopback/VPN); i target sono raggiunti via SSH.
- **Sonda read-only a comando forzato**: la chiave di monitoraggio non dà shell, esegue solo la sonda.
- **Nessuna dipendenza pip** (stdlib), nessun dato verso il cloud — salvo `vulners` (nmap) e il DB CVE di Trivy (SBOM/NIS2), usati solo su richiesta.
- **Canale di controllo blindato**: le azioni (Docker/GitLab/Mail) passano da una chiave SSH a **comando forzato** con **whitelist** (nessuna shell, nessun `rm`/`mv`, nessun argomento libero), richiedono ruolo **admin** e sono **tracciate in audit**.
- **Auth**: MFA TOTP obbligatorio, password pbkdf2-hmac-sha256 600k, sessioni lato server revocabili (12 h / 120 min), blocco a 5 tentativi, audit accessi.
- **Portale download separato**: processo e container distinti dalla console, solo link con token; la console può restare su VPN/mTLS mentre il portale è pubblico.
- **Azioni distruttive** (riavvio, cancellazione trasferimenti, utenti): modale centrale con conferma esplicita e codice MFA.
- **Segreti** (chiave privata di monitoraggio, `data/`) esclusi dal versionamento via `.gitignore`.

---

## Security Activity Dashboard

La sezione **Sicurezza — Security Activity Dashboard** trasforma i contatori di
sicurezza (firewall, SSH, fail2ban, porte, peer di rete) in una vista realtime
contestualizzata nel tempo. L'intelligenza è tutta **collector-side**: la sonda
resta read-only e invariata.

### SAI — Security Activity Index

Indicatore proprietario **0–100** che rappresenta l'intensità dell'attività di
sicurezza anomala osservata sull'host nel periodo corrente, rispetto alla sua
baseline storica (1h/6h/24h).

> **SAI NON è**: probabilità di compromissione, risk score aziendale, severity
> CVSS, certezza di incidente. Rappresenta solo quanto l'attività osservata si
> discosta dal normale dell'host.

Componenti e pesi (centralizzati in `sai_engine.py`, modificabili):

| Componente | Peso | Fonte |
|---|---|---|
| Firewall DROP rate | 20% | delta contatore iptables vs baseline |
| SSH failed password | 25% | journalctl vs baseline |
| SSH invalid user | 20% | journalctl vs baseline (segnale più forte) |
| Fail2ban banned | 15% | fail2ban-client vs baseline |
| New listening ports | 15% | confronto porte in ascolto vs storico |
| Network peer anomaly | 5% | peer nuovi/rari vs storico |

I pesi si ricalibrano automaticamente sulle sole metriche disponibili (es.
macOS senza fail2ban → i pesi residui si normalizzano a 1.0).

**Principio chiave**: un contatore cumulativo (es. `fw_dropped_pkts = 150000`)
NON indica 150.000 eventi appena avvenuti. Il SAI usa sempre il **delta**
(`current - previous`) diviso per il tempo trascorso. `None` (dato non
disponibile) e `0` (dato disponibile, nessun evento) sono tenuti distinti.

### Stati del server

| Stato | Colore | Significato |
|---|---|---|
| **NORMAL** | 🟢 green | Attività entro baseline. |
| **ELEVATED** | 🟡 yellow | Uno o più segnali sopra baseline, ma senza combinazione sufficiente per attività ostile evidente. |
| **ACTIVE ATTACK** | 🔴 red | Combinazione forte di segnali osservabili (es. SSH failed alto + invalid users + fail2ban attivo). Richiede SAI alto AND almeno una rule composita. |
| **UNKNOWN** | ⚪ gray | Telemetria insufficiente o assente. |

Hysteresis integrato per evitare oscillazioni NORMAL↔ELEVATED↔ACTIVE_ATTACK
ad ogni poll (15s):

```
entra ELEVATED se SAI >= 40
torna NORMAL solo se SAI < 30 per 3 campioni consecutivi

entra ACTIVE ATTACK se SAI >= 75 + rule composita
esce solo se SAI < 60 per 4 campioni consecutivi
```

GPMonitor **non usa** mai termini come COMPROMISED, INFECTED, BREACHED: non
possiede le evidenze per affermarlo.

### Rule compositive per ACTIVE ATTACK

ACTIVE ATTACK non si basa solo sul SAI. Richiede almeno una di:

```
ssh_attack       = ssh_failed_high AND ssh_invalid_warn
bruteforce       = ssh_failed_high AND f2b_banned > 0
firewall_attack  = firewall_rate_high AND new_peer
```

### Security Changes

Feed eventi deduplicati (cooldown per non generare un evento ogni 15s durante
lo stesso attacco):

| Tipo evento | Cooldown | Descrizione |
|---|---|---|
| `firewall_spike` | 5 min | FW drop rate > baseline × 3 |
| `ssh_failed_spike` | 5 min | SSH failed > baseline × 3 |
| `ssh_invalid_spike` | 5 min | Invalid users > baseline × 3 |
| `fail2ban_ban` | 5 min | Banned count > baseline |
| `new_listen_port` | 1 h | Porta in ascolto mai vista prima |
| `removed_listen_port` | 1 h | Porta non più in ascolto |
| `new_inbound_peer` | 1 h | Peer in ingresso mai visto prima |
| `new_outbound_peer` | 1 h | Peer in uscita mai visto prima |
| `connection_spike` | 5 min | Picco connessioni stabilite |
| `scan_exposure_change` | 1 h | Variazione porte raggiungibili nmap |
| `cve_change` | 1 h | Variazione CVE dalla scansione |
| `host_security_unknown` | 15 min | Telemetria security non disponibile |

Filtri per tipo (All/Firewall/SSH/Fail2ban/Ports/Network/Nmap) e finestra
temporale (15m/1h/6h/24h).

### Listening vs Nmap Reachable

Il drawer di dettaglio correla le porte in ascolto locali con la raggiungibilità
dalla scansione nmap:

```
TCP/5432
  Local listening      YES
  Nmap reachable       NO
  → servizio in ascolto ma non esposto dal punto di osservazione nmap

TCP/443
  Local listening      YES
  Nmap reachable       YES
  → servizio in ascolto ed esposto
```

CVE assenti (vulners disattivato) e scan non effettuato sono distinti:
**"N/A" ≠ "0 CVE"**.

### Backport-aware (CVE) — niente falsi allarmi

`vulners` correla i CVE sulla **versione upstream** e non vede i **backport di sicurezza**
della distro (Debian/Ubuntu mantengono il numero `9.6p1` mentre applicano le patch in
`...ubuntuX.Y`) → montagne di CVE che sul pacchetto sono **già chiuse**.

Per evitare l'allarme continuo, la **sonda** (che gira sul target) riporta lo stato `apt` dei
pacchetti di sicurezza rilevanti (`packages`: versioni installate + quali hanno un upgrade
pendente). Il collector incrocia ogni servizio con CVE:

- **✅ già all'ultima versione** (`patched`) — il pacchetto **non** ha upgrade in coda: i suoi CVE
  sono verosimilmente già chiusi dai backport → **NON guidano il semaforo** (finiscono in
  `cve_patched`), l'anello CVE diventa verde «aggiornato».
- **⚠ update disponibile** (`update_available`) — il pacchetto ha un upgrade: qui l'update è
  **reale**, il servizio resta nel conteggio «da agire» e sale in cima alla remediation.
- **n/d** — servizio non mappato a un pacchetto APT, o host non-Debian: comportamento invariato.

Così un OpenSSH pieno di CVE upstream ma già patchato da Ubuntu passa da 🔴 a 🟢, mentre un
pacchetto con un aggiornamento veramente pendente resta evidenziato. La logica è **collector-side**
e best-effort: la sonda resta read-only (`apt-get -s upgrade` è una simulazione).

### Porte sensibili

Tabella configurabile in `sai_engine.py` (interpretate nel contesto, NON
automaticamente vulnerabili):

```
23    (Telnet)       2375  (Docker)      2376  (Docker TLS)
3306  (MySQL)        5432  (PostgreSQL)  6379  (Redis)
9200  (Elasticsearch) 11211 (Memcached)  27017 (MongoDB)
```

### API Security

| Endpoint | Descrizione |
|---|---|
| `GET /api/security/overview` | KPI globali + stato/SAI per-host. |
| `GET /api/security/history?host=&minutes=` | Serie temporale SAI con bucketing (raw ≤1h, 1m ≤6h, 5m ≤24h, 10m ≤48h). |
| `GET /api/security/events?host=&minutes=&limit=&type=` | Feed eventi security. |
| `GET /api/security/peers?host=` | Peer di rete storici (new/rare/confirmed). |
| `GET /api/security/ports?host=` | Porte in ascolto + correlazione nmap. |

---

## Analisi AI della flotta

Pannello **✦ Analisi AI flotta**, affiancato a Sicurezza/Flussi di rete (stessa altezza, niente scroll).
I numeri li calcola **sempre il collector** (`fleet_kpi.py`, funzioni pure e testate); gli agenti
(`fleet_agents.py`) li interpretano e propongono le azioni.

```
poll 15s ─► metrics + poll_stats (48 h)
          └► fleet_daily: riepilogo per host e giorno (ogni 5 min, MON_FLEET_RETENTION_DAYS)
               └► KPI host/flotta ─► 4 agenti specialisti ─► coordinatore ─► ai_reports
                                     (LLM opzionale, fallback a regole)
```

| KPI | Fonte |
|---|---|
| Disponibilità 7/30 gg, interruzioni, MTBF, downtime | esito di ogni poll (`poll_stats`) |
| Riavvii, uptime, unit systemd fallite, errori logind, OOM | blocco `system` della sonda v7 |
| Pacchetti da aggiornare, riavvio richiesto (e da quanti giorni) | `packages` + `/var/run/reboot-required` |
| Aggiornamenti automatici: attivi, ultima esecuzione, esito, errori 7 gg | log di `unattended-upgrades` + `apt/history.log` |
| SAI medio/massimo, eventi alti, CVE con exploit/critiche | SAI engine + ultima scansione nmap |
| Disco peggiore, giorni stimati al 90% (regressione 14 gg), RAM/carico per core, resa | `disk_mounts` + metriche |

- **Salute** (0–100) = 35% stabilità + 25% aggiornamenti + 20% sicurezza + 20% capacità; i pesi si
  ricalibrano sui soli punteggi disponibili (host nuovi).
- **Resa**: `sottoutilizzato` (RAM < 30% e carico/core < 0,2), `sotto pressione` (RAM p95 ≥ 90% o
  carico/core p95 ≥ 1), altrimenti `bilanciato`.
- **KPI depurati**: i fermi coperti da un evento del registro manutenzioni *pianificato* o *risolto* non
  abbassano disponibilità e punteggi; sotto ogni valore resta il **valore grezzo** in piccolo. Un riavvio
  approvato andato a buon fine viene annotato da solo come manutenzione (durata del riavvio + 5 minuti).
- **Agenti**: stabilità, aggiornamenti & automatismi, sicurezza, capacità & resa. Ognuno riceve solo
  la propria sezione di KPI in JSON e risponde in JSON validato; il coordinatore unisce le analisi in
  titolo, sintesi, trend e massimo 6 azioni. All'LLM non arrivano log grezzi, segreti o IP.
- **Cadenza**: una volta al giorno a `MON_AI_HOUR` (restart-safe) + pulsante **↻ analizza** (admin).
  Il riepilogo compare anche in testa al report email.
- **Export**: pulsanti **⬇ PDF** / **⬇ MD** sul pannello (ultimo report) e nel drawer (report
  selezionato dallo storico). Il PDF è generato in puro Python (nessuna dipendenza): sintesi, azioni,
  KPI di flotta, stato per server, analisi degli agenti e trend giornaliero.
- **API** (autenticate): `GET /api/ai/overview`, `GET /api/ai/reports`, `GET /api/ai/report?id=N`,
  `GET /api/ai/export?fmt=pdf|md[&id=N]`, `POST /api/ai/analyze` (admin).
- La sonda resta **read-only**: legge `/proc`, `systemctl --failed`, `journalctl` (ultima ora) e i log apt.

## Remediation notturna (gate di rischio)

Tab **Notturna** del pannello Analisi AI. L'AI non scrive né esegue comandi: il collector sceglie da un
**catalogo chiuso di playbook** (`remediation.py`), ognuno con pre-check → esecuzione → post-check sul
server (`gpmon-action.py remediate <playbook> [unit]`).

| Rischio | Playbook | Gate di default |
|---|---|---|
| basso | `security-patches`, `ci-cleanup`, `builder-prune`, `journal-vacuum`, `reset-failed` | automatico di notte |
| medio | `restart-unit`, `apt-upgrade` (esclusi Docker/containerd, kernel, Tailscale) | con approvazione |
| alto | `reboot` | con approvazione |

- **Gate per playbook**: nella sottotab Playbook ogni playbook è *automatico di notte*, *con
  approvazione* o *disattivato*. Le operazioni approvate partono la notte successiva, oppure subito
  con **esegui ora** / **esegui gli approvati ora**; **approva tutti** approva quelle in attesa.
- **Riavvii**: dopo tutti gli altri playbook, un server alla volta; si passa al successivo solo quando
  il server ha un nuovo `boot_id` e i container con restart policy sono di nuovo su (timeout 20 min,
  stop al primo errore). Il server che ospita il monitor va per ultimo (`MON_SELF_HOST` o rilevato
  dal `boot_id`); al riavvio il monitor riprende e chiude l'operazione. Il runner rifiuta il riavvio
  se il server è su da meno di 10 minuti o se apt/dpkg è in corso.
- **Ripresa della sequenza**: se il monitor si riavvia a metà di una sequenza reale (deploy, crash,
  riavvio di GP02), all'avvio chiude l'operazione rimasta in corso e, se è andata a buon fine,
  continua con gli approvati rimasti (`rem_seq` nel kv). Se l'operazione interrotta è fallita la
  sequenza resta ferma e gli approvati aspettano un nuovo "esegui".

- **Notte** (`MON_REMEDIATE_HOUR`, default 3): un server alla volta, stop al primo errore, massimo N
  azioni, interruttore generale e modalità simulazione nella tab. Poi ricalcola i KPI e accoda le
  azioni con gate *con approvazione*.
- **Apprendimento**: 3 notti senza effetto sospendono il trigger per 7 giorni; un fallimento porta il
  playbook ad approvazione per quel server finché un'esecuzione approvata non riesce.
- **Registro manutenzioni**: eventi pianificati (esclusi da KPI, conteggiati a parte come "pianificati")
  o già risolti; gli agenti li ricevono e il validatore scarta le loro azioni su quegli eventi, sugli
  host sconosciuti e i comandi non riconosciuti come sola lettura. Un evento nuovo non coperto resta
  visibile.
- **Riavvio post-patch nella stessa notte**: se le patch lasciano un server con *riavvio richiesto* e il
  playbook `reboot` è *automatico di notte*, il riavvio parte subito dopo, nella stessa finestra (un server
  alla volta, il monitor per ultimo). Questi riavvii non contano nel limite di azioni per notte.
- **Diagnosi notturna** (playbook `diagnose`, sola lettura): per i fermi e le anomalie non annotati e per le
  azioni degli agenti senza playbook nel catalogo, il runner raccoglie le evidenze sul server (boot e
  spegnimento pulito, kernel/disco, OOM, logind, rete/VPN, unit fallite, container fermi) e il collector
  scrive un **referto** (causa, gravità, evidenze) nella tab Notturna e nel tab Server. Se la causa ha un
  playbook nel catalogo lo mette *in attesa di approvazione*, altrimenti *da investigare*. Dalle evidenze
  vengono tolti comandi sudo e valori di password/token; la stessa diagnosi gira al massimo una volta a
  settimana e non conta nel limite di azioni.
- **Chiave dedicata** `ssh/remediate_ed25519` (`MON_REMEDIATE_KEY`), sul server:
  `command="/usr/local/bin/gpmon-action.py --remediate-only",from="<IP collector>",no-pty,... <pubkey>`
  — accetta solo `remediate <playbook>`; mai ssh/tailscaled/docker/rete/firewall.
- **API** (admin per le POST): `GET /api/remediation`, `POST /api/remediation/run|config|decide`,
  `POST /api/maintenance`, `POST /api/maintenance/delete`. Esiti anche nella mail del mattino.

## Trasferimenti di file grandi

Icona **Trasferimenti** sulla card dell'host indicato da `MON_TX_HOST` (di solito quello con più spazio):
apre un modale centrale con le schede **Storico**, **Nuovo invio**, **Analisi** e **Provider**.

```
browser ──(pezzi da 16 MB, riprendibili)──► collector: appoggio temporaneo ──► [ZIP64] ──► provider
                                                                                         │
destinatario ──► portale pubblico /t/<token> ──(password, scadenza, limiti, log)──────────┘
```

| Provider | Dimensione massima | Dati nella flotta | Download registrati |
|---|---|---|---|
| MinIO / S3 (multipart SigV4) | limite del disco | sì | portale (byte, completamento, ripresa) |
| Dropbox (upload session, app folder) | 350 GB | no | portale |
| TransferNow (API v1, region UE) | 5 TB | no | portale + contatore del provider |

- **Invio**: file singoli, più file o intere cartelle; con più file il collector crea un unico **ZIP64**
  (oltre 4 GB) con i percorsi relativi. Upload a pezzi con ripresa dall'ultimo offset confermato,
  avanzamento, velocità e tempo residuo; spazio di riserva sul monitor `MON_TX_RESERVE_GB`.
- **Link**: scadenza 1–365 giorni, limite di download, password facoltativa (PBKDF2), proroga, revoca e
  riattivazione, modifica di limiti e password. Il link reale del provider non esce mai: il portale lo
  richiede al momento del download con un ticket firmato a breve scadenza.
- **Destinatari**: controllo di sintassi e dominio (record MX/A) mentre si scrive; ogni destinatario riceve
  via mail (`MON_SMTP_*`) un **link personale** e nel dettaglio si vede chi ha aperto, chi ha scaricato,
  quante volte e da quale IP; reinvio e copia del link personale.
- **Permanenza**: per ogni invio quanti giorni il file resta sul provider dopo la scadenza o la revoca
  (0, 1, 3, 7, 14, 30, 60, 90; default `MON_TX_PURGE_DAYS`). La linea del tempo nel dettaglio mostra dove si
  trova il file e la data di cancellazione automatica, registrata nell'audit.
- **Analisi**: byte scaricati e volumi inviati al giorno, stato degli invii, velocità per provider,
  imbuto destinatari (inviati → aperti → scaricati), IP e destinatari più attivi.
- **Condivisione dei report AI**: il PDF di un report si invia con lo stesso flusso.
- **Portale pubblico** (`portal.py`, container `gpmon-dl`, `MON_DL_BIND`): espone solo `/t/<token>` e
  `/healthz`; nessuna API di amministrazione, rate limit per IP, CSP restrittiva, `noindex`, `no-store`.
  Mettilo dietro un reverse proxy HTTPS su un sottodominio dedicato; la console resta su rete fidata.
- **Permessi**: invio e gestione per admin e operatori con conferma MFA; cancellazione immediata solo admin;
  ogni azione nel registro di audit.
- **API** (autenticate): `GET /api/transfers`, `GET /api/transfers/detail?id=`, `GET /api/transfers/stats`,
  `POST /api/transfers/init|chunk|complete|check-recipients|resend|revoke|reactivate|extend|limits|retention|retry|delete|share-report`.

## Utenti del portale e cifratura end-to-end

Nel modale Trasferimenti, tab **Utenti dl** (solo admin, ogni azione chiede la conferma MFA e finisce nell'audit):

- **Solo su invito:** l'admin indica email, nome e quota; l'invito vale 7 giorni e arriva via mail (il link resta copiabile se la mail non parte).
  All'attivazione l'utente sceglie la password (PBKDF2) e configura il TOTP. Nessuna registrazione libera, nessun pagamento.
- **Account separati** da quelli della console: entrano solo su `dl` (`/accedi`, `/area`), mai sulle API amministrative.
- **Protezioni:** blocco temporaneo dopo 5 tentativi errati, TOTP anti-replay, cookie `__Host-` Secure/HttpOnly/SameSite=Strict,
  sessione di 2 ore di inattività (massimo 12), controllo dell'origine sulle API.
- **Gestione:** quota, reinvio invito, reset accesso, sospensione/riattivazione, sblocco, verifica e revoca delle chiavi, eliminazione.
- **Quota:** conta lo spazio dei file che l'utente invia dal portale finché non vengono cancellati.

**Cifratura end-to-end (WebCrypto, nessuna libreria esterna):**

1. Ogni dispositivo dell'utente genera nel browser una coppia di chiavi ECDH P-256; la chiave privata resta in IndexedDB e non va mai al server.
   Si può esportare un backup locale cifrato con password (PBKDF2-SHA256 600k + AES-GCM) e ripristinarlo su un altro dispositivo.
2. L'impronta è lo SHA-256 della chiave pubblica: si confronta al telefono o con il QR; l'admin può segnarla come verificata.
3. Chi invia cifra il file nel proprio browser per tutte le chiavi dei destinatari: chiave file AES-256-GCM a blocchi da 4 MiB
   (AAD con indice e ultimo blocco), avvolta per ogni chiave con ECDH effimero + HKDF-SHA256. Anche il nome del file è cifrato.
4. Monitor, MinIO, Dropbox e TransferNow vedono solo dati cifrati; il destinatario decifra nel browser e ogni blocco è verificato
   (file alterati o troncati vengono rifiutati).
5. Si può inviare E2E solo a destinatari registrati con almeno una chiave; il server controlla che le impronte appartengano a loro.

## Report & Avvisi (email)

- **Report giornaliero** (`tools/email-report.py`) HTML (tabelle ordinate, badge RAG, grafici a barre
  CSS — Gmail-safe: niente SVG/JS/immagini esterne): salute, Docker, vulnerabilità/CVE per host,
  **analisi attacchi** (minaccia reale vs rumore bloccato), utenze. Cadenze via cron.
- **Watchdog** (`tools/watchdog.py`): controlla periodicamente i dati; su **problema grave**
  (disco/RAM critici, host irraggiungibile, SSH che raggiungono sshd) invia un **warning + il report**.
  Anti-spam con cooldown; soglie configurabili via env. `--test` invia un avviso di esempio.
- **Destinatario**: preferito quello impostato da **Config → Email destinatario** (`kv['report_email']`);
  in mancanza usa `GPMON_REPORT_EMAIL`.
- **Nessuna password** viene mai inviata via email (per scelta di sicurezza).

Entrambi gli script sono **standalone** e si configurano via env (SMTP, DB, soglie). Esempio di cron:

```bash
# variabili condivise (in /etc/environment, in un file sorgente dal cron, o inline)
#   GPMON_DB=/opt/gpmonitor/collector/data/metrics.db
#   GPMON_SMTP_HOST=mail.example.com  GPMON_SMTP_PORT=465  GPMON_SMTP_FROM=monitor@example.com
#   GPMON_SMTP_PASSWORD_FILE=/root/.gpmon/mail_pw   GPMON_REPORT_EMAIL=admin@example.com
#   (SMTP con STARTTLS: GPMON_SMTP_SSL=0 GPMON_SMTP_PORT=587 · cert self-signed: GPMON_SMTP_INSECURE=1)

# report giornaliero alle 08:00
0 8 * * *    /usr/bin/python3 /opt/gpmonitor/collector/tools/email-report.py >> /var/log/gpmon-report.log 2>&1
# watchdog ogni 10 minuti
*/10 * * * * /usr/bin/python3 /opt/gpmonitor/collector/tools/watchdog.py    >> /var/log/gpmon-watchdog.log 2>&1
```

| Variabile | Significato |
|---|---|
| `GPMON_SMTP_HOST` / `GPMON_SMTP_PORT` | Server SMTP e porta (default `localhost:465`). |
| `GPMON_SMTP_SSL` | `1` = SMTP_SSL (default), `0` = SMTP + STARTTLS. |
| `GPMON_SMTP_FROM` / `GPMON_SMTP_USER` | Mittente e utente di login (default USER=FROM). |
| `GPMON_SMTP_PASSWORD` / `GPMON_SMTP_PASSWORD_FILE` | Password SMTP (valore o file). |
| `GPMON_SMTP_INSECURE` | `1` = non verificare il certificato TLS (mailserver self-signed). |
| `GPMON_REPORT_EMAIL` | Destinatario di fallback (se non impostato in dashboard). |
| `GPMON_WD_DISK_CRIT` / `GPMON_WD_MEM_CRIT` / `GPMON_WD_STALE` / `GPMON_WD_SSH_REAL` / `GPMON_WD_COOLDOWN` | Soglie e cooldown del watchdog. |

## Auto-ban scanner

Jail fail2ban che legge i blocchi del firewall e banna gli IP che superano una soglia di
pacchetti bloccati, con **escalation** per i recidivi e **whitelist** blindata (loopback, reti
private, Tailscale, Docker, IP admin). Si banna solo ciò che è già bloccato dal firewall: il
traffico legittimo non è mai candidato.

---

## Backup del database

Lo storico vive in un unico file SQLite (`data/metrics.db`). Il DB gira in **WAL mode**
(`journal_mode=WAL`): reader concorrenti e un writer non si bloccano a vicenda — utile con
retention lunghe e poll paralleli. Per i backup usa `collector/tools/db-backup.py`, che sfrutta
l'**API di backup online** di SQLite (copia coerente anche mentre il collector scrive) e ruota i
file gzippati:

```bash
# backup manuale (dalla cartella collector)
GPMON_DB=data/metrics.db python3 tools/db-backup.py

# cron giornaliero (03:30), tenendo gli ultimi 15 backup
30 3 * * *  GPMON_DB=/opt/gpmonitor/collector/data/metrics.db \
            GPMON_BACKUP_DIR=/opt/gpmonitor/collector/backups \
            GPMON_BACKUP_KEEP=15 \
            /usr/bin/python3 /opt/gpmonitor/collector/tools/db-backup.py >> /var/log/gpmon-backup.log 2>&1
```

| Variabile | Significato |
|---|---|
| `GPMON_DB` | Percorso del DB (default `./data/metrics.db`). |
| `GPMON_BACKUP_DIR` | Cartella dei backup (default `./backups`). |
| `GPMON_BACKUP_KEEP` | Quanti backup giornalieri conservare (default 15). |

---

## Backup & Snapshot dei server (restic → off-site)

Oltre al backup del proprio DB, GPMonitor può **fare da grilletto** per il backup dei
server monitorati, direttamente dalla dashboard. Il pulsante **💾 Backup / Snapshot** (accanto
alla barra "Finestra", visibile solo agli admin) apre un drawer in due passi:

1. **Cosa** — scelta fra:
   - **Backup dati** — dump DB + volumi Docker + config (leggero, incrementale, uso quotidiano);
   - **Snapshot completo** — immagine dell'intera root `/` del server (bare-metal restore, pesante).
   
   e **su quali server** (tutti o selezione singola via checkbox).
2. **Conferma** — un secondo drawer riepiloga operazione, destinazione e lista server e
   richiede una **doppia conferma** (spunta esplicita) prima di eseguire. **Nulla parte** finché
   non si preme *Continua* **e** si conferma qui: il primo drawer è solo selezione.

Sotto il pulsante *Continua* c'è lo **storico**: la tabella degli snapshot presenti nei repo dei
server selezionati (letta live con `restic snapshots`), con tipo, data e ID. Da lì si può
**eliminare** un singolo snapshot (`restic forget --prune`, con conferma) e **interrompere** un
backup/snapshot in corso — restic è **interrompibile**: un SIGTERM lascia il repository
consistente (lo snapshot parziale non viene creato, il prossimo run riprende grazie al dedup).

Ogni server fa il backup **di sé stesso**: GPMonitor invia solo l'azione `backup`/`snapshot`
sul canale a **comando forzato** (vedi *Sonda a comando forzato*), che lancia in background lo
script host `gpmon-backup.sh`. I dati non transitano dal collector.

### Motore: restic + rclone

Lo strumento è [**restic**](https://restic.net) (backup cifrato, deduplicato, incrementale)
appoggiato al backend [**rclone**](https://rclone.org): un **repository cifrato per host**. Nulla
è specifico del provider — la destinazione è un qualsiasi *remote* rclone. Sono documentati due
percorsi: **cloud (Dropbox)** oppure **un server con disco capiente**.

Su ogni host serve un provisioning una-tantum (come `root`):

```bash
# 1) binari
apt-get install -y restic rclone   # oppure: restic self-update se la versione distro è vecchia

# 2) password del repo (la STESSA su tutti gli host; SENZA di essa i backup sono irrecuperabili)
install -d -m 700 /etc/gpmon-backup
printf '%s' 'PASSWORD-SEGRETA-CONDIVISA' > /etc/gpmon-backup/restic-pass && chmod 600 /etc/gpmon-backup/restic-pass

# 3) script host + canale azioni
install -m 755 gpmon-backup.sh /usr/local/bin/gpmon-backup.sh
# gpmon-action.py già installato come comando forzato (vedi "Sonda a comando forzato"):
#   verifica che la sua whitelist includa 'backup' e 'snapshot'
```

Lo script scrive nel repo `rclone:<remote>:repos/<hostname>` e applica retention
`--keep-daily 7 --keep-weekly 4 --keep-monthly 6` per tag. Log host: `/var/log/gpmon-backup.log`.

#### Opzione A — destinazione **Dropbox** (via API rclone)

```bash
# crea una App Dropbox "Scoped / App folder", poi autorizza rclone:
rclone config create dropbox dropbox client_id <APP_KEY> client_secret <APP_SECRET>
#   -> apre il browser; ATTENZIONE: aggiungi http://localhost:53682/ (http, con slash finale)
#      fra gli OAuth Redirect URI dell'app Dropbox, altrimenti "Invalid redirect_uri".
rclone about dropbox:        # verifica quota (Total/Used/Free)
```

Il `refresh_token` finisce in `/root/.config/rclone/rclone.conf`. Consigli:
- usa un'app di tipo **App folder** così restic vede solo la propria cartella;
- se la cartella è dentro un Dropbox sincronizzato, escludila dalla **sync selettiva** dei device
  offline (i dati sono scritti lato-server via API, non serve scaricarli in locale);
- annota `refresh_token` e password restic in un vault/`SECRETS.md` **fuori dal repo git**.

#### Opzione B — destinazione **server con disco capiente** (SFTP)

Se preferisci non usare il cloud, elegge un server con un disco grande come deposito:

```bash
# sul deposito: un utente dedicato + cartella dei repo (es. /srv/backups)
# su ogni host da salvare, configura il remote SFTP verso il deposito:
rclone config create deposito sftp host backup.interno user backup \
       key_file /root/.ssh/id_backup
# repo per host: rclone:deposito:/srv/backups/repos/<hostname>
```

Poi imposta in `gpmon-backup.sh` il remote (`dropbox` → `deposito`) o passa `RCLONE_REMOTE`.
Il resto (cifratura, dedup, retention) è identico: cambia solo *dove* atterrano i blocchi.

### Restore (esempi)

```bash
export RESTIC_PASSWORD_FILE=/etc/gpmon-backup/restic-pass
restic -r rclone:<remote>:repos/<host> snapshots           # lista
restic -r rclone:<remote>:repos/<host> restore latest --target /tmp/restore
# DB Postgres:  docker exec -i <pg> psql -U postgres < dumps/<db>.sql
```

> ⚠️ La password del repo restic è l'**unico** modo per rileggere i backup: custodiscila in
> un vault. Il canale azioni è whitelistato (nessuna shell, nessun comando distruttivo) e
> l'operazione richiede ruolo **admin** più la doppia conferma nella UI.

---

## API principali

| Endpoint | Metodo | Note |
|---|---|---|
| `/api/latest` | GET | Ultimo snapshot di tutti gli host. |
| `/api/history?host=&minutes=` | GET | Serie storica. |
| `/api/scans` / `/api/scan` | GET/POST | Riepiloghi CVE / avvio scansione (admin). |
| `/api/security/*` | GET | Security Activity Dashboard (overview, history, events, peers, ports). |
| `/api/hosts` | GET/POST/DELETE | Gestione host (admin). |
| `/api/action` | POST | Azione di controllo whitelistata su **un** host (admin). |
| `/api/fleet-op` | POST | Backup/snapshot su **più** host in un colpo (admin). `{op:"backup"\|"snapshot", hosts:[]}` (vuoto = tutti). |
| `/api/backup-history` | POST | Storico snapshot per host (`restic snapshots`, in parallelo) (admin). |
| `/api/backup-forget` | POST | Elimina uno snapshot `{host,id}` (`restic forget --prune`) (admin). |
| `/api/backup-cancel` | POST | Interrompe backup/snapshot in corso `{hosts:[]}` (SIGTERM) (admin). |
| `/api/settings` | GET/POST | Impostazioni (`nmap_vuln`, `report_email`, `nmap_interval_hours`, `nmap_error_retry_s`) (admin). |
| `/api/register` `/api/login` `/api/logout` `/api/users*` | POST/GET | Auth e gestione utenti. |

---

## Test

Il SAI engine è testato con **unittest stdlib** (52 test in `collector/tests/test_security.py`):

```bash
cd collector && python3 tests/test_security.py -v
```

Copertura: counter delta/reset/None, baseline (median/p95/degradazione), SAI clamp 0–100,
dynamic weight normalization (macOS partial metrics), state transitions + hysteresis,
event deduplication, new/removed port detection, new peer detection, nmap correlation,
host missing/telemetry unavailable.

---

## Contribuire

I contributi sono benvenuti — vedi [CONTRIBUTING.md](CONTRIBUTING.md). In breve: resta
**agentless**, **solo stdlib** (niente pip/CDN/framework), **on-premise** e **general-purpose**
(nessun riferimento a installazioni specifiche, nessun segreto nei sorgenti).

---

## Licenza

Rilasciato sotto licenza **MIT** (vedi [LICENSE](LICENSE)). Progetto open-source: usalo, modificalo
e distribuiscilo liberamente.

---

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-blue.svg">
  <img alt="Open Source" src="https://img.shields.io/badge/Open_Source-♥-brightgreen.svg">
</p>

<p align="center">
  <strong>Fatto con il ❤️ da Stefano Scaramuzzino</strong>
</p>
