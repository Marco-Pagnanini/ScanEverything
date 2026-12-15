<p align="center">
  <img src="docs/logo.svg" alt="Logo di ScanEverything" width="200">
</p>

<h1 align="center">ScanEverything</h1>

<p align="center">
  <b>Un'app desktop per eseguire una pipeline completa di security testing su un progetto Java.</b>
</p>

<p align="center">
  Indichi un progetto Maven. ScanEverything lo compila, esegue analisi statica e dinamica,<br>
  fuzzing e mutation testing, e raccoglie i risultati in un unico report da consegnare.
</p>

<p align="center">
  <img alt="Tauri 2" src="https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white">
  <img alt="React 19" src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white">
  <img alt="Per Java" src="https://img.shields.io/badge/target-Java%20%2F%20Maven-ED8B00?logo=openjdk&logoColor=white">
  <img alt="Versione" src="https://img.shields.io/badge/versione-0.1.0-informational">
  <img alt="Stato" src="https://img.shields.io/badge/stato-in%20sviluppo-orange">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Italiano</b>
</p>

<p align="center">
  <a href="#per-iniziare"><img alt="Per iniziare" src="https://img.shields.io/badge/PER%20INIZIARE-2f81f7?style=for-the-badge"></a>
  <a href="#release"><img alt="Release" src="https://img.shields.io/badge/RELEASE-8957e5?style=for-the-badge"></a>
  <a href="https://github.com/Marco-Pagnanini/ScanEverything/issues"><img alt="Segnala un problema" src="https://img.shields.io/badge/SEGNALA%20UN%20PROBLEMA-24292f?style=for-the-badge&logo=github"></a>
</p>

---

## Cos'è

ScanEverything è un'app desktop (Tauri, con backend in Rust e frontend in React) che esegue una pipeline di security testing su un progetto Java ed esporta i risultati in un report.

Scegli la cartella del progetto e gli strumenti da usare. Alle parti noiose pensa l'app: compila il progetto con Maven, copia le dipendenze, avvia l'applicazione quando uno strumento dinamico ne ha bisogno e la ferma alla fine. L'output di ogni strumento viene convertito in un'unica lista di finding, con gravità, posizione e frammento di codice.

## Strumenti

| Tipo | Strumento | Cosa ti dà |
| --- | --- | --- |
| Statico | **SpotBugs + FindSecBugs** | Bug pattern e problemi di sicurezza nel bytecode |
| Statico | **CodeQL** | Flussi di taint da source a sink, disegnati come grafi con tabella dei passi |
| Statico | **Semgrep** | Regole a pattern sul codice sorgente |
| Statico | **OWASP Dependency-Check** | CVE note nelle librerie di terze parti |
| Dinamico | **OWASP ZAP** | Scansione dell'applicazione web in esecuzione |
| Dinamico | **JaCoCo** | Copertura di righe e branch, per package |
| Dinamico | **Jazzer** | Fuzzing guidato dalla copertura sugli entry point Java |
| Agente AI | **Strix** | Un agente di pentest autonomo (richiede Docker) |
| Qualità dei test | **PIT** | Mutation testing: quali mutanti uccidono i tuoi test |

Build Maven, copia delle dipendenze e avvio dell'app girano in automatico come passi di supporto. Puoi anche aggiungere un tuo strumento tramite un manifest TOML.

## Casi d'uso

- **Progetti universitari.** Pensato per il corso di Security Testing dell'Università di Trento: esegui sul tuo progetto tutti gli strumenti del corso e ottieni un report in stile esame, con teoria, figure, grafi e tabelle di taint.
- **Audit di una web app Java.** Unisci i finding statici con quello che ZAP e Jazzer confermano a runtime, così sai quali avvisi sono reali.
- **Copertura come criterio di stop.** Usa la copertura di JaCoCo per decidere quando fuzzing o test sono andati abbastanza a fondo.
- **Verifica dei test.** I punteggi di mutazione di PIT mostrano dove la suite di test passa senza controllare davvero nulla.

## Output

- **Report** in HTML o PDF, con i finding raggruppati per analisi, riepiloghi per gravità, grafi dei flussi di taint e figure di copertura.
- **Export CSV** di finding e risultati di mutazione, per fogli di calcolo o altre elaborazioni.

## Per iniziare

Servono [Node.js](https://nodejs.org/), [Rust](https://www.rust-lang.org/tools/install) e i [prerequisiti di Tauri](https://tauri.app/start/prerequisites/) per il tuo sistema operativo. Per analizzare un progetto servono anche un JDK e Maven. Ogni strumento va installato a parte; la pagina Tools mostra quali l'app riesce a trovare. Strix richiede Docker.

```bash
git clone https://github.com/Marco-Pagnanini/ScanEverything.git
cd ScanEverything
npm install
npm run tauri dev
```

In `samples/vulnapp` trovi una piccola app Maven vulnerabile su cui provarlo.

## Release

Nessuna release è ancora pubblicata. Questo è il piano; versioni e contenuti possono cambiare.

| Versione | Stato | Novità |
| --- | --- | --- |
| **v0.1.0** | In sviluppo | Pipeline con build Maven e avvio dell'app; SpotBugs + FindSecBugs, Dependency-Check, ZAP, JaCoCo, Jazzer e Strix; report HTML/PDF |
| **v0.2.0** | Pianificata | Flussi di taint CodeQL con grafi, Semgrep, mutation testing con PIT, export CSV |
| **v0.3.0** | Pianificata | Template di report in stile esame con sezioni di teoria e figure |
| **v1.0.0** | Pianificata | Installer per macOS, Windows e Linux |
