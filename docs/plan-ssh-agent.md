# Umsetzungsplan SSH-Schlüssel und SSH-Agent

Stand: Entwurf 2 (2026-11-23), Befunde des Reviews eingearbeitet (siehe unten). Gehört zu den Arbeitspaketen
**2.11a–c** (Kern und CLI) und **2.12** (Desktop) in `docs/umsetzungsplan.md`. Die verbindlichen Regeln kommen in die
Spezifikation (`spec/09-ssh-agent.md`, entsteht mit AP 2.11a); bei Widersprüchen gilt die Spezifikation.

## Ziel

SSH-Schlüssel liegen im Tresor wie jeder andere Eintrag: Ende-zu-Ende verschlüsselt, synchronisiert, teilbar. Ein
SSH-Agent stellt sie für `ssh`, `scp`, `rsync`, Git und alles andere bereit, was `SSH_AUTH_SOCK` spricht. Die
Bedienung entspricht der von KeePassXC: Schlüssel im Eintrag ablegen, „in den Agenten laden“ anhaken, beim Entsperren
sind die Schlüssel da, beim Sperren weg, auf Wunsch mit Bestätigung pro Nutzung. Dazu kommt Commit-Signatur für Git
mit demselben Schlüssel.

## Warum in Phase 2 und nicht in Phase 4

- Gate G2 heißt: „Du nutzt Symbolon täglich auf allen Rechnern.“ Wer heute KeePassXC mit SSH-Agent nutzt, kann ohne
  Agent nicht umsteigen.
- Der Eintragstyp `ssh-key` existiert bereits (spec/04). Es fehlt der Weg zum Agenten.
- Die Desktop-App (2.2) bringt Entsperren, Sperren und Bestätigungsdialoge ohnehin mit. Der Agent hängt sich daran.
- In Phase 4 bleiben SSH-Zertifikate über den Broker (4.1) und Auto-Type (4.3).

## Entscheidungen

| # | Frage | Entscheidung | Grund |
|---|---|---|---|
| S1 | Eigener Agent oder Schlüssel in den System-Agenten laden (wie KeePassXC)? | **Eigener Agent.** Schlüssel verlassen den Symbolon-Prozess nie, nur Signaturen. Kein Laden in `ssh-agent`, Pageant oder den Windows-Dienst | Im System-Agenten kann jeder Prozess des Nutzers ohne Rückfrage signieren, und die Schlüssel liegen in fremdem Speicher |
| S2 | Welche Teile des Agent-Protokolls? | Nur lesend: `REQUEST_IDENTITIES`, `SIGN_REQUEST`, `EXTENSION` mit `session-bind@openssh.com` und `query`. Alles andere (`ADD_IDENTITY`, `REMOVE_*`, `LOCK`, Smartcard) → `SSH_AGENT_FAILURE`; unbekannte Extensions → `SSH_AGENT_EXTENSION_FAILURE` (28) | Kleinste Fläche. Schlüssel kommen nur aus dem Tresor |
| S3 | Eigene Protokoll-Implementierung oder `x/crypto/ssh/agent`? | **Eigener, kleiner Server** im strengen Paket `core/sshagent` (Rahmen, Parser, Zustandsautomat, Regeln), ohne Betriebssystem-Code. `golang.org/x/crypto/ssh` nur in `core/crypto`. depguard: `x/crypto/ssh`, `crypto/rsa`, `crypto/ecdsa` nur in `core/crypto`, `x/crypto/ssh/agent` überall verboten | Vollständig testbar, fuzzbar, mutationsgeprüft |
| S4 | Schlüsseltypen | Erzeugen: **Ed25519** (Standard), ECDSA P-256, RSA 4096. Importieren: zusätzlich ECDSA P-384/P-521, RSA 2048–8192 Bit (Hinweis unter 3072). Kein DSA. FIDO (`*-sk`): später | Ed25519 ist Stand der Technik |
| S5 | Formate | Import: OpenSSH-Format (auch mit bcrypt-KDF), PEM (PKCS#1, PKCS#8, SEC1), Schlüsseldatei als Anhang. PuTTY-PPK mit dem KDBX-Import (3.7). Export: OpenSSH-Format, `authorized_keys`-Zeile, `.pub`-Datei | Deckt vorhandene Schlüssel ab |
| S6 | Passphrase und feindliche Schlüsseldaten | Gespeichert wie importiert, Passphrase im Feld `passphrase`. **Grenzen:** bcrypt-KDF höchstens 1024 Runden (OpenSSH-Standard 16), RSA höchstens 8192 Bit, Schlüsseldaten höchstens 16 KiB. Der **öffentliche Schlüssel wird immer aus dem privaten abgeleitet**; das Feld `ssh-public-key` muss dazu passen, sonst wird der Eintrag nicht geladen | Ein böswilliger Schreiber im Tresor darf den Agenten weder aufhängen noch eine andere Identität vortäuschen (Review C3) |
| S7 | Wo stehen die Agent-Regeln? | **Strenge lokale Standards, der Eintrag kann nur verschärfen.** Im Eintrag optional: Bestätigung erzwingen, erlaubte Ziel-Host-Schlüssel bzw. CAs, erlaubte SSHSIG-Namespaces. Lockern (Weiterleitung, mehr Ziele, keine Bestätigung, SHA-1) geht nur **lokal pro Gerät**. Das Laden in den Agenten entscheidet jedes Gerät selbst | Jeder Schreiber kann Einträge signieren, und der Server kann eine neuere, strengere Revision zurückhalten. Regeln im Eintrag sind daher keine Schranke gegen Tresor-Mitglieder: Wer den Eintrag lesen kann, hat den Schlüssel (Review C2) |
| S8 | Standardwerte | „In den Agenten laden“: **aus**. Bestätigung: **pro Nutzung**, bevorzugt mit Touch ID, Windows Hello oder Polkit. Weiterleitung: **verboten**. SSHSIG-Namespaces: **keine** (`git` nach `ssh git-setup`). Agent: **aus**, bis ein Schlüssel ihn braucht | Neue Fläche nur auf Wunsch |
| S9 | Bestätigung | Dialog mit Schlüsselname, Fingerabdruck, Art und Ziel **aus der eigenen Auswertung der Signaturdaten (S16)**, anfragendem Programm (pidfd bzw. Audit-Token, best effort). Optionen: einmal, 10 Minuten, ablehnen; nach 30 s abgelehnt. Der Cache gilt pro **Schlüssel, Art bzw. Namespace, Benutzer und Ziel-Host-Schlüssel**, nie pro Programm, nie für weitergeleitete Anfragen und nie für ungebundene Anmeldungen (Ziel unbekannt). Immer nur ein Dialog, Warteschlange begrenzt. CLI: `SSH_ASKPASS` wie `ssh-agent -c`; ohne Askpass keine Schlüssel mit Bestätigungspflicht | Programm-Pfade wie `/usr/bin/ssh` kann jedes Schadprogramm starten, PIDs werden wiederverwendet (Review I3) |
| S10 | Ziel-Beschränkung und Weiterleitung | Zustandsautomat wie OpenSSH (`ssh-add -h`): `session-bind` mit geprüfter Host-Signatur, Grenze für Bindungen pro Verbindung, nach einer Weiterleitungs-Bindung keine einfache Bindung mehr, Regeln von-nach pro Hop. Regeln über **Host-Schlüssel und CAs**, nicht über `known_hosts`-Namen. Ohne Bindung (OpenSSH < 8.9, PuTTY, JGit, Go-Werkzeuge) werden beschränkte Schlüssel abgelehnt und unbeschränkte nur mit Bestätigung signiert. `REQUEST_IDENTITIES` liefert nach einer Bindung nur die für dieses Ziel erlaubten Schlüssel | Schützt vor Missbrauch über einen kompromittierten Zwischenhost; vermeidet „Too many authentication failures“ |
| S11 | Transport | Betriebssystem-Code außerhalb von `core/` (`internal/agentsock` o. ä.). **Linux:** `$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock`, ohne `XDG_RUNTIME_DIR` Abbruch mit Hinweis; umask vor `bind`, verwaiste Sockets per `Lstat` und Lebendprobe; Flatpak-Pfad `$XDG_RUNTIME_DIR/app/<id>/`. **macOS:** kurzer Pfad ohne Leerzeichen (`~/.symbolon/s/agent.sock`, Längengrenze 104 Byte). Verzeichnis 0700, Socket 0600. Peer-Prüfung `SO_PEERCRED`/`getpeereid` (Abhängigkeit `x/sys/unix` wird direkt). **Windows (2.12):** Named Pipe mit `FILE_FLAG_FIRST_PIPE_INSTANCE`, DACL nur für den Nutzer, Besitzerprüfung; optional `\\.\pipe\openssh-ssh-agent`, wenn der Windows-Dienst aus ist | Nur der eigene Nutzer kommt an den Socket; niemand kann den Namen vorher besetzen |
| S12 | Sperren | Gesperrt: entschlüsselte Schlüssel verworfen. Option „bei Bedarf entsperren“: öffentliche Schlüssel bleiben gelistet, eine Signaturanfrage löst den Entsperr-Dialog aus (sonst bricht `ssh` nach dem Leerlauf-Sperren stumm ab). Sperren bei App-Sperre, Leerlauf, Ruhezustand, Ende der Lebensdauer, **Verlust des Zugriffs** (Entzug, Rotation) | Wie KeePassXC „beim Sperren entfernen“, plus Entzug |
| S13 | Protokoll | Jede Signatur wird **lokal** protokolliert (Zeit, Schlüssel, Art, Ziel, Programm), verschlüsselt wie der übrige Client-Zustand (CS-2), Aufbewahrung 90 Tage, nicht beim Server | Nachvollziehbarkeit ohne neue Metadaten beim Server |
| S14 | Git | `symbolon ssh git-setup <eintrag> [--global|--repo]` zeigt die Änderungen, überschreibt bestehende Einstellungen nur nach Rückfrage, setzt `gpg.format=ssh`, `user.signingKey` (Pfad zur geschriebenen `.pub`), schreibt `allowed_signers` mit `namespaces="git"` und E-Mail, erlaubt dem Schlüssel den Namespace `git` | Git-Signatur ohne eigenes Protokoll |
| S15 | Maschinen | Kein Agent für Maschinen-Sitzungen; Server und CI bekommen SSH-Zugang über Zertifikate aus dem Broker (4.1) | Keine langlebigen Schlüssel auf Maschinen |
| S16 | Was wird signiert? | Der Agent **wertet die Signaturdaten streng aus**: (a) Anmeldung (`SSH_MSG_USERAUTH_REQUEST`, Methode `publickey` oder `publickey-hostbound-v00@openssh.com`): Session-ID gleich der letzten Bindung dieser Verbindung, bei `hostbound` Host-Schlüssel gleich der Bindung, Schlüssel-Blob gleich dem signierenden Schlüssel; (b) SSHSIG: Präambel, Namespace aus der Liste des Schlüssels, nie SHA-1; (c) alles andere wird abgelehnt | Ohne Auswertung wäre `session-bind` wirkungslos, und Dateisignaturen könnten als Anmeldung durchgehen oder umgekehrt (Review C1) |
| S17 | RSA mit SHA-1 | Anfrage ohne `rsa-sha2-*`-Flag: abgelehnt, außer der Schlüssel hat lokal „Altsysteme“ eingeschaltet. Unbekannte Flag-Bits: abgelehnt | SHA-1-Signaturen sind gebrochen |
| S18 | Kommentar der Identitäten | Jeder lokale Prozess kann die Liste ohne Bestätigung abfragen. Kommentar ist daher der Kommentar des Schlüssels oder der Fingerabdruck, nie der Titel des Eintrags | Titel wie „prod root“ verraten zu viel |
| S19 | Geteilte Schlüssel und Entzug | Sieht das Gerät einen Entzug oder verliert es den Zugriff, verwirft der Agent die Schlüssel sofort. Bis das Gerät den Entzug sieht (der Server kann ihn zurückhalten), funktionieren geladene Schlüssel weiter: dokumentiert. Die Liste „diese Secrets rotieren“ (Konzept 7.4) nennt SSH-Schlüssel mit Fingerabdruck und Hinweis auf `authorized_keys`. Export und Anzeigen des privaten Schlüssels nur nach erneuter Bestätigung | Ein Entzug macht kopierte Schlüssel nicht ungültig; nur Rotation hilft |
| S20 | Prozess-Härtung | `PR_SET_DUMPABLE(0)` (verhindert ptrace und Core-Dumps), `RLIMIT_CORE=0`. Unverschlüsselte Schlüssel werden pro Signatur aus dem Eintrag geparst und verworfen; nur bcrypt-geschützte Schlüssel bleiben entschlüsselt im Speicher, solange entsperrt | Go kann Speicher nicht zuverlässig überschreiben; kurze Lebensdauer ist das Beste, was geht |

## Bedrohungsmodell (Ergänzung zu Konzept §2)

| Angreifer | Kann | Darf trotzdem nicht |
|---|---|---|
| Böswilliger Server | Einträge und Entzüge zurückhalten, alte Revisionen ausliefern | private Schlüssel lesen (E2E); Regeln lockern (lokale Standards sind streng, S7) |
| Böswilliges Tresor-Mitglied mit Schreibrecht | Schlüssel, Regeln und Schlüsseldaten im Eintrag ändern | den Agenten aufhängen oder eine fremde Identität vortäuschen (S6); Regeln über die lokalen Standards hinaus lockern (S7). Den Schlüssel selbst hat es ohnehin |
| Anderer lokaler Nutzer | Socket-Pfad sehen | sich verbinden (Rechte 0600/0700, Peer-UID) |
| Schadprogramm unter dem eigenen Nutzer | sich verbinden, die Identitätsliste lesen, `session-bind` fälschen, `SSH_ASKPASS` oder die systemd-Unit der CLI ändern | ohne Bestätigung signieren, wenn die Desktop-App bestätigt (bei der CLI schützt Askpass nicht dagegen: dokumentiert); Schlüssel auslesen (nur Signaturen verlassen den Prozess, ptrace gesperrt). Grenze: Unter X11 kann es Dialoge fernsteuern |
| Kompromittierter Zwischenhost bei `ssh -A` | weitergeleitete Anfragen stellen | signieren, solange Weiterleitung für den Schlüssel verboten ist (Standard); den Bestätigungs-Cache nutzen |
| Böswilliger Client am Socket | beliebige Bytes senden, viele Verbindungen öffnen | Absturz, Speichererschöpfung, Schlüssel hinzufügen (256 KiB pro Nachricht, Verbindungs- und Warteschlangen-Grenze, Lese- und Leerlauf-Fristen, nur lesende Nachrichten, Fuzzing) |

## Arbeitspakete

Abhängigkeiten: Kern und Sync (1.3), CLI mit lokalem Zustand (1.4), Eintragstypen (1.5).

### AP 2.11a Schlüssel im Tresor (M)

1. **Spezifikation** `spec/09-ssh-agent.md` (Regeln SA-…), Ergänzung `ssh-key` in spec/04 (Regel-Schlüssel im Eintrag,
   Limits, `min_version`, Verhalten älterer Clients nach IT-13), lokale Einstellungen in spec/07, Regeln in spec/06,
   Angriffsfälle in `spec/harness.md`.
2. **`core/crypto`**: Parsen, Erzeugen, Exportieren, Signieren (Kapsel um `x/crypto/ssh`), Fingerabdruck SHA256,
   Grenzen aus S6, Prüfung der `session-bind`-Signatur, Auswertung der Signaturdaten (S16). Testvektoren, Abgleich mit
   `ssh-keygen`.
3. **`core/items`**: Regel-Schlüssel im `ssh-key`, Validierung, Abgleich öffentlicher/privater Schlüssel.
4. **CLI**: `symbolon ssh-key generate|import|export|public|list` (Export nur nach Bestätigung).
5. depguard-Regeln aus S3.

### AP 2.11b Agent in Kern und CLI (M, nach 2.11a)

1. **`core/sshagent`** (strenges Paket, ohne OS-Code): Rahmen, Parser, Antworten, Zustandsautomat (Bindungen, Sperre,
   Lebensdauer), Regelprüfung pro Anfrage, Schnittstellen `Confirmer`, `Keyring`, `Clock`, lokales Protokoll.
   Verbindungs- und Warteschlangen-Grenzen, Fristen über die Uhr. Fuzzing, rapid-Modelltest.
2. **Transport** (`internal/agentsock`, Linux und macOS): Socket-Verwaltung und Peer-Prüfung nach S11; Tests mit echtem
   Socket, eigene Abdeckungsgrenze (Bedingungen ≥ 90 %, mutonce).
3. **CLI** `symbolon ssh-agent [--timeout] [--socket]`: Vordergrund oder systemd-User-Dienst; Lebenszyklus: Entsperren
   beim Start mit dem Geräte-KEK, Sync in festen Abständen und bei Signaturanfragen nach Ablauf, Sperren nach
   `--timeout` und beim Beenden; Bestätigung über `SSH_ASKPASS`; Härtung nach S20.
4. **Interop-Tests** (eigener CI-Job mit OpenSSH ≥ 8.9): `ssh-add -L`, `ssh-keygen -Y sign/verify`, Anmeldung an einem
   unprivilegierten `sshd` auf 127.0.0.1, böswillige Clients (Übergröße, abgeschnittene Rahmen, unbekannte Typen,
   `ADD_IDENTITY`, langsame und viele Clients), Peer-Prüfung mit zweitem Nutzer im Container.

### AP 2.11c Ziel-Beschränkung und Git (S, nach 2.11b)

1. `session-bind`-Zustandsautomat, Regeln pro Hop, Filtern der Identitätsliste, Verhalten ohne Bindung.
2. `ssh -A` über zwei `sshd`-Instanzen gegen die Weiterleitungs-Sperre im Interop-Job.
3. `symbolon ssh git-setup` (S14); `git commit -S` und `git verify-commit` mit `gpg.format=ssh` im Interop-Job.
4. Harness: zurückgehaltene Verschärfung der Regeln, zurückgehaltener Entzug, feindlicher Schlüssel eines Schreibers.
5. Doku `docs/cli.md`: `IdentityAgent` pro Host statt globalem `SSH_AUTH_SOCK` (FIDO- und Hardware-Schlüssel im
   System-Agenten bleiben nutzbar), gnome-keyring/gcr, macOS `launchctl setenv` für GUI-Programme, `.pub` mit
   `IdentitiesOnly`, Git für Windows (`core.sshCommand`, `gpg.ssh.program`).

Für alle drei: strenge Pakete 100 % Anweisungen und Bedingungen, MC/DC (damals `singlecond`), mutonce ≥ 95 %; CLI ≥ 95 %
Bedingungen; keine `sleep` in Tests (injizierbare Uhr).

### AP 2.12 SSH-Agent in der Desktop-App (M, hängt ab von 2.2, 2.11b)

**Umgesetzt (Linux):** spec/09 §7 (SA-23…SA-25), `core/sshagent` (Suspend und Unlocker für „bei Bedarf entsperren“,
`QueryRequest`/`IsSymbolon`), `internal/sshlocal` (Dateien und Schlüssel einer Einstellung, mit der CLI geteilt),
`internal/agentsock` (Annahme-Schleife `Serve`, `Probe`), `internal/vaultapp/sshagent.go` und acht Bindings,
Bestätigungsdialog, Schlüssel-Abschnitt der Eintragsansicht und Ansicht „SSH-Agent“ in `ui/`; die CLI startet neben
der App keinen zweiten Agenten. Entscheidungen über den Plan hinaus: Die App ist ein eigenes Gerät mit eigenen
Einstellungen; in der App wird immer bestätigt (kein „ohne Bestätigung“); Dialog ohne Polkit (Grenze X11, OI-122);
„einmal laden“ gilt bis zum Sperren; die Lebensdauer zählt ab dem ersten Laden je Entsperren; öffentliche Schlüssel
für „bei Bedarf entsperren“ nur im Speicher (nach einem Neustart erscheint der Agent mit dem ersten Entsperren);
der ganze App-Prozess ist nicht dumpbar. Offen: Windows (OI-120), macOS (OI-121), Namensräume und Ziele in der App
(OI-123), End-to-End-Test mit Server im Container (OI-124).

1. Agent im Prozess der App. Läuft die App, startet die CLI keinen zweiten Agenten: Die CLI prüft, ob der Socket
   antwortet (`query`-Extension mit Symbolon-Kennung), ohne eigenen IPC-Kanal.
2. Bestätigungsdialog (UI-Baustein in `ui/`, axe-Tests), Standard mit Touch ID, Windows Hello oder Polkit.
3. Eintragsansicht: Fingerabdruck, öffentlichen Schlüssel kopieren, „in den Agenten laden“, „einmal laden“,
   Lebensdauer, „bei Bedarf entsperren“; lokales Signatur-Protokoll; Einstellungen. Socket bleibt offen, solange die
   App läuft.
4. Windows: Named Pipe nach S11, Hinweis zum Windows-Dienst `ssh-agent`, Test auf dem Windows-Runner. macOS-Build und
   -Test auf dem macOS-Runner.
5. Sperren bei Bildschirmsperre und Ruhezustand (über die Plattform-APIs der App).

### Später

- FIDO-Schlüssel (`ed25519-sk`, `ecdsa-sk`) im Agenten
- Schlüssel und Zertifikat als eine Identität (mit dem Broker, 4.1)
- ~~KeeAgent-Einstellungen beim KDBX-Import übernehmen (3.7)~~ umgesetzt (spec/11 IE-14): Bestätigung wird Regel im
  Eintrag, Laden und Lebensdauer werden Hinweise, Zielbeschränkungen offen (OI-105)
- Optionaler Modus „in den System-Agenten laden“ nur bei echtem Bedarf (S1)

## Reihenfolge und Parallelität

- 2.11a → 2.11b → 2.11c nacheinander; der ganze Strang läuft parallel zu 2.6, 2.8 und 2.9.
- 2.12 folgt auf 2.2 und läuft parallel zu 2.3 und 2.4.
- Gate G2 bekommt den Zusatz: SSH-Agent ersetzt den von KeePassXC; Interop-Tests mit OpenSSH und Git grün.

## Review (Entwurf 1 → 2)

Externes Review durch einen unabhängigen Agenten, 2026-11-23. Übernommen:
- **Kritisch:** Auswertung der Signaturdaten (S16), Umkehr der Regel-Ebenen (S7), Grenzen für feindliche Schlüsseldaten (S6).
- **Wichtig:** Entzug (S19), Zustandsautomat und Clients ohne Bindung (S10), Bestätigungs-Cache (S9), SHA-1 (S17),
  Transport und Plattformen (S11), Testbarkeit (OS-Code getrennt, Uhr, eigener Interop-Job), Aufteilung in 2.11a–c,
  Abhängigkeiten 1.4 und 1.5, depguard.
- **Klein:** Schlüsseldateien als Anhang, „einmal laden“, „bei Bedarf entsperren“, Kommentare (S18),
  Koexistenz mit anderen Agenten, verschlüsseltes Protokoll (S13), Speicher (S20), `git-setup`, Duplikate.
