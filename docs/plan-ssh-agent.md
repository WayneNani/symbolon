# Umsetzungsplan SSH-Schlüssel und SSH-Agent

Stand: Entwurf 1 (2026-11-23). Gehört zu den Arbeitspaketen **2.11** (Kern und CLI) und **2.12** (Desktop) in
`docs/umsetzungsplan.md`. Die verbindlichen Regeln kommen in die Spezifikation (`spec/09-ssh-agent.md`, entsteht mit
AP 2.11); bei Widersprüchen gilt die Spezifikation.

## Ziel

SSH-Schlüssel liegen im Tresor wie jeder andere Eintrag: Ende-zu-Ende verschlüsselt, synchronisiert, teilbar. Ein
SSH-Agent stellt sie für `ssh`, `scp`, `rsync`, Git und alles andere bereit, was `SSH_AUTH_SOCK` spricht. Die
Bedienung entspricht der von KeePassXC: Schlüssel im Eintrag ablegen, „in den Agenten laden“ anhaken, beim Entsperren
sind die Schlüssel da, beim Sperren weg, auf Wunsch mit Bestätigung pro Nutzung. Dazu kommt Commit-Signatur für Git
mit demselben Schlüssel.

## Warum in Phase 2 und nicht in Phase 4

- Gate G2 heißt: „Du nutzt Symbolon täglich auf allen Rechnern.“ Wer heute KeePassXC mit SSH-Agent nutzt, kann ohne
  Agent nicht umsteigen.
- Der Eintragstyp `ssh-key` existiert bereits (spec/04). Es fehlt nur der Weg zum Agenten.
- Die Desktop-App (2.2) bringt Entsperren, Sperren und Bestätigungsdialoge ohnehin mit. Der Agent hängt sich daran.
- Was in Phase 4 bleibt: SSH-Zertifikate über den Broker (4.1) und Auto-Type (4.3). Beides hat mit lokalen Schlüsseln
  nichts zu tun.

## Entscheidungen

| # | Frage | Entscheidung | Grund |
|---|---|---|---|
| S1 | Eigener Agent oder Schlüssel in den System-Agenten laden (wie KeePassXC)? | **Eigener Agent.** Schlüssel verlassen den Symbolon-Prozess nie, nur Signaturen. Kein Laden in `ssh-agent`, Pageant oder den Windows-Dienst | Im System-Agenten kann jeder Prozess des Nutzers ohne Rückfrage signieren, und die Schlüssel liegen in fremdem Speicher. Mit eigenem Agenten bleiben Sperren, Bestätigung und Protokoll in unserer Hand |
| S2 | Welche Teile des Agent-Protokolls? | Nur lesend: `REQUEST_IDENTITIES`, `SIGN_REQUEST` (Flags `rsa-sha2-256/512`), `EXTENSION` mit `session-bind@openssh.com` und `query`. Alles andere (`ADD_IDENTITY`, `REMOVE_*`, `LOCK`, Smartcard) beantwortet der Agent mit `FAILURE` | Kleinste Fläche. Schlüssel kommen nur aus dem Tresor, nie über den Socket |
| S3 | Eigene Protokoll-Implementierung oder `x/crypto/ssh/agent`? | **Eigener, kleiner Server** im neuen strengen Paket `core/sshagent` (Rahmen, Parser, Zustandsautomat). `golang.org/x/crypto/ssh` nur für Schlüssel-Parsing und Signaturformat, gekapselt in `core/crypto` | `x/crypto/ssh/agent` bringt einen schreibenden Agenten mit, den wir nicht wollen. Der Parser ist so klein, dass er vollständig getestet, gefuzzt und mutationsgeprüft werden kann. `x/crypto` ist schon Abhängigkeit |
| S4 | Schlüsseltypen | Erzeugen: **Ed25519** (Standard), ECDSA P-256, RSA 4096. Importieren: zusätzlich ECDSA P-384/P-521 und RSA ab 2048 Bit (mit Hinweis unter 3072). Kein DSA. FIDO-Schlüssel (`*-sk`): nicht in 2.11 (OI) | Ed25519 ist Stand der Technik; RSA nur für Altsysteme |
| S5 | Formate | Import: OpenSSH-Format (auch passphrasegeschützt mit bcrypt-KDF), PEM (PKCS#1, PKCS#8, SEC1). PuTTY-PPK mit dem KDBX-Import (3.7). Export: OpenSSH-Format, öffentlicher Schlüssel als `authorized_keys`-Zeile | Deckt praktisch alle vorhandenen Schlüssel ab |
| S6 | Passphrase | Der Schlüssel wird so gespeichert, wie er importiert wurde; die Passphrase steht im Feld `passphrase`. Der Agent entschlüsselt beim Laden. Neu erzeugte Schlüssel sind ohne eigene Passphrase gespeichert, der Tresor schützt sie | Export bleibt originalgetreu; doppelte Verschlüsselung bringt im Tresor nichts |
| S7 | Wo stehen die Agent-Einstellungen? | Zwei Ebenen: (a) **im Eintrag** die Mindestregeln des Tresor-Admins (`confirm` erforderlich, Weiterleitung erlaubt, erlaubte Ziele); (b) **lokal pro Gerät** die Wahl „in den Agenten laden“ und die Lebensdauer. Lokale Einstellungen können die Regeln im Eintrag nur verschärfen | Ein geteilter Team-Schlüssel darf nicht auf jedem Gerät automatisch im Agenten landen; wer ihn lädt, entscheidet jedes Gerät selbst |
| S8 | Standardwerte | „In den Agenten laden“: **aus** (pro Schlüssel einschalten). Bestätigung: **pro Nutzung**. Weiterleitung (`ssh -A`): **verboten**. Agent selbst: **aus**, bis ein Schlüssel ihn braucht | Konzept §1: neue Fläche nur auf Wunsch |
| S9 | Bestätigung | Desktop: Dialog mit Schlüsselname, Fingerabdruck, Zielhost (aus `session-bind`), anfragendem Programm (soweit ermittelbar) und Art (Anmeldung oder Git-/Datei-Signatur mit Namespace). Optionen: einmal, 10 Minuten für dieses Programm und diesen Schlüssel, ablehnen; nach 30 s abgelehnt. Optional Touch ID / Windows Hello / Polkit statt Klick. CLI: über ein `SSH_ASKPASS`-Programm wie bei `ssh-agent -c`; ohne Askpass werden Schlüssel mit Bestätigungspflicht nicht angeboten | Gleiche Bedeutung wie bei OpenSSH; kein eigener Terminal-Dialog im Hintergrund |
| S10 | Ziel-Beschränkung und Weiterleitung | Der Agent wertet `session-bind@openssh.com` aus (OpenSSH ≥ 8.9): prüft die Signatur des Host-Schlüssels über die Session-ID und erkennt weitergeleitete Verbindungen. Regel pro Schlüssel: erlaubte Host-Schlüssel bzw. `known_hosts`-Namen; ohne Bindung wird ein beschränkter Schlüssel abgelehnt | Schützt vor Missbrauch über einen kompromittierten Zwischenhost. Grenze: Ein lokaler Angreifer kann die Angaben fälschen; dagegen hilft nur die Bestätigung |
| S11 | Socket | Linux: `$XDG_RUNTIME_DIR/symbolon/ssh-agent.sock`; macOS: `~/Library/Application Support/Symbolon/run/ssh-agent.sock`; Verzeichnis 0700, Socket 0600. Windows (2.12): Named Pipe `\\.\pipe\symbolon-ssh-agent-<SID>` mit DACL nur für den Nutzer. Jede Verbindung prüft die Peer-UID (`SO_PEERCRED`, `getpeereid`, Token-SID) | Nur der eigene Nutzer kommt an den Socket |
| S12 | Sperren | Gesperrt: Liste der Identitäten leer, entschlüsselte Schlüssel verworfen. Sperren beim Sperren der App, nach Leerlauf, beim Ruhezustand, nach der Lebensdauer eines Schlüssels | Wie KeePassXC „beim Sperren entfernen“ |
| S13 | Protokoll | Jede Signatur wird **lokal** protokolliert (Zeit, Schlüssel, Programm, Ziel, Art), nicht beim Server | Nachvollziehbarkeit ohne neue Metadaten beim Server |
| S14 | Git | `symbolon ssh git-setup <eintrag>` setzt `gpg.format=ssh`, `user.signingKey` und schreibt `allowed_signers`. Signiert wird über den Agenten (`ssh-keygen -Y sign`); der Dialog zeigt den Namespace `git` | Git-Signatur ohne eigenes Protokoll |
| S15 | Maschinen | Kein Agent für Maschinen-Sitzungen. Server und CI bekommen SSH-Zugang über Zertifikate aus dem Broker (4.1) | Langlebige Schlüssel auf Maschinen sind genau das, was der Broker vermeiden soll |

## Bedrohungsmodell (Ergänzung zu Konzept §2)

| Angreifer | Kann | Darf trotzdem nicht |
|---|---|---|
| Böswilliger Server | Einträge zurückhalten, alte Versionen ausliefern | private Schlüssel lesen (E2E); Agent-Regeln im Eintrag fälschen (Signatur des Autors, Rollback-Schutz aus spec/04) |
| Anderer lokaler Nutzer | Socket-Pfad sehen | sich verbinden (Rechte 0600/0700, Peer-UID) |
| Schadprogramm unter dem eigenen Nutzer | sich mit dem Socket verbinden, Angaben im `session-bind` fälschen | ohne Bestätigung signieren (bei Bestätigungspflicht); Schlüssel auslesen (nur Signaturen verlassen den Prozess). Grenze: unter X11 kann es Dialoge fernsteuern, unter Wayland/macOS/Windows nicht ohne Weiteres; dokumentieren |
| Kompromittierter Zwischenhost bei `ssh -A` | weitergeleitete Anfragen stellen | signieren, solange Weiterleitung für den Schlüssel verboten ist (Standard) |
| Böswilliger Client am Socket | beliebige Bytes senden | den Agenten zum Absturz bringen, Speicher erschöpfen oder Schlüssel hinzufügen (Größenlimit 256 KiB pro Nachricht, nur lesende Nachrichten, Fuzzing) |

Grenze, die offen bleibt: Go kann Schlüsselmaterial im Speicher nicht zuverlässig überschreiben. Entschlüsselte
Schlüssel leben nur, solange der Agent entsperrt ist; `mlock` wo verfügbar, Absturzabbilder aus (`RLIMIT_CORE=0`).

## Arbeitspakete

### AP 2.11 SSH-Schlüssel und Agent in Kern und CLI (L, hängt ab von 1.3)

1. **Spezifikation** `spec/09-ssh-agent.md`: Protokoll-Teilmenge, Nachrichtenlimits, Zustandsautomat, Regeln SA-1…
   (Bestätigung, Sperren, Ziel-Beschränkung, Weiterleitung, Peer-Prüfung), Felder der Agent-Regeln im Eintrag
   (Ergänzung in spec/04, `ssh-key`), lokale Einstellungen (spec/07). Regeln in spec/06, Angriffsfälle in
   `spec/harness.md`.
2. **`core/crypto`**: Parsen, Erzeugen, Exportieren und Signieren von SSH-Schlüsseln (Kapsel um `x/crypto/ssh`),
   Fingerabdruck SHA256, Prüfung der `session-bind`-Signatur, SSHSIG-Erkennung. Testvektoren in `spec/test-vectors`,
   Abgleich mit `ssh-keygen`.
3. **`core/sshagent`** (strenges Paket): Rahmen und Parser, Antworten, Regelprüfung pro Anfrage, Schnittstelle für die
   Bestätigung (`Confirmer`) und die Schlüsselquelle (`Keyring`), Sperrzustand, lokales Protokoll. Fuzzing des Parsers,
   rapid-Modelltest des Zustandsautomaten.
4. **`core/items`**: Agent-Regeln im Eintrag (`ssh-key`), Validierung, Limits.
5. **CLI**:
   - `symbolon ssh-key generate|import|export|public|list`
   - `symbolon ssh-agent [--timeout] [--socket]` im Vordergrund oder als systemd-User-Dienst (Unit in `docs/cli.md`),
     Bestätigung über `SSH_ASKPASS`
   - `symbolon ssh git-setup <eintrag>`
6. **Tests**:
   - Interop mit echtem OpenSSH: `ssh-add -L`, `ssh-keygen -Y sign/verify`, Anmeldung an einem unprivilegierten
     `sshd` auf 127.0.0.1 mit eigenem Host-Schlüssel, `ssh -A` gegen eine Weiterleitungs-Sperre, `session-bind` mit
     OpenSSH ≥ 8.9
   - Git: `git commit -S` und `git verify-commit` mit `gpg.format=ssh`
   - Böswillige Clients: Übergröße, abgeschnittene Rahmen, unbekannte Typen, `ADD_IDENTITY`, langsame Clients,
     viele gleichzeitige Verbindungen
   - Peer-Prüfung: Verbindung eines anderen Nutzers wird abgewiesen (Test im Container mit zweitem Nutzer)
   - Gates wie für alle strengen Pakete: 100 % Anweisungen und Bedingungen, `singlecond`, gomutant ≥ 95 %; CLI ≥ 95 %
     Bedingungen
7. **Doku**: `docs/cli.md` (Einrichtung `SSH_AUTH_SOCK` bzw. `IdentityAgent` pro Host in `~/.ssh/config`),
   Konzept-Tabelle §1.

### AP 2.12 SSH-Agent in der Desktop-App (M, hängt ab von 2.2, 2.11)

1. Agent läuft im Prozess der Desktop-App; die CLI erkennt eine laufende App und startet keinen zweiten Agenten.
2. Bestätigungsdialog (UI-Baustein in `ui/`, axe-Tests), optional mit Touch ID, Windows Hello, Polkit.
3. Eintragsansicht: Fingerabdruck, öffentlichen Schlüssel kopieren, „in den Agenten laden“, Lebensdauer; Ansicht des
   lokalen Signatur-Protokolls; Einstellungen (Agent an/aus, Socket-Pfad, Hinweis für `~/.ssh/config`).
4. Windows: Named Pipe mit DACL, Hinweis zum Abschalten des Windows-Dienstes `ssh-agent`, Test auf dem
   Windows-Runner.
5. Autostart mit der App; Sperren bei Bildschirmsperre und Ruhezustand.

### Später

- FIDO-Schlüssel (`ed25519-sk`, `ecdsa-sk`) im Agenten (offener Punkt)
- KeeAgent-Einstellungen beim KDBX-Import übernehmen (3.7)
- Optionaler Kompatibilitätsmodus „in den System-Agenten laden“ nur, wenn ein echter Bedarf auftaucht (S1)
- SSH-Zertifikate kurzlebig über den Broker (4.1)

## Reihenfolge und Parallelität

- 2.11 hängt nur am fertigen Kern (1.3) und kann sofort parallel zu 2.6, 2.8 und 2.9 laufen.
- 2.12 folgt direkt auf 2.2 und läuft parallel zu 2.3 und 2.4.
- Gate G2 bekommt den Zusatz: SSH-Agent ersetzt den Agenten von KeePassXC; Interop-Tests mit OpenSSH und Git grün.
