# Symbolon: Passwortmanager und Secret Store

Stand 2026-11-22, dritte Fassung: abgeglichen mit dem Review von Entwurf 0 der Spezifikation. Der Name ist Symbolon (entschieden 2026-11-22), CLI `symbolon`, Kurzform `sym`.

> **Normativ ist [`spec/`](../spec/README.md).** Die Spezifikation (Entwurf 1) legt Formate, Labels und Prüfregeln
> fest. Bei Widersprüchen gilt `spec/`. Dieses Konzept erklärt Ziele und Gründe. Die Entscheidungen des Reviews stehen
> in [spec/review-draft0.md](../spec/review-draft0.md) und in [entscheidungen.md](entscheidungen.md).

## 0. Kurzfassung

- **Ziel:** ein System für Menschen (Passwörter, Passkeys, TOTP, Notizen, Teilen) und für Maschinen (Secrets für Dienste,
  CI und Homelab). Es soll ohne Passwort auskommen und Ende-zu-Ende verschlüsselt sein.
- **Grundannahme:** Der Server ist bösartig. Alles, was ein kompromittierter Server tun kann (Daten tauschen,
  Schlüssel unterschieben, alte Stände zeigen, Parameter verschlechtern), muss der Client erkennen. Ein Vertrauen nach
  dem Muster „der Server verschlüsselt doch“ gibt es nicht.
- **Anmeldung:** nur mit Passkeys. Die WebAuthn-**PRF**-Erweiterung liefert pro Passkey ein Geheimnis, aus dem ein
  eigenes Schlüsselbündel entsteht. Jedes Gerät, jeder PRF-Passkey und jeder Recovery-Code ist eine **Autorität** im
  Konto-Log und bekommt den Kontoschlüssel per Signcryption. Es gibt kein Masterpasswort und deshalb auch keinen
  Passwort-KDF, den man angreifen könnte.
- **Teilen:** über Identitätsschlüssel (hybrid X25519 + ML-KEM, HPKE), jedes Chiffrat vom Absender signiert
  (Signcryption). Mitglieder eines Tresors sind Personen und Maschinen; **Gruppen** sind Mitgliederlisten, die der
  Client in direkte Freigaben auflöst. Das steht in signierten, verketteten Logs; für kritische Änderungen im Team gibt
  es ab Phase 3 ein Admin-Quorum. Öffentliche Schlüssel werden per Sicherheitsnummer, eigener CA oder Transparenz-Log
  geprüft.
- **Post-Quanten:** Schlüsselaustausch **und Signaturen** ab v1 hybrid (ML-KEM-1024, ML-DSA-87), siehe 4.1.
- **Paper:** Alle Gegenmaßnahmen des ETH-Papers (AE, KS, AD, PKA, SC) sind abgebildet. Was offen bleibt, ist in
  Abschnitt 3 benannt.
- **Zielgruppe und Plattformen (entschieden):** du selbst, Familie und Team auf einer Instanz. Plattformen: macOS,
  Windows, Linux, iOS und Android. **Kein Web-Tresor**, nur Apps und Browser-Erweiterungen.
- **Stack:** Basis ist dein go-rls-template (Abschnitt 12): Connect/Protobuf, sqlc, Postgres mit RLS, React mit
  Vite, die strengen CI-Gates und die Lieferkettenregeln. Umgedreht werden Anmeldung (WebAuthn statt OIDC), die
  Autorität über Inhalte (der Client statt der Datenbank) und die Datenform (undurchsichtige Blobs). Go und Postgres
  für Server, CLI und Kernbibliothek. Desktop-App mit Wails (Go-Kern nativ, Oberfläche in
  TypeScript mit einem sehr kleinen Framework). Die Browser-Erweiterung ist eine dünne Oberfläche ohne eigene
  Schlüssel und spricht per Native Messaging mit der Desktop-App. Mobile Apps mit SwiftUI und Kotlin/Compose binden
  den Go-Kern ein. **Eine Oberflächen-Technik für alles mit Web-Technik: React** (Erweiterung, Desktop-App mit
  Admin-Funktionen). Der Server ist eine reine API und liefert kein HTML aus.
- **Richtig ist deine Einschätzung:** Über die Sicherheit entscheiden das Schlüsselmodell, das Teilen und die
  Wiederherstellung. Die Programmiersprache spielt dafür kaum eine Rolle. Die bekannten Angriffe auf Bitwarden,
  LastPass und Dashlane waren durchweg Designfehler.

## 1. Ziele und Nicht-Ziele

**Ziele**
1. **Zero Knowledge im echten Sinn.** Der Server sieht nur Chiffrat und so wenig Metadaten wie möglich. Auch ein
   aktiver Angreifer auf dem Server kommt nicht an Klartext und kann Einträge nicht unbemerkt verändern.
2. **Ohne Passwort.** Passkeys, Geräteschlüssel in Hardware und Recovery-Codes auf Papier.
3. **Ein Funktionsumfang wie bei aktuellen Passwortmanagern.** Autofill, Passkey-Anbieter, TOTP, Teilen,
   Notfallzugriff, Import und Export (Abschnitt 11).
4. **Secret Store.** Maschinenidentitäten, CLI-Injektion (`run`, `read`, `inject`), Versionen, Audit, Rotation,
   Integration in systemd, Podman, CI und Kubernetes.
5. **Selbst gehostet und klein.** Eine Go-Binärdatei plus Postgres, mit wenigen Abhängigkeiten.
6. **Prüfbar.** Es gibt eine Krypto-Spezifikation mit Testvektoren und einem formalen Modell der Protokolle zum
   Anmelden und Teilen.

**Nicht-Ziele (vorerst)**
- Schutz vor einem vollständig kompromittierten Endgerät. Malware mit Root-Rechten liest entsperrte Daten. Das lässt
  sich nur begrenzen: Hardware-Schlüssel, erneute Bestätigung bei Export und Anzeige, kurze Entsperrzeiten.
- Server-seitige dynamische Secrets im Kern. Sie kommen optional über einen „Broker“ (Abschnitt 8.4), weil sie
  E2E-Verschlüsselung durchbrechen.
- Mandantenfähigkeit im SaaS-Stil. Eine Instanz trägt aber **mehrere Organisationen**: Ein Konto ist persönlich und
  kann zugleich in der Familie und im Team Mitglied sein (7.6).
- Web-Tresor (Entscheidung 2026-11-22). Ohne Web-Tresor gibt es keinen Zugriff von fremden Rechnern; dafür bleibt das
  Handy.

### 1.1 Leitprinzip: kleine Angriffsfläche, viele Funktionen

Beides geht zusammen, wenn Funktionen **beim Client** liegen statt beim Server, **optional** sind und **getrennt**
laufen:

1. **Dummer Server.** Er speichert Blobs, prüft Berechtigungen und protokolliert. Er parst keine Inhalte, rendert
   nichts, holt nichts aus dem Netz und hat keine Plugins. Jede Funktion, die auch im Client geht, gehört in den
   Client.
2. **Was nicht läuft, kann nicht angegriffen werden.** Optionale Teile sind eigene Programme, die nur bei Bedarf
   installiert werden: Broker, Icon-Proxy, IdP-Anbindung.
3. **Riskantes isolieren.** Parser für Importe (CSV, KDBX, 1PUX, CXF), QR-Scanner und das Matching von Webseiten
   bekommen Fuzzing und laufen auf dem Desktop in einem eigenen Prozess ohne Netz und ohne Schlüssel.
4. **Funktionen mit Netzwerkkontakt sind abschaltbar und datensparsam.** HIBP nur mit k-Anonymität, Icons über einen
   Proxy ohne Kontobezug, Alias-Dienste nur auf Klick.
5. **Komplexität pro Organisation einschalten.** Was eine Familie nicht braucht (Quorum, Richtlinien, Audit-Export,
   Broker), ist für sie aus, auch im UI.
6. **Minimale Rechte überall:** Berechtigungen der Erweiterung, Entitlements der Apps, DB-Rollen, Runner-Tokens.
7. **Bewusst weggelassen:** Web-Tresor, OIDC in v1, PIN-Wiederherstellung mit Rate-Limit-Dienst, serverseitige
   Suche, Plugins bzw. Skripte von Dritten, Telemetrie von Dritten.

| Funktion | Angriffsfläche | Wo und wie | Standard |
|---|---|---|---|
| Autofill | Erweiterung und Webseiten-DOM | Erweiterung ohne Schlüssel, nur angefragte Einträge (9.2). Passkeys nur auf Seiten, die man selbst einschaltet; der Schlüssel bleibt in der App (spec/29) | an |
| Import | Parser für fremde Formate | isolierter Prozess (Namespaces, leeres Root, Landlock, rlimits, kein Schlüssel), Fuzzing; umgesetzt in AP 3.7 (spec/11) | an, auf Klick |
| Icons (Phase 3) | Netzwerk, Datenschutz | eigener Dienst `symbolon-icons` ohne Kontobezug, nur der Host aus dem URL-Feld (R13), Bilder neu kodiert (spec/19, AP 3.11) | nicht installiert; wenn installiert: pro Gerät aus, Team per Richtlinie `icons` |
| Leak-Prüfung (HIBP) | Netzwerk | k-Anonymität, aus dem Client; nur `api.pwnedpasswords.com`, Padding, verschlüsselter Cache, pro Gerät abschaltbar (spec/10, umgesetzt in AP 2.8) | an |
| Freigabe-Links nach außen (Phase 2), Anfrage-Links und E-Mail-Bestätigung (Phase 3) | öffentlicher Endpunkt, Empfänger-Webseite vom Server, SMTP | eigener Dienst `symbolon-share` mit statischer Seite, Schlüssel nur im Fragment, optional Passwort, Rate Limit (7.8) | nicht installiert; wenn installiert: Familie an, Team per Richtlinie |
| Notfallzugriff (Phase 3) | Missbrauch durch Vertrauenspersonen | Shamir k-von-n (k ≥ 2), Wartezeit, Widerspruch | aus |
| SSH-Agent (Phase 2) | lokaler Socket | eigener, nur lesender Agent; Peer-UID-Prüfung, Bestätigung pro Nutzung, Weiterleitung gesperrt (`docs/plan-ssh-agent.md`) | aus, pro Schlüssel einschalten |
| Auto-Type (Phase 4) | Tastatureingaben in fremde Fenster | nur auf Klick in der App, nur Wayland über das RemoteDesktop-Portal (Zustimmung im Systemdialog, nur Tastatur, nichts gespeichert, Sitzung endet mit der Sperre), Sequenzen nur auf dem Gerät und ohne Freitext, Werte ohne Steuerzeichen, nie ins eigene Fenster, keine Zwischenablage (spec/25) | aus, pro Gerät einschalten |
| Broker | Dienst mit Schlüsseln | eigenes Programm, eigene VM, Policy im Tresor (spec/22, `docs/broker.md`) | nicht installiert |
| IdP-Richtlinie | weiterer Vertrauensanker | nur Zugang, nie Schlüssel | aus |

## 2. Bedrohungsmodell

| Angreifer | Kann | Darf trotzdem nicht |
|---|---|---|
| Passiver Server oder Datenbank-Dieb (Backup, SQL-Injection) | Liest alle Tabellen | Klartext, Namen, URLs oder Notizen lesen |
| **Aktiver bösartiger Server** | Antworten fälschen, Daten tauschen, zurückhalten, alte Stände zeigen, Schlüssel unterschieben, Parameter ändern, manipulierten Web-Code ausliefern | Einträge entschlüsseln, Einträge einschleusen oder verändern, Mitglieder unbemerkt hinzufügen, Wiederherstellungs-Hintertüren einbauen |
| Netzwerk | Mitlesen, Umleiten | Inhalte ändern. TLS ist Pflicht, aber nicht die Sicherheitsgrundlage |
| Bösartiges Tresor-Mitglied mit Leserecht | Hat den Tresor-Schlüssel | Einträge schreiben, die andere als echt akzeptieren (Signaturpflicht, siehe 6.3) |
| Entferntes Mitglied | Kennt den alten Tresor-Schlüssel | Neue Einträge lesen (Schlüsselrotation, siehe 7.4) |
| Dieb eines Geräts im gesperrten Zustand | Hat die Hardware | Den Tresor öffnen (Schlüssel in Secure Enclave, TPM oder Keystore, Biometrie bzw. Geräte-PIN) |

**Was der Server sehen darf (Metadaten-Budget):**
- Konto-IDs, Geräte- und Passkey-IDs
- Tresor-IDs und Mitgliedschaften
- Eintrags-IDs, Revisionen und Zeitstempel
- Größen, aufgerundet auf Klassen
- Zugriffszeitpunkte

Alles andere ist verschlüsselt, auch Titel, URLs, Typ und Tags.

## 3. Abgleich mit dem ETH-Paper und Designregeln

**Quelle:** Scarlata, Torrisi, Backendal, Paterson, *Zero Knowledge (About) Encryption*, USENIX Security 2026. Die
Langfassung mit 1Password steht auf eprint 2026/058.

Die Konferenzfassung beschreibt 25 Angriffe: 12 auf Bitwarden, 7 auf LastPass und 6 auf Dashlane. Die Langfassung
fügt 6 Angriffe auf 1Password hinzu. Sie lassen sich vier Ursachen zuordnen:
1. **Key Escrow** (Kontowiederherstellung über Admins). Der Server schiebt eigene Schlüssel unter, schaltet
   Auto-Enrolment ein oder fälscht ein Passwort-Reset (BW01–03, LP01).
2. **Verschlüsselung einzelner Einträge:**
   - Metadaten sind nicht geschützt (BW04, LP06).
   - Felder lassen sich vertauschen (BW05, LP02).
   - **Icon-URL-Trick** (BW06, LP03): Der Server legt das verschlüsselte Passwort ins URL-Feld. Der Client lädt das
     Icon und schickt das Passwort dabei im Klartext hinaus.
   - KDF-Iterationen lassen sich entfernen (BW07, LP04, DL04).
   - Transaktionen lassen sich wiederholen (DL01).
   - Die Schlüssel pro Eintrag lassen sich abschalten (BW10).
3. **Teilen.** Der Server fügt Organisationen ein (BW08), überschreibt Schlüssel von Organisationen oder Freigaben
   (BW09, LP07, DL02) oder rotiert Schlüssel böswillig (BW02).
4. **Abwärtskompatibilität.** Der Server zwingt Clients auf CBC ohne MAC. Das reicht bis zur vollständigen
   Kompromittierung (BW11/12, DL03–06).

Das Paper nennt fünf Gegenmaßnahmen: **AE** (nur authentisierte Verschlüsselung), **KS** (Schlüsseltrennung), **AD**
(allen Klartext authentisieren), **PKA** (öffentliche Schlüssel authentisieren) und **SC** (Signcryption). Damit sind
alle gefundenen Angriffe abgedeckt. Dazu kommen Lehren aus der Diskussion. Abgleich mit diesem Konzept:

| Empfehlung im Paper | Im Konzept |
|---|---|
| AE: nur authentisierte Verschlüsselung, Legacy-Modi abschalten | ✔ Ein einziges AEAD-Format ohne Fallback (R6) |
| KS: eigener Schlüssel pro Eintrag (und Feld), per KDF mit Kontext abgeleitet | ✔ Schlüssel pro Eintrag sind Pflicht und nicht abschaltbar. Die Felder bindet ein AEAD über den ganzen Eintrag statt eigener Feldschlüssel. Das schützt genauso gegen Vertauschen und ist einfacher |
| AD: authentisieren, was nicht verschlüsselt sein kann (Metadaten, Einstellungen, KDF-Parameter) | ✔ Der Kopf geht als AD ein. Sicherheitseinstellungen sind signierte Einträge im Konto-Log. KDF-Parameter gibt es nicht |
| AD: die zuletzt gesehene Versionsangabe authentisieren (gegen BW10) | ✔ Die Mindestversion steht im Konto-Log, lokal beim Client und im signierten Kopf des Tresors |
| PKA: TOFU und Prüfung auf zweitem Kanal, eine vom Server unabhängige CA, Verified Key Directories | ✔ Sicherheitsnummern, Pinning, Transparenz-Log und **neu** eine optionale eigene CA (7.6) |
| PKA: eine signierte Liste der Admins veröffentlichen | ✔ Org- und Tresor-Log führen die Admins. **Neu:** Kritische Änderungen brauchen ein Admin-Quorum (7.6) |
| SC: jedes Chiffrat mit öffentlichem Schlüssel signieren, weil Public-Key-Verschlüsselung keine Herkunft beweist | **Neu ausdrücklich (R11).** Vorher war das nur indirekt über das Tresor-Log abgedeckt |
| SC, Alternative: Daten an sich selbst symmetrisch verschlüsseln statt mit dem eigenen öffentlichen Schlüssel | **Neu (R12)** |
| Zwangsmigration mit eigenem Migrations-Client statt Abwärtskompatibilität | ✔ R6, ausgeführt in Abschnitt 12 |
| Löschen und Rollback: Merkle-Baum gegen selektives Löschen. Ein vollständiges Rollback ist nur mit lokalem Zustand oder einem Dritten erkennbar | **Ergänzt (R14, Abschnitt 10):** signierter Kopf mit flachem Hash über alle Einträge, Kopf-Kette, Hochwassermarken; frische Geräte sind unbestätigt, bis ein eigenes Gerät ihren Stand bestätigt |
| Wiederherstellung über Admins erst, wenn die Authentisierung der Schlüssel gelöst ist; HSM-gestützt wie bei Signal, WhatsApp oder Apple ADP | ✔ R1. Die HSM-Variante ist als Option in 5.3 beschrieben |
| Erst eine formale Sicherheitsdefinition und Beweise, dann die Detailkonstruktion | ✔ Phase 0 |
| Kryptografische Reviews durch Dritte, nicht nur Code-Audits | ✔ Abschnitt 12 |

Gegenüber dem Paper geht dieses Konzept an einer Stelle weiter: Der Entwurf im Paper beginnt mit einem Masterpasswort
und PBKDF. Hier gibt es kein Passwort, deshalb fällt die ganze Klasse der KDF-Angriffe (BW07, LP04, DL04) weg.

**Designregeln:**

| # | Typische Lücke | Regel bei uns |
|---|---|---|
| R1 | Wiederherstellung durch Organisation oder Admin (Key Escrow). Der Server kann einen eigenen Recovery-Schlüssel unterschieben | Keine Wiederherstellung durch Admins, Organisation oder Vertrauenspersonen. Jede Autorität (Gerät, PRF-Passkey, Recovery-Code) steht als **signierter Eintrag im Konto-Log**. Clients zeigen sie an und schicken AK an keinen Schlüssel, der nicht so registriert ist |
| R2 | Öffentliche Schlüssel kommen ungeprüft vom Server (beim Teilen und bei Einladungen) | Identitätsschlüssel nur mit Nachweis: Sicherheitsnummer oder QR beim ersten Kontakt, danach TOFU mit Pinning und Warnung bei Wechsel, später ein Transparenz-Log |
| R3 | Felder einzeln verschlüsselt und nicht aneinander gebunden. Der Server kann Felder oder Einträge vertauschen, etwa die URL eines Eintrags mit dem Passwort eines anderen | **Der ganze Eintrag wird als ein AEAD-Blob verschlüsselt.** Die Associated Data enthält Format, Tresor-ID, Eintrags-ID, Revision und Schlüssel-ID |
| R4 | Unverschlüsselte Metadaten (URLs, Icons, Ordner) | Nur IDs bleiben im Klartext (siehe Metadaten-Budget). Icons holt der Client selbst oder ein Proxy ohne Kontobezug |
| R5 | Der Server bestimmt KDF-Parameter oder Algorithmen und kann sie herabsetzen | **Es gibt keinen Passwort-KDF.** Algorithmen sind am Format-Kopf fest kodiert. Clients haben eine Mindestversion und lehnen ältere Formate beim Schreiben ab |
| R6 | Abwärtskompatibilität mit alten, unsicheren Modi (CBC ohne MAC, alte Formate) | Ein einziges Format ab v1. Migrationen laufen einmalig, danach wird das alte Format gesperrt. Kein „Legacy-Fallback“ |
| R7 | Kein Schlüssel-Commitment (ein Chiffrat entschlüsselt mit zwei Schlüsseln zu verschiedenem Klartext) | AEAD mit Commitment (Abschnitt 6.2) |
| R8 | Lesende Mitglieder können schreiben, weil ein symmetrischer Schlüssel alles erlaubt | Einträge werden **vom Autor signiert**. Clients prüfen das Schreibrecht gegen das Tresor-Log |
| R9 | Rollback: Der Server zeigt einen alten Stand, etwa ein altes Passwort oder eine zurückgenommene Freigabe | Clients merken sich die höchste gesehene Revision und die Log-Köpfe und warnen bei Rückschritten |
| R10 | Der Web-Tresor lädt seinen Code bei jedem Aufruf vom Server. Ein bösartiger Server liefert manipuliertes JavaScript | **Kein Web-Tresor.** Im Browser läuft nur die Erweiterung, signiert und aus dem Store, als dünne Oberfläche über der Desktop-App (9.2) |
| R11 | Public-Key-Verschlüsselung beweist keine Herkunft. Der Server kann gültige Chiffrate an jeden erzeugen (BW02, BW08) | **Signcryption.** Jedes Public-Key-Chiffrat ist vom Absender signiert: TK an ein Mitglied, AK an eine Autorität, später Shamir-Anteile. Die Signatur deckt den Kontext ab (Empfänger, Tresor, Epoche bzw. Log-Eintrag). Der Client nimmt es nur an, wenn der Absender laut Log dazu berechtigt war. Einzige Ausnahme: Einreichungen über Anfrage-Links, die das UI als nicht authentisiert zeigt |
| R12 | Daten werden mit dem eigenen öffentlichen Schlüssel an sich selbst verschlüsselt, was jeder fälschen kann | Eigene Daten werden nur symmetrisch unter AK verschlüsselt. Public-Key-Verfahren nur für echte Empfänger |
| R13 | Der Client löst aus Feldinhalten Netzwerkzugriffe aus (Icon-URL-Trick) | Icons nur aus dem URL-Feld, das per AEAD gebunden ist, über einen Proxy ohne Kontobezug und abschaltbar. Keine automatischen Abrufe aus anderen Feldern. Links öffnen sich nur nach Klick |
| R14 | Der Server lässt einzelne Einträge verschwinden, etwa eine Freigabe-Rücknahme oder ein neues Passwort | Der Kopf des Tresors enthält einen flachen Hash über alle Einträge (ID, Revision, Hash), verweist auf die Position im Tresor-Log und ist vom Schreiber signiert |

## 4. Schlüsselhierarchie

```
Autoritäten (je ein Schlüsselbündel: Ed25519 + ML-DSA-87, ML-KEM-1024 + P-384)
  Gerät (Schlüssel zufällig, geschützt durch Hardware-KEK)
  PRF-Passkey (Schlüssel aus dem PRF-Geheimnis abgeleitet)
  Recovery-Code (Schlüssel aus den 130 Bit des Codes abgeleitet)
        │  Signcryption, gebunden an den Eintrag im Konto-Log
        ▼
Kontoschlüssel AK (256 Bit, zufällig, pro Konto-Epoche)
        ├──► Identität der Epoche (privat, mit AK gewickelt): signiert Logs, Einträge, Köpfe; empfängt Freigaben
        ├──► Schlüsselbund: TKs der eigenen Tresore (mit AK gewickelt)
        └──► Namen der Autoritäten (mit AK verschlüsselt)
Tresor-Schlüssel TK (pro Tresor und Epoche, per Signcryption an jedes weitere Mitglied)
      └──► Eintrags-Schlüssel IK (neu für jede Revision, mit TK gewickelt)
              └──► Revision (ein AEAD-Blob) und Anhänge (Chunks)
```

- **AK** verlässt Clients nie im Klartext. Zwischen den eigenen Autoritäten reist er nur in signierten Umschlägen.
- Es gibt **keinen einzelnen langlebigen Schlüssel**, der das Konto steuert. Jede Änderung am Konto signiert eine
  aktive Autorität. Fällt eine Autorität weg, rotieren AK, Identität und persönlicher TK.
- **Eintrags-Schlüssel** sind pro Revision neu. Eine Revision nach einer Rotation teilt also nie einen Schlüssel mit
  etwas, das ein entferntes Mitglied kannte.
- **Post-Quanten-Verfahren:** siehe 4.1.

### 4.1 Post-Quanten-Kryptografie

Zwei Bedrohungen sind zu unterscheiden:
- **„Jetzt speichern, später entschlüsseln“:** Betrifft alles, was mit Public-Key-Verschlüsselung über Server oder
  Netz geht. Passwörter und Secrets gelten oft jahrelang. Das muss **ab v1 hybrid** sein.
- **Fälschen mit einem Quantencomputer:** Das wirkt nur zum Zeitpunkt des Angriffs. Trotzdem signieren wir **ab v1
  hybrid**. So braucht es später keine Zwangsmigration aller Logs und Einträge (Review A4).

| Baustein | Verfahren | Bewertung |
|---|---|---|
| Symmetrisch (AEAD mit 256 Bit, HKDF, HMAC), Recovery-Kit | – | Sicher. Grover halbiert die Stärke nur auf 128 Bit |
| Passkey-PRF | HMAC im Authenticator | Sicher, liefert ein symmetrisches Geheimnis |
| Passkey-Anmeldung | ECDSA P-256 | Nicht PQ-sicher, dient aber nur der Anmeldung; später speichern hilft dem Angreifer nichts. Umstellen, sobald FIDO PQ-Passkeys standardisiert |
| Teilen, Gerätekopplung, Freigabe für Maschinen und Gruppen | HPKE mit P-384 + ML-KEM-1024 | **PQ-sicher ab v1** |
| Signaturen (Logs, Einträge, Köpfe, Signcryption) | Ed25519 **und** ML-DSA-87, beide müssen gelten | **PQ-sicher ab v1.** Größe: eine Signatur etwa 4,7 KB, ein Schlüsselbündel etwa 4,3 KB. Für Familie und Team tragbar |
| Geräte-KEK | P-256 in Secure Enclave, StrongBox oder TPM | Schützt nur lokal gespeicherte Schlüssel und verlässt das Gerät nie. Die Schlüssel der Geräte-Autorität selbst sind hybrid |
| Transport | TLS mit X25519MLKEM768 | Go und aktuelle Browser handeln das standardmäßig aus |
| Transparenz-Log, Hashketten, Merkle-Bäume | SHA-256 | Sicher |

**Krypto-Agilität ohne Aushandeln:** Algorithmus-ID im Format, Schlüssel-Epochen und ein Hintergrundjob, der Schlüssel
neu wickelt. Clients akzeptieren nur Verfahren aus ihrer festen Liste (R5, R6). Go bringt ML-KEM (`crypto/mlkem`) und
HPKE in der Standardbibliothek mit. Auf Apple-Plattformen hat CryptoKit inzwischen ebenfalls ML-KEM und ML-DSA.

## 5. Anmeldung, Geräte, Wiederherstellung

### 5.1 Passkeys mit PRF

Ein einziger Vorgang mit dem Passkey erledigt zwei Dinge:
1. **Authentisierung beim Server.** Eine normale WebAuthn-Assertion; der Server nutzt `go-webauthn`.
2. **Entschlüsseln.** Die PRF-Erweiterung liefert pro Credential 32 Byte. Daraus leitet der Client das
   Schlüsselbündel dieser Passkey-Autorität ab (spec 02 §3.2). Das Bündel steht im Konto-Log. Mit dem privaten Teil
   öffnet der Client den signierten Umschlag mit AK.
3. **Bindung an das Konto.** Jede Passkey- und Code-Autorität trägt eine MAC über Konto-ID und Gründungs-Identität.
   Ein Server, der ein falsches Konto mit einem kopierten Bündel baut, fällt damit auf (spec 02 §3.4).

Der Server speichert nur öffentliche Daten und Umschläge. Tauscht er etwas aus, passt das abgeleitete Bündel nicht
zum Log oder der Umschlag öffnet nicht; es entsteht kein Leck.

**RP-ID: Standard `symbolon.space`, wahlweise eine eigene pro Installation** (Review H5, Entscheidung 2026-11-25).
Ohne weitere Angabe gehören alle Passkeys zu `symbolon.space`, egal unter welcher Domain der eigene Server läuft. Apps
und Desktop nutzen die Passkey-APIs der Plattform. Jeder selbst gehostete Server prüft die Assertion mit dem
gespeicherten öffentlichen Schlüssel. Die Domain liefert nur die beiden Zuordnungsdateien für Apple und Android und
**kein HTML**. Grund: Wer die Domain kontrolliert, könnte sonst eine Seite bauen, die PRF-Werte abfragt. Bei der
Standard-RP-ID ist das nicht der Betreiber des Servers.

Eine private Installation kann eine **eigene RP-ID** nutzen, etwa `passkey.example.org`. Sie wird beim Anlegen des
Kontos gewählt (`symbolon init --rp-id`) und gilt für das Konto für immer. Jeder Client merkt sie sich im
Client-Zustand und übernimmt sie nie vom Server: Ein Server, der eine andere RP-ID nennt, wird abgewiesen. Neue Geräte
bekommen sie bei der Kopplung im authentisierten Übergabepaket; bei Wiederherstellung und Security-Key-Entsperrung
tippt man sie ein (sie steht auf dem Wiederherstellungsblatt). Der Preis: Wer die Domain der eigenen RP-ID
kontrolliert, also der Betreiber, könnte eine Seite bauen, die PRF-Werte abfragt. Das passt, wenn Betreiber und Nutzer
dieselbe Person sind. Darum: eigene Subdomain nur für die RP-ID, nie die nackte Domain, kein HTML, DNSSEC und CAA
(spec/02 §13, [betrieb.md](betrieb.md)).

**Lücke:** Nicht jeder Authenticator kann PRF. Apple, Google und Hardware-Keys mit `hmac-secret` können es, bei
Windows Hello und einzelnen Browsern ist es noch uneinheitlich. Ohne PRF dient der Passkey nur der Anmeldung; der
Schlüssel kommt dann per Gerätekopplung (5.2). Die Matrix je Plattform steht in 9.5 und wird in Phase 0 getestet.

**Synchronisierte Passkeys** (iCloud-Schlüsselbund, Google Password Manager) übertragen das PRF-Geheimnis mit. Wer das
Apple- oder Google-Konto übernimmt, kann sich also anmelden *und* den Tresor öffnen. Das Konto des Plattformanbieters
wird damit Teil der Vertrauensbasis.

**Entschieden am 2026-11-22: Synchronisierte Passkeys dürfen entschlüsseln, für alle Organisationen.** Ausgleich:
- Pflicht sind ein zweiter Weg (zweiter Passkey oder gekoppeltes Gerät) und das Recovery-Kit.
- Wer ein Admin-Konto hat oder ein Quorum mitzeichnet, sollte für diese Signaturen zusätzlich einen gerätegebundenen
  Schlüssel haben (Geräteschlüssel oder YubiKey). Empfehlung, keine Pflicht.
- Jeder neue Passkey erscheint im Konto-Log und löst eine Meldung auf allen Geräten aus. Ein übernommenes Apple- oder
  Google-Konto, das einen Passkey hinzufügt, fällt damit auf.
- Die Möglichkeit, per Richtlinie (7.6) nur gerätegebundene Passkeys zuzulassen, bleibt im Design vorgesehen, ist aber
  nicht eingeschaltet.

### 5.2 Geräte

- **Jedes Gerät erzeugt einen eigenen Schlüssel in Hardware:** Secure Enclave (P-256), Android StrongBox oder
  Keystore, TPM oder ein Plattform-Schlüsselbund. Lokal entsperrt wird mit Biometrie bzw. Geräte-PIN, die den
  gewickelten AK freigeben. Für das Entsperren braucht es keinen Server.
- **Ein neues Gerät koppeln** (Review C2). Das neue Gerät erzeugt sein Schlüsselbündel und zeigt einen
  **Kopplungscode** (130 Bit, Format wie ein Recovery-Code). In Phase 1 tippst du ihn auf dem vorhandenen Gerät ein,
  später scannt die Kamera ihn als QR. Aus dem Code entsteht ein gemeinsamer Schlüssel. Damit authentisieren beide
  Seiten ihre Nachrichten: das neue Gerät sein Bündel, das alte Gerät den Umschlag mit AK und den Stand des Konto-Logs.
  Ein Zahlenvergleich entfällt. Der Server reicht nur weiter und kann nichts unterschieben. Damit niemand die
  Kopplungsplätze eines Kontos belegen kann, startest du „Gerät hinzufügen“ zuerst auf dem vorhandenen Gerät: Erst
  dann nimmt der Server für 10 Minuten Anfragen neuer Geräte an (OI-39, spec/05 PR-11).
- **Konto-Log als Sigchain.** Signiertes, verkettetes Log aller Autoritäten (Geräte, PRF-Passkeys, Recovery-Codes),
  der Passkeys nur zur Anmeldung und der Identitäten. Jeden Eintrag signiert eine aktive Autorität. Jedes Gerät prüft
  das Log beim Synchronisieren und zeigt Änderungen an („Neues Gerät *Pixel 10* am 22.11. hinzugefügt“). Eine
  Autorität, die nicht im Log steht, bekommt keinen Schlüssel.
- **Entfernen heißt rotieren.** Wird eine Autorität entfernt, erzeugt ein Gerät neuen AK, neue Identität und neuen
  persönlichen TK und schickt den neuen AK an alle übrigen Autoritäten. Das entfernte Gerät bekommt ihn nicht und kann
  keine gültigen Einträge mehr signieren. Zwei verschiedene Einträge an derselben Stelle sind ein Fork: Die Clients
  halten an und verlangen einen Recovery-Code.
- **Unbestätigte Geräte** (Befund F1 der formalen Modelle). Ein Gerät, das per Passkey oder Recovery-Code dazukommt,
  kennt den Stand nur vom Server. Ein gestohlenes, schon entferntes Gerät könnte ihm zusammen mit dem Server einen
  gefälschten Stand zeigen. Deshalb ist es nur lesend, bis ein Gerät, das du in der Hand hast, seinen Stand bestätigt
  (wieder per Code). Gibt es kein anderes Gerät mehr, zeigt es die ganze Geschichte der Autoritäten und fragt dich.
  Gekoppelte Geräte sind sofort bestätigt.
- **Sessions** sind kurzlebig und an den Geräteschlüssel gebunden (DPoP-artiger Besitznachweis). Ein gestohlenes Token
  allein nützt nichts.

### 5.3 Wiederherstellung

1. **Recovery-Codes (Pflicht beim Einrichten).** Sie sehen aus wie bei GitHub oder Google, funktionieren aber anders:
   - Dort sind Recovery-Codes nur ein Anmeldeweg, und der Server bremst das Raten. Bei uns muss ein Code den Tresor
     auch **entschlüsseln** können, und ein bösartiger Server bremst nichts. Jeder Code braucht deshalb volle
     Entropie.
   - **8 Codes**, jeder mit 130 Bit und einer Prüfsumme, z. B. `K7QF-2MXA-9RTD-H4WB-LC6P-ZD3N-8QE1` (Crockford-Base32
     ohne verwechselbare Zeichen). Ausdruck als PDF, auf Wunsch zusätzlich als QR.
   - Jeder Code ist eine eigene **Autorität** im Konto-Log: Aus seinen 130 Bit entsteht ein Schlüsselbündel, und AK
     kommt per Signcryption dazu.
   - Auf dem Ausdruck stehen auch Server, Konto und der Fingerabdruck des Kontos.
   - **Einmal verwendbar:** Nach der Wiederherstellung (und der Bestätigung des neuen Geräts) entfernt der Client den
     benutzten Code und rotiert AK, Identität und persönlichen TK. Der neue AK geht an alle übrigen Autoritäten. Der
     benutzte Code ist damit wertlos, auch wenn ein bösartiger Server alte Umschläge aufbewahrt hat.
   - Ein gestohlener Code ist eine volle Autorität. Er gehört deshalb so sicher verwahrt wie ein Hausschlüssel.
   - Die App erinnert, wenn nur noch wenige Codes übrig sind, und erzeugt auf Wunsch einen neuen Satz.
   - Kurze Codes (8–10 Zeichen) gingen nur mit einem Rate-Limit in Hardware (Punkt 4). Das bleibt bewusst draußen,
     siehe 1.1.
2. **Notfallzugriff (Phase 3):** Shamir k-von-n mit k ≥ 2 Vertrauenspersonen, verschlüsselt an deren *geprüfte*
   Identitäten, mit Wartezeit und Widerspruch (7.7).
3. **Keine Wiederherstellung durch eine Organisation oder eine einzelne Vertrauensperson** (Review H3). Beides wäre Key
   Escrow.
4. **Später möglich, nicht geplant: PIN mit Hardware-Schutz** nach dem Vorbild von Signal SVR oder Apple ADP. Ein eigener Dienst auf einem
   Rechner mit TPM, nicht der Tresor-Server, gibt einen Anteil des Schlüssels nach PIN frei; die Fehlversuche begrenzt
   die Hardware. Nur sinnvoll, wenn Familienmitglieder ohne Recovery-Kit auskommen sollen. Das Paper nennt das als
   Richtung, verlangt aber eine eigene Analyse.

Ein Konto ohne Passkeys und ohne Geräte wird nur mit einem Recovery-Code wieder geöffnet. Fehlen die Codes, sind die
Daten verloren. Das ist Absicht. Deshalb erzwingt das Einrichten den
Ausdruck, und ein kurzer Test („Gib Code 3 ein“) prüft, dass die Codes lesbar sind.

### 5.4 SSO bzw. OIDC: wie es andere machen und was wir tun

Bei allen bekannten Managern **meldet OIDC bzw. SAML nur beim Server an**. Den Schlüssel für den Tresor liefert das
SSO nie direkt; er kommt immer aus einer zweiten Quelle. Die üblichen Muster (Stand meines Wissens, Details vor dem
Festlegen prüfen):

| Muster | Beispiele | Woher der Schlüssel kommt | Bewertung |
|---|---|---|---|
| SSO plus Masterpasswort | Bitwarden „SSO with master password“ | Masterpasswort wie ohne SSO | Zero Knowledge bleibt, aber zwei Anmeldungen |
| SSO plus vertraute Geräte | Bitwarden „Trusted Devices“, 1Password „Unlock with SSO“, Keeper „SSO Connect Cloud“ | Geräteschlüssel. Neue Geräte gibt ein anderes Gerät oder ein Admin frei | Kommt unserem Modell am nächsten. Die Freigabe durch Admins ist aber genau das Key Escrow, das im Paper angegriffen wurde (BW01–03) |
| SSO plus Schlüsselserver | Bitwarden „Key Connector“, Dashlane mit Confidential Computing (Enclaves) | Ein Dienst der Firma bzw. eine Enclave gibt den Schlüssel nach SSO heraus | Bequem, aber **kein Zero Knowledge gegenüber dem Betreiber** des Schlüsseldienstes |
| Schlüssel geteilt zwischen IdP und Anbieter | LastPass „Federated Login“ (eine Hälfte als Attribut beim IdP) | Beide Hälften zusammen | Wer IdP-Admin ist und den Anbieter kompromittiert, hat alles. Schwach |

**Unser Fall:** Passkeys mit PRF und die Gerätekopplung leisten schon, was „vertraute Geräte“ bei den anderen leisten,
nur ohne Admin-Hintertür. OIDC brächte für uns nur noch:
- zentrales Sperren beim Austritt (das Konto beim IdP sperren),
- die MFA- und Sitzungsregeln des IdP,
- Provisionierung.

**Entscheidung (Vorschlag):**
- **Kein OIDC in v1.** Austritte erledigt der Team-Admin in der App. Eine Rotation ist ohnehin nötig, das kann OIDC
  nicht abnehmen.
- Das Design sieht eine **Org-Richtlinie „IdP erforderlich“** vor: Für den Zugriff auf Team-Tresore braucht der Client
  zusätzlich zum Passkey ein frisches OIDC-Token, z. B. von Authelia. Damit ist das Team gesperrt, sobald das Konto
  beim IdP gesperrt ist. Der persönliche Bereich und die Familie bleiben davon unberührt.
- OIDC liefert **nie Schlüssel** und wird nie Wiederherstellungsweg. Gruppen vom IdP sind nur Vorschläge (7.5).
- In den Apps läuft das über den System-Browser (AppAuth bzw. `ASWebAuthenticationSession`). Frühestens Phase 4.

## 6. Einträge und Verschlüsselung

### 6.1 Format

- Ein Eintrag ist ein Dokument mit Typ, Titel, URLs, Feldern, Notizen, TOTP, Passkey-Daten, Tags und Verweisen auf
  Anhänge. Es wird kanonisch serialisiert (deterministisches CBOR) und verschlüsselt.
- Kopf (Klartext, ganz als AD gebunden): Formatversion, Tresor-ID, Eintrags-ID, Revision, TK-Epoche, ID des
  Eintrags-Schlüssels, Position im Tresor-Log und Autor mit Position in seinem Konto-Log (spec 04 §1).
- Größen werden auf Klassen aufgefüllt (256 B, 1 KiB, 4 KiB, 16 KiB, dann in Schritten von 16 KiB).
- Suche und URL-Abgleich für Autofill laufen nur lokal auf dem entschlüsselten Index.

### 6.2 Algorithmen (v1, Review A1–A8)

| Zweck | Verfahren |
|---|---|
| Hash, KDF, MAC | SHA-256, HKDF-SHA-256, HMAC-SHA-256. Alle Labels haben die Form `symbolon/v1/<zweck>` |
| AEAD | **CAEAD:** XChaCha20-Poly1305 mit UtC-Transformation. Aus Schlüssel, Nonce, Label und Hash der AD entstehen per HKDF ein Commitment und der eigentliche Schlüssel. Format `Nonce (24) ‖ Commitment (32) ‖ Chiffrat`. Bindet Schlüssel, Zweck und Kontext |
| Schlüssel wickeln | CAEAD mit Label `wrap/<zweck>` und einer AD, die ID und Epoche des Schlüssels enthält |
| Signatur | **Ed25519 und ML-DSA-87**, beide müssen gelten. Ed25519 streng geprüft (kanonisches S, keine Schlüssel kleiner Ordnung) |
| Schlüsselbündel | Ed25519, ML-DSA-87 und ML-KEM-1024 + P-384; Kennung (`kid`) = voller SHA-256 über das Bündel |
| Asymmetrisch | HPKE (RFC 9180) im Base-Modus, KEM MLKEM1024-P384 (ML-KEM-1024 + P-384), HKDF-SHA-256, ChaCha20-Poly1305 |
| Signcryption | Absender signiert Kontext, Absender, Empfänger und Hash der Nutzlast; HPKE bindet Absender und Kontext. Der Empfänger prüft die Signatur mit dem erwarteten Absender (R11) |
| Kodierung | deterministisches CBOR; Text muss schon NFC sein |
| Zufall | `crypto/rand` |

Kein Algorithmus wird ausgehandelt. Ein neues Verfahren bekommt ein neues `format_version`, und die Mindestversion
steigt.

### 6.3 Integrität beim Schreiben

- Der Server kann keine Einträge erzeugen, weil er TK nicht kennt.
- Gegen Mitglieder, die nur lesen dürfen: Jede Revision und jeder Kopf ist **vom Autor signiert**, mit seiner
  Identität und der Position in seinem Konto-Log. Clients prüfen, ob der Autor an der genannten Position des
  Tresor-Logs Schreibrecht hatte, und nehmen neue Köpfe nur an, wenn sie ihren letzten bekannten Kopf fortsetzen.
- Versionsverlauf: Alte Revisionen bleiben als eigene Blobs erhalten (Passwortverlauf, Wiederherstellen).

### 6.4 Anhänge

Datei in Chunks à 1 MiB aufteilen, mit eigenem Schlüssel pro Anhang und Revision. Jeder Chunk wird mit CAEAD
verschlüsselt; AD = Tresor, Eintrag, Revision, Anhang, Index und Markierung des letzten Chunks, damit niemand die Datei
abschneiden kann. Der letzte Chunk wird auf eine Größenklasse aufgefüllt. Ablage in Postgres (`bytea`) oder in einem
S3-kompatiblen Speicher.

## 7. Teilen

### 7.1 Identitäten prüfen

- Jedes Konto hat eine Identität, die im Konto-Log steht. Kontakte pinnen die **Gründungs-Identität** (die Identität im
  ersten Eintrag des Konto-Logs). Spätere Identitäten nach einer Rotation sind über das Log von dort aus
  authentisiert; die App meldet sie, ohne neu prüfen zu lassen.
- **Erster Kontakt:** Sicherheitsnummer (12 Gruppen à 5 Ziffern, aus den beiden Gründungs-Identitäten) bzw. QR-Code
  vergleichen, persönlich oder über einen zweiten Kanal. Danach ist der Kontakt gepinnt. Taucht für dasselbe Konto eine
  andere Gründungs-Identität auf, kommt eine deutliche Warnung, und Freigaben pausieren.
- **Später:** ein Transparenz-Log (Merkle-Baum, nur anhängend). Clients prüfen Inklusion und Konsistenz der
  signierten Baumköpfe und tauschen diese untereinander aus. Für eine Familie oder ein kleines Team genügen
  Sicherheitsnummern und Pinning; das Transparenz-Log lohnt sich ab mehreren Teams.

### 7.2 Geteilte Tresore

- Ein geteilter Tresor hat einen eigenen TK pro Epoche. Der Admin schickt ihn per **Signcryption** an jedes weitere
  Mitglied (Kontext: Tresor, Epoche, Mitglied). Wer den Tresor anlegt, hält TK in seinem eigenen Schlüsselbund unter AK
  (R12).
- **Tresor-Log:** Gründung, Freigabe, Rollenwechsel, Entzug und Rotation. Jeder Eintrag ist von einem Admin signiert
  und mit Hash an den vorigen gekettet. Die Freigabe enthält das vollständige öffentliche Bündel des Empfängers.
  Gründung und Rotation enthalten ein Commitment auf TK (`tk_commit`). So bekommen alle Mitglieder nachweisbar
  denselben Schlüssel. Clients spielen das Log ab und akzeptieren einen TK nur, wenn das Log ihn erklärt.
- Rollen: `admin`, `write`, `read`. Maschinen bekommen `read` auf ihren eigenen Secrets-Tresor; Pfad-Rollen gibt es
  nicht, die Trennung läuft über eigene Tresore. „Lesen“ ist kryptografisch durchgesetzt (wer TK hat). „Schreiben“
  setzen Signatur und Log durch (6.3). Der Server setzt zusätzlich alles serverseitig durch, als zweite Schicht.

### 7.3 Einzelne Einträge und externe Freigaben

- **Einzelnen Eintrag teilen:** Der Client legt einen kleinen geteilten Tresor an, verschiebt den Eintrag dorthin und
  gibt frei wie in 7.2. Ein eigener Mechanismus ist nicht nötig.
- **Freigabe-Link für Externe:** siehe 7.8.

### 7.4 Entzug

Wird ein Mitglied entfernt, kommt sofort eine neue TK-Epoche. Neue Revisionen bekommen neue IKs unter der neuen
Epoche; alte Inhalte bleiben, wie sie sind. Schutz für neue Daten gilt, sobald die Schreibenden die Rotation gesehen
haben. Ehrlich dokumentieren: Was das Mitglied vorher gesehen hat, kann es behalten haben. Deshalb zeigen Clients nach
dem Entzug „Diese 14 Passwörter sollten rotiert werden“.

### 7.5 Gruppen

- **Eine Gruppe ist eine Mitgliederliste im Org-Log, ohne eigene Schlüssel** (Review D). Admins legen sie an;
  Gruppen-Manager ändern die Mitglieder ihrer Gruppe. Die Namen der Gruppen liegen als Einträge in einem Tresor der
  Organisation.
- **Ablauf:**
  - Einen Tresor an eine Gruppe freigeben heißt: Der Client des Admins löst die Gruppe auf und gibt an jedes Mitglied
    direkt frei. Jede Freigabe vermerkt die Gruppe.
  - Ändert sich die Gruppe, ergänzt oder entzieht der Client jedes Tresor-Admins die Freigaben in seinen Tresoren.
  - Zugriff gibt es nur über Freigaben im Tresor-Log. Die Gruppe selbst gibt keinen Schlüssel.
- **Warum so:** Kein Gruppenschlüssel, kein Gruppen-Log, keine Kaskaden-Rotation. Für Familie und Team kostet das ein
  paar zusätzliche Umschläge, spart aber viel Protokoll.
- **Entfernen:** Entzug in jedem Tresor der Gruppe und dort eine neue TK-Epoche (wie in 7.4).
- **Rechte:** Die Rolle steht pro Mitglied im Tresor-Log. Der Client berechnet sie aus den Logs und verlässt sich nicht
  auf die Angabe des Servers.
- **Verankerung:** Bevor der Client an Mitglieder schickt, die er aus dem Org-Log kennt, müssen der Gründer der
  Organisation und die Admins, die diese Mitglieder aufgenommen haben, gepinnt sein (Review M2).
- **Keine verschachtelten Gruppen in v1.** Rechte über mehrere Ebenen aufzulösen und Kreisbezüge zu vermeiden, ist
  schwer zu prüfen. Später höchstens eine Ebene.
- **Verzeichnisdienste** wie LLDAP, Authelia oder SCIM dürfen Mitgliedschaften nur **vorschlagen**. Wirksam wird eine
  Mitgliedschaft erst, wenn der Client eines Gruppen-Admins sie signiert. Sonst wäre das Verzeichnis eine Hintertür,
  genau das Muster von BW01 und BW08.
- **Große, schnell wechselnde Gruppen:** MLS (RFC 9420, TreeKEM) als spätere Option. Für Familie oder Team nicht nötig.
- **Familie** ist eine Organisation mit einem gemeinsamen Familien-Tresor.

### 7.6 Vertrauensanker, Admins und Richtlinien

- **Mehrere Organisationen pro Instanz:** Jedes Konto hat seinen persönlichen Bereich und kann Mitglied mehrerer
  Organisationen sein, etwa der Familie und des Teams. Richtlinien und Admins einer Organisation gelten nur für deren
  Tresore. Kein Team-Admin sieht persönliche oder Familien-Tresore; das ist kryptografisch so und keine Einstellung.
  Beim Austritt aus dem Team fallen die Team-Tresore weg, das Konto bleibt.
- **Wiederherstellung:** für alle Zielgruppen nur über die eigenen Recovery-Codes. Keine Wiederherstellung durch die
  verwaltende Person oder die Organisation (Review H3). Notfallzugriff mit mehreren Vertrauenspersonen kommt in
  Phase 3 (7.7).
- **Rollen in einer Organisation:**

  | Rolle | Darf | Hat Schlüssel zu |
  |---|---|---|
  | **Owner** | alles, auch Admins ernennen (mit Quorum) und Richtlinien ändern | was ihm freigegeben ist |
  | **Admin** | Mitglieder einladen und entfernen, Gruppen anlegen und löschen, Gruppen-Manager ernennen, Audit lesen | nur Gruppen, in denen er Mitglied oder Manager ist |
  | **Gruppen-Manager** | Mitglieder *seiner* Gruppen aufnehmen und entfernen; Tresore an seine Gruppe freigeben, wenn er dort Admin ist | was ihm freigegeben ist |
  | **Mitglied** | nutzen, was freigegeben ist; Zugriff anfragen | seine Gruppen und Tresore |

  **Wichtig: Verwalten heißt Schlüssel haben.** Wer jemandem einen Tresor freigibt, muss TK an ihn verschlüsseln und
  braucht ihn also selbst. Ein Admin der Organisation verwaltet Personen und Gruppen, sieht aber keinen Tresor, in dem
  er nicht selbst Admin ist. Eine Gruppenänderung wird in einem Tresor erst wirksam, wenn ein Admin dieses Tresors sie
  umsetzt. Die frühere Einstellung „alle Gruppen verwalten“ entfällt, weil Gruppen keine Schlüssel mehr haben.
- **Org-Log:** Eine Organisation oder Familie führt ein Log mit Owner und Admins. Der Schlüssel des Gründers ist die
  Wurzel. Das ist die „signierte Liste der Admins“ aus dem Paper.
- **Quorum für kritische Änderungen (Phase 3).** Jede Änderung an Ownern, Admins, Schwellwert, Richtlinien oder CA
  braucht die Signaturen mehrerer Admins, etwa 2 von n, konfigurierbar. Sie signieren einen Vorschlag, der an eine
  Log-Position gebunden ist und abläuft. Ein einzelnes kompromittiertes Admin-Konto reicht dann nicht. In Phase 2
  (Familie) ist der Schwellwert 1.
- **Optional eine externe CA (Phase 3).** Identitätsschlüssel werden zusätzlich von einer CA zertifiziert, die vom Tresor-Server
  unabhängig ist. Im Homelab ist das die eigene interne CA; ihr Root-Schlüssel bleibt offline beim Nutzer. Diese
  Variante empfiehlt das Paper ausdrücklich.
- **Richtlinien (Phase 3) sind signierte Log-Einträge**, die Clients durchsetzen; der Server setzt sie zusätzlich
  durch.
  Beispiele: Hardware-Passkey ist Pflicht, maximale Sitzungsdauer, Export verboten, Freigabe an Externe verboten.

### 7.7 Befristete Freigaben, Zugriffsanfragen, Notfallzugriff (Phase 3)

Alles in diesem Abschnitt kommt mit dem Team in Phase 3 (Review D).

- **Freigabe mit Ablaufdatum:** Bei Ablauf löscht der Server den gewickelten Schlüssel. Endgültig ist der Entzug aber
  nur durch eine Rotation. Der Client des Admins rotiert deshalb bei Ablauf oder markiert die betroffenen Einträge.
- **Zugriff anfragen:** Ein Nutzer fragt an, ein Admin genehmigt per Signatur.
- **Break-Glass für sensible Secrets:** Zugriff sofort, aber alle Admins werden benachrichtigt und der Zugriff steht im
  Audit.
- **Stand (AP 3.10, umgesetzt):** Normativ ist [spec/15-temporary-access.md](../spec/15-temporary-access.md), Modell
  M11 ist gerechnet. Abweichungen: Der Server löscht bei Ablauf nichts (er wird nicht gebraucht und nicht geglaubt);
  das Ablaufdatum steht signiert in der Freigabe, der Client des Empfängers hört nach seiner eigenen Uhr auf, und der
  Client eines Tresor-Admins entzieht und rotiert beim nächsten Lauf (OI-150 für eine Server-Sperre als zusätzliche
  Schicht). Break-Glass ist eine Einrichtung im Tresor-Log; freigegeben wird nach einer Wartezeit (0 s bis 3 Tage, 0 =
  „sofort“) ab der ersten Sicht durch den Client eines Tresor-Admins, solange kein Admin widerspricht, und zwar als
  befristete Freigabe, die jeder im Tresor-Log sieht. Ohne laufenden Admin-Client gibt es keine Freigabe: Ein Teil
  des Schlüssels beim Server oder bei der Einsatzperson ließe Server und Einsatzperson gemeinsam unbemerkt an den
  Tresor.
- **Notfallzugriff:** Shamir k-von-n mit k ≥ 2 Vertrauenspersonen. Die Anteile gehen per Signcryption an deren
  geprüfte Identitäten. Zusammengesetzt werden sie erst nach einer Wartezeit; in dieser Zeit kann der Inhaber
  widersprechen. Eine einzelne Vertrauensperson reicht nie. **Stand (AP 3.6, umgesetzt):** Normativ ist
  [spec/12-emergency-access.md](../spec/12-emergency-access.md), Modell M9 ist gerechnet. Das geteilte Geheimnis ist
  eine eigene Notfall-Autorität im Konto-Log, die nur ein Gerät hinzufügen darf; die Wartezeit zählt jedes Gerät
  einer Vertrauensperson selbst ab der eigenen ersten Sicht; der Widerspruch entfernt die Autorität und rotiert die
  Schlüssel. Einen Widerspruch, den der Server zurückhält, kann kein Protokoll erzwingen: Deshalb fragt die CLI vor
  jeder Freigabe nach einer Rückfrage beim Inhaber auf einem anderen Weg.

### 7.8 Freigabe-Links für Menschen ohne Konto

**Stand (AP 2.7, umgesetzt):** Normativ ist [spec/08-share-links.md](../spec/08-share-links.md), Modell M6 ist
gerechnet. Abweichungen von diesem Abschnitt: Der ganze Link-Teil einschließlich der ID steht im Fragment
(`https://<instanz>/share/#…`), damit die ID in keinem Zugriffsprotokoll steht. Der Server gibt das Chiffrat nur
gegen einen aus Link und Passwort abgeleiteten Wert heraus und sperrt eine Freigabe nach 10 Fehlversuchen; wer nur
den Link hat, kann das Passwort also nur online und begrenzt raten. Die Empfängerseite liefert vorerst der
API-Server selbst unter `/share/`, aber nur, wenn `SYMBOLON_SHARE_DIR` gesetzt ist (sonst kein HTML, Dienst aus).
Dateien und das Öffnen in der App folgen später (OI-50, OI-51).

Für alle, die kein Symbolon-Konto haben: Handwerker, Steuerberaterin, Kunden. Ein Link öffnet genau einen Inhalt, ohne
Konto und ohne App.

**Was man teilen kann:** einen ganzen Eintrag, ausgewählte Felder (z. B. nur das WLAN-Passwort, nicht die Notizen),
einen freien Text oder Dateien. Die Inhalte werden als Kopie verschlüsselt; spätere Änderungen am Original gehen
nicht mit.

**Optionen, frei kombinierbar:**

| Option | Wie | Schützt gegen |
|---|---|---|
| **Ablaufdatum** | Der Server löscht Chiffrat und Metadaten zum Zeitpunkt; Standard 7 Tage, Maximum per Richtlinie | Links, die ewig in Postfächern liegen |
| **Maximale Abrufe** | Der Server zählt Auslieferungen und löscht danach; Standard 1 | Weiterleiten, spätere Funde |
| **Passwort** | Fließt in die Verschlüsselung ein (siehe unten). Wird getrennt übermittelt, z. B. per Anruf oder SMS | Link gerät allein in falsche Hände |
| **E-Mail-Bestätigung (Phase 3, optional)** | Der Absender nennt beim Erstellen eine Adresse; dorthin geht ein 6-stelliger Code, den der Empfänger auf der Seite eingibt (spec/18 §10) | Weitergeleiteter Link |
| **Sofort widerrufen** | Absender löscht den Link in der App | Irrtum |

**Kryptografie:**
- Der Link hat die Form `https://share.<instanz>/s/<id>#<K_link>`. `K_link` hat 256 Bit und steht nur im Fragment.
  Browser senden das Fragment nie an den Server.
- **Ohne Passwort** wird der Inhalt unter einem Schlüssel aus `K_link` verschlüsselt: AES-256-GCM mit derselben
  UtC-Konstruktion wie CAEAD, alles über WebCrypto (Review A13).
- **Mit Passwort** ist der Schlüssel `HKDF(K_link ‖ PBKDF2-SHA-256(Passwort, salt, 600 000 Runden))`. Die Parameter
  stehen fest im Format und nicht in der Antwort des Servers (R5). Weil der Server `K_link` nie sieht, kann er das
  Passwort auch offline nicht raten. Wer nur den Link hat, braucht das Passwort und umgekehrt. PBKDF2 statt Argon2id,
  weil die Seite so ohne fremden Code auskommt.
- **E-Mail-Bestätigung** (Phase 3, optional, spec/18 §10): Der Server speichert die Adresse nur verschlüsselt unter
  einem Schlüssel aus dem Link und keine Hashes davon. Den Schlüssel bekommt er erst, wenn jemand auf der Seite einen
  Code anfordert; dann könnte ein böswilliger Server die Adresse lesen. Die Bestätigung setzt nur der Server durch,
  am Schutz des Inhalts ändert sie nichts.
- Der Inhalt ist gegen Änderungen durch den Server geschützt: Ohne `K_link` kann er kein gültiges Chiffrat erzeugen.

**Ehrlich dokumentiert, was der Server durchsetzt:** Ablauf, Abrufzahl und E-Mail-Bestätigung sind Zugangsregeln des
Servers. Gegen einen ehrlichen Server und gegen Dritte, die den Link finden, wirken sie voll. Ein bösartiger Server
könnte sie ignorieren, käme aber trotzdem nicht an den Inhalt, weil ihm `K_link` fehlt. Kryptografisch hart sind nur
Link-Schlüssel und Passwort.

**Die Empfängerseite ist die einzige Webseite von Symbolon.** Wer kein Konto hat, braucht einen Browser. Damit gilt hier
genau das Problem aus R10: Die Seite liefert der Server. Ein bösartiger Server könnte manipuliertes JavaScript
schicken und `K_link` abgreifen. Der Schaden bleibt auf diesen einen geteilten Inhalt begrenzt. Maßnahmen:
- **Eigener, optionaler Dienst `symbolon-share`**, getrennt vom API-Server, auf eigener Subdomain. Er liefert nur statische
  Dateien und leitet drei Endpunkte an die API weiter. Wer keine Links nach außen braucht, installiert ihn nicht (1.1).
- Winzige Seite ohne Framework und ohne Abhängigkeiten: nur WebCrypto und ein kleiner eigener CBOR-Leser, strikte
  CSP, Subresource Integrity, keine Drittinhalte.
- Reproduzierbarer Build; der Hash jeder Version steht im Repo und in den Release-Notes. Wer misstrauisch ist, kann
  die ausgelieferte Seite gegen den Hash prüfen.
- Hat der Empfänger Symbolon installiert, öffnet die App den Link selbst (Universal Links bzw. App Links), dann ohne
  Webseite.

**Weitere Regeln:**
- Pro Link sieht der Absender jeden Abruf mit Zeitpunkt und ob die E-Mail-Bestätigung erfolgreich war. IP-Adressen
  werden nicht gespeichert.
- Team-Richtlinien können Links verbieten, Passwort oder E-Mail-Bestätigung vorschreiben und Ablauf sowie Abrufe
  begrenzen.
- Der Versand der Codes läuft nicht im API-Server, sondern in einem eigenen, standardmäßig nicht installierten Dienst
  `symbolon-mailer` mit eigener Datenbankrolle und eigenem Netz (nur Postgres und ein SMTP-Server mit TLS). Der
  API-Server bleibt ohne ausgehenden Verkehr und ohne SMTP-Code.
- Die umgekehrte Richtung, also Externe schicken dir etwas, regeln die Anfrage-Links (7.9).

### 7.9 Anfrage-Links: Externe schicken dir ein Secret (Phase 3)

Verschoben in Phase 3 (Review M3), umgesetzt in AP 3.9 (spec/18, Modell M7). Standardmäßig aus; der Betreiber
schaltet sie mit `SYMBOLON_REQUEST_LINKS=on` ein.

Statt jemanden zu bitten, ein Passwort per Mail oder Chat zu schicken, schickst du einen Anfrage-Link. Typische Fälle:
Kunde übergibt Zugangsdaten, Dienstleister schickt einen API-Key, Familienmitglied ohne Konto schickt die PIN des
Routers.

**Ablauf:**
1. Du legst die Anfrage in der App an: Zweck („Zugang zum Kundenserver“), welche Felder du brauchst
   (Benutzername, Passwort, Notiz, Datei), Ziel-Tresor, Ablauf und Anzahl der Einreichungen (Standard: 7 Tage, eine).
2. Die App erzeugt für diese Anfrage ein eigenes Schlüsselpaar. Den privaten Schlüssel und den Ziel-Tresor wickelt sie
   unter deinem Kontoschlüssel; der Server kennt den Ziel-Tresor nicht. Zweck, Felder **und den öffentlichen
   Schlüssel** verschlüsselt sie mit einem Schlüssel, der nur im Fragment des Links steht. Der Server sieht also nicht
   einmal den öffentlichen Schlüssel und kann ohne den Link nichts einreichen.
3. Der Link enthält im Fragment außerdem einen **Hash über Bedingungen, öffentlichen Schlüssel und Felder** (Pin). Die
   Einreichungsseite prüft alles dagegen. Ein bösartiger Server kann deshalb weder einen eigenen Schlüssel
   unterschieben noch Zweck, Felder, Ablauf oder Anzahl ändern, auch dann nicht, wenn er den Link kennt.
   **Post-Quanten:** Die Seite verschlüsselt mit X25519 (HPKE), weil WebCrypto im November 2026 ML-KEM nur hinter
   Schaltern in Chrome und Firefox kennt und Safari gar nicht; fremder Gitter-Code auf dieser einzigen Webseite
   wäre die größere Gefahr (Entscheidung 2026-11-24). Wer gespeicherte Einreichungen später mit einem Quantenrechner
   angreift, braucht zusätzlich den Link. Ein hybrides Verfahren kommt, sobald alle Browser es von Haus aus können.
4. Der Externe füllt die Felder aus. Die Seite verschlüsselt im Browser direkt an deinen Anfrage-Schlüssel. Der Server
   sieht nur Chiffrat.
5. Du bekommst eine Meldung. Die Einreichung landet in einem Posteingang; du prüfst sie und übernimmst sie per Klick
   in den Ziel-Tresor. Danach löscht der Server das Chiffrat, und die App verwirft den Anfrage-Schlüssel.

**Optionen:** dieselben wie bei Freigabe-Links: Ablauf, maximale Einreichungen (bis 10), sofort widerrufen und ein
optionales Passwort. Lesen kann ein Einreichender ohnehin nichts; das Passwort schützt Zweck und Feldnamen vor Leuten,
die den Link nur sehen, und verhindert Einreichungen ohne Passwort. Optional verlangt der Server zusätzlich einen
Code, der an eine vom Anfragenden genannte Adresse geht (spec/18 §10, wie bei Freigabe-Links).

**Grenzen, ehrlich benannt:**
- **Wer einreicht, ist nicht kryptografisch bewiesen.** Jeder mit dem Link kann etwas einreichen, auch der Server
  selbst, denn er kennt den öffentlichen Schlüssel. Die App zeigt Einreichungen deshalb als „nicht bestätigt“. Wichtige
  Werte sollte man über einen zweiten Weg gegenprüfen, etwa per Rückruf. Die E-Mail-Bestätigung erschwert nur
  Missbrauch durch Dritte, die den Link finden.
- Wie bei Freigabe-Links liefert der Server die Webseite aus. Ein manipulierter Server könnte dort ein Formular
  ausliefern, das den Klartext abgreift. Der Schaden ist auf diese eine Einreichung begrenzt. Es gelten dieselben
  Maßnahmen wie in 7.8 (eigener Dienst `symbolon-share`, winzige reproduzierbare Seite, App öffnet den Link, falls
  installiert).
- Dateien werden wie Anhänge in Stücken verschlüsselt; die Größe ist per Richtlinie begrenzt.

## 8. Secret Store

### 8.1 Modell

- **Projekt → Umgebung (dev/stage/prod) → Secret.** Technisch ist das ein Tresor vom Typ `secrets` mit
  Schlüssel-Wert-Einträgen, Versionen und Referenzen.
- **Referenzen:** `symbolon://homelab/api-gateway/PAYMENT_API_KEY` oder mit Version (`…@3`).
- Menschen und Maschinen nutzen dasselbe Modell, dieselben Logs und dieselben Prüfungen.

### 8.2 Maschinenidentitäten

- **Die Maschine erzeugt ihren Schlüssel selbst,** möglichst im TPM (`systemd-creds` oder ein TPM-Schlüssel) oder als
  Datei mit Rechten 0600.
- **Ein Mensch nimmt sie auf:** `symbolon machine approve web-01` zeigt den Fingerabdruck (28 Zeichen, 140 Bit), den
  die Maschine bei `machine init` ausgegeben hat. Der Admin vergleicht, signiert die Freigabe im Tresor-Log und schickt
  TK per Signcryption an das Bündel der Maschine, nur für die Tresore, die sie braucht (Rolle `read`). `approve`
  öffnet dafür zuerst das Maschinenfenster des Kontos; nur solange es offen ist, nimmt der Server Anfragen neuer
  Maschinen an (OI-301, spec/05 MA-7).
- **Vertrauensanker der Maschine:** Bei `machine init` bekommt sie den Fingerabdruck des Tresor-Eigentümers. Damit
  prüft sie das Tresor-Log selbst.
- **Anmeldung beim Server:** signierte Challenge mit kurzlebigem Token. Den Klartext entschlüsselt die Maschine selbst;
  E2E bleibt also erhalten.
- Ein eigener Tresor pro Dienst bzw. Umgebung. Dann wirkt sich ein Schlüsselentzug genau auf einen Dienst aus.

### 8.3 Integration

| Werkzeug | Weg |
|---|---|
| Shell, Skripte | `symbolon run --env prod -- cmd` (Umgebungsvariablen), `symbolon read <ref>`, `symbolon inject -i tpl -o datei` (Rechte 0600, tmpfs) |
| systemd | `ExecStartPre=symbolon inject … -o /run/credentials/…` bzw. `LoadCredential=`. Lokal zwischengespeichert ist das Chiffrat, verschlüsselt mit dem Maschinenschlüssel, damit Dienste auch ohne Server starten |
| Podman | `shell`-Secret-Treiber von Podman ruft `symbolon read` auf. Das passt direkt zu den Quadlets im Homelab |
| SSH (Phase 2, Zertifikate Phase 4) | `symbolon ssh-agent` (Schlüssel im Tresor, Bestätigung pro Nutzung); SSH-Zertifikate über den Broker in Phase 4 |
| Git (Phase 2) | Commit-Signatur mit SSH-Schlüssel aus dem Agenten (`symbolon ssh git-setup`) |
| Kubernetes | `symbolon-eso` als Maschine im Cluster hinter dem Webhook-Provider des External Secrets Operators (spec/21, `docs/kubernetes.md`); kein eigener Controller, kein Zugriff auf die Kubernetes-API |
| CI (Forgejo Actions im Homelab, GitHub Actions) | siehe 8.4 |

### 8.4 Der Zielkonflikt: Workload Identity, dynamische Secrets und E2E

Für flüchtige Workloads wie CI-Jobs ist OIDC ideal: Die Plattform bescheinigt „Ich bin Job X in Repository Y“. Damit
weist sich der Job aber nur gegenüber dem Server aus. Bei E2E-Verschlüsselung kann der Server ihm keinen Klartext
geben. Dasselbe gilt für dynamische Secrets (Datenbanknutzer auf Zeit, SSH- und PKI-Zertifikate): Irgendwer muss den
Schlüssel halten.

**Lösung: ein optionaler `symbolon-broker`.** Ein eigener Dienst in einer eigenen Vertrauenszone, z. B. eine gehärtete VM
mit TPM. Er ist ein Mitglied mit Maschinenidentität und hat Zugriff auf genau die Tresore, für die er freigegeben ist.
Er prüft OIDC-Tokens und gibt Secrets kurzlebig per TLS heraus; außerdem erzeugt er dynamische Secrets. Damit hat man
an dieser Stelle ein Modell wie bei Vault, aber bewusst gewählt, eng begrenzt und im Tresor-Log sichtbar. Wer nur
langlebige Maschinen hat, braucht den Broker nicht.

### 8.5 Audit und Rotation

- **Server:** Er protokolliert jeden Abruf (wer, welcher Eintrag, wann, von welchem Gerät) in einem verketteten,
  nur anhängenden Log und exportiert es an das vorhandene Logging bzw. Lagebild. Grenze: Was im lokalen Cache eines
  Clients liegt, sieht der Server bei erneutem Lesen nicht. Maschinen holen deshalb standardmäßig live und cachen nur
  als Ausfallreserve.
- **Rotation:** Ablaufdatum pro Secret mit Erinnerung, Rotations-Hooks über den Broker, und „Wer hat diese Version
  zuletzt gelesen?“

## 9. Clients und Stack

### 9.1 Kernbibliothek

Alles Sicherheitskritische steht **einmal** in einer Kernbibliothek: Krypto, Format, Prüfung der Logs, Sync-Logik,
Prüfung von Rollen und Signaturen. Die Oberflächen sind dünn und sehen nur fertige, geprüfte Objekte.

**Go oder Rust für den Kern?**
- **Go (Empfehlung für den Anfang):** gleiche Sprache wie Server und CLI. Die Standardbibliothek deckt die Krypto fast
  vollständig ab (HKDF, ML-KEM, HPKE, Ed25519, ChaCha20-Poly1305), und es gibt wenige Abhängigkeiten. Mobile über
  `gomobile`-Bindings, Browser über WASM. Schwächen: Das WASM ist groß (einige MB). Speicher lässt sich wegen des
  Garbage Collectors nur begrenzt sicher löschen. `gomobile` ist hakelig.
- **Rust:** in diesem Bereich Standard (Bitwarden SDK, 1Password Core). Kleineres WASM, gute Bindings mit UniFFI für
  Swift und Kotlin, genauere Kontrolle über Speicher. Kostet eine zweite Sprache.
- **Vorgehen:** Phase 1 (Server und CLI) in Go. Weil es keinen Web-Tresor gibt und die Erweiterung über die
  Desktop-App läuft, **braucht es kein WASM**: Der Kern läuft auf dem Desktop nativ in Go. Offen bleibt nur
  `gomobile` für iOS und Android. Vor Phase 3 kommt dafür eine Machbarkeitsprobe; ist sie schlecht, wird der Kern nach
  Rust portiert. Die Spezifikation und die Testvektoren aus Phase 0 machen das zu einer Fleißarbeit statt zu einem
  Risiko.

### 9.2 Browser: Erweiterung statt Web-Tresor

- **Kein Web-Tresor** (entschieden). Damit entfällt R10 komplett: Kein Code mit Zugriff auf Secrets kommt bei jedem
  Aufruf frisch vom Server.
- **Die Browser-Erweiterung (MV3; Chrome, Edge, Firefox, Safari) ist eine dünne Oberfläche.** Sie spricht per Native
  Messaging mit der Desktop-App, so wie es 1Password macht:
  - Schlüssel, Kern und Entsperren liegen in der Desktop-App.
  - Die Erweiterung bekommt nur die Einträge, die sie gerade zum Ausfüllen braucht.
  - Vorteile: kein Krypto-Kern im Browser, kein WASM. Eine kompromittierte Erweiterung sieht nur, was angefragt wurde,
    nie den ganzen Tresor oder AK. Ein Entsperren gilt für alle Browser.
  - Die Desktop-App prüft die Herkunft der Erweiterung: Manifest mit festen Erweiterungs-IDs und Signaturprüfung des
    aufrufenden Browsers, wo das Betriebssystem es erlaubt.
- **Passkeys und PRF im Browser** gehen ohne Web-Tresor ohnehin nicht direkt. Die Anmeldung per Passkey übernimmt die
  Desktop-App über die Plattform-APIs mit der RP-ID des Kontos, Standard `symbolon.space` (5.1, 9.5).
- **Passkeys fremder Seiten** speichern und benutzen die Apps selbst (spec/29): auf Android über die Schnittstelle des
  Betriebssystems, am Computer über die Erweiterung auf Seiten, die man dafür einschaltet. Anbieter für iOS und macOS
  kommen nach 1.0.
- **Keine eigene Admin-Weboberfläche.** Die Admin-Funktionen (Einladungen, Mitglieder, Gruppen, Rollen, Richtlinien,
  Geräte, Audit-Log) stecken in der Desktop-App, die wichtigsten zusätzlich in den mobilen Apps. Fast jede Admin-Aktion
  braucht ohnehin eine Signatur mit dem Schlüssel des Admins, und der liegt in der App. Betrieb der Instanz
  (Einrichten, Backup, Wartung) läuft über die CLI `symbolon-admin` auf dem Server.
  - Folge: **Der Server liefert kein HTML aus.** Ohne Weboberfläche gibt es serverseitig kein XSS, kein CSRF und keine
    Session-Cookies.
- **Oberfläche: React mit TypeScript**, eine gemeinsame Codebasis für die Erweiterung und die Desktop-App. Stack und
  Regeln kommen aus go-rls-template (12.1): React 19, Vite, shadcn/ui bzw. Radix, Tailwind und TanStack Query. pnpm
  mit Wartezeit und ohne Install-Skripte, Trusted Types, kein rohes HTML, axe-Tests.
- **Mobil bleibt nativ** (SwiftUI, Kotlin). React Native lohnt sich nicht: Autofill- und Passkey-Erweiterungen müssen
  nativ sein, und die AutoFill-Erweiterung unter iOS hat enge Speichergrenzen.

### 9.3 Apps

**Desktop (macOS, Windows, Linux): Wails.** Go-Kern nativ, Oberfläche im Webview des Systems, eine Codebasis. Die
Desktop-App ist auf dem Desktop der zentrale Client:
- Schlüssel im TPM bzw. in der Secure Enclave, Entsperren mit Windows Hello, Touch ID oder Polkit/PIN
- Brücke für die Erweiterung; SSH-Agent mit Bestätigungsdialog (Phase 2)
- Geräte-Kopplung, Admin-Bestätigungen; Auto-Type in Desktop-Programmen ab Phase 4

**Worauf die Desktop-App läuft:**
- Ein einziges natives Go-Programm pro Betriebssystem. Kern, Schlüsselverwaltung, Sync und Prüfungen laufen direkt in
  Go.
- Die React-Oberfläche läuft im Webview, den das System mitbringt:
  - macOS: WKWebView
  - Windows: WebView2 (Edge/Chromium, bei Windows 11 dabei)
  - Linux: WebKitGTK
- Oberfläche und Go sprechen über die Wails-Bindings im selben Prozess, ohne HTTP und ohne offenen Port.
- Es ist kein Node.js und kein mitgeliefertes Chromium dabei wie bei Electron. Dadurch ist die Lieferkette deutlich
  kleiner.

**Regeln für die Webview:**
- Sie lädt nur die eingebetteten Dateien, keine fremden Inhalte; Navigation nach außen ist gesperrt.
- DevTools sind im Release aus, CSP und Trusted Types wie in der Erweiterung.
- Die Bindings stellen **nur schmale Funktionen** bereit, etwa „Eintrag X anzeigen“, „Passwort kopieren“, „Freigabe
  signieren“, und nie „alles entschlüsseln“. Wer die Webview übernimmt, soll damit möglichst wenig anfangen können.

**Native Messaging:**
- Der Browser startet den Native-Messaging-Host als eigenen kleinen Prozess über stdio. Das ist ein Go-Helfer, der
  sich per Unix-Socket bzw. Named Pipe mit der laufenden App verbindet. Beide Seiten prüfen den Partner (Peer-UID bzw.
  Prozess-Signatur).
- Erweiterung und App verbinden sich einmal per Bestätigung in der App und vereinbaren dabei einen
  **Zuordnungsschlüssel**. Jede Nachricht ist damit authentisiert. Eine fremde Erweiterung oder ein fremder Prozess
  kommt so nicht an Einträge.
- Den SSH-Agenten (Phase 2) stellt die App über einen eigenen Socket bzw. eine Named Pipe bereit.

**Bekannte Schwächen:**
- Unter Linux kommt WebKitGTK von der Distribution; seine Sicherheitsupdates hängen an ihr.
- Bei Wails vor dem Start prüfen, ob v3 stabil ist oder ob v2 genommen wird.
- Die Alternativen wären Tauri (Rust), Electron (große Lieferkette) oder drei native Apps (dreifacher Aufwand). Bei
  einem Go-Kern ist Wails die naheliegende Wahl.

Damit rückt die Desktop-App von „später“ in **Phase 2**. Sonderfall macOS: Für systemweites Autofill und als
Passkey-Anbieter in Safari und anderen Apps braucht es eine native **Credential Provider Extension** in Swift. Sie
lässt sich mit iOS teilen.

**Mobil:** auf iOS die **AutoFill Credential Provider Extension** (Passwörter, Passkeys, TOTP), auf Android ein
**Credential-Manager-Provider**. Deshalb **SwiftUI und Kotlin/Compose mit dem Kern als Bibliothek**. React Native oder
Flutter bringen hier nichts, nur zusätzliche Lieferkette.

### 9.4 CLI

Go, eine Binärdatei. Funktionen (Bedienung: `docs/cli.md`):
- Konto: `init` (mit Recovery-Codes), Kopplung per eingetipptem Code (`pair`, `pair --accept`), `recover`,
  Kopf-Bestätigung (`confirm`), `devices` (Entfernen mit Rotation), `status`. Security-Key mit `hmac-secret` über
  CTAP2 (eigene Go-Implementierung, RP-ID des Kontos): `passkey add`, `unlock --key`; keine Übergabe an den
  Browser.
- Einträge: `item add|get|list|edit|rm`, `totp`
- Secrets: `vault create|list`, `run`, `read`, `inject`; Ändern über `item edit --vault`
- Maschinen: `machine init|approve|accept|status`
- Import und Export; `ssh-key`, `ssh-agent` und `ssh git-setup` ab Phase 2

### 9.5 Plattformen und Passkey-PRF

Die Angaben sind vorläufig und werden in Phase 0 auf echten Geräten geprüft (PRF-Matrix, nativer RP-ID-Spike). Alle
Passkeys nutzen die RP-ID des Kontos, standardmäßig `symbolon.space`.

| Plattform | Anmeldung und Entschlüsseln | Schlüssel im Gerät | Autofill |
|---|---|---|---|
| macOS | Passkey mit PRF über AuthenticationServices (iCloud-Schlüsselbund oder Hardware-Key) | Secure Enclave | Erweiterung über die Desktop-App; Credential Provider Extension (Swift) |
| iOS | Passkey mit PRF (iCloud-Schlüsselbund oder Hardware-Key über NFC/USB) | Secure Enclave | Credential Provider Extension |
| Windows | Windows Hello bzw. `webauthn.dll`. PRF-Unterstützung prüfen, sonst Hardware-Key mit `hmac-secret` oder Kopplung | TPM | Erweiterung über die Desktop-App, Auto-Type ab Phase 4 |
| Linux | **Kein Plattform-Passkey.** Hardware-Key mit `hmac-secret` über CTAP2 (USB, eigene Go-Implementierung), oder Kopplung per Code mit Handy bzw. anderem Gerät | TPM (falls vorhanden), sonst Secret Service mit Rechner-PIN | Erweiterung über die Desktop-App, Auto-Type ab Phase 4 (Wayland über das RemoteDesktop-Portal, spec/25; X11 offen) |
| CLI (alle) | Security-Key mit `hmac-secret` oder Kopplung per Code | wie das Betriebssystem | – |
| Android | Passkey mit PRF über Credential Manager (Google Password Manager oder Hardware-Key) | StrongBox bzw. Keystore | Credential-Manager-Provider, Autofill-Dienst |

Der kleinste gemeinsame Nenner ist die **Gerätekopplung per Code** (5.2). Sie funktioniert überall, auch in der CLI,
deshalb kommt sie in Phase 1 (getippt; QR mit demselben Code folgt mit den Apps). PRF ist die bequeme Abkürzung, wo es
geht; Geräte, die so dazukommen, bestätigt ein vorhandenes Gerät (5.2).

## 10. Server

- **Go nach go-rls-template (12):** Connect/Protobuf, sqlc mit pgx, goose, dazu `go-webauthn`. **Reine API ohne
  HTML.** Zustandslos, dadurch beliebig
  neu startbar.
- **Postgres-Tabellen:**
  - `accounts`, `credentials` (WebAuthn-Public-Keys), `account_log`, `envelopes` (Umschläge an Autoritäten und
    Mitglieder), `wraps` (Schlüsselbund, Identitäten, AK-Kette), `pairing_sessions`, `gossip`
  - `orgs`, `org_log`, `vaults`, `vault_log`, `vault_heads`
  - `items` und `item_revisions` (Kopf und Chiffrat)
  - `attachments`, `shares`, `machines`, `audit_log`, `sessions`
- **Tiefenverteidigung:** wie im Template. `app_owner` und `app_rw` sind getrennt, RLS mit `FORCE` auf jeder Tabelle,
  Audit nur anhängend. Die Privilegien je RPC und die Zugriffsmatrix gelten für Blobs und Metadaten.
  Backups enthalten nur Chiffrat, aber die Metadaten bleiben sensibel.
- **Sync:** pro Tresor eine Kette signierter Köpfe. Clients holen Log-Einträge, Köpfe und Blobs ab ihrem letzten
  Stand. Server-Sent Events melden nur „Tresor X hat einen neuen Kopf“. Pro Kopf-Position nimmt der Server genau einen
  Schreibvorgang an; der andere Client setzt neu auf. Beide Revisionen bleiben im Verlauf.
- **Schutz vor Rollback und Löschen (R9, R14):**
  - Der Kopf des Tresors ist vom Schreiber signiert. Er enthält einen Zähler, den Hash des vorigen Kopfes, die Position
    im Tresor-Log und einen flachen Hash über alle Einträge (ID, Revision, Hash). Ein Client nimmt nur Köpfe an, die
    seinen letzten bekannten Kopf fortsetzen.
  - Selektives Löschen oder Zurücksetzen einzelner Einträge fällt damit immer auf.
  - Ein **vollständiges** Rollback auf einen älteren, gültig signierten Stand erkennt nur ein Client, der sich einen
    neueren Stand gemerkt hat (Client-Zustand, spec 07). Abhilfe für neue Geräte:
    - Bei der Kopplung gibt das alte Gerät seinen bekannten Stand mit.
    - Geräte, die per Passkey oder Recovery-Code dazukommen, bleiben unbestätigt, bis ein eigenes Gerät ihren Stand
      bestätigt (5.2).
    - Die eigenen Geräte gleichen ihre Stände ab Phase 1 laufend ab.
    - Später (Phase 4) tauschen Clients Köpfe mit Kontakten oder einem Zeugen aus.
  - Restgrenze: Nach einem Totalverlust aller Geräte kann ein entferntes Gerät zusammen mit dem Server einen alten oder
    gegabelten Stand zeigen. Dann entscheidet der Nutzer anhand der angezeigten Geschichte der Autoritäten.
- **Härtung des Servers (Phase 1):** kein ausgehender Verkehr, systemd-Sandbox, Root-Dateisystem nur lesbar.
  Einzige, abschaltbare Ausnahme (Phase 3, spec/17): Pings ohne lesbaren Inhalt an die Push-Herkünfte, die der Betreiber
  ausdrücklich nennt; am besten ein eigener ntfy hinter demselben Reverse Proxy, dann bleibt es beim internen Netz.
- **Schutz der Endpunkte:**
  - Rate Limits auf Anmeldung, Kopplung, Wiederherstellung und Freigabe-Links
  - Keine Admin-Funktion „Tresor ansehen“, weil es nichts anzusehen gibt
  - Admins können sperren und löschen, aber nicht lesen

## 11. Anwendungsfälle und Funktionsumfang

Mit ✚ markiert: im ersten Entwurf gefehlt. Phasen nach dem Review von Entwurf 0 (Abschnitt D) und dem
Umsetzungsplan.

**Einzelne Person**

| Anwendungsfall | Phase |
|---|---|
| Logins, Notizen, TOTP, Karten, Identitäten, eigene Felder | 1 |
| ✚ Weitere Eintragstypen: SSH-Schlüssel, API-Keys, WLAN, Lizenzen, Bankverbindungen, Seed-Phrasen, Dokumente | 1–2 |
| Passwortgenerator, Passwortverlauf, Versionen | 1 |
| Import (Bitwarden, 1Password, KeePass, CSV); Export verschlüsselt oder im Klartext (mit erneuter Bestätigung) | 1 |
| Offline-Zugriff über einen verschlüsselten lokalen Cache | 1 |
| Browser-Erweiterung: Autofill, Speichern beim Anmelden | 2 |
| Passkeys fremder Seiten: Android (Browser) und Browser-Erweiterung (spec/29); Anbieter für iOS und macOS nach 1.0 | 5 |
| Anhänge | 2 |
| Passwort-Gesundheit (schwach, mehrfach, alt); Leak-Prüfung über HIBP mit k-Anonymität (umgesetzt, spec/10) | 2 |
| ✚ Hinweise „Diese Seite kann Passkeys oder 2FA“, aus öffentlichen Verzeichnissen und lokal abgeglichen (Mechanismus umgesetzt; vollständige Listen offen, OI-63) | 2 |
| ✚ E-Mail-Aliase bei der Registrierung erzeugen (Anbindung an Alias-Dienste) | 3 |
| iOS- und Android-App mit Autofill und Passkey-Anbieter | 3 |
| ✚ Autofill in Desktop-Programmen (Auto-Type wie bei KeePassXC), über die Desktop-App | 4 |
| Credential Exchange (FIDO CXP/CXF) für den Umzug von und zu anderen Managern | 3 |
| Mehrere Konten pro Client (privat, Arbeit) | 3 |
| ✚ Reisemodus: ausgewählte Tresore vorübergehend von den Geräten entfernen | 4 |

**Teilen und Zusammenarbeit**

| Anwendungsfall | Phase |
|---|---|
| Geteilte Tresore, einzelne Einträge teilen | 2 |
| ✚ Gruppen als Mitgliederlisten, im Client zu direkten Freigaben aufgelöst (7.5) | 2 |
| ✚ Familie als Organisation mit Familien-Tresor | 2 |
| Freigabe-Links für Externe mit Ablauf, maximalen Abrufen und optionalem Passwort (7.8) | 2 |
| E-Mail-Bestätigung für Freigabe-Links (mit SMTP) | 3 |
| Anfrage-Links: Externe schicken ein Secret verschlüsselt in deinen Posteingang (7.9) | 3 |
| ✚ Befristete Freigaben, Zugriffsanfragen, Break-Glass (7.7) | 3 |
| Notfallzugriff und digitaler Nachlass, mit Wartezeit und Widerspruch | 3 |
| ✚ Rotationsliste nach Entzug oder Austritt („diese Passwörter ändern“) | 2 |

**Organisation und Admin**

| Anwendungsfall | Phase |
|---|---|
| Admin-Funktionen in der Desktop-App (Nutzer, Gruppen, Richtlinien, Geräte, Audit); Betrieb der Instanz über `symbolon-admin` | 2 |
| ✚ Admin-Quorum, signierte Richtlinien, optionale externe CA (7.6) | 3 |
| ✚ Ein- und Austritt: Konto anlegen bzw. sperren, Freigaben entziehen, Rotationsliste | 3 |
| ✚ Verzeichnis-Anbindung (LLDAP, SCIM), die nur Vorschläge macht | 4 |
| ✚ Benachrichtigungen per UnifiedPush (ntfy) bzw. APNs-Relais: nur „es gibt Neues“, ohne Art des Ereignisses (Ausnahme: die Anfrage eines KI-Agenten, lesbar nur für die eigenen Geräte); was neu ist (neues Gerät, Schlüsselwechsel, Freigabe, Break-Glass), zeigt erst der Sync (spec/17) | 3 |
| ✚ Konto löschen, vollständiger Datenexport (DSGVO) | 2 |
| ✚ Icon-Proxy ohne Kontobezug | 3 |

**Secrets und Maschinen**

| Anwendungsfall | Phase |
|---|---|
| Projekte und Umgebungen, Referenzen, Versionen | 1 |
| CLI mit `run`, `read`, `inject`; Maschinenidentitäten mit Freigabe durch einen Menschen | 1 |
| systemd, Podman-Secret-Treiber, Cache für den Ausfall des Servers | 1 |
| ✚ Lokale Entwicklung: Ersatz für `.env`-Dateien (`symbolon run` in einem Projektordner mit `.symbolon.toml`) | 1 |
| SSH-Agent, Git-Signatur | 2 |
| Audit pro Abruf, Ablaufdatum, Rotations-Erinnerung | 2 |
| ✚ Secret-Scanning: Klartext-Secrets in Repos und Konfigurationen finden (z. B. über gitleaks) und in Tresore überführen | 3 |
| Kubernetes (Provider für External Secrets) | 4 |
| CI über OIDC, dynamische Secrets, SSH- und PKI-Zertifikate, alles über den Broker | 4 |

**✚ KI-Agenten** (neu)

Agenten wie Claude Code, MCP-Server oder Automatisierungen brauchen Zugangsdaten. Sie sollen sie aber nie dauerhaft
oder vollständig bekommen.

| Anwendungsfall | Phase |
|---|---|
| Agent als eigene Maschinenidentität mit eigenem, kleinem Tresor und kurzer Gültigkeit | 2 |
| Freigabe pro Nutzung: Push auf das Handy „Agent X will `forgejo-token` lesen“ → Bestätigen per Passkey oder Biometrie | 3 |
| `symbolon run` übergibt das Secret nur an den Kindprozess, nie an den Kontext des Agenten. Das Modell sieht keinen Klartext | 2 |

**Betrieb**

| Anwendungsfall | Phase |
|---|---|
| Backup und Wiederherstellung des Servers (enthält nur Chiffrat); verschlüsselter Offline-Export | 1 |
| Zwangsmigration zwischen Formatversionen (Migrationsrahmen) | 1 |
| Härtung des Servers (kein ausgehender Verkehr, Sandbox, Root nur lesbar) | 1 |
| Releases zusätzlich mit Offline-Hardware-Schlüssel signiert | 1 |
| Auto-Update mit TUF | 2 |
| Post-Quanten-Signaturen (hybrid) | 1 (ab v1) |
| Transparenz-Log, Abgleich der Köpfe mit Kontakten oder Zeugen | 4 |

## 12. Entwicklungsprozess: Basis go-rls-template

Grundlage ist dein Konzept [go-rls-template](https://github.com/WayneNani/go-rls-template), Stand 2026-11-22. Es ist
für Business-Apps gebaut, in denen **der Server vertrauenswürdig ist**: Die Datenbank entscheidet über Zugriffe, die
Identität kommt von einem OIDC-IdP, der Server liefert die React-SPA aus. Beim Passwortmanager ist das Vertrauen
umgekehrt: **Der Server ist der Angreifer.** Deshalb übernehmen wir die Arbeitsweise fast vollständig. Drei Säulen
werden umgedreht, und für Krypto und native Apps kommen Regeln dazu.

### 12.1 Unverändert übernommen

- **Contract first:** Connect und Protobuf. Jede RPC deklariert ihr Privileg, ohne Deklaration wird sie abgelehnt.
  Dazu protovalidate für jedes Feld und Validierung erst nach der Autorisierung.
- **Zugriffsmatrix als ausführbare Spezifikation** (`docs/access-matrix.md` plus `matrix_test.go`). Die Personas
  werden passend ersetzt, etwa Familienmitglied, Team-Leser, Team-Admin, Maschine und entferntes Mitglied.
- **Postgres:**
  - RLS mit `FORCE` auf jeder Tabelle; die App-Rolle besitzt nichts
  - Audit-Log nur anhängend, auch für Superuser, über Trigger
  - Invarianten-Tests, Spalte `version` gegen verlorene Updates (passt direkt zu den Revisionen der Einträge)
  - Timeouts für Statements und Locks, Migrationen unveränderlich, squawk
- **Struktur:** DB-Zugriff nur über `internal/store`, Routen nur in `cmd/server` (depguard, forbidigo). Generischer
  Fehler an den Client, Details mit Request-ID ins Log.
- **Telemetrie** ohne E-Mails, Tokens oder Argumente, mit Redaction.
- **Lieferkette:**
  - Go-Werkzeuge in `go.mod` gepinnt; pnpm mit 7 Tagen Wartezeit und ohne Install-Skripte
  - Images und Actions per Digest bzw. SHA, Renovate
  - `govulncheck`, `pnpm audit`, gitleaks, actionlint, zizmor
  - Release nur mit allen CI-Gates, mit SBOM, cosign-Signatur und Provenance
- **Frontend-Regeln:**
  - Stack: React 19, Vite, shadcn/ui bzw. Radix, Tailwind, TanStack Query
  - Kein rohes HTML, Trusted Types, kein `unsafe-inline`, CSP-Nonce
  - Backend nur über `src/lib/api.ts`
  - Playwright mit axe auf jedem Bildschirm
- **Review:** CODEOWNERS bzw. Ruleset für sicherheitsrelevante Pfade, Rate Limits.

### 12.2 Umgedreht

| Template | Passwortmanager | Grund |
|---|---|---|
| **Anmeldung über OIDC-IdP**, Rollen aus IdP-Gruppen | **Eigenes WebAuthn mit PRF** im Server (`go-webauthn`). OIDC höchstens als *zusätzliche* Hürde pro Organisation, z. B. „Team-Konten müssen auch durch Authelia“. Nie als Schlüsselquelle. IdP-Gruppen schlagen Mitgliedschaften nur vor (7.5) | PRF muss beim Client ankommen. Ein IdP, der Logins ausstellt, wäre ein weiterer Vertrauensanker |
| **Die Datenbank entscheidet** (RLS als maßgebliche Autorisierung) | **Der Client entscheidet** über Inhalte: Signaturen, Logs, Schlüssel. RLS und Privilegien sind die *zweite* Schicht. Sie bestimmen, wer welche Blobs abrufen und schreiben darf, und begrenzen so Metadaten und Missbrauch | Bösartiger Server (Abschnitt 2). Die RLS-Matrix bleibt nützlich, ist aber nicht mehr die Sicherheitsgrenze |
| **Rolle entzogen → sofort ohne Zugriff** | Für den Server sofort. **Kryptografisch erst nach einer Rotation** durch einen Admin-Client (7.4). Die Oberfläche zeigt den Zwischenstand | Was jemand schon entschlüsselt hat, lässt sich nicht zurückholen |
| **Session-Cookie** (scs, `SameSite=Strict`, CSRF-Schutz) | **Tokens an den Geräteschlüssel gebunden** (DPoP-artig), im Header. Keine Cookies | Clients sind native Apps und Erweiterungen, kein Browser-Tab |
| **Step-up über `max_auth_age`** des IdP | Dasselbe Prinzip mit frischer Passkey- oder Biometrie-Bestätigung. Bei Aktionen, die der Client signiert, ersetzt die lokale Bestätigung den Step-up | Gleiche Idee, andere Quelle |
| **SPA im Go-Binary eingebettet**, CSP-Header vom Server | Der Server liefert kein HTML aus. Die SPA steckt in der Desktop-App (Wails) und in der Erweiterung; CSP und Trusted Types gelten dort | Kein Web-Tresor (9.2) |
| **Entitäten mit Klartextfeldern**, Label pro Org eindeutig, Filter `query` | **Undurchsichtige Blobs:** ID, Tresor, Revision, Kopf, Chiffrat, Signatur. Suche nur im Client. Statt Keyset-Paging nach Label gibt es Sync nach Revisions-Cursor | Der Server kennt keine Namen |
| **Keine Delete-RPC** im Scaffold | Löschen ist nötig: Papierkorb mit Frist, danach endgültig löschen; Konto löschen (DSGVO); Freigabe-Links laufen ab. Alles im Audit | Gehört zum Funktionsumfang |
| **Sensible Spalten** wie E-Mail, Lesen auditiert | Bleibt für E-Mail bzw. Kontaktdaten. Zusätzlich wird **jeder Abruf eines Blobs** auditiert (8.5) | Audit für den Secret Store |

**Wire-Format und Krypto-Format bleiben getrennt.** Protobuf transportiert nur, Chiffrat und Signaturen sind dort
undurchsichtige `bytes`. Was signiert oder als AD gebunden wird, steht in einer eigenen kanonischen Kodierung
(deterministisches CBOR, 6.1). Protobuf ist zwischen Sprachen nicht garantiert byte-gleich und taugt deshalb nicht als
Grundlage für Signaturen.

**Den Scaffold erweitern:** ein zweiter Typ `make scaffold-encrypted`, der dieselbe Kette erzeugt (Migration mit RLS,
Audit, Version; Proto mit Privileg; Handler; Zeile in der Matrix). Statt Klartextfeldern hat er die Blob-Spalten und
eine Sync-RPC statt `List` mit Filter.

### 12.3 Neu für Krypto

- **Krypto nur in `internal/crypto` bzw. im Kern** (depguard). Kein `math/rand` (forbidigo). Keine Primitive außerhalb
  der Spezifikation.
- **Testvektoren** aus Phase 0 laufen in jeder Sprache und auf jeder Plattform (Go, TypeScript für die UI-Prüfungen,
  Swift, Kotlin).
- **Harness für einen bösartigen Server:** ein Testserver, der gezielt lügt (tauscht, unterschiebt, rollt zurück,
  löscht, setzt Versionen herab). Für jede Regel R1–R14 und für jeden Paper-Angriff (BW01–12, LP01–07, DL01–06,
  1Password aus der Langfassung) gibt es einen Test: Der Client muss erkennen bzw. ablehnen. Das ist das Gegenstück zur
  Zugriffsmatrix, eine **Matrix der Client-Prüfungen**: Welche manipulierte Antwort führt zu welcher Ablehnung.
- **Fuzzing** (Go-Fuzzing) für Parser, Format und Logs; modellbasierte Tests mit `rapid` für das Abspielen der Logs.
- **Teststrategie** (Review C, Details im Umsetzungsplan): 100 % Anweisungsabdeckung in den strengen Kernpaketen,
  **MC/DC gemessen** (mutonce `-mcdc`, auch für einzelne Bedingungen, 100 % in den strengen Paketen),
  Mutationstests mit `mutonce`, Wycheproof, CBOR-Differenztest gegen `cbor2`, Golden-Tests der Client-Schnittstellen.
- **Typ `Secret`** mit gesperrtem `String()` bzw. `MarshalJSON`; Linter-Regel gegen Secrets in `slog`-Aufrufen.
- **Formale Modelle** (ProVerif, Tamarin als Rückfall) M1–M7 für Kopplung, Signcryption, Logs, Autoritäten und
  Rotation, Epochen und Links. Sie liegen in `spec/formal/`, und die CI prüft sie.
- **Zwangsmigration** bei Formatwechseln; die alte Version wird danach im Client gesperrt.
- **Externe Reviews** (Review H6a): Spec-Review als Teil von G0, Core-Review als Teil von G1, zusätzlich zum Pentest,
  den dein Template schon fordert. Bis zum Core-Review nur Secrets mit geringem Wert.
- **Laufzeit:** kurze Entsperrzeiten, Zwischenablage nach 30 s leeren, erneute Bestätigung beim Anzeigen, Exportieren
  und Teilen.

### 12.4 Erweiterung für die Clients (Desktop, Erweiterung, Mobil)

Das Template deckt Server und Web-SPA ab. Für die Clients braucht es dieselbe Strenge:

**Gemeinsam**
- **Der Go-Kern enthält den API-Client** (Connect-Go), Sync und alle Prüfungen. Die UIs sprechen nur mit dem Kern, nie
  direkt mit dem Server. Desktop und Mobil bekommen so dieselbe geprüfte Implementierung. connect-swift und
  connect-kotlin sind nicht nötig.
- **Regel analog zu „nur `api.ts`“:** Netzwerk und Schlüsselspeicher nur im Kern bzw. in einem kleinen
  Plattform-Modul. Lint-Regeln verbieten `URLSession`, `OkHttp`, `UserDefaults` und `SharedPreferences` für Secrets in
  UI-Modulen.
- **Keine Fremd-SDKs:** keine Analyse, kein Crash-Reporting von Dritten, keine Werbe- oder Tracking-Bibliotheken.
  Absturzberichte, wenn überhaupt, an einen eigenen Endpunkt und ohne Inhalte.
- **Release-Vertrauen** (Review H6b): Ab Phase 1 signiert zusätzlich ein **Offline-Hardware-Schlüssel** (YubiKey beim
  Owner) jedes Release; cosign bleibt die zweite Signatur. Vor dem Signieren wird der reproduzierbare Build geprüft.
- **Auto-Update ab Phase 2 mit TUF** (eigener Prüfer `core/tuf` statt `go-tuf`, entschieden 2026-11-24, spec/16):
  Offline-Root, Schwellwert, Schutz gegen Rollback. Die App vertraut nie dem Update-Server allein.

**Browser-Erweiterung**
- Die React-Regeln aus dem Template gelten, dazu CSP im Manifest und die minimal nötigen Berechtigungen.
- Kein Speicher für Secrets in der Erweiterung, nur Einstellungen. Native Messaging nur zu der festen App-ID.
- Pro Browser-Store ein CI-Release mit gepinnter Erweiterungs-ID. Die Playwright-Tests laufen mit geladener
  Erweiterung.

**Desktop (Wails)**
- Gleiche React-Codebasis; Playwright mit axe gegen den Dev-Server.
- Code-Signatur und Notarisierung: Apple Developer ID und Windows Authenticode, unter Linux Flatpak und/oder ein
  signiertes Paket.
- Die Signierschlüssel liegen nicht auf Entwicklerrechnern, sondern in der CI mit geschütztem Secret bzw. HSM-Token.

**iOS und macOS (Swift)**
- SwiftLint mit eigenen Regeln. Abhängigkeiten über SwiftPM mit festgeschriebenem `Package.resolved`, möglichst
  keine fremden.
- Keychain mit `ThisDeviceOnly` und Secure Enclave. Inhalt im App-Umschalter verbergen, Zwischenablage mit
  `localOnly` und Ablauf.
- XCUITest mit `performAccessibilityAudit()` als Gegenstück zu axe.
- Credential Provider Extension mit knappem Speicher: Sie lädt nur den Index und die Einträge, die sie gerade braucht.

**Android (Kotlin)**
- detekt bzw. ktlint. Gradle Dependency Verification (`verification-metadata.xml`) plus Lockfiles. Renovate kann beides.
- Keystore bzw. StrongBox, `FLAG_SECURE` auf sensiblen Bildschirmen, Zwischenablage als sensibel markiert.
- Espresso mit `AccessibilityChecks`. Reproduzierbare Builds anstreben (dann auch F-Droid möglich).

**Vertrieb und Signierschlüssel:** Store-Konten und Signierschlüssel (Apple, Google Play App Signing, Chrome Web Store,
Mozilla AMO, Microsoft) sind selbst Teil der Lieferkette. Sie brauchen Hardware-Keys, getrennte Konten und ein
Notfallverfahren.

### 12.5 Ein Repo für alles, auf GitHub

**Ein Monorepo statt eines Repos pro Plattform.** Spezifikation, Testvektoren, Kern und alle Clients ändern sich
gemeinsam. Eine Formatänderung soll in *einem* Merge-Request bei Server, Kern, Desktop, iOS und Android landen und dort
gemeinsam geprüft werden. Bei getrennten Repos driften die Versionen auseinander, und genau dort entstehen
Abwärtskompatibilität und Legacy-Pfade, die das Paper als Ursache vieler Angriffe nennt.

```
spec/              Spezifikation, Testvektoren, formales Modell (ProVerif/Tamarin)
proto/             Connect/Protobuf-Verträge
core/              Go-Kern: Krypto, Format, Logs, Sync, API-Client (eigenes Go-Modul)
server/            API-Server, Migrationen, Zugriffsmatrix (nach go-rls-template)
cli/               symbolon und symbolon-admin
desktop/           Wails-App plus Native-Messaging-Helfer
ui/                gemeinsame React-Oberfläche (Desktop und Erweiterung), pnpm-Workspace
extension/         Browser-Erweiterung (Chrome, Edge, Firefox, Safari)
apple/             Xcode-Projekt: iOS-App, macOS-Credential-Provider, gemeinsamer Swift-Code
android/           Gradle-Projekt: App und Credential-Manager-Provider
testing/           Harness für einen bösartigen Server, Matrix der Client-Prüfungen
```

- Die CI baut nur, was betroffen ist: Workflows mit Pfadfiltern. Eine Änderung an `spec/`, `proto/` oder `core/`
  löst dagegen alle Plattformen aus.
- Releases sind pro Komponente getaggt (`server/v1.4.0`, `ios/v1.2.0`). Die Formatversion steht zentral in `spec/`.
- Gemeinsame Versionsregeln und Renovate für alle Ökosysteme in einer Konfiguration.

**GitHub, wie im Template (entschieden 2026-11-22).** Damit gilt die Absicherung aus go-rls-template unverändert:
- **Merge-Schutz:** `scripts/github-ruleset.sh` (nur über PRs, Freigabe durch Code Owner, alle CI-Checks Pflicht, kein
  Bypass, Release-Tags nur durch Admins). Dazu CODEOWNERS für `spec/`, `proto/`, `core/`, `server/` mit Migrationen
  und Matrix, CI-Dateien und Linter-Konfiguration.
- **Signieren:** cosign keyless über GitHub OIDC, dazu Build Provenance und SBOM wie in `release.yml`.
- **Runner:** GitHub-gehostete Runner für Linux, **macOS** (iOS, macOS, Notarisierung) und **Windows** (Authenticode).
  Eigene Hardware ist dafür nicht nötig.
  - Kosten: Bei einem öffentlichen Repo sind die Standard-Runner kostenlos. Bei einem privaten zählen macOS-Minuten
    mehrfach. Das spricht dafür, das Repo öffentlich zu machen, was bei einem Passwortmanager ohnehin Vertrauen
    schafft.
  - `dependency-review` braucht bei privaten Repos GitHub Advanced Security, bei öffentlichen nicht.
- **Signierschlüssel** für App Store, Play, Authenticode und die Browser-Stores liegen als Secrets in GitHub
  *Environments* mit Pflicht-Freigabe (`release-apple`, `release-android`, `release-windows`, `release-extensions`).
  Ein Workflow kommt nur nach manueller Freigabe und nur vom Default-Branch an sie heran.
- **Weitere Dienste:** Renovate, Dependabot-Alerts und Secret Scanning mit Push Protection einschalten (Template
  „Before the first push“).
- **GitHub ist dann ein kritisches System.**
  - Konten mit Hardware-Key (2FA mit Passkey bzw. YubiKey), wenige Admins.
  - Signierte Commits als Pflicht für den Default-Branch (Ruleset „Require signed commits“).
  - Actions nur gepinnt per SHA, Workflow-Rechte standardmäßig `read`.
- **Optional:** Ein Spiegel auf Forgejo im Homelab, nur als Backup und nur lesend.

## 13. Betrieb im Homelab

- **Henne-Ei-Problem:** `symbolon` darf für den eigenen Betrieb nicht von Secrets abhängen, die er selbst verwaltet. Das
  DB-Passwort kommt aus `systemd-creds`, TLS aus der internen CA. Clients brauchen den Server nicht zum Entsperren, und
  Maschinen starten mit dem verschlüsselten Cache, auch wenn `symbolon` gerade nicht läuft.
- **Erreichbarkeit:** zuerst intern hinter Caddy. Von unterwegs über WireGuard oder später öffentlich; dank E2E und
  Passkeys ist das vertretbar, braucht aber Rate Limits und CrowdSec davor.
- **Backups:** PBS für die VM, dazu ein `pg_dump` für Borg, mit einem Wiederherstellungstest im Plan. Zusätzlich ein
  regelmäßiger, verschlüsselter Export auf einen Offline-Datenträger, der sich mit dem Recovery-Kit öffnen lässt.
- **Erster Nutzen:** Die Klartext-Secrets im Homelab (`.env`-Dateien, API-Keys, Borg- und PBS-Schlüssel) wandern in
  Projekt-Tresore und werden per `symbolon inject` bzw. über den Podman-Secret-Treiber geladen.

## 14. Fahrplan

Detailliert mit Arbeitspaketen, Abhängigkeiten, Gates und Risiken: [umsetzungsplan.md](umsetzungsplan.md).

| Phase | Inhalt | Fertig, wenn |
|---|---|---|
| 0 | Bedrohungsmodell, Spezifikation (Entwurf 1), Testvektoren, formale Modelle M1, M2, M4, Client-Zustand. PRF-Matrix auf allen fünf Plattformen, nativer Spike mit der RP-ID `symbolon.space`, Spikes für `gomobile` und Wails. Externes Spec-Review | Modelle bewiesen, Matrix in 9.5 bestätigt, Spikes ohne K.-o.-Kriterium |
| 1 | Server, Go-Kern, CLI. Konto als Sigchain mit PRF-Passkey bzw. Security-Key und Recovery-Codes, Kopplung per getipptem Code, unbestätigte Geräte und Kopf-Abgleich, persönlicher Tresor, Secret Store (`run`, `read`, `inject`, Maschinen), Migrationsrahmen, Server-Härtung, Offline-Release-Schlüssel. Externes Core-Review | Ein Homelab-Dienst bezieht seine Secrets aus `symbolon`; die Tests mit bösartigem Server sind grün |
| 2 | **Desktop-App (Wails) für macOS, Windows und Linux** und Browser-Erweiterungen über Native Messaging (ohne Passkey-Anbieter). Teilen mit Tresor-Log und Sicherheitsnummern, Gruppen im Client aufgelöst, Familien-Organisation, Anhänge, Freigabe-Links, Konto löschen, Audit pro Abruf, SSH-Agent und Git-Signatur, TUF | Du nutzt es täglich auf allen Rechnern statt des bisherigen Managers |
| 3 | iOS- und Android-Apps, Credential Provider für macOS, CXP-Import. Team mit Quorum, Richtlinien und CA; Notfallzugriff mit Shamir; Anfrage-Links, E-Mail-Bestätigung, befristete Freigaben, Zugriffsanfragen, Break-Glass, Icon-Proxy | **Familie und Team können umsteigen**, weil die Handys versorgt sind |
| 4 | Broker (OIDC, dynamische Secrets, SSH-CA), Transparenz-Log und Abgleich der Köpfe, Auto-Type, Verzeichnis-Anbindung | CI-Jobs ohne langlebige Secrets |
| 5 | Audit, reproduzierbare Builds durch Dritte, Version 1.0; Passkeys fremder Seiten (spec/29) | Audit ohne offene kritische Befunde |

## 15. Entscheidungen und offene Fragen

Entschieden am 2026-11-22:
- Zielgruppe ist Person, Familie und Team, **alle auf einer Instanz**.
- Plattformen: macOS, Windows, Linux, iOS und Android. Kein Web-Tresor.
- Synchronisierte Passkeys dürfen entschlüsseln.
- Oberflächen mit Web-Technik nutzen React; Admin-Funktionen stecken in der App. Die Desktop-App ist ein natives
  Go-Programm mit Wails.
- Ein öffentliches Monorepo auf GitHub (12.5).
- Broker in Phase 4.
- Wiederherstellung nur über Recovery-Codes (5.3); die verwaltende Person als Wiederherstellung ist mit dem Review
  entfallen. Keine PIN mit Rate-Limit-Dienst.
- Eigene CA nur als Option (7.6).
- Kein OIDC in v1, später die Richtlinie „IdP erforderlich“ für Teams (5.4).
- Ein Admin verwaltet den Inhalt aller Gruppen nur mit einer bewussten, sichtbaren Einstellung (7.6).
- Leitprinzip: kleine Angriffsfläche bei vollem Funktionsumfang (1.1).
- Name: **Symbolon**, CLI `symbolon` (Kurzform `sym`). Arca wurde wegen Kollision mit „Arca Secrets“ verworfen.

Entschieden mit dem Review von Entwurf 0 (Details in [entscheidungen.md](entscheidungen.md)):
- Konto-Log als Sigchain aus Autoritäten; Kopplung per Code; unbestätigte Geräte bis zur Bestätigung.
- Hybride Signaturen ab v1; feste RP-ID `symbolon.space`.
- Keine Vertrauenspersonen zur Wiederherstellung; Notfallzugriff mit Shamir in Phase 3.
- Gruppen ohne eigene Schlüssel, im Client aufgelöst.
- Mehrere Funktionen verschoben (Abschnitt 11), nichts gestrichen.

Noch offen:
1. **UI** (Mockups in `docs/design/mockups.html`): Rückmeldung zu Aufbau und Stil.
2. **Domain `symbolon.space`** registrieren (deine Aufgabe).
3. **Budget** für die externen Reviews an G0 und G1.
