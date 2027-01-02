# Bedrohungsmodell

Stand: Phasen 0–4 umgesetzt, **kein externes Audit** (AP 5.1 offen). Dieses Dokument erklärt für technisch
Interessierte ohne Krypto-Hintergrund, wovor Symbolon schützt, wovor nicht, und woran man jede Aussage prüfen kann.
Normativ ist die englische Spezifikation, vor allem [spec/00-threat-model.md](../spec/00-threat-model.md). Bei
Widersprüchen gilt `spec/`.

## Kurz gesagt

- Symbolon geht davon aus, dass **der Server bösartig ist**. Er speichert nur Chiffrat. Alles, was er liefert, prüft
  der Client, bevor er es benutzt: Signaturen, Ketten, Versionsstände, Schlüssel.
- Ein bösartiger Server kann den Dienst verweigern und sieht Metadaten (wer, wann, wie viel). Er kann keine Einträge
  lesen, keine Einträge unterschieben oder verändern, keine Mitglieder unbemerkt hinzufügen und keine alten Stände als
  neu verkaufen, ohne dass ein Client das merkt.
- Es gibt **kein Masterpasswort** und **keine Wiederherstellung durch Dritte**. Das Konto gehört den eigenen
  Geräten, Passkeys und Recovery-Codes. Wer alle verliert, verliert das Konto.
- Ein **kompromittiertes Endgerät** ist nicht abgedeckt: Schadcode auf einem entsperrten Gerät liest, was dieses Gerät
  entschlüsseln kann.

## Was geschützt wird

| Gut | Beispiele |
|---|---|
| Inhalt der Einträge | Passwörter, TOTP-Secrets, Passkeys, Notizen, Anhänge, SSH-Schlüssel, **auch Titel und URLs** |
| Schlüssel | Kontoschlüssel `AK`, Tresorschlüssel `TK`, Eintragsschlüssel `IK`, private Schlüssel der Geräte und Identitäten |
| Zugang zum Konto | Recovery-Codes, Passkeys mit PRF, Geräteschlüssel |
| Wer was darf | Mitgliedschaften, Rollen, Richtlinien, Admins einer Organisation |
| Integrität | Dass ein Eintrag, ein Mitglied oder ein Schlüssel wirklich von dem kommt, von dem er zu kommen behauptet, und dass nichts zurückgedreht oder weggelassen wurde |

Die zehn Sicherheitsziele G1–G10 stehen in [spec/00](../spec/00-threat-model.md) („Security goals“).

## Wie das funktioniert (eine Seite)

- **Autoritäten statt Passwort.** Jedes Gerät, jeder Passkey mit PRF und jeder Recovery-Code ist eine eigene
  Autorität mit eigenem Schlüsselpaar. Wer zum Konto gehört, steht in einem signierten, verketteten **Konto-Log**
  ([spec/03](../spec/03-logs.md)). Den Kontoschlüssel bekommt nur eine Autorität, die dort eingetragen ist.
- **Signcryption.** Jeder Schlüssel, den ein Client einem anderen schickt, ist an den Empfänger verschlüsselt **und**
  vom Absender signiert, und er nennt den Log-Eintrag, der ihn erlaubt ([spec/01 §9](../spec/01-primitives.md)).
  Der Server kann keinen eigenen Schlüssel unterschieben.
- **Ein Chiffrat pro Eintrag.** Ein Eintrag ist als Ganzes mit einem frischen Schlüssel pro Revision verschlüsselt,
  mit einem AEAD, das sich auf genau einen Schlüssel festlegt (CAEAD), und vom Autor signiert
  ([spec/04](../spec/04-items-and-sync.md)). Felder lassen sich nicht zwischen Einträgen vertauschen.
- **Köpfe und Hochwassermarken.** Jeder Tresor hat eine Kette signierter Köpfe. Jedes Gerät merkt sich, was es schon
  gesehen hat ([spec/07](../spec/07-client-state.md)). Ein älterer Stand oder ein fehlender Eintrag ist ein Fehler,
  kein Normalzustand.
- **Sicherheitsnummern.** Wer teilt, vergleicht einmal eine Sicherheitsnummer (12 Gruppen à 5 Ziffern) über einen
  zweiten Weg. Danach ist der Schlüssel des anderen festgenagelt; ein Wechsel wird angezeigt.
- **Post-Quanten.** Signaturen sind hybrid (Ed25519 **und** ML-DSA-87, beide müssen stimmen), Schlüsselaustausch über
  HPKE mit ML-KEM-1024 + P-384. Ausnahme: die Seite der Anfrage-Links (siehe Restrisiken).

## Angreifer und was Symbolon gegen sie garantiert

Spalte „Beleg“: wo die Aussage geprüft wird. `M…` sind die formalen ProVerif-Modelle
([spec/formal/README.md](../spec/formal/README.md)), `Test…` die Zeilen der Angriffsmatrix
([spec/06](../spec/06-attack-matrix.md)), die der Harness „bösartiger Server“
([spec/harness.md](../spec/harness.md), `testing/harness`) als Go-Tests ausführt.

### 1. Bösartiger oder kompromittierter Server

Der wichtigste Gegner. Er kontrolliert Speicher, Code, TLS-Endpunkt und jede Antwort, kann pro Client anders antworten,
eigene Konten anlegen und mit bösartigen oder entfernten Mitgliedern zusammenarbeiten ([spec/00](../spec/00-threat-model.md)
„Adversary“). TLS gehört ausdrücklich **nicht** zum Sicherheitsargument.

| Er versucht | Ergebnis | Beleg |
|---|---|---|
| Einträge, Titel, URLs, Anhänge lesen | Geht nicht: nur Chiffrat, Schlüssel nie beim Server (G1) | M2 Q1; `TestAttack_BW04_ItemMetadata` |
| Felder oder Einträge vertauschen, Metadaten ändern, Bits kippen | Abgelehnt (`items.ErrIntegrity`, `crypto.ErrAuth`) | `TestAttack_BW05_FieldSwap`, `TestAttack_LP05_Malleable` |
| Einen eigenen Tresor- oder Kontoschlüssel unterschieben | Abgelehnt: Schlüssel nur per Signcryption mit passendem Log-Eintrag und Commitment | M2 Q2, Q4; `TestAttack_BW02_KeyRotation`, `TestRule_H4_TKCommit` |
| Den Schlüssel eines Empfängers beim Teilen austauschen | Teilen bricht ab, die Sicherheitsnummer ändert sich sichtbar (G4) | `TestAttack_LP07_SharingKey`, `TestAttack_BW09_OrgOverwrite` |
| Ein Gerät oder einen Passkey zum Konto hinzufügen | Ohne signierten Log-Eintrag unbrauchbar; mit Eintrag sehen alle Geräte die Meldung (G9) | `TestRule_G9_NewAuthority` |
| Ein Konto in eine eigene Organisation holen, „Admin-Reset“, Schlüssel-Server, Org-Recovery | Gibt es nicht; kein Code-Pfad sendet Schlüssel (G8) | `TestAttack_BW01_AutoEnrolment`, `TestAttack_LP01_AdminReset`, `TestAttack_BW03_KeyConnector`, `TestAttack_BW08_OrgInjection` |
| Von einem selbst angelegten Konto aus einen Tresor mit untergeschobenen Zugangsdaten teilen | Unbenutzt, bis der Nutzer den Besitzer annimmt (CLI, Desktop, Android) | `TestRule_SH11_ForeignVault`, `TestForeignVaultNowhere` |
| Ein altes Format, schwächere Parameter, CBC | Abgelehnt, Mindestversion je Konto (G5) | `TestAttack_BW11_CBCKey`, `TestAttack_BW12_Downgrade`, `TestRule_G5_MinVersion` |
| Einen älteren Stand zeigen, einen Eintrag weglassen, eine alte Revision als neu verkaufen | Erkannt (`sync.ErrRollback`, `sync.ErrMissing`), sobald das Gerät den neueren Stand kannte (G6) | `TestRule_R14_RollbackAndDeletion`, `TestAttack_DL01_Replay`, M8 |
| Eine Änderung bestätigen, aber nicht speichern (ein Entzug, ein entferntes Gerät, ein Eintrag) | Erkannt (`sync.ErrNotStored`): Das Gerät meldet eine Änderung erst als erledigt, wenn der Server sie ausliefert; sonst steht dort, dass NICHT gespeichert wurde. Schlüsselumschläge für andere Mitglieder kann nur der Empfänger prüfen | `TestRule_SY9_AcknowledgedWrites`, spec/04 SY-9 |
| Zwei Geräten verschiedene Konto-Logs zeigen (Fork) | Beide stoppen; ein Wechsel nur nach Prüfung einer gültigen Auflösung | M3b, M13; `TestRule_FR_AccountFork`, `TestRule_FR_LogFork` |
| Verschiedenen Nutzern verschiedene Identitätsschlüssel eines Kontos zeigen | Mit Zeugen erkannt; der Besitzer sieht fremde Einträge an seinen Positionen im Transparenz-Log | M14; `TestRule_TL_SplitView`, `TestRule_TL_TreeRollback` |
| Bei der Kopplung eines Geräts mitlesen oder ein eigenes Gerät einschleusen | Geht nicht ohne den getippten Code (130 Bit) | M1; `TestRule_C2_Pairing` |
| Verlauf und Anhänge umsortieren, kürzen, mit anderen mischen | Abgelehnt | M8; `TestRule_HI_History`, `TestRule_AT_Chunks` |
| Freigaben verlängern, Anfragen fälschen, Break-Glass früher freigeben | Abgelehnt: Ablauf signiert, Wartezeit nach der Uhr des Clients | M11; `TestAttack_TG_ExtendedExpiry`, `TestAttack_BG_EarlyRelease` |
| Notfallzugriff vorzeitig aktivieren, eigene Anteile einschleusen | Abgelehnt: Wartezeit nach der Uhr der Vertrauenspersonen, `k ≥ 2` | M9; `TestAttack_EA_EarlyActivation`, `TestAttack_EA_KMinusOne` |
| Ein Quorum im Team umgehen, eine Richtlinie lockern | Abgelehnt: jede Zustimmung prüft der Client selbst | M3a; `TestRule_M1_Quorum`, `TestRule_PO_PolicyDowngrade` |
| Einer Maschine, `symbolon-eso` oder dem Broker alte oder gefälschte Secrets geben | Kein Wert statt eines falschen (Rollback ist ein Fehler, kein Ausfall) | `TestRule_MS_CacheTTL`, `TestRule_KE_MaliciousServer`, `TestRule_BR_MaliciousServer` |
| Eine Freigabe für einen KI-Agenten fälschen oder wiederholen | Abgelehnt: Entscheidung signiert und an genau eine Anfrage gebunden | M16; `TestRule_AG_ServerForgesApproval`, `TestRule_AG_ReplayedApproval` |
| Aus Push-Pings etwas machen | Ein Ping löst nur einen normalen, geprüften Sync aus | `TestRule_NT_PingOnlySyncs` |

**Was er trotzdem kann:** Dienst verweigern, Daten zurückhalten (bis ein Gerät es merkt), Metadaten sehen (siehe
unten), Ablauf und Abrufzahl von Freigabe-Links ignorieren, die Empfängerseite der Links manipulieren, Löschung,
Export und Abruf-Audit fälschen (das sind Aussagen des Servers, [spec/05 §15](../spec/05-protocols.md)).

### 2. Netzwerk

Sieht verschlüsselten Verkehr, kann umleiten und wiederholen. Er hat höchstens die Möglichkeiten des Servers. Was der
Server nicht kann, kann das Netz auch nicht. Die Leak-Prüfung geht nur an `api.pwnedpasswords.com` (Allow-List im
Dialer, keine Weiterleitungen, [spec/10 §9](../spec/10-health.md) H2, H5).

### 3. Andere Nutzer derselben Instanz

Ein fremdes Konto sieht ein anderes nur, wenn beide in einer Organisation oder einem Tresor zusammen sind; in eine
Organisation kommt man nur mit Einladung und erst nach Aufnahme durch einen Admin. Wer mit dem Server zusammenarbeitet,
hat dessen Möglichkeiten (Abschnitt 1), aber nicht mehr. Einschränkung: Wer eine Konto-ID kennt, kann die offenen
Kopplungs- und Anmelde-Slots dieses Kontos belegen (Dienstverweigerung, OI-39).

### 4. Bösartiges Mitglied eines geteilten Tresors oder einer Organisation

| Kann | Kann nicht | Beleg |
|---|---|---|
| Alles lesen, was seine Rolle ihm gibt, und behalten | Als Leser Einträge schreiben, die andere als echt annehmen (Signaturpflicht, Schreibrecht zur Log-Position) | G2; `TestRule_H1_HeadOrdering` |
| Als Schreiber feindliche Einträge anlegen (z. B. eine Anmeldung für eine fremde Domain, einen kaputten SSH-Schlüssel) | Den SSH-Agenten oder das Programm damit lahmlegen oder die eigenen Geräteregeln lockern | `TestRule_SA3_HostileWriterKey`, `TestRule_SA6_WithheldRules` |
| Als Admin zwei Mitgliedern verschiedene Tresorschlüssel geben | Das bleibt unbemerkt (Commitment im Log) | M2 Q4; `TestRule_H4_TKCommit` |
| Eine empfangene Freigabe an Dritte weiterleiten | Dass Dritte sie als vom Admin kommend annehmen | M2 Q3 |
| Als einzelner Admin in einem Team mit Schwelle 2 die Richtlinie ändern | – | `TestRule_QU_SingleAdmin` |

Richtlinien einer Organisation (Export verbieten, Freigabe-Links nur mit Passwort, …) setzen **ehrliche** Clients
durch. Gegen ein bösartiges Mitglied schützen sie nicht: Es hat den Tresorschlüssel ([spec/13](../spec/13-team.md)).

### 5. Entferntes Mitglied, entferntes Gerät, benutzter oder gestohlener Recovery-Code

Nach einem Entzug rotiert der Client des Admins den Tresorschlüssel; nach dem Entfernen eines Geräts rotiert das Konto
seine Schlüssel. **Neue** Daten sind dann für den Entfernten unlesbar (G7). Der Entzug nennt den letzten Stand der
Änderungen. Was der Entfernte danach signiert, nimmt kein Gerät mehr an, das den Entzug kennt, auch nicht für die Zeit davor
(HD-11). Bricht der Befehl vor der Rotation ab, holt der nächste Lauf eines Admins sie nach und schreibt bis dahin nichts Neues
(RV-7).

- **Grenze:** Was der Entfernte vorher entschlüsselt hat, behält er. Passwörter, die er kannte, ändern; SSH-Schlüssel
  rotieren (`unshare` und `org offboard` listen die betroffenen Einträge auf).
- **Grenze:** G7 gilt für Geräte, die die Rotation gesehen haben. Hält der Server sie einem Schreiber vor, schreibt
  dieser weiter mit dem alten Schlüssel (HD-9, M5).
- Entzug, Herabstufung auf Lesen, Rotation, Freigabe und Fork-Auflösung nennen den letzten Kopf des Tresors (03 §5.1,
  HD-11, HD-12). Wer einen solchen Eintrag kennt, nimmt keine Änderung mehr an, die der Entfernte zusammen mit einem
  bösartigen Server nachträglich für die Zeit davor einschiebt, und merkt, wenn bis zu diesem Kopf Änderungen fehlen.
- **Grenze:** Was der Entfernte signiert hat, bevor der Admin den Entzug unterschrieb, bleibt gültig.
- **Grenze:** Wem der Server den Entzug selbst vorenthält, der merkt davon nichts (HD-9). Der Vergleich zwischen den
  eigenen Geräten deckt die Abweichung auf, zwischen verschiedenen Konten gibt es ihn nicht. Sieht das Gerät den Entzug später,
  hält es den Tresor an.
- **Grenze:** Ein neues Gerät oder Mitglied hat keinen eigenen Stand zum Vergleichen. Zeigt ihm der Server ein Tresor-Log, das vor
  dem Entzug endet, fällt das erst auf, wenn es den Entzug oder den Stand eines eigenen Geräts sieht.
- **Grenze:** Ein bösartiger Admin kann zusammen mit dem Server einen Stand nennen, den andere nicht haben. Ihre Geräte halten
  den Tresor dann an und zeigen, wer unterschrieben hat. Verhindert wird das nicht; er könnte die Mitglieder auch entfernen.
- **Grenze:** Der Server allein kann einem ehrlichen Admin eine zu kurze (aber nicht vor dem Stand, den dessen Gerät schon kennt)
  oder, nur ihm, eine beschädigte Kette zeigen. Den
  Stand einer beschädigten Kette nennt der Entzug erst nach einer Rückfrage; wer sie bestätigt, hält den Tresor womöglich für alle
  anderen an (HD-12).
- **Grenze:** Für einen angehaltenen Tresor gibt es keine Reparatur, nur einen neuen Tresor (OI-335).
- **Grenze:** Ein Admin kann am Server ein Konto berechtigen, das im Tresor-Log nie stand, mit Absicht oder durch eine abgebrochene
  Freigabe. Entschlüsseln kann das Konto nichts, aber den Tresor beim Server lesen und mit ungültigen Einträgen stören. Die nächste
  Rotation des Tresors nimmt diese Serverrolle weg, spätestens die nach dem Entzug des Admins (05 RV-9).
- **Grenze:** Solange kein Admin eines Tresors online war, um eine abgebrochene Rotation nachzuholen, schreiben
  Mitglieder ohne Admin-Recht mit dem alten Schlüssel weiter. Ihr Client zeigt das bei jedem Lauf.
- **Was belegt ist:** M20 beweist für Logs und Ketten begrenzter Form, dass alle, die den Eintrag kennen, bis zum genannten Kopf
  dieselbe Kette haben, keinen anderen für die Zeit davor annehmen und keine kürzere. Dass ehrliche Geräte mit einem ehrlichen
  Server nie auseinanderlaufen, ist getestet (Simulation, Wettläufe gegen PostgreSQL), nicht bewiesen.
- Belege: M4 R1–R3, M5, M20; `TestRule_C1_RemovedAuthority`, `TestRule_G7_RemovedMember`, `TestRemovalSweep`,
  `TestRule_HD11_InsertAfterRemoval`, `TestRule_HD11_ShortChain`, `TestRule_HD11_WithheldRemoval`, `TestRule_HD11_CutHeads`,
  `TestRule_HD12_ForgedEnd`, `TestRule_VL11_WithoutHead`, `TestRule_RV9_WriterCannotStay`,
  `TestSimulation` (Gruppe `barriers`),
  `TestRule_SY10_Race`.

### 6. Verlorenes oder gestohlenes Gerät (gesperrt)

- **Desktop (Linux):** Der Geräteschlüssel liegt in einer eigenen, gesperrten Sammlung des Secret Service; Entsperren
  verlangt deren Passwort oder einen FIDO2-Key ([desktop.md](desktop.md), spec/07 §2.4).
- **Android:** Der Geräteschlüssel ist ein Schlüssel im Keystore (StrongBox, wenn vorhanden), der für jede Nutzung
  Biometrie oder Geräte-PIN verlangt ([android.md](android.md)).
- **CLI:** Mit `--key-store secret-service` wie die Desktop-App (Schlüsselbund, Nachfrage bei jedem Befehl). Ohne diese
  Angabe **schwächer**: Der Schlüssel hängt an einer Datei mit Rechten 0600, ohne Nutzerbestätigung. Wer die Dateien
  des Nutzers lesen kann, kann den Tresor öffnen. Beide melden sich als `storage: software`, und Organisationen können
  mit `device_storage=hardware` solche Geräte ausschließen. Mit `--key-store tpm2` versiegelt das TPM den Schlüssel
  unter einer PIN; wie gut das gegen einen Dieb hilft, hängt von der Lockout-Autorisierung und der Länge der PIN ab
  ([cli.md](cli.md)).
- **Was du tust:** Das Gerät von einem anderen entfernen (`symbolon devices rm`, in der App unter „Geräte“). Das rotiert
  die Schlüssel und sperrt das Gerät beim Server.

### 7. Kompromittiertes Endgerät

**Nicht abgedeckt** ([spec/00](../spec/00-threat-model.md) „Compromised endpoint“, konzept §1). Schadcode, der als
dein Benutzer auf einem entsperrten Gerät läuft, kann lesen, was dieses Gerät entschlüsseln kann, und kann die
Bestätigungsdialoge der CLI (Askpass) und unter X11 auch die der App fernsteuern. Symbolon begrenzt den Schaden:

- kurze Entsperrzeiten, Sperre bei Bildschirmsperre und Ruhezustand,
- jedes Client-Programm (CLI, App, Agenten, Broker) ab dem Start nicht debugbar (`PR_SET_DUMPABLE` 0), keine
  Core-Dateien (spec/09 SA-21),
- Zwischenwerte der Schlüsseloperationen (abgeleitete Schlüssel, Signier-Nonces, Klartexte entpackter Schlüssel)
  werden in den Release-Builds für Linux aus Registern, Stack und Heap gelöscht (`crypto.Erase`, spec/01 §14, gebaut mit
  `GOEXPERIMENT=runtimesecret`); die Android-App hat das nicht,
- SSH-Schlüssel verlassen den Agenten nie, nur Signaturen; Bestätigung pro Nutzung,
- Ratenbegrenzung beim Aufdecken und Kopieren in der Desktop-App (60 pro Minute),
- der Import-Parser läuft isoliert ohne Netz, Dateisystem und Schlüssel ([spec/11](../spec/11-import-export.md),
  `TestRule_IE_ParserIsolation`).

Ein lokaler Angreifer kann außerdem lokale Zustandsdateien zurückdrehen (CS-5).

### 8. Lieferkette: Releases, Updates, Abhängigkeiten

| Gefahr | Gegenmaßnahme | Beleg |
|---|---|---|
| Ein kompromittiertes CI oder GitHub-Konto liefert eine Version aus | Clients installieren nur, was die **Offline-Schlüssel** des Owners freigegeben haben (TUF, Root 2 von 3, Release-Signatur auf FIDO2-Keys); die CI hält nur den Online-Schlüssel. Quelltext, den ein übernommenes Konto auf `main` bringt, fällt nur bei der Durchsicht des Owners vor der Signatur auf (`symbolon-release` verlangt sie) | [spec/16](../spec/16-updates.md) U1, UP-18; `TestRule_UP_UpdateMirror` |
| Ein Angreifer hat **einen YubiKey des Owners und die CI** | **Nicht abgedeckt** (bewusst akzeptiert): Liegen targets- und Release-Schlüssel auf demselben Key, reicht das für ein Client-Update; PIN und Berührung bremsen nur. Abhilfe später: getrennte YubiKeys oder Release-Schwelle 2 | [spec/16](../spec/16-updates.md) §1, OI-274, OI-163 |
| Ein Mirror zeigt alte Metadaten oder eine alte Version | Abgelehnt (Rollback, eingefrorene Metadaten nach 1 Tag erkannt) | spec/16 U2, U3 |
| Ein Binary entspricht nicht dem Quellcode | Reproduzierbare Builds; der Owner baut vor der Signatur nach und vergleicht byte-genau | [release.md](release.md), `scripts/release-verify.sh` |
| Eine Abhängigkeit ist bösartig | Wenige Abhängigkeiten mit Allow-List (depguard), gepinnte Versionen, `govulncheck`, gitleaks, zizmor | [engineering.md](engineering.md), [ci.md](ci.md) |
| Der Owner selbst signiert eine bösartige Version | **Nicht abgedeckt.** Dagegen helfen nur Reproduzierbarkeit und unabhängige Prüfer (AP 5.2 offen) | spec/16 §1 „Not goals“ |

### 9. Optionale Dienste und Dritte

Jeder dieser Dienste ist standardmäßig aus oder nicht installiert.

| Partei | Lernt | Kann nicht | Spezifikation |
|---|---|---|---|
| Push-Dienst (z. B. ntfy) | **wann** auf einem Konto etwas passiert | Inhalte lesen; ein Ping enthält nichts | [spec/17](../spec/17-notifications.md) |
| Icon-Dienst `symbolon-icons` | Hostnamen aus den URL-Feldern der Geräte, die Icons eingeschaltet haben, und deren IP-Adressen | Pfade, Passwörter, Konten sehen; Bilder unterschieben (werden neu kodiert) | [spec/19](../spec/19-icons.md) |
| Have I Been Pwned | 5 Hex-Ziffern des SHA-1 je Passwort, IP-Adresse | ein Passwort erkennen | [spec/10](../spec/10-health.md) H3 |
| Mailer und Mail-Provider (E-Mail-Bestätigung) | Adresse und Code | den Inhalt eines Links lesen | [spec/18 §10](../spec/18-request-links.md), M12 |
| IdP einer Organisation | wer sich wann anmeldet | Schlüssel sehen oder herausgeben; er kann nur Zugang verweigern | [spec/24](../spec/24-idp.md) |
| Transparenz-Zeugen | Größe und Wurzel des Baums | Konto-IDs oder Einträge sehen | [spec/20](../spec/20-transparency.md) TP4 |
| Broker-Host (`symbolon-broker`) | **Klartext** seiner Tresore, SSH-CA-Schlüssel, Postgres-Admin | – wer ihn übernimmt, stellt alles aus, was diese Schlüssel hergeben | [spec/22](../spec/22-broker.md), [broker.md](broker.md) |
| Kubernetes-Cluster (`symbolon-eso`) | **Klartext** der freigegebenen Werte (das ist der Zweck) | – wer die Secrets des Clusters liest, liest die Werte | [spec/21](../spec/21-kubernetes.md), [kubernetes.md](kubernetes.md) |

Broker und `symbolon-eso` sind die zwei Stellen, an denen Ende-zu-Ende-Verschlüsselung **absichtlich** endet. Der
Symbolon-Server kann dort trotzdem nichts unterschieben (M15; `TestRule_BR_MaliciousServer`, `TestRule_KE_MaliciousServer`).

### 10. Menschen außerhalb der Instanz (Freigabe- und Anfrage-Links)

- **Freigabe-Link:** Der Schlüssel steht nur im Fragment des Links (`#…`), das der Browser nie an den Server schickt.
  Wer den Link sieht, kann den Inhalt lesen, außer es gibt zusätzlich ein Passwort, das über einen zweiten Weg geht
  (M6). Ablauf, Abrufzahl, Widerruf und die E-Mail-Bestätigung setzt **nur der Server** durch.
- **Anfrage-Link:** Wer den Link hat, kann etwas einreichen. Wer eingereicht hat, ist **nicht** bestätigt
  ([spec/18](../spec/18-request-links.md) RL-3, M7 L1). Wichtige Werte auf einem zweiten Weg gegenprüfen.
- Belege: `TestRule_A13_ShareLink`, `TestRule_M3_RequestLink`, `TestRule_MC_ReleaseWithoutCode`.

### 11. Vertrauenspersonen (Notfallzugriff)

`k` Vertrauenspersonen zusammen können nach der Wartezeit dein Konto übernehmen, wenn du nicht widersprichst; das ist
der Zweck. Weniger als `k` (auch zusammen mit dem Server) lernen nichts (M9; `TestAttack_EA_KMinusOne`). `k = 1` ist
verboten, weil das ein Schlüssel-Hinterlegen wäre.

### 12. KI-Agenten

Ein Agent bekommt ein Secret nur nach deiner Freigabe, nur für das erlaubte Ziel und nur im Zeitfenster
([spec/23](../spec/23-ai-agents.md), M16). Mit `symbolon-proxy` sieht er den Wert nicht. Grenzen: Im Klartext-Modus
hat er den Wert; während des Fensters kann er mit dem Token beliebige Anfragen an den erlaubten Host schicken; seine
Begründung ist seine Behauptung ([agents.md](agents.md)).

## Was der Server sieht (Metadaten)

Das ist kein Fehler, sondern das bewusste Budget von G10. Wer den Server betreibt oder ein Backup stiehlt, sieht:

- Konto-IDs und **Handles** (Anmeldenamen), Autoritäten und Passkey-IDs (Namen der Geräte verschlüsselt),
  Speicherart der Geräte (`software`/`hardware`),
- Tresor- und Organisations-IDs, Mitgliedschaften und Rollen (als Spiegel; Namen verschlüsselt oder nur lokal), dazu
  die Log-Position der letzten Rollenänderung, auch von entfernten Mitgliedern (bis Tresor oder Konto gelöscht ist),
- Eintrags-IDs, Revisionen, Zeitstempel, aufgefüllte Größen, Anzahl und Größe von Anhängen in Stückklassen,
- wer wann welchen Eintrag, Anhang oder Umschlag abgerufen hat (Abruf-Audit, 90 Tage Standard),
- Sitzungen und Zeitpunkte der Anmeldung; IP-Adressen sieht der Reverse Proxy davor,
- beim Verschieben zwischen Tresoren: dass zwei Schreibvorgänge zusammengehören (Zeitpunkt, Anzahl, Größenklasse); schreibt ein
  Schritt nur in den alten Tresor, dass der neue den gleichen Inhalt schon enthielt (spec/04 MV-9),
- bei Freigabe- und Anfrage-Links: Anzahl, Ablauf, Abrufe; bei E-Mail-Bestätigung kurz die Adresse (M12 L1),
- bei KI-Agenten: welcher Agent wann fragt und ob freigegeben wurde (an der Größe, OI-242),
- mit eingeschaltetem Push: zu welchem Push-Dienst ein Gerät gehört.

Alles andere, auch Titel, URLs, Typ, Tags, Namen von Tresoren und Gruppen, ist verschlüsselt.

## Nicht-Ziele und Restrisiken

Diese Grenzen sind bekannt, in [spec/00](../spec/00-threat-model.md) „Known limits“ benannt und werden nicht durch
Code gelöst:

| Grenze | Was es bedeutet | Was hilft |
|---|---|---|
| **Totalverlust und gefälschte Historie** (Befund F1, M4 L1/L2) | Ein Gerät, das ohne ein anderes eigenes Gerät beitritt (Recovery-Code, Passkey, Security-Key), lernt das Konto-Log vom Server. Ein entferntes Gerät plus Server können ihm eine gefälschte Historie zeigen. Solange kein anderes Gerät bestätigt, bleibt es nur lesend. Nach einem **Totalverlust** gibt es kein anderes Gerät: dann bestätigt man die Historie selbst (`confirm --history`) | Historie genau prüfen; Transparenz-Zeugen einrichten ([spec/20](../spec/20-transparency.md) TL-10) |
| **Gestohlener Recovery-Code** | Ein Code ist eine volle Autorität. Der Dieb kann ein Gerät hinzufügen und alle anderen entfernen. Deine Geräte sehen es, können es aber nicht rückgängig machen | Codes wie einen Haustürschlüssel aufbewahren |
| **Synchronisierte Passkeys** | Wer das Plattformkonto (iCloud, Google) kontrolliert, das einen PRF-Passkey synchronisiert, kann den Tresor öffnen | Neue Geräte aus Passkeys sind unbestätigt und werden gemeldet; lieber gerätegebundene Security-Keys |
| **Passkeys in geteilten Tresoren** (spec/29) | Wer den Eintrag lesen kann, kann sich damit anmelden, auch nach seinem Entzug. Wer schreiben darf, kann einen Passkey zu **seinem** Konto hineinlegen; wer ihn benutzt, landet dort und gibt dort Daten ein | Nach einem Entzug den Passkey auf der Webseite löschen; die Apps kennzeichnen Passkeys aus Tresoren, in die andere schreiben |
| **Verschiedene Sichten für verschiedene Nutzer** | Der Server kann zwei Nutzern verschiedene, je für sich stimmige Historien eines geteilten Tresors zeigen. Für Konto-Logs erkennt das Transparenz-Log mit Zeugen; Tresor- und Org-Logs stehen nicht darin. Zeugen sichern nur je Origin (spec/20 §6.2): Wer eine gefälschte Ankündigung einer neuen Generation bestätigt, kann auf einem eigenen Baum gehalten werden | Eigene Geräte gleichen sich ab; Zeugen; Köpfe bei Verdacht mit den anderen vergleichen (`vault fork`) |
| **Angehaltener Tresor** (HD-11, OI-335) | Widersprechen die Änderungen eines Tresors einem Entzug oder einer Rotation, benutzt ihn das Gerät nicht mehr weiter. Auslösen können das der Server zusammen mit einem Mitglied, ein bösartiger Admin oder ein Restore, bei dem Änderungen verloren gingen. Eine Reparatur gibt es nicht | Meldung ernst nehmen, mit den anderen Mitgliedern vergleichen; die Apps lesen ihre Kopie weiter; neuer Tresor |
| **Veraltete Sicht** | Ein Gerät, dem der Server eine Rotation oder einen Entzug nie zeigt, bleibt im alten Zustand (AN-3, HD-9) | Transparenz-Log (fehlende Einträge eines Konto-Logs sind ein Rollback), regelmäßige Nutzung aller Geräte (`status` warnt nach 7 Tagen) |
| **Unterdrückter Widerspruch** (Notfallzugriff, Break-Glass; M9 L1, M11 L1) | Jede Nachricht läuft über den Server. Er kann einen Widerspruch vor Vertrauenspersonen oder vor dem freigebenden Admin verstecken | Vertrauenspersonen prüfen vor der Freigabe auf einem anderen Weg, ob du wohlauf bist; die Schwelle `k` |
| **Befristete Freigaben** | Nach Ablauf hält ein bösartiger Empfänger die bisherigen Schlüssel, bis ein Admin-Client rotiert, und behält, was er gelesen hat | Einträge ändern; kurze Fristen |
| **Seite der Freigabe- und Anfrage-Links** | Der Server liefert die Seite aus und könnte den Schlüssel **dieses einen** Links abgreifen (R10) | Seite mit `share/SHA256SUMS` des Releases vergleichen; Links mit Passwort |
| **Anfrage-Links ohne Post-Quanten-Schutz** | Die Seite verschlüsselt mit X25519, nicht hybrid (OI-11, RL-20). Ein späterer Quantenrechner bräuchte zusätzlich den Link | Langfristig wichtige Werte nach der Übernahme wechseln |
| **Serverseitige Datenschutzfunktionen** | Löschen, Server-Export und Abruf-Audit sind Aussagen des Servers. Ein bösartiger Server behält, was er löschen soll | – (kein Schlüsselmaterial betroffen) |
| **Push-Zeitpunkte** | Der Push-Dienst lernt, wann auf einem Konto etwas passiert | Push aus lassen oder eigenen ntfy betreiben |
| **`symbolon.space`** | Standard-RP-ID der Passkeys. Wer die Domain kontrolliert, könnte eine Seite bauen, die PRF-Werte abfragt | Die Domain liefert kein HTML, DNSSEC und CAA, Zugang nur mit Hardware-Key; der Betreiber deines Servers kontrolliert sie nicht |
| **Eigene RP-ID einer Installation** | Nutzt das Konto eine RP-ID unter der Domain des Betreibers (`passkey.example.org`), kann **der Betreiber** dort eine Seite bauen, die PRF-Werte und damit deine Tresorschlüssel abfragt, wenn du auf ihr einen Passkey-Dialog bestätigst. Das liegt außerhalb des Modells „bösartiger Server“ | Nur sinnvoll, wenn du selbst der Betreiber bist oder ihm DNS und Hosting ohnehin anvertraust. Eigene Subdomain nur für die RP-ID, kein HTML, DNSSEC, CAA ([betrieb.md](betrieb.md#eigene-rp-id)). Der Server kann die RP-ID deines Kontos nicht umstellen: Clients merken sie sich und lehnen einen Server mit einer anderen ab |
| **Kompromittiertes Endgerät** | siehe oben | – |
| **Verfügbarkeit** | Der Server kann immer den Dienst verweigern | Backups, eigene Exporte |

## Was noch nicht geprüft ist (ehrlich)

- **Kein externes Review, kein Audit.** Das bezahlte Review der Spezifikation (AP 0.12), das Review des Kerns
  (AP 1.11) und das vollständige Audit (AP 5.1) stehen aus. Bis dahin: **keine echten Geheimnisse.**
- **Formale Modelle sind symbolisch.** ProVerif prüft die Protokolle im Dolev-Yao-Modell: Kryptografie gilt als
  perfekt, Logs haben begrenzte Länge, einige Details sind vereinfacht (siehe die Abschnitte der Modelle in
  [spec/formal/README.md](../spec/formal/README.md)). Das findet Designfehler, beweist aber nichts über die
  Implementierung.
- **Der Harness testet gegen einen Server im Speicher.** Die Ende-zu-Ende-Tests gegen den echten Server und Postgres
  decken die Hauptwege ab, nicht jede Manipulation.
- **Angriffsmatrix unvollständig:** Die sechs 1Password-Angriffe aus der Langfassung des ETH-Papers fehlen noch (OI-6).
- **Plattformen:** Umgesetzt sind Linux (CLI, Desktop-App, Browser-Erweiterung) und Android. macOS, Windows und iOS
  fehlen; die PRF-Verfügbarkeit ist nicht auf allen Plattformen bestätigt (OI-7).
- **TPM nur in der CLI:** Mit `--key-store tpm2` versiegelt das TPM den Geräteschlüssel unter einer PIN; Vorgabe ist
  weiter die Datei, und die Desktop-App hat den Speicher noch nicht (OI-72). Unter Linux ist die Lockout-Autorisierung
  des TPM meist leer: Wer den Rechner stiehlt, kann dann unbegrenzt PINs probieren, und nur eine lange PIN schützt.
  Eine neue PIN braucht dort deshalb mindestens 10 Zeichen; ein Datum oder Muster bleibt auch damit schwach, und
  kürzere PINs älterer Geräte öffnen weiter ([docs/cli.md](cli.md)).
- **Offene Punkte mit Sicherheitsbezug** (Auswahl aus [spec/open-issues.md](../spec/open-issues.md)): OI-39
  (Dienstverweigerung über Kopplungs-Slots), OI-186 (Verknüpfbarkeit über den Icon-Dienst), OI-210 (Plattformgeheimnis
  von `symbolon-eso` liegt neben dem Maschinenschlüssel), OI-222 (SSH-Zertifikate des Brokers nicht widerrufbar),
  OI-240 (Agenten-Anfragen: entschiedene IDs nicht dauerhaft gespeichert), OI-242 (Größe einer Agenten-Entscheidung
  verrät Ja oder Nein).

## Sicherheitslücken melden

Über die private Meldung von GitHub, siehe [SECURITY.md](../SECURITY.md). Ein Bericht, dass ein bösartiger Server ein
Ziel G1–G10 brechen kann, ist ausdrücklich erwünscht.
