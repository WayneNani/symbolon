# Entscheidungen

Neueste zuerst. Jede Entscheidung mit Datum, kurzer Begründung und Verweis ins Konzept.

## 2026-11-23 (AP 2.8 Gesundheit)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Stärkeschätzung | Eigener kleiner Schätzer (Minimum über Zerlegungen: Brute Force pro Zeichenklasse, Wiederholung, Folge, Tastaturreihe, Jahr, eigene Wortliste mit l33t), schwach unter 50 Bit; kein zxcvbn-Port | Prüfbar (rund 250 Zeilen, 100 % Bedingungen, Mutationstests), keine Abhängigkeit und keine fremden Wörterbücher; Wörterbuch-Passwörter fängt die Leak-Prüfung. Passphrasen aus häufigen Wörtern werden überschätzt (spec/10 HE-12) | 11 |
| Alter von Passwörtern | Neues optionales `pw_changed` im Login-Eintrag (Uhr des Schreibers, im Chiffrat), statt Zeitstempel am Server | Revisionen tragen keine Zeit; eine Server-Zeit wäre eine Behauptung des Servers und Metadaten. Einträge von vor AP 2.8 haben kein Alter | 11, spec 04 IT-14 |
| Leak-Prüfung | Nur `api.pwnedpasswords.com` (Allow-List im Dialer, keine Weiterleitung, kein Proxy, keine Cookies), `Add-Padding: true`, Antwort strikt geparst, Ergebnisse 7 Tage verschlüsselt unter K_state, Schalter pro Gerät; eine ungültige Antwort macht die Prüfung „unvollständig“, nie „sicher“ | Kleine Angriffsfläche, der Betreiber sieht nur Präfixe und IP | 1.1 |
| Seitenlisten (2FA, Passkeys) | Eingebettet und per SHA-256 festgenagelt; vorerst eine kleine handgeschriebene Beispielliste. Daten aus 2fa.directory und passkeys.directory erst nach Lizenzprüfung über einen Generator (OI-63) | Lizenz und Größe der Verzeichnisse sind noch nicht geprüft; keine Downloads zur Laufzeit | 11 |

## 2026-11-23 (AP 2.7 Freigabe-Links)

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Link-Format | ID **und** Schlüssel im Fragment: `https://<instanz>/share/#base64url(modus ‖ id ‖ K_link)` | Die ID steht in keinem Zugriffsprotokoll und keinem Referer; wer Logs liest, kann keine Fehlversuche verbrauchen | 7.8 |
| Passwort | `K ‖ A = HKDF(K_link ‖ PBKDF2(Passwort, id), …)`; der Server speichert nur `H(A)` und gibt das Chiffrat nur gegen `A` heraus, sperrt nach 10 Fehlversuchen | Der Server allein kann nicht offline raten, wer nur den Link hat, nur online und begrenzt (M6 W1, W2); offline nur mit Link **und** Chiffrat (W3) | 7.8 |
| Empfängerseite | Vom API-Server unter `/share/`, nur wenn `SYMBOLON_SHARE_DIR` gesetzt ist; sonst kein HTML und kein Dienst | Ein Prozess weniger im Homelab; abschaltbar wie geplant; ein eigener Dienst auf eigener Subdomain bleibt per Reverse Proxy möglich | 7.8, 9.2 |
| Inhalt v1 | Titel und Felder (Eintrag, ausgewählte Felder, Text), Länge auf 256 Byte gepolstert; Dateien später (OI-50) | Kleine Angriffsfläche in der Seite | 7.8 |

## 2026-11-22 (Review von Entwurf 0)

Grundlage: [spec/review-draft0.md](../spec/review-draft0.md) und Befund F1 der formalen Modelle. Normativ ist `spec/`.

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Konto-Log | **Sigchain aus Autoritäten:** jedes Gerät, jeder PRF-Passkey und jeder Recovery-Code ist eine Autorität mit eigenem Schlüsselbündel. AK kommt per Signcryption zu jeder Autorität. Entfernen einer Autorität oder Nutzen eines Codes rotiert AK, Identität und persönlichen TK | Ein entferntes Gerät bekommt den neuen AK nicht und kann nichts mehr signieren; kein einzelner langlebiger Kontoschlüssel | 5.1–5.3 |
| Kopplung | Neues Gerät zeigt einen **Kopplungscode** (130 Bit), der auf dem alten Gerät eingetippt wird; MACs in beide Richtungen, kein Zahlenvergleich. Phase 1 per Tippen, später QR | Beide Richtungen sind gegen den Server authentisiert; funktioniert auch in der CLI | 5.2 |
| Frische Geräte | Ein Gerät, das per Passkey oder Recovery-Code dazukommt, ist **unbestätigt** und nur lesend, bis ein Gerät, das du in der Hand hast, seinen Log-Stand bestätigt. Kopf-Abgleich der eigenen Geräte in Phase 1 | Befund F1: Ein entferntes Gerät könnte zusammen mit dem Server einem frischen Gerät einen gefälschten Stand zeigen | 5.2, 10 |
| Signaturen | **Hybrid ab v1:** Ed25519 und ML-DSA-65, beide müssen gelten | Keine spätere Zwangsmigration; Größe ist für Familie und Team tragbar | 4.1, 6.2 |
| Algorithmen | Kontext-bindendes CAEAD (UtC mit HKDF über XChaCha20-Poly1305), HPKE mit X-Wing, strikte Ed25519-Prüfung, 32-Byte-Kids, Text nur in NFC | Review A1–A15 | 6.2 |
| RP-ID | Feste RP-ID **`symbolon.tools`** für alle Passkeys; die Domain liefert nur die zwei Zuordnungsdateien, kein HTML | Native Apps und Desktop können Passkeys unabhängig von der Domain des eigenen Servers nutzen | 9.2, 9.5 |
| CLI | Security-Key mit `hmac-secret` oder Kopplung; keine Übergabe an den Browser | Kleinere Angriffsfläche, geht ohne Desktop | 9.4 |
| Vertrauenspersonen | **Entfernt.** Wiederherstellung in v1 nur mit Recovery-Codes. Notfallzugriff in Phase 3 mit Shamir k-von-n (k ≥ 2), Wartezeit und Widerspruch | Eine einzelne Vertrauensperson ist Key Escrow | 5.3, 7.7 |
| Gruppen | Gruppen sind Listen im Org-Log ohne eigene Schlüssel; der Client expandiert sie zu direkten Freigaben | Weniger Protokoll, Kosten bei Familie und Team trivial | 7.5 |
| Freigaben | TK geht per Signcryption an jedes Mitglied, `tk_commit` im Tresor-Log; Rollen `read`, `write`, `admin`, keine Pfad-Rollen | Review C1, H4 | 7.2 |
| Einträge | IK pro Revision; Kopf mit flachem Hash statt Merkle-Baum; Revisionen und Köpfe verweisen auf die Log-Position | Review H1, LOW | 6, 10 |
| Funktionen verschoben | Quorum, CA, Richtlinien, Anfrage-Links, E-Mail-Bestätigung mit SMTP, Icon-Proxy, Break-Glass, befristete Freigaben, Zugriffsanfragen: Phase 3. Auto-Type: Phase 4 (SSH-Agent und Git-Signatur seit 2026-11-23 in Phase 2, siehe unten). Passkey-Anbieter in der Erweiterung: nach 1.0, nur Linux | Kleinere Angriffsfläche für die ersten Phasen; nichts gestrichen | 11 |
| Freigabe-Links | AES-256-GCM mit UtC und PBKDF2 (600 000 Runden) nur über WebCrypto; kein Argon2id auf der Seite | Kein Fremdcode auf der einzigen Webseite | 7.8 |
| SSH-Agent | **Phase 2** (AP 2.11, 2.12), eigener, nur lesender Agent statt Schlüssel im System-Agenten; Laden pro Schlüssel und Gerät, Bestätigung pro Nutzung, Weiterleitung gesperrt | Ohne Agent kein Umstieg von KeePassXC (G2); Schlüssel verlassen den Prozess nie, nur Signaturen (`docs/plan-ssh-agent.md`, S1–S15) | 1, 8.3 |
| Release-Vertrauen | Ab Phase 1 zusätzliche Signatur mit einem **Offline-Hardware-Schlüssel** (YubiKey); cosign bleibt. Ab Phase 2 Auto-Update mit TUF | Ein kompromittiertes CI allein kann keine Version ausliefern | 12.4 |
| Tests | **MC/DC durch Konstruktion** in den strengen Paketen (eine Bedingung pro Entscheidung, Analyzer `tools/singlecond`), 100 % Bedingungsabdeckung, Mutationstests, rapid, Wycheproof, CBOR-Differenztest | Messbare Teststärke ohne teure MC/DC-Werkzeuge | 12.3 |
| Reviews | Externes Spec-Review gehört zu G0, externes Core-Review zu G1 (empfohlen, Budget offen) | Fehler im Design früh finden | 12.3, 14 |

## 2026-11-22

| Thema | Entscheidung | Begründung | Konzept |
|---|---|---|---|
| Name | **Symbolon**, CLI `symbolon`, Kurzform `sym` | Griechische Erkennungsmarke aus zwei Hälften, passt zum Kern (Identitäten prüfen, Fälschungen erkennen). Prüfung: [design/namenspruefung-symbolon.md](design/namenspruefung-symbolon.md). Zuvor gewählt und verworfen: **Arca**, weil „Arca Secrets“ (Arca Vision Labs) ein Passwort- und Secrets-Manager ist und `arenzana/arca` eine Go-CLI mit `arca inject` | – |
| Freigabe-Links nach außen | Links ohne Konto mit Ablauf, maximalen Abrufen, optionalem Passwort und optionaler E-Mail-Bestätigung; Empfängerseite als eigener, optionaler Dienst `symbolon-share` | Teilen mit Externen gehört zum Funktionsumfang; die einzige Webseite bleibt klein und abschaltbar | 7.8 |
| Anfrage-Links | Externe reichen ein Secret über einen Link ein; im Browser verschlüsselt an einen Schlüssel pro Anfrage, dessen Hash im Link steckt; Posteingang mit Übernahme per Klick. **Durch das Review in Phase 3 verschoben** | Ersetzt Passwörter per Mail oder Chat; Einreichende sind nicht authentisiert, das UI sagt das | 7.9 |
| Zielgruppe | Person, Familie und Team auf **einer** Instanz, mit mehreren Organisationen pro Konto | Ein Betrieb, ein Konto für alles; Trennung kryptografisch | 7.6 |
| Plattformen | macOS, Windows, Linux, iOS, Android | Alle eigenen Geräte | 9.5 |
| Web-Tresor | **keiner** | Beseitigt die Auslieferung von Code durch den Server (R10), kein WASM | 9.2 |
| Passkeys | Synchronisierte Passkeys dürfen entschlüsseln | Komfort für die Familie; Ausgleich durch Meldung neuer Passkeys und zweiten Zugangsweg | 5.1 |
| Oberfläche | React für Erweiterung und Desktop (Wails); Handys nativ mit SwiftUI und Kotlin | Ein Stack nach go-rls-template; native Autofill-Erweiterungen sind Pflicht | 9.2, 9.3 |
| Admin-UI | in der App, keine Weboberfläche; Server liefert kein HTML | Admin-Aktionen brauchen Signaturen aus der App | 9.2 |
| Prozess | go-rls-template als Basis, drei Säulen umgedreht (Anmeldung, Autorität, Datenform) | Bewährte Gates übernehmen, Vertrauensmodell anpassen | 12 |
| Repo | **ein öffentliches Monorepo auf GitHub** | Format und Clients ändern sich gemeinsam; Rulesets und gehostete macOS- und Windows-Runner; öffentlich schafft Vertrauen | 12.5 |
| Broker | Phase 4 | Erst wenn Kern und Clients laufen | 8.4 |
| Wiederherstellung | 8 Recovery-Codes mit je 130 Bit, einmal verwendbar (Rotation von AK); in der Familie zusätzlich die verwaltende Person. Keine PIN mit Rate-Limit-Dienst. **Teilweise abgelöst durch das Review:** keine verwaltende Person | Vertrautes Muster, ohne zusätzliche Angriffsfläche | 5.3 |
| Eigene CA | nur als Option | Sicherheitsnummern reichen für den Start | 7.6 |
| OIDC | nicht in v1; später Richtlinie „IdP erforderlich“ für Teams, nie Schlüsselquelle | SSO bringt bei Passkeys wenig, ist aber ein weiterer Vertrauensanker | 5.4 |
| Admins und Gruppen | Admins verwalten Personen und Struktur; den Inhalt aller Gruppen nur mit sichtbarer, bewusster Einstellung | Verwalten heißt Schlüssel haben | 7.6 |
| Leitprinzip | kleine Angriffsfläche bei vollem Funktionsumfang | Funktionen im Client, optional, isoliert | 1.1 |
| Sprache der Spezifikation | Englisch (Konzept und Entscheidungen bleiben Deutsch) | Externe Krypto-Reviews | – |
| Konto löschen (AP 2.9) | sofort und endgültig, ohne Wartefrist; nur mit frischer Signatur einer Geräte- oder Passkey-Autorität und eingetipptem Handle; abgelehnt, solange das Konto einziger Admin eines geteilten Tresors oder einziger Owner einer Organisation mit Mitgliedern ist (vorher übergeben) | Eine Wartefrist bräuchte einen Schwebezustand, den der Server ohnehin nach Belieben hält, und schützt nur vor einem Versehen, das die Bestätigung schon abfängt; ohne Admin wären Tresor- und Org-Log für alle eingefroren | 11, spec 05 §15.1 |
| Datenexport (AP 2.9) | verschlüsselt mit einem zufälligen Export-Code (130 Bit, wie die Recovery-Codes), Klartext nur nach ausdrücklicher Bestätigung; kein selbst gewähltes Passwort | Ein Passwort bräuchte eine speicherharte Schlüsselableitung außerhalb der zugelassenen Primitive; der Code macht Offline-Raten aussichtslos | 11, spec 05 §15.2 |
| Audit pro Abruf (AP 2.9) | eigene, nur anhängende Tabelle mit Aufbewahrungsfrist des Betreibers (Standard 90 Tage), sichtbar für die Admins des Tresors; **nicht** verkettet (Abweichung von 8.5) | Der Server ist einziger Schreiber ohne externen Anker und könnte jede Kette neu berechnen; die Bereinigung nach Frist würde sie brechen. Admin eines Tresors zu sein steht im Tresor-Log und ist für alle sichtbar | 8.5, 7.6, spec 05 §15.3 |

## Offen

- Domain `symbolon.tools` registrieren, DNSSEC und CAA einschalten (deine Aufgabe, vor AP 0.10)
- Budget für externe Reviews: Spec-Review an G0, Core-Review an G1 (deine Entscheidung; empfohlen)
- Mac-Runner bzw. Mac für den iOS-Teil des RP-ID-Spikes
- TMview-Suche für „Symbolon“ (EU, DE, US, Klassen 9 und 42) vor der öffentlichen Ankündigung
- Rückmeldung zu den UI-Mockups ([design/mockups.html](design/mockups.html))
- Lizenz. Vorschlag: AGPL-3.0 für den Server (verhindert geschlossene SaaS-Ableger), Apache-2.0 für Kern, Clients und Spezifikation (einfache Einbindung, Patentklausel)
