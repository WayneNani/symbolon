# Triage der offenen Punkte (November 2026)

Vor Phase 5 (Audit, Release) ist jede Zeile der Tabelle „Open“ in [spec/open-issues.md](../spec/open-issues.md)
gegen Code, Spezifikation, Tests und [entscheidungen.md](entscheidungen.md) geprüft worden. Als erledigt gilt nur,
was sich an einer Stelle im Code, in einem Test oder in der Spezifikation belegen lässt. Die Spalte „Needed by“ hat
seitdem nur noch vier Werte:

| Wert | Bedeutung |
|---|---|
| `5.1 audit` | muss vor dem externen Audit (AP 5.1) geklärt sein |
| `1.0` | vor der öffentlichen Version 1.0 |
| `after 1.0` | kann nach 1.0 kommen |
| `owner decision` | wartet auf eine Entscheidung des Owners; Frage, Optionen und Empfehlung stehen in „Next step“ |

## Zahlen

132 offene Zeilen vor der Triage.

| Kategorie | Anzahl | Punkte |
|---|---|---|
| (a) durch die Umsetzung erledigt | 2 | OI-14 (Werkzeuge der Teststrategie), OI-15 (X-Wing-Schlüssel aus Komponenten) |
| (b) entfallen | 3 | OI-1 (kein zweites X-Wing außer dem Go-Kern), OI-30 (pgx statt sqlc bleibt), OI-58 (Apps sind Geräte-Autoritäten) |
| (c) jetzt gelöst | 1 eingeengt | OI-39: Rate-Limits zählen IPv6 je /64; der verteilte Fall bleibt offen |
| (d) offen | 127 + 1 neu | davon `5.1 audit` 5, `1.0` 33, `after 1.0` 85, `owner decision` 5 |

Die fünf Punkte aus (a) und (b) stehen jetzt im Abschnitt „Decided in phase 5 triage“. Neu aufgenommen: OI-265.
Rechnung: 132 − 5 + 1 = 128 offene Zeilen.

Außerdem korrigiert: Eine Leerzeile vor OI-260 hatte die Tabelle zerteilt (die Zeilen OI-260…OI-224 erschienen nicht
mehr als Tabelle). Veraltete Verweise auf Gates (G0, G2, G3, G4) und erledigte Arbeitspakete (AP 0.4, 2.2, 2.6, 2.10,
3.7, 4.1, „after M3“, „Measure in phase 2“) sind durch den heutigen Stand ersetzt.

## Entscheidungen für den Owner

| Punkt | Frage | Optionen | Empfehlung |
|---|---|---|---|
| OI-13 | Welche Plattformen liefert 1.0? | (A) Linux-Desktop, CLI, Android, Erweiterung für Chromium und Firefox; macOS, Windows und iOS nach 1.0, ein GitHub-gehosteter macOS-Runner nur für Cross-Builds und den iOS-Teil des RP-ID-Spikes. (B) Alle Plattformen in 1.0 (Mac-Runner, Apple- und Windows-Signierkonten OI-166/OI-167, iOS-App AP 3.2 in Größe XL) | **A.** Alle Zeilen mit „platform scope: OI-13“ (OI-71, 91, 104, 120, 121, 130, 132, 166, 167, 182, 230, 262) folgen dieser Antwort und stehen bis dahin auf `after 1.0` |
| OI-56 | Wie lange darf das Audit-Protokoll des Betreibers (`app.audit_log`) Konto-IDs behalten? | (A) dauerhaft, in der Datenschutzerklärung genannt. (B) Aufbewahrungsfrist per `symbolon-admin` wie beim Abruf-Audit (AU-4), ältere Zeilen werden gelöscht, der Schnitt als eigene Zeile vermerkt. (C) Nach der Frist `actor` durch einen Hash mit verworfenem Schlüssel ersetzen | **B** mit einem Jahr als Standard, dazu der Index auf `actor` in derselben Migration |
| OI-90 | Wer hält den Android-Signierschlüssel? Neue Play-Einträge müssen Play App Signing nutzen | (A) Play App Signing für Play, eigener Schlüssel auf Hardware-Token für GitHub und F-Droid (reproduzierbar mit der Signatur des Projekts), als zwei Signierer dokumentiert. (B) Kein Play-Eintrag, nur eigener Schlüssel. (C) Nur Play | **A**, danach der Vergleich zweier Builds (`.aar`, APK) im Release |
| OI-101 | CXF-Import und -Export in 1.0 ohne Lizenzaussage der FIDO Alliance? | (A) Jetzt bei der FIDO Alliance anfragen und trotzdem ausliefern, wie andere Open-Source-Manager. (B) CXF abschalten, bis eine Antwort da ist. (C) Erst juristisch prüfen lassen | **A** |
| OI-161 | Wie wird das Flatpak verteilt? | (A) Eigenes Flatpak-Repository mit Offline-OSTree-GPG-Schlüssel neben der TUF-Seite (`flatpak update` geht in der Sandbox). (B) Nur ein signiertes `.flatpak`-Bundle als Release-Datei (keine Updates in der Sandbox). (C) Flathub (Go- und npm-Quellen vendored, Flathub baut und signiert) | **A** für 1.0, **C** nach 1.0; die Teilpunkte (b)–(e) sind technisch und folgen |

Reine Aufgaben des Owners ohne offene Frage: Domain `symbolon.space` mit DNSSEC und CAA (OI-12, dringend, siehe
unten), DNS und Pages für `updates.symbolon.space` (OI-164), Konten der Browser-Stores (OI-168), TUF-Root-Zeremonie
(OI-169); Apple- und Windows-Konten (OI-166, OI-167) erst nach der Antwort auf OI-13.

## Vor dem Audit (5.1)

| Punkt | Warum vor dem Audit |
|---|---|
| OI-3 | spec/07 CS-7 (SHOULD, Phase 1) ist nicht umgesetzt: Kein Client schreibt `state-checkpoint`-Einträge. Spezifikation und Code müssen übereinstimmen; Empfehlung: CS-7 auf MAY herabstufen, Checkpoints nach 1.0 (Transparenz-Log und Pins decken den Totalverlust inzwischen weitgehend ab) |
| OI-6 | Die sechs Angriffe auf 1Password aus der Langfassung von eprint 2026/058 fehlen in der Angriffsmatrix; das Audit prüft gegen diese Matrix |
| OI-12 | spec/02 §13 setzt voraus, dass der Owner die RP-ID-Domain kontrolliert. Solange `symbolon.space` nicht registriert ist, kann jeder sie registrieren und eine Seite aufsetzen, die registrierte Security-Keys nach PRF-Ausgaben fragt (Credential-IDs und PRF-Eingaben kennt ein bösartiger Server). Dringend, unabhängig vom Audit |
| OI-88 | Android-Autofill vertraut Browsern nur über den Paketnamen; eine nachinstallierte App mit dem Paketnamen eines nicht installierten Browsers bekommt Autofill für beliebige Domains. Signaturzertifikate der Browser festnageln |
| OI-265 | `spec/test-vectors/README.md` listet `hpke.json`, `cbor.json`, `pairing.json`, `log-*.json`, `item.json`, `head.json` und `attachment.json`, die es nicht gibt und für die `internal/testvectors` keinen Generator hat. Erzeugen oder als geplant kennzeichnen und die abdeckenden Tests nennen |

Nicht als Blocker eingestuft, aber vor 5.1 sinnvoll: OI-254 (Broker und `core/oidc` parsen JWKS und Tokens doppelt;
zusammengelegt prüft das Audit nur einen Parser) und OI-78 (Wails-IPC-Filter: Test, dass er vor dem ersten Skript der
Seite greift; gehört in den Audit-Umfang).

## Änderungen im Code

- **OI-39 (eingeengt):** `server/internal/ratelimit` legt eine IPv6-Adresse in den Bucket ihres /64 (Zone verworfen),
  IPv4-gemappte Adressen in den Bucket der IPv4-Adresse (`BucketKey`, `TestBucketKey`). Das gilt für alle Nutzer des
  Limiters: öffentliche Aufrufe, Link-Seiten (SL-15, RL-15), das Gesamtlimit des Servers und den Icon-Dienst (IC-26).
  Vorher konnte ein Host mit einem /64 seine Anfragen auf 2^64 Buckets verteilen und so die 8 Kopplungs- und 32
  Anmelde-Slots eines Kontos belegen. Offen bleibt der verteilte Fall (viele Hosts); dafür bräuchte es eine
  angekündigte Kopplung durch ein vorhandenes Gerät oder Proof of Work. Angepasst: spec/08 SL-15, spec/19 IC-26,
  `server/README.md`.
- **Nur Dokumentation:** spec/01 §7 (OI-15 entschieden), Umsetzungsplan AP 0.5 und 2.9.

Bewusst nicht angefasst, obwohl klein: OI-240, OI-242 und OI-244 (Agenten) berühren `internal/vaultapp/agents.go`,
`core/agent` und spec/23, die ein paralleler Zweig gerade ändert; OI-177 (Lebenszeichen des Mailers) braucht eine
Migration und eine Entscheidung, was der Server zeigt; OI-52 und OI-160 ändern `release.yml`, was sich lokal nicht
prüfen lässt.

## Nachtrag (2. Dezember 2026)

Seit der Triage umgesetzt; Belege stehen in den Zeilen von [spec/open-issues.md](../spec/open-issues.md):

| Punkt | Stand |
|---|---|
| OI-3 | CS-7 auf MAY herabgestuft (07 §8); Checkpoints nach 1.0 |
| OI-88 | Browser über Paketname und Digest des Signaturzertifikats festgenagelt (04 AF-2) |
| OI-265 | `cbor.json`, `hpke.json` und `item.json` erzeugt und geprüft, die übrigen Dateien als geplant markiert |
| OI-12 | Eingeengt: Die RP-ID ist pro Betrieb wählbar (`SYMBOLON_RP_ID`, 02 RI-6). Die Domain des Owners betrifft nur noch Konten mit der Standard-RP-ID |
| OI-38, OI-52, OI-66 | Secret Service für die CLI, Link-Seiten im Release und im Image, `symbolon fork resolve` |
| OI-73, OI-74 | Gemeinsame Geräteschicht vollständig; Desktop- und Android-App entsperren ohne Server nur lesend aus einer geprüften Offline-Kopie (07 CS-18, CS-19) |
| OI-75 | Teilweise: neue Wiederherstellungscodes, Konto anlegen und wiederherstellen, Gerätebestätigung und Freigabe eines Org-Logs in der Desktop-App. Offen: Sicherheitswarnungen, Konto löschen, dauerhafter Leak-Cache, Bestätigung über die Historie (CF-5) |
| OI-75, OI-151, OI-203 (Desktop) | Nachtrag: Meldungsbereich mit Transparenz-Alarm, Kontoänderungen und Zugriffs-Nacharbeiten, Transparenzprotokoll, Konto löschen und dauerhafter Leak-Cache in der Desktop-App; Break-Glass und abgelaufene Freigaben im Sync beider Apps. CF-5 bleibt bei der CLI. Offen: die Android-Bildschirme dazu (OI-203) |
| OI-75 | Abgeschlossen: Meldungsbereich, Konto löschen, dauerhafter Leak-Cache in der Desktop-App |
| OI-151, OI-203 | Zugriffs-Nacharbeiten in der Geräteschicht; Transparenz und Meldungen in Desktop- und Android-App |
| OI-89 | Teilweise: Android-Editor, Papierkorb, Verlauf, Einstellungen, Sicherheitsbericht und Speichern über Autofill. Offen: Anhänge, Teilen, Koppeln per QR. Auf einem Gerät nicht geprüft |
| OI-57, OI-102 | Export Version 2 (Anhänge, Verlauf, Papierkorb) und `symbolon import` für den eigenen Export; Version 1 ist nicht mehr lesbar. Neu: OI-273 (Import über den Grenzen) |
| OI-240, OI-242, OI-244 | Agenten: entschiedene Anfragen im Client-Zustand (07 CS-20), Polsterung von Anfrage und Entscheidung, Mindestlänge 16 Byte im Proxy-Modus |
| OI-254 | Ein Parser für beide OIDC-Prüfer in `core/oidc` |
| OI-271 | Auflösung vom aufgegebenen Zweig: Köpfe, die nach den festgehaltenen Positionen ankommen, verankert das Gerät neu und meldet es (05 §6) |
| OI-103, OI-136, OI-154 | Unbekannte Formatversion: nichts wird übernommen, beide Apps melden „Update nötig“ (Code `update`) |
| OI-160, OI-76 | Desktop-Binary reproduzierbar aus `tools/desktop/Containerfile` (snapshot.debian.org), deb und rpm über nfpm, beides im Release geprüft |
| OI-162 | Eingeengt: Flatpak-Bundle im Release reproduzierbar gebaut. Offen: Smoke-Test der Sandbox |
| OI-89 | Teil 2: Anhänge, Teilen und Koppeln per QR (05 PR-9, PR-10) in der Android-App. Offen: Vorschläge in der Tastatur, Test auf einem Gerät |
| OI-89 | Teil 3: Inline-Vorschläge in der Tastatur (04 AF-9), gleicher Text und gleiche Auswahl wie die Liste. Offen: Test auf einem Gerät (Prüfungen 13–15 und 17 in android.md) |
| OI-250 | Gebaut: IdP-Anmeldung in Android über einen beanspruchten https-Redirect (24 IP-8b). Offen: Lauf auf einem Gerät mit geprüftem App-Link |
| OI-189 | Gabelung im Log eines angepinnten Kontos: Kopie bis `pin.seen` (07 CS-16), Entscheidung des Nutzers (03 FR-12), `symbolon contact fork` und Desktop-Ansicht „Kontakte“ |
| OI-78 | Webview-Hülle (spec/26 WV-1…WV-5): keine Bindung antwortet vor dem IPC-Filter, Navigation nur auf geprüfte URLs |
| OI-8 | Eingeengt: Prüfung der Sicherheitsnummer auch in der Desktop-App. Offen: Usability-Test (Owner) |
| OI-133 | Ende-zu-Ende-Test der Erweiterung in Chromium mit Host und App (`make extension-e2e`); Firefox bleibt manuell |
| OI-162 | Rauchtest des Flatpak-Bundles in der Sandbox (`make flatpak-smoke`): Rechte, Konto anlegen, Secret Service, D-Bus-Filter, SSH-Agent |
| OI-89 | Teil 3: Inline-Vorschläge in der Tastatur (04 AF-9). Offen: nur noch die Prüfungen 13–15 und 17 auf einem Gerät |

Neu aufgenommen: OI-271 (Auflösung einer Gabelung vom aufgegebenen Zweig), OI-272 (Org-Log hängt nach
Selbst-Herabstufung und Rotation) und OI-273 (Import eigener Exporte über den Grenzen).

Vor dem Audit offen sind damit nur noch OI-6 (braucht die Langfassung von eprint 2026/058) und OI-12 (Domain
registrieren, Aufgabe des Owners). Offene Zeilen: 104, davon `5.1 audit` 2, `1.0` 10, `after 1.0` 87,
`owner decision` 5 (Stand 7. Dezember 2026).

Nachtrag 9. Dezember 2026 (Sicherheitsreview): neu OI-274, ein gestohlener YubiKey mit targets- und
Release-Schlüssel plus die CI reicht für ein Client-Update; der Owner nimmt das vorerst als Risiko hin (`after 1.0`).
Offene Zeilen damit: 105, davon `after 1.0` 88.
