# Symbolon

Selbst gehosteter Passwortmanager und Secret Store: ohne Passwort (Passkeys mit PRF), Ende-zu-Ende verschlüsselt und
gegen einen **bösartigen Server** ausgelegt. Für Einzelpersonen, Familien und Teams auf macOS, Windows, Linux, iOS und
Android.

**Stand: Phase 0, Spezifikation.** Es gibt noch keinen Produktivcode. Nichts hier ist für echte Geheimnisse gedacht.

| Wo | Was |
|---|---|
| [docs/konzept.md](docs/konzept.md) | Gesamtkonzept: Ziele, Bedrohungsmodell, Abgleich mit der ETH-Studie, Architektur, Fahrplan |
| [docs/umsetzungsplan.md](docs/umsetzungsplan.md) | Phasen 0–5 mit Arbeitspaketen, Gates und Risiken |
| [docs/entscheidungen.md](docs/entscheidungen.md) | Getroffene Entscheidungen mit Datum und Begründung |
| [docs/design/](docs/design/) | Namensvorschläge, UI-Mockups |
| [spec/](spec/README.md) | Normative Spezifikation (Englisch, für externe Reviews): Primitive, Schlüssel, Logs, Einträge, Protokolle, Angriffsmatrix |
| [spec/formal/](spec/formal/README.md) | Plan für das formale Modell (ProVerif/Tamarin) |
| [spec/test-vectors/](spec/test-vectors/README.md) | Plan für die Testvektoren |

Phase 0 ist fertig, wenn:
- das formale Modell die Eigenschaften aus [spec/formal/README.md](spec/formal/README.md) zeigt,
- es Testvektoren für jede Konstruktion in [spec/01-primitives.md](spec/01-primitives.md) gibt,
- die PRF-Matrix auf allen fünf Plattformen getestet ist (`docs/konzept.md`, Abschnitt 9.5),
- und für jede Zeile in [spec/06-attack-matrix.md](spec/06-attack-matrix.md) ein Testfall beschrieben ist.

Lizenz: noch offen (siehe `docs/entscheidungen.md`).
