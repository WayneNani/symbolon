# Symbolon

Selbst gehosteter Passwortmanager und Secret Store: ohne Passwort (Passkeys mit PRF), Ende-zu-Ende verschlüsselt und
gegen einen **bösartigen Server** ausgelegt. Für Einzelpersonen, Familien und Teams.

**Stand:** Die Phasen 0–4 des [Umsetzungsplans](docs/umsetzungsplan.md) sind umgesetzt und getestet: Server, CLI,
Desktop-App (Linux), Browser-Erweiterung (Linux), Android-App, Teilen, Team, Notfallzugriff, Links, Broker,
Kubernetes, Transparenz-Log, KI-Agenten. Es gibt **kein externes Review und kein Audit**; die Releases vor 1.0 sind
signierte Vorabversionen. Die App für macOS läuft, wird aber noch nicht signiert ausgeliefert; Windows und iOS folgen
nach 1.0. **Nicht für echte Geheimnisse**, bis das Audit (AP 5.1) erledigt ist.

## Was es ist

- **Passwortmanager:** Anmeldungen, TOTP, Notizen, Anhänge, SSH-Schlüssel und SSH-Agent, Autofill im Browser und auf
  Android, Auto-Type, Gesundheitscheck, Import aus KeePass, 1Password, Bitwarden.
- **Teilen:** in Familie und Team über Organisationen, mit Sicherheitsnummern, Quorum, Richtlinien, befristeten
  Freigaben und Notfallzugriff; Freigabe- und Anfrage-Links für Menschen ohne Konto.
- **Secret Store:** Maschinen, `symbolon run|read|inject`, kurzlebige Zugangsdaten für CI-Jobs, ein Provider für den
  External Secrets Operator, Freigabe pro Nutzung für KI-Agenten.

## Wovor es schützt

- Ein Server, der alles liest und lügt: Er sieht nur Chiffrat. Untergeschobene Schlüssel, vertauschte oder
  veränderte Einträge, alte Stände, heimlich hinzugefügte Geräte oder Mitglieder erkennt der Client.
- Kein Masterpasswort, das man raten könnte. Keine Wiederherstellung durch Betreiber, Organisation oder Dritte.
- Entfernte Mitglieder und Geräte lesen keine neuen Daten mehr.
- Post-Quanten: hybride Signaturen und hybrider Schlüsselaustausch ab Version 1.

## Wovor es nicht schützt

- Schadcode auf einem entsperrten Gerät.
- Metadaten: Der Server sieht, wer wann wie viel abruft, Mitgliedschaften und Größen.
- Verfügbarkeit: Der Server kann den Dienst verweigern.
- Wer alle Geräte und Recovery-Codes verliert, verliert das Konto.

Ausführlich und mit Belegen: [docs/bedrohungsmodell.md](docs/bedrohungsmodell.md).

## Dokumentation

| Für | Dokument |
|---|---|
| Nutzer | [docs/handbuch.md](docs/handbuch.md): alle Funktionen, Bedienung und Grenzen |
| | [docs/cli.md](docs/cli.md) (CLI), [docs/desktop.md](docs/desktop.md) (Desktop-App), [docs/extension.md](docs/extension.md) (Browser-Erweiterung), [docs/android.md](docs/android.md) (Android) |
| | [docs/agents.md](docs/agents.md) (KI-Agenten), [docs/broker.md](docs/broker.md) (CI-Jobs), [docs/kubernetes.md](docs/kubernetes.md) (External Secrets Operator) |
| Betreiber | [docs/betrieb.md](docs/betrieb.md): Erstinstallation, Härtung, Backup, Upgrade, Checkliste |
| | [docs/release.md](docs/release.md) (Releases und Updates), [docs/ci.md](docs/ci.md) (CI) |
| Sicherheit | [docs/bedrohungsmodell.md](docs/bedrohungsmodell.md) (lesbar), [spec/00-threat-model.md](spec/00-threat-model.md) (normativ), [SECURITY.md](SECURITY.md) (Lücken melden) |
| Prüfer | [spec/](spec/README.md): normative Spezifikation (Englisch) mit [Angriffsmatrix](spec/06-attack-matrix.md) und [offenen Punkten](spec/open-issues.md) |
| | [spec/formal/](spec/formal/README.md): formale Modelle M1–M16 (ProVerif), [spec/test-vectors/](spec/test-vectors/README.md), [spec/harness.md](spec/harness.md) (Harness „bösartiger Server“) |
| Entwicklung | [docs/konzept.md](docs/konzept.md) (Gesamtkonzept), [docs/umsetzungsplan.md](docs/umsetzungsplan.md) (Phasen und Gates), [docs/entscheidungen.md](docs/entscheidungen.md), [docs/engineering.md](docs/engineering.md) |

## Lizenz

Apache-2.0 für das gesamte Repository, Server eingeschlossen ([LICENSE](LICENSE)).
