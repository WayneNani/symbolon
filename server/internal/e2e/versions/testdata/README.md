# Eingefrorene Stände

Je Verzeichnis ein früherer Stand von Symbolon, benannt nach Tag oder Commit. Geschrieben haben ihn die Programme dieses
Standes, nicht die heutigen. Alles sind Testdaten; die Schlüssel darin gehören zu keinem echten Konto und keinem Server.

| Datei | Inhalt |
|---|---|
| `alice/` | Datenverzeichnis der CLI: drei Tresore (persönlich, geteilt mit bob, Secrets), Verlauf, Anhang, Papierkorb, Organisation |
| `app/` | Datenverzeichnis der App, zweites Gerät von alice |
| `machine/` | Datenverzeichnis einer Maschine, die den Secrets-Tresor liest |
| `bob/` | Datenverzeichnis der CLI mit einer Rotation, die mitten im Hochladen abgebrochen ist (`journal`) |
| `server.sql.gz` | Datenbank des Servers (`pg_dump`, ohne Sitzungen und Nonces) |

`platform-secret` liegt als Datei in jedem Verzeichnis: Es ist der bekannte Testschlüssel. Was genau darin steht, legt
`populate` in `scenario_test.go` fest, und `check` vergleicht es. Von einem Stand, dessen Format nicht mehr gelesen
wird (`refused`), gibt es nur eine kleine Welt ohne bob.

## Einen Stand hinzufügen (nach jedem Release)

1. In `states_test.go` eine Zeile für den Tag eintragen.
2. `SYMBOLON_TEST_DATABASE_URL=… scripts/versions.sh freeze vX.Y.Z` (braucht `pg_dump` und swtpm): baut die Programme aus
   dem Tag und schreibt `testdata/vX.Y.Z` hier und in `internal/keystore/tpmstore`.
3. `make test-versions` und `make test-matrix`.
4. Alle Stände zusammen bleiben bei etwa 2 MB. Deshalb ersetzt ein Release den Eintrag eines Commits davor (`37ec747`),
   und ein älterer Stand fällt weg, wenn seither weder ein Dateiformat noch das Schema anders geworden ist. Der letzte
   Stand vor einer Formatänderung bleibt.

Neu erzeugen: Verzeichnis löschen und Schritt 2 wiederholen. Schlüssel, Signaturen und Zeiten sind jedes Mal andere. Ein
Stand wird nie mit neueren Programmen erzeugt; scheitert ein Test an ihm, ist der Code zu ändern, nicht der Stand.

Kommt ein neuer Dateityp hinzu, gehört er in `populate` und `check`.
