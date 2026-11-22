# Symbolon im Terminal (`symbolon`)

Stand: Phase 1 (AP 1.4–1.6). Bei Widersprüchen gilt `spec/`. Der Client behandelt den Server als Gegner: Alles, was
der Server liefert, wird in `core/` geprüft, bevor es Zustand ändert (Rollback, Fork, fremde Schlüssel, zurückgehaltene
Daten). Meldungen, die mit `SECURITY:` beginnen, bedeuten genau das: Der Server hat etwas vorgelegt, das nicht zu dem
passt, was dieses Gerät schon gesehen hat. Dann nicht weitermachen, sondern nachsehen.

## Grundregeln

- **Keine Secrets auf der Kommandozeile.** Passwörter, API-Schlüssel, Codes und Einladungen werden an einer verdeckten
  Eingabe abgefragt (`golang.org/x/term`, nur wenn stdin ein Terminal ist; aus Pipes wird zeilenweise gelesen).
  Flags wie `--password` oder `--key` schalten nur die Abfrage ein.
- **Secrets auf stdout nur auf ausdrücklichen Wunsch:** `item get --reveal`, `read`, `totp`, `inject -o -`.
  Eine Zwischenablage gibt es in Phase 1 nicht.
- **Lokale Daten** liegen in `$SYMBOLON_HOME`, sonst `$XDG_DATA_HOME/symbolon`, sonst `~/.local/share/symbolon`
  (Verzeichnis 0700, Dateien 0600). Ein Verzeichnis gehört genau einem Gerät oder einer Maschine.

| Datei | Inhalt |
|---|---|
| `platform-secret` | 32 Zufallsbytes, aus denen der Geräte- bzw. Maschinen-KEK abgeleitet wird (02 §7) |
| `device` | Geräte-Datensatz: Server, Konto, gewrappter Zustandsschlüssel, gesicherter Gerätezustand (07 CS-11) |
| `journal` | nur während einer Rotation: neuer Gerätezustand und noch nicht hochgeladene Teile (05 §18) |
| `sync/state` | Client-Zustand (Hochwassermarken, Köpfe, Pins), verschlüsselt (07 §3) |
| `machine/…` | Identität, Zustand und Secrets-Cache einer Maschine (07 §6) |

### Grenze in Phase 1: kein Hardware-Schlüsselspeicher

Go erreicht Secure Enclave, TPM oder die Schlüsselbunde der Betriebssysteme nicht ohne cgo bzw. zusätzliche
Abhängigkeiten. Der KEK hängt deshalb an der Datei `platform-secret` (Rechte 0600) und braucht **keine
Nutzerbestätigung** (02 DV-3 ist nicht erfüllt). Wer die Dateien des Nutzers lesen kann, kann die Geräteschlüssel
entwrappen. Das Gerät meldet sich deshalb als `storage: software` an. Für wertvolle Secrets gilt das Gate G1
(`docs/umsetzungsplan.md`). Abweichung: Der KEK wird mit einem zufälligen Salz aus dem Geräte-Datensatz abgeleitet,
nicht mit der Autoritäts-ID, weil `core/account` den KEK vor der Wahl der ID braucht.

## Konto und Geräte

```sh
symbolon init --server https://vault.example.org --handle alice --name laptop
```

Fragt nach dem Einladungs-Token des Betreibers, legt Geräte-Autorität, Konto-Log, persönlichen Tresor und
**8 Recovery-Codes** an und zeigt die Codes **genau einmal** zusammen mit dem Konto-Fingerabdruck. Einen der Codes
muss man zurücktippen (drei Versuche); erst dann wird etwas beim Server gespeichert. Jeder Code ist allein eine volle
Autorität über das Konto: Blatt sicher aufbewahren. Passkeys bzw. Security-Keys (`libfido2`) kommen später.

**Weiteres Gerät koppeln (05 §3):**

```sh
# auf dem neuen Gerät: zeigt den Kopplungscode und wartet bis zu 10 Minuten
symbolon pair --server https://vault.example.org --account alice --name desktop
# auf einem Gerät, das schon zum Konto gehört: Code eintippen, Gerät bestätigen
symbolon pair --accept
```

Nur Codes eintippen, die das **eigene** neue Gerät anzeigt: Wer den Code kennt und den Server kontrolliert, kann ein
Gerät koppeln. Ein gekoppeltes Gerät ist sofort bestätigt.

**Wiederherstellung mit einem Recovery-Code (05 §4):**

```sh
symbolon recover --server https://vault.example.org --account alice
```

Zeigt den Konto-Fingerabdruck zum Vergleich mit dem Blatt und fragt dann nach dem Code. Das neue Gerät ist
**unbestätigt**: Es kann lesen, aber nichts schreiben (07 UC-2). Bestätigen:

```sh
symbolon confirm            # auf dem unbestätigten Gerät: zeigt einen Code und wartet
symbolon confirm --accept   # auf einem anderen, bestätigten Gerät: Code eintippen
symbolon confirm --history  # ohne anderes Gerät: die ganze Autoritäten-Historie prüfen (CF-5)
```

Nach der Bestätigung entfernt das Gerät den benutzten Code und rotiert die Kontoschlüssel. Bei `--history` bleibt ein
Restrisiko (Fork durch eine später entfernte Autorität, spec 05 CF-5): nur bestätigen, wenn man jeden Eintrag kennt.

**Geräte und Codes verwalten:**

```sh
symbolon devices            # alle Autoritäten: Geräte, Recovery-Codes, entfernte
symbolon devices rm 1a2b3c4d
symbolon status             # Synchronisation, Bestätigungsstatus, Hinweise
```

`devices rm` entfernt die Autorität, rotiert Kontoschlüssel, Identität und den Schlüssel des persönlichen Tresors
und verankert danach alle Secrets-Tresore neu (03 AN-2). Bricht das Hochladen ab, setzt der nächste Aufruf die Rotation
aus dem `journal` fort. `status` warnt vor unbestätigten Geräten, einer offenen Rotation, einem Fork und Geräten, die
seit 7 Tagen nicht gesehen wurden (der Server könnte sie zurückhalten, 07 XC-4).

## Einträge

```sh
symbolon item add --type login --title mail --username alice --url https://mail.example.org --password
symbolon item add --type login --title shop --generate 24
symbolon item add --type note --title notiz --notes < notiz.txt
symbolon item add --type api-key --title github --key --secret
symbolon item add --type ssh-key --title deploy --private-key ~/.ssh/id_ed25519 --public-key ~/.ssh/id_ed25519.pub --passphrase
symbolon item list
symbolon item get mail                         # Secrets maskiert
symbolon item get mail --reveal
symbolon item get mail --field password --reveal
symbolon item edit mail --generate 32 --totp   # neue Revision, TOTP-Secret (Base32) verdeckt eingeben
symbolon item rm mail
symbolon totp mail
```

Einträge werden über den Titel oder einen ID-Präfix (mindestens 4 Hex-Zeichen) gefunden. Ohne `--vault` gilt der
persönliche Tresor. Jede Änderung ist eine neue Revision mit frischem Schlüssel; `rm` schreibt einen Grabstein.

## Secrets für Dienste

Secrets-Tresore entsprechen den Umgebungen aus konzept §8.1 (z. B. ein Tresor pro Dienst und Umgebung). Die Namen
stehen verschlüsselt im persönlichen Tresor und sind auf allen eigenen Geräten gleich.

```sh
symbolon vault create api-gateway-prod
symbolon item add --vault api-gateway-prod --type api-key --title PAYMENT_API_KEY --key
symbolon read symbolon://api-gateway-prod/PAYMENT_API_KEY
symbolon read -n symbolon://api-gateway-prod/db/username     # ohne Zeilenumbruch, z. B. für Podman
symbolon run --env api-gateway-prod -- ./server
symbolon inject -i app.env.tpl -o /run/app/app.env
```

- **Referenzen:** `symbolon://<tresor>/<eintrag>[/<feld>]`. Ohne Feld gilt der Wert des Eintrags: das Feld mit dem
  Label `value`, sonst das erste Feld der Art `api-key`, `password`, `api-secret`, `hidden`, `ssh-private-key`, `pin`,
  `passphrase`, sonst das erste Feld. Versionen (`…@3`) gibt es noch nicht.
- **`run`** setzt jedes Secret, dessen Titel ein gültiger Variablenname ist, als `TITEL=wert` **nur in der Umgebung
  des Kindprozesses**; gleichnamige geerbte Variablen werden überschrieben. Der Exit-Code des Kindes wird
  durchgereicht.
- **`inject`** ersetzt `{{ symbolon://… }}` im Template. Die Ausgabedatei entsteht mit Rechten 0600 als neue Datei im
  Zielverzeichnis und wird dann umbenannt; ein Symlink oder eine Nicht-Datei am Ziel wird abgelehnt. Am besten auf
  tmpfs schreiben (`/run/…`).

Beispiel für systemd:

```ini
[Service]
ExecStartPre=/usr/local/bin/symbolon inject -i /etc/app/app.env.tpl -o /run/app/app.env
EnvironmentFile=/run/app/app.env
Environment=SYMBOLON_HOME=/var/lib/symbolon-app
```

## Maschinen (05 §10)

Eine Maschine hat ein eigenes Verzeichnis und eine eigene Identität. Sie liest nur (Rolle `read`, MK-3).

```sh
# 1. auf der Maschine: Konto-ID und Fingerabdruck des Eigentümers stehen in `symbolon status` auf dessen Gerät
symbolon machine init --server https://vault.example.org --account <konto-id> --trust <fingerabdruck> --name web-01 --ttl 72h
#    gibt den Maschinen-Fingerabdruck und eine Zeile "symbolon-machine:…" aus
# 2. auf einem Gerät des Eigentümers: Fingerabdruck der Maschine abtippen, Freigabe im Tresor-Log
symbolon machine approve --vault api-gateway-prod 'symbolon-machine:…'
#    gibt eine Zeile "symbolon-grant:…" aus
# 3. wieder auf der Maschine
symbolon machine accept 'symbolon-grant:…'
symbolon run --env api-gateway-prod -- ./server
symbolon machine status
```

- **Vertrauensanker:** `--trust` legt den Eigentümer fest (MS-1). Die Maschine prüft Konto-Log, Tresor-Log und
  Kopf-Kette selbst und akzeptiert nur Tresore dieses Eigentümers.
- **Die Austauschzeilen sind öffentlich**, aber nicht vertrauenswürdig: Die Maschine prüft die Freigabe gegen das
  Tresor-Log, der Admin prüft die Maschine über den abgetippten Fingerabdruck. In Phase 1 gibt es dafür noch keinen
  Weg über den Server.
- **Cache (07 §6):** Nach jedem erfolgreichen Abruf speichert die Maschine die entschlüsselten Secrets verschlüsselt
  unter ihrem Zustandsschlüssel. Sie fragt immer zuerst den Server. Nur wenn er **nicht erreichbar** ist und der
  Cache jünger als die TTL ist (Standard 72 h, höchstens 30 Tage, nach der Uhr der Maschine), nutzt sie den Cache und
  sagt das auf stderr. Danach schlägt sie fehl, ohne etwas auszugeben. Antwortet der Server mit älteren Daten als im
  Cache, ist das ein Rollback und ebenfalls ein Fehler: Ein Angriff ist kein Ausfall.

## Grenzen in Phase 1

- **Netz:** Die Befehle sind gegen den In-Memory-Server der Tests durchgehend geprüft. Mit dem echten Server
  (`core/client`) fehlen noch: Kopplung über das Netz (`pair` braucht getrennte Transporte für Rendezvous und Sitzung
  in `core/sync`), Maschinen-Sitzungen und Maschinen-Freigaben auf dem Server sowie das Lesen fremder Konto-Logs.
- **Schlüsselspeicher:** siehe oben; kein Passkey, kein Security-Key.
- **Namen** früherer Schlüssel-Epochen zeigt `devices` nur als Platzhalter.
- **Nach einer Rotation** verankert das rotierende Gerät die Secrets-Tresore neu; eine Neuverschlüsselung (Tresor-
  Rotation) für entfernte Geräte gibt es noch nicht. Maschinen-Freigaben bleiben gültig.
- Kein Import/Export, kein Verlauf, keine Zwischenablage (AP 1.5, später).
