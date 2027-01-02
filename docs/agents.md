# KI-Agenten: Zugangsdaten pro Nutzung freigeben (`symbolon agent`, `symbolon-proxy`)

Stand: Phase 4, AP 4.6. Normativ ist [spec/23-ai-agents.md](../spec/23-ai-agents.md) (Regeln AG-1…AG-30,
PX-1…PX-21, Modelle M16, M18 und M18b). Bei Widersprüchen gilt `spec/`.

Ein Coding-Agent (Claude Code, ein MCP-Server, ein Skript in der CI) braucht ab und zu ein Token, etwa um ein Tag zu
pushen oder eine Release-Seite anzulegen. Er soll es nie dauerhaft bekommen und am besten gar nicht sehen. Symbolon
löst das in zwei Teilen:

1. **Freigabe pro Nutzung.** Der Agent hat eine eigene Identität (eine Symbolon-Maschine ohne Tresorzugriff). Will
   er ein Secret, fragt er mit einer signierten, Ende-zu-Ende-verschlüsselten Anfrage. Du siehst auf einem deiner
   Geräte, **welcher Agent**, **welches Secret**, **wohin** und **wie lange**, und gibst frei oder lehnst ab. Der
   Server sieht nur Chiffrat und Zeitpunkte.
2. **`symbolon-proxy`.** Der Agent bekommt statt Zugangsdaten **Platzhalter** wie `symbolon://agent/forgejo`. Der
   Proxy läuft außerhalb der Sandbox des Agenten, hält die Agenten-Identität, holt die Freigabe und setzt den Wert
   erst auf dem Weg zum erlaubten Host ein. Der Agent-Prozess hält den Klartext nie.

```
Agent (Sandbox) ──http://api.example.org + Platzhalter──► symbolon-proxy ──HTTPS + Token──► api.example.org
                                                               │  ▲
                                          Anfrage (SC, signiert) │  │ Entscheidung (SC, signiert)
                                                               ▼  │
                                                       Symbolon-Server (nur Chiffrat)
                                                               │  ▲
                                                               ▼  │
                                   dein Gerät: Desktop-Dialog, Android-App oder `symbolon agent approve`
```

## Was das schützt und was nicht (ehrlich)

- **Der Server kann nichts freigeben.** Eine Entscheidung ist mit der Identität deines Kontos signiert und an genau
  eine Anfrage gebunden (Agent, Secret, Ziel, Zeitfenster). Gefälschte, umgeleitete oder wiederholte Entscheidungen
  verwirft der Agent (M16 Q1, Harness `TestRule_AG_*`).
- **Der Agent bekommt nur, was der Agenten-Eintrag erlaubt.** Ein anderes Secret, ein anderer Host oder Klartext,
  wo nur der Proxy erlaubt ist, lehnt dein Gerät ab, bevor du gefragt wirst.
- **Mit dem Proxy sieht der Agent den Wert nicht.** Mit `symbolon agent request` (Klartext-Modus) schon: Dann kann
  er den Wert auch woanders verwenden. Nutze den Klartext-Modus nur für Werkzeuge, die keinen Proxy können.
- **Der erlaubte Host bekommt das Token.** Während des Zeitfensters kann der Agent Anfragen an diesen Host mit dem
  Token schicken; das ist die Freigabe. Mit **Erlaubt-Regeln** (`--allow`, unten) begrenzt du sie auf Methoden und
  Pfade, etwa nur `GET` auf `/api/v1/repos/*/issues/**`; ohne Regeln ist jede Anfrage an den Host erlaubt. APIs, die das Token zurückspiegeln, entschärft der Proxy nur für
  die Formen, die er kennt: den Wert, den ganzen eingesetzten Header, die Base64-Zugangsdaten von
  `Authorization: Basic` und deren JSON-Escapes (spec/23 PX-8). Anders kodierte Echos (Base64 des Werts allein,
  Prozent-Kodierung, Kompression, Hashes) und Bruchstücke des Werts erkennt er nicht. Gib Tokens mit dem **kleinsten Scope**, den die API
  anbietet, und kurze Zeitfenster.
- **Über den Proxy nur Werte, die man nicht raten kann.** Das Schwärzen ist selbst ein Orakel: Der Agent lässt die
  API einen Text seiner Wahl zurückspiegeln (eine Suche, eine Fehlerseite) und sieht, ob der Proxy ihn ersetzt hat.
  Eine vierstellige PIN wäre so nach ein paar tausend Versuchen bekannt. Deshalb gibt der Proxy-Modus nur Werte ab
  16 Byte frei (spec/23 PX-12); kürzere lehnt dein Gerät ab, bevor du gefragt wirst. Auch ein langes, aber
  selbst ausgedachtes Passwort ist ratbar: Über den Proxy gehören zufällige API-Tokens, ein Passwort höchstens in
  den Klartext-Modus.
- **Der Server sieht, dass gefragt und entschieden wurde, aber nicht wie.** Anfragen und Entscheidungen haben je
  eine feste Größe; Freigabe und Ablehnung sehen gleich aus, die Länge des Werts bleibt verborgen (spec/23 L5).
  Eine schon entschiedene Anfrage, die der Server noch einmal vorlegt, zeigt dein Gerät nicht erneut; es merkt sich
  die Ids im verschlüsselten Client-Zustand, auch über einen Neustart (spec/07 CS-20).
- **Wer das Datenverzeichnis des Proxys lesen kann, ist der Agent.** Der Proxy muss unter einem anderen Benutzer
  laufen als der Agent, und die Sandbox darf sein Verzeichnis nicht sehen.
- Die Begründung, die der Agent mitschickt, ist **seine Behauptung**. Der Dialog zeigt sie in Anführungszeichen und
  als ungeprüft. Ein Agent unter Prompt-Injection schreibt dort, was ihm nützt. Entscheide nach Agent, Secret und
  Ziel.
- **Der Bestätigungscode zeigt, welche Sitzung fragt, beweist aber nichts.** Laufen mehrere Sitzungen mit derselben
  Agenten-Identität, sagen Name und Fingerabdruck nur, *welcher Agent* fragt. Der Code (unten) passt nur zu der
  Anfrage, die die Sitzung vor dir angezeigt hat. Wer die Identität gestohlen hat und deine Ausgabe mitliest, kann
  sich aber eine Anfrage mit demselben Code errechnen (spec/23 L3); dagegen hilft nur `symbolon agent revoke`.

## Einrichten

### 1. Ein Tresor für den Agenten

Lege die Tokens, die der Agent nutzen darf, in einen eigenen kleinen Secrets-Tresor (oder ins persönliche Tresor):

```
symbolon vault create agent-ci
symbolon item add --vault agent-ci --type api-key --title "forgejo token" --key
```

Ein Gerät gibt nur Einträge frei, deren Titel und Werte du selbst geschrieben oder geprüft hast (spec/23 AG-9). Hat in
einem geteilten Tresor jemand anderes den Eintrag geändert (etwa das Token rotiert), lehnt `symbolon agent list` die
Anfragen mit „written by another account and not checked since“ ab, bis du Titel und Wert geprüft und den Eintrag in der
App oder mit `item edit` gespeichert hast. Zurückholen, Verschieben, Kopieren oder ein neuer Anhang zählen nicht als
Prüfung.

### 2. Die Agenten-Identität (auf dem Host des Proxys)

Unter einem eigenen Benutzer, z. B. `symbolon-proxy`:

```
sudo -u symbolon-proxy env SYMBOLON_HOME=/var/lib/symbolon-proxy \
  symbolon machine init --server https://vault.example.org --account alice --trust <Konto-Fingerabdruck> --name ci-runner
```

Das gibt den Fingerabdruck der Maschine aus und wartet. Der Server nimmt die Anfrage nur an, solange ein Gerät des
Kontos sein Maschinenfenster offen hält (spec/05 MA-7): Starte zuerst Schritt 3, `agent register` öffnet das Fenster
und wartet bis zu 10 Minuten auf die Maschine; ohne Fenster bricht `machine init` mit einem Hinweis ab.

In der Desktop-App geht das ohne CLI: „KI-Agenten“ → „Neuer Agent …“ zeigt den Befehl, wartet auf die Maschine und fragt
danach, was der Agent darf.

### 3. Registrieren (auf deinem Gerät)

```
symbolon agent register --vault agent-ci --name claude-ci \
  --secret 'forgejo=forgejo token@api.forgejo.example.org/5m' ci-runner
```

Du tippst den Fingerabdruck ab, den Schritt 2 gezeigt hat. Das Format von `--secret`:
`HANDLE=EINTRAG[#FELD|#totp]@HOST[,HOST…][+plain][/FENSTER]`.

- `HANDLE`: der Name, unter dem der Agent fragt (`a-z 0-9 _ -`).
- `EINTRAG`, `FELD`: Titel oder Id-Präfix des Eintrags im Tresor; ohne Feld der „Wert“ des Eintrags (das Feld
  `value`, sonst der erste API-Key, das Passwort …).
- `HOST`: erlaubte Ziele, kleingeschrieben, optional mit `:port` (443 weglassen). Über den Proxy gilt eine Freigabe für
  alle Ziele, die sein `--secret` nennt; der Dialog zeigt sie. Sollst du einzeln gefragt werden, nimm je Ziel ein eigenes
  Handle.
- `+plain`: auch der Klartext-Modus ist erlaubt (Standard: nur über den Proxy). Ein Wert unter 16 Byte geht nur
  mit `+plain`; ohne lehnt `agent register` ihn ab, mit weist es darauf hin, dass Anfragen über den Proxy abgelehnt
  werden.
- `/FENSTER`: längstes Zeitfenster einer Freigabe, höchstens `12h`, mit `+plain` oder Broker höchstens `1h` (Standard
  5 Minuten). So lange kann auch ein fehlgeleiteter Agent das Token über den Proxy benutzen, wenn auch nicht auslesen:
  lange Fenster nur für eng begrenzte Tokens. Der Proxy prüft alle 5 Minuten, ob die Freigabe noch gilt. Nach
  `symbolon agent revoke` oder wenn du das Gerät entfernst, das freigegeben hat, vergisst er den Wert vorzeitig; ist der
  Server nicht erreichbar, spätestens nach einer Stunde.
- `--expires 30d` begrenzt den ganzen Eintrag.
- `--allow 'HANDLE=METHODE[,METHODE…]:PFAD'` (mehrfach) erlaubt dem Secret nur Anfragen mit diesen Methoden
  (`GET HEAD POST PUT PATCH DELETE OPTIONS`) auf Pfade, die zum Muster passen. Im Muster steht `*` für genau ein
  Pfadsegment, `**` am Ende für beliebig viele (auch keins); ein Schrägstrich am Ende zählt mit. Beispiel:

  ```
  symbolon agent register --vault agent-ci --name claude-ci \
    --secret 'forgejo=forgejo token@api.forgejo.example.org/5m' \
    --allow 'forgejo=GET,HEAD:/api/v1/repos/*/issues/**' \
    --allow 'forgejo=POST:/api/v1/repos/ich/projekt/issues/*/comments' ci-runner
  ```

  Der Freigabedialog zeigt die Regeln, die Entscheidung trägt sie signiert mit, und der Proxy lehnt alles andere
  mit 403 ab, ohne dich erneut zu fragen (spec/23 AG-16, PX-13). Pfade, die eine API anders lesen könnte als die
  Regel (`..`, kodiertes `/`, `//`, `;`, doppelt kodiert), und Header wie `X-HTTP-Method-Override` (auch mit Unterstrichen
  geschrieben) lehnt er immer ab. Grenzen: Query und Body prüft er nicht; eine API, die die Methode aus dem Body nimmt oder alles über einen
  Pfad abwickelt (GraphQL), kann mehr, als die Regel sagt (spec/23 L6). Im Klartext-Modus sind Regeln nur ein
  Hinweis.

- Die Desktop-App bietet die Rollen eines Brokers unter „Zugang hinzufügen“ an, ohne die folgenden Schalter.
- `--broker 'HANDLE=MASCHINE:ROLLE'` macht aus dem Secret ein **kurzlebiges Token**, das ein `symbolon-broker`
  erst nach deiner Freigabe ausstellt (docs/broker.md, Abschnitt „Tokens für KI-Agenten“). Das `--secret` nennt
  dann keinen Eintrag (`HANDLE=@HOST…`); MASCHINE ist ein ID-Präfix des Brokers, den du vorher mit
  `symbolon machine approve` per Fingerabdruck geprüft hast:

  ```
  symbolon agent register --vault agent-ci --name claude-ci \
    --secret 'forgejo=@git.example.org/10m' --broker 'forgejo=1a2b3c4d:forgejo-ci' \
    --allow 'forgejo=GET,POST:/api/v1/repos/ich/projekt/issues/**' ci-runner
  ```

  Bei einer Freigabe schickt dein Gerät dem Broker eine signierte, nur für ihn lesbare Zusage; der Proxy (mit
  `--broker https://broker.example.org`) löst sie ein und bekommt ein Token, das nur für ihn lesbar ist und
  höchstens bis zum Ende des Fensters gilt. Das langlebige Zugangsdatum (Bot-Passwort, App-Schlüssel,
  Client-Secret, Refresh-Token, Cloudflare-Eltern-Token) bleibt auf dem Broker. Forgejo-Tokens löscht der Broker
  nach Ablauf; Proxmox- und Cloudflare-Tokens laufen beim Dienst zum Fensterende ab und werden danach gelöscht;
  GitHub- und OAuth-Tokens laufen erst beim Dienst ab (höchstens eine Stunde bei GitHub, 30 Minuten bei Home
  Assistant, spec/23 L7). Wo der Platzhalter steht, bestimmt der Agent: bei Proxmox VE ist das Token der ganze
  Header-Wert (`Authorization: symbolon://agent/pve`), bei Cloudflare und Home Assistant ein Bearer-Token
  (`Authorization: Bearer symbolon://agent/cf`). Jede Freigabe wird genau einmal eingelöst. Startet der Broker neu,
  nimmt er Freigaben von davor und aus den ersten 2 Minuten danach nicht mehr an; der Agent erfährt den Grund und
  fragt neu.

- `--broker-ssh 'HANDLE=MASCHINE:ROLLE'` macht aus dem Secret ein **SSH-Zertifikat** einer Broker-Rolle der Art
  `ssh` (docs/broker.md, „SSH-Zertifikate für KI-Agenten“). Den Schlüssel erzeugt die Agentenseite pro Anfrage; der
  Agent sieht ihn beim Proxy nie. `--allow` geht hier nicht (Regeln beschreiben HTTP-Anfragen):

  ```
  symbolon agent register --vault agent-ci --name claude-ci \
    --secret 'web=@web-01.example.internal/10m' --broker-ssh 'web=1a2b3c4d:deploy-ssh' ci-runner
  ```

  Der Dialog zeigt „SSH-Zertifikat über Broker-Rolle deploy-ssh für Host web-01.example.internal“ und den
  SHA256-Fingerabdruck des Schlüssels. Ältere Symbolon-Versionen kennen das nicht und lehnen den Eintrag und solche
  Anfragen ab; aktualisiere die Geräte, die entscheiden sollen.

- `#totp` statt eines Felds gibt **TOTP-Einmalcodes** des Eintrags frei, nie den TOTP-Schlüssel (unten,
  „TOTP-Codes“). Braucht `+plain`; `--allow` und `--broker` gehen hier nicht:

  ```
  symbolon agent register --vault agent-ci --name claude-ci \
    --secret 'pypi-otp=PyPI#totp@pypi.org+plain/1m' ci-runner
  ```

`--vault` darf auch ein Tresor sein, den ein anderes Konto mit dir teilt, wenn du dort schreiben darfst. Die genannten
Einträge musst du selbst geschrieben oder geprüft haben (spec/23 AG-9): Hat ein anderes Mitglied einen Eintrag geändert, prüfe
ihn und speichere ihn mit `item edit` noch einmal; vorher lehnt `agent register` ihn ab.

**Rechte ändern:** in der Desktop-App oder in der Android-App unter „Sicherheit“ → „KI-Agenten“: Zugriffe hinzufügen,
ändern und entfernen, Ablauf setzen. Fragt ein Agent nach etwas, das er nicht darf, zeigen das die Android-App unter
„Anfragen von Agenten“ und `symbolon agent list`.

Erneutes `agent register` für dieselbe Maschine und denselben Tresor ersetzt den Eintrag; ein zweiter Eintrag in einem
anderen Tresor wird abgelehnt, weil Anfragen dann mehrdeutig wären (AG-6a).

**Widerrufen:** in der Desktop-App unter „KI-Agenten“, in der Android-App unter „Sicherheit“ → „KI-Agenten“ oder mit
`symbolon agent revoke claude-ci`. Beide Apps und `symbolon agent list` zeigen alle Agenten mit ihrem Zustand und die Apps
auch, wonach jeder fragen darf. Widerrufen sperrt zuerst die Maschine am Server und legt dann den Eintrag in den
Papierkorb; dasselbe geschieht, wenn du den Eintrag in der CLI löschst und ihn zuletzt selbst gespeichert hast. Einen Eintrag, den
in einem geteilten Tresor jemand anderes zuletzt geändert hat, kannst du löschen, ohne dass eine Maschine endet. Eine Freigabe, die noch läuft, beendet der Proxy
in der Regel innerhalb von 5 Minuten, ohne Verbindung zum Server nach höchstens einer Stunde. Wiederherstellen
lässt sich ein Agent nicht, weder aus dem Papierkorb noch aus einer alten Version: Richte ihn neu ein. Werte, die ein Agent im Klartext bekommen hat, kennt er weiter:
ändern.

### 4. Den Proxy starten

```
sudo install -d -o symbolon-proxy -m 0700 /run/symbolon-proxy
sudo -u symbolon-proxy symbolon-proxy --home /var/lib/symbolon-proxy --listen 127.0.0.1:8411 \
  --token-file /run/symbolon-proxy/http_proxy \
  --secret 'forgejo@api.forgejo.example.org' --purpose 'CI von claude-ci'
```

Der Proxy gibt aus:

```
http_proxy (with the proxy token) written to /run/symbolon-proxy/http_proxy
placeholder forgejo=symbolon://agent/forgejo (hosts api.forgejo.example.org, headers Authorization)
```

Das Token steht **nur** in der Datei von `--token-file` (Modus 0600, gehört dem Nutzer des Proxys, wird bei jedem
Start ersetzt und beim Beenden gelöscht), nie auf der Standardausgabe: Die landet unter systemd im Journal, das die
Gruppen `adm`, `wheel` und `systemd-journal` lesen können. Die Datei enthält eine Zeile
`http_proxy=http://agent:3f0c…@127.0.0.1:8411`.

`--secret HANDLE@HOST[,HOST…][/HEADER[,HEADER…]]` nennt die Hosts, für die der Proxy überhaupt fragt, und die
Header, in denen der Platzhalter stehen darf (Standard `Authorization`; z. B. `/Private-Token` für GitLab).
Alles andere lehnt er ab, ohne dich zu fragen. Das Token in `http_proxy` gilt nur für diesen Start; andere lokale
Prozesse können den Proxy ohne es nicht nutzen. Ein systemd-Beispiel:

```ini
# /etc/systemd/system/symbolon-proxy.service
[Service]
User=symbolon-proxy
Environment=SYMBOLON_HOME=/var/lib/symbolon-proxy
ExecStart=/usr/local/bin/symbolon-proxy --listen 127.0.0.1:8411 --secret forgejo@api.forgejo.example.org \
  --token-file /run/symbolon-proxy/http_proxy
RuntimeDirectory=symbolon-proxy
RuntimeDirectoryMode=0700
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
StateDirectory=symbolon-proxy
PrivateTmp=yes
```

### 5. Den Agenten starten

Der Agent bekommt **nur** `http_proxy` und die Platzhalter, nie das Datenverzeichnis des Proxys. APIs spricht er mit
`http://`-Basis-URLs an; der Proxy verbindet sich per HTTPS mit dem echten Host:

```
export "$(sudo cat /run/symbolon-proxy/http_proxy)"
FORGEJO_URL=http://api.forgejo.example.org FORGEJO_TOKEN=symbolon://agent/forgejo \
  bwrap --ro-bind / / --tmpfs /var/lib/symbolon-proxy --tmpfs /run/symbolon-proxy --unshare-pid -- claude
```

Beispiele für Werkzeuge:

- `curl -H "Authorization: token $FORGEJO_TOKEN" http://api.forgejo.example.org/api/v1/user` (curl nimmt
  `http_proxy` von selbst).
- Go- und Python-Clients (`net/http`, `requests`) nehmen `http_proxy` ebenfalls.
- `git` über HTTPS-Remote mit Token: Remote `http://api.forgejo.example.org/org/repo.git` und
  `git -c http.extraHeader="Authorization: token $FORGEJO_TOKEN" push`; auch Basic-Auth
  (`http://user:symbolon%3A%2F%2Fagent%2Fforgejo@…`) funktioniert, der Proxy ersetzt den Platzhalter in den
  dekodierten Anmeldedaten.
- `HTTPS_PROXY` bleibt leer: Der Proxy macht kein CONNECT und bricht kein TLS auf (spec/23 §6.1). Werkzeuge, die
  nur `https://` können, nehmen den HTTP-Socket (`gh`, nächster Abschnitt), sonst den Klartext-Modus (OI-241).

Bei der ersten Anfrage mit einem Platzhalter erscheint auf deinem Desktop der Dialog „Zugangsdaten für einen
KI-Agenten freigeben?“ (oder du entscheidest mit `symbolon agent list` und `symbolon agent approve <id>`, oder in der
Android-App, siehe unten). Bis du entscheidest, hält der Proxy die HTTP-Anfrage fest (höchstens `--timeout`, Standard
9 Minuten; bricht das Werkzeug vorher ab, gilt die Freigabe beim nächsten Versuch). Danach nutzt er den Wert für die
freigegebenen Ziele bis zum Ende des Zeitfensters und vergisst ihn dann. Escape (oder ein Klick neben den Dialog)
schließt ihn, ohne zu entscheiden: Die Anfrage bleibt offen, bis sie abläuft, und erscheint erst nach dem nächsten
Entsperren wieder; zum Ablehnen gibt es „Ablehnen“. Eine andere Anfrage ersetzt die gezeigte nie von selbst: Ist sie
nicht mehr offen, sagt der Dialog das, und die nächste kommt nach „Schließen“. Klappt eine Entscheidung nicht, steht
dieselbe Anfrage wieder da.

### GitHub: `git` und `gh`

Ein Fine-grained Token für genau die Repositories, an denen der Agent arbeiten soll, kommt als Eintrag in den
Agenten-Tresor (`Contents` und `Pull requests` schreibend reichen für Branches und PRs; ohne `Workflows` und ohne
`Administration`). Kurzlebige Tokens stellt der Broker mit einer GitHub App aus ([broker.md](broker.md)).

```
symbolon agent register --vault agent-ci --name claude-ci \
  --secret 'github=github agent@github.com,api.github.com/12h' ci-runner
sudo -u symbolon-proxy symbolon-proxy --home /var/lib/symbolon-proxy --token-file /run/symbolon-proxy/http_proxy \
  --secret 'github@github.com,api.github.com' --window 12h \
  --http-socket /run/symbolon-proxy/http/api.sock --agent-uid 1001
```

Als Benutzer des Agenten (UID 1001), einmal:

```
git config --global url.http://github.com/.insteadOf https://github.com/
git config --global credential.http://github.com.helper \
  '!f() { echo username=x-access-token; echo password=symbolon://agent/github; }; f'
gh config set http_unix_socket /run/symbolon-proxy/http/api.sock
```

und in seiner Umgebung `http_proxy` (aus der Token-Datei) sowie `GH_TOKEN=symbolon://agent/github`. Danach gehen
`git clone`, `git push` und `gh` wie gewohnt mit `https://github.com/…`-Adressen. Eine Freigabe gilt für beide Ziele und
hier für höchstens 12 Stunden, also etwa einmal am Tag.

- `gh` spricht über den Socket (`--http-socket`) unverschlüsselt mit dem Proxy, der die Anfrage per HTTPS weitergibt.
  Der Proxy bricht also kein TLS auf und braucht keine eigene CA (spec/23 PX-20). Der Zugriff hängt an der UID wie
  beim SSH-Socket.
- `gh` schickt dann **alle** Anfragen dorthin. Was `gh` von anderen Hosts lädt (Release-Dateien, Logs von Actions),
  lehnt der Proxy mit 403 ab, solange der Host nicht bei `--secret` steht.
- SSH-Adressen (`git@github.com:…`) gehen nicht: GitHub nimmt SSH-Zertifikate einer eigenen CA nur bei Enterprise
  Cloud. Nimm `https://`.
- Liegt beim Benutzer des Agenten noch ein eigener Zugang (`~/.ssh`, `gh auth login`, ein Credential-Helper), nützt
  der Platzhalter nichts. Der Agent braucht einen eigenen Benutzer, besser eine eigene VM.

### Auf dem Handy entscheiden (Android)

Die Android-App zeigt dieselbe Frage wie der Desktop-Dialog, mit derselben Prüfung auf dem Gerät (spec/23 §5):

- Mit eingeschalteten Benachrichtigungen meldet das Handy zum Beispiel „claude-ci möchte „github-token““ mit
  Bestätigungscode, Ziel und Begründung, auch bei gesperrter App. Der Code steht vorn: So siehst du schon in der Meldung,
  ob die Anfrage von deiner Sitzung kommt. Er ist eine Vergleichshilfe und kein Geheimnis. Bei gesperrter App ist die
  Anfrage noch ungeprüft, deshalb zählt der Code in der Ansicht, in der du freigibst. Die Begründung (`--purpose`)
  schreibt der Agent selbst, Symbolon prüft sie nicht.
  Bei der **ersten** Anfrage eines neuen Agenten steht bei gesperrter App nur „Es gibt Neues“: Den Schlüssel für die
  Meldung bekommt er mit der ersten Entscheidung. Blendet dein Sperrbildschirm vertrauliche Inhalte aus, steht dort nur
  „Ein Agent fragt nach einem Geheimnis“, ohne Code. Server und Push-Dienst können die Meldung nicht lesen.
- Freigeben geht nur in der entsperrten App; erst sie prüft, ob der Agent das Secret überhaupt anfragen darf.
- Nach dem Entsperren (und nach jedem Abgleich, wenn du auf der Tresorliste bist) öffnet die App „Zugangsdaten für
  einen KI-Agenten freigeben?“ von selbst, sobald eine geprüfte Anfrage offen ist; sonst über „Sicherheit“ → „Anfragen
  von Agenten“.
- Steht noch eine Meldung da, zeigt die App deren Anfrage zuerst, egal ob du die Meldung antippst oder nur die App
  entsperrst. Ist die Anfrage nicht mehr offen, sagt die App das (ist gar nichts mehr offen und du hast nicht getippt,
  verschwindet nur die Meldung); andere offene siehst du erst nach „Andere offene
  Anfragen ansehen“. Hast du die Meldung weggewischt, beginnt die App mit der ältesten Anfrage: Vergleiche den Code dort.
- Die Ansicht zeigt eine Anfrage nach der anderen: Agent mit Fingerabdruck, den Bestätigungscode groß mit dem
  Hinweis zum Vergleichen, Secret, Ziel, Verwendung, Erlaubtes, Fenster, Zeitpunkt und die Begründung in
  Anführungszeichen als „Vom Agenten angegeben, nicht geprüft.“
- „Ablehnen“ und „Freigeben“ sind eigene Knöpfe, keiner ist vorgewählt; „Freigeben“ geht erst eine Sekunde nach dem
  Erscheinen einer Anfrage. „Zurück“ entscheidet nichts: Die Anfrage bleibt offen, bis sie abläuft.
- Steht eine Anfrage auf dem Schirm, ersetzt die App sie nie von selbst durch eine andere. Die nächste kommt erst, wenn
  du entschieden hast und das geklappt hat. Läuft die gezeigte ab, wird sie anderswo entschieden oder unter derselben Id
  ausgetauscht, entscheidet die App nichts und sagt, dass sie nicht mehr offen ist.

### Bestätigungscode: welche Sitzung fragt?

Der Dialog zeigt unter dem Namen des Agenten den **Fingerabdruck** seiner Identität (derselbe, den
`symbolon machine init` ausgegeben und den du beim Registrieren abgetippt hast) und einen **Bestätigungscode** wie
`K7F3-QX9M`. Dein Gerät rechnet ihn selbst aus der geprüften Anfrage aus (spec/23 AG-27), nicht aus etwas, das der
Server schickt. Die Agentenseite rechnet ihn aus derselben Anfrage und zeigt ihn, sobald die Anfrage gespeichert ist:

- `symbolon agent request` schreibt vor dem Warten auf stderr:

  ```
  Confirmation code: K7F3-QX9M (the approval dialog shows the same code for this request)
  Agent fingerprint: B4NK-7Q2M-XW3C-9TJD-5ZPF-6HRA-8EGV
  Waiting for a decision on a device of the owner (symbolon agent list)...
  ```

  stdout bleibt der Wert allein.
- `symbolon-proxy` protokolliert vor dem Warten eine Zeile `approval requested` mit Handle, Host und Code
  (`journalctl -fu symbolon-proxy`); beim Start nennt er den Fingerabdruck. Der wartende HTTP-Client sieht den Code
  erst mit der Antwort: im Header `X-Symbolon-Confirm: forgejo=K7F3-QX9M` (ein Eintrag pro Handle, auch bei 403 und
  504) und beim SSH-Endpunkt im JSON (`"confirm"`).

Stimmt der Code im Dialog nicht mit dem überein, was die Sitzung vor dir zeigt, hat eine andere Sitzung oder ein
anderer Prozess mit derselben Identität gefragt: lehne ab. Zwei gleichzeitige Anfragen derselben Identität haben
verschiedene Codes. Der Code ist nur eine Vergleichshilfe, kein Schutz gegen eine gestohlene Identität (siehe oben).

### SSH über den Proxy

Mit `--ssh` bekommt der Proxy zusätzlich einen SSH-Agenten. Der Agent fragt über den Proxy (mit dem Proxy-Token aus
`http_proxy`) nach einem Zertifikat und nutzt danach den Socket; den privaten Schlüssel sieht er nie:

```
sudo -u symbolon-proxy symbolon-proxy --home /var/lib/symbolon-proxy --listen 127.0.0.1:8411 \
  --token-file /run/symbolon-proxy/http_proxy --broker https://broker.example.internal \
  --ssh 'web@web-01.example.internal' --ssh-socket /run/symbolon-proxy/ssh/agent.sock --agent-uid 1001
```

- `--ssh HANDLE@HOST[,HOST…]` nennt die Hosts, für die der Proxy überhaupt fragt (alles andere: 403 ohne Frage).
- `--ssh-socket` ist der Socket des Agenten. Ohne `--agent-uid` darf nur der Nutzer des Proxys hinein
  (Verzeichnis 0700, Socket 0600). Läuft der Agent unter einem anderen Nutzer (empfohlen, spec/23 PX-11), nennt
  `--agent-uid` dessen UID: Das Verzeichnis wird 0711, der Socket 0666, und der Proxy prüft bei jeder Verbindung die
  UID des Gegenübers (SO_PEERCRED); andere Nutzer werden ohne Antwort getrennt und protokolliert.

Im Agenten (der Name `ssh.symbolon.invalid` ist reserviert und verlässt den Proxy nie):

```
curl -s -X POST 'http://ssh.symbolon.invalid/v1/ssh?handle=web&host=web-01.example.internal' \
  -H 'X-Symbolon-Purpose: Deployment v1.4'
# {"expires":"2026-12-13T10:15:00Z","socket":"/run/symbolon-proxy/ssh/agent.sock","confirm":"K7F3-QX9M"}
SSH_AUTH_SOCK=/run/symbolon-proxy/ssh/agent.sock ssh deploy@web-01.example.internal
```

`curl` nimmt `http_proxy` von selbst. Bis du entscheidest, hält der Proxy die Anfrage fest; danach erzeugt er für
diese Freigabe einen Ed25519-Schlüssel, löst die Zusage beim Broker ein, prüft, dass das Zertifikat genau für diesen
Schlüssel ist, und lädt es in seinen Agenten. Der Agent signiert ohne Rückfrage, aber nur Logins zu Servern, die
einen Host-Key der Broker-Rolle vorweisen (OpenSSH ≥ 8.9 schickt dafür `session-bind`), kein Forwarding und keine
SSHSIG-Signaturen. Im offenen Fenster beantwortet der Proxy weitere POSTs ohne neue Frage; am Fensterende verwirft er
Schlüssel und Zertifikat. Eine **schon offene Sitzung** beendet das nicht (spec/23 L8): Lass die Rolle einen
`force_command` mit `timeout` setzen.

### Klartext-Modus

Für Werkzeuge ohne Proxy (der Eintrag braucht `+plain`):

```
TOKEN=$(symbolon agent request --host api.forgejo.example.org --purpose "Release v1.4" forgejo)
```

`symbolon agent request` läuft mit dem Datenverzeichnis der Agenten-Identität, nennt auf stderr Bestätigungscode und
Fingerabdruck, wartet auf die Entscheidung und gibt den Wert aus. Der Dialog warnt in diesem Modus: „Klartext an den Agenten“.

Für ein SSH-Secret (Eintrag mit `+plain`) schreibt `--ssh DIR` Schlüssel und Zertifikat statt einer Ausgabe:

```
symbolon agent request --host web-01.example.internal --broker https://broker.example.internal \
  --ssh ~/.ssh/symbolon web
ssh -i ~/.ssh/symbolon/id_ed25519 deploy@web-01.example.internal
```

`id_ed25519` (0600) und `id_ed25519-cert.pub` gelten bis zum Ende des Zertifikats; der Host ist hier nur ein Hinweis,
der Agent kann sich damit an jedem Server anmelden, der der CA für die Principals der Rolle vertraut.

### TOTP-Codes

Muss sich ein Agent irgendwo mit zweitem Faktor anmelden, gibt ein Secret mit `#totp` (siehe Registrieren) ihm nach
deiner Freigabe **den aktuellen Code**, nicht den TOTP-Schlüssel:

```
CODE=$(symbolon agent request --host pypi.org --purpose "Release v1.4 hochladen" pypi-otp)
```

- Dein Gerät rechnet den Code erst beim Freigeben mit seiner eigenen Uhr. Sind von der aktuellen Periode weniger als
  10 Sekunden übrig, nimmt es den Code der nächsten Periode, damit er nicht schon unterwegs abläuft. Das Fenster
  endet spätestens mit der Periode des Codes (bei 30-Sekunden-Codes also nach höchstens 39 Sekunden); stderr nennt
  es.
- Der Dialog zeigt „Einmalcode (TOTP) aus PyPI – der TOTP-Schlüssel bleibt auf dem Gerät“, das Ziel und das
  Fenster. Der Schlüssel verlässt dein Gerät nie; der Agent kann ohne neue Freigabe keinen weiteren Code erzeugen.
- Nur im Klartext-Modus: Ein Code hat 6 bis 8 Ziffern, zu kurz für den Proxy (er wäre über das Schwärzen schnell
  erraten, spec/23 PX-12). Fragt `symbolon-proxy` danach, lehnt dein Gerät ab, ohne dich zu fragen
  (`symbolon agent list` zeigt den Grund); der Proxy antwortet nach seiner Wartezeit mit 504.
- Grenze (spec/23 L9): Bis zum Ende der Periode hält der Agent den Code im Klartext. Er kann ihn mehrfach oder für
  eine andere Aktion desselben Kontos beim selben Dienst verwenden (etwa eine Anmeldung statt der Freigabe, um die
  er gebeten hat). Das ist die Natur von TOTP. Gib TOTP-Secrets nur Agenten, die sich wirklich anmelden müssen, und
  nimm lieber API-Tokens (mit Broker), wo der Dienst welche anbietet.
- Ältere Symbolon-Versionen kennen `#totp` nicht: Sie zeigen den Agenten-Eintrag als nicht unterstützt und lehnen
  ab; aktualisiere die Geräte, die entscheiden, und die Agentenseite.

## Was der Proxy protokolliert

Eine JSON-Zeile pro Anfrage: Zeit, Methode, Host, Handles, Ergebnis (`forwarded`, `ssh`, `denied`, `refused`,
`timeout`) und Status. Eine Zeile `approval requested` pro Frage an dich mit Handle, Host und Bestätigungscode; beim
Start der Fingerabdruck der Agenten-Identität. Mit `--ssh` zusätzlich eine Zeile pro Zertifikat (Handle, Host, Fingerabdruck, Seriennummer,
Principals, Ende) und eine pro Signaturanfrage an einen geladenen Schlüssel (Fingerabdruck, Nutzer, Ziel-Host-Key,
erlaubt oder nicht, Grund). Nie Pfad, Query, Header-Werte, Werte, Platzhalter, Zertifikat, Schlüssel oder das
Proxy-Token.

## Grenzen und offene Punkte

- TOTP: Ein freigegebener Code gilt bis zum Ende seiner Periode und kann darin mehrfach verwendet werden
  (spec/23 L9).
- SSH: Eine offene Sitzung überdauert Fenster und Zertifikat; Zertifikate lassen sich nicht zurückziehen (OI-222).
  Im Klartext-Modus hält der Agent Schlüssel und Zertifikat bis zu deren Ende (spec/23 L8).

- Kein CONNECT und kein TLS-Aufbrechen (OI-241).
- Android: Je Gerät kommt höchstens eine Meldung pro Minute; bei mehreren offenen Anfragen nennt die gesperrte App nur
  die neueste (spec/17 NT-4, NT-15).
- Die gemerkten entschiedenen Anfragen gelten je Gerät: Ein zweites Gerät deines Kontos kann eine vom Server erneut
  vorgelegte Anfrage einmal zeigen; der Server nimmt aber nur eine Entscheidung pro Anfrage an.
