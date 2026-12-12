# Broker: kurzlebige Zugangsdaten für CI-Jobs (`symbolon-broker`)

Stand: Phase 4, AP 4.1. Normativ ist [spec/22-broker.md](../spec/22-broker.md) (Regeln BR-1…BR-37, Modell M15). Bei
Widersprüchen gilt `spec/`.

Ein CI-Job weist sich mit dem **OIDC-ID-Token** seiner Plattform aus (GitHub Actions, Forgejo Actions) und bekommt
dafür kurzlebige Zugangsdaten: Werte aus dem Tresor, einen **Postgres-Nutzer auf Zeit** oder ein **SSH-Zertifikat**.
Der Job braucht dafür kein einziges langlebiges Secret.

```
CI-Plattform ──ID-Token──► Job ──(TLS, Token)──► symbolon-broker ──► Zugangsdaten (nur für diesen Job)
                                                     │
Symbolon-Server ──(Chiffrat, geprüft wie bei jeder Maschine)──┘   Postgres (CREATE ROLE … VALID UNTIL), SSH-CA
```

`symbolon-broker` ist ein eigenes Programm auf einem **eigenen Host** und standardmäßig **nicht installiert**
(Konzept §1.1, §8.4). Wer nur langlebige Maschinen hat, braucht ihn nicht.

## Vertrauensbündelung (bewusst)

Der Broker ist die eine Stelle, an der Ende-zu-Ende-Verschlüsselung absichtlich endet:

- Er ist eine **Symbolon-Maschine** (spec/05 §10). Ein Mensch hat ihren Fingerabdruck bestätigt; sie liest die
  Tresore, die ihr freigegeben sind, prüft alles, was der Server liefert, und entschlüsselt lokal.
- Während er läuft, hält er im Klartext: den **SSH-CA-Schlüssel**, die **Postgres-Admin-Zugangsdaten**, die
  statischen Secrets und die Policy.
- **Wer den Broker-Host übernimmt, kann alles ausstellen, was diese Schlüssel hergeben**, nicht nur, was die Policy
  erlaubt: Zertifikate für jeden Principal, dem die CA vertraut wird, Postgres-Rollen im Rahmen der Admin-Rechte,
  jedes statische Secret. Policy, Lebensdauern und Rate Limits binden nur den ehrlichen Broker.

Darum wird der Schaden **außerhalb** des Brokers begrenzt:

| Maßnahme | Wirkung |
|---|---|
| Eigene VM, sonst nichts darauf, SSH nur für Betreiber, TPM wo vorhanden | kleine Angriffsfläche des Hosts |
| Ein Broker-Tresor pro Umgebung, nur mit dem, was der Broker braucht | Kompromittierung legt nur diesen Tresor offen |
| Eigene SSH-CA pro Broker; Ziele vertrauen ihr nur für bestimmte Principals (`AuthorizedPrincipalsFile`), nie für root | ein gestohlener CA-Schlüssel öffnet nur diese Konten |
| Postgres-Admin mit `CREATEROLE`, kein Superuser, `ADMIN OPTION` nur auf den Vorlagenrollen (PostgreSQL ≥ 16) | der Admin kann nur Rollen anlegen, die er selbst verwaltet |
| Audit-Log vom Host weg schicken (journald, Log-Sammler) | Spuren bleiben, auch wenn der Host fällt |

**Was der Symbolon-Server kann und was nicht:** Er sieht die Abrufe der Maschine (wie bei jeder Maschine), aber er
kann weder die Policy noch die Schlüssel lesen, noch eine Policy unterschieben oder erweitern: Die Policy ist ein
Tresor-Eintrag, signiert von den Geräten des Eigentümers. Er kann Änderungen zurückhalten (eine Verschärfung der
Policy kommt dann verspätet an) und den Dienst verweigern. Der Server ist nie auf dem Weg zwischen Job und Broker.

## Einrichtung

### 1. Host und Maschine

Auf der Broker-VM (Nutzer `symbolon-broker`, Verzeichnis `/var/lib/symbolon-broker`, Modus 0700):

```
sudo -u symbolon-broker env SYMBOLON_HOME=/var/lib/symbolon-broker \
  symbolon machine init --server https://vault.example.org --account alice --trust <Fingerabdruck> --name broker-01
```

Der Schlüssel der Maschine entsteht auf der VM selbst. Auf einem Gerät des Eigentümers einen **eigenen
Secrets-Tresor** anlegen (nur der Eigentümer, MA-6) und die Maschine freigeben:

```
symbolon vault create broker
symbolon machine approve --vault broker broker-01      # Fingerabdruck vergleichen und eintippen
```

Zurück auf der VM: `symbolon machine accept --name broker`. Der lokale Name `broker` ist der `<vault>` in allen
Referenzen (`symbolon://broker/...`).

### 2. Einträge im Broker-Tresor

```
symbolon item add --vault broker --type ssh-key --title ssh-ca --private-key ./broker-ca
symbolon item add --vault broker --type login   --title pg-admin --username broker_admin --password
symbolon item add --vault broker --type api-key --title PAYMENT_API_KEY --key
```

Die CA erzeugt man einmal (`ssh-keygen -t ed25519 -f broker-ca -C symbolon-broker`), speichert sie im Tresor und
löscht die Datei. Auf den Zielen: `TrustedUserCAKeys /etc/ssh/broker-ca.pub` und `AuthorizedPrincipalsFile
/etc/ssh/principals/%u` mit genau den Principals der Rollen.

Postgres (PostgreSQL ≥ 16), einmal als Superuser:

```sql
CREATE ROLE app_migrate NOLOGIN;                       -- Vorlage: nur die Rechte, die der Job braucht
GRANT CONNECT ON DATABASE app TO app_migrate;
GRANT USAGE ON SCHEMA public TO app_migrate;
GRANT app_owner TO app_migrate WITH INHERIT FALSE, SET TRUE;  -- Migrationen laufen mit SET ROLE app_owner
REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;       -- dynamische Nutzer nur in ihrer Datenbank
CREATE ROLE broker_admin LOGIN CREATEROLE PASSWORD '…';
GRANT app_migrate TO broker_admin WITH ADMIN OPTION;   -- darf Mitglieder der Vorlage anlegen
GRANT pg_signal_backend TO broker_admin;               -- Sitzungen abgelaufener Nutzer beenden
ALTER ROLE broker_admin SET createrole_self_grant = 'set, inherit';
```

**Objekte dynamischer Nutzer werden mit ihnen gelöscht** (`DROP OWNED BY`, BR-25). Was ein Job unter seinem
eigenen Namen anlegt (Tabellen, Funktionen, Sichten), verschwindet beim Aufräumen nach Ablauf der TTL, samt Daten.
Der Broker übergibt nichts an einen anderen Eigentümer: Eine vom Job untergeschobene `SECURITY DEFINER`-Funktion
oder Sicht liefe sonst mit dessen Rechten für jeden späteren Aufrufer, auch für einen Job mit Lesevorlage.
Migrationen, deren Objekte bleiben sollen, laufen deshalb als `app_owner`: `SET ROLE app_owner;` am Anfang oder
`PGOPTIONS="-c role=app_owner"` für den Migrationsschritt (die Vorlage ist dafür Mitglied von `app_owner` mit
`SET`, ohne `INHERIT`; Beispiel: [examples/broker/forgejo-migrate.yml](examples/broker/forgejo-migrate.yml)). Damit bekommt diese eine Vorlage bewusst die Rechte des
Eigentümers; Vorlagen anderer Jobs bekommen sie nicht. `CREATE` auf `public` braucht die Vorlage dann nicht.

Umstieg von älteren Versionen: Das Policy-Feld `owner` gibt es nicht mehr; eine Policy, die es noch enthält, ist
ungültig (nichts wird ausgestellt, nichts aufgeräumt), bis es entfernt ist. Vorher prüfen, welche Objekte noch
dynamischen Nutzern gehören (`SELECT … FROM pg_class WHERE pg_get_userbyid(relowner) LIKE 'symbolon_broker_%'`),
und sie gegebenenfalls von Hand mit `ALTER … OWNER TO app_owner` übernehmen. `GRANT app_owner TO broker_admin`
kann entfallen.

Vorlagenrollen sind `NOLOGIN` und dürfen (auch über Mitgliedschaften) weder `SUPERUSER` noch `CREATEROLE`,
`CREATEDB`, `REPLICATION` oder `BYPASSRLS` erreichen und in keiner eingebauten Rolle `pg_*` Mitglied sein
(`pg_execute_server_program` etwa ist eine Shell als Betriebssystemnutzer der Datenbank, `pg_read_all_data` liest
jede Tabelle); der Broker prüft das vor der ersten Ausstellung (BR-27). Rechte vergibt die Vorlage über gewöhnliche
`GRANT`s; wer eine eingebaute Rolle braucht, nimmt ein statisches Secret. Das Präfix `symbolon_broker_` gehört dem
Broker.

Die Admin-Verbindung des Brokers läuft mit `search_path = pg_catalog, pg_temp`, und jede Funktion, jeder Operator und
jede Tabelle in seinen Abfragen ist mit `pg_catalog.` qualifiziert. Ein Job mit `CREATE` auf einem Schema kann so
keine Funktion unterschieben (etwa `public.starts_with(name, text)`), die dann mit den Rechten von `broker_admin`
läuft (BR-24).

### 3. Die Policy

Die Policy ist JSON (höchstens 64 KiB) im Eintrag, den die lokale Konfiguration nennt (`symbolon://broker/policy`).
Beispiel: [examples/broker/policy.json](examples/broker/policy.json). Vor dem Speichern prüfen und dann einzeilig in
den Tresor legen:

```
symbolon-broker check-policy policy.json
jq -c . policy.json | symbolon item add --vault broker --type api-key --title policy --key
```

Jede Änderung ist eine neue Revision des Eintrags, mit Autor und Verlauf (`symbolon item history policy`). Der
Broker holt die Policy jede Minute; eine **ungültige** Revision ersetzt die alte durch „nichts erlaubt“ (ein
Tippfehler beim Verschärfen lässt nie die weitere alte Policy stehen). Ist der Server länger als `policy_max_age`
(Standard 1 h) nicht live erreichbar, stellt der Broker nichts mehr aus.

Wichtig für Rollen:

- **Jede Rolle muss `repository` einschränken** (`owner/name` oder `owner/*`) **und `ref` oder `environment`.**
  GitHub signiert Tokens für *jedes* Repository auf github.com, auch für die eines Angreifers. Das bloße Muster `*`
  zählt bei `ref` und `environment` nicht als Einschränkung und ist ein Policy-Fehler (jeder Branch, jede Umgebung,
  die ein Workflow nennt).
- `repository_id` und `repository_owner_id` schützen gegen umbenannte oder neu angelegte Repositories gleichen Namens.
- Muster sind exakt oder enden auf `*` (`refs/tags/v*`). Fehlt ein Claim im Token, passt die Rolle nicht.
- Statische Secrets sind **nicht** kurzlebig: Die Antwort ist kurzlebig, der Wert nicht. Für CI besser dynamische
  Postgres-Nutzer und Zertifikate; statische Werte pro Umgebung getrennt halten und rotieren.
- Die eigenen Schlüssel des Brokers (CA, Postgres-Admin) und Felder vom Typ `ssh-private-key` sind nie als statisches
  Secret ausstellbar.

Aussteller: GitHub `https://token.actions.githubusercontent.com` mit `jwks_url`
`https://token.actions.githubusercontent.com/.well-known/jwks`; Forgejo `https://<forgejo>/api/actions`, die
`jwks_url` steht in `https://<forgejo>/api/actions/.well-known/openid-configuration` (`jwks_uri`, muss auf demselben
Host liegen). Für eine eigene CA des Forgejo-Servers `ca` auf einen Eintrag mit dem PEM setzen. Statt `jwks_url` kann
`jwks` die Schlüssel fest enthalten; dann hängt nichts mehr an TLS zum Aussteller, aber ein Schlüsselwechsel der
Plattform braucht eine Policy-Änderung.

### 4. Dienst

Konfiguration [packaging/broker/broker.json](../packaging/broker/broker.json) nach `/etc/symbolon-broker/broker.json`,
TLS-Zertifikat und -Schlüssel nach `/etc/symbolon-broker/tls/`, Unit
[packaging/broker/symbolon-broker.service](../packaging/broker/symbolon-broker.service) installieren. Als Container:
`make image-broker` (distroless, uid 65532, nur das Binary). Der Broker lauscht auf 8443 (TLS 1.3) und auf
`127.0.0.1:8081` (`/healthz`, `/readyz`; bereit, sobald eine gültige, frische Policy geladen ist;
`symbolon-broker healthcheck ready`). Firewall: eingehend 8443 nur von den Runnern; ausgehend nur der
Symbolon-Server, die `jwks_url`s, die Postgres-Ziele.

## Im CI-Job

GitHub: `permissions: id-token: write`; Forgejo: `enable-openid-connect: true` am Job. Dann:

```
symbolon broker run    --url https://broker.example.org --role deploy-web --ssh "$RUNNER_TEMP/ssh" -- ./deploy.sh
symbolon broker export --url https://broker.example.org --role migrate-app     # PG* nach $GITHUB_ENV, mit Masken
```

`run` ist vorzuziehen: Die Werte stehen nur in der Umgebung des Kindprozesses. `export` schreibt in die
Umgebungsdatei der Plattform (zufälliger Heredoc-Begrenzer je Wert) und maskiert vorher jede Zeile jedes Werts. Der
Job erzeugt bei `--ssh` ein Ed25519-Schlüsselpaar im Speicher; nur der öffentliche Schlüssel geht zum Broker. Namen
wie `PATH`, `LD_*`, `GIT_*`, `SSH_*`, `GITHUB_*`, `PG*` werden auf beiden Seiten abgelehnt (BR-37). Ein Token gilt
für genau einen Austausch; ein Job, der mehrere Rollen braucht, holt mehrere Tokens.

Beispiele: [examples/broker/github-deploy.yml](examples/broker/github-deploy.yml),
[examples/broker/forgejo-migrate.yml](examples/broker/forgejo-migrate.yml).

## Prüfung der Tokens (kurz)

Nur RS256 und ES256; `alg: none`, HMAC und Schlüssel im Token-Header (`jwk`, `jku`, `x5c`) werden abgelehnt.
Der Schlüssel kommt aus der Policy des Ausstellers, dessen `iss` exakt passt; `kid` und Schlüsseltyp müssen zum `alg`
passen. Genau eine Audience (die der Policy), `exp`/`iat`/`nbf` mit 60 s Uhrentoleranz, höchstens `max_lifetime`.
Jedes Token wird einmal getauscht (Replay-Schlüssel = SHA-256 der signierten Bytes, auch ohne `jti`). Nach einem
Neustart lehnt der Broker 60 s lang ältere Tokens ab (der Replay-Cache liegt im Speicher); der Job holt einfach ein
neues Token.

## Tokens für KI-Agenten

Der Broker stellt auch kurzlebige API-Tokens für KI-Agenten aus (spec/22 §5a, spec/23 AG-17…AG-19). Statt eines
CI-ID-Tokens kommt eine **Zusage** (Grant), die ein Gerät des Eigentümers nach einer Freigabe signiert und an den
Broker verschlüsselt hat. Der Broker prüft sie gegen das Konto-Log (wie jede Maschine) und stellt pro Zusage genau
ein Token aus, für den Agenten verschlüsselt. Endpunkt: `POST /v1/agent`.

In der Policy (alle Zugangsdaten als Referenzen in den Broker-Tresor):

```json
"agent_roles": [
  {"name": "forgejo-ci", "ttl": "15m", "max_per_hour": 30,
   "forgejo": {"url": "https://git.example.org", "user": "agent-bot",
               "password": "symbolon://broker/agent-bot/password", "scopes": ["read:repository", "write:issue"]}},
  {"name": "gh-issues", "ttl": "1h",
   "github_app": {"api": "https://api.github.com", "app_id": 12345, "installation_id": 678,
                  "key": "symbolon://broker/github-app", "permissions": {"issues": "write"}}},
  {"name": "idp-client", "oauth2": {"token_url": "https://idp.example.org/token", "client_id": "agent",
                                     "client_secret": "symbolon://broker/idp-client", "scopes": ["api.read"]}}
]
```

- **Forgejo:** ein eigener Bot-Nutzer mit nur den Rechten, die Agenten brauchen; der Broker legt pro Freigabe ein
  Token mit den Scopes an und löscht es nach Ablauf (alle 30 s, auch Reste eines abgestürzten Brokers; erkennbar am
  Namen `symbolon-broker-…`).
- **GitHub App:** Installations-Token, eingeschränkt auf Repositories und Rechte; GitHub lässt es nach einer Stunde
  ablaufen, der Proxy benutzt es nur bis zum Fensterende.
- **OAuth 2.0:** Client-Credentials an deinem IdP (Keycloak, Authentik, …); ohne `expires_in` lehnt der Broker ab.

### SSH-Zertifikate für KI-Agenten

Eine Agentenrolle der Art `ssh` stellt statt eines API-Tokens ein OpenSSH-User-Zertifikat aus (spec/22 BR-38, BR-42;
spec/23 AG-20…AG-22). Den Schlüssel erzeugt die Agentenseite pro Anfrage selbst (beim `symbolon-proxy` nur im
Speicher); die Anfrage trägt nur den öffentlichen Schlüssel, dein Gerät zeigt seinen Fingerabdruck, und der Broker
zertifiziert genau diesen Schlüssel aus der Zusage, nie einen aus dem Body. Die CA ist eine der `ssh_cas` (wie für
CI-Rollen):

```json
"ssh_cas": [{"name": "prod", "key": "symbolon://broker/ssh-ca"}],
"agent_roles": [
  {"name": "deploy-ssh", "ttl": "10m", "max_per_hour": 20,
   "ssh": {"ca": "prod", "principals": ["deploy"],
           "force_command": "timeout 600 /usr/local/bin/deploy",
           "source_addresses": ["192.0.2.0/24"], "extensions": ["permit-pty"],
           "hosts": [
             {"name": "web-01.example.internal", "keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA… (Host-Key von web-01)"]},
             {"name": "web-02.example.internal:2222", "keys": ["ssh-ed25519 AAAA… (Host-CA)"], "ca": true}
           ]}}
]
```

- `principals`, `source_addresses`, `force_command`, `extensions` wie bei CI-Rollen (nur User-Zertifikate, nie
  Agent- oder X11-Forwarding); die Laufzeit ist das `ttl` der Rolle (1 min…1 h), höchstens bis zum Ende des
  freigegebenen Fensters.
- `hosts`: die Hosts, für die die Rolle Zertifikate ausstellt (1…64; der Name ist der Host, den du freigibst), je
  1…8 Host-Keys als authorized_keys-Zeile oder mit `"ca": true` die CA ihrer Host-Zertifikate. Der Broker gibt sie
  dem Agenten mit; der SSH-Agent des Proxys signiert nur für einen Server, der einen davon vorweist. Ein Host, der
  nicht in der Rolle steht, wird abgelehnt (403).
- `force_command` mit `timeout` ist dringend empfohlen: OpenSSH prüft das Zertifikat nur beim Login, eine offene
  Sitzung überdauert Fenster und Zertifikat (spec/23 L8). Ohne `force_command` ist die Shell so mächtig wie das
  Konto des Principals auf jedem Server, der der CA vertraut.
- Zertifikat und Host-Keys müssen zusammen in 8192 Bytes passen (sonst 502); bei üblichen Rollen sind es wenige
  hundert Bytes.

Auf den Zielservern (`sshd_config`):

```
TrustedUserCAKeys /etc/ssh/symbolon-agent-ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
ClientAliveInterval 60
ClientAliveCountMax 3
```

`/etc/ssh/symbolon-agent-ca.pub` ist der öffentliche Schlüssel der CA (`ssh-keygen -y -f ca-key`), und
`/etc/ssh/auth_principals/deploy` enthält die Zeile `deploy`: Nur Zertifikate mit diesem Principal dürfen sich als
`deploy` anmelden. Eine eigene CA für Agenten (statt der CA der CI-Jobs) hält die beiden Welten getrennt.

Im Audit-Log stehen pro Zertifikat Seriennummer, Principals, Fingerabdruck des Schlüssels und `valid_before`; die
Key-ID `symbolon-broker:agent:<Anfrage-ID>:<Rolle>` steht auch im Log von `sshd` (`Accepted publickey … ID …`), so
lassen sich Logins einer Freigabe zuordnen. Zurückziehen lässt sich ein Zertifikat nicht (OI-222).

## Betrieb

- **Audit:** jede Anfrage eine JSON-Zeile in `audit_log` (und auf stderr): Ergebnis, Grund, Aussteller, Rolle, die
  wichtigsten Claims (Repository, Ref, Workflow, Run, Actor), Rollenname und Ablauf des Postgres-Nutzers,
  Seriennummer und Principals des Zertifikats; nie Token, Werte oder Passwörter. Jede Zeile enthält den Hash der
  vorherigen: `symbolon-broker audit-verify /var/log/symbolon-broker/audit.log`.
  Einlösungen von Agenten-Zusagen stehen mit `"kind":"agent"` darin: Agent, Anfrage, Rolle, Ziel, freigebendes
  Gerät, Token-Referenz (z. B. der Forgejo-Token-Name, bei SSH die Key-ID) und Ablauf, bei SSH zusätzlich
  Seriennummer, Principals und Schlüssel-Fingerabdruck; nie Zusage, Token oder Zertifikat.
- **Aufräumen:** Alle 30 s beendet der Broker die Sitzungen abgelaufener Postgres-Nutzer, löscht ihre Objekte und
  Rechte und dann die Rolle, auch Reste eines abgestürzten Brokers.
- **Entzug:** `revoke` + `rotate` im Broker-Tresor und `RevokeMachine` am Server (05 MA-5; die CLI bietet das
  Entziehen von Maschinen noch nicht an, siehe docs/cli.md). Sofort wirksam ist das Anhalten des Dienstes auf der VM.
  Nach einem Verdacht auf Kompromittierung: neue CA (Ziele umstellen), neues Postgres-Admin-Passwort, Rollen mit dem
  Präfix `symbolon_broker_` prüfen, statische Secrets rotieren.
- **Rate Limits:** 20 Anfragen/s global (vor jeder Prüfung), pro Rolle `max_per_hour` (Standard 120).

## Grenzen

- Zertifikate lassen sich vor Ablauf nicht zurückziehen (keine KRL, OI-222); die kurze Gültigkeit ist der Entzug.
- Ausstellungen stehen nur im Audit-Log des Brokers, nicht beim Symbolon-Server (OI-220).
- Plattform-Secret und Maschinenschlüssel liegen als Dateien auf der VM; TPM-Versiegelung ist OI-224.
- Eine Broker-Instanz; mehrere bräuchten einen gemeinsamen Replay-Cache (OI-223).
