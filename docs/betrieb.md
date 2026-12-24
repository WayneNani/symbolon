# Betrieb des Symbolon-Servers

Stand: Phasen 0–4 (zuletzt AP 5.3), **kein externes Audit, noch kein signiertes Release**. Nicht für echte
Geheimnisse, bis das Audit (AP 5.1) erledigt ist. Bei Widersprüchen gilt `spec/`; die Server-Details (Schema, RPCs,
Umgebungsvariablen) stehen in `server/README.md`. Was Nutzer wissen müssen: [handbuch.md](handbuch.md); wovor
Symbolon schützt: [bedrohungsmodell.md](bedrohungsmodell.md).

## Erstinstallation in 15 Minuten

Der kürzeste Weg zu einem laufenden Server (Variante A, Podman Quadlet). 15 Minuten gelten, wenn die Voraussetzungen
schon stehen; jeder Schritt verweist auf den ausführlichen Abschnitt weiter unten.

**Voraussetzungen:** eine VM oder ein LXC mit **rootful Podman ≥ 5.0**, verschlüsselter Platte und
**Zeitsynchronisation** ([Uhrzeit](#uhrzeit-ntp)), Caddy auf demselben Host, ein DNS-Name (hier `vault.example.org`) mit TLS über Caddy, eine interne CA für das Zertifikat von Postgres
(oder `server/deploy/pg-tls.sh`), ein Ziel für verschlüsselte Backups (z. B. Borg oder PBS).

1. **Image.** Ein Release prüfen und seinen Digest nehmen ([Release prüfen](#release-prüfen-betreiber)). Vor dem
   ersten Release selbst bauen und den Digest des lokalen Images nehmen:
   ```sh
   make image && podman image inspect symbolon-server:dev --format '{{.Digest}}'
   # in beiden Units: Image=localhost/symbolon-server@sha256:<digest>
   ```
2. **Units und Host** ([Schritt 1](#1-host-vorbereiten)): Bereich für `UserNS=auto` anlegen,
   `server/deploy/quadlet/symbolon*` nach `/etc/containers/systemd/` und `pg_hba.conf` nach `/etc/symbolon/`
   kopieren; in `symbolon-server.container` und `symbolon-migrate.container` den Digest und
   `SYMBOLON_ORIGIN=https://vault.example.org` eintragen.
3. **Postgres-TLS und Secrets** ([Schritt 2](#2-tls-für-postgres), [Schritt 3](#3-secrets)): Zertifikat für den
   Datenbank-Hostnamen `symbolon-db` (ECDSA P-256, nicht Ed25519) von der internen CA oder mit
   `server/deploy/pg-tls.sh`; erlaubt die CA nur bestimmte Namen, einen eigenen Namen wählen. Dann die
   Podman-Secrets `symbolon-db-*` und `symbolon-pgpass-*`.
4. **Datenbank und Rollen** ([Schritt 4](#4-datenbank-und-rollen)): `systemctl start symbolon-db`, dann `app_owner`
   und `app_rw` mit den Passwörtern aus den pgpass-Secrets anlegen.
5. **Migrieren und starten** ([Schritt 5](#5-migrieren-starten-einladen)):
   `systemctl start symbolon-migrate && systemctl start symbolon-server`.
6. **Caddy** ([Schritt 6](#6-caddy)): nur `POST /symbolon.v1.*` und `GET /healthz` an `10.89.250.2:8080`, alles
   andere `404`; hinter einem CDN dessen Bot-Abwehr für diese Pfade aus ([CDN](#hinter-einem-cdn-cdn--caddy--server)).
7. **Prüfen** ([Schritt 7](#7-prüfen)): beide Container `healthy`, `/healthz` antwortet, kein ausgehender Verkehr.
8. **Backup** einrichten und einmal zurückspielen ([Backup und Wiederherstellung](#backup-und-wiederherstellung)),
   `/healthz` in die Überwachung.
9. **Erste Einladung:** `symbolon-admin invite` ([Schritt 5](#5-migrieren-starten-einladen)) gibt ein Token aus
   (24 h, einmal). Über einen vertrauten Weg weitergeben; die Person legt ihr Konto mit `symbolon init` an
   ([handbuch.md](handbuch.md#11-konto-anlegen)).

Danach nach Bedarf: Freigabe- und Anfrage-Links, E-Mail-Bestätigung, Push (Abschnitt 6), Icons (6a), Zeugen (6b),
IdP (6c). Zum Schluss die [Checkliste](#checkliste-für-betreiber) durchgehen.

## Überblick

- **Was läuft:** `symbolon-server` (Connect-API, kein HTML, nur `POST` auf die Dienste und `GET /healthz`) und
  Postgres. `symbolon-admin` läuft nur bei Bedarf (`migrate`, `invite`, `status`, `account disable`/`enable`,
  `delete-account`, `audit-retention`, `idp-clear`) mit der Owner-Rolle.
- **Vertrauensmodell:** Die Clients behandeln den Server als Gegner. Er speichert nur Chiffrat und undurchsichtige
  Blobs. Die **Metadaten sind trotzdem sensibel:** Konten und Handles, Geräte-Autoritäten, Tresorgrößen,
  Zeitpunkte, Sitzungen und das Audit-Log. Backups und Zugänge zur Datenbank werden deshalb wie Secrets behandelt.
- **Henne-Ei:** Der Server bezieht seine eigenen Secrets (DB-Passwörter, TLS-Schlüssel) nie aus Symbolon, sondern
  aus Podman-Secrets bzw. `systemd-creds`. TLS kommt von der internen CA.
- **Härtung (konzept §10, Review M9):** kein ausgehender Verkehr außer zu Postgres, Root-Dateisystem nur lesbar,
  keine Capabilities, keine neuen Privilegien, eigener User-Namespace, Ressourcengrenzen, Health-Check.

| Datei | Zweck |
|---|---|
| `server/deploy/Containerfile` | Image: zwei statische Binaries auf `distroless/static` (CA-Zertifikate, keine Shell), uid 65532 |
| `server/deploy/Containerfile.mailer` | optionales Image des Mailers der E-Mail-Bestätigung: nur `symbolon-mailer`, ebenso gebaut |
| `server/deploy/quadlet/` | Variante A: Podman-Quadlet-Units (Netz, Volume, Postgres, Server, Migration) und `pg_hba.conf` |
| `server/deploy/Containerfile.icons`, `server/deploy/quadlet/symbolon-icons.*` | optionaler Icon-Dienst `symbolon-icons` (spec/19): eigenes Image, eigenes Netz mit Ausgang nur über HTTPS |
| `server/deploy/systemd/` | Variante B: Binary unter systemd-Sandbox, Migration, Health-Check-Timer |
| `server/deploy/pg-tls.sh` | Zertifikat für Postgres ohne interne CA: Einweg-CA nur für den einen Namen, CA-Schlüssel danach gelöscht |
| `server/deploy/symbolon-admin-podman.sh` | `symbolon-admin` für Variante A: Wegwerf-Container mit Image und URL aus `symbolon-migrate.container` |
| `scripts/build-release.sh` | die einzigen Build-Flags für Releases (reproduzierbar) |
| `scripts/release-verify.sh` | Owner-Schritt vor der Offline-Signatur |
| `scripts/image-verify.sh` | Inhalt des Server-Images gegen den lokalen Build (von `release-verify.sh` aufgerufen) |
| `release/allowed_signers` | öffentliche Offline-Signaturschlüssel (FIDO2) |
| `.github/workflows/server-checks.yml` | squawk, unveränderliche Migrationen, Image-Build und Smoke-Test |
| `.github/workflows/release.yml` | Release mit SBOM, Provenance, cosign und Offline-Signatur |

**Komponenten.** Nur Server und Postgres sind nötig. Alles andere ist optional, standardmäßig aus oder nicht
installiert und läuft getrennt vom Server (konzept §1.1):

| Komponente | Wo | Standard | Anleitung |
|---|---|---|---|
| `symbolon-server`, Postgres | eine VM | nötig | dieses Dokument |
| Empfänger- und Einreichungsseiten (Freigabe- und Anfrage-Links) | im Server, `SYMBOLON_SHARE_DIR` | aus | Abschnitt 6 |
| `symbolon-mailer` (E-Mail-Bestätigung der Links) | eigener Container, einziger Weg zum SMTP-Server | aus | Abschnitt 6 |
| Push-Dienst (z. B. ntfy) für die Android-App | eigener Dienst | aus | Abschnitt 6 |
| `symbolon-icons` (Website-Icons) | eigener Container, eigene Herkunft, Ausgang nur HTTPS | nicht installiert | Abschnitt 6a |
| `symbolon-witness` (Transparenz-Zeuge) oder ein fremder C2SP-Zeuge | bei Dritten, nicht beim Betreiber | nicht installiert | Abschnitt 6b |
| IdP einer Organisation | extern; der Server liest nur eine Datei mit Schlüsseln | aus | Abschnitt 6c |
| `symbolon-broker` (CI-Jobs) | eigener Host | nicht installiert | [broker.md](broker.md) |
| `symbolon-eso` (External Secrets Operator) | im Kubernetes-Cluster | nicht installiert | [kubernetes.md](kubernetes.md) |
| `symbolon-proxy` (KI-Agenten) | auf dem Host des Agenten, beim Nutzer | – | [agents.md](agents.md) |
| Update-Metadaten (TUF) | GitHub Pages des Projekts | – | [release.md](release.md); der Betreiber tut nichts |

Broker, `symbolon-eso` und `symbolon-proxy` sind Maschinen bzw. Clients eines Kontos; für den Server sind sie normale
Clients, er braucht dafür keine Einstellung.

### Uhrzeit (NTP)

Jede angemeldete Anfrage trägt einen signierten Zeitstempel. Der Server nimmt ihn nur von **60 s in der
Vergangenheit bis 30 s in der Zukunft** an (spec/05 SV-6). Server **und** Clients brauchen deshalb eine per NTP
gestellte Uhr:

- **Server:** auf dem Host (bzw. dem Hypervisor der VM) `chrony` oder `systemd-timesyncd`;
  `timedatectl` zeigt `System clock synchronized: yes`. Container und LXC nutzen die Uhr des Hosts. Ein Server, dessen
  Uhr falsch geht, sperrt alle Clients mit richtiger Uhr aus.
- **Clients:** Zeitsynchronisation an (bei Desktop und Handy Standard). Geht eine Uhr zu weit falsch, weist der Server
  die Anfrage mit der eigenen Uhrzeit ab, und der Client meldet „this device's clock and the server's differ …“ samt
  Abweichung (SV-11). Die Angabe des Servers ist ungeprüft und dient nur der Anzeige; der Client stellt nichts danach.
  Meldet ein Client mit richtiger Uhr eine Abweichung, geht die Uhr des Servers falsch.
- Die Anmeldung selbst prüft keine Uhrzeit; eine falsche Uhr fällt erst bei der ersten Anfrage danach auf.

## RP-ID der Passkeys

Passkeys gehören zu einer **RP-ID** (spec/02 §13). Standard ist **`symbolon.space`**, egal unter welcher Domain der
eigene Server läuft (Review H5). Eine private Installation kann eine eigene RP-ID nutzen (Entscheidung 2026-11-25).

- `SYMBOLON_ORIGIN` ist der **eigene** Server (`https://vault.example.org`). Er wird in jede Anmeldesignatur
  gebunden und hat mit WebAuthn nichts zu tun.
- `SYMBOLON_RP_ID` ist die RP-ID dieser Installation, Standard `symbolon.space`. Erlaubt ist ein Hostname in
  Kleinbuchstaben mit mindestens zwei Labels, ohne Schema, Port und Pfad und keine IP-Adresse; sonst startet der
  Server nicht. Das Log zeigt sie beim Start (`listening … rp_id=…`).
- `SYMBOLON_WEBAUTHN_ORIGINS` ist standardmäßig `https://<SYMBOLON_RP_ID>` und bleibt meist leer. Die Domain des
  Servers gehört **nicht** hinein: Die Assertion wird für `rpIdHash = SHA-256(RP-ID)` geprüft.
  `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS` nimmt die Android-Origins (`android:apk-key-hash:…`) der App-Builds auf, die sich
  anmelden dürfen: bei `symbolon.space` die offiziellen, bei einer eigenen RP-ID der eigene Build
  ([android.md](android.md#eigene-rp-id)).
- Die RP-ID gehört zum **Konto**: Jede Person legt ihr Konto mit derselben RP-ID an (`symbolon init --rp-id
  passkey.example.org`, [handbuch.md](handbuch.md)). Clients merken sie sich und übernehmen sie nie vom Server. Ein
  Server mit einer anderen RP-ID wird abgewiesen („the server uses …, this account …“). `init` und `recover`
  vergleichen schon vor dem Anlegen mit der RP-ID, die der Server über die öffentliche RPC `GetRelyingParty` meldet
  (nur dieser Wert, rate-limitiert wie die übrigen öffentlichen Aufrufe; spec/02 RI-8). Die RP-ID einer laufenden
  Installation darum **nicht ändern**: Bestehende Passkeys gehören zur alten, und die Clients verweigern dann jede
  Passkey-Zeremonie.

### Standard `symbolon.space`

Wer selbst hostet, betreibt unter `symbolon.space` nichts. Die Domain gehört dem Projekt, liefert nur
`/.well-known/apple-app-site-association` und `/.well-known/assetlinks.json` und kein HTML (DNSSEC, CAA). Folge
(spec/00): Wer `symbolon.space` kontrolliert, könnte eine Seite bauen, die PRF-Werte abfragt. Darum ist die Domain ein
Owner-Asset mit Hardware-Key-geschütztem Registrar- und DNS-Zugang. Der Betreiber des eigenen Servers kontrolliert sie
nicht.

### Eigene RP-ID

**Preis zuerst:** Wer die Domain der RP-ID kontrolliert, kann eine Seite bauen, die vom Authenticator PRF-Werte und
damit die Tresorschlüssel abfragt, sobald jemand dort einen Passkey-Dialog bestätigt. Bei einer eigenen RP-ID ist das
der Betreiber. Das passt für eine private Installation (Betreiber und Nutzer sind dieselbe Person) oder wenn alle
Nutzer dem Betreiber ohnehin DNS und Hosting anvertrauen; gegen einen bösartigen Betreiber eines geteilten Servers
schützt es nicht (spec/00, bekannte Grenzen).

Einrichtung, Beispiel `passkey.example.org`:

1. **Eigene Subdomain nur für die RP-ID**, nie die nackte Domain `example.org`. Eine Seite auf `cloud.example.org`
   (etwa eine Nextcloud mit einer XSS-Lücke) darf `example.org` als RP-ID beanspruchen, aber nicht die
   Geschwister-Subdomain `passkey.example.org`.
2. Der Host liefert nur `/.well-known/assetlinks.json` (später `/.well-known/apple-app-site-association`) und **kein
   HTML**, sonst `404`. Beispiel für Caddy:
   ```
   passkey.example.org {
       handle /.well-known/assetlinks.json {
           root * /srv/passkey
           file_server
       }
       respond 404
   }
   ```
3. `assetlinks.json` nennt den **eigenen** Android-Build: eigener Paketname und SHA-256 des eigenen
   Signaturzertifikats ([android.md](android.md#eigene-rp-id)):
   ```json
   [{"relation": ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
     "target": {"namespace": "android_app", "package_name": "org.example.symbolon",
                "sha256_cert_fingerprints": ["AA:BB:…"]}}]
   ```
4. **DNSSEC** für die Zone und ein **CAA**-Eintrag, der nur die eigene CA erlaubt
   (`example.org. CAA 0 issue "letsencrypt.org"`).
5. Server: `SYMBOLON_RP_ID=passkey.example.org`; für den eigenen Android-Build
   `SYMBOLON_WEBAUTHN_OPAQUE_ORIGINS=android:apk-key-hash:<base64url des SHA-256 des Signaturzertifikats>`.
6. Konten mit `symbolon init --rp-id passkey.example.org` anlegen. Die RP-ID steht auf dem Wiederherstellungsblatt;
   wer ein Gerät mit Recovery-Code oder Security-Key ohne Kopplung einrichtet, gibt sie mit `--rp-id` an.

iOS und macOS sind noch nicht gebaut. Eine eigene RP-ID braucht dort später einen eigenen Build mit der Associated
Domain `webcredentials:passkey.example.org` und eine `apple-app-site-association` auf dem RP-ID-Host. Die CLI und die
Desktop-App unter Linux brauchen nichts davon: Sie sprechen mit Security-Keys direkt (CTAP2).

## Variante A: Podman Quadlet (empfohlen)

Für eine VM oder einen LXC mit **rootful** Podman ≥ 5.0 (`Notify=healthy`). Caddy läuft auf demselben Host.

**Netz und ausgehender Verkehr.** `symbolon.network` ist `Internal=true`: kein Default-Route, kein Masquerading,
netavark verwirft jede Weiterleitung zwischen dieser Bridge und anderen Interfaces. Server und Postgres erreichen
nur einander. Der Host behält die Gateway-Adresse `10.89.250.1` auf der Bridge, Caddy erreicht den Server direkt
unter `10.89.250.2:8080`; ein `PublishPort` gibt es nicht (netavark leitet auf internen Netzen keine Ports weiter).
Kurzlebige Container (Migration, Admin) bekommen Adressen aus `10.89.250.8/29` und blockieren so nie die festen.
Rootless Podman: Die Bridge liegt dann nicht auf dem Host; dort stattdessen
`PublishPort=127.0.0.1:8080:8080` (im Unit-File auskommentiert, so lokal geprüft).

### 1. Host vorbereiten

```
# UserNS=auto braucht einen Bereich für Podman (rootful):
grep -q '^containers:' /etc/subuid || echo 'containers:2147483647:2147483648' >> /etc/subuid
grep -q '^containers:' /etc/subgid || echo 'containers:2147483647:2147483648' >> /etc/subgid
install -d -m 0755 /etc/symbolon
install -m 0644 server/deploy/quadlet/pg_hba.conf /etc/symbolon/pg_hba.conf
install -m 0644 server/deploy/quadlet/symbolon* /etc/containers/systemd/
```

In `symbolon-server.container` und `symbolon-migrate.container` den Digest eines geprüften Releases eintragen
(Abschnitt „Release prüfen“) und `SYMBOLON_ORIGIN` setzen. Wenn `10.89.250.0/28` auf dem Host belegt ist: Netz,
feste Adressen, `SYMBOLON_TRUSTED_PROXIES` und `pg_hba.conf` gemeinsam ändern.

### 2. TLS für Postgres

Der Server akzeptiert nur `sslmode=verify-full` (`SYMBOLON_INSECURE_DB=true` ist nur für lokale Entwicklung): Das
Zertifikat von Postgres muss den **Datenbank-Hostnamen** tragen, unter dem Server, Migration, Mailer und
`symbolon-admin` die Datenbank ansprechen. Standard ist **`symbolon-db`** (der Containername im DNS von Podman, SAN
`DNS:symbolon-db`). Schlüsseltyp **ECDSA P-256 oder RSA, nicht Ed25519:** Postgres kann für Ed25519-Zertifikate keine
SCRAM-Channel-Binding-Daten bilden, die Anmeldung scheitert dann mit „SCRAM channel binding negotiation error“
(lokal beobachtet). `pg_hba.conf` erlaubt nur `hostssl` mit `scram-sha-256` aus dem internen Netz; Postgres
verlangt TLS 1.3. Zwei Wege zum Zertifikat:

**a) Interne CA.** Sie stellt ein Zertifikat für den Datenbank-Hostnamen aus. Darf die CA nur bestimmte Namen
ausstellen (Name Constraints, z. B. nur `*.internal`), bekommt sie für `symbolon-db` keins. Dann einen erlaubten
Namen wählen, hier `db.symbolon.internal`, und ihn an **allen** Stellen statt `symbolon-db` eintragen:

1. Zertifikat mit SAN `DNS:db.symbolon.internal`.
2. In `symbolon-server.container`, `symbolon-migrate.container` und (falls genutzt) `symbolon-mailer.container` die
   Zeile `AddHost=db.symbolon.internal:10.89.250.3` einkommentieren (die feste Adresse von `symbolon-db`) und den
   Namen in die Datenbank-URL setzen:
   ```sh
   host=db.symbolon.internal
   cd /etc/containers/systemd
   for f in symbolon-server.container symbolon-migrate.container symbolon-mailer.container; do
     [ -f "$f" ] && sed -i "s|^#AddHost=db.symbolon.internal:|AddHost=$host:|; s|@symbolon-db:5432/|@$host:5432/|" "$f"
   done
   grep -n "$host" symbolon-*.container       # je Unit zwei Zeilen: AddHost und URL
   ```
3. Die pgpass-Secrets mit demselben Namen anlegen ([Schritt 3](#3-secrets), Variable `db`), ebenso den
   Admin-Wrapper ([symbolon-admin im Container](#symbolon-admin-im-container)).

`symbolon-db.container` bleibt unverändert. Variante B ist davon nicht betroffen: Dort steht ohnehin ein frei
gewählter Name (`db.example.org`) in den Units.

**b) Ohne interne CA: `server/deploy/pg-tls.sh`.** Das Skript erzeugt eine Einweg-Mini-CA (ECDSA P-256), die per
Name Constraint nur den einen Namen signieren darf, signiert damit das Zertifikat der Datenbank und **löscht den
CA-Schlüssel** sofort wieder. Niemand kann danach ein weiteres Zertifikat unter dieser CA ausstellen; die CA-Datei
pinnt also faktisch genau dieses eine Zertifikat. Das Skript gibt keine Schlüssel aus, nur Dateinamen und das
Ablaufdatum.

```sh
server/deploy/pg-tls.sh symbolon-db /root/pg-tls     # oder der eigene Name, z. B. db.symbolon.internal
podman secret create symbolon-db-tls-cert /root/pg-tls/server.crt
podman secret create symbolon-db-tls-key  /root/pg-tls/server.key
podman secret create symbolon-db-ca       /root/pg-tls/db-ca.crt
rm /root/pg-tls/server.key
```

Gültigkeit 825 Tage (`PG_TLS_DAYS`, 1 bis 3650). Vor Ablauf das Skript erneut ausführen und **alle drei** Secrets
ersetzen (`podman secret rm …`, neu anlegen), dann `symbolon-db`, `symbolon-server` und ggf. `symbolon-mailer` neu
starten: Ein neues Zertifikat passt nur zur neuen CA-Datei. Das Ablaufdatum gehört in die Überwachung
(`openssl x509 -in /root/pg-tls/server.crt -noout -enddate`, die öffentlichen Dateien dürfen liegen bleiben).

### 3. Secrets

Podman-Secrets, nie Dateien im Repository oder `EnvironmentFile` mit Klartext. Passwörter erzeugen, ohne dass sie
in der Shell-History landen:

```
pw() { openssl rand -base64 33 | tr -d '\n'; }
pw | podman secret create symbolon-db-superuser -
podman secret create symbolon-db-tls-cert /pfad/symbolon-db.crt   # Kette (Weg a); Weg b: siehe Schritt 2
podman secret create symbolon-db-tls-key  /pfad/symbolon-db.key   # danach die Datei löschen
podman secret create symbolon-db-ca       /pfad/interne-ca.crt
db=symbolon-db                                  # Datenbank-Hostname wie im Zertifikat (Schritt 2)
rw="$(pw)"; owner="$(pw)"
printf '%s:5432:symbolon:app_rw:%s\n'    "$db" "$rw"    | podman secret create symbolon-pgpass-rw -
printf '%s:5432:symbolon:app_owner:%s\n' "$db" "$owner" | podman secret create symbolon-pgpass-owner -
```

Der Server liest das Passwort über `PGPASSFILE` (pgx); die Datenbank-URL in den Units enthält kein Secret.
Podmans Standard-Treiber `file` legt Secrets nur für root lesbar, aber unverschlüsselt unter
`/var/lib/containers/storage/secrets/` ab. Wer das nicht will, nutzt den Treiber `shell` mit `systemd-creds`
(`decrypt` liefert den Wert, verschlüsselt mit dem Host-Schlüssel bzw. TPM2).

### 4. Datenbank und Rollen

```
systemctl daemon-reload
systemctl start symbolon-db          # wartet, bis pg_isready gesund meldet
podman exec -it symbolon-db psql -U postgres
```

```
create role app_owner login nosuperuser nocreatedb nocreaterole nobypassrls;
create role app_rw    login nosuperuser nocreatedb nocreaterole nobypassrls;
alter role app_rw set statement_timeout = '5s';
alter role app_rw set lock_timeout = '2s';
alter role app_rw set idle_in_transaction_session_timeout = '10s';
create database symbolon owner app_owner;
revoke all on database symbolon from public;
grant connect on database symbolon to app_rw;
\password app_owner
\password app_rw
```

Die Passwörter sind dieselben wie in den pgpass-Secrets (`$owner`, `$rw`). Die Rollen legt der Betreiber an, nie
eine Migration; `app_rw` besitzt nichts (`server/internal/store/invariants_test.go` prüft das).

### 5. Migrieren, starten, einladen

```
systemctl start symbolon-migrate     # symbolon-admin migrate als app_owner, Ausgabe im Journal
systemctl start symbolon-server      # aktiv erst, wenn der Health-Check gesund ist
install -m 0755 server/deploy/symbolon-admin-podman.sh /usr/local/sbin/symbolon-admin
symbolon-admin invite
```

`invite` gibt das Token einmal auf dem Terminal aus (24 h gültig) und deshalb nicht über eine Unit, sonst stünde
es im Journal. `status` geht genauso.

#### symbolon-admin im Container

Im Image gibt es keine Shell, und `symbolon-admin` braucht die Owner-Zugangsdaten, die der Server nie bekommt.
`server/deploy/symbolon-admin-podman.sh` (installiert als `/usr/local/sbin/symbolon-admin`) startet dafür einen
Wegwerf-Container und nimmt **Image-Digest, Datenbank-URL und `AddHost=`** aus
`/etc/containers/systemd/symbolon-migrate.container`. So passt der Admin immer zum installierten Build und zum
Datenbank-Hostnamen; nach einem Upgrade ist nichts nachzuziehen.

```
symbolon-admin status                       # Build, Schema-Version, Zählerstände
symbolon-admin invite                       # Token nur auf diesem Terminal
symbolon-admin account disable alice        # sperrt das Konto, beendet alle Sitzungen sofort
symbolon-admin delete-account alice         # Vorschau; mit --yes endgültig
symbolon-admin audit-retention 30
```

Der Container läuft wie die Units: internes Netz `symbolon`, nur lesbares Root-Dateisystem, keine Capabilities,
eigener User-Namespace, uid 65532. Das Passwort kommt aus dem Podman-Secret `symbolon-pgpass-owner` und steht nie auf
der Kommandozeile oder im Journal. Ein Terminal (`-it`) bekommt der Container nur, wenn eins da ist; in Skripten geht
also auch `symbolon-admin status | …`. Andere Unit-Datei: `SYMBOLON_MIGRATE_UNIT=/pfad/…`.

### 6. Caddy

Nur die Connect-API (`POST` auf `/symbolon.v1.*`) und `GET /healthz` gehen an den Server, alles andere beantwortet
Caddy mit `404`. Der Server würde andere Pfade selbst ablehnen; so kommen sie gar nicht erst bei ihm an.

```
vault.example.org {
	@api {
		method POST
		path /symbolon.v1.*
	}
	handle @api {
		request_body {
			max_size 4MB
		}
		reverse_proxy 10.89.250.2:8080 {
			header_up X-Forwarded-For {client_ip}
		}
	}
	@health {
		method GET
		path /healthz
	}
	handle @health {
		reverse_proxy 10.89.250.2:8080
	}
	handle {
		respond 404
	}
	header Strict-Transport-Security "max-age=63072000"
}
```

`header_up X-Forwarded-For {client_ip}` ersetzt einen mitgeschickten Header durch die Adresse, die Caddy für den
Client hält; ohne CDN ist das die Gegenstelle der TLS-Verbindung. Der Server traut `X-Forwarded-For` nur von
`10.89.250.1` (`SYMBOLON_TRUSTED_PROXIES`) und nimmt sonst die Adresse der Verbindung; so greifen die Rate Limits je
Client-Adresse (spec/05, OI-39). Läuft Caddy auf einem anderen Host, gehört dessen Adresse hinein, z. B.
`SYMBOLON_TRUSTED_PROXIES=192.0.2.20/32`.

**Anhänge (spec/04 §4.1).** Die verschlüsselten Stücke liegen in Postgres (`app.attachment_chunks`, Migration
00008) und sind damit im normalen Datenbank-Backup. Jede Datei zählt gegen eine Quote je Tresor und je hochladendem
Konto: `SYMBOLON_ATTACHMENT_VAULT_QUOTA` (Standard 2 GiB) und `SYMBOLON_ATTACHMENT_ACCOUNT_QUOTA` (Standard 8 GiB),
in Bytes; `0` oder leer bedeutet Standard. Nicht abgeschlossene Uploads löscht der Server nach 24 Stunden.
Stücke einer entfernten Datei bleiben bis zum endgültigen Löschen des Eintrags (OI-60). Die Datenbank wächst also
mit den Quoten; die Plattengröße der Datenbank-VM danach bemessen.

**Einträge (spec/04 §3.1).** Auch die Revisionen der Einträge haben eine Quote je Tresor und je schreibendem Konto:
`SYMBOLON_ITEM_VAULT_QUOTA` (Standard 1 GiB) und `SYMBOLON_ITEM_ACCOUNT_QUOTA` (Standard 4 GiB), in Bytes; `0` oder
leer bedeutet Standard. Jede Revision zählt mit ihrer Größe plus 1 KiB, der Bestand zählt seit Migration 00039 mit.
Üblich sind wenige KiB je Revision; der Standard reicht für Hunderttausende. Ist eine Quote voll, lehnt der Server
neue Revisionen mit einer eigenen Meldung ab; Lesen und endgültiges Löschen gehen weiter (eine kleine Reserve ist dafür
frei), und das Löschen gibt den Platz in der Quote zurück. Den Stand zeigt als Eigentümer der Datenbank:

```sql
select vault_id, pg_size_pretty(bytes) from app.item_usage_vaults order by bytes desc limit 10;
select account_id, pg_size_pretty(bytes) from app.item_usage_accounts order by bytes desc limit 10;
```

**Plattenalarm.** Die Quoten begrenzen einzelne Tresore und Konten, nicht die Instanz: im ungünstigsten Fall belegt
jedes Konto beide Kontoquoten, dazu kommen Logs und Audit. Läuft die Platte voll, hält Postgres an und niemand kann mehr
schreiben. Deshalb den freien Platz des Dateisystems mit den Postgres-Daten überwachen und bei 80 % Belegung warnen,
bei 90 % dringend alarmieren; ebenso das Ziel der Backups. Bei unbekannten Nutzern die Quoten senken.

**Freigabe-Links (optional, spec/08 §7).** Standardmäßig aus. Das Server-Image enthält die Empfängerseite und die
Einreichungsseite unter `/usr/share/symbolon/share` (OI-52): der Release baut sie reproduzierbar, auf dem Runner und im
Image-Build, und vergleicht beide Male mit `share/SHA256SUMS`; die Hashes stehen in den Release-Notes. Zum Einschalten
im Quadlet `Environment=SYMBOLON_SHARE_DIR=/usr/share/symbolon/share` setzen. Wer die Seite selbst baut
(`make share-verify` vergleicht mit `share/SHA256SUMS`), legt die drei Dateien aus `share/dist` (`index.html`,
`share.js`, `share.css`) in ein nur lesbares Verzeichnis, hängt es in den Container ein und setzt
`SYMBOLON_SHARE_DIR` darauf. Der Server protokolliert beim Start die SHA-256 der Dateien, mountet dann
`ShareLinkService` und liefert die Seite unter `/share/` mit strikter CSP, `Referrer-Policy: no-referrer` und
`Cache-Control: no-store` aus. In Caddy kommt dafür vor `handle { respond 404 }`:

```
	handle /share/* {
		reverse_proxy 10.89.250.2:8080
	}
```

**Anfrage-Links (optional, spec/18 §7, §8).** Zusätzlich zu den Freigabe-Links und ebenfalls standardmäßig aus.
`make share-page` baut auch die Einreichungsseite (`request.html`, `request.js`, `request.css`); diese drei Dateien
gehören ins selbe Verzeichnis wie die Empfängerseite. Mit `SYMBOLON_REQUEST_LINKS=on` lädt der Server sie beim
Start, protokolliert ihre SHA-256, mountet `RequestLinkService` und liefert die Seite unter `/request/` aus (eigene
CSP mit genau den zwei Endpunkten, kein Zugriff auf die Zwischenablage). Ohne `SYMBOLON_SHARE_DIR` startet der
Server mit dieser Einstellung nicht. Einreichungen liegen verschlüsselt in Postgres (`app.request_submissions`,
höchstens 10 je Anfrage, 32 offene und 128 Anfragen je Konto) und werden 30 Tage nach dem Ende einer Anfrage
gelöscht. In Caddy entsprechend:

```
	handle /request/* {
		reverse_proxy 10.89.250.2:8080
	}
```

Caddy darf für `/share/` keine eigenen Header setzen, die die CSP lockern, und sollte keine Request-Bodys
protokollieren (die Share-ID steckt im Body von `OpenShareLink`, nie in der URL). Abgelaufene Freigaben löscht der
Server selbst (alle 5 Minuten und bei jeder Anfrage an den Dienst).

**E-Mail-Bestätigung (optional, spec/18 §10).** Standardmäßig aus und nur zusammen mit Freigabe- oder
Anfrage-Links sinnvoll. Wer einen Link erstellt, kann eine E-Mail-Adresse angeben (`--email`); der Empfänger bekommt
beim Öffnen einen 6-stelligen Code an diese Adresse und muss ihn eingeben. Das hält Leute ab, die nur den Link
gefunden haben, wenn der Server ehrlich ist; am Schutz des Inhalts ändert es nichts (der Server setzt die Bestätigung
durch wie den Ablauf). Der API-Server verschickt **keine** Mail und bekommt keinen Weg nach außen: Ein eigener Dienst
`symbolon-mailer` (eigenes Image, eigener Container, eigene Datenbankrolle) liest die Warteschlange und spricht als
einziger mit einem SMTP-Server.

1. Rolle anlegen (vor `symbolon-migrate`, dann vergibt Migration 00020 die Rechte selbst):
   ```
   create role app_mailer login nosuperuser nocreatedb nocreaterole nobypassrls;
   alter role app_mailer set statement_timeout = '5s';
   alter role app_mailer set lock_timeout = '2s';
   alter role app_mailer set idle_in_transaction_session_timeout = '10s';
   grant connect on database symbolon to app_mailer;
   \password app_mailer
   ```
   Kommt die Rolle erst nach der Migration dazu, als `app_owner` nachholen:
   `grant usage on schema app to app_mailer; grant execute on function app.claim_mail(integer),
   app.mail_result(bigint, text) to app_mailer;`. Mehr darf die Rolle nicht: keine Tabelle, nur diese zwei
   Funktionen (`invariants_test.go` prüft das).
2. Secrets: `printf '%s:5432:symbolon:app_mailer:%s\n' "$db" "$mailer" | podman secret create
   symbolon-pgpass-mailer -` (`$db` wie in Schritt 3) und das Passwort des Absender-Kontos beim Mail-Provider als
   `symbolon-smtp-password` (nur der Mailer-Container bekommt es; der API-Server sieht keine SMTP-Zugangsdaten).
3. Image bauen (`make image-mailer`, `server/deploy/Containerfile.mailer`: nur `symbolon-mailer` auf
   `distroless/static`), `server/deploy/quadlet/symbolon-mailer.container` und `symbolon-mail.network` nach
   `/etc/containers/systemd/` kopieren, Image, `SYMBOLON_ORIGIN`, `SYMBOLON_MAILER_FROM`,
   `SYMBOLON_MAILER_SMTP_HOST`, `…_PORT` und `…_USER` eintragen. `pg_hba.conf` erlaubt `app_mailer` nur von
   `10.89.250.4`.
4. Ausgang des Mailers auf den einen SMTP-Server beschränken (nftables, eigene Tabelle, Priorität vor netavark;
   Adresse und Port des Submission-Servers einsetzen):
   ```
   table inet symbolon_mail {
   	chain forward {
   		type filter hook forward priority filter - 10; policy accept;
   		ip saddr 10.89.252.0/29 ip daddr 192.0.2.25 tcp dport 587 accept
   		ip saddr 10.89.252.0/29 udp dport 53 accept
   		ip saddr 10.89.252.0/29 ct state established,related accept
   		ip saddr 10.89.252.0/29 drop
   	}
   }
   ```
   (DNS nur, wenn der Name nicht per `AddHost=` im Quadlet steht; dann die Zeile streichen.)
5. Im Quadlet des Servers `Environment=SYMBOLON_MAIL_CONFIRM=on` setzen (braucht `SYMBOLON_SHARE_DIR`), beide
   Dienste neu starten. Die CSP der Seiten erlaubt dann zusätzlich genau den Code-Endpunkt.

**SMTP:** nur mit TLS. Port 587 mit STARTTLS (muss angeboten werden und klappen, sonst wird nichts gesendet) oder
465 mit TLS ab dem ersten Byte (`SYMBOLON_MAILER_SMTP_TLS=implicit`), TLS ≥ 1.2, Zertifikat muss zum Host-Namen
passen (eigene CA: `SYMBOLON_MAILER_SMTP_CA` auf eine PEM-Datei), `AUTH PLAIN` nur im TLS-Kanal. Keine Weiterleitung
an einen offenen Relay nötig: ein normales Postfach beim eigenen Provider reicht.

**Absender-Domain (DKIM, SPF, DMARC):** `SYMBOLON_MAILER_FROM` ist eine Adresse der eigenen Domain, z. B.
`symbolon@example.org`. Damit die Codes ankommen und niemand sie fälschen kann:
- **SPF:** Der TXT-Eintrag von `example.org` nennt den Submission-Server des Providers (z. B.
  `v=spf1 include:_spf.provider.example ~all`).
- **DKIM:** Der Provider signiert ausgehende Mails von `example.org`; den öffentlichen Schlüssel als TXT unter
  `<selector>._domainkey.example.org` veröffentlichen (Anleitung des Providers).
- **DMARC:** `_dmarc.example.org` mit mindestens `v=DMARC1; p=quarantine; adkim=s; aspf=s`.
Der Mailer signiert selbst nichts; ohne DKIM landen die Codes oft im Spam.

**Was die Mail enthält:** eine feste Vorlage (deutsch und englisch) mit dem Code, der Gültigkeit (10 Minuten), der
Adresse des Servers (`SYMBOLON_ORIGIN`) und ob ein Freigabe- oder Anfrage-Link danach gefragt hat. Kein Text von
Nutzern, kein Link, keine ID: Wer nur das Postfach liest, kann damit nichts öffnen. Absender sollten den Link deshalb
nie an dasselbe Postfach schicken.

**Grenzen gegen Mail-Bomben:** je Link ein Code pro Minute und höchstens 10, je Konto 20 Codes pro Tag, höchstens 200
wartende Aufträge, dazu das Rate Limit je Client-Adresse (alles im API-Server und in Postgres); im Mailer selbst je
Adresse 3 Mails pro Stunde und 10 pro Tag sowie `SYMBOLON_MAILER_PER_HOUR` (Standard 100) insgesamt. Die Mailer-Grenzen
gelten auch, wenn der API-Server kompromittiert wäre. Fünf falsche Codes sperren einen Link.

**Was wer sieht:** Die Datenbank hält die Adresse nur verschlüsselt (unter einem Schlüssel aus dem Link). Fordert
jemand einen Code an, liegen verschlüsselte Adresse und Schlüssel bis zum Versand (höchstens 10 Minuten) in
`app.mail_jobs`; danach löscht der Mailer beide. Ein Backup aus diesem Fenster enthält also die Adresse dieses einen
Empfängers. Der Mailer und der Mail-Provider sehen Adresse und Code, nie den Inhalt. Der Mailer protokolliert nur
Zähler, keine Adressen, Codes oder IDs. Ob der Mailer läuft, sieht der Server nicht (OI-177): Wer
`SYMBOLON_MAIL_CONFIRM=on` setzt, muss den Mailer mitbetreiben.

**Benachrichtigungen ohne Inhalt (optional, spec/17).** Standardmäßig aus; es gibt keinen voreingestellten
Push-Dienst. Handys mit eingeschalteten Benachrichtigungen bekommen bei neuen Log-Einträgen, Köpfen, Umschlägen,
Notfall- und Zugriffsanfragen einen Ping ohne Inhalt (immer dieselben 124 Bytes, verschlüsselt an das Gerät), der
nur einen normalen Sync auslöst. Android nutzt UnifiedPush (z. B. die App ntfy) statt Google-Diensten.
Einschalten: `SYMBOLON_PUSH_ORIGINS` auf die Herkunft(en) des Push-Servers setzen, z. B.
`https://ntfy.example.org` (kommagetrennt, nur `https`, ohne Pfad). Der Server nimmt dann nur Endpunkte unter
diesen Herkünften an und sendet nur dorthin: kein Proxy, keine Weiterleitungen, 10 s Zeitlimit, und beim
Verbindungsaufbau keine privaten, Loopback- oder Link-Local-Adressen (Schutz vor SSRF und DNS-Tricks).

Empfohlen ist ein eigener ntfy hinter demselben Caddy. Dann braucht der Server weiterhin keinen Weg ins Internet:
im Quadlet des Servers `AddHost=ntfy.example.org:10.89.250.1` (Caddy im internen Netz) und
`SYMBOLON_PUSH_ALLOW_PRIVATE=true` setzen (nur dann sind private Adressen erlaubt). Hat der ntfy ein Zertifikat
einer **internen CA**, scheitert der Versand, denn das Image vertraut nur öffentlichen CAs. Dann die CA als
Podman-Secret anlegen (`podman secret create symbolon-push-ca /pfad/interne-ca.crt`), im Quadlet einhängen und
`SYMBOLON_PUSH_CA=/run/secrets/push-ca.crt` setzen (Zeilen im Unit-File auskommentiert; Variante B:
`LoadCredential=push-ca.crt:…` und `SYMBOLON_PUSH_CA=%d/push-ca.crt`). Die Datei darf nur Zertifikate enthalten und
ersetzt die öffentlichen Wurzeln **nur für den Push-Client**; ohne `SYMBOLON_PUSH_ORIGINS` oder mit etwas anderem als
Zertifikaten startet der Server nicht. Das Log zeigt `notifications enabled … own_ca=true` (spec/17 NT-21). ntfy so einrichten, dass
anonymes Veröffentlichen nur auf `up*`-Themen geht (UnifiedPush) und Abonnieren sonst eine Anmeldung braucht. Ein
öffentlicher Dienst (z. B. `ntfy.sh`) geht auch, braucht aber ein zweites Netz mit Ausgang, das die Firewall auf
diesen Dienst beschränkt; er sieht dann, **wann** auf einem Konto etwas passiert (Zeitpunkte, keine Inhalte,
spec/17 §7). Zustellung: höchstens ein Ping je Gerät und Minute, Schübe von Schreibvorgängen werden
zusammengefasst, kein Wiederholen; Endpunkte, die der Dienst mit 404/410 ablehnt oder die 16-mal hintereinander
scheitern, löscht der Server, die App meldet sich beim nächsten Entsperren neu an.

Ist Symbolon öffentlich erreichbar, gehören CrowdSec und Rate Limits vor Caddy (konzept §13).

#### Hinter einem CDN (CDN → Caddy → Server)

Steht ein CDN (z. B. Cloudflare) vor Caddy, ist die Gegenstelle für Caddy ein Knoten des CDN. Ohne weitere
Einstellung teilen sich dann alle Nutzer wenige Adressen und damit die Rate Limits; traut Caddy dagegen
`X-Forwarded-For` von jedem, kann ein Angreifer jede Adresse vortäuschen. Empfohlen: **Caddy bestimmt die
Client-Adresse, der Server traut nur Caddy.**

```
{
	servers {
		# nur die veröffentlichten Adressbereiche des CDN, regelmäßig aktualisieren
		trusted_proxies static 198.51.100.0/24 2001:db8:100::/48
		client_ip_headers CF-Connecting-IP X-Forwarded-For
		trusted_proxies_strict
	}
}
```

Damit ist `{client_ip}` im obigen Block die echte Client-Adresse, und `header_up X-Forwarded-For {client_ip}` reicht
genau diese eine Adresse weiter. Am Server bleibt `SYMBOLON_TRUSTED_PROXIES` die Adresse von Caddy (`10.89.250.1/32`
bzw. die des Caddy-Hosts); die Bereiche des CDN gehören **nicht** hinein. Alternativ ließe Caddy den Header
durchlaufen und der Server nähme die rechteste Adresse außerhalb von `SYMBOLON_TRUSTED_PROXIES` (Caddy und alle
CDN-Bereiche); dann pflegt man die Bereiche aber an zwei Stellen. Zusätzlich den Ursprung nur für das CDN öffnen
(Firewall auf dessen Bereiche oder mTLS zwischen CDN und Caddy, bei Cloudflare „Authenticated Origin Pulls“), sonst
umgeht man das CDN direkt.

**Diese CDN-Funktionen brechen die API** und gehören für `vault.example.org` aus (oder per Regel für
`/symbolon.v1.*`, `/healthz`, `/share/*` und `/request/*` abgeschaltet):

- **Bot-Abwehr und Challenges** (Bot Fight Mode, Managed/JS Challenge, „Under Attack“-Modus, CAPTCHAs): CLI,
  Desktop-App, Android-App, Broker und Agenten können keine Challenge lösen und bekommen eine HTML-Seite statt einer
  Antwort.
- **Browser Integrity Check**: weist Anfragen ohne browsertypische Header ab, also jeden Client außer dem Browser.
- **Umschreiben von Pfaden oder Bodys** (Transform Rules, URL-Rewrites, Pfad-Normalisierung, die Punkte oder
  Schrägstriche ändert): Jede Anfrage ist über den Pfad der Prozedur und den Body signiert (spec/05 SV-6). Ein
  geänderter Pfad oder Body ergibt `Unauthenticated`, ein umgeleiteter Pfad `404`.
- **Eingriffe in HTML** (Rocket Loader, Auto Minify, E-Mail-Verschleierung, eingeblendete Skripte) auf `/share/` und
  `/request/`: Die Seiten haben feste Hashes und eine strikte CSP; verändert laufen sie nicht.
- **WAF-Regeln** mit Fehlalarmen auf binären Bodys (Protobuf) und **Caching** von `POST`: für die API-Pfade aus.

Unproblematisch: TLS beim CDN, HTTP/2 und HTTP/3, Rate Limits beim CDN, die eigene `Date`-Zeile des CDN (der Server
meldet seine Uhr bei Bedarf selbst, [Uhrzeit](#uhrzeit-ntp)).

### 6a. Website-Icons (optional, spec/19)

Standardmäßig nicht installiert. Der Dienst `symbolon-icons` holt für die Desktop-App die Icons von Webseiten. Er
ist ein eigenes Programm ohne Datenbank, ohne Konten, ohne Schlüssel und ohne Zustand auf der Platte und läuft
**getrennt vom Server**: eigenes Image, eigenes Netz, eigene Herkunft (z. B. `icons.example.org`). Der Server
behält sein Egress-Deny; nur der Icon-Dienst braucht einen Weg ins Internet.

Was der Dienst tut und lässt:

- Er nimmt nur `POST /v1/icons` mit einer gepolsterten CBOR-Anfrage von genau 16 KiB an (1–32 Hostnamen, keine
  Pfade, keine Konten, keine Cookies) und `GET /healthz`.
- Je Host fragt er `https://<host>/apple-touch-icon.png` und `https://<host>/favicon.ico`, nur Port 443, nur
  TLS mit gültigem Zertifikat, höchstens 3 Weiterleitungen (nur `https`, Port 443, gültige öffentliche Namen).
- **SSRF-Schutz:** Er löst den Namen selbst auf und verweigert ihn, sobald **eine** Adresse der Antwort nicht
  öffentlich ist (RFC 1918, Loopback, Link-Local, ULA, CGNAT, NAT64, 6to4 usw.), verbindet sich nur mit der
  geprüften Adresse (keine zweite Auflösung, also kein DNS-Rebinding) und prüft die Adresse beim `connect` noch
  einmal. Zusätzlich gehört die Firewall des Hosts vor das Netz `symbolon-icons`: ausgehend nur TCP 443 und DNS.
- **Bilder:** nur PNG und ICO (PNG- oder BMP-Einträge), erkannt an den ersten Bytes; SVG, HTML, GIF, JPEG und WebP
  nie. Größen werden vor dem Dekodieren geprüft (höchstens 512 KiB, 1024 × 1024 Pixel), dann wird das Bild auf
  64 × 64 skaliert und neu als PNG kodiert. Vom Original bleibt nichts übrig.
- **Grenzen:** 5 s je URL, 8 Abrufe gleichzeitig, davon höchstens 4 für die Hosts einer Client-Adresse (IPv6 je
  /64), 32 Anfragen gleichzeitig (sonst `503`), 30 Anfragen je Minute und Client-Adresse (sonst `429`), 20 s je
  Anfrage. Ein Abruf läuft nur, solange eine Anfrage auf ihn wartet: Ist das Zeitbudget aller wartenden Anfragen
  um, bricht der Dienst ihn ab und speichert nichts. Ein Client mit einer Wildcard-Domain, deren Hosts nie
  antworten, staut also keine Abrufe auf und belegt höchstens die Hälfte der Plätze. Der Stundenzähler `dropped`
  zählt die Abrufe, die deshalb gar nicht erst starten.
- **Cache nur im Speicher:** Icon 7 Tage, „kein Icon“ 1 Tag, Fehler 1 Stunde, höchstens 10 000 Hosts. Ein Neustart
  leert ihn.
- **Keine Logs mit Hosts oder Adressen:** Der Dienst schreibt beim Start seine Einstellungen, eigene Fehler ohne
  Details und einmal je Stunde Summenzähler. Die Rate-Limit-Zähler je Adresse liegen nur im Speicher und sind nach
  10 Minuten ohne Anfrage weg. **Caddy darf für diese Herkunft keine Zugriffsprotokolle mit Request-Bodys
  schreiben**; am besten das Access-Log für `icons.example.org` ganz abschalten.

Einrichten (Quadlet, rootful):

```
make image-icons PODMAN="podman"               # oder: podman build -f server/deploy/Containerfile.icons .
podman image inspect symbolon-icons:dev --format '{{.Digest}}'   # Digest in symbolon-icons.container eintragen
install -m 0644 server/deploy/quadlet/symbolon-icons.* /etc/containers/systemd/
systemctl daemon-reload && systemctl start symbolon-icons
```

Caddy, eigene Herkunft (nicht unter `vault.example.org`):

```
icons.example.org {
	log_skip
	@icons {
		method POST
		path /v1/icons
	}
	handle @icons {
		request_body {
			max_size 16KB
		}
		reverse_proxy 10.89.251.2:8090
	}
	handle /healthz {
		reverse_proxy 10.89.251.2:8090
	}
	handle {
		respond 404
	}
	header Strict-Transport-Security "max-age=63072000"
}
```

Einstellungen (Umgebung): `SYMBOLON_ICONS_LISTEN_ADDR` (Standard `127.0.0.1:8090`, im Image `0.0.0.0:8090`),
`SYMBOLON_ICONS_TRUSTED_PROXIES` (CIDRs, deren `X-Forwarded-For` für das Rate Limit gilt) und, nur für Tests auf
einer Loopback-Adresse, `SYMBOLON_ICONS_ALLOW_PRIVATE=true`. Mit Variante B läuft das Binary genauso unter systemd
(`DynamicUser=yes`, `PrivateNetwork=no`, `IPAddressDeny=` nur für die internen Netze).

**In den Clients:** Icons sind auf jedem Gerät aus. Wer sie will, schaltet sie in der Desktop-App unter
„Website-Icons“ ein und trägt `https://icons.example.org` ein; der Server kann die Adresse weder setzen noch sehen.
Das Gerät schickt nur die Hostnamen aus den URL-Feldern (nie Pfade, Passwörter oder andere Felder; interne Namen wie
`*.local`, `*.internal`, `*.home.arpa` und IP-Adressen nie), im Hintergrund nach dem Entsperren oder einem Sync,
höchstens stündlich und nur für Hosts ohne frisches Icon im verschlüsselten Cache (30 Tage). Teams können Icons für
ihre Tresore mit der Richtlinie `icons = forbid` verbieten (spec/13 PO-2).

**Was der Betreiber dabei lernt:** welche Hostnamen die Geräte mit eingeschalteten Icons haben, und von welcher
IP-Adresse sie kommen. Wer Server und Icon-Dienst betreibt, kann das über Adresse und Uhrzeit mit den Zugriffen auf
den Server verknüpfen (spec/19 §4, OI-186). Für Familie und Team auf eigener Hardware ist das meist hinnehmbar; wer
es nicht will, lässt den Dienst weg.

### 6b. Transparenz-Zeugen (optional, spec/20)

Der Server führt ab Migration 00022 ein Transparenz-Log aller Konto-Log-Einträge (ein Merkle-Baum nach RFC 9162,
ein Blatt je Eintrag, angehängt in derselben Transaktion). Clients gleichen den Baum bei jedem Lauf ab. Ohne Zeugen
erkennt das einen Fork, den der Server in seinen einen Baum schreibt, aber nicht einen Server, der einem Client einen
eigenen Baum zeigt. Dagegen helfen **Zeugen**: kleine Programme (`symbolon-witness`) ohne Datenbank, ohne Konten und
ohne offenen Port, die den Baum regelmäßig abholen, jede Erweiterung mit einem Konsistenzbeweis prüfen und nur dann
gegenzeichnen. Ein Zeuge sollte **nicht** vom Betreiber des Servers betrieben werden: am besten von einem Freund, einem
Familienmitglied mit eigenem Rechner oder auf einer anderen Symbolon-Instanz.

**Checkpoints einschalten.** Zeugen zeichnen nur Checkpoints gegen, die der Server mit seinem **Log-Schlüssel**
signiert hat (C2SP, spec/20 §2.3). Ohne Log-Seed läuft der Server normal, signiert nichts und schreibt das beim Start ins
Journal.

1. Seed erzeugen, ins Secret legen und getrennt sichern (geht er verloren, braucht die Instanz eine neue Generation):
   ```sh
   umask 077; head -c 32 /dev/urandom > tlog-seed
   podman secret create symbolon-tlog-seed tlog-seed   # danach die Datei verschlüsselt sichern und hier löschen
   ```
   Variante B: `systemd-creds encrypt --name=symbolon-tlog-seed tlog-seed /etc/credstore.encrypted/symbolon-tlog-seed`.
2. In `symbolon-server.container` (bzw. `.service`) die Zeilen mit `tlog` einkommentieren, `symbolon-tlog.volume`
   nach `/etc/containers/systemd/` kopieren. Auf dem Volume liegt nur die **Konsistenzsperre**: der zuletzt signierte
   Checkpoint. Es gehört **in kein Backup**. Passt die Datenbank nicht mehr zur Sperre, signiert der Server nicht und
   meldet einen Alarm.
3. Server neu starten. Das Journal nennt den Prüfschlüssel des Logs (`log_key`, für die Zeugen). Er warnt außerdem, dass
   die Sperre fehlt; das ist beim ersten Start richtig. Zeigt `symbolon transparency status` auf einem Gerät, das den
   Baum schon kannte, keinen Alarm und dieselbe Größe und Wurzel wie `symbolon-admin tlog`, den Baum bestätigen:
   `symbolon-admin tlog resume` (gilt eine Stunde lang und einmal).

**Eigener Zeuge (`symbolon-witness`).** Er braucht nur ausgehendes HTTPS zum Server und speichert genau zwei Dateien:
den Seed seiner Schlüssel (`witness.key`, 0600) und seinen letzten gegengezeichneten Checkpoint (`witness.state`). Er
sieht nur Größe und Wurzel des Baums und die inneren Hashes der Konsistenzbeweise, keine Konto-IDs, keine Blätter (WI-4).

```sh
# auf dem Rechner des Zeugen; log_key aus dem Journal des Servers
symbolon-witness init --dir /var/lib/symbolon-witness --server https://vault.example.org \
  --name witness.example.net/alice --log-vkey '<log_key>'
# gibt zwei Prüfschlüssel in einer Zeile aus; dem Betreiber und den Nutzern über einen zweiten Kanal mitteilen
symbolon-witness run --dir /var/lib/symbolon-witness --interval 5m
```

**Zeugen eintragen.** Der Betreiber nennt höchstens 8 Zeugen, durch Kommas getrennt, jeden mit seinen Prüfschlüsseln
(Ed25519 und möglichst ML-DSA-44) und einer Push-URL, falls der Zeuge nicht selbst pollt:

```
SYMBOLON_WITNESSES=<Schlüssel 1> <Schlüssel 2>, <Schlüssel eines fremden Zeugen> https://witness.example.net/prefix
```

Zeugen mit URL sprechen das C2SP-Protokoll tlog-witness (etwa litewitness). Der Server schickt jedem höchstens alle 15
Minuten (`SYMBOLON_TLOG_PUSH_INTERVAL`, nicht kürzer) und ohne Wachstum alle 4 Stunden einen Checkpoint. Dafür
braucht er einen Weg nach außen: `symbolon-witness.network` kopieren, die Zeile `Network=` einkommentieren und den Ausgang
von `10.89.253.0/29` am Host auf DNS und die Adressen der Zeugen (TCP 443) beschränken wie beim Mailer (Abschnitt 6).
Der Betreiber des fremden Zeugen trägt vorher den `log_key` ein; sonst steht `status 404` oder `status 403` im Journal.

Die Nutzer tragen die Zeugen auf ihren Geräten ein (`symbolon transparency witness add` und `witness require`, [cli.md](cli.md)). Danach geben
die Geräte Schlüsselmaterial an andere Konten erst weiter, wenn deren neuester Eintrag von genug Zeugen gegengezeichnet
ist (`waiting for witnesses`: ein späterer Lauf klappt, mit Push-Zeugen nach bis zu etwa 17 Minuten). Nach einem
**Totalverlust** aller Geräte gibt man die Zeugen auf dem neuen Gerät vor `symbolon confirm --history` ein; die Bestätigung
zeigt dann, ob das vorgelegte Konto-Log von frischen Gegenzeichnungen gedeckt ist (spec/20 TL-10).

- **Verschiedene Betreiber und Implementierungen:** Wer zwei oder mehr Zeugen verlangt, wählt Zeugen verschiedener
  Betreiber **und** verschiedener Software; ein Fehler darin träfe sonst alle zugleich. Der eigene Zeuge bleibt dabei (zum
  Beispiel 2 von 3).
- **Öffentliche Zeugen (Witness-Netz) nur auf Wunsch.** Die Aufnahme ist öffentlich und dauerhaft: Origin (also der
  Hostname), Log-Schlüssel und Kontakt stehen in einer öffentlichen Liste, die Aufnahme-Mail im öffentlichen Archiv, und
  Dritte zeichnen die Baumgröße über die Zeit auf. Die Domainkontrolle nachweisen (eine Datei unter `/.well-known/` mit
  dem Log-Schlüssel) und die Aufnahme beantragen, bevor der Origin mit öffentlichen Zeugen beworben wird, sonst kann
  jemand anderes ihn zuerst eintragen. Neutrale Absenderadresse und neutralen Kontakt verwenden.

Systemd-Unit für den Zeugen (Beispiel):

```ini
[Service]
ExecStart=/usr/local/bin/symbolon-witness run --dir %S/symbolon-witness --interval 5m
StateDirectory=symbolon-witness
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_INET6
Restart=always
```

Die **Uhr des Zeugen** muss stimmen (NTP, z. B. `systemd-timesyncd`). Server und Clients nehmen keine Gegenzeichnung
an, deren Zeit nach ihrer eigenen Uhr mehr als 10 Minuten in der Zukunft liegt (spec/20 TL-15): Der Server lehnt den
Upload mit `invalid_argument` ab, der Zeuge meldet bei jeder Runde `poll failed` im Journal, und die Clients warnen
nach 24 Stunden, dass der Zeuge veraltet ist (TL-9). Sobald die Uhr wieder stimmt, zählt die nächste Runde.

**Alarme.** Der Zeuge meldet `ALARM: the server's tree does not extend the co-signed one`, der Server `ALARM:
transparency log not signed` oder `ALARM: the witness co-signed another tree`. Dann passt die Datenbank nicht zu dem, was
der Log-Schlüssel signiert hat: nach einem Restore oder weil jemand den Schlüssel gestohlen hat. Weder die Sperre noch den
Zustand des Zeugen von Hand löschen oder zurücksetzen, sondern die Ursache klären.

**Neue Generation.** Nach jedem Restore aus einem älteren Backup, nach jedem Snapshot-Restore von Host, VM oder Volume (er
setzt auch die Sperre zurück, was der Server nur über einen fremden Zeugen mit Abruf-Adresse bemerkt) und nach Verlust oder Diebstahl des Log-Seeds beginnt der Baum
unter einem neuen Origin `<host>/symbolon-tlog/<n>`; Zeugen setzen einen Origin nie zurück:

1. Neuer Seed (Schritt 1 oben) und `SYMBOLON_TLOG_GENERATION=<n+1>` (anfangs 1); Server starten, den Baum vergleichen,
   `symbolon-admin tlog resume`.
2. Alle Zeugen neu einrichten: `init` in einem neuen Verzeichnis mit dem neuen `log_key`, neue Prüfschlüssel eintragen und
   verteilen; fremde Zeugen brauchen den neuen Log-Schlüssel.
3. Die Nutzer über einen zweiten Kanal informieren: Ihre Geräte melden die andere Generation (und einen
   Alarm, wenn sie den zurückgesetzten Baum schon gesehen haben) und übernehmen sie erst nach ihrer Bestätigung
   (`symbolon transparency generation <n+1>`).

Mit öffentlichen Zeugen deshalb Point-in-Time-Recovery der Datenbank einrichten.

### 6c. IdP für die Richtlinie „IdP erforderlich“ (optional, spec/24)

Eine Organisation kann per signierter Richtlinie verlangen, dass ihre Mitglieder sich zusätzlich bei ihrem
OpenID-Connect-IdP angemeldet haben (`idp=…`, docs/cli.md). Der IdP **gibt nur Zugang**: Er sieht keine Schlüssel und
keine Einträge, und ein ausgefallener IdP sperrt höchstens die Org-Tresore, ohne Daten zu gefährden. Der Server prüft
die ID-Tokens selbst, **holt aber nichts aus dem Netz** (Egress bleibt gesperrt): Der Betreiber trägt die Issuer mit
ihren Schlüsseln (JWKS) in eine Datei ein.

```json
{"issuers": [
  {"issuer": "https://auth.example.org/application/o/symbolon/", "jwks_file": "/etc/symbolon/idp/authentik.json"},
  {"issuer": "https://sso.example.org/realms/team", "jwks": {"keys": [ … ]}}
]}
```

```
SYMBOLON_IDP_ISSUERS=/etc/symbolon/idp.json      # höchstens 8 Issuer; nur RS256/ES256-Schlüssel werden benutzt
```

Die Schlüssel holt ein Timer **außerhalb** des Netz-Namespace des Servers, danach wird der Server neu gestartet (er
liest die Datei beim Start; Sitzungen liegen in der Datenbank und bleiben). Beispiel als Unit des Hosts:

```sh
curl -fsS --proto =https https://auth.example.org/application/o/symbolon/jwks/ -o /etc/symbolon/idp/authentik.json.new \
  && mv /etc/symbolon/idp/authentik.json.new /etc/symbolon/idp/authentik.json && systemctl restart symbolon-server
```

Ein Token mit unbekannter `kid` lehnt der Server ab und schreibt den Issuer ins Log: dann ist der Schlüssel des IdP
rotiert und die Datei veraltet (OI-253). Gibt es den IdP nicht mehr, hebt der Betreiber die serverseitige Sperre einer
Organisation auf; die Richtlinie selbst entfernt danach das Quorum der Organisation (`idp=none`):

```sh
symbolon-admin idp-clear <org-id>
```

**Client im IdP anlegen** (öffentlicher Client, Authorization Code mit PKCE S256, Rückleitung auf
`http://127.0.0.1:<beliebiger Port>/callback` nach RFC 8252; kein Client-Secret):

- **Authentik:** Provider „OAuth2/OpenID“, Client-Typ *Public*, Redirect-URI als Regex
  `http://127\.0\.0\.1:[0-9]+/callback`, Scopes `openid` und (für eine Gruppe) `profile`; die Gruppen stehen im
  Claim `groups`. Issuer: `https://auth.example.org/application/o/<slug>/`, JWKS unter `…/jwks/`.
- **Keycloak:** Client mit *Client authentication* aus, *Standard flow* an, PKCE-Methode `S256`, Valid redirect URI
  `http://127.0.0.1/*` (Keycloak lässt den Port bei Loopback-Adressen frei). Für die Gruppe einen Mapper
  „Group Membership“ mit Token-Claim-Name `groups`, *Full group path* aus, in einen Client-Scope `groups` legen.
  Issuer: `https://sso.example.org/realms/<realm>`, JWKS unter `…/protocol/openid-connect/certs`.
- **Forgejo:** Anwendung unter *Einstellungen → Anwendungen → OAuth2* mit *Confidential client* aus und Redirect-URI
  `http://127.0.0.1/callback` (Forgejo lässt bei öffentlichen Clients den Loopback-Port frei). Gruppen kommen mit dem
  Scope `groups` als `org` bzw. `org:team`. Issuer: die Basis-URL der Instanz mit `/`, JWKS unter
  `…/login/oauth/keys`.

Die Discovery des IdP muss `S256` in `code_challenge_methods_supported` nennen; sonst lehnt die CLI ab. Der Server
speichert je Gerät und Organisation nur das Ablaufdatum der Anmeldung und einen Hash des IdP-Subjekts (24 IP-16).
Er speichert eine Anmeldung nur unter genau dem Spiegel (Issuer, Client-ID, `max_age`, Gruppe), gegen den er das
Token geprüft hat; ändert ein Owner den Spiegel gleichzeitig, etwa um die Gruppe einzutragen, scheitert die Anmeldung
und das Mitglied meldet sich neu an (24 IP-11). Ohne gültige Anmeldung hat ein Mitglied in der Organisation keine
Rolle, auch nicht für Zugriffsanfragen an ihre verknüpften Tresore und nicht beim Hinzufügen von Org-Mitgliedern zu
eigenen Tresoren (24 IP-14). Migration 00027 gibt der Funktion für die Anmeldung eine neue Signatur: Zwischen
`symbolon-admin migrate` und dem Neustart des Servers scheitern neue IdP-Anmeldungen; bestehende gelten weiter.
Verzeichnis-Vorschläge (`org directory`) laufen nur im Client des Admins; der Server ist daran nicht beteiligt.

### 7. Prüfen

```
podman ps --filter name=symbolon                              # beide (healthy)
curl -fsS http://10.89.250.2:8080/healthz                     # ok
podman top symbolon-server capeff user                        # none  nonroot
# kein ausgehender Verkehr aus dem Netz-Namespace des Servers:
podman run --rm --network container:symbolon-server --entrypoint wget \
  docker.io/library/postgres:18-alpine -q -T 3 -O /dev/null http://1.1.1.1/   # Network unreachable
```

### Postgres auf einem anderen Host

Dann geht `Internal=true` nicht. Entweder Variante B (systemd filtert per `IPAddressAllow`), oder ein normales
Podman-Netz plus eine Firewall-Regel auf dem Host, die aus dem Container-Subnetz nur Postgres erlaubt, z. B. mit
nftables (eigene Tabelle, Priorität vor netavark):

```
table inet symbolon_egress {
	chain forward {
		type filter hook forward priority filter - 10; policy accept;
		ip saddr 10.89.250.2 ip daddr 192.0.2.10 tcp dport 5432 accept
		ip saddr 10.89.250.2 ct state established,related accept
		ip saddr 10.89.250.2 drop
	}
}
```

## Variante B: Binary unter systemd

Für einen Host ohne Container oder mit Postgres auf einem anderen Host.

```
install -m 0755 symbolon-server_linux_amd64 /usr/local/bin/symbolon-server   # nach "Release prüfen"
install -m 0755 symbolon-admin_linux_amd64  /usr/local/bin/symbolon-admin
install -m 0644 server/deploy/systemd/symbolon-* /etc/systemd/system/
install -d -m 0755 /etc/symbolon && install -m 0644 interne-ca.crt /etc/symbolon/db-ca.crt
install -d -m 0700 /etc/credstore.encrypted
printf 'db.example.org:5432:symbolon:app_rw:%s\n' "$rw" | \
  systemd-creds encrypt --name=symbolon-pgpass-rw - /etc/credstore.encrypted/symbolon-pgpass-rw
printf 'db.example.org:5432:symbolon:app_owner:%s\n' "$owner" | \
  systemd-creds encrypt --name=symbolon-pgpass-owner - /etc/credstore.encrypted/symbolon-pgpass-owner
```

In den Units Datenbank-Host und -Adresse (`IPAddressAllow=`), `SYMBOLON_ORIGIN` anpassen, dann
`systemctl daemon-reload && systemctl start symbolon-migrate && systemctl enable --now symbolon-server
symbolon-healthcheck.timer`.

- **Sandbox:** `DynamicUser`, `PrivateUsers` (User-Namespace), keine Capabilities, `NoNewPrivileges`,
  `ProtectSystem=strict` (alles nur lesbar), `PrivateTmp=disconnected` (eigenes tmpfs, systemd ≥ 256),
  Syscall-Filter, `MemoryDenyWriteExecute`, Grenzen für Speicher, Tasks und CPU.
  `systemd-analyze security --offline=true server/deploy/systemd/symbolon-server.service` ergibt **1.0 (OK)**.
- **Ausgehender Verkehr:** `IPAddressDeny=any` mit `IPAddressAllow=localhost` (Caddy, Resolver-Stub) und der
  Adresse von Postgres; `SocketBindAllow=tcp:8080`. Ein Host-Name in der URL braucht einen erlaubten Resolver
  (`127.0.0.53`) oder einen Eintrag in `/etc/hosts`; das Zertifikat muss diesen Namen tragen.
- **Secrets:** `LoadCredentialEncrypted` (verschlüsselt mit Host-Schlüssel bzw. TPM2), `PGPASSFILE=%d/…`. Die
  Owner-Zugangsdaten lädt nur `symbolon-migrate.service`.
- **Health-Check:** `symbolon-healthcheck.timer` ruft alle 30 s `symbolon-server healthcheck` auf und startet den
  Dienst neu, wenn `/healthz` nicht mit 200 antwortet.

## Migrationen

- Migrationen liegen eingebettet im Binary (`server/migrations`, goose). `symbolon-admin migrate` läuft als
  `app_owner`, der Server hat nur `app_rw`, migriert nie selbst und startet nur auf genau seinem Schema. Bei Konten aus 0.1.x bricht `migrate` vor jeder
  Änderung ab (Abschnitt „Upgrade“). `symbolon-admin status` zeigt Schema-Version und Zählerstände.
  Weitere Befehle: `account disable`/`enable` (Abschnitt „Konten sperren und entsperren“), `delete-account` und
  `audit-retention` (Abschnitt „Konten löschen und Aufbewahrung des Audits“).
- **Angewendete Migrationen ändern sich nie**, eine Korrektur ist eine neue Migration (`server-checks.yml` prüft das
  gegen die PR-Basis). Neue Migrationen prüft **squawk** (gepinnte Version und Prüfsumme, `make lint-migrations`)
  auf gefährliche Sperren und brechende Änderungen; 00001 bis 00025 sind älter als der Linter in der CI und bleiben
  ungeprüft (`MIGRATIONS_LINT_AFTER` im Makefile). Jede neue Migration beginnt mit `SET LOCAL lock_timeout = '5s';`
  und `SET LOCAL statement_timeout = '5min';`; eine bewusste Ausnahme steht als `-- squawk-ignore <regel>` mit
  Begründung in der Zeile davor.
- Migrationen laufen nur vorwärts. Zurück geht es nur über ein Backup (siehe unten).

## Backup und Wiederherstellung

Postgres enthält nur Chiffrat, aber sensible Metadaten (siehe Überblick); `pg_dumpall --globals-only` enthält
außerdem die Passwort-Hashes der Rollen. Backups also nur verschlüsselt.

Zwei Varianten, einzeln oder zusammen: **logisch** (`pg_dump` in Borg) und **VM-Snapshot** (Proxmox Backup Server).
Das logische Backup ist unabhängig von Host und Postgres-Version und lässt sich einzeln prüfen; der Snapshot stellt
die ganze VM samt Units, Secrets und Caddy in Minuten wieder her. Wer nur eine Variante betreibt, testet genau diese
monatlich.

- **Logisch, täglich, in Borg (Repokey, verschlüsselt):**

  ```
  borg create --content-from-command ::symbolon-{now} -- \
    podman exec symbolon-db pg_dump -U postgres -Fc symbolon
  borg create --content-from-command ::symbolon-globals-{now} -- \
    podman exec symbolon-db pg_dumpall -U postgres --globals-only
  ```

  (Variante B: dasselbe mit `pg_dump` gegen den Postgres-Host.)
- **Wiederherstellungstest, monatlich:** in einen Wegwerf-Container auf einem eigenen internen Netz zurückspielen
  und mit dem Original vergleichen:

  ```
  podman network create --internal symbolon-restore
  podman run -d --name symbolon-restore-db --network symbolon-restore \
    --secret symbolon-db-superuser,target=/run/secrets/pw -e POSTGRES_PASSWORD_FILE=/run/secrets/pw \
    docker.io/library/postgres:18-alpine@sha256:…
  borg extract --stdout ::symbolon-globals-… | podman exec -i symbolon-restore-db psql -U postgres
  podman exec symbolon-restore-db createdb -U postgres -O app_owner symbolon
  borg extract --stdout ::symbolon-… | podman exec -i symbolon-restore-db pg_restore -U postgres -d symbolon
  # symbolon-admin status gegen beide Datenbanken: gleiche Schema-Version und Zählerstände
  podman rm -f symbolon-restore-db && podman network rm symbolon-restore
  ```

- **VM-Snapshot mit PBS:** Der Job sichert die VM im Modus `snapshot`. Konsistent ist das nur mit
  `qemu-guest-agent` in der VM und „QEMU Guest Agent“ in den VM-Optionen: Der Agent friert die Dateisysteme kurz ein
  (fsfreeze), Postgres findet beim Start einen sauberen Absturzzustand vor und spielt sein WAL nach. Ohne Agent ist
  der Stand nur absturzkonsistent ohne eingefrorene Dateisysteme; dann zusätzlich das logische Backup. Weiter:
  - **Verschlüsselung beim Client** (Schlüssel im PBS-Storage von Proxmox VE, Kopie offline): Der Snapshot enthält
    neben der Datenbank auch die Podman-Secrets (Treiber `file` legt sie unverschlüsselt unter
    `/var/lib/containers/storage/secrets/` ab) und ggf. `server.key`.
  - **Aufbewahrung** per Prune-Regel des Datastores (z. B. 7 täglich, 4 wöchentlich, 6 monatlich); dieselbe Frist
    gilt für gelöschte Konten (Abschnitt unten).
  - **Wiederherstellungstest, monatlich:** den Snapshot als neue VM mit anderer ID **ohne Netz** (oder in einem
    isolierten VLAN) zurückspielen, starten, `systemctl status symbolon-db symbolon-server`, dann
    `symbolon-admin status` ([symbolon-admin im Container](#symbolon-admin-im-container)) mit dem Original
    vergleichen und die VM löschen. Nie mit Netz neben dem Original starten: zwei Server mit verschiedenen Ständen
    sähen für die Clients wie ein Fork aus.
  - **Echte Wiederherstellung** aus PBS: VM zurückspielen und mit getrennter Netzwerkkarte starten, die Sitzungen
    beenden (nächster Punkt), erst dann das Netz verbinden; danach wie nach jeder Wiederherstellung die Nutzer
    informieren.
- **Echte Wiederherstellung** (logisch): Server stoppen, Volume neu anlegen, wie oben zurückspielen, danach alle
  Sitzungen beenden (sonst lebten im Backup enthaltene, inzwischen abgemeldete Sitzungen wieder auf):

  ```
  podman exec symbolon-db psql -U postgres -d symbolon \
    -c 'update app.sessions set revoked_at = now() where revoked_at is null'
  ```

  Ein älterer Stand sieht für die Clients wie ein Rollback aus und wird von ihnen erkannt (konzept §10, spec/07).
  Das ist gewollt; deshalb häufig sichern und nur nach Verlust zurückspielen. Nach einer echten Wiederherstellung:
  die Nutzer **vorher oder sofort** informieren (Zeitpunkt des Backups), denn ihre Geräte melden `SECURITY: …`
  (Rollback) und einen Transparenz-Alarm, den sie erst nach dieser Auskunft bestätigen sollten
  ([handbuch.md](handbuch.md#sicherheitsmeldungen-forks-und-transparenz-alarme)); das
  Transparenz-Log beginnt eine neue Generation (Abschnitt 6b); nach dem Backup gelöschte Konten erneut löschen (unten).
- **Nachladen durch die Clients** (spec/28 W-B, RU-1…RU-7): Nach der Ankündigung führen die Nutzer auf ihren Geräten
  `symbolon reupload` aus ([handbuch.md](handbuch.md#nach-einem-backup-restore-des-servers-symbolon-reupload)). Jedes
  Gerät lädt die Log-Einträge, die es neuer kennt als der Server, über den normalen Append-Pfad wieder hoch: Konto-Logs
  aus der Kopie jedes Geräts, Tresor- und Org-Logs (nur durch deren Admins) aus den letzten Einträgen, die jedes Gerät
  hält. Der Server nimmt wie immer nur an, was an seine Kette anschließt; die Clients prüfen danach alles neu. Am
  Server ist dafür nichts zu tun. Grenzen: Tresor-Inhalte (Köpfe, Einträge, Anhänge) und Schlüssel-Umschläge aus der
  Zeit nach dem Backup kommen so **nicht** zurück; ein Gerät, das nach dem Backup in einen Tresor geschrieben hat,
  bleibt dort beim Rollback, und nach dem Backup gekoppelte Geräte melden sich erst an, wenn ein älteres Gerät
  nachgeladen hat. Je kürzer der Abstand der Backups (oder Point-in-Time-Recovery mit WAL-Archiv), desto weniger geht
  verloren. Die nachgeladenen Konto-Log-Einträge landen als neue Blätter im Transparenz-Baum; der Rollback des Baums
  selbst bleibt ein Alarm, den die Nutzer nach der Ankündigung bestätigen.
- Zusätzlich exportieren die Nutzer ihre Tresore verschlüsselt auf Offline-Datenträger (Recovery-Kit, konzept §13);
  das ersetzt kein Server-Backup und umgekehrt.

## Replikation auf einen zweiten Host (nicht unterstützt)

Symbolon liefert keine Hochverfügbarkeit mit. Ein **nicht unterstütztes Beispiel** für synchrone
Streaming-Replikation auf einen Hot Standby mit manuellem Failover liegt in
[`server/contrib/postgres-replication/`](../server/contrib/postgres-replication/README.md): ein Ausgangspunkt zum
Selbstbauen, nicht Teil der Releases, ohne Kompatibilitätszusage und nicht von den Sicherheitsprüfungen erfasst; vor
dem Einsatz selbst prüfen und testen. Für produktive Hochverfügbarkeit etablierte Werkzeuge nehmen (Patroni mit
`synchronous_mode`, CloudNativePG auf Kubernetes). Replikation ersetzt in keinem Fall das Backup (oben).

## Konten sperren und entsperren (spec 05 SV-5)

Bei Missbrauch, einem gemeldeten Diebstahl oder bis zur Klärung einer Löschanfrage sperrt der Betreiber ein Konto,
ohne etwas zu löschen:

```
symbolon-admin account disable alice                                    # per Handle
symbolon-admin account disable --id 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0  # per Konto-ID (z. B. aus dem Audit)
symbolon-admin account enable alice                                     # wieder freigeben
```

- **Sperren** beendet sofort jede Sitzung des Kontos, auch die seiner Maschinen, und schließt ein offenes
  Kopplungs- oder Maschinenfenster. Danach meldet sich keine Autorität, kein Passkey und keine Maschine des Kontos mehr an,
  `ResolveAccount` kennt das Handle nicht mehr, und der Abruf des Wiederherstellungsmaterials ist gesperrt. Der Befehl
  nennt die Zahl der beendeten Sitzungen; ein zweites `disable` beendet Sitzungen, die noch offen sind, und ändert
  sonst nichts.
  Das gilt auch für eine Anmeldung, die beim Sperren gerade läuft (Migration 00035): Sie scheitert und lebt nach dem
  Entsperren nicht auf. Antworten auf Kopplungs- und Maschinenanfragen gibt der Server so lange nicht heraus, und
  Push-Hinweise gehen erst nach dem Entsperren hinaus.
- **Entsperren** hebt nur die Sperre auf. Beendete Sitzungen bleiben beendet; die Geräte melden sich neu an.
- **Was bleibt:** Daten, Logs, Tresore und Mitgliedschaften bleiben unverändert; geteilte Tresore sehen das Konto
  weiter als Mitglied. Die Sperre ist reine Zugangskontrolle des Servers, kein Schutz der Daten gegenüber dem
  Betreiber (die Clients prüfen alles selbst, spec 02 §13).
- **Freigabe- und Anfrage-Links** des Kontos ruhen, solange es gesperrt ist (Migration 00034, spec 08 SL-20,
  18 RL-21): Öffnen, Einreichen und Code-Anforderung antworten wie bei einem unbekannten Link („abgelaufen,
  verbraucht oder widerrufen“) und zählen nichts; wartende Code-Mails gehen nicht hinaus. Gelöscht wird nichts: Nach
  dem Entsperren funktionieren die Links wieder, aber nur bis zu ihrem ursprünglichen Ablauf, denn die Laufzeit läuft
  während der Sperre weiter. **Restrisiko:** Wer einen Link schon vor der Sperre geöffnet hat, behält den Inhalt;
  betroffene Zugangsdaten also trotzdem ändern. Eine Code-Mail, die der Mailer schon übernommen hat, kommt noch an,
  ihr Code öffnet aber nichts. Sollen die Links endgültig weg, das Konto löschen.
- **Gelöschte Konten** kommen nie zurück: Ihr Handle ist ersetzt, und auch per `--id` antwortet der Befehl „nicht
  gefunden“.
- **Protokoll:** Jede Sperre und Entsperrung steht im `audit_log` (Tabelle `accounts`, Operation `DISABLE` bzw.
  `ENABLE`, Konto-ID als Zeilenschlüssel, ohne Akteur: der Betreiber), daneben die Änderungszeile des Audit-Triggers.
  Die Laufzeitrolle `app_rw` kann die Funktion nicht aufrufen (Migration 00032).

## Konten löschen und Aufbewahrung des Audits (spec 05 §15)

- **Löschung durch das Konto selbst:** `symbolon account delete` (signierte Anfrage eines Geräts, AD-1). Das Gerät muss
  seit mindestens 7 Tagen registriert oder das erste des Kontos sein; die Datenbank prüft es. Der Betreiber muss
  sonst nichts tun. Bittet jemand um Löschung, weil nur ein jüngeres Gerät da ist (zum Beispiel nach einer
  Wiederherstellung), die Person auf einem anderen Weg als über das Konto prüfen: Mit einer gestohlenen Sitzung käme
  dieselbe Bitte. Im Zweifel die 7 Tage abwarten.
- **Löschung durch den Betreiber** (schriftliche Anfrage nach DSGVO Art. 17, Missbrauch): erst ansehen, dann löschen.

  ```
  symbolon-admin delete-account alice          # zeigt Blockaden und was gelöscht würde, löscht nichts
  symbolon-admin delete-account alice --yes    # löscht endgültig
  ```

  Es gelten dieselben Regeln wie bei der Löschung durch das Konto (dieselbe Datenbankfunktion): Ist das Konto
  einziger Admin eines Tresors mit weiteren Mitgliedern oder einziger Owner einer Organisation mit weiteren
  Mitgliedern, lehnt der Befehl ab; die Nutzer übergeben vorher. Gelöscht werden Handle (ersetzt durch
  `deleted.<zufall>`, der Name ist danach wieder frei), Autoritäten, Passkeys, Sitzungen, Umschläge, Maschinen,
  Freigabe-Links, Mitgliedschaften (samt den Log-Positionen seiner Rollen) und alle Tresore und Organisationen, deren einziges Mitglied das Konto ist.
  Erhalten bleiben ein Grabstein (Konto-ID, Löschzeitpunkt) und in geteilten Tresoren und Organisationen, was das
  Konto geschrieben hat, samt seinem Konto-Log, solange ein Tresor oder eine Organisation existiert, in der es je
  Mitglied war (deren Logs nennen es), damit die anderen Mitglieder ihre Daten weiter prüfen können.
  Keine Wartefrist: Die Löschung ist sofort endgültig. Im `audit_log` steht die Löschung (Zeilenschlüssel, nie
  Werte); dieses Protokoll bleibt nur anhängend (OI-56).
- **Backups:** Gelöschte Daten bleiben in Borg- und PBS-Sicherungen, bis diese nach ihrer eigenen Frist auslaufen.
  Wer nach einer Löschung ein Backup zurückspielt, löscht das Konto danach erneut (`delete-account … --yes`) und
  dokumentiert das. Die Fristen der Backups gehören in die Datenschutzinformation der Instanz.
- **Audit pro Abruf (AU-1…AU-3):** Jeder Abruf eines Eintrags, Anhangs oder Umschlags landet in `app.access_log`
  (Zeit, Konto, Autorität bzw. Maschine, Tresor, Objekt; keine IP-Adressen, keine Inhalte). Tresor-Admins sehen die
  Einträge ihres Tresors (`symbolon vault audit`), jedes Konto seine eigenen im Export. Aufbewahrung:

  ```
  symbolon-admin audit-retention         # zeigt die Frist (Standard 90 Tage)
  symbolon-admin audit-retention 30      # 1 bis 3650 Tage
  ```

  Der Server löscht abgelaufene Einträge stündlich in Stapeln von 10 000; die Laufzeitrolle kann die Frist nicht
  ändern und sonst nichts löschen. Die Einträge sind Aussagen des Servers, kein Beweis gegenüber Nutzern (AU-6).

## Schlüssel der Anmelde-Challenges (spec/05 SV-2a)

Die öffentlichen Anmeldeschritte (`BeginAuthoritySignIn`, `BeginWebAuthnLogin`, `BeginMachineSignIn`) speichern
nichts mehr. Die Challenge-ID ist ein Token mit einem MAC des Servers; erst eine angenommene Anmeldung vermerkt es
für seine restliche Laufzeit (höchstens 5 Minuten) als verbraucht. So kann niemand die Anmeldeplätze eines Kontos
belegen (OI-39).

- **Erzeugung:** Der Server erzeugt den Schlüssel selbst (32 Byte aus `crypto/rand`). Er schlägt bei jedem Lesen
  einen Kandidaten vor; die Datenbank (`app.challenge_keys(bytea)`, unter einer Advisory-Sperre) übernimmt ihn nur,
  wenn kein Schlüssel jünger als ein Tag ist. Alle Instanzen nutzen damit dieselben Schlüssel, ohne dass der
  Betreiber etwas einrichtet. Es gibt kein Secret und keine Umgebungsvariable dafür.
- **Ablage:** Tabelle `app.challenge_keys` in der Datenbank, mit RLS und FORCE; `app_rw` kommt nur über die
  Funktion heran, die Spalte ist als `sensitive` kommentiert. Damit liegt der Schlüssel auch im Backup. Wer ihn
  kennt, kann Challenges ausstellen, aber ohne Signatur des Geräts oder Assertion des Passkeys keine Sitzung
  bekommen; es ist Zugriffsschutz (spec/02 §13), kein Teil der Vertraulichkeit.
- **Rotation:** automatisch. Der erste Anmeldebeginn einen Tag nach dem neuesten Schlüssel legt einen neuen an;
  ein Schlüssel wird einen Tag und 10 Minuten nach seinem Anlegen gelöscht, damit laufende Tokens ihre 5 Minuten
  zu Ende leben. Jede Instanz liest die Schlüssel höchstens eine Minute alt und sofort (frühestens nach 5 Sekunden)
  wieder, wenn ein Token einen unbekannten Schlüssel nennt.
- **Sofort rotieren** (etwa wenn ein Backup in falsche Hände kam):
  `psql` als `app_owner`: `delete from app.challenge_keys;`. Spätestens nach einer Minute legt die nächste
  Anmeldung einen neuen Schlüssel an; Anmeldungen, die gerade zwischen Beginn und Abschluss stecken, scheitern
  einmal mit `Unauthenticated`, die Clients melden sich neu an. Sitzungen bleiben gültig.
- **Verbrauchte Challenges:** `app.used_challenges` hält nur das Tag und die Ablaufzeit (höchstens 10 Minuten),
  jeder Aufruf räumt Abgelaufenes ab. Geht die Tabelle bei einem Absturz verloren, könnte eine abgefangene
  Anmeldung binnen 5 Minuten ein zweites Mal gelten; sie bindet aber den Sitzungsschlüssel des Geräts und nützt
  ohne ihn nichts (spec/05 SV-8).
- **Uhr:** Die Gültigkeit hängt an der Serveruhr (30 Sekunden Vorlauf erlaubt). Mehrere Instanzen brauchen NTP
  ([Uhrzeit](#uhrzeit-ntp)).

## Upgrade

1. Neues Release prüfen (Abschnitt „Release prüfen“), Digest notieren.
2. Backup ziehen (siehe oben).
3. Digest in `symbolon-server.container` **und** `symbolon-migrate.container` ersetzen (bzw. die Binaries in
   Variante B), `systemctl daemon-reload`.
4. `systemctl stop symbolon-server && systemctl start symbolon-migrate && systemctl start symbolon-server`.
5. Prüfen: `podman ps`, `/healthz`, Journal (Zeile `starting symbolon-server` mit der neuen Version und dem Commit).

**Schema-Version:** Der Server vergleicht beim Start die Version des Schemas mit den Migrationen, die in ihm stecken, und
startet nur, wenn beide gleich sind. Sonst endet er mit Code 1 und einer Zeile im Journal:

- „older than this server“: `symbolon-admin migrate` dieser Version fehlt noch. systemd versucht den Start alle 2 s
  wieder; nach `systemctl start symbolon-migrate` läuft der Server von selbst an, spätestens mit
  `systemctl start symbolon-server`. Bis dahin ändert er nichts und nimmt keine Anfragen an.
- „newer than this server“: Die Datenbank wurde schon von einer neueren Version migriert. Migrationen laufen nur
  vorwärts, und eine ältere Version kennt das neue Schema nicht: den neueren Digest wieder eintragen oder das Backup von
  vor dem Upgrade zurückspielen.

Geprüft wird nur beim Start. Deshalb den Server vor `migrate` stoppen (Schritt 4), sonst arbeitet der alte bis zu seinem
nächsten Neustart auf dem neuen Schema. `app_rw` darf dafür genau die Spalte `version_id` von `public.goose_db_version`
lesen (Migration 00040). Wer ein Backup ohne Rechte zurückspielt (`pg_restore --no-privileges`), sieht ebenfalls „older“;
dann fehlen `app_rw` alle Rechte, nicht nur dieses.

**Migration 00042 (C2SP-Checkpoints, spec/20):** Sie löscht die gespeicherten Gegenzeichnungen. `SYMBOLON_WITNESSES`
mit den alten Kennungen (64 Hex-Ziffern) lässt den neuen Server nicht starten: die Zeile vor dem Upgrade entfernen, danach
wie in Abschnitt 6b Checkpoints einschalten und jeden Zeugen mit der neuen Version in einem neuen Verzeichnis einrichten.

- **Server und alle Geräte zusammen aktualisieren, auch ohne Zeugen.** Trifft ein alter Client auf den neuen Server oder ein
  neuer auf den alten, prüft er den Baum nicht und gibt keine Schlüssel an andere Konten weiter (Teilen, Entzug, Rotation
  geteilter Tresore). Lesen und Schreiben gehen weiter.
- **Nicht zurück:** Ein älterer Client öffnet ein Datenverzeichnis nicht mehr, das der neue benutzt hat („invalid client
  state“). Er ändert es nicht.
- **Clients verlangen nach dem Update keine Zeugen mehr**, bis die Nutzer die neuen Prüfschlüssel eintragen
  (`symbolon transparency witness add`, `witness require`). Bis dahin vergleichen sie nur mit dem Baum des Servers.
- **Zeugen mit Push-URL:** Der Server spricht sie über HTTPS nach außen an. Den Ausgang auf sie begrenzen (Abschnitt 6b).

**Migration 00041 (Entzug nennt den letzten Kopf, spec/04 SY-10, HD-12, spec/05 RV-9):** Die Reihenfolge ist wichtig:

1. **Zuerst den Server.** Mit einem älteren Server verweigern die neuen Clients jeden Entzug, die Herabstufung auf Lesen,
   die Rotation eines Tresorschlüssels, `vault release` und das Auflösen eines Tresor-Forks („the server is too old for
   this“, in den Apps „Der Server ist zu alt“). Auch ein Gerät lässt sich dann nicht entfernen, wenn das Konto einen Tresor
   außer dem persönlichen verwaltet. Geändert wird dabei nichts. Lesen, Schreiben und neue Freigaben gehen weiter. War beim
   Update der Clients noch eine Rotation offen, können die Admins des Tresors bis zum Update des Servers auch nichts
   schreiben.
2. **Dann alle Geräte und Maschinen aller Mitglieder**, bevor jemand mit einem neuen Client etwas entzieht, rotiert oder ein
   Gerät entfernt. Der erste solche Eintrag hat ein neues Format: Ältere Clients melden für diesen Tresor „update needed“
   und benutzen ihn bis zu ihrem Update nicht mehr. Sie verlieren dabei nichts; persönlicher Tresor und andere Tresore
   laufen weiter. Eine Maschine (`symbolon read`, `symbolon run`) bekommt aber keine Geheimnisse mehr. Welche Version die
   anderen haben, zeigt kein Client an: vorher nachfragen.
3. **Nicht zurück:** Ein älterer Client liest einen Tresor mit einem solchen Eintrag nicht mehr. Bricht ein Vorgang gerade ab,
   während man zurückgeht, öffnet der ältere Client auch den lokalen Zustand nicht („invalid client state“); er ändert ihn
   nicht, mit dem neuen geht es weiter.

Ältere Clients arbeiten bis dahin mit dem neuen Server weiter. Die Migration ändert keine vorhandenen Zeilen und braucht nur kurze Sperren. Seitdem lehnt
der Server eine Rechteänderung ab, die aus einem älteren Stand des Tresor-Logs stammt als die letzte; der Client gleicht
dann ab, zu tun ist nichts.

**Nach einem Restore** aus einem älteren Backup fehlen dem Server womöglich Änderungen, die Geräte schon kennen. Solche Geräte
halten den Tresor an und können dort niemandem den Zugriff entziehen, bis die Änderungen wieder da sind. Ein Admin, dessen Gerät
sie nie gesehen hat, kann es. Meldet ein Client „beschädigte Änderungen“ (CLI: „do not pass the check“), zuerst Datenbank und
Speicher prüfen und möglichst ein heiles Backup zurückspielen. Die Mitglieder sollen bis dahin **nichts bestätigen**: Eine
Bestätigung ist endgültig, danach hilft nur ein neuer Tresor ([cli.md](cli.md), „Beschädigte Änderungen“).

**Von 0.1.x** gibt es kein Upgrade der Daten: Spätere Versionen lesen Konten, Maschinen und Verzeichnisse von 0.1 nicht
(spec/28 CM-5). Enthält die Datenbank welche, bricht `symbolon-admin migrate` ab, bevor es etwas ändert, und nennt ihre
Zahl; die Unit `symbolon-migrate` endet dann mit einem Fehler, und Schritt 4 startet den Server nicht. Nur dieser Befehl
migriert, der Server selbst ändert das Schema nie. Dann:

1. Digest (bzw. Binaries) wieder auf 0.1.x setzen, `systemctl daemon-reload`, `systemctl start symbolon-server`. Die
   Datenbank ist unverändert, der alte Server läuft damit weiter; der neue würde auf ihr nicht starten.
2. Jedes Konto mit den Programmen von 0.1.x exportieren ([cli.md](cli.md), „Verzeichnisse, Konten und verschlüsselte
   Exporte von 0.1.x“).
3. Neuen Digest eintragen und einmal mit dem Schalter migrieren: `symbolon-admin migrate --abandon-0.1` (Variante A: das
   Skript aus Schritt 5 der Einrichtung; Variante B: mit der Umgebung aus `symbolon-migrate.service`). Danach den Server
   starten, Konten und Maschinen neu anlegen und die Exporte importieren. Einfacher ist oft eine neue, leere Datenbank:
   Sie braucht keinen Schalter.
4. Die alten Konten mit `symbolon-admin delete-account <handle> --yes` entfernen. Solange sie da sind, verlangt jedes
   weitere `migrate` den Schalter, und ihr Handle ist belegt; wer ihn behalten will, löscht das alte Konto vor dem neuen
   Anlegen.

Nach dem Upgrade auf Migration 00033 (Maschinenfenster, spec/05 MA-7) gibt eine neue Maschine ihre Anfrage erst ab,
wenn auf einem Gerät des Eigentümers `symbolon machine approve` läuft (es öffnet das Fenster und wartet). Admin-Geräte
mit einer älteren CLI öffnen das Fenster nicht und können keine neue Maschine mehr freigeben: zuerst die CLI
aktualisieren. Schon freigegebene Maschinen sind nicht betroffen.

Kein `AutoUpdate=registry`: Ein Upgrade ist eine geprüfte Änderung. Zurück auf die alte Version geht nur, wenn keine
Migration lief (sonst startet sie nicht, siehe „Schema-Version“); dann das Backup zurückspielen.

## Überwachung

- **Erreichbarkeit:** Uptime Kuma prüft `https://vault.example.org/healthz` (200 nur, wenn auch Postgres antwortet).
- **Welcher Build läuft:** Der Server schreibt beim Start Version und Commit ins Journal
  (`journalctl -u symbolon-server -o cat | jq 'select(.msg == "starting symbolon-server")'`);
  `symbolon-server version` und `symbolon-admin status` zeigen den Build des jeweiligen Binaries (aus demselben Image
  also denselben). `/healthz` antwortet nur `ok`: Der Endpunkt ist von außen erreichbar, und die Version verriete
  einem Scanner, welche bekannten Lücken passen; sonst gibt der Server sie nirgends preis.
- **Zustand:** `systemctl status symbolon-server`, `podman healthcheck run symbolon-server`; mit
  `HealthOnFailure=kill` startet systemd einen hängenden Server neu.
- **Logs:** JSON im Journal, eine Zeile pro Anfrage mit Request-ID, ohne Tokens und Inhalte
  (`journalctl -u symbolon-server -o cat | jq`). Auffällig: viele `429` (Rate Limits), Häufungen von
  `Unauthenticated`/`PermissionDenied`, `5xx`; viele Zeilen `request proof outside the time window` von
  verschiedenen Konten heißen, dass die Uhr des Servers falsch geht ([Uhrzeit](#uhrzeit-ntp)). Clients bekommen generische Fehler, Details stehen mit derselben
  Request-ID im Log.
- **Datenbank:** Belegung des Volumes `symbolon-db` (Plattenalarm bei 80 % und 90 %, Abschnitt 6), Zählerstände aus `symbolon-admin status` als Trend.
- **Host:** CrowdSec auf den Caddy-Logs, Falco für Container-Laufzeit (Shell in einem Image ohne Shell ist ein
  sicheres Alarmzeichen).
- **Optionale Dienste:** `symbolon-icons` und `symbolon-mailer` schreiben stündlich Summenzähler ins Journal; ob der
  Mailer läuft, sieht der Server nicht (OI-177), also dessen Container selbst überwachen.
- **Transparenz-Log:** Zeilen mit `ALARM: ` im Journal des Servers und des Zeugen (Abschnitt 6b); der Zeuge läuft bei
  Dritten, die dir das melden sollten.
- Noch nicht gebaut: OpenTelemetry und ein Metrik-Endpunkt (server/README.md, offene Punkte).

## Release

### Ablauf

`release.yml` startet bei einem Tag `vX.Y.Z` und nur, wenn der getaggte Commit auf dem Default-Branch liegt und
`ci` für genau diesen Commit grün war, auch in einem vollen Lauf aller Jobs (`ci` von Hand oder `nightly`).

1. **Binaries** linux/amd64 und linux/arm64 (`make release-binaries`: `symbolon-server`, `symbolon-admin`,
   `symbolon`, `symbolon-nm` und `symbolon-witness`; CLI, `symbolon-nm`, Server und `symbolon-admin` bekommen Version
   und Commit des Tags eingebaut, `SYMBOLON_VERSION` und `SYMBOLON_COMMIT`, das Image dieselben Werte als
   Build-Argumente; darwin/windows später), dazu die Pakete der Browser-Erweiterung
   (`symbolon-chromium.zip`, `symbolon-firefox.zip`) und die Link-Seiten (`share/build.sh --check`: muss
   `share/SHA256SUMS` ergeben; die Hashes kommen in die Release-Notes, die Dateien ins Image), die Desktop-App
   `symbolon-desktop_linux_amd64`, die Flatpak-Bundles `symbolon-desktop.flatpak` und `symbolon-hid.flatpak`
   (Geräte-Vermittler, spec/27) und die deb- und rpm-Pakete
   `symbolon`, `symbolon-server` und `symbolon-desktop` (`release.md` „Pakete“). Nicht im Release: die Images von
   `symbolon-icons`, `symbolon-mailer`, `symbolon-broker` und `symbolon-eso`; diese baut der
   Betreiber selbst (`make image-icons`, `image-mailer`, `image-broker`, `image-eso`) und pinnt sie per Digest.
2. **Image** für beide Plattformen, nach GHCR **nur per Digest gepusht, ohne Tag**.
3. **Reproduzierbarkeit:** Die im Image-Build entstandenen Binaries müssen byte-gleich mit denen des Runners sein
   (zwei Builds in verschiedenen Umgebungen und Verzeichnissen); Desktop-App und Flatpak-Bundle werden auf zwei
   Runnern gebaut und verglichen, die Pakete zweimal gepackt.
4. **SBOM** (syft, SPDX) je Binary und je Image-Plattform, in einem eigenen Job nur mit Leserechten (syft wird
   aus dem Quelltext gebaut und läuft nie neben den Schreib- und Signaturrechten), **SHA256SUMS** über alle Assets (auch über
   `symbolon-server-image.txt` mit dem Image-Digest), **cosign** keyless (SHA256SUMS als Bundle, Image-Signatur,
   SBOM-Attestierungen), **SLSA-Provenance** (`actions/attest-build-provenance`) für alle Assets und das Image.
5. **Entwurf** des Releases mit allen Assets.
6. **Owner, offline** (`go run ./cmd/symbolon-release vX.Y.Z` erledigt die Schritte 6 und 7 und die
   Update-Metadaten in einem Durchgang, `release.md` „Einen Release schneiden“):
   `scripts/release-verify.sh vX.Y.Z` auf einem sauberen Checkout des Tags: lädt den Entwurf,
   prüft SHA256SUMS und das cosign-Bundle, baut lokal nach und vergleicht byte-genau, prüft, dass SHA256SUMS genau
   die erwarteten Assets nennt (kein unbekanntes, keins fehlt), und prüft den Inhalt des Server-Images
   (`scripts/image-verify.sh`, braucht podman, jq und GNU tar): per Digest geholt, genau linux/amd64 und
   linux/arm64, die Schichten des festgenagelten distroless-Images plus zwei, dessen Dateisystem unverändert plus
   nur die beiden Binaries (byte-gleich mit dem lokalen Build) und die Link-Seiten (`share/SHA256SUMS`). Die ganze
   Konfiguration muss die des Basis-Images plus genau die Änderungen aus Containerfile und `release.yml` sein
   (Benutzer, Entrypoint, Umgebung, Port, vier Labels mit Repository, Commit, Version und Lizenz); alles Unbekannte ist
   eine Abweichung. Erst dann signieren:

   ```
   SSH_AUTH_SOCK= ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk_symbolon_release_yubikey-a -n symbolon-release out/release-verify/vX.Y.Z/assets/SHA256SUMS
   gh release upload vX.Y.Z out/release-verify/vX.Y.Z/assets/SHA256SUMS.sig
   ```

7. **Veröffentlichen:** Der Job `publish` (Environment `release`, Freigabe durch den Owner) prüft die
   Offline-Signatur gegen `release/allowed_signers` **am getaggten Commit**, dass dort nur FIDO2-Schlüssel stehen,
   jedes Asset gegen SHA256SUMS, dass der signierte Image-Digest der gebaute ist, und das cosign-Bundle. Erst dann
   setzt er den Versions-Tag am Image (gleicher Digest) und veröffentlicht den Release. Ohne Signatur scheitert er;
   nach dem Hochladen die Freigabe erteilen bzw. den Job neu starten.

Die Offline-Signatur deckt über SHA256SUMS auch den Image-Digest ab, und der Owner signiert erst, nachdem
`scripts/image-verify.sh` den Inhalt genau dieses Images gegen den eigenen Build geprüft hat. cosign bleibt die
zweite, unabhängige Signatur (GitHub-OIDC). Ein kompromittiertes GitHub-Konto allein kann keine Dateien und kein
Image veröffentlichen, die von dem Quelltext am Tag abweichen und trotzdem die Offline-Signatur tragen. Es kann aber
Quelltext auf `main` bringen, und der Nachbau bestätigt auch bösartigen Quelltext. Dagegen steht nur die Freigabe des
Owners: `symbolon-release` zeigt vor der ersten Signatur alle Commits seit dem letzten offline signierten Release und
verlangt eine Bestätigung am Terminal (`release.md` „Einen Release schneiden“). Sie ist so gut, wie der Owner hinsieht.
Was die Prüfung sonst nicht abdeckt:

- Die SBOMs (`*.spdx.json`) entstehen nur in der CI und werden nicht nachgebaut (OI-320). SHA256SUMS deckt sie ab, ihr
  Inhalt ist aber nur so gut wie der Workflow.
- Der Versions-Tag am Image (`:X.Y.Z`) ist veränderlich; ein kompromittiertes Konto kann ihn später umhängen. Darum
  immer per Digest aus `symbolon-server-image.txt` pinnen, nie per Tag.
- cosign-Signaturen, Attestierungen und Provenance im Registry stellt der Workflow aus, nicht der Owner.

### Einmalige Einrichtung (Owner)

- **Signaturschlüssel** auf dem YubiKey, mit PIN und Berührung, plus ein zweiter Key als Reserve (je Key ein
  Aufruf, `yubikey-a` und `yubikey-b`):

  ```
  ssh-keygen -t ed25519-sk -O resident -O verify-required -O application=ssh:symbolon-release \
    -C "release@symbolon.space (yubikey-a)" -f ~/.ssh/id_ed25519_sk_symbolon_release_yubikey-a
  ```

  Der private Schlüssel verlässt den Key nie; die Datei ist nur ein Verweis (auf einem anderen Rechner mit
  `ssh-keygen -K` vom Key holen). Je Key eine Zeile in `release/allowed_signers`
  (`release@symbolon.space namespaces="symbolon-release" sk-ssh-ed25519@openssh.com AAAA…`), per PR mit Review.
  Solange dort kein Schlüssel steht, kann nichts veröffentlicht werden.
- **GitHub:** Environment `release` mit dem Owner als Required Reviewer und Deployment-Regel nur für Tags `v*`;
  Rulesets mit `scripts/github-ruleset.sh` (Release-Tags nur durch Admins und unveränderlich, `main` nur per Pull
  Request mit Code-Owner-Freigabe aus `.github/CODEOWNERS`, docs/ci.md); „Immutable releases“
  einschalten (veröffentlichte Assets bleiben unverändert); das GHCR-Paket nach dem ersten Release öffentlich stellen.
  Releases nie von Hand in der Oberfläche veröffentlichen, sondern über den Job.

### Release prüfen (Betreiber)

```
gh release download vX.Y.Z --repo WayneNani/symbolon
ssh-keygen -Y verify -f release/allowed_signers -I release@symbolon.space -n symbolon-release \
  -s SHA256SUMS.sig < SHA256SUMS          # allowed_signers aus dem Repo am Tag, nicht aus dem Release
sha256sum -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/WayneNani/symbolon/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
gh attestation verify symbolon-server_linux_amd64 --repo WayneNani/symbolon
cat symbolon-server-image.txt             # dieser Digest kommt in die Quadlet-Units
# optional, Inhalt des Images (auf einem Checkout des Tags; Version und Commit wie in release.yml):
#   SYMBOLON_VERSION=X.Y.Z SYMBOLON_COMMIT="$(git rev-parse vX.Y.Z^{commit})" make release-binaries
#   scripts/image-verify.sh "$(cat symbolon-server-image.txt)" out/image-verify
cosign verify "$(cat symbolon-server-image.txt)" \
  --certificate-identity https://github.com/WayneNani/symbolon/.github/workflows/release.yml@refs/tags/vX.Y.Z \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Reproduzierbarkeit lokal

- `scripts/rebuild.sh vX.Y.Z` (oder `make rebuild REF=vX.Y.Z`) baut einen veröffentlichten Release in frischen,
  vom Tag festgenagelten Containern nach und vergleicht mit seinem signierten `SHA256SUMS`; mit `--twice` baut er
  zweimal in unterschiedlichen Umgebungen (`release.md` „Selbst nachbauen“).
- `make verify-reproducible` baut alle Release-Binaries für amd64 und arm64 zweimal aus Kopien des Arbeitsbaums in
  verschiedenen Verzeichnissen, das zweite Mal mit leerem Build-Cache, umask 077, neuen Dateizeiten, anderer
  Zeitzone und gesetzten `GOAMD64`, `GOARM64`, `GOFIPS140`, `GOFLAGS`, und vergleicht byte-genau.
- `make release-binaries` baut die Release-Binaries nach `out/release/`; `scripts/build-release.sh` erzwingt die
  Go-Version aus `go.mod` (der go-Befehl lädt sie bei Bedarf geprüft nach), `CGO_ENABLED=0`, `-trimpath`,
  `-buildvcs=false`, `-ldflags=-s -w -buildid=`; Version und Commit nur über `-X` aus `SYMBOLON_VERSION` und
  `SYMBOLON_COMMIT` (ohne beide: `dev`, Commit unbekannt). `-trimpath` hält die Flags aus den eingebetteten
  Build-Infos heraus. Einstellungen der Shell und von `go env -w` wirken nicht (`GOENV=off`, `GOWORK=off`,
  `GOAMD64=v1`, `GOARM64=v8.0`, `GOFIPS140=off`, kein `GOEXPERIMENT`).
- `SYMBOLON_VERSION=X.Y.Z SYMBOLON_COMMIT=<Commit> make desktop` baut die Desktop-App im Container
  (Debian-Pakete aus snapshot.debian.org zum Datum des festgenagelten Basis-Images), `make flatpak` mit denselben
  Variablen das Flatpak-Bundle und danach `make packages` die deb- und rpm-Pakete; `scripts/release-verify.sh`
  vergleicht alle drei mit dem Release (`release.md`).
- `make image` gibt den Commit von `HEAD` als Build-Argument mit, wenn die verfolgten Dateien unverändert sind;
  sonst steht im Image „commit unknown“.
- `make image` baut das Image mit Podman. Für ein auch auf Image-Ebene reproduzierbares Ergebnis
  `--source-date-epoch=$(git log -1 --format=%ct) --rewrite-timestamp` mitgeben (der Release-Workflow tut das
  Entsprechende mit BuildKit).

## Was der Betreiber sieht und was nicht

Wer den Server betreibt, hat die Möglichkeiten des Gegners aus [bedrohungsmodell.md](bedrohungsmodell.md) Abschnitt 1.
Die Clients sind darauf ausgelegt; der Betreiber muss also nicht vertrauenswürdig sein, um die Inhalte zu schützen.
Er ist aber für **Verfügbarkeit** und **Metadaten** verantwortlich.

| Sieht (Datenbank, Logs, Backups) | Sieht nicht |
|---|---|
| Handles, Konto-IDs, Autoritäten und Passkey-IDs, Speicherart der Geräte | Namen von Geräten, Tresoren, Gruppen, Organisationen (verschlüsselt oder nur lokal) |
| Tresore, Organisationen, Mitgliedschaften und Rollen (als Spiegel) | Titel, URLs, Benutzernamen, Passwörter, Notizen, Anhänge, Typen der Einträge |
| Revisionen, Zeitstempel, aufgefüllte Größen, Quoten | Schlüssel jeder Art; Recovery-Codes; Kopplungs- und Export-Codes |
| Abruf-Audit: wer wann welchen Eintrag abgerufen hat (`app.access_log`, 90 Tage Standard) | Ergebnisse des Gesundheitschecks, ob er lief |
| Sitzungen; IP-Adressen nur im Log von Caddy (der Server protokolliert keine) | Inhalt von Freigabe- und Anfrage-Links |
| Freigabe- und Anfrage-Links: Anzahl, Ablauf, Abrufe, Fehlversuche | – |
| E-Mail-Bestätigung: Adresse und Code im Mailer, verschlüsselte Adresse kurz in `app.mail_jobs` | – |
| Push: Endpunkt des Push-Dienstes je Gerät | – |
| KI-Agenten: welcher Agent wann fragt, Größe der Entscheidung | Secret, Ziel, Begründung |

**Was der Betreiber nicht kann:** ein Konto zurücksetzen oder wiederherstellen (es gibt keinen Weg; wer seine Geräte
und Recovery-Codes verliert, verliert das Konto), jemanden unbemerkt zu einem Tresor oder einer Organisation hinzufügen,
alte Stände unbemerkt zurückspielen. **Was er kann und verantwortet:** wer ein Konto anlegen darf (Einladungen),
Konten löschen, Quoten, Aufbewahrung des Audits, welche optionalen Dienste laufen, und die Backups.

## Checkliste für Betreiber

**Härtung**

- [ ] Server nur hinter Caddy; Caddy leitet nur `POST /symbolon.v1.*`, `GET /healthz` und (falls an) `/share/*`,
  `/request/*` weiter, mit `X-Forwarded-For {client_ip}`; `SYMBOLON_TRUSTED_PROXIES` ist nur die Adresse von Caddy.
- [ ] Hinter einem CDN: Bot-Abwehr, Challenges, Browser Integrity Check, Pfad-Umschreibungen und HTML-Eingriffe für
  diese Pfade aus; Caddy traut nur den Bereichen des CDN.
- [ ] Kein ausgehender Verkehr aus dem Server (Schritt 7 geprüft); Ausnahmen nur Postgres und ein eigener Push-Dienst.
- [ ] Postgres mit `verify-full`, TLS 1.3, `scram-sha-256`; `app_rw` ohne `BYPASSRLS`, besitzt nichts.
- [ ] Secrets nur als Podman-Secrets oder `systemd-creds`, nie in Units, Repository oder Shell-History.
- [ ] Images und Binaries nur aus einem geprüften Release (oder selbst gebaut), per Digest gepinnt, kein
  `AutoUpdate`.
- [ ] Caddy protokolliert keine Request-Bodys; für `icons.example.org` gar keine Zugriffe.
- [ ] Plattenalarm für die Postgres-Daten und das Backup-Ziel (80 % Warnung, 90 % dringend); Quoten für Einträge und
  Anhänge zur Plattengröße passend gesetzt.
- [ ] Uhr des Hosts per NTP synchronisiert (`timedatectl`); sonst werden Anfragen der Clients abgewiesen.
- [ ] Host: Plattenverschlüsselung, SSH nur mit Schlüssel, Updates des Systems; öffentlich erreichbar nur mit Rate
  Limits und CrowdSec davor.
- [ ] Optionale Dienste nur, wenn gebraucht; jeder in eigenem Container und Netz.
- [ ] Zeugen bei Dritten, nicht beim Betreiber; ihre Prüfschlüssel über einen zweiten Weg an die Nutzer.
- [ ] Mit Zeugen: Log-Seed gesichert, Volume `symbolon-tlog` in keinem Backup, Ausgang nur zu den Zeugen.

**Backups**

- [ ] Täglich `pg_dump` und `pg_dumpall --globals-only` in ein verschlüsseltes Backup, oder (bzw. zusätzlich)
  PBS-Snapshots der VM mit Qemu-Agent und Verschlüsselung beim Client.
- [ ] Monatlich zurückspielen und vergleichen.
- [ ] Fristen der Backups in der Datenschutzinformation der Instanz.
- [ ] Nach einer echten Wiederherstellung: Sitzungen beenden, Nutzer informieren, neue Generation des Transparenz-Logs (6b), gelöschte
  Konten erneut löschen.

**Updates**

- [ ] Jedes Release prüfen (Offline-Signatur, `SHA256SUMS`, cosign), dann Backup, dann Migration und Neustart.
- [ ] Digest des Postgres-Images aktuell halten.
- [ ] Mit `SYMBOLON_IDP_ISSUERS`: Schlüssel des IdP regelmäßig neu holen und den Server neu starten (OI-253).

**Nutzer**

- [ ] Einladungs-Tokens nur über einen vertrauten Weg, einmal.
- [ ] Nutzern sagen: Der Betreiber kann kein Konto wiederherstellen. Recovery-Kit und eigener Export sind Pflicht
  ([handbuch.md](handbuch.md#12-recovery-kit)).
- [ ] Mit `SYMBOLON_MAIL_CONFIRM=on` den Mailer mitbetreiben und überwachen.
- [ ] Bis zum externen Audit: keine echten Geheimnisse.

## Offene Punkte

- Image-Reproduzierbarkeit (gleicher Digest bei zwei Builds) ist eingerichtet, aber nicht als Gate geprüft; geprüft
  werden die Binaries und der Inhalt des Images (`scripts/image-verify.sh`).
- `podman`-Signaturprüfung beim Pull (`policy.json` mit `sigstoreSigned`) braucht eine feste Zertifikats-Identität
  pro Tag; bis dahin wird vor jedem Upgrade manuell geprüft und per Digest gepinnt.
- Release-Tags pro Komponente (`server/v…`, konzept §12.5) gibt es noch nicht; ein Tag `vX.Y.Z` gilt für alle Assets
  des Releases.
- Dienstverweigerung über feste Grenzen (OI-39, OI-301): Anmelde-Challenges speichert der Server nicht mehr,
  Kopplungen und Maschinen-Anfragen nimmt er nur an, solange ein Gerät des Kontos das jeweilige Fenster offen hält
  (spec/05 PR-11, MA-7). Wer die Konto-ID kennt, kann nur noch die 8 Plätze eines gerade offenen Fensters und die 10
  Abrufe des Wiederherstellungsmaterials je Stunde verbrauchen. Die Rate Limits je Client-Adresse (darum
  `SYMBOLON_TRUSTED_PROXIES`) dämpfen das; bei einer öffentlich erreichbaren Instanz zusätzlich CrowdSec.
- Updates der Clients mit TUF (AP 2.10) bauen auf der Offline-Signatur auf: Ablauf, Schlüssel und Zeremonie in
  [release.md](release.md); nach dem Veröffentlichen kommt jeder Release in die Update-Metadaten
  (`scripts/tuf/add-release.sh`). Server werden nie automatisch aktualisiert.
