# Kubernetes: Secrets über den External Secrets Operator (`symbolon-eso`)

Stand: Phase 4, AP 4.5. Normativ ist [spec/21-kubernetes.md](../spec/21-kubernetes.md) (Regeln KE-1…KE-16). Bei
Widersprüchen gilt `spec/`.

`symbolon-eso` ist ein kleines Programm, das als **Symbolon-Maschine** im Cluster läuft. Der
[External Secrets Operator](https://external-secrets.io) (ESO) fragt es über seinen Webhook-Provider nach einzelnen
Werten und legt daraus gewöhnliche Kubernetes-Secrets an. Die Pods merken davon nichts.

```
Symbolon-Server ──(Chiffrat, geprüft wie bei jeder Maschine)──► symbolon-eso ──(TLS, Bearer-Token)──► ESO ──► Secret ──► Pod
```

## Vertrauensgrenze (ehrlich)

- **Der Server lernt nichts Neues und kann nichts unterschieben.** `symbolon-eso` prüft Konto-Log, Tresor-Log, Köpfe
  und Blobs ab dem festgenagelten Fingerabdruck des Eigentümers, genau wie `symbolon read` auf einer Maschine. Ein
  zurückgerollter oder gefälschter Tresor liefert keinen Wert (HTTP 502), nie einen alten oder falschen.
- **Im Cluster liegt Klartext.** Das ist der Zweck: Wer die Secrets des Clusters lesen kann, kann die Werte lesen.
  Dazu gehören Cluster-Admins, alle mit `get secrets` im Namespace von `symbolon-eso` oder in den Ziel-Namespaces,
  Root auf den Knoten und wer etcd oder seine Backups liest. Wer das Seed-Secret liest, hat den Maschinenschlüssel
  und damit **alle Tresore, die der Maschine freigegeben sind**, bis der Eigentümer die Maschine entzieht und den
  Tresor rotiert.
- Deshalb: **eine Maschine pro Cluster und Umgebung**, **ein eigener Secrets-Tresor** pro Cluster und Umgebung, der
  nur enthält, was dieser Cluster braucht, **Verschlüsselung der Secrets in etcd** mit einem KMS-Provider, wo es ihn
  gibt, und RBAC, das `get secrets` im Namespace `symbolon-eso` den Cluster-Admins vorbehält.
- ESO selbst gehört zur vertrauenswürdigen Basis: Er darf ohnehin clusterweit Secrets schreiben und hält das Token.

## Was `symbolon-eso` kann und was nicht

- Genau ein Endpunkt: `GET /v1/secret?ref=symbolon://<tresor>/<eintrag>[/<feld>]`. Kein Auflisten, keine Suche,
  keine Metadaten, kein Schreiben (ESOs `PushSecret` geht nicht, `dataFrom` auch nicht: OI-214).
- `<tresor>` ist der lokale Name aus `symbolon machine accept --name`. `<eintrag>` ist der exakte Titel oder
  `id:` mit 8…32 Hex-Ziffern; Namen bestehen aus `A-Z a-z 0-9 . _ -` (höchstens 128 Zeichen, erstes Zeichen
  alphanumerisch). Ein Eintrag mit anderem Titel wird über `id:` angesprochen. `<feld>` wählt ein Feld nach Label,
  sonst nach Art (`password`, `username`, `api-key`, …); ohne Feld kommt der Wert wie bei `symbolon read`.
- Jeder Aufruf braucht `Authorization: Bearer <token>`. In der Konfiguration steht nur der SHA-256 des Tokens,
  zusammen mit einer **Allow-List** pro Client: `symbolon://prod/*` (ganzer Tresor), `symbolon://prod/DB` (alle
  Felder des Eintrags), `symbolon://prod/DB/user` (nur dieses Feld). Was nicht erlaubt ist, wird mit 403 abgelehnt,
  bevor `symbolon-eso` den Server fragt.
- Private SSH-Schlüssel gibt es nur für Clients mit `"private_keys": true`.
- Statuscodes: 404 heißt nur „Tresor geprüft, Eintrag oder Feld gibt es nicht“ (dann greift die `deletionPolicy`
  des ExternalSecret). Jeder andere Fehler (401, 403, 409 mehrdeutig, 429, 502 Prüfung fehlgeschlagen, 503 Server
  nicht erreichbar und kein gültiger Cache) lässt das vorhandene Secret stehen. Unbekannte Pfade sind 400, nicht
  404, damit eine falsch konfigurierte URL keine Secrets löscht.
- **Server nicht erreichbar:** Die Pods starten weiter, die Secrets gibt es ja. Erneuerungen beantwortet
  `symbolon-eso` aus dem verschlüsselten Maschinen-Cache, solange er jünger als seine TTL ist (`machine init
  --ttl`, Standard 72 h, höchstens 30 Tage). Danach 503.
- Ein live geholter Tresor wird 15 s im Speicher wiederverwendet (`SYMBOLON_ESO_FRESH`, 0…300 s), damit ein
  ExternalSecret mit vielen Schlüsseln einen einzigen Abruf kostet. Der Server protokolliert den Abruf der Maschine
  (Audit, spec/05 AU-1).
- Logs: JSON-Zeilen auf stderr, pro Anfrage Client, Status, Fehlercode, die geprüfte Referenz, ob der Cache
  geantwortet hat, Dauer. Nie Werte, Tokens oder Token-Hashes.

## Einrichtung

Voraussetzungen: ESO (Helm-Chart, Namespace `external-secrets`), ein Secrets-Tresor im Symbolon-Konto des
Eigentümers, das Image `symbolon-eso` (`make image-eso`, dann mit Digest in die eigene Registry).

### 1. Maschine anlegen und freigeben (Workstation des Admins)

Der Maschinenschlüssel entsteht auf der Workstation und wandert danach ins Cluster (ein Erzeugen im Cluster ist
OI-212). Deshalb das Datenverzeichnis auf ein tmpfs legen:

```sh
# zuerst auf einem Gerät des Eigentümers: öffnet das Maschinenfenster (spec/05 MA-7) und wartet auf die Maschine
symbolon machine approve --vault k8s-prod k8s-prod

# währenddessen auf der Workstation:
export SYMBOLON_HOME="$(mktemp -d /dev/shm/symbolon-eso.XXXXXX)"
symbolon machine init --server https://vault.example.org --account alice \
  --trust <fingerabdruck des Eigentümers> --name k8s-prod --ttl 72h
# gibt den Fingerabdruck der Maschine aus; am Gerät des Eigentümers vergleichen und eintippen

# zurück auf der Workstation, mit dem Präfix, das approve ausgegeben hat:
symbolon machine accept --name prod --vault 1a2b3c4d
symbolon machine status
```

`--name prod` ist der Tresorname in den Referenzen (`symbolon://prod/…`).

### 2. Seed-Secret anlegen und lokale Kopie löschen

```sh
kubectl apply -f packaging/kubernetes/manifests/namespace.yaml
kubectl -n symbolon-eso create secret generic symbolon-eso-machine \
  --from-file=platform-secret="$SYMBOLON_HOME/platform-secret" \
  --from-file=machine-identity="$SYMBOLON_HOME/machine/machine-identity" \
  --from-file=machine-state="$SYMBOLON_HOME/machine/machine-state"
rm -rf "$SYMBOLON_HOME"; unset SYMBOLON_HOME
```

Der `platform-secret` liegt im selben Secret wie die gewrappte Identität; der Wrap schützt also nicht gegen jemanden,
der dieses Secret liest (KE-2, OI-210). Schutz kommt von RBAC und der Verschlüsselung in etcd.

### 3. TLS-Zertifikat

Mit cert-manager: `packaging/kubernetes/examples/certificate.yaml` (eigene kleine CA, Zertifikat für
`symbolon-eso.symbolon-eso.svc`; `symbolon-eso` lädt erneuerte Dateien ohne Neustart). Ohne cert-manager ein
Zertifikat mit einer eigenen CA erzeugen und als `kubernetes.io/tls`-Secret `symbolon-eso-tls` anlegen. Den
CA-PEM (base64) braucht der Store als `caBundle`.

### 4. Token und Konfiguration

```sh
TOKEN="$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
kubectl -n external-secrets create secret generic symbolon-eso-token --from-literal=token="$TOKEN"
kubectl -n external-secrets label secret symbolon-eso-token external-secrets.io/type=webhook
printf '%s\n' "$TOKEN" | podman run --rm -i <image> hash-token   # oder: printf %s "$TOKEN" | sha256sum
unset TOKEN
```

Den Hash in `packaging/kubernetes/manifests/configmap.yaml` eintragen (`token_sha256`) und die Allow-List
setzen. Solange der Platzhalter dort steht, startet `symbolon-eso` nicht. Pro ESO-Store ein eigener Client mit
eigenem Token, wenn verschiedene Namespaces verschiedene Secrets sehen sollen.

### 5. Ausrollen

Im Deployment den Image-Digest eintragen, in der NetworkPolicy die Adresse des Symbolon-Servers (und die Labels von
ESO, falls anders installiert). Dann:

```sh
kubectl apply -k packaging/kubernetes/manifests
kubectl -n symbolon-eso logs deploy/symbolon-eso     # "symbolon-eso listening", vaults=prod
```

### 6. ESO anbinden

`packaging/kubernetes/examples/clustersecretstore.yaml` (mit `caBundle` und den erlaubten Namespaces unter
`conditions`) und ein ExternalSecret wie `examples/externalsecret.yaml`. Jeder Namespace, der den Store benutzen
darf, kann alles lesen, was dessen Client erlaubt ist.

## Betrieb

| Aufgabe | Weg |
|---|---|
| Weiteren Tresor freigeben | `machine approve` beim Eigentümer, auf einer Workstation mit einer Kopie des Seeds `machine accept`, Seed-Secret neu anlegen, Pod neu starten. Ein geändertes Seed wird beim Start erkannt und ersetzt den Zustand (KE-3). |
| Cluster den Zugriff entziehen | `revoke` und `rotate` im Tresor-Log, `RevokeMachine` am Server (spec/05 §9, MA-5); dann Namespace löschen. |
| Neuer Maschinenschlüssel | Neue Maschine (Schritte 1–2), alte entziehen. Ohne Ausfall: OI-211. |
| Token wechseln | Neues Token, neuen Hash als zweiten Client eintragen, ESO-Secret tauschen, alten Client entfernen. |
| Zustand über Neustarts | Standard ist ein `emptyDir` im Speicher: Nach einem Umzug des Pods beginnen Rollback-Schutz und Cache beim Seed. Mit einem PersistentVolumeClaim (ReadWriteOnce) bleiben sie erhalten. |
| Umgebungsvariablen | `SYMBOLON_ESO_LISTEN` (`0.0.0.0:8443`), `SYMBOLON_ESO_HEALTH_LISTEN` (`127.0.0.1:8081`, nur Loopback), `SYMBOLON_ESO_TLS_CERT`/`_KEY`, `SYMBOLON_ESO_CONFIG`, `SYMBOLON_ESO_SEED`, `SYMBOLON_ESO_STATE`, `SYMBOLON_ESO_FRESH` (`15s`), `SYMBOLON_ESO_SERVER_CA` (PEM einer privaten CA des Servers), `SYMBOLON_ESO_PLAINTEXT=true` (nur mit Loopback-Adresse, für Tests) |

## Prüfung der Manifeste

Im Repository gibt es kein gepinntes Werkzeug für Kubernetes-Schemas (kubeconform o. ä.), und die Tests laufen ohne
Netz. Die Manifeste sind daher von Hand gegen die APIs `apps/v1`, `v1`, `networking.k8s.io/v1`,
`external-secrets.io/v1` und `cert-manager.io/v1` geschrieben. `TestManifests` (`internal/eso`) prüft, dass sie zum
Code passen: Platzhalter der Konfiguration verhindert den Start, die URL des Stores trifft den Endpunkt, die
Beispiel-Referenzen folgen der Grammatik, Mounts, Proben und Port sind die Standardwerte. Vor dem ersten Einsatz:
`kubectl apply --dry-run=server -k packaging/kubernetes/manifests` gegen den Ziel-Cluster (prüft auch gegen die
Pod-Security-Stufe `restricted` des Namespace). Ein Ende-zu-Ende-Test mit kind/k3d ist nicht Teil der CI.

## Offene Punkte

OI-210 (Platform-Secret per KMS/TPM versiegeln), OI-211 (Schlüsselwechsel ohne Ausfall), OI-212 (Maschine im
Cluster erzeugen), OI-213 (Überblick über mehrere Cluster), OI-214 (`dataFrom` und Versionen).
