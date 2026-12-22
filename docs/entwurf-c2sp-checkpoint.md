# Entwurf: C2SP-Checkpoints und -Gegenzeichnungen für das Transparenz-Log

> **Maßgeblich ist jetzt die Spezifikation.** Seit dem 2026-12-22 steht die Umstellung in spec/20 §9 (spezifiziert,
> noch nicht umgesetzt, OI-303). Dieser Entwurf bleibt zur Nachvollziehbarkeit stehen und wird nicht mehr
> nachgeführt. Die Regeln `CS-1…CS-5` heißen in der Spec `CO-1…CO-5` (`CS-` gehört dem Client-Zustand in spec/07),
> `pq_min` ist `CO-6`. Wo die Spec vom Entwurf abweicht (Zukunftszeiten nach TL-15, Signaturtakt des Log-Schlüssels,
> Sperre je Origin, Generation in der Konfiguration u. a.), gilt die Spec; die Liste steht in spec/open-issues.md
> unter „Decided on 2026-12-22“.

Stand: Entwurf 2 vom 2026-12-21, Entscheidungen des Eigentümers vom selben Tag (Abschnitt 12), **nicht normativ**. Es gilt `spec/`. Betrifft spec/20 (Transparenz-Log) und
berührt 01 §1, §6 und §13, 07 §2, §5 und §7, 28 §2 und §3 sowie OI-200, OI-201, OI-203 und OI-300. Der offene
Punkt dazu ist OI-303. Entwurf 1 wurde unabhängig geprüft (21 Befunde). Abschnitt 11 nennt alle mit ihrer
Behandlung, die Abschnitte 0–9 sind schon angepasst. Abschnitt 10 hält die eigene Prüfung von Entwurf 1 fest,
Abschnitt 12 die Entscheidungen des Eigentümers (E1…E11), Abschnitt 13 die Änderungen an der Spezifikation.

Die C2SP-Spezifikationen wurden am 2026-12-21 im Editor-Stand von `github.com/C2SP/C2SP` gelesen. Die Fassungen
heißen dort signed-note v1.1.0, tlog-checkpoint v1.1.0, tlog-cosignature v1.1.0 und tlog-witness v1.1.0. Die
Angaben zum Witness-Netz stammen aus `github.com/transparency-dev/witness-network` und von den About-Seiten der
Zeugen. Quellen stehen am Ende.

## 0. Kurzfassung

- **Der Baum passt schon.** Unser Hashing nach RFC 9162 §2.1 ist bitgleich zu RFC 6962. So verlangen es Checkpoints
  und das Witness-Protokoll. Gleiches gilt für die Konsistenzbeweise. Blätter, Baum, Beweise und die Sicht der
  Clients bleiben, wie sie sind. Umgestellt werden nur der **Kopf**, die **Gegenzeichnung** und der **Weg zu den
  Zeugen**.
- **Eine Serversignatur wird nötig.** Ein C2SP-Zeuge zeichnet nur Checkpoints gegen, die der Log-Schlüssel
  signiert hat. Ohne gültige Signatur antwortet er mit 403. Damit fällt die Entscheidung von 20 §2.3 („kein
  Serverschlüssel“). Gegenüber den Clients bringt der Schlüssel keine Sicherheit, denn der Server bleibt der Gegner
  aus 00. Er macht aber Split-Views gegenüber Dritten beweisbar. Seine Lebensdauer ist die des Origins. Signiert
  wird nur von **einem** Push-Worker je Instanz, hinter einer Konsistenzsperre mit externem Anker (LK-3). Clients
  pinnen den Schlüssel nicht.
- **Der Origin muss aus der Server-URL folgen** (Review K-1). Zeugen sichern Konsistenz nur **innerhalb** eines
  Origins. Ein zufälliger Origin, den der Client vom Server übernimmt, würde dem Server erlauben, verschiedenen
  Clients verschiedene, je für sich bezeugte Bäume zu zeigen. Deshalb `<host>/symbolon-tlog/<n>`: Der Client
  berechnet ihn aus seiner Server-URL, und eine neue Generation `n` übernimmt er nur nach Bestätigung durch den
  Nutzer und mit Kontinuitätsprüfung (CL-1).
- **Gegenzeichnungen werden C2SP.** Fremde Zeugen nutzen `cosignature/v1` mit Ed25519 (Typ 0x04), einige auch
  ML-DSA-44 (Typ 0x06). Für neue Zeugen empfiehlt C2SP inzwischen ML-DSA-44 („SHOULD“). Unser eigener Zeuge
  bekommt beide Schlüssel, und der Client zählt ihn nur, wenn **beide** Zeilen gültig sind (UND, wie 01 SG-4).
- **Öffentliche Zeugen gibt es, aber nur im Staging.** Das Witness-Netz (Maintainer: Al Cutter, Filippo Valsorda,
  Rasmus Dahlberg) führt nur Test- und Staging-Listen, eine Produktionsliste fehlt noch. Ein Log wird von Hand per
  E-Mail aufgenommen. Die Listen sind öffentlich und nennen Origin, Schlüssel und Kontakt. Ein einmal
  eingetragenes Log entfernen die Zeugen nie wieder.
- **Nutzen, ehrlich.** Gegen Split-View hilft das nur, wenn Clients Zeugen verlangen (k ≥ 1). Der eigentliche
  Gewinn: Man braucht keinen Freund mehr, der `symbolon-witness` betreibt. Dazu kommen Interoperabilität (fremde
  Zeugen-Software, Werkzeuge), ein kleinerer
  `GetTreeHead` und beweisbares Fehlverhalten. Die Kosten: ein Serverschlüssel, ausgehendes HTTP, ein
  Post-Quanten-Rückschritt bei Ed25519-only-Zeugen, öffentlich sichtbare Größe des Logs, und ein Restore aus einem
  älteren Backup kostet den Origin.
- **Empfehlung.** Formate und Serverschlüssel jetzt, vor 1.0, umstellen. CM-5 erlaubt das noch ohne Generation.
  Der eigene Zeuge wird hybrid nach C2SP (E1, E2, E4). Der Origin ist hostbasiert (E3). Öffentliche Zeugen werden
  pro Deployment freigeschaltet (Opt-in), für die Instanz des Eigentümers erst, wenn Konsistenzsperre,
  Origin-Regeln und Kontinuitätsprüfung umgesetzt sind (E8). Monitor-Abruf und Tiles kommen später oder gar nicht
  (E9).

## 1. Ist-Zustand

### 1.1 Baum, Blätter, Beweise

- Merkle-Baum nach RFC 9162 §2.1 mit SHA-256, Blatt `SHA-256(0x00 ‖ leaf_input)`, Knoten `SHA-256(0x01 ‖ l ‖ r)`
  (spec/20-transparency.md:45-55). Das Hashing ist eigener Code über `core/crypto`, die Beweis-Mathematik kommt aus
  `transparency-dev/merkle` (core/tlog/doc.go:7-10). Die Bitgleichheit mit `rfc6962` sichert ein Test ab
  (docs/entscheidungen.md:10).
- Ein Blatt ist `LABEL("tlog-leaf") ‖ CBOR{v, account: tag, seq, entry}` (core/tlog/leaf.go:31-51). Nur Konten
  der Instanz bekommen Blätter zu sehen (TL-13, spec/20-transparency.md:98-104).

### 1.2 Kopf und Gegenzeichnung

```
TreeHead = { v: 1, origin: text, size: uint, root: hash }        # spec/20-transparency.md:67-71
Cosig    = { v: 1, witness: Bundle, time: uint, sig: Signature }
sig      = Sign(witness, "tlog-cosign", CBOR({ head, time }))    # hybrid: Ed25519 UND ML-DSA-65 (01 SG-4)
```

- Code: `Head`, `Cosig`, `Cosign` und `Verify` in core/tlog/head.go:9-86. Der Origin ist die Server-Origin mit
  Schema, z. B. `https://vault.example.org` (server/cmd/symbolon-server/main.go:16, :190). Das Label steht in
  01 §13 (spec/01-primitives.md:456).
- Die Signatur ist die hybride Kernsignatur `{g, ed(64), ml(3309)}` mit Kontext `symbolon/v1`
  (spec/01-primitives.md:161-176). Ein `Cosig` trägt das **ganze** Bundle des Zeugen, inklusive X-Wing-Schlüssel,
  also etwa 3,4 KB Bundle und 3,4 KB Signatur. Bei 8 Zeugen liefert `GetTreeHead` damit rund 55 KB.
- Ein Zeuge wird über seine `kid` erkannt. Der Betreiber erlaubt Zeugen über `SYMBOLON_WITNESSES`, das sind kids
  (server/cmd/symbolon-server/main.go:43, :223), die Nutzer tragen sie per kid ein (TL-5).

### 1.3 Keine Serversignatur (20 §2.3)

Der Server signiert keine Köpfe (spec/20-transparency.md:77-82). Begründung: Ein Serverschlüssel würde nur
gegenüber Dritten beweisbar machen, aber nichts zusätzlich erkennen, und er wäre ein Langzeitschlüssel, den man
pflegen müsste. `GetTreeHead` liefert Größe und Wurzel unsigniert. Der Client glaubt sie nur, weil die Blätter
genau diese Wurzel ergeben (TL-3).

### 1.4 Zeuge

`symbolon-witness` (spec/20-transparency.md:111-135, internal/witness/witness.go:113-135) **pollt** den Server. Er
hat keinen lauschenden Socket und keine Datenbank. Sein Zustand ist `{v, origin, size, root}`.

- WI-2: Bei einem größeren Kopf prüft er einen Konsistenzbeweis. Den neuen Zustand schreibt er zuerst, dann
  signiert er und lädt per `AddCosignature` hoch. Einen gleichen Kopf zeichnet er mit neuer Zeit erneut.
- WI-5: Den ersten Kopf nimmt er auf Vertrauen beim ersten Kontakt (TOFU).

Der Server prüft und speichert die neueste Gegenzeichnung je Zeuge (TL-14, server/internal/api/transparency.go:170-209).

### 1.5 Wie Clients Köpfe vergleichen

- TL-3, Scan: Die Blätter müssen die Wurzel ergeben. Ein kleinerer Kopf ist ein Rollback, eine gleiche Größe mit
  anderer Wurzel ein Split (spec/20-transparency.md:144-148).
- TL-5 und TL-5a: Gegenzeichnungen konfigurierter kids werden geprüft und mit der Sicht verglichen: gleiche Größe,
  gleiche Wurzel, bei kleinerer Größe ein Konsistenzbeweis. Die **bezeugte Größe** ist die k-größte bezeugte
  Größe (spec/20-transparency.md:187-195, core/sync/transparency.go:609-635). Ungültige oder fremde
  Gegenzeichnungen werden ignoriert.
- TL-6 und TL-6a: Eigene Geräte tauschen `{size, root}` per Gossip aus. Die Übergabe bringt die kids, die Schwelle
  und eine Untergrenze mit (spec/20-transparency.md:199-205, spec/07-client-state.md:683).
- TL-8c, Schlüssel-Gate: Bei k ≥ 1 muss das neueste Blatt des Empfängers unter der bezeugten Größe liegen
  (spec/20-transparency.md:241-252).
- TL-9 und TL-10: Älter als 24 h heißt veraltet. Wer per Historie wiederherstellt, braucht frische
  Gegenzeichnungen (spec/20-transparency.md:253-269, core/sync/transparency.go:875-902).

### 1.6 Was heute gegen Split-View schützt und was nicht

| Schutz | Wirkt gegen | Wirkt nicht gegen |
|---|---|---|
| TL-3a, TL-4: ein Baum, Abgleich durch den Besitzer | zwei Einträge an einer Position im **selben** Baum | einen eigenen Baum je Client, den der Besitzer nie sieht (M14 S1) |
| TL-5, TL-8c: k Zeugen | getrennte Bäume, sobald k ehrliche Zeugen nötig sind | k kolludierende Zeugen (M14 L1); **k = 0, der Normalfall, weil es kaum Zeugen gibt** |
| TL-6, TL-6a: Gossip eigener Geräte | getrennte Bäume für eigene Geräte | getrennte Bäume für verschiedene Nutzer (OI-201) |
| TL-9: Veraltung | – | Zurückhalten erzeugt nur eine Warnung |
| – | – | Beweis gegenüber Dritten: Der Server signiert nichts (§2.3) |

Die größte praktische Lücke ist die zweite Zeile. Ohne jemanden, der einen Zeugen betreibt, bleibt k = 0. Dann
schützt TP1 nur, wenn der Besitzer den gefälschten Zweig im selben Baum sieht (00, spec/00-threat-model.md:93-96).

## 2. Stand der C2SP-Spezifikationen (2026-12-21)

- **signed-note.** Text, Leerzeile, Signaturzeilen `— <name> base64(keyID[4] ‖ sig)`. Der Key-ID ist
  `SHA-256(name ‖ 0x0A ‖ typ ‖ pk)[:4]`. Base64 muss kanonisch sein, Decoder müssen nicht-kanonisches ablehnen.
  Unbekannte Schlüssel werden ignoriert. Schlägt eine Signatur eines bekannten Schlüssels fehl, „SHOULD“ die ganze
  Note verworfen werden. Mindestens 16 Signaturen müssen angenommen werden. Typen: 0x01 Ed25519, 0x02 ECDSA,
  0x04 Ed25519-Cosignatur mit Zeitstempel, 0x05 RFC-6962-STH, **0x06 ML-DSA-44-Cosignatur mit Zeitstempel**,
  0xff für eigene Typen mit langer Kennung.
- **tlog-checkpoint.** Drei Zeilen: Origin, Größe (dezimal, ohne führende Nullen), Wurzel (Base64). Danach optional
  Erweiterungszeilen. Diese sind „NOT RECOMMENDED“, weil ML-DSA-44 sie nicht mitsigniert. Mehrere Zeilen mit
  gleichem Namen sind erlaubt, nicht aber gleicher Name **und** gleicher Key-ID. Log und Gegenzeichner dürfen nie
  zwei inkonsistente Checkpoints signieren. „ML-DSA-44 checkpoint cosignatures SHOULD be used“; das Log darf sich
  auch selbst mit 0x06 ausweisen (Name = Origin) oder klassisch mit 0x01 Ed25519.
- **tlog-cosignature.** Das Ed25519-Format (0x04) signiert
  `"cosignature/v1\ntime <t>\n" ‖ origin\nsize\nroot\n[ext…]` und nicht den Namen des Gegenzeichners. ML-DSA-44
  (0x06) signiert nach FIPS 204 mit leerem Kontext die Struktur `CosignedSubtree` (Label `"subtree/v1\n\0"`, Name,
  timestamp, Origin, start = 0, end = size, Hash). Der Wert ist jeweils `timestamp(8 Byte, big-endian) ‖ sig`.
  Gegenzeichnungen müssen monoton sein. Prüfer „MAY“ Zeitstempel in der Zukunft ablehnen.
- **tlog-witness.** **Push**: Das Log schickt `POST <prefix>/add-checkpoint` mit `old <n>`, höchstens 63
  Beweiszeilen, einer Leerzeile und dem signierten Checkpoint. Antworten: 200 mit Signaturzeilen, 404 für
  unbekannten Origin, 403 für fehlende oder falsche Log-Signatur, 409 mit der Größe des Zeugen, wenn `old` nicht
  passt, 422 für einen falschen Beweis, für gleiche Größe mit anderer Wurzel oder für einen Checkpoint der Größe 0,
  dessen Wurzel nicht die des leeren Baums ist. Dazu 400, wenn `old` größer als
  die Größe des Checkpoints ist, und 422 für einen nicht leeren Beweis bei `old 0`. Prüfen und Speichern muss der
  Zeuge atomar machen. Optional ist der
  **Monitor-Abruf** `GET <prefix>/<hex(SHA-256(origin))>/checkpoint`. Er liefert den neuesten gegengezeichneten
  Checkpoint direkt vom Zeugen, darf aber bis zu einer Stunde nachhinken. Optional ist auch `sign-subtree` für Merkle Tree Certificates, das brauchen wir
  nicht.
- **tlog-tiles.** Statische HTTP-API für Kacheln aus Hashes und Einträgen (`<prefix>/tile/<L>/<N>`,
  `/tile/entries/<N>`) und den Checkpoint. Siehe 3.8.
- **Witness-Netz.** Gemeinsam gepflegte Log-Listen im Format `logs/v0` (`vkey`, optional `origin`, `qpd` =
  erlaubte add-checkpoint-Aufrufe pro Tag, `contact`). Aufnahme per Mail an die Maintainer, die auf Mails von
  KI-Agenten nicht unbedingt antworten. Die Teilnahme-Anleitung nennt Schlüsseltyp 0x01 für Logs und 0x04 für
  Zeugen; das Listenformat selbst erlaubt die Typen von tlog-cosignature (Ed25519, ML-DSA-44). Listen:
  `testing` und `staging` (10 qps/4k Logs, 100 qps/40k Logs), `production` gibt es noch nicht. Im Staging zeichnen
  unter anderem GDB Security, Geomys, idgipa, IPng, Markovian, Mullvad und TrustFabric. Der TrustFabric-Zeuge hat
  laut seiner Seite Ed25519- und ML-DSA-44-Schlüssel. Zeugen **übernehmen** neue Logs und **entfernen oder
  ändern** konfigurierte nie. Das ist eine Regel der Teilnahme, keine Garantie: Die Staging-Listen „sometimes break
  anyway“, und Entwicklungszeugen können zurückgesetzt oder neu verschlüsselt werden. Auch ein Log darf sich nach
  tlog-checkpoint mit 0x04 (mit Zeitstempel) ausweisen; für das Witness-Netz bleibt 0x01 richtig. Geomys veröffentlicht Prometheus-Metriken mit der beobachteten Größe je Log.
- **Distributor** (`transparency-dev/distributor`): nicht mehr gepflegt, die Archivierung ist für 2027
  angekündigt. Die Logs verteilen die Gegenzeichnungen jetzt selbst in ihren Checkpoints. Die öffentliche
  Instanz, die von der Armored-Witness-Flotte bezeugt wurde, erwähnt das README nur noch in der Vergangenheit.
- **Sigsum.** Sigsum-Logs und -Zeugen sprechen nach unserem Kenntnisstand tlog-witness (nicht im Detail geprüft).
  Zeugen aus diesem Umfeld stehen den Betreibernamen nach in den Tabellen (Mullvad im Staging, rgdd im Testing). Für uns ist das nichts Zusätzliches, es sind dieselben Zeugen.

## 3. Soll: Abbildung

### 3.1 Checkpoint

```
vault.example.org/symbolon-tlog/1               # Origin: Host der Server-URL, Generation n (CP-1)
20852                                           # Größe, ASCII-dezimal
CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=    # Wurzel, Base64 kanonisch, 32 Byte

— vault.example.org/symbolon-tlog/1 <base64(keyID ‖ Ed25519-Signatur)>         # Log, Typ 0x01
— witness.example/w1 <base64(keyID ‖ t ‖ Ed25519)>                             # Zeuge, Typ 0x04
— witness.example/w1 <base64(keyID ‖ t ‖ ML-DSA-44)>                           # derselbe Zeuge, Typ 0x06
```

- CP-1, Origin: `<host>/symbolon-tlog/<n>` (Empfehlung E3 a; bei E3 b statt dessen der daraus abgeleitete Hash
  unter `symbolon.space/tlog/`). `host` ist der Host der Server-URL, die der Client konfiguriert hat
  (heute `SYMBOLON_ORIGIN` bzw. `Config.Server`, core/sync/transparency.go:668-674), in Kleinbuchstaben, mit Port,
  falls einer gesetzt ist. `n ≥ 1` ist die Generation des Baums. Der Client **berechnet** den Origin, er übernimmt
  ihn nie vom Server. `TreeHead.v` entfällt, die Version liegt im C2SP-Format und in `n`.
  - Ein **neuer Baum** heißt neue Generation. Das passt zu 28 W-H („a new hash needs a new tree“,
    spec/28-crypto-migration.md:36, :211), zum Restore (8.5) und zum Verlust des Log-Schlüssels (8.1).
  - Warum nicht zufällig oder pseudonym: Zeugen sichern Konsistenz nur je Origin (tlog-cosignature: „for each
    (cosigner, log) tuple“). Was der Client vom Server lernt, kann der Server je Client verschieden wählen. Mit
    einem zweiten Origin und einem zweiten, ebenfalls bezeugten Baum entstünde wieder M14 S1 (Review K-1). Zur
    Abwägung gegen den Datenschutz siehe 5.2 und E3.
- CP-2, keine Erweiterungszeilen: Ein Checkpoint mit Erweiterungszeile ist für Symbolon fehlerhaft.
  Begründung: ML-DSA-44 signiert sie nicht, und wir haben nichts hineinzuschreiben.
- CP-3, strikt:
  - höchstens 64 KiB je Note, höchstens 24 Signaturzeilen, nur kanonisches Base64, gültiges UTF-8 ohne
    Steuerzeichen außer `\n`;
  - die Origin-Zeile ist **bytegleich** mit dem berechneten Origin (CP-1); die Größe ist dezimal ohne führende
    Nullen, die Wurzel genau 32 Byte; nach dem Parsen neu kodiert sind sie bytegleich;
  - zwei Zeilen mit gleichem Namen **und** gleicher Key-ID sind `ErrMalformed` (tlog-checkpoint: „MUST NOT“);
  - Zeitstempel von Gegenzeichnungen liegen unter 2^63.

  24 Zeilen reichen für 1 bis 2 Log-Zeilen und 8 Zeugen mit je 2 Schlüsseln, also 18 Zeilen; C2SP verlangt
  mindestens 16. Ein Rechenbeispiel für 64 KiB: Eine ML-DSA-44-Zeile hat 4 + 8 + 2420 Byte, in Base64 rund 3,3 KB,
  9 davon und die Ed25519-Zeilen machen rund 31 KB.

### 3.2 Log-Schlüssel und Log-Signatur (Abkehr von 20 §2.3)

- LK-1: Der Server hat einen Ed25519-Log-Schlüssel (Typ 0x01). Der Schlüsselname ist der Origin, der Key-ID nach
  signed-note berechnet. Das Geheimnis ist ein 32-Byte-Seed, bei Podman ein Secret, sonst eine Datei mit 0600. Er
  wird gesichert, aber **nicht zusammen** mit der Sperre aus LK-3 wiederhergestellt. Wer ihn verliert, braucht eine
  neue Generation (8.1).
- LK-2: Der Schlüssel signiert nur Checkpoint-Texte, ohne eigenes Präfix. C2SP sieht keins vor. Er wird deshalb für
  nichts anderes benutzt. Ein Präfix-Konflikt mit unseren Signaturen ist ausgeschlossen, weil `Sign` immer mit
  `LABEL("sig")` beginnt (spec/01-primitives.md:165) und die Schlüssel getrennt sind.
- LK-3, **ein** Signierer: Nur der Push-Worker (WP-1) signiert, und von ihm läuft je Instanz genau einer
  (Advisory-Lock in der Datenbank). Er signiert nur, wenn er einen Checkpoint an Zeugen schickt oder dem eigenen
  Zeugen anbietet, also höchstens alle 15 Minuten. `GetTreeHead` signiert nichts (3.5). Ein Checkpoint wird damit
  erst öffentlich, wenn er die Sperre passiert hat. Ein naiver Server würde dagegen nach einem Restore auf jede
  öffentliche Anfrage hin inkonsistent signieren und sich vor den Zeugen selbst belasten (Review H-2).
- LK-3a, Konsistenzsperre: Eine Zustandsdatei `{origin, size, root}` des zuletzt signierten Checkpoints, auf einem
  eigenen Volume, das kein Backup der Datenbank und kein Backup des Seeds enthält. Sie gilt für alle Prozesse, weil
  nur der eine Signierer sie benutzt (unter Dateisperre). Vor jeder neuen Größe wird sie mit fsync geschrieben. Der
  Signierer signiert nur, wenn `lock.size ≤` Größe der Datenbank und die Wurzel der Datenbank bei `lock.size` gleich
  `lock.root` ist. Sonst verweigert er und meldet einen Alarm.
- LK-3b, externer Anker: Beim Start und immer, wenn die Sperrdatei fehlt, holt der Signierer die Monitor-Checkpoints
  der konfigurierten Zeugen (`GET …/checkpoint`, wo angeboten). Ist einer größer als der Baum der Datenbank oder
  nicht dessen Präfix, signiert er nicht. Er schickt nie einen signierten Checkpoint „zur Probe“. Fehlt die Sperre
  und bietet kein Zeuge den Endpunkt an, signiert er erst nach einer Bestätigung durch den Betreiber
  (`symbolon-admin tlog resume`, nach Vergleich mit `symbolon transparency status` eines Geräts). Das ist dasselbe
  Vertrauen beim ersten Kontakt wie WI-5.
- LK-3c, Grenze: Ein Restore auf Host-, VM- oder Volume-Ebene, der auch die Sperre zurücksetzt, wird nur über den
  Anker erkannt. Ohne Monitor-Endpunkt erkennt ihn niemand. Deshalb in docs/betrieb.md: Nach jedem
  Snapshot-Restore beginnt eine neue Generation.
- LK-4: Für die Sicherheit der **Clients** bringt die Log-Signatur nichts. Der Server ist der Gegner, und Clients
  prüfen weiter alles selbst (TL-3…TL-10). Sie bringt zweierlei: Zugang zu C2SP-Zeugen, und Beweise gegenüber
  Dritten (20 §1 nennt das heute als Nicht-Ziel). Clients **pinnen den Log-Schlüssel nicht** (Review N-2): Er ist an
  Origin und Generation gekoppelt, und die pinnt der Client schon (CL-1). Den vkey liefert `GetTreeHead` zur
  Information mit; die Notes mit Log-Zeile behält der Client für Beweise (CL-5).
- LK-5: Eine ML-DSA-44-Log-Signatur (0x06, Name = Origin) ist erlaubt und kann später als zweite Zeile
  dazukommen. Das Witness-Netz verlangt heute 0x01. Zur PQ-Frage siehe 4.2.

### 3.3 Gegenzeichnungen

- CS-1, Zeugen-Eintrag: Clients und Server kennen einen Zeugen als **Gegenzeichner** `{name, keys}`. `keys` ist eine
  Menge von vkeys `name+hex(keyID)+base64(typ ‖ pk)` mit Typ 0x04 (32 Byte) oder 0x06 (1312 Byte). Er ersetzt die
  kid. Ein Gegenzeichner zählt für einen Checkpoint, wenn **jeder** seiner konfigurierten Schlüssel eine gültige
  Zeile über genau diesen Checkpoint geliefert hat (UND, wie SG-4). Fehlt eine Zeile, zählt er nicht. Ein Angreifer,
  der die ML-DSA-Zeile wegnimmt, gewinnt also nichts.
- CS-2, Zeit: Der Zeitstempel des Gegenzeichners ist das **Minimum** über seine Zeilen. Zeilen desselben
  Gegenzeichners dürfen um höchstens 300 s auseinanderliegen, sonst zählt er nicht. Eine Gegenzeichnung mit Zeit
  mehr als 600 s in der Zukunft (nach der Uhr des Prüfers) zählt für die bezeugte Größe (TL-5, TL-8c), aber
  **nie** als frisch (TL-9, TL-10) und nie als „neuer“ als eine andere. Zeit 0 ist nie frisch: Eine
  ML-DSA-44-Subtree-Gegenzeichnung über [0, n) hat Zeit 0 und ist bytegleich zu einer Checkpoint-Gegenzeichnung
  mit Zeit 0. Dieselbe Regel setzt E10 für das heutige Format schon um (siehe 8.4).
- CS-3, Prüfung: Ed25519 nach RFC 8032 mit den Prüfungen von SG-2 (kanonisches S und R) und der Schlüsselprüfung
  von BV-2. ML-DSA-44 nach FIPS 204 mit leerem Kontext über `CosignedSubtree`. Der leere Kontext steht nicht wörtlich
  in tlog-cosignature, die Referenz `transparency-dev/formats` ruft `mldsa.Verify(…, nil)`; er wird mit
  Testvektoren aus formats und torchwood festgenagelt (P6). Beides liegt in `core/crypto` (CM-4), über
  `crypto/ed25519` und `crypto/mldsa` der Standardbibliothek (`mldsa.MLDSA44()`, Go 1.27).
- CS-4, ungültige Zeile eines bekannten Schlüssels: Die **Log-Zeile** führt dazu, dass die ganze Note als
  `ErrMalformed` verworfen wird, wie C2SP es vorsieht. Eine **Zeugenzeile** zählt nicht und wird als Warnung
  festgehalten. Das weicht bewusst vom „SHOULD reject“ ab: Der Server reicht die Zeilen durch und könnte sonst mit
  einer einzigen kaputten Zeile alle Gegenzeichnungen eines Kopfs entwerten. Zurückhalten kann er sie ohnehin
  (TL-9).
- CS-5, Semantik: Die C2SP-Aussage „konsistent mit allem, was ich gesehen habe, und zur Zeit t der größte Baum“
  deckt WI-2 und WI-3 ab. Unser eigener Zeuge macht keine zusätzlichen Aussagen.
- Labels: `tlog-cosign` wird in 01 §13 zu den stillgelegten Labels verschoben („never reuse“). Domänentrennung
  übernehmen `cosignature/v1` und `subtree/v1\n\0`, dazu getrennte Schlüssel.

### 3.4 Witness-Protokoll

- WP-1, Push: Der eine Push-Worker (LK-3) schickt den aktuellen Checkpoint per `add-checkpoint` an jeden Zeugen,
  für den der Betreiber eine URL eingetragen hat. Konfiguration in `SYMBOLON_WITNESSES`, je Zeuge
  `vkey[,vkey] [add-checkpoint-URL]`, höchstens 8.
  - Takt: frühestens 15 Minuten nach dem letzten Aufruf an denselben Zeugen, plus eine Zufallsverzögerung bis
    2 Minuten; ohne Wachstum alle 4 h zur Auffrischung (`old = size`, dieselbe Wurzel). Das sind höchstens 96
    Aufrufe pro Tag (`qpd`), eine kleine Last erleichtert die Aufnahme (Review N-12). Der Takt ist einstellbar (E11).
  - Folge für das Schlüssel-Gate: Wer nur öffentliche Zeugen verlangt, wartet bis zu etwa 17 Minuten, statt bis zu
    5 Minuten wie heute. Der eigene Pull-Zeuge (WP-3) bleibt beim 5-Minuten-Poll.
  - Gesendet wird nie in einem Request-Pfad, mit Timeouts, neutralem User-Agent und ohne Header, die die Instanz
    kennzeichnen. Antworten werden streng gelesen, höchstens 16 KiB, und durchlaufen **denselben Prüfpfad wie
    `AddCosignature`** (TL-14: erlaubter vkey, Signatur, Origin, Wurzel bei dieser Größe), bevor sie gespeichert
    werden.
- WP-2, `old`: Der Server merkt sich je Zeuge die zuletzt gegengezeichnete Größe. Bei 409 übernimmt er die Größe
  aus der Antwort (sie enthält nur die Größe, keine Wurzel), wenn sie ≤ der eigenen Größe ist, und schickt den
  Beweis von dort, aus dem Baum-Cache (server/internal/api/transparency.go:48-102). Hat der Zeuge bei dieser Größe
  eine andere Wurzel, antwortet er mit 422.
  - Eine 409 mit der eigenen aktuellen Größe ist kein Alarm: Ein Dritter hat unseren öffentlichen Checkpoint selbst
    eingereicht, was jeder darf.
  - Ist die Größe des Zeugen größer als der eigene Baum, oder kommt 422, dann hat der Zeuge einen anderen Baum
    gesehen. Das ist ein **Alarm** im Serverlog (Restore oder gestohlener Log-Schlüssel, 8.5, 8.1).
- WP-3, Pull für den eigenen Zeugen: `symbolon-witness` behält den Poll-Modus. Kein lauschender Socket, das ist
  gut für Freunde hinter NAT. Er holt den neuesten log-signierten Checkpoint (3.5) und prüft die Log-Signatur gegen
  den vkey, den er bei `init` bekommen hat. Dann holt er den Konsistenzbeweis, schreibt den Zustand zuerst (WI-2),
  signiert C2SP-konform mit beiden Schlüsseln und lädt die Zeilen per `AddCosignature` hoch.
  - Seed und Zustand gekoppelt (Review M-3): Der Zustand trägt die Key-IDs des Zeugen und einen monotonen Zähler.
    Fehlt der Zustand bei vorhandenem Seed, oder passt er nicht dazu, verweigert der Zeuge. Weiter geht es nur mit
    `init` und einem **neuen** Seed. Ein aus einem Backup zurückgesetzter Zeuge würde sonst Fortsetzungen ab einem
    alten Stand gegenzeichnen.
  - Fremde Zeugen-Software (litewitness, transparency-dev/witness) läuft per Push (E6).
- WP-4: Die Konsistenzbeweise von `add-checkpoint` sind unsere RFC-9162-Beweise. Die Grenze von 63 Zeilen liegt weit
  über dem Bedarf: Ein Beweis hat logarithmische Länge, bei 2^20 Blättern um 20 Hashes.

### 3.5 Server-API und Speicher

- `GetTreeHead` (TL-12, api/symbolon/v1/transparency.proto:14-46) liefert:
  - die **aktuelle** Größe und Wurzel, **unsigniert** wie heute. Clients brauchen keine Log-Signatur (LK-4), und
    sie erfahren so auch ihr gerade angehängtes eigenes Blatt (TL-4a);
  - `cosigned`: je Gegenzeichner den neuesten gespeicherten Datensatz, also die Note mit Log-Zeile und den Zeilen
    dieses Gegenzeichners über genau diesen Checkpoint;
  - den neuesten log-signierten Checkpoint (für den eigenen Pull-Zeugen) und den Log-vkey zur Information.

  Die Struktur von TL-5a bleibt: Gegenzeichnungen gelten für kleinere Größen und werden per Konsistenzbeweis mit
  der Sicht verbunden.
- `AddCosignature` nimmt `{size, root, lines}` eines Gegenzeichners und prüft wie TL-14: erlaubte vkeys, gültige
  Signaturen, Origin, Wurzel bei dieser Größe, neuer als der gespeicherte Stand.
- Speicherung **je Gegenzeichner atomar** (Review M-4): ein Datensatz `(Name, Größe, Wurzel, Zeit, signierter
  Checkpoint, alle Zeilen)`, der nur als Ganzes ersetzt wird. Sonst könnten nach Teilfehlern die Ed25519-Zeile für
  Größe N und die ML-DSA-Zeile für M ≠ N liegen, und CS-1 wäre nie erfüllt. Blätter, Frontier und Trigger
  (Migration 00022) bleiben, wie sie sind.

### 3.6 Clients

- CL-1, Origin und Generation:
  - Der Client berechnet den Origin aus seiner Server-URL und der Generation `n` in seinem Zustand (07 §2 `tlog`).
    Ein Checkpoint mit anderem Origin zählt nicht (CP-3). Es gibt **kein TOFU** des Origins.
  - `n` ist monoton. `n + 1` übernimmt der Client nur nach einer Bestätigung des Nutzers, die nicht vom Server kommt
    (`symbolon transparency generation <n+1>` nach der Ankündigung des Betreibers auf einem zweiten Weg), oder aus
    der Übergabe eines eigenen Geräts, das sie schon bestätigt hat (TL-6a).
  - **Kontinuität** über Generationen (Review H-1): Beim Wechsel verwirft der Client die Sicht nicht ganz. Er
    behält die Tag-Sequenzen als Untergrenze. Jede Position, die beide Bäume für einen überwachten Tag haben, muss
    denselben `entry_hash` tragen; sonst ist es ein Alarm. Nach einem echten Restore mit verlorenen Einträgen ist
    das ein ehrlicher Fork, den der Nutzer wie in 03 FR-5 und 20 TL-7a auflöst.
  - Ein Server kann so nicht einem Teil der Nutzer eine neue Generation unterschieben und den anderen die alte
    lassen, ohne dass es am Abgleich der Positionen oder an der fehlenden Bestätigung auffällt. Was bleibt: Nutzer,
    die eine gefälschte Ankündigung bestätigen und deren Positionen der Server in beiden Bäumen gleich hält (20 §6).
- CL-2, Zeugen: `witnesses: [{name, keys: [vkey]}]` ersetzt `[kid]` (spec/07-client-state.md:75, :683).
  `WitnessSeen` hält Name, Größe, Wurzel, Zeit (das Minimum aus CS-2) und Sichtzeit. Schwelle, bezeugte Größe,
  TL-5a, TL-8c, TL-9 und TL-10 bleiben **unverändert**, nur das Zählen geht über CS-1.
- CL-3: Der Server darf Zeugen **vorschlagen**, zum Beispiel aus der Konfiguration des Betreibers. Übernommen
  werden sie nur nach Bestätigung durch den Nutzer. Der Server kann k nie senken. Eine Übergabe kann k nur über
  den Absender setzen, wie heute TL-6a.
- CL-4: Gossip (TL-6, XC-5) bleibt `{size, root}`, ergänzt um die Generation `n`.
- CL-5, Beweis: `symbolon transparency evidence` exportiert zwei log-signierte Checkpoints **und** den
  Konsistenzbeweis aus der eigenen Sicht, der zeigt, dass sie nicht zueinander passen. Zwei Checkpoints
  verschiedener Größe sind für Dritte nicht von sich aus inkonsistent. Blätter legt der Export nicht offen.

### 3.7 Was eigen bleibt, was C2SP wird

| Teil | Künftig | Begründung |
|---|---|---|
| Baum, Hashing, Konsistenz- und Inklusionsbeweise | eigen, schon kompatibel (RFC 6962 = RFC 9162 §2.1) | – |
| Blatt `tlog-leaf`, Tag, `GetTreeLeaves` | eigen | C2SP definiert keine Blätter; Datenschutz TL-13 |
| Kopf | **tlog-checkpoint** | Zeugen verstehen nur das |
| Serversignatur | **neu**, signed-note 0x01 | Pflicht für tlog-witness |
| Gegenzeichnung | **tlog-cosignature** 0x04 und 0x06 | Interoperabilität, PQ über 0x06 |
| Weg zu den Zeugen | **tlog-witness** (Push) und eigener Pull | öffentliche Zeugen nur per Push |
| Zeugenzustand | eigen (`{origin, size, root}`) | entspricht C2SP |
| Sicht, Alarme, Schlüssel-Gate, Gossip, Übergabe | eigen | Symbolon-Logik |
| tlog-tiles | nein (3.8) | – |

### 3.8 tlog-tiles und Monitor-Abruf

- **Tiles: nein.** Datenkacheln würden die Blätter, also Tags mit Sequenzen und Eintrags-Hashes, öffentlich machen.
  Heute sehen sie nur Konten der Instanz (TL-13, TP4). Hash-Kacheln verraten zwar nur Hashes, aber unsere Zeugen
  und Clients brauchen sie nicht: Beweise liefert `GetConsistencyProof`. Spiegel nach tlog-mirror wären der
  einzige Abnehmer, und für eine Instanz mit einem Nutzer lohnt sich das nicht.
- **Monitor-Abruf** (`GET …/checkpoint` beim Zeugen): Ein Client könnte am Server vorbei sehen, was der Zeuge
  zuletzt gegengezeichnet hat. Das erkennt Zurückhalten, nicht nur als Veraltung. Und ein Split fällt auch auf,
  wenn der Server die Zeilen nicht weiterreicht. Kosten: Der Zeuge sieht die IP des Clients und den Origin, und die
  Zeugen bieten den Endpunkt nur mit „SHOULD“. Das wäre eine eigene Option, standardmäßig aus (E9). Sie deckt
  einen Teil von OI-201 ab.

## 4. Post-Quanten

### 4.1 Stand bei C2SP

- signed-note und tlog-checkpoint kennen ML-DSA-44 als Gegenzeichnung (0x06). tlog-cosignature empfiehlt es für
  neue Zeugen („SHOULD“), tlog-witness ebenfalls („Witnesses SHOULD use ML-DSA-44“). Eine ML-DSA-Log-Signatur ist
  über 0x06 mit Name = Origin möglich. Ein eigener Typ für ML-DSA-65 oder hybride Signaturen existiert nicht.
  Er ginge nur über 0xff mit eigener Kennung, und fremde Zeugen würden ihn nicht erzeugen.
- In der Praxis verlangt das Witness-Netz heute 0x01 für Logs und 0x04 für Zeugen. Mindestens ein Staging-Zeuge
  (TrustFabric) hat zusätzlich einen ML-DSA-44-Schlüssel.

### 4.2 Bewertung

- **Log-Signatur:** PQ ist hier fast egal (LK-4). Wer unter W-Q Ed25519 des Logs fälscht, kann fremde Zeugen auf
  eine erfundene Fortsetzung des Baums setzen. Die Folge ist dieselbe wie bei einem gestohlenen Log-Schlüssel
  (8.1): Die Zeugen sperren das echte Log aus, die Clients warten auf Zeugen oder sehen einen Split-Alarm. Ein
  unbemerkter Split entsteht nicht. Ed25519 genügt also, 0x06 kann später dazukommen (LK-5).
- **Eigener Zeuge:** Heute ist er hybrid mit ML-DSA-65 und Ed25519. Künftig hat er 0x04 und 0x06 mit UND (CS-1),
  also Ed25519 und **ML-DSA-44**. Das ist eine Stufe schwächer als im Kern (NIST-Kategorie 2 statt 3), aber
  PQ-sicher und interoperabel. ML-DSA-44 wird nur hierfür in die Allow-List von 01 §1 aufgenommen. Die
  Alternative, ein eigener 0xff-Typ mit unserer hybriden Signatur, bliebe auf Kategorie 3, aber nur unser eigener
  Zeuge spräche ihn (E4).
- **Öffentliche Zeugen nur mit Ed25519:** Das ist ein **Rückschritt** gegenüber heute. Ein künftiger
  Quantenangreifer, der mit dem Server zusammenarbeitet, kann damit zum Zeitpunkt des Angriffs k
  Ed25519-Gegenzeichnungen für einen getrennten Baum fälschen und einen Split verbergen. Er braucht dafür
  zusätzlich gültig signierte Fork-Einträge. Die sind hybrid (ML-DSA-65), also braucht er eine entfernte Autorität
  (F1, 06 `TestRule_TL_SplitView`); ein Ed25519-Bruch allein genügt nicht. Das ist kein „jetzt
  ernten, später fälschen“: Gegenzeichnungen zählen nur in dem Moment, in dem sie geprüft werden (Schlüssel-Gate
  TL-8c, frische Zeichnungen für TL-10). Was vor W-Q an Schlüsselmaterial floss, bleibt gültig, denn die
  Log-Einträge selbst bleiben hybrid. **Für jetzt ist das akzeptabel.** Das Transparenz-Log ist eine
  Erkennungsschicht über hybrid signierten Logs, und ohne öffentliche Zeugen ist k heute meist 0, also gar kein
  Schutz. Bedingungen dafür:
  1. Der Status zeigt je Zeuge „PQ“ oder „nur klassisch“.
  2. Die Politik bekommt `pq_min`: die Zahl der Gegenzeichner, die PQ-fähig sein müssen. Standard: **1, sobald
     mindestens ein PQ-fähiger Gegenzeichner konfiguriert ist** (der eigene hybride Zeuge zählt), sonst 0 (Review
     N-6). Eine Regel „Pflicht ab W-Q“ allein griffe womöglich zu spät, denn W-Q wird nicht angekündigt.
  3. 28 W-Q bekommt die Zeile „Transparenz: nur Zeugen mit 0x06 zählen“.
  4. Beweise nach CL-5 verlieren ab W-Q ihren Wert, weil Ed25519-Log-Signaturen dann fälschbar sind. Wer sie
     auch danach braucht, setzt LK-5 (0x06 für das Log) um.
- **W-MD** (ML-DSA gebrochen, Ed25519 hält): Der hybride eigene Zeuge hält über Ed25519. Fällt nur ML-DSA-44 und
  nicht ML-DSA-65, gilt dasselbe. **W-S**: Die Transparenz fällt, wie alles andere auch.

## 5. Datenschutz und Self-Hosting

### 5.1 Was heute schon öffentlich ist und was dazukäme

Heute schon öffentlich: `GetTreeHead` und `GetConsistencyProof` brauchen keine Sitzung (TL-12,
server/internal/api/transparency.go:104-125). Wer den Hostnamen kennt, sieht also schon heute Größe und Wachstum des
Baums (Review M-1). Der Hostname selbst steht in Zertifikats-Transparenz-Logs.

| Was | Wer sieht es mit öffentlichen Zeugen | Bewertung |
|---|---|---|
| Origin, Log-vkey, `qpd`, Kontakt | jeder: öffentliche Log-Liste | Bei hostbasiertem Origin heißt das öffentlich: „Unter diesem Namen läuft ein Passwortmanager“. Für Kenner des Hosts ist das nichts Neues, für Leser der Liste schon. Ein Hinweis für gezielte Angriffe (E3) |
| Aufnahme-Mail (Absender, Name, Signatur) | jeder: Das Archiv der Mailingliste ist öffentlich | neutrale Absenderadresse und neutraler Kontakt |
| Baumgröße über die Zeit | heute jeder, der den Host kennt (TL-12); neu: **dauerhafte Aufzeichnung** durch Dritte (Metriken, z. B. Geomys; Monitor-Endpunkt) und Verknüpfung mit dem Listeneintrag | Anzahl der Konto-Log-Einträge (Geräte, Rotationen, Wiederherstellungen), **nicht** die Einträge der Tresore |
| Zeitpunkt des Wachstums | Zeugenbetreiber über den Zeitpunkt der Pushes | durch Takt (15 min) und Zufallsverzögerung (WP-1) vergröbert |
| Quell-IP des Servers, DNS-Anfragen seines Resolvers | Zeugenbetreiber, ihre DNS-Anbieter | bei einem Heimanschluss: Anschluss und Region. Die SNI nennt den Zeugen, nicht uns |
| IP des Clients | Zeugenbetreiber, nur beim Monitor-Abruf (E9) | standardmäßig aus |

Konto-IDs, Tags und Einträge sehen Zeugen weiterhin nicht (TP4, WI-4).

### 5.2 Optionen je Deployment

- (a) **keine Zeugen**, der Standard: wie heute k = 0. Der Log-Schlüssel existiert trotzdem, das kostet nichts.
- (b) **private Zeugen**: `symbolon-witness` bei Freunden (Pull) oder eine fremde Implementierung im eigenen Netz
  (Push). Nichts wird zusätzlich öffentlich.
- (c) **öffentliche Zeugen**: Opt-in. Bedingungen: Aufnahme in eine Liste des Witness-Netzes durch den Betreiber,
  Eintrag in `SYMBOLON_WITNESSES`, Ankündigung an die Nutzer.
- (b) und (c) lassen sich mischen, die Politik zählt über alle (k von n).

**Origin und Datenschutz.** Entwurf 1 empfahl einen zufälligen Origin unter `symbolon.space/tlog/`. Das ist
verworfen (Review K-1, M-1, M-2):

- Er wäre ein Split-Vektor, sobald der Client ihn vom Server übernimmt (CP-1).
- Er verbirgt den Hostnamen nur vor Lesern der Liste, nicht vor Kennern des Hosts: Der Origin steht in jedem
  öffentlich ausgelieferten Checkpoint, und der Größenverlauf aus `GetTreeHead` verknüpft ihn ohnehin mit den
  Metriken der Zeugen.
- Ihn kann jeder vor dem Betreiber im Witness-Netz eintragen lassen (Squatting, 8.6). Die Maintainer können die
  Zugehörigkeit zu einer Instanz nicht prüfen.

Ein aus der URL **abgeleiteter** Pseudonym-Origin (`symbolon.space/tlog/` ‖ Hash aus Label, Server-URL und `n`)
behebt den Split-Vektor, weil jeder Client ihn nachrechnen kann. Er verbirgt den Host aber nur vor jemandem, der
ihn nicht rät; Kandidaten liefern die CT-Logs. Gegen Squatting hilft er nicht, im Gegenteil: Jeder, der die URL
kennt, kann ihn ausrechnen. Ein hostbasierter Origin ist für die Maintainer über Domainkontrolle prüfbar, etwa
über eine Datei unter `/.well-known/` mit dem vkey. Die Abwägung ist eine Owner-Frage (E3).

## 6. Bibliotheken („Dependencies are a trade-off“, docs/engineering.md:73-89)

| Kandidat | Pflege, Größe | Module | Bewertung |
|---|---|---|---|
| `golang.org/x/mod/sumdb/note` | Go-Team, Grundlage von sum.golang.org, etwa 680 Zeilen, importiert nur die Standardbibliothek | `golang.org/x/mod` (sein go.mod verlangt `x/tools`, im Binary nicht gelinkt, aber im Modulgraph) | Gut gepflegt. Aber: akzeptiert nicht-kanonisches Base64 (`StdEncoding` ohne `Strict`), begrenzt nur auf 100 Signaturen und nicht die Größe, und `NewVerifier`/`NewSigner` rechnen selbst Ed25519, was CM-4 verletzt, wenn man sie aufruft. Brauchbar nur mit eigenen `Verifier`-Typen und strenger Vorprüfung |
| `github.com/transparency-dev/formats` (`log`, `note`) | transparency-dev, gepflegt (zuletzt Dependabot-Bumps im Dezember 2026), letztes Tag v0.1.1 vom 2026-06-02; `transparency-dev/witness` nutzt schon eine ungetaggte Pseudoversion; Checkpoint-Parser, Cosignatur-Verifier für 0x04 und 0x06 | `filippo.io/mldsa`, `x/crypto`, `x/mod` | Fertige ML-DSA-44-Verifier. Bringt aber eine zweite ML-DSA-Implementierung ins Binary, obwohl `crypto/mldsa` in Go 1.27 existiert, und behandelt 0x01-vkeys als 0x04 (dokumentiert, aber ein Fallstrick) |
| `transparency-dev/witness` (Client) | aktiv | GCP, Spanner, gRPC, OpenTelemetry, SQLite … | **Nein.** Der add-checkpoint-Client ist eine HTTP-Anfrage mit Textkörper |
| `filippo.io/torchwood` (litewitness, tlog-Client) | aktiv, Geomys | tessera, sqlite, prometheus, sigsum-go … | **Nein** fürs Binary; brauchbar als Referenz in einem Test unter `tools/` |

Abwägung nach den fünf Fragen: (1) signed-note und Checkpoint sind klein. Etwa 200 Zeilen Parser und 150 Zeilen
Verifier, mit Testvektoren aus den Specs. (2) Fehlerrisiko: Die Signaturprüfung liegt in jedem Fall bei uns, nach
CM-4 in `core/crypto`. Die Bibliothek würde nur zerlegen. (3) Ein Fehler beim Zerlegen kann die falsche Zeile dem
falschen Schlüssel zuordnen, das wäre schwer. Deshalb muss der Parser strikt sein und gegen eine Referenz getestet
werden. (4) Die Formate sind stabil, die Pflege ist gering. (5) `x/mod` ist sehr gut gepflegt, erzwingt aber
unsere strikte Teilmenge nicht.

Zusätzlich verwirft `x/mod`s `Open` die ganze Note, sobald ein bekannter Verifier scheitert. Das widerspricht CS-4;
Alternative (b) bräuchte mehrere `Open`-Läufe je Schlüssel.

**Empfehlung (E7):** eigener strikter Parser und eigene Verifier in `core/tlog` (über `core/crypto`), ein
**strikter Teilbereich** im Sinne der Regel. Dazu ein Differenztest in einem eigenen Modul `tools/notediff` gegen
`x/mod/sumdb/note` und `transparency-dev/formats`, wie `tools/cbordiff`, sodass keine der beiden ins Binary
kommt. Bekannte, gewollte Abweichungen führt der Test als erwartete Unterschiede: `x/mod` akzeptiert
nicht-kanonisches Base64 und verwirft doppelte Zeilen still, wir lehnen beides ab (CP-3). ML-DSA-44 kommt aus `crypto/mldsa` der Standardbibliothek, keine neue Abhängigkeit. Alternative (b):
`x/mod/sumdb/note` gepinnt nur in `core/tlog` (depguard), mit eigener Vorprüfung auf kanonisches Base64 und
Größe, und forbidigo gegen `note.NewVerifier`, `NewSigner` und `GenerateKey`.

## 7. Migration

- Vor 1.0 werden Formate in place geändert (CM-5, spec/28-crypto-migration.md:27-29). Produktiv nutzt Symbolon nur
  der Eigentümer. Es gibt **keine Übergangsphase**: Kopf, Gegenzeichnung, Zeugenzustand, Client-Zustand und
  Übergabe bekommen das neue Format, Altes wird nicht gelesen.
- **Server:** Der Baum bleibt. Neu sind Log-Seed, Konsistenzsperre (LK-3) und Origin. Die alten Gegenzeichnungen
  werden verworfen, weil die Tabelle neu angelegt wird. `SYMBOLON_WITNESSES` wechselt von kids zu vkeys und URLs.
  Weil der Origin sich ändert (von `https://vault.example.org` zu `vault.example.org/symbolon-tlog/1`), muss jeder
  Client einmal `transparency accept` bestätigen. Alternativ werden
  Sicht und Zustand beim Update verworfen und neu gescannt, der Origin wird aus der URL berechnet (CP-1). Empfehlung: ein
  einmaliges Zurücksetzen, angekündigt, weil nur der Eigentümer betroffen ist.
- **Zeugen:** neuer Schlüssel. Ein zufälliger 32-Byte-Seed, aus dem HKDF beide Teilschlüssel mit eigenen Labels
  ableitet (Ed25519-Seed und ML-DSA-44 ξ), passend zu 02. Dazu ein neuer, an den Seed gekoppelter Zustand (WP-3) und
  `init --log-vkey`. Die bisherige kid verfällt.
- **Clients:** Zustand `tlog` und Übergabe nach 3.6. Das betrifft CLI, `internal/vaultapp` (Desktop) und
  `mobile/alerts.go`, also OI-203. Der Desktop-Teil davon ist entschieden, Android ist offen. Die Schwelle k bleibt.
- **Krypto-Generationen (spec/28):** Eine Zeile im Inventar (spec/28-crypto-migration.md:39) verliert
  „witness co-signatures“. Neu kommen hinzu: „C2SP-Checkpoint-Signaturen: Ed25519-Log (0x01), Ed25519-Cosignatur
  (0x04), ML-DSA-44-Cosignatur (0x06)“. Hybrid-Partner: je Gegenzeichner per UND, wenn beide Schlüssel
  konfiguriert sind, sonst keiner. Generation: der vkey-Typ in der Konfiguration, beim Baum der Origin. Ein
  Algorithmuswechsel bei Zeugen läuft also wie heute über „configured anew“ (SG-5), nicht über `g`. W-Q, W-MD und
  W-B werden ergänzt (4.2, 8). Nach 1.0 bräuchte der Umstieg eine Übergangsphase mit beiden Kopfformaten für ältere
  Clients und Zeugen, aber keine Kontogeneration, weil keine Kontodaten das Kopfformat enthalten. Auch deshalb
  lieber vor 1.0.
- **M14** (spec/formal/m14-transparency.pv): Am Kern ändert sich nichts, die Zeugensignaturen bleiben
  unfälschbare Signaturen. Der Log-Schlüssel gehört dem Angreifer, also dem Server. Das Modell ergänzt nur, dass
  der Zeuge die Log-Signatur prüft. Das hat für die Clients keine Wirkung.

## 8. Worst Cases und Recovery

### 8.1 Log-Schlüssel kompromittiert, gestohlen oder verloren

- **Wirkung:** Der Dieb kann fremden Zeugen eine erfundene Fortsetzung des Baums mit gültigem Beweis vorlegen.
  Frontier und Beweise kann jeder aus `GetConsistencyProof` rekonstruieren. Die Zeugen setzen ihren Stand darauf.
  Der echte Server bekommt danach 409 oder 422 (WP-2, Alarm im Serverlog) und keine Gegenzeichnungen mehr. Seine
  Clients sehen Veraltung (TL-9) und „waiting for witnesses“ (TL-8c); einen Split-Alarm (TL-5a) erst, wenn sie die
  gefälschten Gegenzeichnungen zu sehen bekommen (über den Server, oder mit E9 direkt beim Zeugen). Ein
  **unbemerkter** Split entsteht nicht, weil die Clients die Blätter selbst prüfen und der Dieb ihnen nichts
  ausliefert. Der Schaden liegt in der Verfügbarkeit, und die Instanz verliert ihre Zeugen.
- **Recovery:** neuer Log-Schlüssel und **neue Generation** `n + 1`, denn Zeugen ändern einen konfigurierten Log nie.
  Dazu eine neue Aufnahme ins Witness-Netz, von Hand. Die Clients bestätigen `n + 1` auf einem zweiten Weg und
  prüfen die Kontinuität (CL-1). Den Beweis liefern die beiden widersprüchlichen Checkpoints mit Konsistenzbeweis
  (CL-5).
- **Verlust ohne Diebstahl:** Auch das bedeutet eine neue Generation. Deshalb muss der Seed mitgesichert werden.

### 8.2 Ein Zeuge lügt, kolludiert oder wurde zurückgesetzt

- Unverändert gegenüber heute: Bis zu k − 1 kolludierende Zeugen schaden nicht, k kolludierende sind die
  dokumentierte Grenze (M14 L1). Neu: Ein lügender Zeuge, der zwei inkonsistente Checkpoints gegenzeichnet, ist mit
  beiden Notes beweisbar.
- **Monokultur** (Review M-3): Die Staging-Zeugen laufen auf wenigen Implementierungen (litewitness bzw. Sunlight,
  transparency-dev/witness bzw. OmniGCP), Geomys betreibt seinen Zeugen im selben Prozess wie seine Logs. Ein
  Fehler in einer Implementierung, etwa die Rollback-Race, die tlog-witness selbst beschreibt, trifft mehrere
  „unabhängige“ Betreiber zugleich. Für k ≥ 2 deshalb verschiedene Betreiber **und** verschiedene Implementierungen
  wählen. Das gehört in docs/betrieb.md. Im Client-Status lässt es sich nicht zuverlässig zeigen, weil die
  Implementierung nur auf den About-Seiten steht; hier weiche ich vom Vorschlag des Reviews ab.
- **Zurückgesetzter Zeuge:** Ein Zeuge, dessen Zustand aus einem Backup zurückkommt, zeichnet Fortsetzungen ab dem
  alten Stand. In diesem Fenster wirkt er wie ein kolludierender Zeuge. Für `symbolon-witness` verhindert das die
  Kopplung von Seed und Zustand (WP-3). Für fremde Zeugen bleibt es eine Annahme über deren Betrieb, gedeckt durch
  k ≥ 2.

### 8.3 Ein Zeuge verschwindet, oder das Witness-Netz ist nicht erreichbar

- TL-9 warnt nach 24 h. TL-8c blockiert mit „waiting for witnesses“, sobald weniger als k Zeugen frisch genug
  zeichnen. Das ist Absicht (fail closed). Eine Wiederherstellung per Historie (TL-10) wird verweigert, solange
  keine k frischen Zeichnungen vorliegen.
- **Gegenmittel:** n > k konfigurieren (zum Beispiel 2 von 3, eigener Zeuge plus zwei öffentliche). Der Nutzer kann
  k senken. Das ist eine bewusste Entscheidung mit Warnung, gespeichert im Client-Zustand. Der Server kann k nicht
  senken (CL-3).
- Staging-Zeugen versprechen keine Verfügbarkeit, und „nie entfernen“ ist eine Regel, keine Garantie (§2). Bevor
  die Instanz des Eigentümers auf öffentliche Zeugen setzt, sollte der eigene Zeuge Teil von n bleiben.
- **Fremd verbrauchtes `qpd`** (Review N-12): Signierte Checkpoints sind öffentlich. Jeder kann sie mit Beweisen aus
  `GetConsistencyProof` an Zeugen schicken und so unser Budget verbrauchen. Zeugen dürfen ein Log bei Missbrauch
  drosseln oder sperren. Das ist ein allgemeines Thema des Ökosystems. Für uns heißt es: kleines `qpd`, und eine
  Sperre durch Zeugen wird im Serverlog sichtbar (WP-2).

### 8.4 Abweichende Uhren und Zeitstempel

- Der Zeitstempel einer Gegenzeichnung kommt von der Uhr des Zeugen. Clients vergleichen ihn mit ihrer eigenen Uhr
  (TL-9, TL-10).
- **Befund im heutigen Code**, im Review präzisiert (N-1): `recent` (core/sync/transparency.go:897-902) prüft
  zuerst `stale(w.Seen, now)`. Bei einem bestehenden Halter gilt eine vordatierte Gegenzeichnung also höchstens
  24 h nach ihrer Annahme als frisch. Danach verdrängt sie gleich große, ehrliche Gegenzeichnungen (`newerCosig`,
  :639-644), und TL-9 meldet fälschlich „veraltet“. Der Kernfall ist **TL-10 auf einem frischen Gerät**: Dort ist
  `Seen = now`, und eine alte, vordatierte Gegenzeichnung verschiebt die Frische um die Uhrabweichung. Ausnutzbar
  ist das nur mit einem ehrlichen Zeugen mit falscher Uhr, denn die Zeit ist mitsigniert, und ein bösartiger Zeuge
  kann ohnehin „frisch“ signieren. Im Server wird `int64(c.Time)` (server/internal/api/transparency.go:204) für
  Zeiten ≥ 2^63 negativ und scheitert an `witness_time >= 0` als Datenbankfehler statt als Ablehnung.
- **Behebung:** E10 setzt ein anderer Agent im heutigen Code um. Regel: mehr als 600 s in der Zukunft zählt für die
  bezeugte Größe, aber nie als frisch und nie als neuer; der Server lehnt solche Zeiten und Zeiten ≥ 2^63 ab; schon
  gespeicherte Zukunftswerte werden behandelt. CS-2 übernimmt dieselbe Regel.
- Eine falsche Uhr am Client führt zu falschen Veraltungs-Warnungen oder zu einem verweigerten TL-10. Das ist
  unverändert, der Status zeigt die Zeit des Zeugen und die eigene.

### 8.5 Rollback und Restore

- Ein Server, der einen kleineren Baum zeigt, löst den Rollback-Alarm von TL-3 aus, unverändert. Zeugen
  antworten mit 409 und zeichnen nicht.
- **Restore aus älterem Backup (28 W-B, RU-7):** Heute richten Zeugen danach einen neuen Zustand ein
  (docs/betrieb.md:705-708). Öffentliche Zeugen können das nicht, weil sie einen Origin nie zurücksetzen. Die
  Konsistenzsperre und der Anker (LK-3a, LK-3b) verhindern, dass der Server inkonsistent signiert. Es folgt
  zwingend eine **neue Generation**, bei öffentlichen Zeugen eine neue Aufnahme, und auf allen Clients die
  Bestätigung von `n + 1` mit Kontinuitätsprüfung (CL-1). Für Instanzen mit öffentlichen Zeugen ist
  Point-in-Time-Recovery der Datenbank deshalb dringend zu empfehlen. Das stärkt OI-300.
- **Split über Generationen** (Review H-1): Der Betreiber ist der Gegner. Er könnte einem Teil der Nutzer einen
  „Restore“ ankündigen, und beide Bäume liefen bezeugt weiter, denn Zeugen vergleichen nie über Origins hinweg.
  Teilweise geht das schon heute (`accept` verwirft die Sicht, neue kids nach einem Restore). Gegenmittel in CL-1:
  die Bestätigung kommt nicht vom Server, und die Positionen beider Bäume werden abgeglichen. Das Restrisiko kommt
  als Grenze in 20 §6 und 00.
- **Snapshot-Restore** von Host, VM oder Volume setzt auch die Sperre zurück. Erkannt wird er nur über den Anker
  (LK-3c), deshalb ist danach immer eine neue Generation fällig.

### 8.6 Weitere Fälle

- **Server schickt Zeugen einen anderen Baum als den Clients:** Das ist genau der Fall, den die Zeugen abfangen.
  Clients mit k ≥ 1 bekommen „unwitnessed“ oder einen Split, wie in TL-8c und 06 `TestRule_TL_SplitView`.
- **Zweiter Origin für einen Teil der Clients** (Review K-1): Ein Client nimmt nur den Origin an, den er aus seiner
  Server-URL und seiner Generation berechnet (CP-1, CL-1). Ein Schattenbaum unter anderem Namen zählt nicht.
  Neue Harness-Zeile in 06.
- **Squatting** (Review M-2): Jemand lässt unseren Origin mit eigenem Schlüssel vor uns ins Witness-Netz eintragen.
  Da Zeugen den ersten Eintrag nie ändern, ist die Instanz dort dauerhaft ausgesperrt (TL-8c blockiert, wenn k
  öffentliche Zeugen verlangt). Gegenmittel: hostbasierter Origin mit Nachweis der Domainkontrolle
  (`/.well-known/`-Datei mit dem vkey), Aufnahme beantragen, bevor der Origin mit öffentlichen Zeugen beworben wird,
  bei einer Kollision `n + 1`.
- **Server hält Gegenzeichnungen zurück:** Warnung nach TL-9, mit E9 zusätzlich über den Monitor-Abruf erkennbar,
  mit bis zu einer Stunde Verzögerung.
- **Schlüssel-ID kollidiert (4 Byte):** Kein Risiko, Clients kennen den vollen Schlüssel (signed-note). Eine
  Kollision führt höchstens dazu, dass die Zeile nicht zählt (CS-4).

## 9. Aufwand und Nutzen

| Paket | Inhalt | Grob |
|---|---|---|
| P1 Kern | `core/crypto`: Ed25519-Note-Signaturen, ML-DSA-44 mit leerem Kontext, Key-IDs, vkey-Prüfung. `core/tlog`: strikter Note- und Checkpoint-Parser, Verifier 0x01, 0x04, 0x06, UND-Zählung, Zeugenentscheidung auf Checkpoints. Strenge Pakete: MC/DC 100 %, mutonce ≥ 95 %, Fuzz-Ziele | M |
| P2 Server | Log-Seed, ein Signierer mit Advisory-Lock, Konsistenzsperre und externer Anker (LK-3), Proto und Migration der Gegenzeichnungen (atomar je Gegenzeichner), Push-Worker add-checkpoint, `symbolon-admin tlog resume`, Konfiguration, e2e mit Push- und Pull-Zeugen | M–L |
| P3 Zeuge | `symbolon-witness` mit C2SP-Ausgabe, Log-vkey, zwei Schlüssel, Seed und Zustand gekoppelt | S |
| P4 Clients | `core/sync`-Politik (Gegenzeichner, `pq_min`, CS-2), berechneter Origin, Generation und Kontinuitätsprüfung (CL-1), Zustand und Übergabe, CLI (`generation`, `witnesses <vkey>`, `evidence`), Desktop und Android (OI-203) | M–L |
| P5 Spec und Doku | 20 (neu §2.2, §2.3, §4, §7), 01 §1 und §13, 07, 28, 06 (Harness-Tests), M14, docs/betrieb.md 6b, bedrohungsmodell | M |
| P6 Differenztest | `tools/notediff` gegen x/mod und formats, Testvektoren aus den C2SP-Specs | S |
| P7 Aufnahme | Owner-Aktion: Nachweis der Domainkontrolle, Mail von neutraler Adresse an das Witness-Netz, Liste `staging`, Kontakt-Alias | S (Wartezeit) |
| P8 optional | Monitor-Abruf (E9) | S |

**Nutzen, ehrlich:**

- P1–P6 ohne P7 bringen vor allem Interoperabilität: Freunde können litewitness statt `symbolon-witness`
  betreiben. Dazu kommen beweisbares Fehlverhalten und kleinere Antworten. Die Wartezeit am Schlüssel-Gate wird mit
  öffentlichen Zeugen eher länger (WP-1).
  Die Sicherheit gegen Split-View ändert sich ohne mehr Zeugen nicht.
- Erst P7 schließt die praktische Lücke aus 1.6, also k ≥ 1 ohne eigene Freunde, und auch nur dort, wo Clients die
  Zeugen verlangen. Dagegen stehen: Staging ohne SLA, Ed25519-only (4.2), öffentliche Größe (5.1), eine Aufnahme
  von Hand, die dauerhaft gilt.
- Für eine Instanz mit nur dem Eigentümer als Nutzer ist der Split-View-Gewinn klein. Einen Split zwischen
  verschiedenen Nutzern gibt es dort kaum. Er wächst mit geteilten Tresoren und weiteren Nutzern. Das Formatrisiko
  ist **vor** 1.0 am billigsten (CM-5).

## 10. Kritisches Gegenlesen (Selbstprüfung von Entwurf 1)

| # | Befund | Behandlung |
|---|---|---|
| 1 | Erste Fassung: „nur den neuesten gegengezeichneten Checkpoint ausliefern“. Das bricht TL-4a, weil das eigene, gerade angehängte Blatt fehlt | 3.5: aktueller Kopf plus gegengezeichnete Checkpoints je Größe, TL-5a bleibt; in Entwurf 2 ist der aktuelle Kopf unsigniert (Review H-2) |
| 2 | Erste Fassung: Origin = `SYMBOLON_ORIGIN`. Der enthält `https://` (erlaubt, aber nicht empfohlen) und den Hostnamen, und er würde sich mit einem Restore nicht ändern | CP-1, E3, 8.5 |
| 3 | „Witness-Netz löst Restore wie heute“: falsch, Zeugen setzen nie zurück | 8.5, LK-3, Stärkung von OI-300 |
| 4 | „ML-DSA-44 = unser ML-DSA“: falsch. Kern ist ML-DSA-65 mit Kontext `symbolon/v1`, C2SP ist ML-DSA-44 mit leerem Kontext und eigenem Label | 4.2, CS-3, 01 §1 Allow-List (Abschnitt 12) |
| 5 | Ed25519-cosignature/v1 signiert den Namen des Gegenzeichners nicht | CS-1 zählt über `(name, Schlüssel)`, verschiedene Namen brauchen verschiedene Schlüssel (C2SP-Pflicht) |
| 6 | C2SP „SHOULD reject note“ bei ungültiger Zeile widerspricht TL-5 („ignored“) | CS-4: Log-Zeile verwerfen, Zeugenzeile zählt nicht, mit Begründung |
| 7 | x/mod-Note als „passt“ gewertet: nicht-kanonisches Base64, CM-4 bei `NewVerifier` | Abschnitt 6, E7 |
| 8 | Zukunftszeitstempel im heutigen Code nicht begrenzt | 8.4, CS-2, E10 |
| 9 | LK-4: Die Log-Signatur bringt den Clients keine Sicherheit. Daher prüfen, ob 20 §2.3 noch zur Begründung passt | 20 §2.3 wird umformuliert: Der Schlüssel dient Zeugenzugang und Beweis, nicht dem Vertrauen der Clients |
| 10 | Kein Widerspruch zu TP4: Zeugen sehen weiter nur Köpfe und Beweise. Neu ist nur, wer die Größe sieht | 5.1 |
| 11 | WP-2 nahm an, die 409-Antwort enthalte eine Wurzel; sie enthält nur die Größe | WP-2: Beweis von der Größe des Zeugen senden, eine abweichende Wurzel meldet der Zeuge mit 422 |
| 12 | 8.1 und 4.2 behaupteten einen Split-Alarm bei den Clients nach Diebstahl des Log-Schlüssels; der Dieb liefert den Clients aber nichts aus | 8.1: Serveralarm, bei Clients Veraltung und „waiting for witnesses“, Split-Alarm erst mit den gefälschten Zeilen |
| 13 | WP-1 widersprach sich (60 s nach Wachstum gegen höchstens alle 5 Minuten) und versprach kürzere Wartezeit als heute | WP-1 präzisiert; in Entwurf 2 nach Review N-12 nochmals geändert (15 min, eher länger) |
| 14 | LK-3 ließ offen, wo die Sperre liegt; in der Datenbank wäre sie nach einem Restore wirkungslos | LK-3: Datei neben dem Seed, je API-Prozess |

## 11. Review 2026-12-21

Ein unabhängiges Review von Entwurf 1 (Commit b94c1b7) hat alle Datei:Zeile-Verweise, die C2SP-Fakten, den Stand
des Witness-Netzes und die Bibliotheken bestätigt und 21 Befunde gemeldet. Jeder Befund wurde gegen Code und
Quellen nachgeprüft. Wo die Behandlung vom Vorschlag abweicht, steht die Begründung in der Tabelle.

| # | Schwere | Befund | Nachgeprüft | Behandlung |
|---|---|---|---|---|
| K-1 | kritisch | Zufälliger Origin mit TOFU: Der Server gibt einem Teil der Clients einen zweiten, bezeugten Baum; Zeugen sichern nur je Origin | ja (tlog-cosignature „for each (cosigner, log) tuple“; `Engine.origin()` core/sync/transparency.go:668-674) | CP-1: Origin aus der Server-URL berechnet, kein TOFU; CL-1; 5.2; 8.6; E3 neu; 20 §1 und 06 (Abschnitt 13) |
| H-1 | hoch | Wechsel des Origins nach Restore oder Schlüsselverlust als Split über Generationen | ja (heute teilweise schon über `accept`, docs/betrieb.md:705-708) | CL-1: Generation monoton, Bestätigung auf zweitem Weg, Kontinuität der Positionen; 8.5; Restrisiko in 20 §6 und 00 |
| H-2 | hoch | Sperre je Prozess, neben dem Seed, lazy und öffentlich signiert; Cache nach Restore neu | ja (server/internal/api/transparency.go:57-73) | LK-3: ein Signierer, signiert nur beim Push, `GetTreeHead` unsigniert (3.5); LK-3a eigene Sperre, Prüfung über die Wurzel der DB bei `lock.size`; LK-3b externer Anker; LK-3c Grenze. **Abweichung:** statt einer gemeinsamen Sperrdatei für mehrere signierende Prozesse gibt es nur einen Signierer; das löst auch M-4 |
| M-1 | mittel | Datenschutz: `GetTreeHead` ist heute schon öffentlich; Pseudonymität wertlos gegen Kenner des Hosts; Mailarchiv öffentlich; Quell-IP, DNS, Zeitkorrelation | ja (TL-12, server/internal/api/transparency.go:104-125) | 5.1 neu; neutraler Absender, User-Agent, Takt und Zufallsverzögerung (WP-1) |
| M-2 | mittel | Squatting eines Origins im Witness-Netz | ja (participate.md: Zeugen ändern Einträge nie) | 8.6; hostbasierter Origin mit Nachweis der Domainkontrolle; E3, E8 |
| M-3 | mittel | Monokultur der Zeugen; zurückgesetzter Zeugenzustand | ja (WI-6 regelt nur Seed-Verlust) | 8.2; WP-3 Seed und Zustand gekoppelt. **Abweichung:** die Implementierung zeigt nicht der Client-Status, sondern docs/betrieb.md, weil sie nur auf About-Seiten steht |
| M-4 | mittel | Push-Worker je Prozess; Speicherung je Key-ID bricht die UND-Zählung; Prüfung der Push-Antworten fehlt | ja | LK-3, WP-1 (ein Worker), 3.5 (atomar je Gegenzeichner), WP-1 (Prüfpfad von `AddCosignature`) |
| N-1 | niedrig | Wirkung des Zukunftszeitstempels ungenau, Fix unvollständig, Server-Cast `int64` | ja (core/sync/transparency.go:897-902, :630-631; Migration 00022:43) | 8.4 präzisiert; CS-2 und E10 vereinheitlicht; Umsetzung durch einen anderen Agenten |
| N-2 | niedrig | Log-Schlüssel nicht pinnen; Beweis braucht Konsistenzbeweis | ja | LK-4, CL-5 |
| N-3 | niedrig | tlog-witness-Zusammenfassung unvollständig (400, 422 bei `old 0`, Monitor bis 1 h, atomar, 409 durch Dritte) | ja | §2, WP-2, 8.6 |
| N-4 | niedrig | CP-3 nicht strikt genug | ja | CP-3; erwartete Abweichungen im Differenztest (6) |
| N-5 | niedrig | `tlog-cosign` stilllegen statt streichen | ja (spec/01-primitives.md:464) | 3.3, Abschnitt 13 |
| N-6 | niedrig | `pq_min` ab W-Q kommt zu spät; F1 als Voraussetzung; Beweise unter W-Q | ja | 4.2, E5 |
| N-7 | Hinweis | ML-DSA-44-Kontext nicht wörtlich spezifiziert | ja (formats ruft `Verify(…, nil)`) | CS-3, Testvektoren in P6 |
| N-8 | Hinweis | Subtree-Gegenzeichnung mit Zeit 0 | ja | CS-2: Zeit 0 nie frisch |
| N-9 | Hinweis | `x/mod` `Open` verwirft die ganze Note | ja | 6, stützt E7 (a) |
| N-10 | Hinweis | formats: nur Dependabot-Commits, 0x01→0x04 dokumentiert | ja | 6 |
| N-11 | Hinweis | rgdd nur im Testing; „nie entfernen“ ist keine Garantie | ja (witness-tables.md) | §2, 8.3 |
| N-12 | Hinweis | `qpd` durch Dritte verbrauchbar; 288 zu hoch | ja | WP-1 (15 min, 96 pro Tag), 8.3, E11 |
| N-13 | Hinweis | Log darf sich auch mit 0x04 ausweisen | ja | §2 |
| N-14 | Hinweis | Zeugen-Seed: HKDF statt Teilung | ja | 7 |

Zu den Entscheidungen: Das Review stimmt E1, E4, E6, E7 und E9 zu, verlangt für E2 die Sperre aus H-2 und kein
Pinnen, lehnt E3 (b) in der Form von Entwurf 1 ab, schlägt für E5 `pq_min = 1` automatisch vor, für E8 die
Reihenfolge „erst K-1, H-1, H-2“ und für E10 die Ergänzungen aus N-1. Alles ist in Abschnitt 12 übernommen.

## 12. Entscheidungen des Eigentümers

**Entschieden am 2026-12-21, alle wie empfohlen:** E1 (a) vor 1.0, öffentliche Zeugen später als Opt-in; E2 ja; E3 (a) hostbasierter Origin `<host>/symbolon-tlog/<n>`; E4 (a); E5 ja mit automatischem `pq_min = 1`; E6 (a); E7 (a); E8 ja, erst nach P1–P4 einschließlich CP-1, CL-1 und LK-3; E9 später, als Option, standardmäßig aus; E10 umgesetzt als 20 TL-15 (OI-306); E11 (a) 15 Minuten, einstellbar. Als Nächstes folgen die Spec-Änderungen aus Abschnitt 13, dann P1–P6. Die Optionen bleiben unten zur Nachvollziehbarkeit stehen.

- **E1 (ob und wann):** (a) Formate, Log-Schlüssel und eigener Zeuge nach C2SP (P1–P6) **vor 1.0**,
  öffentliche Zeugen als Opt-in später; (b) alles inklusive Aufnahme ins Witness-Netz jetzt; (c) beim heutigen
  Format bleiben. **Empfehlung: (a).** Vor 1.0 ist es ein Formatwechsel ohne Generation. Ehrlich bleibt: Für die
  Instanz des Eigentümers ist der Sicherheitsgewinn klein, solange k = 0; sofort wirksam ist nur E10.
- **E2 (Serversignatur):** 20 §2.3 aufheben, Ed25519-Log-Schlüssel mit einem Signierer, Konsistenzsperre und
  externem Anker (LK-1…LK-5); Clients pinnen ihn nicht. **Empfehlung: ja.** Ohne ihn kein C2SP-Zeuge.
- **E3 (Origin, neu nach Review K-1):** Fest steht in jedem Fall: Der Client berechnet den Origin aus seiner
  Server-URL und der Generation, ohne TOFU. Offen ist die Form:
  - (a) **hostbasiert** `<host>/symbolon-tlog/<n>`: prüfbar für Clients und Maintainer (Domainkontrolle), schützt
    gegen Squatting; der Hostname steht mit „Passwortmanager“ in einer öffentlichen Liste.
  - (b) **abgeleitet** `symbolon.space/tlog/<Hash aus Label, Server-URL, n>`: ebenfalls prüfbar für Clients;
    verbirgt den Host vor Lesern der Liste, aber nicht vor jemandem, der ihn rät (CT-Logs) oder `GetTreeHead`
    abfragt; jeder mit der URL kann ihn ausrechnen und squatten, die Maintainer können die Zugehörigkeit nicht
    prüfen.

  **Empfehlung: (a).** Der Datenschutzgewinn von (b) ist klein, weil Größe und Wachstum über TL-12 ohnehin für
  Kenner des Hosts öffentlich sind, und Squatting würde die Instanz dauerhaft aussperren. Wem der Eintrag in einer
  öffentlichen Liste zu viel ist, nimmt nur private Zeugen (5.2 b).
- **E4 (Hybrid beim eigenen Zeugen):** (a) 0x04 + 0x06 per UND (ML-DSA-44), gespeichert atomar je Gegenzeichner;
  (b) eigener 0xff-Typ mit Ed25519 + ML-DSA-65; (c) nur 0x04. **Empfehlung: (a)**, interoperabel und PQ. ML-DSA-44
  nur für Zeugen-Gegenzeichnungen in 01 §1.
- **E5 (PQ-Politik):** Ed25519-only-Zeugen zulassen, mit Status „nur klassisch“ und `pq_min`. **Empfehlung: ja,
  mit `pq_min = 1` automatisch, sobald ein PQ-fähiger Gegenzeichner konfiguriert ist** (der eigene hybride Zeuge
  zählt), sonst 0. Ab W-Q Pflicht (28).
- **E6 (Zukunft von `symbolon-witness`):** (a) behalten im Pull-Modus mit C2SP-Ausgabe, Seed und Zustand gekoppelt;
  der Server spricht zusätzlich Push für fremde Zeugen; (b) abschaffen zugunsten von litewitness oder
  transparency-dev/witness; (c) zusätzlich ein eigener Push-Server. **Empfehlung: (a).**
- **E7 (Bibliothek):** (a) eigener strikter Parser und eigene Verifier plus `tools/notediff` mit dokumentierten
  Abweichungen; (b) `x/mod/sumdb/note` gepinnt in `core/tlog` mit Vorprüfung. **Empfehlung: (a).**
- **E8 (Witness-Netz für die eigene Instanz):** Aufnahme in `staging` beantragen. Owner-Aktion, öffentlich,
  dauerhaft, von Mensch zu Mensch, von neutraler Adresse, mit Nachweis der Domainkontrolle. **Empfehlung: ja, aber
  erst nach P1–P4 einschließlich CP-1, CL-1 und LK-3**, und mit E3 (a) den Datenschutz noch einmal bewusst abwägen.
  Der eigene Zeuge bleibt in n (zum Beispiel 2 von 3).
- **E9 (Monitor-Abruf direkt beim Zeugen):** **Empfehlung: später, als Option, standardmäßig aus.** Der Zeuge sähe
  sonst die IP des Clients, und der Endpunkt hinkt bis zu einer Stunde nach. Serverseitig wird er schon als Anker
  genutzt (LK-3b). Zusammen mit OI-201 entscheiden.
- **E10 (Zukunftszeitstempel, unabhängig von C2SP):** Mehr als 600 s in der Zukunft zählt für die bezeugte Größe,
  aber nie als frisch und nie als neuer; der Server lehnt solche Zeiten und Zeiten ≥ 2^63 ab; gespeicherte
  Zukunftswerte werden behandelt. **Empfehlung: ja, sofort** (wird von einem anderen Agenten im Code umgesetzt).
- **E11 (Push-Takt, neu):** (a) frühestens alle 15 Minuten je Zeuge (`qpd` ≤ 96, Schlüssel-Gate mit öffentlichen
  Zeugen bis etwa 17 Minuten); (b) alle 5 Minuten wie der heutige Poll (`qpd` ≤ 288, schwerer aufzunehmen, mehr
  Zeitkorrelation). **Empfehlung: (a)**, einstellbar; der eigene Pull-Zeuge bleibt bei 5 Minuten.

## 13. Änderungen an der Spezifikation (Vorschlag, erst nach den Entscheidungen)

- spec/20:
  - §1: Nicht-Ziel „proofs of misbehaviour“ streichen; neu: Zeugen sichern Konsistenz nur innerhalb eines Origins.
  - §2.2: Checkpoint, Origin aus der Server-URL und Generation, Log-Signatur, Gegenzeichner, CP-1…CP-3,
    CS-1…CS-5.
  - §2.3: neu, Log-Schlüssel LK-1…LK-5 mit einem Signierer, Sperre und Anker.
  - §3: TL-12 (unsignierter aktueller Kopf, Datensätze je Gegenzeichner) und TL-14 anpassen, Push WP-1 und WP-2.
  - §4: WI-1 (HKDF-Seed, Kopplung an den Zustand, Log-vkey), WI-2 (C2SP-Ausgabe), WP-3.
  - §5: TL-5 Zählung, CL-1…CL-5, `pq_min`, Generation und Kontinuität.
  - §6: Restrisiko „bestätigte gefälschte Generation“ als Grenze.
  - §7: Grenzen. §8: Tests.
- spec/00: Restrisiko des Generationswechsels bei den Grenzen von TP1.
- spec/01: §1 ML-DSA-44 und Ed25519 (C2SP) nur fürs Transparenz-Log; §13 `tlog-cosign` zu den stillgelegten
  Labels, neue Labels für die HKDF-Ableitung des Zeugen-Seeds; ein Satz wie SS-4 zur klassischen Log-Signatur.
- spec/07: §2 `tlog` (Generation, Gegenzeichner), §5 Übergabe (Generation), §7 Gossip (Generation).
- spec/28: Inventar; W-Q, W-MD und W-B wie in 4.2 und 8.5.
- spec/06: neue Zeilen für eine abgeschnittene ML-DSA-Zeile, eine Zukunftszeit, einen zweiten Origin für einen
  Client (beide bezeugt → zählt nicht), eine neue Generation ohne Bestätigung, eine neue Generation mit
  abweichender Position (Alarm), einen gestohlenen Log-Schlüssel, einen zurückgesetzten Zeugen, doppelte Zeilen
  und eine Erweiterungszeile.
- M14: Der Zeuge prüft die Log-Signatur; Origin als Teil der Zeugen-Zustände.
- docs/betrieb.md 6b: Log-Seed sichern, Sperre auf eigenem Volume, `tlog resume`, Push-Zeugen, verschiedene
  Betreiber und Implementierungen, Aufnahme ins Witness-Netz mit Domainnachweis, Restore und Snapshot-Restore =
  neue Generation.
- docs/entscheidungen.md: Abwägung der Bibliotheken (E7).

## Quellen

- C2SP: https://c2sp.org/signed-note, https://c2sp.org/tlog-checkpoint, https://c2sp.org/tlog-cosignature,
  https://c2sp.org/tlog-witness, https://c2sp.org/tlog-tiles (Editor-Stand in github.com/C2SP/C2SP, 2026-12-21)
- Witness-Netz: https://witness-network.org, https://github.com/transparency-dev/witness-network
  (`log-list-format.md`, `site/content/participate.md`, `log-lists.md`, `witness-tables.md`)
- Zeugen: https://transparency.dev/witnesses/, https://geomys.org/witness/navigli
- Bibliotheken: https://github.com/golang/mod (`sumdb/note`), https://github.com/transparency-dev/formats,
  https://github.com/transparency-dev/witness, https://github.com/FiloSottile/torchwood,
  https://github.com/transparency-dev/distributor
