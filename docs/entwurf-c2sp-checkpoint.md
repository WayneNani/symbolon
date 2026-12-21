# Entwurf: C2SP-Checkpoints und -Gegenzeichnungen für das Transparenz-Log

Stand: Entwurf 1 vom 2026-12-21, **nicht normativ**. Es gilt `spec/`. Betrifft spec/20 (Transparenz-Log) und
berührt 01 §1, §6 und §13, 07 §2, §5 und §7, 28 §2 und §3 sowie OI-200, OI-201, OI-203 und OI-300. Der offene
Punkt dazu ist OI-303. Abschnitt 10 hält die Befunde der eigenen Prüfung fest, Abschnitt 11 die Entscheidungen
des Eigentümers (E1…E10), Abschnitt 12 die Änderungen an der Spezifikation. Ein unabhängiges Review steht noch aus.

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
  aus 00. Er macht aber Split-Views gegenüber Dritten beweisbar. Seine Lebensdauer ist die des Origins.
- **Gegenzeichnungen werden C2SP.** Fremde Zeugen nutzen `cosignature/v1` mit Ed25519 (Typ 0x04), einige auch
  ML-DSA-44 (Typ 0x06). Für neue Zeugen empfiehlt C2SP inzwischen ML-DSA-44 („SHOULD“). Unser eigener Zeuge
  bekommt beide Schlüssel, und der Client zählt ihn nur, wenn **beide** Zeilen gültig sind (UND, wie 01 SG-4).
- **Öffentliche Zeugen gibt es, aber nur im Staging.** Das Witness-Netz (Maintainer: Al Cutter, Filippo Valsorda,
  Rasmus Dahlberg) führt nur Test- und Staging-Listen, eine Produktionsliste fehlt noch. Ein Log wird von Hand per
  E-Mail aufgenommen. Die Listen sind öffentlich und nennen Origin, Schlüssel und Kontakt. Ein einmal
  eingetragenes Log entfernen die Zeugen nie wieder.
- **Nutzen, ehrlich.** Gegen Split-View hilft das nur, wenn Clients Zeugen verlangen (k ≥ 1). Der eigentliche
  Gewinn: Man braucht keinen Freund mehr, der `symbolon-witness` betreibt. Dazu kommen Interoperabilität (fremde
  Zeugen-Software, Werkzeuge), meist kürzere Wartezeit am Schlüssel-Gate (Push statt 5-Minuten-Poll), ein kleinerer
  `GetTreeHead` und beweisbares Fehlverhalten. Die Kosten: ein Serverschlüssel, ausgehendes HTTP, ein
  Post-Quanten-Rückschritt bei Ed25519-only-Zeugen, öffentlich sichtbare Größe des Logs, und ein Restore aus einem
  älteren Backup kostet den Origin.
- **Empfehlung.** Formate und Serverschlüssel jetzt, vor 1.0, umstellen. CM-5 erlaubt das noch ohne Generation.
  Der eigene Zeuge wird hybrid nach C2SP (E1, E2, E4). Öffentliche Zeugen werden pro Deployment freigeschaltet
  (Opt-in), mit pseudonymem Origin (E3, E8). Monitor-Abruf und Tiles kommen später oder gar nicht (E9).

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
  dessen Wurzel nicht die des leeren Baums ist. Optional ist der
  **Monitor-Abruf** `GET <prefix>/<hex(SHA-256(origin))>/checkpoint`. Er liefert den neuesten gegengezeichneten
  Checkpoint direkt vom Zeugen. Optional ist auch `sign-subtree` für Merkle Tree Certificates, das brauchen wir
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
  ändern** konfigurierte nie. Geomys veröffentlicht Prometheus-Metriken mit der beobachteten Größe je Log.
- **Distributor** (`transparency-dev/distributor`): nicht mehr gepflegt, die Archivierung ist für 2027
  angekündigt. Die Logs verteilen die Gegenzeichnungen jetzt selbst in ihren Checkpoints. Die öffentliche
  Instanz, die von der Armored-Witness-Flotte bezeugt wurde, erwähnt das README nur noch in der Vergangenheit.
- **Sigsum.** Sigsum-Logs und -Zeugen sprechen nach unserem Kenntnisstand tlog-witness (nicht im Detail geprüft).
  Mehrere Staging-Zeugen des Netzes kommen den Betreibernamen nach aus diesem Umfeld (Mullvad, rgdd). Für uns ist das nichts Zusätzliches, es sind dieselben Zeugen.

## 3. Soll: Abbildung

### 3.1 Checkpoint

```
symbolon.space/tlog/7x3k…q2                     # Origin (E3), fest für die Lebensdauer des Baums
20852                                           # Größe, ASCII-dezimal
CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=    # Wurzel, Base64 kanonisch, 32 Byte

— symbolon.space/tlog/7x3k…q2 <base64(keyID ‖ Ed25519-Signatur)>               # Log, Typ 0x01
— witness.example/w1 <base64(keyID ‖ t ‖ Ed25519)>                             # Zeuge, Typ 0x04
— witness.example/w1 <base64(keyID ‖ t ‖ ML-DSA-44)>                           # derselbe Zeuge, Typ 0x06
```

- CP-1, Origin: Er ersetzt `TreeHead.origin`. `v` entfällt, weil die Version im Origin und im C2SP-Format liegt.
  Der Origin ist nicht mehr die Server-URL mit Schema, sondern eine eigene, schemalose Kennung ohne Leerzeichen
  und ohne `+`, höchstens 255 Byte (E3). Ein **neuer Baum** heißt neuer Origin. Das passt zu 28 W-H („a new hash
  needs a new tree“, spec/28-crypto-migration.md:36, :211).
- CP-2, keine Erweiterungszeilen: Ein Checkpoint mit Erweiterungszeile ist für Symbolon fehlerhaft.
  Begründung: ML-DSA-44 signiert sie nicht, und wir haben nichts hineinzuschreiben.
- CP-3, strikt: höchstens 64 KiB je Note, höchstens 24 Signaturzeilen, nur kanonisches Base64. Die Größe ist
  dezimal ohne führende Nullen, die Wurzel genau 32 Byte. Origin, Größe und Wurzel werden nach dem Parsen wieder
  kodiert und müssen dann bytegleich sein. 24 Zeilen reichen für 1 bis 2 Log-Zeilen und 8 Zeugen mit je 2
  Schlüsseln, also 18 Zeilen; C2SP verlangt mindestens 16. Ein Rechenbeispiel für 64 KiB: Eine ML-DSA-44-Zeile
  hat 4 + 8 + 2420 Byte, in Base64 rund 3,3 KB, 9 davon und die Ed25519-Zeilen machen rund 31 KB.

### 3.2 Log-Schlüssel und Log-Signatur (Abkehr von 20 §2.3)

- LK-1: Der Server hat einen Ed25519-Log-Schlüssel (Typ 0x01). Der Schlüsselname ist der Origin, der Key-ID nach
  signed-note berechnet. Das Geheimnis ist ein 32-Byte-Seed, bei Podman ein Secret, sonst eine Datei mit 0600. Er
  muss **gesichert** werden: Wer ihn verliert, braucht einen neuen Origin (8.1).
- LK-2: Der Schlüssel signiert nur Checkpoint-Texte, ohne eigenes Präfix. C2SP sieht keins vor. Er wird deshalb für
  nichts anderes benutzt. Ein Präfix-Konflikt mit unseren Signaturen ist ausgeschlossen, weil `Sign` immer mit
  `LABEL("sig")` beginnt (spec/01-primitives.md:165) und die Schlüssel getrennt sind.
- LK-3, Konsistenzsperre: Neben dem Seed legt der Server eine Zustandsdatei `{origin, size, root}` an, die zuletzt
  signiert wurde, außerhalb der Datenbank (sonst würde ein Restore sie mit zurücksetzen), bei mehreren
  API-Prozessen eine je Prozess. Er schreibt sie vor jeder Signatur einer neuen Größe. Er signiert nur, wenn der Baum der Datenbank diesen Zustand
  fortsetzt, geprüft mit einem Konsistenzbeweis aus dem eigenen Cache. Sonst verweigert er und meldet einen Alarm.
  Grund: C2SP verbietet dem Log, zwei inkonsistente Checkpoints zu signieren. Nach einem Restore aus einem älteren
  Backup (28 W-B) würde ein naiver Server genau das tun.
- LK-4: Für die Sicherheit der **Clients** bringt die Log-Signatur nichts. Der Server ist der Gegner, und Clients
  prüfen weiter alles selbst (TL-3…TL-10). Sie bringt zweierlei: Zugang zu C2SP-Zeugen, und zwei signierte,
  inkonsistente Checkpoints sind ein **Beweis** gegenüber Dritten. Das ist neu, 20 §1 nennt es heute als
  Nicht-Ziel. Clients prüfen die Log-Signatur trotzdem gegen den gepinnten Schlüssel (3.6), damit sie solche Beweise
  sammeln können.
- LK-5: Eine ML-DSA-44-Log-Signatur (0x06, Name = Origin) ist erlaubt und kann später als zweite Zeile
  dazukommen. Das Witness-Netz verlangt heute 0x01. Zur PQ-Frage siehe 4.2.

### 3.3 Gegenzeichnungen

- CS-1, Zeugen-Eintrag: Clients und Server kennen einen Zeugen als **Gegenzeichner** `{name, keys}`. `keys` ist eine
  Menge von vkeys `name+hex(keyID)+base64(typ ‖ pk)` mit Typ 0x04 (32 Byte) oder 0x06 (1312 Byte). Er ersetzt die
  kid. Ein Gegenzeichner zählt für einen Checkpoint, wenn **jeder** seiner konfigurierten Schlüssel eine gültige
  Zeile über genau diesen Checkpoint geliefert hat (UND, wie SG-4). Fehlt eine Zeile, zählt er nicht. Ein Angreifer,
  der die ML-DSA-Zeile wegnimmt, gewinnt also nichts.
- CS-2, Zeit: Der Zeitstempel des Gegenzeichners ist das **Minimum** über seine Zeilen. Zeilen desselben
  Gegenzeichners dürfen um höchstens 300 s auseinanderliegen, sonst zählt er nicht. Zeitstempel mehr als 600 s in
  der Zukunft (nach der Uhr des Clients) werden ignoriert. Diese Grenze gibt es heute nicht (8.4).
- CS-3, Prüfung: Ed25519 nach RFC 8032 mit den Prüfungen von SG-2 (kanonisches S und R) und der Schlüsselprüfung
  von BV-2. ML-DSA-44 nach FIPS 204 mit leerem Kontext über `CosignedSubtree`. Beides liegt in `core/crypto`
  (CM-4), über `crypto/ed25519` und `crypto/mldsa` der Standardbibliothek (`mldsa.MLDSA44()`, Go 1.27).
- CS-4, ungültige Zeile eines bekannten Schlüssels: Die **Log-Zeile** führt dazu, dass die ganze Note als
  `ErrMalformed` verworfen wird, wie C2SP es vorsieht. Eine **Zeugenzeile** zählt nicht und wird als Warnung
  festgehalten. Das weicht bewusst vom „SHOULD reject“ ab: Der Server reicht die Zeilen durch und könnte sonst mit
  einer einzigen kaputten Zeile alle Gegenzeichnungen eines Kopfs entwerten. Zurückhalten kann er sie ohnehin
  (TL-9).
- CS-5, Semantik: Die C2SP-Aussage „konsistent mit allem, was ich gesehen habe, und zur Zeit t der größte Baum“
  deckt WI-2 und WI-3 ab. Unser eigener Zeuge macht keine zusätzlichen Aussagen.
- Labels: `tlog-cosign` entfällt (01 §13). Domänentrennung übernehmen `cosignature/v1` und `subtree/v1\n\0`, dazu
  getrennte Schlüssel.

### 3.4 Witness-Protokoll

- WP-1, Push: Der Server schickt den aktuellen Checkpoint per `add-checkpoint` an jeden Zeugen, für den der
  Betreiber eine URL eingetragen hat. Konfiguration in `SYMBOLON_WITNESSES`, je Zeuge
  `vkey[,vkey] [add-checkpoint-URL]`, höchstens 8. Wann: spätestens 60 s nachdem der Baum gewachsen ist, aber
  frühestens 5 Minuten nach dem letzten Aufruf an denselben Zeugen; ohne Wachstum alle 4 h zur Auffrischung, also
  `old = size` mit derselben Wurzel. Das ergibt höchstens 288 Aufrufe pro Tag (`qpd` im Witness-Netz); die Wartezeit
  am Schlüssel-Gate ist damit höchstens so lang wie heute mit dem 5-Minuten-Poll, meist kürzer. Gesendet wird in einem eigenen Worker, nie
  in einem Request-Pfad, mit Timeouts. Antworten werden streng gelesen, höchstens 16 KiB.
- WP-2, `old`: Der Server merkt sich je Zeuge die zuletzt gegengezeichnete Größe. Bei 409 übernimmt er die Größe
  aus der Antwort (sie enthält nur die Größe, keine Wurzel), wenn sie ≤ der eigenen Größe ist, und schickt den
  Beweis von dort, aus dem Baum-Cache (server/internal/api/transparency.go:48-102). Hat der Zeuge bei dieser Größe
  eine andere Wurzel, antwortet er mit 422. Ist seine Größe größer als der eigene Baum, oder kommt 422, dann hat
  der Zeuge einen anderen Baum gesehen. Das ist ein **Alarm** im Serverlog (Restore oder gestohlener
  Log-Schlüssel, 8.5, 8.1).
- WP-3, Pull für den eigenen Zeugen: `symbolon-witness` behält den Poll-Modus. Kein lauschender Socket, das ist
  gut für Freunde hinter NAT. Er holt den log-signierten Checkpoint per `GetTreeHead` und prüft die Log-Signatur
  gegen den vkey, den er bei `init` bekommen hat. Dann holt er den Konsistenzbeweis, schreibt den Zustand zuerst
  (WI-2), signiert C2SP-konform mit beiden Schlüsseln und lädt die Zeilen per `AddCosignature` hoch. Fremde
  Zeugen-Software (litewitness, transparency-dev/witness) läuft per Push (E6).
- WP-4: Die Konsistenzbeweise von `add-checkpoint` sind unsere RFC-9162-Beweise. Die Grenze von 63 Zeilen liegt weit
  über dem Bedarf: Ein Beweis hat logarithmische Länge, bei 2^20 Blättern um 20 Hashes.

### 3.5 Server-API und Speicher

- `GetTreeHead` (TL-12, api/symbolon/v1/transparency.proto:14-46) liefert:
  - `checkpoint`: den log-signierten Checkpoint der **aktuellen** Größe. Er wird bei Bedarf signiert und je Größe
    gecacht, Ed25519 ist deterministisch.
  - `cosigned`: je Größe mit Gegenzeichnungen eine Note mit Log-Zeile und Zeugenzeilen.

  Die Struktur von TL-5a bleibt: Gegenzeichnungen können für kleinere Größen gelten und werden per Konsistenzbeweis
  mit der Sicht verbunden. Würde nur der zuletzt gegengezeichnete Checkpoint ausgeliefert, sähe ein Client sein
  gerade angehängtes eigenes Blatt nicht. TL-4a würde dann fälschlich `unlogged` melden.
- `AddCosignature` nimmt `{size, root, lines}` und prüft wie TL-14: erlaubte vkeys, gültige Signatur, Origin,
  Wurzel bei dieser Größe, neuer als der gespeicherte Stand.
- Die Tabelle der Gegenzeichnungen speichert `(Name, Key-ID, Größe, Wurzel, Zeitstempel, Zeile)` statt
  `(kid, …, CBOR-Cosig)`. Blätter, Frontier und Trigger (Migration 00022) bleiben, wie sie sind.

### 3.6 Clients

- CL-1, Pinnen: Der Client-Zustand (07 §2 `tlog`) bekommt `origin` und `log_key`, den vkey des Logs. Beide werden
  beim ersten Scan per TOFU übernommen oder aus der Übergabe (TL-6a), oder per `symbolon transparency setup`
  angegeben. Ein anderer Origin oder Schlüssel ist ein **Split**-Alarm, kein stiller Wechsel. Ein neuer Origin
  braucht `symbolon transparency accept` nach einer Ankündigung des Betreibers, wie heute RU-7.
- CL-2, Zeugen: `witnesses: [{name, keys: [vkey]}]` ersetzt `[kid]` (spec/07-client-state.md:75, :683).
  `WitnessSeen` hält Name, Größe, Wurzel, Zeit (das Minimum aus CS-2) und Sichtzeit. Schwelle, bezeugte Größe,
  TL-5a, TL-8c, TL-9 und TL-10 bleiben **unverändert**, nur das Zählen geht über CS-1.
- CL-3: Der Server darf Zeugen **vorschlagen**, zum Beispiel aus der Konfiguration des Betreibers. Übernommen
  werden sie nur nach Bestätigung durch den Nutzer. Der Server kann k nie senken. Eine Übergabe kann k nur über
  den Absender setzen, wie heute TL-6a.
- CL-4: Gossip (TL-6, XC-5) bleibt `{size, root}`.
- CL-5, Beweis: Zwei log-signierte Checkpoints, die nicht zueinander passen, sammelt der Client mit
  `symbolon transparency evidence`. Das ist ein Export, keine neue Prüfung.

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
  Ed25519-Gegenzeichnungen für einen getrennten Baum fälschen und einen Split verbergen. Das ist kein „jetzt
  ernten, später fälschen“: Gegenzeichnungen zählen nur in dem Moment, in dem sie geprüft werden (Schlüssel-Gate
  TL-8c, frische Zeichnungen für TL-10). Was vor W-Q an Schlüsselmaterial floss, bleibt gültig, denn die
  Log-Einträge selbst bleiben hybrid. **Für jetzt ist das akzeptabel.** Das Transparenz-Log ist eine
  Erkennungsschicht über hybrid signierten Logs, und ohne öffentliche Zeugen ist k heute meist 0, also gar kein
  Schutz. Bedingungen dafür:
  1. Der Status zeigt je Zeuge „PQ“ oder „nur klassisch“.
  2. Die Politik bekommt `pq_min`: die Zahl der Gegenzeichner, die PQ-fähig sein müssen. Standard 0, gefordert ab W-Q.
  3. 28 W-Q bekommt die Zeile „Transparenz: nur Zeugen mit 0x06 zählen“.
  4. Wenn öffentliche ML-DSA-44-Zeugen in Produktion gehen, wird für die Instanz des Eigentümers `pq_min = 1`
     gesetzt (E5).
- **W-MD** (ML-DSA gebrochen, Ed25519 hält): Der hybride eigene Zeuge hält über Ed25519. Fällt nur ML-DSA-44 und
  nicht ML-DSA-65, gilt dasselbe. **W-S**: Die Transparenz fällt, wie alles andere auch.

## 5. Datenschutz und Self-Hosting

### 5.1 Was öffentlich würde (nur mit öffentlichen Zeugen)

| Was | Wer sieht es | Bewertung |
|---|---|---|
| Origin, Log-vkey, `qpd`, Kontakt | jeder: öffentliche Log-Liste und Mailarchiv des Witness-Netzes | Bei hostbasiertem Origin heißt das öffentlich: „Unter diesem Namen läuft ein Passwortmanager“. Das ist ein Hinweis für gezielte Angriffe, daher E3 |
| Baumgröße über die Zeit | Zeugenbetreiber; jeder über Metriken (z. B. Geomys) und den Monitor-Endpunkt | Anzahl der Konto-Log-Einträge der Instanz (Geräte, Rotationen, Wiederherstellungen), **nicht** die Einträge der Tresore. Der Zeitpunkt eines Wachstums verrät grob, wann jemand aktiv ist |
| IP des Servers | Zeugenbetreiber (add-checkpoint) | Damit ist der Origin für sie nicht pseudonym |
| IP des Clients | Zeugenbetreiber, nur beim Monitor-Abruf (E9) | standardmäßig aus |

Konto-IDs, Tags und Einträge sehen Zeugen weiterhin nicht (TP4, WI-4). Neu ist nur, **wer** die Größe sieht: heute
ein Freund, künftig die Öffentlichkeit.

### 5.2 Optionen je Deployment

- (a) **keine Zeugen**, der Standard: wie heute k = 0. Der Log-Schlüssel existiert trotzdem, das kostet nichts.
- (b) **private Zeugen**: `symbolon-witness` bei Freunden (Pull) oder eine fremde Implementierung im eigenen Netz
  (Push). Nichts wird öffentlich.
- (c) **öffentliche Zeugen**: Opt-in. Bedingungen: Aufnahme in eine Liste des Witness-Netzes durch den Betreiber,
  Eintrag in `SYMBOLON_WITNESSES`, Ankündigung an die Nutzer. Pseudonymer Origin empfohlen (E3).
- (b) und (c) lassen sich mischen, die Politik zählt über alle (k von n).

Ein pseudonymer Origin `symbolon.space/tlog/<26 Zeichen base32 aus 128 Zufallsbits>` vermeidet Kollisionen durch
den Zufall. Er folgt der C2SP-Empfehlung (schemalose URL) im Namensraum des Projekts; „controlled by“ dient dort nur gegen
Kollisionen, und die schließt der Zufall aus. Den
Hostnamen verrät er nicht. Gegen die Zeugenbetreiber hilft er nicht, die sehen die Server-IP. Gegen die
Maintainer auch nicht, die sehen die Aufnahme-Mail. Der Kontakt in der Liste kann ein neutrales Alias sein.

## 6. Bibliotheken („Dependencies are a trade-off“, docs/engineering.md:73-89)

| Kandidat | Pflege, Größe | Module | Bewertung |
|---|---|---|---|
| `golang.org/x/mod/sumdb/note` | Go-Team, Grundlage von sum.golang.org, etwa 680 Zeilen, importiert nur die Standardbibliothek | `golang.org/x/mod` (sein go.mod verlangt `x/tools`, im Binary nicht gelinkt, aber im Modulgraph) | Gut gepflegt. Aber: akzeptiert nicht-kanonisches Base64 (`StdEncoding` ohne `Strict`), begrenzt nur auf 100 Signaturen und nicht die Größe, und `NewVerifier`/`NewSigner` rechnen selbst Ed25519, was CM-4 verletzt, wenn man sie aufruft. Brauchbar nur mit eigenen `Verifier`-Typen und strenger Vorprüfung |
| `github.com/transparency-dev/formats` (`log`, `note`) | transparency-dev, aktiv (Commits im Dezember 2026), letztes Tag v0.1.1 vom 2026-06-02; Checkpoint-Parser, Cosignatur-Verifier für 0x04 und 0x06 | `filippo.io/mldsa`, `x/crypto`, `x/mod` | Fertige ML-DSA-44-Verifier. Bringt aber eine zweite ML-DSA-Implementierung ins Binary, obwohl `crypto/mldsa` in Go 1.27 existiert, und behandelt 0x01-vkeys stillschweigend als 0x04 |
| `transparency-dev/witness` (Client) | aktiv | GCP, Spanner, gRPC, OpenTelemetry, SQLite … | **Nein.** Der add-checkpoint-Client ist eine HTTP-Anfrage mit Textkörper |
| `filippo.io/torchwood` (litewitness, tlog-Client) | aktiv, Geomys | tessera, sqlite, prometheus, sigsum-go … | **Nein** fürs Binary; brauchbar als Referenz in einem Test unter `tools/` |

Abwägung nach den fünf Fragen: (1) signed-note und Checkpoint sind klein. Etwa 200 Zeilen Parser und 150 Zeilen
Verifier, mit Testvektoren aus den Specs. (2) Fehlerrisiko: Die Signaturprüfung liegt in jedem Fall bei uns, nach
CM-4 in `core/crypto`. Die Bibliothek würde nur zerlegen. (3) Ein Fehler beim Zerlegen kann die falsche Zeile dem
falschen Schlüssel zuordnen, das wäre schwer. Deshalb muss der Parser strikt sein und gegen eine Referenz getestet
werden. (4) Die Formate sind stabil, die Pflege ist gering. (5) `x/mod` ist sehr gut gepflegt, erzwingt aber
unsere strikte Teilmenge nicht.

**Empfehlung (E7):** eigener strikter Parser und eigene Verifier in `core/tlog` (über `core/crypto`), ein
**strikter Teilbereich** im Sinne der Regel. Dazu ein Differenztest in einem eigenen Modul `tools/notediff` gegen
`x/mod/sumdb/note` und `transparency-dev/formats`, wie `tools/cbordiff`, sodass keine der beiden ins Binary
kommt. ML-DSA-44 kommt aus `crypto/mldsa` der Standardbibliothek, keine neue Abhängigkeit. Alternative (b):
`x/mod/sumdb/note` gepinnt nur in `core/tlog` (depguard), mit eigener Vorprüfung auf kanonisches Base64 und
Größe, und forbidigo gegen `note.NewVerifier`, `NewSigner` und `GenerateKey`.

## 7. Migration

- Vor 1.0 werden Formate in place geändert (CM-5, spec/28-crypto-migration.md:27-29). Produktiv nutzt Symbolon nur
  der Eigentümer. Es gibt **keine Übergangsphase**: Kopf, Gegenzeichnung, Zeugenzustand, Client-Zustand und
  Übergabe bekommen das neue Format, Altes wird nicht gelesen.
- **Server:** Der Baum bleibt. Neu sind Log-Seed, Konsistenzsperre (LK-3) und Origin. Die alten Gegenzeichnungen
  werden verworfen, weil die Tabelle neu angelegt wird. `SYMBOLON_WITNESSES` wechselt von kids zu vkeys und URLs.
  Weil der Origin sich ändert (E3), muss jeder Client einmal `transparency accept` bestätigen. Alternativ werden
  Sicht und Zustand beim Update verworfen und neu gescannt, mit TOFU für Origin und Log-Schlüssel. Empfehlung: ein
  einmaliges Zurücksetzen, angekündigt, weil nur der Eigentümer betroffen ist.
- **Zeugen:** neuer Schlüssel. Der 64-Byte-Seed teilt sich in [0:32] Ed25519 und [32:64] ML-DSA-44 ξ, wie bei A9.
  Dazu ein neuer Zustand und `init --log-vkey`. Die bisherige kid verfällt.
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
- **Recovery:** neuer Log-Schlüssel und **neuer Origin**, denn Zeugen ändern einen konfigurierten Log nie. Dazu eine
  neue Aufnahme ins Witness-Netz, von Hand. Die Clients bestätigen den neuen Origin nach der Ankündigung (CL-1). Den
  Beweis liefern die beiden widersprüchlichen Checkpoints (CL-5).
- **Verlust ohne Diebstahl:** Auch das bedeutet neuer Origin. Deshalb muss der Seed mitgesichert werden.

### 8.2 Ein Zeuge lügt (kolludiert)

Unverändert gegenüber heute: Bis zu k − 1 kolludierende Zeugen schaden nicht, k kolludierende sind die
dokumentierte Grenze (M14 L1). Öffentliche Zeugen erhöhen die Zahl **unabhängiger** Betreiber, das spricht für
k ≥ 2 aus verschiedenen Organisationen. Neu: Ein lügender Zeuge, der zwei inkonsistente Checkpoints gegenzeichnet,
ist mit beiden Notes beweisbar.

### 8.3 Ein Zeuge verschwindet, oder das Witness-Netz ist nicht erreichbar

- TL-9 warnt nach 24 h. TL-8c blockiert mit „waiting for witnesses“, sobald weniger als k Zeugen frisch genug
  zeichnen. Das ist Absicht (fail closed). Eine Wiederherstellung per Historie (TL-10) wird verweigert, solange
  keine k frischen Zeichnungen vorliegen.
- **Gegenmittel:** n > k konfigurieren (zum Beispiel 2 von 3, eigener Zeuge plus zwei öffentliche). Der Nutzer kann
  k senken. Das ist eine bewusste Entscheidung mit Warnung, gespeichert im Client-Zustand. Der Server kann k nicht
  senken (CL-3).
- Staging-Zeugen versprechen keine Verfügbarkeit. Bevor die Instanz des Eigentümers auf öffentliche Zeugen setzt,
  sollte der eigene Zeuge Teil von n bleiben.

### 8.4 Abweichende Uhren und Zeitstempel

- Der Zeitstempel einer Gegenzeichnung kommt von der Uhr des Zeugen. Clients vergleichen ihn mit ihrer eigenen Uhr
  (TL-9, TL-10).
- **Befund im heutigen Code:** `recent` (core/sync/transparency.go:897-902) prüft nur `w.Time + StaleAfter > now`.
  Eine Gegenzeichnung mit Zeit in der Zukunft gilt damit als frisch, beliebig lange. `newerCosig`
  (core/sync/transparency.go:639-644) und TL-14 im Server lassen eine Zukunftszeit gleicher Größe alle späteren,
  ehrlichen Zeichnungen verdrängen. Bei eigenen, befreundeten Zeugen war das ein kleines Risiko. Bei fremden Uhren
  wird es relevant. Darum CS-2: mehr als 600 s in der Zukunft wird ignoriert. Das sollte auch **ohne** C2SP
  behoben werden (E10).
- Eine falsche Uhr am Client führt zu falschen Veraltungs-Warnungen oder zu einem verweigerten TL-10. Das ist
  unverändert, der Status zeigt die Zeit des Zeugen und die eigene.

### 8.5 Rollback

- Ein Server, der einen kleineren Baum zeigt, löst den Rollback-Alarm von TL-3 aus, unverändert. Zeugen
  antworten mit 409 und zeichnen nicht.
- **Restore aus älterem Backup (28 W-B, RU-7):** Heute richten Zeugen danach einen neuen Zustand ein
  (docs/betrieb.md:705-708). Öffentliche Zeugen können das nicht, weil sie einen Origin nie zurücksetzen. Die
  Konsistenzsperre (LK-3) verhindert, dass der Server inkonsistent signiert. Es folgt zwingend: **neuer Origin**,
  bei öffentlichen Zeugen eine neue Aufnahme, ein `accept` auf allen Clients. Für Instanzen mit öffentlichen Zeugen
  ist Point-in-Time-Recovery der Datenbank deshalb dringend zu empfehlen. Das stärkt OI-300.
- Clients dürfen den Origin nur nach Bestätigung durch den Nutzer wechseln (CL-1). Sonst könnte ein Server per
  „Restore“ jeden Split weißwaschen.

### 8.6 Weitere Fälle

- **Server schickt Zeugen einen anderen Baum als den Clients:** Das ist genau der Fall, den die Zeugen abfangen.
  Clients mit k ≥ 1 bekommen „unwitnessed“ oder einen Split, wie in TL-8c und 06 `TestRule_TL_SplitView`.
- **Server hält Gegenzeichnungen zurück:** Warnung nach TL-9, mit E9 zusätzlich über den Monitor-Abruf erkennbar.
- **Schlüssel-ID kollidiert (4 Byte):** Kein Risiko, Clients kennen den vollen Schlüssel (signed-note). Eine
  Kollision führt höchstens dazu, dass die Zeile nicht zählt (CS-4).

## 9. Aufwand und Nutzen

| Paket | Inhalt | Grob |
|---|---|---|
| P1 Kern | `core/crypto`: Ed25519-Note-Signaturen, ML-DSA-44 mit leerem Kontext, Key-IDs, vkey-Prüfung. `core/tlog`: strikter Note- und Checkpoint-Parser, Verifier 0x01, 0x04, 0x06, UND-Zählung, Zeugenentscheidung auf Checkpoints. Strenge Pakete: MC/DC 100 %, mutonce ≥ 95 %, Fuzz-Ziele | M |
| P2 Server | Log-Seed und Konsistenzsperre, Checkpoint-Signatur, Proto und Migration der Gegenzeichnungen, Push-Worker add-checkpoint, Konfiguration, e2e mit Push- und Pull-Zeugen | M |
| P3 Zeuge | `symbolon-witness` mit C2SP-Ausgabe, Log-vkey, zwei Schlüssel | S |
| P4 Clients | `core/sync`-Politik (Gegenzeichner, `pq_min`, CS-2), Zustand und Übergabe, CLI (`setup`, `witnesses <vkey>`, `evidence`), Desktop und Android (OI-203) | M |
| P5 Spec und Doku | 20 (neu §2.2, §2.3, §4, §7), 01 §1 und §13, 07, 28, 06 (Harness-Tests), M14, docs/betrieb.md 6b, bedrohungsmodell | M |
| P6 Differenztest | `tools/notediff` gegen x/mod und formats, Testvektoren aus den C2SP-Specs | S |
| P7 Aufnahme | Owner-Aktion: Mail an das Witness-Netz, Liste `staging`, Kontakt-Alias | S (Wartezeit) |
| P8 optional | Monitor-Abruf (E9) | S |

**Nutzen, ehrlich:**

- P1–P6 ohne P7 bringen vor allem Interoperabilität: Freunde können litewitness statt `symbolon-witness`
  betreiben. Dazu kommen beweisbares Fehlverhalten, kürzere Wartezeit am Schlüssel-Gate und kleinere Antworten.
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
| 1 | Erste Fassung: „nur den neuesten gegengezeichneten Checkpoint ausliefern“. Das bricht TL-4a, weil das eigene, gerade angehängte Blatt fehlt | 3.5: aktueller log-signierter Checkpoint plus gegengezeichnete Checkpoints je Größe, TL-5a bleibt |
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
| 13 | WP-1 widersprach sich (60 s nach Wachstum gegen höchstens alle 5 Minuten) und versprach kürzere Wartezeit als heute | WP-1 präzisiert, Kurzfassung „meist kürzer“ |
| 14 | LK-3 ließ offen, wo die Sperre liegt; in der Datenbank wäre sie nach einem Restore wirkungslos | LK-3: Datei neben dem Seed, je API-Prozess |

## 11. Offene Entscheidungen des Eigentümers

- **E1 (ob und wann):** (a) Formate, Log-Schlüssel und eigener Zeuge nach C2SP (P1–P6) **vor 1.0**,
  öffentliche Zeugen als Opt-in später; (b) alles inklusive Aufnahme ins Witness-Netz jetzt; (c) beim heutigen
  Format bleiben. **Empfehlung: (a).** Vor 1.0 ist es ein Formatwechsel ohne Generation. Der Sicherheitsgewinn
  hängt an E8, das Format nicht.
- **E2 (Serversignatur):** 20 §2.3 aufheben, Ed25519-Log-Schlüssel mit Konsistenzsperre (LK-1…LK-5).
  **Empfehlung: ja.** Ohne ihn kein C2SP-Zeuge. Der Schlüssel macht den Server für Clients nicht
  vertrauenswürdiger, aber Fehlverhalten beweisbar.
- **E3 (Origin):** (a) hostbasiert `<host>/symbolon/tlog/<n>`; (b) pseudonym
  `symbolon.space/tlog/<128 Bit Zufall>`. **Empfehlung: (b) als Standard.** Öffentliche Listen nennen dann
  keinen Hostnamen mit Passwortmanager. Ein Restore braucht in beiden Fällen einen neuen Origin.
- **E4 (Hybrid beim eigenen Zeugen):** (a) 0x04 + 0x06 per UND (ML-DSA-44); (b) eigener 0xff-Typ mit unserer
  Signatur Ed25519 + ML-DSA-65; (c) nur 0x04. **Empfehlung: (a)**, interoperabel und PQ. ML-DSA-44 nur für
  Zeugen-Gegenzeichnungen in 01 §1.
- **E5 (PQ-Politik):** Ed25519-only-Zeugen jetzt zulassen, mit Status „nur klassisch“ und `pq_min` (Standard 0).
  **Empfehlung: ja.** `pq_min = 1` für die Instanz des Eigentümers, sobald ein öffentlicher ML-DSA-44-Zeuge in
  Produktion ist. Ab W-Q Pflicht (28).
- **E6 (Zukunft von `symbolon-witness`):** (a) behalten im Pull-Modus mit C2SP-Ausgabe, der Server spricht
  zusätzlich Push für fremde Zeugen; (b) abschaffen zugunsten von litewitness oder transparency-dev/witness;
  (c) zusätzlich einen eigenen Push-Server. **Empfehlung: (a).** Kein lauschender Socket bei Freunden, keine
  weitere Serverfläche.
- **E7 (Bibliothek):** (a) eigener strikter Parser und eigene Verifier plus `tools/notediff`; (b)
  `x/mod/sumdb/note` gepinnt in `core/tlog` mit Vorprüfung. **Empfehlung: (a)**, als strikter Teilbereich nach
  docs/engineering.md. Keine neue Abhängigkeit im Binary, ML-DSA-44 kommt aus der Standardbibliothek.
- **E8 (Witness-Netz für die eigene Instanz):** Aufnahme in `staging` beantragen. Owner-Aktion, öffentlich,
  dauerhaft, von Mensch zu Mensch. **Empfehlung: ja, aber erst nach P1–P4 und mit E3 (b)**, plus der eigene Zeuge
  in n (zum Beispiel 2 von 3). Für fremde Instanzen bleibt es Opt-in (docs/betrieb.md).
- **E9 (Monitor-Abruf direkt beim Zeugen):** **Empfehlung: später, als Option, standardmäßig aus.** Der Zeuge sähe
  sonst die IP des Clients. Zusammen mit OI-201 entscheiden.
- **E10 (Zukunftszeitstempel, unabhängig von C2SP):** Gegenzeichnungen mit Zeit über `now + 600 s` werden nicht
  als frisch gewertet und verdrängen keine anderen, im Client (`recent`, `newerCosig`) und im Server (TL-14).
  **Empfehlung: ja, sofort als kleiner Fix**, mit Test.

## 12. Änderungen an der Spezifikation (Vorschlag, erst nach den Entscheidungen)

- spec/20:
  - §1: Nicht-Ziel „proofs of misbehaviour“ streichen.
  - §2.2: Checkpoint, Log-Signatur, Gegenzeichner, CP-1…CP-3, CS-1…CS-5.
  - §2.3: neu, Log-Schlüssel LK-1…LK-5.
  - §3: TL-12 und TL-14 anpassen, Push WP-1 und WP-2.
  - §4: WI-1 (Seed, Log-vkey), WI-2 (C2SP-Ausgabe), WP-3.
  - §5: TL-5 Zählung, CL-1…CL-5, `pq_min`.
  - §7: Grenzen.
  - §8: Tests.
- spec/01: §1 ML-DSA-44 und Ed25519 (C2SP) nur fürs Transparenz-Log; §13 `tlog-cosign` streichen; ein Satz wie
  SS-4 zur klassischen Log-Signatur.
- spec/07: §2 `tlog` (origin, log_key, Gegenzeichner), §5 Übergabe.
- spec/28: Inventar; W-Q, W-MD und W-B wie in 4.2 und 8.5.
- spec/06: neue Zeilen für eine abgeschnittene ML-DSA-Zeile, eine Zukunftszeit, einen Wechsel des Origins ohne
  Bestätigung, einen gestohlenen Log-Schlüssel (Split-Alarm statt Annahme) und eine Erweiterungszeile.
- M14: Der Zeuge prüft die Log-Signatur.
- docs/betrieb.md 6b: Log-Seed sichern, Origin, Push-Zeugen, Aufnahme ins Witness-Netz, Restore = neuer Origin.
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
