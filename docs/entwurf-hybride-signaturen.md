# Entwurf: Hybride Release- und TUF-Signaturen mit SLH-DSA

Stand: Entwurf 2 vom 2026-12-20, **nicht normativ**; die Entscheidungen E1–E4 sind getroffen und in spec/16 §10, 01, 28 und open-issues übernommen. Es gilt `spec/`. Entwurf 1 wurde unabhängig geprüft;
Abschnitt 9 nennt alle 14 Befunde mit ihrer Behandlung, die Abschnitte 2–8 sind schon angepasst. Abschnitt 10
sammelt die offenen Entscheidungen des Eigentümers, Abschnitt 11 die Änderungen an der Spezifikation. Betrifft
OI-283 Punkt 1, berührt OI-163, OI-274, W-Q, W-S, W-H, W-F, W-U (spec/28) und spec/16.

## 1. Ausgangslage und Ziel

Heute (spec/16):

- Alle Signaturen des Update-Kanals sind Ed25519: die Rollen root (2 von 3), targets und release als
  `sk-ssh-ed25519@openssh.com` auf den YubiKeys A, B, C, snapshot und timestamp als Ed25519-Dateischlüssel in der CI
  (Umgebung `tuf-online`). Format SSHSIG, Namensräume `symbolon-tuf` und `symbolon-release` (UP-4, UP-12).
- Der Kern ist schon hybrid: jede Signatur im Konto ist Ed25519 **und** ML-DSA-65 (01 SG-4). Der Update-Kanal ist
  die einzige Stelle, an der ein Quantencomputer (W-Q) an Tresorinhalte kommt, und dort vollständig: eine
  gefälschte Version liest alles, was ein Client öffnen kann (28 W-U).
- W-S (beide Signaturverfahren des Kerns gebrochen) braucht laut 28 ein Update **außerhalb** des normalen Kanals,
  weil dessen Signaturen mitfallen.

Ziel: Ein Angreifer mit Quantencomputer, der Ed25519 fälschen kann, kann trotzdem keine Version ausliefern, keine
Root tauschen und keine Metadaten fälschen, solange er nicht zusätzlich die SLH-DSA-Schlüssel des Eigentümers hat.
Das soll auch bei W-S halten (ML-DSA und Ed25519 gebrochen), damit der normale Kanal das Notfall-Update tragen kann.

Nicht Ziel, und deshalb in spec/28 ausdrücklich als „hält nicht“ zu führen (Befund 7): Plattformkanäle
(Flatpak-OSTree-GPG, deb/rpm-Signatur, Authenticode, Notarisierung, APK), **die Stores der Browser-Erweiterung**
(die Erweiterung sieht Geheimnisse; ein unter W-Q gefälschtes Store-Update ist Zugriff auf Inhalte), das
Server-Image (cosign/Sigstore). Sie hängen an Werkzeugen Dritter. Ihr Prüfanker bleibt `SHA256SUMS` mit den
hybriden Signaturen: wer das Store-Paket mit dem Release vergleicht, merkt die Fälschung.

## 2. Wahl des Verfahrens

| Variante | Übersteht W-Q | Übersteht W-S | Zustand | Größe einer Signatur | Bewertung |
|---|---|---|---|---|---|
| A: Ed25519 + **SLH-DSA-SHAKE-128s** (FIPS 205) | ja | ja (nur Hash) | zustandslos | 7856 B | **empfohlen** |
| B: Ed25519 + ML-DSA-65 (FIPS 204, Go-Standardbibliothek) | ja | nein | zustandslos | 3309 B | fällt mit W-S, also kein Ausweg für das Notfall-Update |
| C: Ed25519 + LMS/XMSS (zustandsbehaftet) | ja | ja | **Zähler** | 1–3 KB | Zähler über drei YubiKeys und Rechner hinweg; einmal doppelt benutzt ist der Schlüssel verloren. Abgelehnt |
| D: abwarten, bis YubiKeys PQ-Signaturen können | – | – | – | – | Zeitpunkt unbekannt; später als weitere Schlüsselart nachrüstbar |

- **SHAKE statt SHA2-Variante:** SLH-DSA-SHAKE hängt nur an SHAKE256. Das schützt die **Signatur** gegen einen
  Bruch von SHA-2, nicht aber den **Inhalt**, solange das Binary nur über SHA-256 gebunden ist (`SHA256SUMS`, und
  die Ed25519-sk-Hälfte signiert über SHA-256 der SSHSIG-Daten). Deshalb wird mit dem Umstieg `sha3-256` in den
  Targets **Pflicht** (PQ-7): die Clients vor dem Umstieg, die an einem zweiten Hash scheitern (UP-4), sind ohnehin
  abgeschnitten (Befund 6).
- **128s statt 128f oder höher:** Kategorie 1 reicht für Signaturen. „s“ hat die kleinere Signatur (7856 B statt
  17088 B) und signiert langsamer (in reinem Go geschätzt um 1 s, nicht gemessen); signiert wird selten (Release,
  Erneuerung, CI alle 6 Stunden). Öffentlicher Schlüssel 32 B, geheimer 64 B.
- **Rein, nicht Prehash:** signiert werden dieselben Bytes wie heute (die kanonischen `signed`-Bytes bzw.
  `SHA256SUMS`), mit dem FIPS-205-Kontext als Namensraum: `symbolon-tuf` und `symbolon-release`.
- **Deterministisch signieren** (FIPS 205: `opt_rand = PK.seed`): reproduzierbar und gegen Testvektoren prüfbar.
  Weil eine fehlerhafte deterministische Signatur bei einem Rechenfehler (Fault, RAM ohne ECC) Teile des Schlüssels
  verraten kann, wird **jede Signatur vor der Veröffentlichung geprüft** und eine ungültige verworfen (PQ-8,
  Befund 9).

## 3. Wo die SLH-DSA-Schlüssel leben

Kein YubiKey kann SLH-DSA. Die Schlüssel entstehen deshalb in Software, aber **gebunden an den YubiKey**, auf dem
die Ed25519-Hälfte derselben Rolle liegt:

- PQ-1 (Ableitung): Jeder YubiKey bekommt ein FIDO2-Credential für die RP-ID `tuf-pq.symbolon.space` (nicht
  auffindbar, `hmac-secret`, **credProtect 3** = userVerificationRequired). Für die Rolle `r` und die Epoche `e`
  wertet das Werkzeug `hmac-secret` mit Benutzerprüfung aus, mit
  `salt = SHA-256(LABEL("tuf-pq-salt") ‖ len16(r) ‖ r ‖ u32(e))`, und leitet
  `SK.seed ‖ SK.prf ‖ PK.seed = HKDF-SHA-256(ikm = prf_out, salt = leer, info = LABEL("tuf-pq-key") ‖ len16(r) ‖ r ‖ u32(e), L = 48)`
  ab, daraus mit `slh_keygen_internal` das Schlüsselpaar. Es wird nie gespeichert und existiert nur im Speicher
  während einer Signatur (danach gelöscht, Prozess ohne Core-Dump, `PR_SET_DUMPABLE = 0`).
- PQ-1a (Schutz des Credentials, Befund 2): Bei `pq-enroll` muss der Key credProtect unterstützen und Stufe 3
  bestätigen, und die Messung von 07 KS-14c 2 bestehen (eine Auswertung ohne UV liefert keinen oder einen
  **anderen** Wert); jede spätere Auswertung muss das UV-Flag tragen. Ein Key, der das nicht erfüllt, wird
  abgelehnt. Sonst würde bei einem Authentikator mit nur einem CredRandom eine Berührung ohne PIN reichen, während
  die Ed25519-Hälfte dank `verify-required` die PIN verlangt.
- PQ-1b (Epochen, Befund 1): Die SLH-Hälften wechseln bei jeder jährlichen Root-Erneuerung (`e` + 1, neue
  öffentliche Schlüssel in der Root). Ein früher abgeflossenes `prf_out` nützt nach dem Wechsel nichts mehr; die
  Ed25519-Hälften bleiben.
- Die Credential-IDs sind öffentlich (ohne YubiKey und PIN nutzlos) und liegen in `release/tuf/pq-credentials.json`;
  eine Kopie liegt offline beim Schließfach-Key C. Die Einrichtung leitet jeden öffentlichen Schlüssel **zweimal** ab
  und vergleicht; jede spätere Signatur leitet erneut ab und bricht ab, wenn der Schlüssel nicht der Root entspricht.
  Ein Testvektor der Ableitung (festes `prf_out`) steht in der Spec.
- Folge: Ein verlorener YubiKey nimmt beide Hälften mit; die Rotation bleibt wie in 16 §8. Es gibt keine geheime
  Datei, die gesichert werden muss.
- Der Online-Schlüssel (snapshot, timestamp) bekommt eine SLH-DSA-Hälfte als zweites CI-Geheimnis (64 B, Umgebung
  `tuf-online`). Ohne sie könnte ein Angreifer mit Quantencomputer den Einfrier-Angriff von UP-0 ohne Zugriff auf die
  CI führen (bis zu 90 Tage, UP-15 warnt nach 45).

### 3.1 Das Restrisiko: der Signierrechner (Befunde 1 und 3)

Die Ed25519-sk-Hälfte verlässt den YubiKey nie; Schadcode auf dem Rechner kann nur Signaturen erschleichen,
solange der Key steckt. Die SLH-Hälfte dagegen ist `prf_out`: **wer es einmal sieht, hat den Schlüssel bis zum
nächsten Epochenwechsel**. Vor W-Q nützt das allein nichts (die Ed25519-Hälfte fehlt), nach W-Q ist es der ganze
Schlüssel. Drei Wege, auf denen `prf_out` abfließen kann:

1. **Ernten heute, fälschen nach W-Q:** Release, `release-verify.sh` (podman, Node, Go-Builds) und die monatliche
   Erneuerung der Targets laufen heute auf der Entwicklungsmaschine. Jede Kompromittierung dieser Maschine bis W-Q
   liefert die SLH-Schlüssel der dort benutzten Rollen.
2. **Fremde Rolle auf demselben Key:** Root (A, B, C), targets und release teilen die YubiKeys A und B und
   dieselbe FIDO-PIN; die Credential-IDs sind öffentlich. Schadcode auf dem Release-Rechner kann mit einer
   zusätzlichen Berührung `hmac-secret` mit dem **Root-Salt** anfordern. Zwei Releases (einmal A, einmal B) ergäben
   2 von 3 Root-SLH-Schlüsseln, nach W-Q also die volle Root.
3. **USB-Mitschnitt:** `prf_out` geht über PIN-Protokoll 2 (ECDH P-256) verschlüsselt über USB. Ein heute passiv
   mitgeschnittener Verkehr (Hub, Dock, USB-over-IP, VM-Durchreichung) ergibt nach W-Q den Schlüssel. spec/28 W-Q
   führt das CTAP-PIN-Protokoll bisher als „no content“; das stimmt danach nicht mehr.

Gegenmaßnahmen (Vorschlag; was der Eigentümer entscheidet, steht in Abschnitt 10):

- **Root nie am Release-Rechner:** Die Root-Hälfte wird nur auf einem sauberen Offline-System (Live-USB, kein Netz)
  abgeleitet. Gegen Weg 2 reicht das allein nicht, weil derselbe YubiKey am Release-Rechner steckt. Dafür eine von
  zwei Varianten (E1, **entschieden: (b)**): (a) eigene Root-YubiKeys, die nie am Release-Rechner stecken; **(b)** ein
  Root-Kennwort im Salt (`salt = SHA-256(LABEL("tuf-pq-salt") ‖ … ‖ len16(kennwort) ‖ kennwort)`), das nur auf
  dem Offline-System eingegeben wird; Schadcode am Release-Rechner kennt es nicht und kann den Root-Salt nicht
  bilden. (b) kostet keine Hardware, aber das Kennwort ist ein weiterer Verlustpunkt (auf Papier an zwei Orten).
- **Direkter Anschluss** beim Signieren, ohne Hub, Dock oder VM-Durchreichung (Weg 3).
- **Epochen** (PQ-1b) begrenzen, wie lange ein geerntetes `prf_out` nützt.
- **Release-Schwelle 2** mit einem zweiten, unabhängigen Rechner (OI-163, Abschnitt 4 PQ-4 macht das Format dafür
  fähig) ist der einzige Schutz gegen Weg 1 für targets und release (E2).

## 4. Format (Änderungen an spec/16 §3)

- PQ-2 (Schlüsselart, alles oder nichts): neue Schlüsselart `symbolon-hybrid-v1`, `scheme` =
  `sshsig-sha512+slh-dsa-shake-128s`,
  `keyval = {"ssh": <base64 der SSH-Wire-Kodierung, wie UP-4>, "slh-dsa-shake-128s": <hex, klein, genau 64 Zeichen>}`.
  Die `ssh`-Hälfte ist `sk-ssh-ed25519@openssh.com` (offline) oder `ssh-ed25519` (online). Schlüssel-ID wie UP-4
  über das ganze Objekt. **Eine Root, die irgendeinen hybriden Schlüssel nennt, darf in keiner Rolle einen Schlüssel
  einer anderen Art nennen**; ein rein klassischer Schlüssel zählt dann nie. Zwei Schlüssel einer Root dürfen weder
  dieselbe `ssh`- noch dieselbe SLH-Hälfte haben (sonst zählte ein SLH-Schlüssel nach W-Q doppelt, Befund 11).
- PQ-3 (Signatur): ein Eintrag in `signatures` ist `{"keyid", "sig", "slh"}`: `sig` wie UP-4 (SSHSIG, FIDO2-Flags),
  `slh` = hex (klein, genau 15712 Zeichen, Rück-Kodierung wie UP-4) der SLH-DSA-Signatur über dieselben
  kanonischen Bytes mit Kontext `symbolon-tuf`. Ein Eintrag zählt für den Schwellwert **nur, wenn beide Hälften
  gelten**; fehlt `slh` oder ist es ungültig, zählt der Eintrag nicht (wie eine fremde Signatur heute). Beide
  Hälften müssen aus **demselben** Eintrag stammen.
- PQ-4 (Release-Signatur, schwellwertfähig, Befund 8): statt `SHA256SUMS.sig` eine Datei `SHA256SUMS.sigs` mit
  `{"signatures": [{"keyid", "sig", "slh"}]}` über die `SHA256SUMS`-Bytes (Namensraum und Kontext
  `symbolon-release`), geprüft gegen die Release-Rolle der Root mit deren Schwellwert. Das macht OI-163 (Schwelle 2)
  zu einer reinen Änderung der Root. `SHA256SUMS.sig` (nur Ed25519) bleibt zusätzlich für Bediener, die mit
  `ssh-keygen -Y verify` prüfen, zählt für Clients aber nicht.
- PQ-5 (Grenzen, UP-2): `N.root.json` ≤ 256 KiB (eine Rotation mit 3–6 Einträgen zu je rund 16,3 KB), `timestamp.json`
  ≤ 32 KiB (rund 17 KB), Snapshot ≤ 64 KiB, `SHA256SUMS.sigs` ≤ 128 KiB.
- PQ-7 (Hashes): in hybriden Targets ist `sha3-256` Pflicht (UP-4, UP-11 prüfen ihn ohnehin, wenn er da ist).
- PQ-8 (Signieren): das Werkzeug prüft jede eigene SLH-Signatur vor dem Schreiben und bricht bei einer ungültigen
  ab.

## 5. Umstieg

Niemand außer dem Eigentümer nutzt den Update-Kanal; deshalb kein Parallelbetrieb, aber eine feste Reihenfolge:

1. **`v0.2.0` (noch klassisch signiert):** Clients mit PQ-2…PQ-8. UP-10 verlangt `SHA256SUMS.sigs` mit SLH-Hälften
   nur, wenn die Release-Rolle der vertrauten Root hybrid ist; so bleibt ein Hotfix vor der Zeremonie möglich.
2. **Zeremonie** (alle drei YubiKeys, also auch C aus dem Schließfach; sonst gälte danach 2 von 2 ohne Reserve):
   `pq-enroll` je Key, dann Root N+1 mit hybriden Schlüsseln für **alle** Rollen, signiert von 2 von 3 alten
   (klassisch) **und** 2 von 3 neuen (hybrid) Root-Schlüsseln (UP-6 unverändert).
3. **Ein Pull Request** mit allem, was unter Root N+1 gelten muss, weil sich alle Schlüssel-IDs ändern und die alten
   Targets, Snapshots und Timestamps danach nicht mehr prüfen (Befund 5): Root N+1, hybrid signierte Targets (mit
   `sha3-256`), das SLH-Geheimnis in `tuf-online`, das neue `tuf.yml`, `release.yml` (`publish` prüft
   `SHA256SUMS.sigs`), der Abgleich `allowed_signers` ↔ Root, und der Selbsttest der Seite mit der ausgelieferten
   Root. Sonst melden alle Clients einen Fehler.
4. **PQ-6 (keine Rückkehr), als Regel ohne Zustand:** In UP-6 gilt zusätzlich: ist die vertraute Root hybrid, muss
   N+1 hybrid sein. In UP-5 gilt dasselbe für die ausgelieferte Root: ist sie hybrid, wird keine klassische Root
   vertraut. Damit hängt der Schutz nicht an gespeicherten Dateien, die fehlen oder nicht prüfen können (16 §5.6).
5. **Ausgelieferte Root:** Jede Version ab dem Umstieg liefert Root N+1 (oder neuer) mit; ein CI-Check prüft, dass
   `internal/update/trust/root.json` die neueste Root unter `release/tuf/` und hybrid ist. Eine spätere Version
   nimmt gar keine klassische Root mehr an.
6. Clients vor `v0.2.0` scheitern an Root N+1 (unbekannte Schlüsselart) und werden von Hand neu installiert.

Grenze (Befund 4): Ein Binary, das noch eine klassische Root ausliefert und Root N+1 nicht kennt (Nachzügler, eine
alte Kopie frisch installiert), lässt sich nach W-Q auf eine gefälschte, rein hybride Root mit Schlüsseln des
Angreifers führen, und PQ-6 hält es dann dort fest. Dagegen hilft nur, keine solchen Binaries zu installieren:
`docs/release.md` und die Release-Seite nennen die erste hybride Version, und ältere Releases werden als überholt
markiert.

## 6. Werkzeuge und Zeremonie

- `cmd/symbolon-tuf` bekommt `pq-enroll` (Credential mit credProtect 3 anlegen, Messung, öffentliche Schlüssel
  doppelt ableiten); `sign`, `release`, `renew` signieren beide Hälften; `payload`/`add-signature` (Bauen und
  Signieren getrennt) bekommen die SLH-Hälfte, damit die Root auf dem Offline-System signiert werden kann. Für
  `hmac-secret` nutzt es `internal/ctap` (Benutzerprüfung, PIN-Protokoll 2, `AssertTwo` für zwei Salts).
- `cmd/symbolon-release`: pro Release drei Berührungen (SSHSIG release, SSHSIG targets, eine Assertion mit beiden
  Salts) und drei PIN-Eingaben (zweimal `ssh-keygen` wegen `verify-required`, einmal CTAP). Später kann SSHSIG
  direkt über `internal/ctap` laufen; dann reicht eine PIN (eigene Arbeit, nicht Teil dieses Umstiegs).
- `.github/workflows/tuf.yml`: das zweite Geheimnis, beide Signaturen für snapshot und timestamp, PQ-8.
- `symbolon-tuf verify-release vX.Y.Z -root <datei>` für Bediener: prüft `SHA256SUMS` gegen `SHA256SUMS.sigs` und
  zeigt die Fingerabdrücke der Schlüssel. Die Root muss aus einer unabhängigen Quelle kommen (sonst ist die Prüfung
  zirkulär); die Fingerabdrücke der hybriden Schlüssel stehen außerhalb des Kanals (`docs/betrieb.md`, Papier).
- Zeremonie-Dokument (`docs/release.md`, privates Protokoll): je YubiKey ein `pq-enroll`, Root-Signatur auf dem
  Offline-System, direkter USB-Anschluss.

## 7. Implementierung von SLH-DSA

Die Go-Standardbibliothek hat ML-DSA, aber kein SLH-DSA (Stand Go 1.27.5), `golang.org/x/crypto` bis v0.62.0 auch
nicht. `github.com/cloudflare/circl` hat es seit v1.6.0 (`sign/slhdsa`, alle zwölf Parametersätze, reiner und
Prehash-Modus, `SignDeterministic`, Schlüssel aus einem `io.Reader`, ACVP-Vektoren im eigenen `testdata`).
Optionen:

| Option | Für | Gegen |
|---|---|---|
| a: eigene Implementierung in `core/crypto` (nur SHAKE-128s, Signieren und Prüfen) | eine Krypto-Abhängigkeit weniger; strenges Paket (100 % MC/DC, mutonce) | eigener Krypto-Code (W-I) |
| b: `github.com/cloudflare/circl/sign/slhdsa` | geprüft (ACVP), gepflegt | neue Abhängigkeit im strengen Kern; `core/crypto` hängt heute nur an `golang.org/x/crypto` und `filippo.io/edwards25519` |
| c: eigene Prüfung im Client, Signieren im Werkzeug mit circl | jede echte Signatur ist ein Differenztest der eigenen Prüfung | circl im Werkzeug; Schlüsselerzeugung aus festen Seeds bei circl nicht geprüft |
| d: angepasste Kopie von circl `sign/slhdsa` in `core/crypto` (BSD-3, Hinweis behalten), gekürzt auf SHAKE-128s, reiner Modus | geprüfter Code (ACVP), keine neue Abhängigkeit; Vorbild Argon2d aus x/crypto | Kopie muss bei Fixes in circl nachgezogen werden; circl-interne Pakete (`internal/sha3`, `xof`, `conv`) durch `crypto/sha3` ersetzen |

**Entschieden: d** (E3). Die Auflagen unten gelten für die Kopie wie für eigenen Code. Ursprüngliche Begründung für a (Befund 10): Wegen der AND-Komposition kann ein Fehler in der eigenen **Prüfung**
höchstens auf das heutige Niveau zurückfallen (die Ed25519-Hälfte gilt weiter), und ACVP-Vektoren fangen Fehler in
Schlüsselerzeugung und Signatur. Auflagen:

- nur ein Parametersatz, nur der reine Modus mit Kontext: FIPS 205 Alg. 18–20 (`slh_keygen_internal`,
  `slh_sign_internal`, `slh_verify_internal`), 22 (`slh_sign`) und 24 (`slh_verify`); kein Prehash;
- Prüfung nur gegen die FIPS-205-ACVP-Vektoren für SLH-DSA-SHAKE-128s (keyGen, sigGen, sigVer; Download nach
  Freigabe), **nicht** gegen KATs von SPHINCS+ 3.1 (andere Hülle); dazu circl als Orakel in einem **eigenen
  Testmodul** (nicht in `go.mod` des Clients) und Fuzzing von `Verify` dagegen;
- exakte Längen (Signatur 7856 B, Schlüssel 32 B), gezielte Fälschungstests (jedes Byte, falscher Kontext,
  falscher Schlüssel, Länge ±1, Hälften aus zwei Einträgen gemischt);
- MC/DC und mutonce mit einer generischen Implementierung, die intern mit einem kleinen Spiel-Parametersatz
  läuft; die echten Vektoren einmal pro CI-Lauf (sonst dauert eine Mutantenrunde mit 128s-Signaturen zu lange);
- Laufzeit der Prüfung ist kein Sicherheitsthema (öffentliche Daten); beim Signieren gibt die Hash-Struktur
  konstante Zeit.

## 8. Wirkung auf die Worst Cases (spec/28)

| Fall | heute | danach |
|---|---|---|
| W-Q | Update-Kanal fällt: alles | hält, solange kein `prf_out` der laufenden Epoche abgeflossen ist (3.1); Plattformkanäle und Stores weiter klassisch (Abschnitt 1) |
| W-S (Ed25519 und ML-DSA gebrochen) | Update-Kanal fällt, Notfall-Update von Hand | hält; das Notfall-Update kann über den normalen Kanal kommen |
| W-H (SHA-256-Kollisionen) | SSHSIG über SHA-512, FIDO-Signatur über SHA-256, Binary nur über SHA-256 gebunden | Binary zusätzlich über `sha3-256` gebunden (PQ-7), SLH-Hälfte unabhängig von SHA-2 |
| neu: W-H3 (SHAKE/SHA-3 gebrochen) | – | SLH-Hälfte fällt, Ed25519 hält bis W-Q; `sha256` bindet das Binary weiter |
| W-F (Fehler im YubiKey) | eine Rolle | ein vorhersagbares `hmac-secret` plus W-Q trifft **alle Rollen auf allen Keys dieses Modells** zugleich; Gegenmittel ist die Messung von PQ-1a und ein zweites Modell für einen der drei Keys |
| W-U (böses Release des Eigentümers) | außerhalb des Modells | unverändert |
| CTAP-PIN-Protokoll | „no content“ | trägt jetzt `prf_out`, also einen Langzeitschlüssel (3.1 Weg 3) |

## 9. Kritisches Review von Entwurf 1

Unabhängige Prüfung am 2026-12-20 (Lesen von spec/16, 28, 01, docs/release.md, core/tuf, internal/ctap). Bestätigt
wurden: AND-Komposition pro Eintrag, keine gemischten Schwellwerte, Abwehr des Abstreifens von `slh`, SLH-DSA statt
ML-DSA (W-S) und statt LMS/XMSS, die Größen von SHAKE-128s, deterministisches Signieren nach FIPS 205, L = 48, die
SLH-Hälfte für den Online-Schlüssel.

| # | Schwere | Befund | Behandlung |
|---|---|---|---|
| 1 | hoch | `prf_out` auf dem Release-Rechner ist ein dauerhafter Schlüssel; Ernten heute, Fälschen nach W-Q; Root-Salt über dieselben Keys abrufbar | 3.1 neu; Root nur offline, E1 (eigene Root-Keys oder Root-Kennwort im Salt), Epochen (PQ-1b), E2 |
| 2 | hoch | `hmac-secret` ohne PIN abrufbar bei Keys mit einem CredRandom; credProtect 2 reicht nicht (IDs öffentlich) | PQ-1a: credProtect 3 Pflicht, Messung KS-14c 2, UV-Flag bei jeder Auswertung |
| 3 | mittel | CTAP-Transport schützt jetzt ein Langzeitgeheimnis (P-256-ECDH) | 3.1 Weg 3, direkter Anschluss, Zeile in Abschnitt 8 und in 28 W-Q |
| 4 | mittel | PQ-6 hing an lokalem Zustand; PQ-2 nicht eindeutig; Grenze für Nachzügler fehlte | PQ-6 als Regel in UP-5/UP-6; PQ-2 „alles oder nichts“; CI-Check der ausgelieferten Root; Grenze in Abschnitt 5 |
| 5 | mittel | Umstieg: alte Targets prüfen unter Root N+1 nicht mehr; Hotfix vor der Zeremonie; YubiKey C; `publish` | Abschnitt 5 Schritte 1–3: ein PR mit allem, `.sigs`-Pflicht erst bei hybrider Release-Rolle, C bei der Zeremonie |
| 6 | mittel | W-H-Aussage zu optimistisch: Binary nur über SHA-256 gebunden, FIDO signiert über SHA-256 | PQ-7 (`sha3-256` Pflicht), Abschnitte 2 und 8 korrigiert |
| 7 | mittel | Plattformkanäle und Stores in 28 als „hält“ missverständlich; `verify-release` zirkulär | Abschnitt 1 nennt sie ausdrücklich; `verify-release -root`, Fingerabdrücke außerhalb des Kanals |
| 8 | mittel | OI-163/OI-274 jetzt mitnehmen; unter W-Q ist die Prämisse von OI-274 „einmal kompromittierter Release-Rechner + CI“ | PQ-4 als schwellwertfähiges `SHA256SUMS.sigs`; OI-274 neu zu entscheiden (E2) |
| 9 | mittel | Algorithmennummern falsch; Signatur nach dem Signieren prüfen; nur ACVP; Längen; Löschen, keine Core-Dumps | Abschnitt 7 korrigiert, PQ-8, PQ-1 |
| 10 | niedrig–mittel | Verweis auf OI-11 passte nicht (JS der Request-Link-Seite); richtige Begründung; Option c; Laufzeit für mutonce | Abschnitt 7 neu begründet, Option c, Spiel-Parametersatz |
| 11 | niedrig | hex klein mit exakter Länge und Rück-Kodierung; `scheme`; verschiedene Hälften je Schlüssel; Format der Release-Signatur | PQ-2, PQ-3, PQ-4 |
| 12 | niedrig | `len16(r)`; RP-ID ohne Domain; Testvektor; doppelt ableiten; Salt = Credential-ID redundant; Kopie der IDs | PQ-1 angepasst. Die RP-ID bleibt eine Domain, weil `internal/ctap` (`rpid.Check`) nur Domains annimmt; ein Web-Ursprung käme nur über `tuf-pq.symbolon.space` selbst, und Browser-PRF hasht die Eingabe vorher, liefert also nie den Wert für unseren Salt |
| 13 | niedrig | Berührungen und PINs falsch gezählt | Abschnitt 6: drei Berührungen mit `AssertTwo`, drei PINs; eine PIN später über SSHSIG mit `internal/ctap` |
| 14 | niedrig | W-F nicht unverändert; Fall „SHA-3 gebrochen“ fehlt; Tests konkret | Abschnitt 8; Tests in Abschnitt 11 |

## 10. Offene Entscheidungen des Eigentümers

- **E1 (Root gegen Schadcode am Release-Rechner), entschieden 2026-12-20: (b) Root-Kennwort im Salt.** Bisherige Abwägung: (a) drei eigene Root-YubiKeys, nie am Release-Rechner, oder (b)
  Root-Kennwort im Salt, nur auf dem Offline-System eingegeben, auf Papier an zwei Orten. Empfehlung: **(b)**, weil
  es ohne neue Hardware den Weg 2 aus 3.1 schließt und die Root ohnehin nur auf dem Offline-System signiert wird;
  (a), wenn ohnehin neue Keys gekauft werden (dann auch ein zweites Modell gegen W-F).
- **E2 (OI-274/OI-163 neu), entschieden 2026-12-20: Format jetzt schwellwertfähig, Schwelle 2 später.** Unter W-Q schützen getrennte YubiKeys für targets und release nicht mehr gegen einen
  kompromittierten Release-Rechner, weil beide `prf_out` dort anfallen. Optionen: das Risiko weiter tragen (bis W-Q
  gleichwertig zu heute), oder Release-Schwelle 2 mit einem zweiten, unabhängigen Rechner, der nachbaut
  (`release-verify.sh`) und selbst signiert. Empfehlung: das Format jetzt schwellwertfähig machen (PQ-4), die
  Schwelle 2 einschalten, sobald ein zweiter Rechner bereitsteht.
- **E3 (Implementierung), entschieden 2026-12-20: d** (gekürzte circl-Kopie in `core/crypto`, Auflagen aus Abschnitt 7).
  **Revidiert 2026-12-21: b** (circl `sign/slhdsa` selbst, gepinnt, nur in `core/crypto`; Regel „Abhängigkeiten sind
  eine Abwägung“, docs/entscheidungen.md 2026-12-21). Die Schlüsselerzeugung aus festen Seeds ist dabei per Test
  gesichert (`TestSLHSeedOrder`, ACVP keyGen über `SLHKeyFromSeed`).
- **E4 (Zeitpunkt), entschieden 2026-12-20:** vor 1.0, zusammen mit der nächsten Root-Erneuerung (spätestens nach einem Jahr ab Root 1).

## 11. Änderungen an der Spezifikation (Vorschlag)

- spec/16 §1: Ziel „U7 (W-Q/W-S)“; §2 Tabelle der Rollen um die SLH-Hälfte, Online-Schlüssel hybrid; §3 PQ-1…PQ-8;
  §5 PQ-6 in UP-5/UP-6; §6 UP-10, UP-12 mit `SHA256SUMS.sigs`; §8 Epochenwechsel bei der Root-Erneuerung;
  §9 Tests: Abstreifen von `slh`, gemischte Root, klassische Root nach hybrider (rotiert und ausgeliefert),
  `.sigs` fehlt oder ungültig, fremder Kontext, Hälften aus zwei Einträgen, doppelte Hälften in der Root,
  Ableitung mit Testvektor, Zeremonie mit emuliertem `hmac-secret` (`internal/ctap/ctaptest`), credProtect und UV.
- spec/01: SLH-DSA-SHAKE-128s in die Tabelle der Primitive (nur Update-Kanal), Labels `tuf-pq-salt`, `tuf-pq-key`
  in die Registry (§13).
- spec/28: W-Q, W-S, W-H, W-F wie Abschnitt 8; neuer Fall W-H3; CTAP-PIN-Protokoll; Plattformkanäle und Stores
  „hält nicht“; OI-283 Punkt 1 erledigt.
- spec/open-issues: OI-274 und OI-163 nach E2.
- docs/release.md, docs/betrieb.md (Fingerabdrücke), docs/entscheidungen.md.
