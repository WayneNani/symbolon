# Entwurf: Entzug und Freigabe binden den letzten gültigen Kopf

Stand: Entwurf 3 vom 2026-12-23, **umgesetzt** (W0 bis W6, 9.4, fertig am 2026-12-24). Der Owner hat
am 2026-12-23 die Empfehlungen aus Abschnitt 11 angenommen und die zwei Fragen aus W1 entschieden (11.1). Welle W1 ist
fertig: Die offenen Fälle sind nachgerechnet (9.1), die Regeln stehen in `spec/`, und das formale Modell M20 liegt in
`spec/formal`. Normativ ist die Spec, dieses Dokument begründet sie und beschreibt die Umsetzung (9.4). Was die
Nachrechnung am Entwurf 2 geändert hat, steht in Abschnitt 10 ab P12.

Betrifft 03 §2.1 und §5 (Tresor-Log), 04 §2 und §3 (Köpfe, Abgleich) und 05 §8, §9 (Teilen, Entzug); berührt 06, 07 §3
und 28 §3 (Restore). OI-308 ist damit erledigt; offen bleiben OI-300, OI-335 und OI-341. Die neuen
Regeln heißen `VL-11`, `VL-12`, `HD-11`, `HD-12` und `SY-10`.

Begriffe: Ein **Kopf** ist der signierte Stand aller Einträge eines Tresors (04 §2). Das **Log** ist das Tresor-Log
(03 §5) mit Rechten und Schlüsselepochen. Eine **Schranke** ist ein Log-Eintrag, der einen Kopf nennt (neu).

## 0. Kurzfassung

- **Das Problem ist echt, aber begrenzt.** Log und Köpfe sind zwei getrennte Ketten. Ein Kopf nennt eine Position im
  Log, ein Log-Eintrag aber keinen Kopf. Nach einem Entzug ist deshalb nicht signiert festgehalten, welche Köpfe es
  vorher schon gab. Der abschließende Kopf (HD-10) verkleinert die Lücke, schließt sie aber nicht.
- **Kern der Lösung:** Fünf Eintragsarten nennen den letzten Kopf der Kette. Köpfe für eine frühere Log-Position gelten
  dann nur bis zu diesem Kopf, die Kette muss ihn enthalten und mindestens bis zu ihm reichen.
- **Das Feld allein reicht nicht.** So, wie OI-308 es beschreibt, spaltet es ehrliche Clients: Schreibt jemand einen
  Kopf, während ein Admin den Eintrag anhängt, haben manche ihn schon angenommen und andere verwerfen ihn. Ein
  Wegwerf-Modell (9.1) findet das nach wenigen Schritten. Nötig ist zusätzlich eine **Serverregel**, die beide Ketten in
  einer Transaktion abgleicht. Mit ihr fand das Modell keine Spaltung.
- **Der Server bleibt der Gegner.** Hält er sich nicht an die Regel, kann er Clients anhalten, wie heute auch. Er kann
  aber niemandem, der den Entzug kennt, einen später eingeschobenen Kopf unterschieben.
- **Es bleibt:** Wem der Server den Entzug selbst vorenthält, der merkt nichts (G7, HD-9). Daran ändert kein Format der
  Log-Einträge etwas.
- **Kosten:** 50 bis 58 Byte je Eintrag, eine Eintragsversion, eine Migration, eine Regel in `core/items`, Umbau der
  Vorgänge in `core/sync`. Kein neues Feld im Zustand der Clients, nur eine neue Art von Nacharbeit.
- **Empfehlung:** Umsetzen, **vor 1.0 und vor dem Audit**, und **nicht** auf die Generation 2 (OI-283 (3)) warten.

## 1. Ist-Zustand

### 1.1 Zwei Ketten

- Das Log ist eine Hash-Kette. Reihenfolge und Rechte im Log stehen damit fest (LV-2, SR-4).
- Köpfe sind eine zweite Hash-Kette (HD-2). Jeder Kopf nennt mit `vault_log` eine Position im Log. Geprüft wird das
  Schreibrecht des Autors **an dieser Position** (HD-3, IT-3; `Access.Writer` in core/logs/access.go) und dass die
  Position entlang der Kette nicht fällt (HD-4; `checkOrder` in core/items/state.go).
- Daraus folgt nur eine Richtung: Ein Kopf ist nach dem Eintrag entstanden, den er nennt. Die Gegenrichtung („dieser
  Eintrag entstand nach jenem Kopf“) steht nirgends.
- Der Server reiht beide Ketten unabhängig ein. `check_log_chain` und `check_head_chain`
  (server/migrations/00001_init.sql) prüfen je nur Lücken und Vorgänger der eigenen Kette, die Position eines Kopfs im
  Log kennt der Server nicht.

### 1.2 Was HD-10 leistet und was nicht

Nach `revoke`, `rotate`, `set-role` auf `read`, `resolve-fork` und `anchor` mit `release` schreibt der Client einen
leeren Kopf an der neuen Position (`closes` und `ClosingPosition` in core/logs/vault.go, `CloseVault` in
internal/devicelayer/rotation.go). Steht er, ist für Köpfe zu früheren Positionen kein Platz mehr (HD-4).

| Client | Heute (HD-10) | Mit diesem Entwurf |
|---|---|---|
| kennt Entzug **und** abschließenden Kopf | geschützt | geschützt |
| kennt den Entzug, der Kopf steht noch nicht oder wird vorenthalten | nimmt eingeschobene Köpfe an | **geschützt** |
| Admin selbst, zwischen Entzug und abschließendem Kopf | nimmt sie an und schreibt sie damit fest | **geschützt** |
| Admin gibt wartende Köpfe frei (AN-4) | Freigabe gilt auch für Köpfe, die danach auftauchen | **genau die gezeigten** |
| neues Gerät oder neues Mitglied mit vollständigem Log | Server kann eine ältere, kürzere Kette zeigen | Kette reicht mindestens bis zur letzten Schranke |
| kennt den Entzug **nicht** (vorenthalten) | nicht geschützt (G7) | nicht geschützt (G7) |

Die dritte Zeile wiegt am schwersten: Ein eingeschobener Kopf wird heute für **alle** gültige Geschichte, auch für den
Admin, der gerade entzogen hat.

## 2. Ziel und Grenzen

### 2.1 Sicherheitsziele

Sei `E` ein gültiger, benutzbarer Eintrag an Position `q`, der den Kopf `K` mit Nummer `s` nennt.

- **Z1 (nichts dazwischen):** Ein Client, dessen validiertes Log `E` enthält, hält keinen Kopf für eine Position vor
  `q`, der nicht `K` selbst oder ein Vorgänger von `K` ist. Wer ihn signiert hat und wann, spielt keine Rolle.
- **Z2 (gleiche Vorgeschichte):** Zwei Clients, die `E` kennen, haben dieselben Köpfe bis `s`.
- **Z3 (nicht zu kurz):** Ein Client, der `E` kennt, akzeptiert keine Kette, die vor `s` endet.
- **Z4 (Freigabe):** Eine Freigabe macht nur Köpfe bis `K` benutzbar.
- **Z5 (keine Spaltung):** Bei einem ehrlichen Server und ehrlichen Mitgliedern kommt kein Client in einen Widerspruch,
  gleich in welcher Reihenfolge und wie weit er abgeglichen hat. Am Ende haben alle dieselbe Kette, und kein vom Server
  bestätigter Schreibvorgang fehlt.

Z1 bis Z4 gelten gegen den Server aus 00 zusammen mit den Schlüsseln des Entfernten. Z5 ist eine Aussage über den
ehrlichen Betrieb.

### 2.2 Was bleibt

- **Vorenthalten des Entzugs.** Zeigt der Server einem Mitglied weder `E` noch etwas danach, bleibt es auf dem alten
  Stand, nimmt dort auch Köpfe des Entfernten an und schreibt mit dem alten Schlüssel weiter (G7, HD-9, M5 L1). Sieht es
  `E` später, steht der Widerspruch fest: Der Abgleich der Köpfe hält an. Eigene Geräte finden die Abweichung vorher
  über den Vergleich nach 07 XC-2.
- **Vor dem Entzug.** Was der Entfernte signiert hat, solange der Admin `E` noch nicht signiert hatte, ist
  gültig. Er durfte bis dahin schreiben. Der Admin sieht diese Köpfe und kann die Einträge ändern.
- **Anhalten.** Ein bösartiger Server kann dem Admin eine zu kurze Kette zeigen. `E` schneidet dann ehrliche Köpfe ab,
  die andere schon haben, und deren Abgleich hält an. Heute erreicht er dasselbe, indem er einen Fork der Köpfe erzeugt
  (HD-2). Neu ist nur, dass zwei signierte, unvereinbare Aussagen vorliegen.
- **Bösartiger Admin.** Er kann mit einem bösartigen Server dasselbe erreichen und außerdem jedes Mitglied entziehen.
  Der Entwurf schützt nicht vor Admins.
- **Abgelöste Identität.** Prüfer, die eine Kontorotation des Admins noch nicht kennen, nehmen Einträge seiner alten
  Identität an (AN-3). Das gilt auch für Schranken.
- **Org-Austritt.** Wer aus der Organisation entfernt ist, behält Rechte im Tresor bis zum `revoke` (OL-5). Erst dieser
  ist die Schranke.

## 3. Format

### 3.1 Welche Einträge

| Eintrag | `head` | Grund |
|---|---|---|
| `revoke` | ja | beendet ein Recht |
| `rotate` | ja | beendet eine Epoche: danach zählt kein neuer Kopf unter dem alten Schlüssel mehr |
| `set-role` mit `role = "read"` | ja | beendet das Schreibrecht |
| `resolve-fork` | ja | wer wechselt, verwirft seinen Kopfstand (FR-10) und braucht eine Untergrenze für die neue Kette |
| `anchor` mit `release` | ja | macht wartende Köpfe benutzbar (HD-3) |
| `set-role` auf `write` oder `admin` | nein | nimmt kein Schreibrecht; über Admin-Einträge entscheidet die Kette des Logs |
| `anchor` ohne `release` | nein | bestätigt nur eigene Einträge; ein Autor verankert seine Köpfe durch einen späteren Kopf |
| `grant`, `breakglass`, `end-breakglass` | nein | nehmen niemandem das Schreibrecht |
| `genesis` | nein | vorher gibt es keinen Kopf |
| alle Einträge des **persönlichen** Tresors | nein | siehe 3.4 |
| Org- und Konto-Log | nein | haben keine Köpfe |

Das ist genau die Menge, die `closes` in core/logs/vault.go heute kennt. Ob ein Eintrag das Feld trägt, folgt nur aus
Typ, Inhalt und Tresorart, nie aus dem Kenntnisstand des Prüfers. Auch der Entzug einer Maschine und ein `set-role` auf
`read` für jemanden, der schon `read` hat, tragen es: Eine Ausnahme sparte nichts und machte die Regel abhängig vom
Zustand.

Geprüft und verworfen wurde `head` in `grant` (ein neues Mitglied hätte dann eine Untergrenze vom Tag der Aufnahme).
Jede Aufnahme stünde dann im Wettlauf mit Schreibern. Die letzte Schranke gibt schon eine Untergrenze.

### 3.2 CBOR

```
HeadRef = { seq: uint, hash: hash }          # Nummer und head_hash (04 §2) eines Kopfs dieses Tresors

revoke        body = { principal: id, head: HeadRef | null }
rotate        body = { epoch: uint, tk_commit: hash, envelopes: [ … ], head: HeadRef | null }
set-role      body = { principal: id, role: "read", head: HeadRef | null }
resolve-fork  body = { abandoned: LogRef, head: HeadRef | null }
anchor        body = { release: [id], head: HeadRef | null }
```

- Der Schlüssel steht im `body`, nicht in `EntryCore`. Die äußere Struktur aller Logs bleibt damit gleich. Hash und
  Signatur decken den `body` ab.
- `null` heißt **genau**: Die Kette ist leer. Es heißt nie „unbekannt“ (siehe 10, P2).
- `requiredVersion` unterscheidet `null` von „fehlt“ auf der Ebene der Abbildung: Dort zählt nur, ob der Schlüssel
  vorhanden ist. Fünf Zeilen in der Tabelle `additions` (core/logs/version.go) sind dafür nötig, **genügen aber nicht**.
- **Ein gewöhnlicher Zeiger bildet das Feld nicht ab.** `cbor.Unmarshal` (core/cbor) kodiert jeden Wert nach dem Lesen
  neu und vergleicht die Bytes. Mit einem Wegwerf-Test gegen die gepinnte Bibliothek (fxamacker/cbor v2.10.0) geprüft:

  | Go-Feld | alt, ohne `head` | `head: null` | `head: {seq, hash}` |
  |---|---|---|---|
  | `*HeadRef` ohne Option | **abgelehnt** | gelesen | gelesen |
  | `*HeadRef` mit `omitempty` oder `omitzero` | gelesen | **abgelehnt** | gelesen |
  | Werttyp mit Vorhanden-Merkmal, `omitzero` | gelesen | gelesen | gelesen |

  Die erste Form macht jeden bestehenden Entzug zu `cbor.ErrNotCanonical`, die zweite jeden gültigen Entzug in einem
  leeren Tresor. **Festgelegt für W2:** der Werttyp (`logs.HeadBinding`, siehe 9.4). Er lehnte im Test auch `{}`,
  fehlenden `hash`, fremde Schlüssel, `false`, `undefined` und eine nicht kürzeste Zahl ab. Getrennte Bodys je Version
  gehen auch, verdoppeln aber fünf Typen und jede Stelle, die sie liest.
- **Eigene Typen für den Tresor.** `ResolveForkBody` (Konto, Org, Tresor) und `AnchorBody` (Org, Tresor) sind heute
  geteilt. Bekämen sie das Feld, nähmen Org- und Konto-Logs es an, was 3.1 verbietet. Der Tresor bekommt deshalb eigene
  Typen.
- Fehlt `head` in einem Eintrag nach 3.1 mit Version 3, ist er `logs.ErrMalformed` (VL-11).
- **Generation:** Der Hash ist der des genannten Kopfs in dessen eigener Generation (01 GN-4, wie `prev`).
- **Größe:** `HeadRef` belegt 45 bis 53 Byte, mit dem Schlüssel `head` also 50 bis 58 Byte je Eintrag, `null` 6 Byte.
  Die hybride Signatur eines Eintrags braucht allein rund 3,4 KB.

### 3.3 Eintragsversion

Version 3 der Eintragsformate (EV-3) definiert `head` in den fünf Arten. Ein Schreiber benutzt sie nur für diese
Einträge, alles andere behält seine niedrigere Version (EV-1). Ein Client, der Version 3 nicht kennt, hält an einem
solchen Eintrag mit „Update nötig“ (EV-2), nicht mit einem Integritätsalarm. Das Format der Köpfe und der
Item-Blobs ändert sich nicht.

### 3.4 Persönlicher Tresor

Er bleibt ausgenommen, wie bei HD-10. Dort schreibt nur das eigene Konto. Verliert ein Gerät seine Autorität, rotiert
das Konto die Identität. Köpfe der alten Identität warten dann auf einen Kopf der neuen (AN-1), und das rotierende Gerät
vergleicht vorher mit seinem Stand (AN-2, `staleHeads` in core/sync/share.go). Ein Einschub fällt also schon heute auf.
Mit dem Feld käme ein Nachteil: Das `rotate` des persönlichen Tresors entsteht zusammen mit der Kontorotation und liegt
bis zum Hochladen im Journal (05 RB-4, RB-6; `personalRotate` in core/account/ops.go). Ein Kopf eines anderen Geräts
würde es entwerten, mitten in einem Vorgang, der nach einem Diebstahl zügig fertig werden muss.

## 4. Regeln

### 4.1 Im Log (VL-11, VL-12)

- **VL-11:** `head` ist genau in den Einträgen nach 3.1 vorhanden, im persönlichen Tresor nie. Entlang des Logs fällt
  `head.seq` nicht; gleiche Nummer heißt gleicher Hash; `null` steht nur, solange kein früherer Eintrag einen Kopf
  genannt hat (`null` zählt als Nummer −1). Verstoß: `logs.ErrMalformed`.
- **VL-12** (Übergang): Einträge nach 3.1 in Version 1 oder 2, also ohne `head`, sind gültig, solange das Log noch
  keinen Eintrag mit `head` hat, danach nicht mehr (`logs.ErrMalformed`).

Beide Regeln hängen **nur vom Log** ab. Ob es den genannten Kopf gibt, prüft das Log nicht. Das ist Absicht: Ein Streit
über Köpfe darf keinen Entzug ungültig machen, und jeder Prüfer des Logs kommt zum selben Ergebnis, auch einer ohne
Köpfe.

### 4.2 An der Kopfkette (HD-11)

Es zählen die Schranken im benutzbaren Teil des Logs, also vor dem ersten Eintrag, der auf einen Anker wartet (AN-1).
Wartet das Log, werden wie heute keine Köpfe angenommen. Für jede Schranke an Position `q` mit `head = (s, K)`:

- **a (Obergrenze):** Ein Kopf mit einer Position **vor** `q` hat höchstens die Nummer `s`.
- **b (derselbe Kopf):** Der Kopf mit der Nummer `s` hat den Hash `K`.
- **c (vollständig):** Eine Kette wird nur angenommen, wenn sie mindestens bis `s` reicht. Vorher gleicht der Client
  beides ab: Hat er das Log nach den Köpfen (nach)geladen, kennt er vielleicht eine Schranke, deren Kopf neuer ist als
  seine Kopfliste. Dann holt er die Köpfe noch einmal, bevor er „zu kurz“ meldet (P12).

Dass Köpfe **ab** Position `q` eine Nummer über `s` haben, folgt für Clients aus b und c: Ein solcher Kopf enthält über
`vault_log` den Hash der Schranke und die Schranke den Hash von `K`; er kann also kein Vorgänger von `K` sein. Eine
eigene Client-Regel ist dafür nicht nötig. Der Server prüft es trotzdem (4.4), weil er die Verkettung der Hashes nicht
nachrechnet.

Bei mehreren Schranken gelten alle. Weil `s` und `q` gemeinsam steigen, genügt für a je Kopf die erste Schranke nach
seiner Position und für c die letzte Schranke. Das gilt nur, weil VL-11 das Fallen im Log verbietet. Der Client nutzt die
Kurzform nicht: `core/items` prüft jeden Kopf gegen alle Schranken, wie der Server (SY-10), bei dem `s` nach verlorenen
Köpfen fallen kann. `TestModel_Barriers` vergleicht beide Regeln, auch mit fallenden Nummern. Einziger Unterschied: Der
Server lehnt zusätzlich einen Kopf ab, der `K` oder ein Vorgänger ist und trotzdem eine Position ab `q` nennt. Den kann
niemand herstellen (siehe oben).

**Neue Schranke bei schon angenommenen Köpfen.** Der Client kennt nur seinen letzten angenommenen Kopf mit Nummer `n0`,
Hash und Position `p0` (07 §2 `heads`). Das genügt:

| Lage | Prüfung |
|---|---|
| `n0 < s` | die weitere Kette muss über den eigenen Kopf zu `K` führen (HD-2, b, c) |
| `n0 = s` | der eigene Kopf ist `K`, sonst Widerspruch |
| `n0 > s`, `p0 < q` | Widerspruch: ein Kopf nach `K` steht vor der Schranke |
| `n0 > s`, `p0 ≥ q` | der Client kannte die Schranke schon, als er diese Köpfe annahm |

**Es braucht also kein neues Feld im Zustand der Clients.** Die Prüfung läuft auch, wenn keine neuen Köpfe kommen.

**Folgen eines Verstoßes:**

- a oder b: `sync.ErrFork`. Die Köpfe des Tresors stehen, das Log läuft weiter: Entzüge und Rotationen kommen an,
  geschrieben wird nichts. Der Client zeigt den eigenen Kopf, den genannten Kopf und den Unterzeichner der Schranke. Er
  wechselt nie von selbst.
- c: `sync.ErrMissing` („der Server hält Köpfe zurück“), erst nachdem die Köpfe nach dem letzten Abruf des Logs noch
  einmal geholt wurden. Der bisherige Stand bleibt lesbar, wie bei jeder abgelehnten Kette.
- **Die Log-Marke muss trotzdem gespeichert werden.** Heute laufen Log und Köpfe in einem Vorgang, und `Engine.run`
  (core/sync/engine.go) verwirft bei einem Fehler den ganzen neuen Zustand (CS-10). Nach einem Neustart hätte der Client
  die Schranke vergessen, und der Server könnte sie wieder verschweigen. Ein Verstoß gegen HD-11 hält deshalb nur die
  Köpfe an. CS-22 macht es bei einem zu großen Tresor schon genauso.

### 4.3 Beim Schreiben (HD-12)

- **Welcher Kopf:** Der Unterzeichner nennt das **Ende der Kette, die der Server gerade liefert**, nicht seinen zuletzt
  *akzeptierten* Kopf. Dazu gehören auch Köpfe, die auf einen Anker warten. Andernfalls könnte ein Admin niemanden
  entziehen, solange ein Dritter seine Köpfe noch nicht verankert hat.
- **Nennen heißt nicht freigeben.** Wartende Köpfe Dritter warten weiter (AN-1). Anders bei dem, den der Eintrag selbst
  betrifft: Entzug, Herabstufung und Freigabe machen dessen wartende Köpfe schon heute benutzbar (HD-3, `removes` in
  core/sync/authority.go), der Entzug aber nur, wenn er ein Schreibrecht nimmt: Wer es vorher selbst abgegeben hat, dessen
  Köpfe warten auch nach dem Entzug (OI-340). Neu ist, dass es höchstens die bis `K` sind. Der Client zeigt sie deshalb
  auch vor einem Entzug, nicht nur vor einer Freigabe.
- **Was er vorher prüft:** Verkettung ab dem eigenen Kopf, Signatur, Autor, Schreibrecht und Position jedes Kopfs (HD-2,
  HD-3 ohne Anker, HD-4, HD-6), dazu wie heute AN-2 für die eigene abgelöste Identität, und HD-11 gegen **alle**
  Schranken des gültigen Logs, auch die im wartenden Teil. Ein Server ohne Schlüssel eines Schreibers kann ihm so kein
  erfundenes Ende unterschieben. Ohne diese Prüfung legt ein ehrlicher Admin den Tresor selbst lahm: Er bindet ein Ende,
  das kein Client annehmen darf (Gegenprobe in 9.1, P17).
- **Nach einem Fork:** Wer mit `resolve-fork` auflöst, prüft die Kette von B ab dem ersten Kopf. Sein eigener Kopf gehört
  zu A und wird mit dem Wechsel verworfen (FR-10). Köpfe, die A schon ausgeschlossen hatte, zeigt der Client vorher
  (P16), berechnet aus denselben Köpfen wie das genannte Ende; kommt danach etwas hinzu, fragt er neu. Ebenso zeigt er, was
  auf B mit einer abgelösten Identität des eigenen Kontos signiert ist (AN-2). Er verweigert deshalb nicht, sonst käme das
  Gerät nie vom verworfenen Zweig weg.
- **Blobs und Schlüssel** braucht diese Prüfung nicht. Scheitert die inhaltliche Prüfung (HD-5, HD-7, fehlender
  Schlüssel, `items.ErrIntegrity`), sind `revoke`, `rotate`, `set-role` und `resolve-fork` trotzdem möglich, mit einem
  Hinweis. Eine **Freigabe** nicht: Sie sagt, dass der Admin die Köpfe gesehen hat.
- **Scheitert schon die Signaturprüfung**, liegt Unlesbares in der Kette, und wer sie geliefert bekommt, hält an. Ob das
  alle sind, sieht der Admin nicht: Der Server kann sie ihm allein zeigen. Dann hält sein Eintrag die übrigen an. Ein
  Entzug bindet deshalb nur nach ausdrücklicher Bestätigung das gelieferte Ende, nie von selbst (E9). Gefragt
  wird innerhalb des Vorgangs, nachdem der Betroffene sein Schreibrecht am Server verloren hat (4.5). Die Antwort gilt für
  genau dieses Ende und diesen Vorgang. Angeboten wird nur ein Ende, dessen Nummer zu den gelieferten
  Köpfen passt, das hinter dem eigenen akzeptierten Kopf auf derselben Kette liegt und das VL-11 zulässt. Sonst meldet der
  Client, was der Kette fehlt.
- **Leere Kette:** `null`. Danach zählt kein erster Kopf mehr für eine Position vor der Schranke.
- **Mehrere Einträge in einem Vorgang** (Entzug mit Rotation, Übernahme nach einem Fork) nennen denselben Kopf.
- **Freigabe:** Der Eintrag nennt den Kopf aus `VaultMark` (core/sync/release.go), also das letzte Gezeigte. Der
  Client vergleicht auch die gezeigten Einträge und Köpfe: Hält der Server die Rotation eines Kontos bis nach der Anzeige
  zurück, gälte die Freigabe sonst auch für dieses Konto. Hat sich
  die Kette bewegt, lehnt der Server ab, und der Client zeigt die Liste neu.
- **Reihenfolge der Freigabe:** Wartet das Log auf ein Konto, das nicht verankern darf, hilft die Freigabe. Andere
  Einträge gehen trotzdem, auch das eigene `rotate`, das verankert: Die Köpfe sind gegen das ganze gültige Log geprüft.
- **Wartet das Log selbst auf einen Anker**, lässt `vaultRelease` den Kopf heute leer und listet nur Log-Einträge, weil
  Köpfe erst am benutzbaren Log beurteilt werden. Das reicht nicht mehr: `head` muss trotzdem das Kettenende nennen. Der
  Unterzeichner prüft die Köpfe dafür gegen das ganze gültige Log einschließlich des wartenden Teils und zeigt Einträge
  und Köpfe in **einer** Liste. Angenommen wird dabei nichts; das ist eine neue Betriebsart der Prüfung.

### 4.4 Am Server (SY-10)

Der Server prüft wie bisher keine Signaturen und liest keine Inhalte. Der Client gibt zwei Angaben mit: beim Anhängen
eines Eintrags nach 3.1 dessen `head`, bei einem Kopf die Nummer seiner Log-Position. Beides steht schon im Klartext in
den signierten Objekten, der Server erfährt also nichts Neues.

- Einen Eintrag mit `head = (s, K)` nimmt er nur an, wenn die gespeicherte Kette **genau bei `s` endet** und dort `K`
  steht; `null` nur bei leerer Kette.
- Einen Kopf mit Nummer `n` und Position `p` nimmt er nur an, wenn für jede gespeicherte Schranke gilt: `q > p` ⇒
  `n ≤ s`; `n = s` ⇒ Hash `K`; `q ≤ p` ⇒ `n > s`.
- Beide Wege nehmen dieselbe Sperre je Tresor. Eine Ablehnung ist `ErrConflict`, also ein gewöhnlicher verlorener
  Wettlauf: abgleichen, neu bauen, noch einmal.
- Fehlt bei einem Kopf die Position und hat der Tresor eine Schranke, lehnt er ab (Client zu alt).

**Keine Ausnahme nach einem Restore (entschieden, 11.1 F1).** Beim Wiederhochladen (28 RU-3) nennt ein alter Eintrag
einen Kopf, den der Server noch nicht wieder hat. E12 sah dafür einen Schalter des Betreibers vor, mit dem die gespeicherte Kette
kürzer sein darf. Die Nachrechnung spricht **gegen** den Schalter: Mit dem heutigen Wiederhochladen, das nur das Log
kennt, hält er den Tresor dauerhaft an; ohne ihn bleibt der Tresor in jedem gerechneten Fall benutzbar (9.1, P15). Es
gilt nur die strenge Regel.

Immer erlaubt wäre die kürzere Kette ein Fehler: Ein einzelner Admin oder ein fehlerhafter Client könnte dann auch bei
ehrlichem Server einen Kopf nennen, den es nie gab. Nach Regel c stünde der Tresor damit für alle, und weil `head.seq`
nicht fallen darf (VL-11), höbe kein späterer Eintrag das auf.

Falsche Angaben eines Mitglieds helfen ihm nicht: Clients prüfen die signierten Werte. Er kann damit den Tresor
anhalten, so wie er es heute mit unlesbaren Bytes kann.

### 4.5 Reihenfolge beim Entzug (gegen Verhungern)

Heute kann kein Schreiber einen Entzug aufhalten, denn das Log hängt nicht von den Köpfen ab. Mit SY-10 schon: Wer
dauernd Köpfe schreibt, lässt den Eintrag des Admins immer wieder den Wettlauf verlieren. Deshalb:

0. Der Client holt und prüft das Kettenende. Kann der Server die Einträge gar nicht speichern, darf er auch niemanden
   herabstufen lassen.
1. Der Client legt eine Nacharbeit an (05 SH-9), die die Rolle des Betroffenen am Server **dem validierten Log
   angleicht**, gleich wie der Vorgang endet.
2. Er senkt das Schreibrecht des Betroffenen im Server-Spiegel auf `read` (`SetVaultMember`, vorhandener Aufruf), außer
   beim **eigenen** Konto: Wer sich selbst herabstuft oder austritt, könnte sonst den Eintrag nicht mehr anhängen (P14).
3. Er holt das Kettenende noch einmal, signiert und hängt an. Eine beschädigte Kette meldet er erst hier: Nach 2 kann ihr
   Schreiber das Ende nicht mehr verschieben, das der Nutzer bestätigt. Lehnt der Nutzer ab oder endet das Programm
   während der Frage, ist kein Eintrag geschrieben, und die Nacharbeit aus 1 setzt die Rolle aus dem Log. Bei `ErrConflict` beginnt der Vorgang neu,
   höchstens fünfmal, mit neuem Schlüssel und neuen Umschlägen, denn inzwischen können andere Mitglieder dabei sein.
4. Danach wie heute: Umschläge, dann die Nacharbeit aus 1.

Die Nacharbeit aus 1 ist neu. Die heutige (`FollowVaultMember`) wird verworfen, wenn ihr Eintrag nie ankam (`resumeOne`
in core/sync/outbox.go); der Betroffene bliebe dann am Server herabgestuft, obwohl er laut Log schreiben darf. Die neue
gilt so:

- **Kein zweiter Blick ins Log:** Der Server lehnt eine Rolle aus einem älteren Log ab (F2, letzter Punkt). Dafür legt auch
  eine Freigabe an ein Konto diese Nacharbeit an, denn sie hebt die Rolle vor ihrem Eintrag.
- **Sie wartet auf keinen Anker** und zählt wartende Einträge mit. Sonst sperrt sie sich selbst aus: Ein abgebrochener Entzug
  hat einen Admin auf `read` gesenkt, dieser hat inzwischen die Identität gewechselt, das Log wartet auf seinen Anker, und
  den nimmt der Server von ihm nicht mehr an. Gefunden hat das die Simulation in W4.
- **Verliert ein Admin die Admin-Rolle**, gleicht die Nacharbeit den Spiegel **aller** Konten des Tresors an. Seine
  eigenen offenen Nacharbeiten darf er nicht mehr ausführen; niemand sonst weiß von ihnen (P13).
- Lehnt der Server eine Nacharbeit ab, obwohl das eigene Konto laut Log Admin ist, bleibt sie liegen. Ist es laut Log
  kein Admin mehr, entfällt sie.
- Ein Admin, der seine Rolle gerade verliert, kann noch einen Aufruf mit einer alten Rolle unterwegs haben. Deshalb nennt
  jeder Aufruf die Log-Position, aus der die Rolle stammt, und der Server lehnt ältere ab (entschieden, 11.1 F2).

Stört ein **anderer** Schreiber, nennt der Client nach fünf Versuchen dessen Konto; der Admin kann es auf demselben Weg
herabstufen. Das hilft bei einem ehrlichen Server. Ein bösartiger kann jeden Eintrag ohnehin ablehnen.

## 5. Abläufe

„Konflikt“ heißt: Der Server lehnt mit `ErrConflict` ab, der Client gleicht ab und versucht es neu.

| Nr. | Ablauf | Ergebnis |
|---|---|---|
| 1 | Ehrlicher Schreiber hat den Entzug noch nicht gesehen und schreibt an der alten Position | Konflikt; er sieht den Entzug, holt den neuen Schlüssel und versiegelt neu. Kein anderer hat seinen Kopf je gesehen |
| 2 | Sein Kopf kommt **vor** dem Eintrag des Admins an | Der Eintrag des Admins bekommt den Konflikt und nennt beim nächsten Versuch diesen Kopf |
| 3 | Schreiber war länger offline | wie 1. Einen Vorrat offline geschriebener Änderungen gibt es heute nicht: Ohne Server ist die Sitzung nur lesbar (07 CS-19) |
| 4 | Zwei Admins gleichzeitig, verschiedene Einträge | Einer gewinnt die Position im Log. Der andere baut auf dem neuen Log neu und nennt einen Kopf mit gleicher oder höherer Nummer (VL-11) |
| 5 | Zwei Admins entziehen dieselbe Person | wie heute: `revokeRest` hängt nur an, was noch fehlt |
| 6 | Admin mit veraltetem Kopfstand | Er holt das Ende der Kette vor dem Signieren. Tut er es nicht, lehnt der Server ab |
| 7 | Admin kann Inhalte nicht öffnen (fehlender Schlüssel, Richtlinie der Organisation) | Signaturen genügen (4.3); Freigabe nicht möglich |
| 8 | Köpfe eines Dritten warten auf dessen Anker | Der Entzug nennt das Ende samt wartender Köpfe. Sie warten weiter, bis der Dritte verankert, entfernt oder freigegeben wird. Köpfe des Entfernten selbst werden bis zum genannten Kopf gültig, wie heute, aber nicht darüber hinaus |
| 9 | Tresor ohne Köpfe | `null`; der erste Kopf muss an der neuen Position stehen |
| 10 | Rotation bricht nach dem `revoke` ab (RV-7) | Der `revoke` ist schon Schranke. Mitglieder ohne Admin-Recht schreiben danach an seiner Position weiter, das `rotate` des nächsten Admins nennt deren letzten Kopf |
| 11 | Kopf eines Dritten zwischen `revoke` und `rotate` desselben Vorgangs | Konflikt beim `rotate`; der Vorgang beginnt neu, mit neuem Schlüssel. Der `revoke` steht schon und wird nicht wiederholt |
| 12 | Fork des Logs und `resolve-fork` | Der Auflösende nennt das Kettenende auf dem behaltenen Zweig B. Wer von A kommt, verwirft seinen Kopfstand (FR-10) und prüft die Köpfe gegen alle Schranken von B. Schranken von A zählen nicht mehr: Ein Kopf, den nur A ausgeschlossen hatte, kann auf B gültig werden. Der Auflösende sieht ihn vorher (P16) |
| 13 | Freigabe nach einem Fork | wie jede Freigabe auf B; `head.seq` ist nicht kleiner als im `resolve-fork` |
| 14 | Entzogen, wieder aufgenommen | Die alte Schranke gilt weiter: Köpfe aus der ersten Zeit nur bis zu ihr. Ab der neuen Aufnahme schreibt er normal |
| 15 | Server aus Backup, Köpfe verloren | Das Log lässt sich bis vor den ersten Eintrag wieder hochladen, dessen Kopf dem Server fehlt (SY-10). Weiter geht es mit `resolve-fork` oder, sobald es das gibt, mit den Köpfen in ursprünglicher Reihenfolge (OI-300). Siehe unten |
| 16 | Gerät aus dem Konto entfernt (persönlicher Tresor, RB-6) | unverändert, kein Feld (3.4). In geteilten Tresoren nennt das `rotate` des Kontos (RV-2) einen Kopf; der leere Kopf zum Verankern bleibt nötig (AN-2) |
| 17 | Austritt aus der Organisation | Jeder `revoke` in jedem Tresor ist eine eigene Schranke. Bis dahin gilt das Recht (OL-5) |
| 18 | Befristeter Zugriff läuft ab, Break-Glass endet | Der Client eines Admins hängt `revoke` und `rotate` an (15 TG-6), beides mit `head` |
| 19 | Maschine | liest nur, prüft HD-11 wie jeder Client und muss vor dem ersten Eintrag der Version 3 aktualisiert sein |
| 20 | Endgültig gelöschter Eintrag (Purge) | Der Server löscht Blobs, keine Köpfe (TR-5). HD-11 braucht nur Köpfe. HD-5a gilt unverändert |
| 21 | Autor wird aus dem Tresor entfernt oder löscht sein Konto | Seine Köpfe bis zur Schranke bleiben gültig und prüfbar (SH-2, AD-5) |
| 22 | Bösartiger Admin will ehrliche Köpfe abschneiden oder nennt einen erfundenen Kopf | Der ehrliche Server lehnt beides ab. Mit bösartigem Server halten alle an, die die Köpfe schon haben: sichtbar, nicht still |
| 23 | Leser holt das Log, dann ändert sich etwas, dann holt er Köpfe | Nennt ein Kopf eine Position hinter dem geholten Log, lädt der Client das Log **nach** und warnt nicht. Das gibt es seit 04 SY-8 (`recheck` in core/sync). Neu nötig: Bringt das nachgeladene Log eine Schranke hinter dem geholten Kettenende, holt er auch die **Köpfe** noch einmal (P12) |

**Zu 15, dem teuersten Fall.** Heute halten nach einem Restore nur die Geräte an, die schon einen neueren Kopf kannten
(28 RU-6). Stünde im Log des Servers eine Schranke, deren Kopf verloren ist, hielten **alle** an, auch neue Geräte.
Regel c lässt sich nicht weglassen: Ohne sie könnte der Server einem neuen Gerät eine kürzere Kette mit eingeschobenem
Ende zeigen. Entscheidend ist also, dass eine solche Schranke gar nicht erst auf den Server kommt. Gerechnet (9.1):

| Weg | Ergebnis |
|---|---|
| Schalter an, nur das Log wieder hochladen (heutiges `symbolon reupload`) | der Tresor steht **dauerhaft** für alle |
| Schalter an, Log und Köpfe wieder hochladen | kann dauerhaft stehen: Schreibt ein Client mit altem Stand vor dem Hochladen, passt der genannte Kopf nie mehr |
| dasselbe, gewöhnliche Köpfe ruhen, solange der Schalter an ist | kein Stillstand |
| **kein Schalter**, Log und Köpfe in ursprünglicher Reihenfolge | kein Stillstand |
| **kein Schalter**, nur das Log bis vor die erste Schranke mit fehlendem Kopf | der Tresor bleibt benutzbar, Geräte mit neuerem Stand halten an wie heute |
| **kein Schalter**, danach `resolve-fork` (`abandoned.seq = seq` folgt einem Rollback direkt, VL-10) | alle arbeiten weiter, **heute schon möglich** |

Grenze des letzten Wegs: Ein Gerät, das verlorene Köpfe, aber keinen verlorenen Log-Eintrag kennt, bleibt stehen. Sein Log
zeigt keinen Fork, und Köpfe haben keine Auflösung (HD-2). Das ist der heutige Stand (28 RU-6). Weitere Abhilfen:
Point-in-Time-Recovery der Datenbank oder ein neuer Tresor.

## 6. Überholte Schreibvorgänge

Grundsatz: Was der Server bestätigt hat, bleibt. Was er ablehnt, war nie Teil der Kette und wird neu geschrieben oder
dem Nutzer gezeigt.

| Lage beim zweiten Versuch | Verhalten |
|---|---|
| Recht unverändert, Eintrag unverändert | still neu versiegeln: neue Position, neue Epoche, neuer Item-Schlüssel, `prev` vom aktuellen Stand (05 RB-9) |
| Eintrag wurde inzwischen von jemand anderem geändert | wie heute nach einem verlorenen Wettlauf (SY-3): neue Revision auf der fremden; beide bleiben in der Historie |
| neuer Schlüssel noch nicht da (die Umschläge folgen dem Eintrag) | kurz warten, wieder versuchen, dann Meldung; die Eingabe bleibt im Formular |
| Schreibrecht verloren | nicht schreiben. Die App lässt die Eingabe stehen und bietet an, sie als neuen Eintrag im **eigenen** Tresor zu speichern; die CLI sagt, dass nichts gespeichert wurde |

Ebenso: Senkt ein Admin das Recht am Server, bevor sein Eintrag steht (4.5), bekommt der Schreiber „keine Berechtigung“,
obwohl er laut Log noch schreiben darf. Er wartet kurz, gleicht ab und versucht es wieder; danach Meldung wie bei verlorenem
Recht.

Dafür nötig:

- Mehr als zwei Versuche (heute `for range 2` in `writeItemWith`, cmd/symbolon/vaults.go, und `session.write`,
  internal/vaultapp/write.go), mit kurzer Pause. Die Schlüssel lädt die CLI nach einem Konflikt schon heute neu
  (`writeItemWith` ruft `Session.SyncVault` auf).
- Dasselbe für den gebündelten Import (`tryBatch`). Anhänge bleiben nach einem verlorenen Wettlauf unbenutzt liegen
  (AT-6a), das ist unverändert.

**Widerspruch bei schon angenommenen Köpfen** (nur bei bösartigem Server oder bösartigem Admin): Nichts wird automatisch
verworfen. Der Client nennt die Einträge, deren angenommene Revision im genannten Kopf nicht vorkommen kann, soweit er
es weiß, und lässt sie lesen, solange er ihre Blobs hat. Die Apps haben sie in der Offline-Kopie (07 CS-18). Die CLI
hält nur Verweise und kann einen vorenthaltenen Inhalt **nicht** retten. Der Weg heraus ist ein neuer Tresor, wie heute
bei einem Fork der Köpfe (siehe E10).

## 7. Übergang

### 7.1 Zeitpunkt und OI-283 (3)

OI-308 schlägt vor, die Änderung mit der Generation 2 zu bündeln. Davon rät der Entwurf ab:

- Generation 2 kommt, „wenn sie gebraucht wird“. Bis dahin bliebe die Lücke offen.
- Sie ändert das **Konto**-Log (`rekey-authority`, `set-generation`), diese Änderung das **Tresor**-Log. Einträge tragen
  die niedrigste passende Version (EV-1). Ein gemeinsamer Zeitpunkt spart also niemandem ein Update.
- Nach 28 CM-5 werden Formate **vor 1.0** an Ort und Stelle geändert. Danach ist jede Änderung ein echter Umstieg.
- Das Audit (AP 5.1) sollte das endgültige Format prüfen.

Zu **einem** Formatwechsel wird es so: Version 3 gehört zum eingefrorenen Stand von 1.0. Danach ist aus heutiger Sicht
nur noch der Wechsel zur Generation 2 absehbar.

### 7.2 Bestehende Logs

Einträge ohne `head` bleiben lesbar (VL-12). Für sie gilt HD-10 weiter. Der erste schließende Eintrag nach dem Update
trägt `head` und schützt ab dann auch die Vergangenheit: Er legt die ganze Kette davor fest. Umgeschrieben wird nichts.
Wer es sofort will, rotiert den Tresor einmal.

### 7.3 Ältere Clients und gemischte Tresore

- Ein alter Client hält am ersten Eintrag der Version 3 mit „Update nötig“ und benutzt den Tresor ab da nicht mehr
  weiter. Andere Tresore laufen weiter. Danach kann er dort auch nichts mehr anhängen; VL-12 schließt also keinen
  ehrlichen Schreiber aus.
- Solange ein Tresor keinen solchen Eintrag hat, arbeiten alte und neue Clients zusammen.
- **Vor 1.0** genügt ein Release, das Version 3 liest und schreibt. **Nach 1.0** wären es zwei: erst lesen, eine
  angekündigte Frist später schreiben. Kein Client weiß, welche Version die anderen Mitglieder und die Maschinen haben.
- `min_version` (AL-7) hilft nicht, es gilt nur für das eigene Konto. Organisationen können alte Clients mit
  `min_client` (13 PO-5) vorher ausschließen, wenn die Unterstützung als neue Stufe zählt.

### 7.4 Server

- Zuerst der Server, dann die Clients. Die Antwort auf `GetHeads` sagt, dass der Server SY-10 anwendet; alte Server
  ignorieren unbekannte Felder still, darum braucht es dieses Zeichen.
- Fehlt es, hängt der Client **keinen** Eintrag nach 3.1 an und meldet, dass der Server ein Update braucht. Ein Rückfall
  auf das alte Format wäre ein Downgrade, das ein bösartiger Server nach Belieben auslösen könnte. Ein Eintrag mit
  `head` ohne Serverregel würde Clients spalten. Verhindert sind damit bei altem Server Entzug, Herabstufung auf `read`,
  Rotation, Freigabe und Fork-Auflösung, vollständig und vor jeder Änderung (E6).
- **Ein Gerät entfernen** rotiert zuerst das Konto, dann die Tresore. Am alten Server bliebe es dazwischen stehen, und jeder
  verwaltete Tresor wartete für alle Mitglieder auf seinen Anker. Der Client fragt deshalb vorher und lässt es ganz (05 §6).
  Ein Veto gegen einen Notzugriff schickt er trotzdem.
- Migration: `vault_heads` bekommt die Log-Position, `log_entries` Nummer und Hash des genannten Kopfs, alle leer
  erlaubt für Altbestand. Die Trigger der beiden Ketten prüfen SY-10 unter einer Sperre je Tresor. Die Prüfung muss die
  Tabellen **nach** dem Erhalt der Sperre lesen.
- Der Schalter für das Wiederherstellen (E12) wird **nicht** gebaut, siehe 11.1 F1.

### 7.5 Soll HD-10 bleiben?

Nur für alte Einträge. Für einen Eintrag mit `head` bringt der abschließende Kopf nichts mehr: Wer den Eintrag kennt,
ist durch HD-11 geschützt; wer ihn nicht kennt, bekommt auch den Kopf nicht gezeigt. Er kostet aber einen weiteren
Schreibvorgang und erzeugt selbst Konflikte bei Schreibern. `ClosingPosition` zählt künftig nur noch Einträge ohne
`head`, denen kein Eintrag mit `head` folgt: Eine spätere Schranke legt die ganze Kette davor fest. Der leere Kopf zum **Verankern** nach einer Kontorotation (HD-8, AN-2) bleibt; er hat einen anderen Zweck.

### 7.6 Kosten im Betrieb

- Schließende Einträge brauchen vorher die neuen Köpfe seit dem letzten Abgleich, meist keine oder wenige.
- Regel a kostet je Kopf einen Vergleich, wenn man beide Listen gemeinsam durchläuft.
- Konflikte entstehen nur, wenn jemand im selben Moment schreibt, in dem ein Admin entzieht, rotiert oder freigibt.

## 8. Verworfene Alternativen

| Alternative | Warum nicht |
|---|---|
| Nur HD-10, wie heute | Lücke bis zum abschließenden Kopf und bei Vorenthalten; Freigaben gelten für Unbekanntes; der Admin selbst schreibt Eingeschobenes fest |
| Strengere Prüfung im einzelnen Client | spaltet ehrliche Clients (entschieden am 2026-12-22, HD-10) |
| Neue Köpfe für alte Positionen nur zurückhalten, bis ein abschließender Kopf folgt, ohne neues Format | Sicher nur, wenn der abschließende Schreiber genau weiß, welche Köpfe vor dem Entzug da waren. Das weiß nur der Admin im Moment des Entzugs, und nur mit der Serverregel. Der teure Teil bliebe, die signierte Aussage fehlte, und ohne den Admin stünde der Tresor |
| Feld ohne Serverregel (OI-308 wörtlich) | spaltet ehrliche Clients bei jedem Wettlauf (9.1) |
| Serverregel ohne Feld | gegen einen bösartigen Server wirkungslos |
| Log-Eintrag ungültig, wenn der Kopf nicht passt | Die Gültigkeit des Logs hinge vom Kopfstand des Prüfers ab; ein Streit über Köpfe könnte einen Entzug aufheben |
| Köpfe nach `K` automatisch zurücknehmen | Alle kämen zum selben Ergebnis, aber jeder Admin könnte zusammen mit dem Server bestätigte Änderungen anderer still verschwinden lassen und Clients hinter ihren Stand zurückdrehen |
| Jeder Log-Eintrag nennt einen Kopf | Aufnahmen und Anker stünden ohne Nutzen im Wettlauf mit Schreibern |
| Köpfe und Log zu einer Kette verschmelzen | sauberste Ordnung, aber neues Format für alles, Schreiber und Admins immer im Wettlauf, Umbau von Server, Forks und Speicher |
| Entzug, Rotation und abschließender Kopf in einem Serveraufruf | nützlich gegen abgebrochene Vorgänge, bindet aber nur einen ehrlichen Server. Kann später ohne Formatänderung dazukommen |
| `null` auch für „kenne ich nicht“ | siehe 10, P2 |
| Köpfe im Transparenz-Log bezeugen | verrät Zahl und Zeit der Änderungen je Tresor, braucht Zeugen und löst den Wettlauf nicht |

## 9. Nachweise und Umfang

### 9.1 Wegwerf-Modell

Für diesen Entwurf wurden zwei kleine Go-Programme außerhalb des Repos geschrieben. Sie rechnen mit abstrakten Hashes und
Rollen, ohne echte Kryptografie, und benutzen **keinen** Produktcode. Das zweite entstand in W1 für die Fälle, die beim
ersten offen waren.

#### Erster Durchgang (Entwurf 2)

**Ehrlicher Server.** Zufällige Abläufe mit fünf Konten zu je ein bis zwei Geräten: zwei Admins, drei Schreiber; Entzug,
Rotation (auch abgebrochen), Herabstufung, Aufnahme, Freigabe, Schreiben, Abgleich; jeder Aufruf ein eigener Schritt,
Spiegeländerungen teils verspätet. Gesucht wurde nach Clients, die anhalten, nach verschiedenen Endständen und nach
verlorenen bestätigten Schreibvorgängen (Z5).

| Variante | Läufe | Ergebnis |
|---|---|---|
| Regeln aus Abschnitt 4 | 175 388 (28 Mio. Schritte) | **kein Verstoß** |
| ohne Prüfung beim Anhängen des Eintrags | abgebrochen nach 2 974 | 2 001 Verstöße |
| ohne Prüfung beim Kopf | abgebrochen nach 2 664 | 2 001 Verstöße |
| ganz ohne Serverregel (OI-308 wörtlich) | abgebrochen nach 2 240 | 2 001 Verstöße |

**Bösartiger Server.** Vollständige Suche in kleinen Grenzen: ein Admin, ein Schreiber, ein neues Gerät; der Server
zeigt jedem jedes gültige Paar aus Log und Kette, hat den Schlüssel des Entfernten und signiert bis zu drei Köpfe an
beliebiger Stelle. Geprüft wurden Z1 bis Z3; Z4 folgt im Ablauf mit Freigabe aus Z1.

| Variante | Grenze (Köpfe des Angreifers / Schreibvorgänge) | Ergebnis |
|---|---|---|
| Entzug und Rotation | 3 / 1 und 2 / 2 | 266 871 und 167 721 Zustände, vollständig, **kein Verstoß** |
| dasselbe, leerer Tresor | 3 / 2 | 588 798, vollständig, kein Verstoß |
| Herabstufung auf `read` | 3 / 2 | 850 127, vollständig, kein Verstoß |
| Entzug, neue Aufnahme, Rotation | 1 / 2 | 69 294, vollständig, kein Verstoß |
| Freigabe wartender Köpfe | 3 / 2 | 238 280, vollständig, kein Verstoß |
| heutiger Stand (HD-10), Entzug und Freigabe | 2 / 1 | Verstöße gegen Z1 bei allen drei Clients |
| ohne Regel a, ohne b, ohne c (je einzeln) | 2 / 1 | Verstöße; jede der drei Regeln ist nötig |

Dazu: Die Prüfung nur mit dem letzten angenommenen Kopf (4.2) stimmte in allen Läufen mit einer vollständigen Prüfung ab
dem ersten Kopf überein. Nach einem simulierten Restore nahm der Server alte Einträge und Köpfe wieder an, und danach
lief der Tresor weiter; ohne die Köpfe standen auch neue Geräte (Ablauf 15). Eine Überschlagsrechnung zum Verhungern:
Kommen im Mittel drei fremde Köpfe je Versuch des Admins dazwischen, gelingt der Entzug in fünf Versuchen nur in etwa
23 von 100 Fällen.

#### Zweiter Durchgang (W1): bösartiger Server

Vollständige Suche: Der Server zeigt jedem Client jedes gültige Paar aus Log und Kette, besitzt die Schlüssel des
Entfernten oder eine abgelöste Identität und signiert damit an beliebiger Stelle. Clients: ein oder zwei Admins, ein
Schreiber `W`, ein frisches Gerät. Geprüft: Z1 bis Z4, P10 und dass kein ehrlicher Admin eine Schranke signiert, die
keine Kette erfüllt. Grenze = Schreibvorgänge von `W` / Köpfe des Angreifers. „Abgebrochen“ heißt: bei 9 Mio. Zuständen
beendet, bis dahin ohne Verstoß.

| Fall | Grenze | Zustände | Ergebnis |
|---|---|---|---|
| ein Admin: `revoke`, `rotate` | 1 / 3 | 814 508 | vollständig, kein Verstoß |
| dasselbe, leerer Tresor (`null`) | 1 / 3 | 372 836 | vollständig, kein Verstoß |
| zwei Admins: `revoke` + `rotate`, `rotate` | 1 / 2 | 5 377 300 | vollständig, kein Verstoß |
| zwei Admins: `revoke`, `set-role` auf `read` | 1 / 2 | 793 071 | vollständig, kein Verstoß |
| Fork des Logs mit `resolve-fork` | 1 / 1 | 8 063 638 | vollständig, kein Verstoß |
| dasselbe | 0 / 2, 1 / 2 | 9 000 000 | **abgebrochen** |
| Fork, `revoke` + `rotate` gegen `set-role` | 1 / 1 | 9 000 000 | **abgebrochen** |
| ein Admin mit altem Client ohne `head` | 1 / 1 | 450 423 | vollständig, kein Verstoß |
| ein Client fällt auf Einträge ohne `head` zurück (VL-12) | 0 / 1 | 2 455 | vollständig, kein Verstoß |
| Freigabe, während das Log wartet | 1 / 3 | 2 390 832 | vollständig, kein Verstoß |
| dasselbe, der Server legt auch ungültige Köpfe ab | 1 / 2 | 472 170 | vollständig, kein Verstoß |
| dasselbe, dazu ein gefälschter Log-Eintrag der abgelösten Identität | 1 / 2 | 6 734 321 | vollständig, kein Verstoß |
| bösartiger Admin hängt ein `rotate` mit beliebigem `head` an (VL-11) | 1 / 1 | 48 344 | vollständig, kein Verstoß |

Gegenproben, die alle einen Verstoß fanden: ohne a, ohne b, ohne c (je bei einem Admin, zwei Admins, Fork und Freigabe);
Log-Marke nach einem Widerspruch nicht gespeichert; `resolve-fork` ohne `head`; Freigabe ohne `head`; Unterzeichner nennt
ein ungeprüftes Ende; ohne VL-11; ohne VL-12.

#### Zweiter Durchgang (W1): ehrlicher Server

Vollständige Suche über alle Reihenfolgen der Serveraufrufe, dazu rückwärts: Ist von jedem Zustand ein guter Endzustand
erreichbar? Alle Läufe sind vollständig.

| Fall | Zustände | Ergebnis | Gegenproben (alle mit Verstoß) |
|---|---|---|---|
| Wettlauf, strenge Regel „genau bei `s`“ | 40 974 | kein Verstoß | ohne Prüfung beim Eintrag, ohne Prüfung beim Kopf, ohne SY-10 |
| Ablauf 23 | 21 199 | kein Verstoß | Log nicht nachladen; Köpfe danach nicht noch einmal holen |
| Einträge ohne `head` neben neuen (VL-12) | 95 989 | kein Verstoß | ohne Prüfung beim Kopf |
| Freigabe, während das Log wartet | 5 796 | kein Verstoß | nur den selbst akzeptierten Kopf nennen (Stillstand); ohne Prüfung beim Eintrag |
| Admin stuft sich selbst herab, rotiert, wird freigegeben | 1 480 | kein Verstoß | auch die eigene Rolle vorab senken (Stillstand) |
| 4.5, `revoke`, zwei Abbrüche an beliebiger Stelle | 12 080 | kein Verstoß | heutige Nacharbeit |
| 4.5, zwei Admins, `set-role` gegen `set-role`, ein Abbruch | 4 398 | kein Verstoß | heutige Nacharbeit; kein zweiter Blick ins Log |
| 4.5, `revoke` gegen `grant`, ein Abbruch | 6 663 | kein Verstoß | kein zweiter Blick ins Log |
| 4.5, ein Admin entzieht den anderen, ein Abbruch | 3 393 | kein Verstoß | nur den Betroffenen angleichen |

Restore (Ablauf 15), je vollständig: Schalter und nur das Log 4 228 Zustände, **Stillstand**; Schalter, Log und Köpfe:
**Stillstand möglich**; dasselbe mit ruhenden gewöhnlichen Köpfen 97 014, kein Stillstand; kein Schalter, Log und Köpfe
17 720, kein Schalter, nur Log 402, kein Schalter mit `resolve-fork` 888: kein Stillstand.

Zufällige Abläufe (fünf Clients, zwei bis drei Admins, alte Clients, Kontorotation, bis zu drei Abbrüche), je 200 Sekunden.
Kein Lauf fand eine Spaltung oder einen verlorenen Schreibvorgang. Falsch war in einzelnen Läufen der Server-Spiegel oder,
als Folge davon, ein Schreiber, der laut Log schreiben darf und am Server nicht kann:

| Nacharbeit | Selbstaustritt eines Admins mit zwei Geräten | Läufe | Verstöße |
|---|---|---|---|
| wie in 4.5 | nein | 5 877 947 | 127 |
| dazu: Server merkt sich die Log-Position (F2) | nein | 3 998 283 | **0** |
| dazu: Server merkt sich die Log-Position (F2) | ja | 5 271 661 | 3 |
| dazu: zwei Durchgänge im Client (F2) | nein | 5 439 550 | **0** |
| dazu: zwei Durchgänge im Client (F2) | ja | 5 670 763 | 9 |

Die drei Verstöße der dritten Zeile sind der Rest aus 11.1 F2. Gegenproben mit Verstoß: ohne Prüfung beim Eintrag, ohne
Prüfung beim Kopf, ohne SY-10, ohne erneutes Holen der Köpfe, heutige Nacharbeit, kein zweiter Blick ins Log.

#### Nicht geprüft

Kryptografie; Kontorotationen mehrerer Konten zugleich; mehr als ein Fork; Quoren; Blobs, Schlüssel und Umschläge; echte
Datenbanksperren; Fork und wartendes Log zusammen; größere Grenzen als angegeben. Zustände werden über einen 64-Bit-Hash
wiedererkannt: Die Wahrscheinlichkeit, einen zu übersehen, liegt bei 9 Mio. Zuständen unter 3 zu 1 Million. Das Modell ist
ein Suchwerkzeug, kein Beweis.

### 9.2 Formales Modell (M20)

`spec/formal/m20-head-binding.pv`, Form wie M17: begrenzte Formen, der Server ist das Netz, die Schlüssel des Entfernten
und eine abgelöste Identität des Admins sind bekannt. Einzelheiten in spec/formal/README.md.

- Bewiesen: Z1 und Z4 (nimmt ein Prüfer mit `E` einen Kopf für eine frühere Position an, dann hat der Admin ihn vor `E`
  gesehen), Z2, Z3, und dass ein Eintrag einer abgelösten Identität erst mit deren Anker als Schranke zählt.
- Gegenproben mit gefundenem Angriff: ohne a, ohne b, ohne c, `null` als „unbekannt“, Eintrag ohne `head`, Schranke einer
  abgelösten Identität zählt sofort.
- Als Grenze festgehalten: Prüfer ohne `E`, bösartiger Admin.
- M17 rechnet die Freigabe jetzt für Org- und Tresor-Log, im Tresor mit `head`. M5 und M13 behandeln keine Köpfe und
  bleiben, wie sie sind.
- Z5 ist eine Aussage über Nebenläufigkeit und passt nicht zu ProVerif. Dafür dienen die Tests unten.

### 9.3 Tests

- **Nebenläufigkeit:** Das Wegwerf-Modell als Eigenschaftstest gegen die echte `Engine` und `testing/harness/memserver`
  (umgesetzt als Simulation, `testing/harness/simulation_test.go`), ehrlich und bösartig; dazu derselbe Wettlauf gegen echtes
  Postgres.
- **core/logs:** `head` fehlt, ist zu viel, ist `null` nach einem Kopf, fällt, gleiche Nummer mit anderem Hash; alte
  Einträge vor und nach dem ersten neuen; persönlicher Tresor; `set-role` auf jede Rolle; Version zu niedrig.
- **core/items:** jede Zeile der Tabelle in 4.2; mehrere Schranken; Kette endet genau an `s`; Kette zu kurz; Schranke
  kommt ohne neue Köpfe; leere Kette; gelöschte Einträge (HD-5a) über eine Schranke hinweg.
- **core/sync:** Entzug, Rotation, Freigabe, Fork je mit Konflikt vor jedem Schritt; wartende Köpfe Dritter und des
  Entfernten; Freigabe, während auch das Log wartet; Marke bleibt nach einem Widerspruch auch nach Neustart; Server ohne
  SY-10; Abbruch an jeder Stelle von 4.5; Nachladen des Logs (Ablauf 23).
- **Server:** beide Reihenfolgen des Wettlaufs, Altbestand ohne Angaben, Kopf ohne Position, erfundener Kopf hinter dem
  Ende der Kette, zwei gleichzeitige Transaktionen je Tresor, Wiederhochladen bis vor eine Schranke mit fehlendem Kopf.
- **Angriffsmatrix (06):** Einschub nach dem Entzug, nach der Freigabe, erster Kopf im leeren Tresor, zu kurze Kette für
  ein neues Gerät, vorenthaltener Entzug mit späterem Widerspruch, abgeschnittene ehrliche Köpfe (hält an, nicht still).
- **Testvektoren:** neue Datei `vault-log.json`: je Eintragsart Kodierung, Hash und Signatur in Version 3, mit `HeadRef`
  und mit `null`; dazu Paare aus Log und Kette mit erwartetem Ergebnis (angenommen, Widerspruch, zu kurz).

### 9.4 Umfang in Wellen

| Welle | Inhalt | Pakete |
|---|---|---|
| W0 Vorarbeiten | erledigt, siehe unten | `core/logs`, `core/sync` |
| W1 Spec und Modell | erledigt | `spec/`, `spec/formal` |
| W2 Prüfen | erledigt, siehe unten: Version 3, VL-11, VL-12, HD-11, Testvektoren; noch schreibt niemand das Feld | `core/logs`, `core/items`, `core/sync` (Adapter, Marke, Nachladen) |
| W3 Server | erledigt: Migration, SY-10, API-Felder, Rolle mit Log-Position | `api`, `server`, `core/client`, `testing/harness/memserver` |
| W4 Schreiben | erledigt, siehe unten: Kettenende, Wiederholung, Reihenfolge 4.5, Freigabe, Fork, HD-10 nur für Altbestand | `core/sync`, `internal/devicelayer`, `core/machine` (nur Tests) |
| W5 Oberfläche | erledigt, siehe unten: Wiederholung beim Schreiben, Meldungen, behaltene Eingaben, Widerspruch anzeigen | `cmd/symbolon`, `internal/vaultapp`, `mobile`, `ui`, `android` |
| W6 Abschluss | erledigt, siehe unten: Abgleich mit 9.3, Eigenschaftstest gegen Z1 bis Z5, Bedrohungsmodell, Betriebs- und Nutzerdoku | `testing/harness`, `core/sync` (nur Tests), `spec/`, `docs/` |

W2 und W3 sind unabhängig voneinander. W4 braucht W0, W2 und W3 und geht erst mit W5 in ein Release. W4 ist der größte
Teil, W2 der heikelste. **W2 geht nicht ohne W4 in ein Release:** Sobald ein anderer Client `head` schreibt, lehnt VL-12
jeden Eintrag nach 3.1 ohne `head` ab, und ein W2-Client könnte in diesem Tresor nicht mehr entziehen oder rotieren.

#### W0: Vorarbeiten ohne Verhaltensänderung (erledigt)

Umgesetzt am 2026-12-23 auf dem Stand mit Simulation und SY-9 (stored.go, written.go, recheck.go). Die Punkte sind an
diesem Stand neu geprüft.

1. **Ein Weg für einen eigenen Tresor-Log-Eintrag** (core/sync/vaultwrite.go): `vaultChange` baut die Einträge auf einer
   Probekopie, `upload` speichert die Nacharbeiten, lädt hoch, liest zurück und führt die Nacharbeiten aus,
   `againOnConflict` wiederholt nach einem verlorenen Wettlauf. Ihn benutzen Freigabe an Konten, Entzug, Rotation,
   Notzugriff, Freigabe wartender Einträge, Fork-Auflösung und die Rotation des persönlichen Tresors. Für W4:
   - Das Kettenende gehört in `vaultChange` und wird vor dem ersten `add` geholt. Es gilt für alle Einträge des Vorgangs.
   - Heute wiederholen nur `Revoke` und `CompleteVaultRotation`, je einmal. Die anderen melden `ErrConflict` sofort. W4
     erhöht auf fünf und nimmt die übrigen Vorgänge mit Kopf dazu. Eine Freigabe wiederholt sich nie von selbst (4.3).
   - Zwei Unterschiede sind Felder: `unrecorded` (Notzugriff: keine Nacharbeit, also kein Speichern vor dem Hochladen) und
     `switches` (Fork-Auflösung: Der Vorgang setzt die Marke selbst und liest ohne Abgleich zurück).
   - Eigene Wege behalten `CreateVault` (neuer Tresor, kein Wettlauf, kein `head`) und `AppendVault` (Einträge, die das
     Gerät vorher signiert hat, heute für den persönlichen Tresor). Sie teilen nur die Reihenfolge (`send`). Signiert
     künftig jemand dort einen Eintrag nach 3.1 für einen geteilten Tresor, fehlt ihm das Kettenende.
   - org.go und resolve.go gehören nicht dazu: org.go schreibt das Org-Log, resolve.go das Konto-Log.
2. **Ein Weg für Zustand, der trotz Fehler gespeichert wird:** `persist` (core/sync/engine.go), benutzt von `stage`,
   `noteWritten` und `persistAlarm`. `run` verwirft sonst alles. 4.2 (Log-Marke) und 4.5 (Nacharbeit) nehmen denselben Weg.
3. **`GetHeads` gibt `HeadPage{Records [][]byte}` zurück.** W3 ergänzt dort das Zeichen für SY-10.
4. **Echtes `Clone` für Logs** (core/logs/clone.go), wo nur kopiert wird: beim Vorrücken der Kopie und beim Fork. Die übrigen
   Stellen spielen das Log absichtlich neu ab und prüfen den Fehler: Dabei werden die Logs der Unterzeichner geholt und
   AN-1 neu bewertet. Ein `Clone` wäre dort eine Verhaltensänderung.
5. **`TestCloneIndependent`** füllt den Zustand per Reflection und meldet jeden geteilten Speicher; ein neues Feld fällt von
   selbst auf. Gefunden und behoben: Die Kopie teilte die Tags des Transparenz-Logs mit dem gespeicherten Zustand, sodass
   eine Änderung einen gescheiterten Vorgang überlebte (07 CS-10).
6. **`logs.CheckedBody`** dekodiert den Body eines schon validierten Eintrags und bricht bei verletzter Invariante ab. Einige
   Stellen bleiben absichtlich tolerant, weil sie ungeprüfte oder fremde Einträge lesen.
7. **Einordnungstests:** Jede Eintragsart des Tresor-Logs braucht eine ausdrückliche Zeile zu `closes`, `effect`, `additions`
   und `droppableTypes` (core/logs) sowie `removes` (core/sync). Eine neue Art ohne Zeile schlägt fehl.

Dabei gefunden, nach W0 in eigenen Commits behoben:

- Verwarf der Server eine Org-Freigabe, während das Org-Log wartete, meldete `ReleaseOrg` nur das Warten statt
  `ErrNotStored` (04 SY-9), und die Oberflächen zeigten die Konten als freigegeben an (`TestDroppedWhileOrgWaits`). Wartete
  das Org-Log nach dem Hochladen, blieben außerdem die Nacharbeiten bis zum Anker liegen: Ein entferntes Mitglied behielt
  so lange seine Rolle am Server (05 SH-9, `TestOrgWaitsAfterUpload`). Org-Einträge gehen jetzt auch durch `send`.
- Lag die Marke über der Kopie und scheiterte das Holen eines Unterzeichner-Logs, meldete der Abgleich `logs.ErrChain`
  statt des Netzfehlers. Angenommen wurde auch damals nichts (04 SY-8, `TestReplayBelowMark`).

#### W2: Prüfen (erledigt)

Umgesetzt am 2026-12-23. Abweichungen vom Entwurf, jeweils mit Grund; der Text darunter ist angepasst:

- **`logs.Barrier` trägt ein `HeadBinding`** statt `*HeadRef`: ein Wert, den `Clone` nicht teilen kann. `HeadBinding`
  selbst ist aus demselben Grund ein Wert mit Zustand statt eines Zeigers.
- **`WriteAuthority.Barriers` gibt einen Fehler zurück.** Ohne validiertes Log ist „keine Schranke“ die falsche Antwort.
- **Regel a und b laufen vor den Blobs, nicht in `checkOrder`:** gleich nach Signatur und Position des Kopfes. Sonst könnte der
  Server einen Widerspruch hinter einem fehlenden Blob verstecken (`ErrMissing` statt `ErrFork`).
- **`AcceptPart`:** Der Abgleich nimmt eine Kette manchmal in zwei Teilen an (eigene Köpfe von vor einer Rotation, AN-2). Der
  erste Teil darf vor dem genannten Kopf enden, die ganze Kette nicht.
- **Schreiber prüfen selbst:** `WriteHead` vergleicht den akzeptierten Kopf vor dem ersten Hochladen mit den Schranken.
  Widerspruch ist `ErrFork`, eine weitergelaufene Kette `ErrConflict`.
- **Nach dem Hochladen kein `ErrConflict`:** Kommt der Abgleich nach einem eigenen Kopf nach fünf Runden nicht zu Ende, ist
  das ein eigener Fehler. Die Aufrufer schreiben bei `ErrConflict` neu, die Änderung stünde sonst doppelt im Tresor.
- **VL-12 beim eigenen Schreiben** ist bis W4 `logs.ErrUnsupportedVersion` („Update nötig“), nicht `ErrMalformed`. Vor dem
  Hochladen, der Tresor bleibt heil.
- **FR-9 im selben Vorgang:** Hat der Abgleich vorher eigene Einträge eines verworfenen Kontozweigs fallen gelassen, bleibt
  auch das gespeichert. Die Marke läge sonst auf dem neuen Zweig, und das Verwerfen würde nie gemeldet.
- **`head` in `grant` und anderen Arten, die den Schlüssel nicht kennen,** ist LV-3, nicht VL-11. Der Fehler ist derselbe.

Grenzen, die W4 und W5 kennen müssen:

- `Engine.Sync` bricht wie bisher beim ersten Tresor mit einem Fehler ab. Die Clients gleichen je Tresor ab.
- `AcceptSnapshot` sieht nur einen Kopf. Ob ein späterer Kopf über `K` führt, kann es nicht prüfen; der Produktcode benutzt
  es nicht.

**Typen (core/logs).** Der Schlüssel heißt überall `head`, Kodierung in kanonischer Reihenfolge `seq`, `hash`.

```go
type HeadRef struct {
    Seq  uint64 `cbor:"seq"`
    Hash Hash   `cbor:"hash"`
}
// HeadBinding ist das Feld head: fehlt (Nullwert), null (leere Kette) oder ein Kopf.
type HeadBinding struct { … } // Wert mit Zustand, ohne Zeiger; NoHead() und BindHead(HeadRef) bauen ihn
func (h HeadBinding) IsZero() bool                  // !present; für omitzero
func (h HeadBinding) MarshalCBOR() ([]byte, error)  // f6 oder die Kodierung von HeadRef
func (h *HeadBinding) UnmarshalCBOR(b []byte) error // f6 → null, sonst cbor.Unmarshal in HeadRef (streng)
```

- `RevokeBody`, `VaultRotateBody` und `VaultSetRoleBody` bekommen `Head HeadBinding` mit dem Tag `cbor:"head,omitzero"`. Dazu neu
  `VaultResolveForkBody{Abandoned, Head}` und `VaultAnchorBody{Release, Head}`. `ResolveForkBody` und `AnchorBody` bleiben
  für Konto und Org ohne Feld. Alle Stellen, die Tresor-Einträge dieser zwei Arten lesen, stellen um, darunter
  `chain.resolutionOf` (core/logs/fork.go), das Logs beider Sorten bedient, sowie resolve.go, logfork.go, release.go und
  authority.go in core/sync.
- `Version = 3`; fünf Zeilen in `additions`: `{KindVault, T, "head", 3}` für `revoke`, `rotate`, `set-role`,
  `resolve-fork`, `anchor`. Damit ist `head` in Version 1 oder 2 `logs.ErrMalformed` (EV-2) und in Org- und Konto-Logs ein
  unbekannter Schlüssel, ebenfalls `logs.ErrMalformed`.
- Einträge ohne `head` behalten ihre Bytes, bestehende Testvektoren ändern sich nicht.

**Regeln im Log.** In dieser Reihenfolge, Fehler je `logs.ErrMalformed`:

| Prüfung | Regel |
|---|---|
| `head` vorhanden, aber persönlicher Tresor oder Eintrag nicht nach 3.1 | VL-11 |
| `head` fehlt in einem Eintrag nach 3.1 mit `v ≥ 3` (außer im persönlichen Tresor) | VL-11 |
| `head` fehlt in einem Eintrag nach 3.1, und ein früherer Eintrag hat `head` | VL-12 |
| `head = null` nach einem Eintrag, der einen Kopf nennt | VL-11 |
| `head.seq` kleiner als im letzten Eintrag mit `head`, oder gleich mit anderem Hash | VL-11 |

`VaultLog` gibt die Schranken des benutzbaren Teils heraus: `Barriers() []Barrier` mit `Barrier{Seq uint64; Head HeadBinding}`
(`NoHead()` = leere Kette), sortiert. `ClosingPosition` überspringt Einträge mit `head` und alles davor.

**Regeln an der Kette (core/items).** `WriteAuthority` bekommt `Barriers(vault ID) ([]Barrier, error)`. `VaultState` prüft
jeden neuen Kopf vor seinen Blobs (a, b) und nach dem letzten c; dazu die Tabelle aus 4.2 für den schon akzeptierten Kopf, auch
ohne neue Köpfe und bei `AcceptSnapshot`.

| Verstoß | core/items | core/sync | Folge |
|---|---|---|---|
| a, b, Tabelle in 4.2 | `items.ErrFork` | `sync.ErrFork` | Köpfe des Tresors stehen, Log läuft weiter |
| c | `items.ErrMissing` | `sync.ErrMissing` | wie oben, der alte Stand bleibt lesbar |

Der Fehler trägt als Ursache `items.BarrierError{Barrier, Head, Empty, Own}` für die Anzeige: `Head` ist der Kopf, der
widerspricht, oder das Ende der zu kurzen Kette, `Own` sagt, ob er schon akzeptiert war.

**core/sync.** Log-Marke und Log-Kopie werden gespeichert, auch wenn danach HD-11 verletzt ist (07 CS-10, W0 Punkt 2). Bei c
und einem Log, das nach den Köpfen geladen wurde: Köpfe ab dem eigenen Kopf noch einmal holen, höchstens fünfmal im selben
Vorgang. Danach, wenn sich das Log jedes Mal weiter bewegt hat, `ErrConflict` („noch einmal versuchen“) statt `ErrMissing`.

**Testvektoren** `spec/test-vectors/vault-log.json` nach 9.3.

#### W3: Server (erledigt)

Umgesetzt am 2026-12-23. Abweichungen vom Entwurf, unten schon eingearbeitet:

- **Fehlercode `23505` statt `SY001`.** `SY001` kommt beim Client als `ErrSequence` an, nicht als `ErrConflict` (4.4).
- **Alle Schranken zählen**, nicht nur die beiden um `p`. Hat ein Server Köpfe verloren, kann `s` entlang des Logs fallen;
  der Zufallslauf der gemeinsamen Fälle fand genau das. Auch mit 5 000 Schranken kostet es unter 1 ms je Kopf.
- **`HeadBinding` ohne `empty`:** Eine fehlende `seq` heißt „leere Kette“. So lässt sich keine widersprüchliche Angabe bilden.
- **Zuerst die Kontozeile, dann die Sperre** der Ketten, wie beim Löschen eines Kontos. Sonst verklemmen sich beide.
- **Rolle ohne Position** (alter Client): angenommen, solange kein Eintrag des Tresors einen Kopf nennt; sie zählt als letzte
  gespeicherte Position. Danach abgelehnt.
- **`sync.ErrMirror`:** Hat ein anderer Admin die Rolle inzwischen von einer späteren Position gesetzt, läuft der Vorgang nicht
  noch einmal. Sonst widerriefe ein Entzug eine neue Freigabe. W4 baut darauf auf.

memserver und echter Server entscheiden dieselben Fälle: `testing/harness/headcases`.

**API** (nur neue Felder):

```proto
// Der Kopf, den ein schließender Eintrag nennt (04 SY-10). Der Client übernimmt ihn aus dem signierten Eintrag.
message HeadBinding {
  optional uint64 seq = 1;    // fehlt: null, die Kette ist leer; dann ist auch hash leer
  bytes hash = 2;             // sonst 32 Byte
}
message AppendVaultLogEntryRequest { …; HeadBinding head = 3; }       // fehlt: Eintrag ohne head
message PutHeadRequest             { …; optional uint64 log_seq = 6; } // head.vault_log.seq
message GetHeadsResponse           { …; bool binds_heads = 3; }        // der Server wendet SY-10 an
```

`log_seq` schickt der Client ab W3 bei **jedem** Kopf. `Append` (core/sync/transport.go) bekommt `Head logs.HeadBinding`,
`HeadAppend` bekommt `LogSeq uint64`, `HeadPage` bekommt `Binds bool`.

**Migration** 00041:

```sql
alter table app.vault_heads add column log_seq bigint check (log_seq >= 0);  -- null: Altbestand
alter table app.log_entries
  add column bound_seq  bigint,                                              -- null: kein head; -1: leere Kette
  add column bound_hash bytea,
  add constraint log_entries_bound check (
    (bound_seq is null and bound_hash is null)
    or (log_kind = 'vault' and bound_seq = -1 and bound_hash is null)
    or (log_kind = 'vault' and bound_seq >= 0 and octet_length(bound_hash) = 32));
create index log_entries_bound_idx on app.log_entries (log_id, seq) where bound_seq is not null;
```

Beide Trigger nehmen für einen Tresor zuerst `pg_advisory_xact_lock(hashtextextended('vault-chain:' || id::text, 0))` und
lesen **danach** (Funktion `volatile`, Isolation „read committed“ wie heute: Jede Anweisung sieht dann den Stand nach der
Sperre).

- `check_log_chain`, wenn `bound_seq` gesetzt ist: höchster Kopf des Tresors hat `seq = bound_seq` und
  `head_hash = bound_hash`; bei `-1` gibt es keinen.
- `check_head_chain`, wenn der Tresor einen Eintrag mit `bound_seq` hat: `log_seq` ist gesetzt; für jeden solchen Eintrag
  an Position `q` gilt `q > log_seq ⇒ seq ≤ bound_seq`, `seq = bound_seq ⇒ head_hash = bound_hash` und
  `q ≤ log_seq ⇒ seq > bound_seq`.
- Verstoß: `23505` wie bei einer belegten Position, also `ErrConflict` am Server und beim Client. Kein eigener Fehler: Er verriete nichts
  Nützliches, denn der Client gleicht in jedem Fall ab.

Der Server liest die signierten Objekte nicht. Falsche Angaben schaden nur dem Tresor des Mitglieds, das sie macht (4.4).
Der memserver bildet dieselben Prüfungen nach. **Nicht in W3:** der Schalter aus E12 (F1).

**Rolle mit Log-Position (F2):** `SetVaultMemberRequest` bekommt `log_seq`. Der Server merkt sich je Tresor und Konto die
Position der letzten angenommenen Änderung, auch für entfernte Konten, und lehnt eine ältere sowie eine hinter dem letzten
gespeicherten Eintrag mit `23505` ab; eine gleiche nimmt er an. Der memserver bildet das nach.

#### W4: Schreiben (erledigt)

Umgesetzt am 2026-12-23: `core/sync/bind.go` (Kettenende, Wiederholung), `core/sync/mirror.go` (Rolle am Server), dazu
rotation.go, access.go, share.go, release.go, logfork.go und reupload.go. Abweichungen, oben eingearbeitet: 4.3 (wartendes Log,
beschädigte Kette), 4.5 (Reihenfolge, neuer Schlüssel je Versuch, kein zweiter Blick, kein Warten auf Anker), 7.4 (Gerät
entfernen). Außerdem:

- **Ein Kopf, dessen Schreiber dem Server einen falschen Hash genannt hat:** Bestätigt ein Admin dieses Ende, steht der Tresor
  danach an der Schranke statt an der Kette. Schlechter wird es dadurch nicht, der Weg heraus ist OI-335.
- **Zeigt der Server ein verkürztes Log,** folgt die Nacharbeit dem gezeigten Log. Er könnte die Rolle auch ohne sie setzen.
- **Keine Pause zwischen den Versuchen.** Der Betroffene schreibt nach Schritt 2 nicht mehr; gegen andere hilft Warten nicht.
- **Alte Clients** (`make test-matrix`): Sie melden „update needed“, schreiben nichts und laufen sonst weiter.

**Nach dem Sicherheitsreview** (2026-12-24, oben und in 4.3, 4.5 eingearbeitet):

- **Die Zustimmung gehört zu genau dem, was unterschrieben wird.** Die Frage zu einer beschädigten Kette ist Teil des Vorgangs
  (`Config.ConfirmBroken`). Beim Auflösen eines Forks werden die wieder gültigen Köpfe aus derselben Antwort berechnet wie
  das genannte Ende. Eine Freigabe, auch die einer Organisation, umfasst kein Konto, dessen Einträge oder Köpfe nicht
  gezeigt wurden.
- **Ein Ende vor dem eigenen Kopf** oder auf einer anderen Kette wird nicht angeboten. Der Preis: Hat der Server nach einem
  Restore Köpfe verloren, die dieses Gerät kennt, kann es keinen entziehen, bis sie wieder da sind. Ein Admin-Gerät, das
  sie nie angenommen hat, kann es.
- **AN-2 beim Auflösen und Annehmen:** anzeigen statt verweigern (`LogFork.Stale`, `StaleHeads`), weil der Weg vom verworfenen
  Zweig sonst versperrt wäre.

Die Anzeigen dazu kamen mit W5.

**Nacharbeit.**

Neue Art `vault-mirror` in der Outbox (07 §2 `Followup`): `entry` = letzte Position des validierten Logs beim Anlegen,
`target` = Konto, `role` und `payload` leer. Sie wird vor Schritt 2 aus 4.5 gespeichert, setzt die Rolle aus dem Log und
fällt anders als die heutigen Arten nicht weg, wenn ihr Eintrag nie ankam. Verliert ein Admin seine Rolle, entsteht eine je
Konto, das eigene zuletzt. Ein abgelehnter Umschlag hält sie nicht auf. Lehnt der Server einen
Umschlag ab, weil das Konto dort keine Rolle (mehr) hat, setzt der Client die Rolle aus dem Log und schickt ihn noch einmal.
Vor dem Wiederhochladen eines Eintrags mit `head` prüft `Reupload`, ob der Server diesen Kopf am
Ende hat, und hört sonst dort auf, mit dem Hinweis auf `symbolon vault fork resolve`.

### W5: Oberflächen (erledigt)

**Schreiben nach einem verlorenen Wettlauf** (6): fünf Versuche mit Pausen von 0,1, 0,4, 1 und 2 Sekunden, abbrechbar
(`internal/devicelayer/write.go`, für CLI, Import und Apps dieselbe Schleife). Hat das Log das Schreibrecht entzogen, schreibt
niemand. Die Apps lassen die Eingabe stehen und bieten an, sie als neuen Eintrag im persönlichen Tresor zu speichern
(`SaveToPersonal`, nur auf Knopfdruck, ohne Anhänge); die CLI sagt, dass nichts gespeichert wurde.

**Beschädigte Kette** (`Config.ConfirmBroken`): Die Frage kommt nur in einem Vorgang, den der Nutzer gestartet hat, und
nennt den Grund, das Ende laut Server mit vollem Hash und die Folgen. Abgleich und Nacharbeit antworten mit Nein.
In der CLI bleibt das Datenverzeichnis während der Frage gesperrt. In den Apps wartet der Vorgang auf den Dialog; Sperren
beantwortet ihn mit Nein. Ein Nein lässt einen Tresor mit altem Schlüssel zurück. Der steht danach bei den Meldungen
(`broken-chain`) und lässt sich dort oder mit `symbolon vault rekey` nachholen.

**Widerspruch** (`BarrierError`): Meldung mit Unterzeichner, beiden Köpfen und den betroffenen Einträgen, soweit bekannt. Die
Apps lesen den Tresor aus ihrer Kopie weiter.

**Nach dem zweiten Sicherheitsreview** (2026-12-24):

- Aus einem angehaltenen Tresor gibt kein Weg mehr etwas heraus (HD-11). Alle Wege der Apps gehen durch `releasable` in
  `internal/vaultapp/stopped.go`; `TestReleasePaths` schlägt an, wenn eine neue Datei Einträge daran vorbei liest.
- Richtlinie, IdP und abgelaufener Zugriff gehen vor dem Widerspruch (`Engine.Contradicted`).
- „Gespeichert, aber nicht zurückgelesen“ ist ein eigener Fall (`devicelayer.ErrSavedUnread`, Code `saved-unread`) und kein
  Anlass, noch einmal zu speichern.
- Ein Nein zu einem beschädigten Tresor hält die Verankerung der übrigen nicht auf (`Reanchor`).
- Die CLI fragt bei einer Freigabe nur so lange neu, wie sie wirklich gefragt hat; sonst endet sie nach fünf Versuchen.
- Die Fork-Frage gibt die Sperre des Datenverzeichnisses wie bisher ab (07 CS-4a): Man soll erst jemanden anrufen, und so
  lange liefe kein anderer Befehl. Hat inzwischen ein anderer Befehl etwas geändert, zählt das Ja nicht.
- Namen nicht verglichener Kontakte tragen überall denselben Hinweis, und fremde Texte erreichen das Terminal nur bereinigt.

**Vor dem Entzug, beim Fork, bei der Freigabe** (nur CLI): wartende Köpfe des Betroffenen; `Readmitted`, `Stale`, `StaleHeads`
und `HeadsErr`; Zahl der Köpfe und die letzte gezeigte Änderung. Kommt während der Frage etwas dazu, sagt die CLI das und fragt
noch einmal.

**Abweichungen vom Auftrag und Grenzen:**

- Mitglieder entziehen, einen Tresor freigeben und einen Tresor- oder Org-Fork auflösen können die Apps nicht. Diese Anzeigen
  gibt es deshalb nur in der CLI. In den Apps fragt das Entfernen eines Geräts, das Erneuern der Wiederherstellungscodes, das
  Ablehnen eines Notfallzugriffs und „Schlüssel erneuern“.
- Die CLI hält nur Verweise. Einen angehaltenen Tresor kann sie nicht lesen, die Apps können es.
- Ein Tresor mit beschädigter Kette ist nach einem Neustart auch in den Apps nicht lesbar, anders als bei einem Widerspruch.
  Reparieren lässt er sich nicht (OI-335).
- Ein eigener Tresor, dessen Kette beschädigt ist oder der auf eine Verankerung wartet, beendet nicht mehr jeden Befehl der
  CLI: Er fehlt mit einem Hinweis, alles andere läuft weiter. Bei Rollback, Fork oder fehlenden Köpfen bleibt es beim Abbruch.
- Ebenso endete vorher jeder Befehl des Tresor-Besitzers, wenn die Verankerung eines anderen Admins fehlte: `ReanchorVault`
  meldete sie als Konflikt. Jetzt meldet es das Warten.

### W6: Abschluss (erledigt)

Umgesetzt am 2026-12-24, ohne Änderung am Produktcode.

- **Eigenschaftstest:** Die Simulation prüfte Z1, den Entzug und Z5 schon, aber nicht Z2, Z3, `null`, die Log-Marke nach einem
  Widerspruch und Z4. Neu ist die Gruppe `barriers` (`testing/harness/simulation_barrier_test.go`): Einzelne Geräte bekommen auf
  Kopien erfundene Ketten eines anderen Kontos gezeigt, auch mit dessen abgelöster Identität; was sie annehmen, wird mit dem
  Wortlaut der Regeln verglichen. Geprüft mit sieben eingebauten Fehlern (ohne a, ohne b, ohne c, `null` als „unbekannt“,
  ohne Prüfung des schon angenommenen Kopfs, ohne gespeicherte Log-Marke, Freigabe vergleicht nur das Log): Die neue Gruppe
  findet alle, die Gruppen `vaults` und `lies` davor fanden in je 40 Läufen nur den ersten. Ein
  Server ohne SY-10 (Z5) fällt in `vaults` und `barriers` auf.
- **Tests in core/sync ergänzt:** Wettlauf vor jedem einzelnen Aufruf von Entzug, Rotation, Freigabe und Fork-Auflösung
  (`TestRule_RV9_RaceAnywhere`), wartende Köpfe eines Dritten beim Entzug (`TestRule_HD12_WaitingHeads`). Alles andere aus 9.3 gab es.
- **Dabei gefunden (OI-340):** Gibt ein Konto sein Schreibrecht selbst ab, rotiert und wird dann entzogen, warten seine Köpfe weiter.
  Admins, deren Geräte sie schon vor der Rotation angenommen haben, sehen nichts freizugeben, und neue Geräte und Mitglieder
  kommen nicht in den Tresor. Angenommen wird dadurch nichts Falsches. Das folgt aus HD-3, nicht aus der Kopfbindung.
- **Ebenfalls gefunden (OI-342):** Bricht eine Freigabe vor ihrem Eintrag ab und verliert der Freigebende danach die Adminrolle, behält
  der Empfänger seine Rolle am Server, ohne im Log zu stehen. Keine Folge der Kopfbindung; behoben (05 RV-9).
- **Drei Fehlalarme der Simulation behoben**, die nur lange Läufe zeigten und nichts mit der Gruppe `barriers` zu tun haben: ein
  Schreiber, der wegen eines verlorenen Umschlags nicht verankern kann (05 SH-9), Köpfe eines Geräts, dem der Server vorher eine
  Abzweigung gezeigt hat, und eine Serverrolle nach einem älteren Log, das der lügende Server zeigte (05 RV-9).
- **Nicht gemessen:** siehe Abschnitt 12.

## 10. Was an der ursprünglichen Idee nicht stimmte

- **P1, Spaltung.** OI-308 behandelt den Wettlauf als Frage des Neuschreibens („loses the race“). Ohne Serverregel
  verliert aber niemand: Der Server nimmt beide Objekte an, und Clients, die den Kopf schon haben, stehen (4.4).
- **P2, `null`.** „null without one“ ist zweideutig. Hieße es auch „der Unterzeichner kennt keine Köpfe“, wäre es
  entweder keine Schranke oder würde alle vorhandenen Köpfe ungültig machen. Es heißt nur „leere Kette“, und jeder Admin
  kann das Ende bestimmen, auch ohne Inhalte zu öffnen (4.3).
- **P3, „letzter akzeptierter Kopf“.** Richtig ist das Ende der gelieferten, signaturgeprüften Kette samt wartender
  Köpfe.
- **P4, vollständig.** Die Obergrenze allein genügt nicht. Endet die gezeigte Kette vor `s`, muss der Client sie
  ablehnen.
- **P5, Verhungern.** Die Bindung gibt einem Schreiber erstmals einen Hebel, seinen Entzug zu verzögern (4.5).
- **P6, Restore.** Verlorene Köpfe vor einer Schranke halten den Tresor für alle an (Ablauf 15).
- **P7, offline.** Der angenommene Fall „offline geschrieben“ existiert heute nicht; Sitzungen ohne Server sind nur
  lesbar.
- **P8, Bündelung mit OI-283 (3)** bringt nichts und verschiebt die Lösung auf unbestimmte Zeit (7.1).
- **P9, Freigabe bei wartendem Log.** „Der letzte Kopf, den der Unterzeichner akzeptiert hat“ gibt es dort nicht; der
  Client listet Köpfe in diesem Fall heute gar nicht (4.3).
- **P10, Beweis vergessen.** Ohne die Änderung an der Log-Marke (4.2) wäre ein erkannter Widerspruch nach einem Neustart
  weg.
- **P11, erfundener Kopf.** Nimmt der Server auch Einträge an, die einen Kopf hinter dem Ende der Kette nennen, genügt ein
  Admin, um den Tresor für alle anzuhalten. Der Server verlangt deshalb das genaue Ende (4.4, E12).

**Beim Nachrechnen in W1 gefunden** (Entwurf 2 ist oben berichtigt):

- **P12, Köpfe nach dem Log noch einmal holen.** Lädt der Client nur das Log nach, kennt er eine Schranke, deren Kopf jünger
  ist als seine Kopfliste, und meldet bei ehrlichem Server „Köpfe zurückgehalten“. Er holt sie erst noch einmal (4.2).
- **P13, Nacharbeit aus 4.5.** Einmal Angleichen genügt nicht: Zwischen Lesen und Setzen kann ein neuerer Eintrag ankommen.
  Nötig ist ein zweiter Blick ins Log. Verliert ein Admin seine Rolle, müssen alle Konten angeglichen werden. Ein Aufruf des
  ehemaligen Admins, der noch unterwegs ist, bleibt auch dann ein Loch (F2).
- **P14, eigenes Konto.** Senkt der Client vorab die eigene Rolle, kann er seine Herabstufung nicht mehr anhängen.
- **P15, Schalter aus E12.** Er löst das Problem nicht, für das er gedacht war, und schafft ein neues (Ablauf 15, F1). Dass
  `resolve-fork` einem Rollback direkt folgen darf, fehlte unter den Abhilfen.
- **P16, Schranken des verworfenen Zweigs.** Sie gelten auf B nicht. Der Server kann einen Kopf, den nur A ausschloss, in die
  Kette von B bringen; der Auflösende bestätigt ihn dann. Sie weiter gelten zu lassen, hielte nach einem Restore ehrliche
  Tresore an. Der Client zeigt solche Köpfe deshalb vor dem Auflösen und vor dem Annehmen einer Auflösung.
- **P17, Prüfung vor dem Signieren.** Sie muss alle Schranken des gültigen Logs umfassen, auch wartende. Sonst signiert ein
  ehrlicher Admin eine Schranke, die keine Kette erfüllt.
- **P18, wozu VL-11 und VL-12 dienen.** VL-11 schützt gegen einen fehlerhaften oder bösartigen Admin, VL-12 gegen einen
  Client, der `head` weglässt. Gegen den Server allein sind beide nicht nötig.
- **P19, HD-10.** Ein abschließender Kopf ist nur für Einträge ohne `head` fällig, denen keiner mit `head` folgt (7.5).
- **P20, CBOR.** „Fünf Zeilen in `additions`“ genügt nicht (3.2).
- **P21, veraltete Aussagen.** Das Nachladen aus Ablauf 23 und das Laden der Schlüssel in der CLI gibt es seit SY-8.

Trotzdem trägt die Idee: Ohne eine signierte Aussage des Admins kann niemand echte Köpfe kurz vor dem Entzug von
eingeschobenen unterscheiden. Teuer ist die Kopplung am Server, nicht das Feld.

## 11. Entscheidungen des Owners

Am 2026-12-23 entschieden: E1 bis E11 **wie empfohlen**; E12 ist durch F1 ersetzt (kein Schalter), F2 wie empfohlen. Die Spalte
rechts hält fest, was damit ausgeschlossen ist.

| Nr. | Frage | Empfehlung | Folge der Alternative |
|---|---|---|---|
| **E1** | Jetzt umsetzen oder auf Generation 2 warten? | **Jetzt, vor 1.0 und vor dem Audit** | Warten: Ein Entfernter kann mit einem bösartigen Server auf unbestimmte Zeit noch Änderungen einschieben, solange kein abschließender Kopf steht. Nach 1.0 wird daraus ein Umstieg in zwei Stufen für alle Nutzer |
| **E2** | Darf der Server beide Ketten in einem Schritt abgleichen? | **Ja** (SY-10). Er lernt dadurch nichts Neues | Ohne diese Regel blockieren sich ehrliche Geräte gegenseitig, sobald jemand im falschen Moment speichert. Dann lieber gar nicht umsetzen |
| **E3** | Was tut ein Gerät, das schon Änderungen hat, die der Entzug nicht nennt? | **Anhalten und zeigen**, nie selbst verwerfen | Automatisch verwerfen: alle laufen weiter, aber ein Admin könnte mit dem Server Änderungen anderer unbemerkt löschen |
| **E4** | Bestehende geteilte Tresore weiter lesen? | **Ja**, Version 3 mit Übergangsregel | Nein: etwas einfachere Regeln und kein HD-10 mehr, aber jeder geteilte Tresor mit früherem Entzug oder früherer Rotation müsste neu angelegt werden |
| **E5** | Einführung in einem oder zwei Releases? | **Eines**, solange es kein signiertes Release gibt | Zwei: sanfter für alte Geräte und Maschinen, dafür bleibt die Lücke eine Frist länger offen |
| **E6** | Was, wenn der Server zu alt ist? | **Kein Entzug, klare Meldung** „Server aktualisieren“ | Rückfall auf das alte Verfahren: bequemer, aber ein bösartiger Server könnte es jederzeit erzwingen |
| **E7** | Abschließenden Kopf (HD-10) behalten? | **Nur für alte Einträge** | Immer behalten: schadet nicht, kostet je Vorgang einen Schreibvorgang und mehr Konflikte, ohne Gewinn |
| **E8** | Vor dem Entzug zuerst das Schreibrecht am Server senken? | **Ja** | Nein: Der Betroffene kann seinen Entzug verzögern, indem er pausenlos speichert |
| **E9** | Entzug auch, wenn die Kette der Köpfe beschädigt ist? | **Ja, nach ausdrücklicher Bestätigung**; Freigabe nie | Nein: Wer als Schreiber die Kette beschädigt, verhindert damit seinen Entzug |
| **E10** | Gleich eine Reparatur einbauen (ein Eintrag, der die Kette auf einen früheren Kopf zurücksetzt)? | **Nein, eigener offener Punkt.** Dafür das Wiederhochladen von Köpfen (OI-300) höher einstufen | Ja: Tresore ließen sich nach einem Restore ohne Köpfe und nach Beschädigung retten. Es ist aber ein Werkzeug zum Zurückdrehen, das Zustimmung auf jedem Gerät, Löschen am Server und ein eigenes Modell braucht. Später nötig wäre dafür eine weitere Eintragsversion |
| **E11** | Persönlichen Tresor ausnehmen? | **Ja** | Mit Feld: einheitlicher, aber die Rotation nach einem Gerätediebstahl kann an einem gleichzeitigen Speichern scheitern, ohne Gewinn an Sicherheit |
| **E12** | Wann darf der Server einen Eintrag annehmen, dessen genannter Kopf ihm fehlt? | **Nur nach einem Restore**, mit einem Schalter des Betreibers | Immer: Das Wiederhochladen braucht keinen Handgriff, aber ein einzelner Admin oder ein fehlerhafter Client kann einen Tresor für alle dauerhaft anhalten |

E2 ist Voraussetzung für alles andere.

### 11.1 Fragen nach W1

Beide am 2026-12-23 **wie empfohlen** entschieden.

**F1, Schalter für das Wiederherstellen (berührt E12, OI-336).** Die Entscheidung setzte voraus, dass nach einem Restore
nur ein Schalter weiterhilft. Das stimmt nicht (Ablauf 15).

| Weg | Folge |
|---|---|
| **kein Schalter** (gewählt) | Der Server verlangt immer das genaue Ende. Nach einem Restore hört das Wiederhochladen vor dem ersten Eintrag auf, dessen Kopf fehlt; ein Admin macht mit `resolve-fork` weiter. Nichts zu bedienen, kein Zustand, in dem der Schutz fehlt |
| Schalter wie in E12, dazu ruhen gewöhnliche Köpfe, solange er an ist | funktioniert nur zusammen mit dem Wiederhochladen von Köpfen (OI-300), das es noch nicht gibt |
| Schalter wie in E12, sonst nichts | kann einen Tresor dauerhaft anhalten; nicht vertretbar |

**F2, letzter Aufruf eines ehemaligen Admins (OI-337).** Ein Admin verliert seine Rolle, während sein Gerät gerade eine
Rolle im Server-Spiegel setzt, die es aus einem älteren Log hat. Folge: Ein Konto hat am Server mehr oder weniger Rechte als
im Log. Die Clients prüfen weiter das Log; ein zu hohes Recht erlaubt aber, verschlüsselte Daten abzurufen und den Tresor
mit Unlesbarem anzuhalten. In 5,9 Mio. zufälligen Läufen kam es 127-mal vor.

| Weg | Folge |
|---|---|
| **Server merkt sich die Log-Position** (gewählt): `SetVaultMember` nennt die Position, aus der die Rolle stammt, höchstens die letzte gespeicherte; ältere lehnt der Server ab | Eine Rolle aus einem älteren Log kann eine neuere nicht mehr überschreiben, der zweite Blick ins Log entfällt. Kostet ein API-Feld und eine Tabelle, die auch entfernte Konten behält (in W3) |
| zwei Durchgänge im Client: erst alle Konten, die laut Log kein Admin sind, dann alle | keine Serveränderung, der Fall wird aber nur seltener |

**Ein Rest bleibt bei beiden Wegen:** Ein Admin tritt selbst aus, und ein anderer Admin senkt ihn am Server, bevor sein
Gerät die übrigen Konten angeglichen hat. Hatte er vorher jemanden vorab auf `read` gesenkt (4.5, Schritt 2), bleibt dieses
Konto am Server auf `read`, obwohl es laut Log schreiben darf. Das ist weniger Zugriff, nicht mehr; jeder Admin behebt es,
indem er die Rolle neu setzt. Aufgetreten nur in zufälligen Läufen mit Selbstaustritt eines Kontos mit zwei Geräten.

## 12. Offene Unsicherheiten

- Ob Regel c im Betrieb öfter anhält als erwartet, etwa hinter einem Lesereplikat der Datenbank, das beim Kopf weiter
  zurückliegt als beim Log. Der Client holt die Köpfe vor der Meldung noch einmal (P12); ob das hinter einem Replikat genügt, ist nicht untersucht.
- Ein Kopf kann eine Position nennen, die nach einem Fork nur auf dem verworfenen Zweig A existiert. Eine solche Kette
  ist auf B schon heute ungültig. Der Entwurf ändert daran nichts.
- Die Prüfung der Köpfe gegen ein noch wartendes Log (4.3) ist im Modell nicht zusammen mit einem Fork gerechnet, und auch die
  Simulation löst keine Forks auf.
- Fünf Versuche in 4.5 und die Pausen in 6 sind geschätzt.

Die Punkte sind als OI-341 festgehalten. Aussagen über den Code in den Abschnitten 1 bis 7 beschreiben den Stand vor der
Umsetzung („heute“); was daraus geworden ist, steht in 9.4.

## 13. Änderungen der Spezifikation

Mit W1 eingetragen, seit W5 umgesetzt.

| Stelle | Änderung |
|---|---|
| 03 EV-3 | Version 3: `head` in den fünf Arten nach 3.1 |
| 03 §5 | neuer Abschnitt 5.1 mit Format, VL-11, VL-12 |
| 03 AN-4 | Freigabe wird an den gezeigten Kopf gebunden |
| 03 FR-7, FR-10 | `resolve-fork` nennt das Kettenende von B; Untergrenze nach dem Wechsel; Schranken von A |
| 04 §2, §3 | HD-3, HD-9, HD-10 (Verweise), neu HD-11, HD-12, SY-10; SY-8 (Köpfe noch einmal holen) |
| 05 §5.1, §9 | RV-9 (Reihenfolge, Nacharbeit, Freigabe, Rotation), Verweise in SH-9, RV-2b, RV-7 |
| 06 | Zeilen nach 9.3, alle mit Test |
| 07 CS-10 | Ausnahme: Log-Marke bleibt bei einem Verstoß gegen HD-11 |
| 28 RU-3, RU-6 | Wiederhochladen mit `head`, ohne Schalter (OI-336) |
| docs/bedrohungsmodell.md | Grenze zu OI-308 neu gefasst |
| spec/00 | Grenzen am Ende eines Schreibrechts (W6) |
| spec/open-issues.md | OI-308 erledigt (W6); neu OI-335 (E10), OI-336 (F1), OI-337 (F2), OI-340 bis OI-342 |
