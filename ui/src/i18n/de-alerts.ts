/** German texts of the notification area, the transparency log and the account deletion (OI-75, OI-203), part of de.ts. */
export const deAlerts = {
  'nav.alerts': 'Meldungen',
  'nav.alerts.count.one': '{count} offene Meldung',
  'nav.alerts.count.other': '{count} offene Meldungen',
  'alerts.title': 'Meldungen',
  'alerts.hint':
    'Warnungen bleiben stehen, bis ihre Ursache behoben ist. Änderungen und Ereignisse verschwinden erst, wenn du sie zur Kenntnis nimmst.',
  'alerts.empty': 'Keine Meldungen.',
  'alerts.banner': 'Sicherheitsalarm: Bitte prüfe jetzt die Meldungen.',
  'alerts.banner.open': 'Meldungen öffnen',
  'alerts.severity.alarm': 'Alarm',
  'alerts.severity.warning': 'Warnung',
  'alerts.severity.info': 'Hinweis',
  'alerts.acknowledge': 'Zur Kenntnis genommen',
  'alerts.acknowledgeLabel': '„{title}“ zur Kenntnis nehmen',
  'alerts.acknowledged': 'Zur Kenntnis genommen.',
  'alerts.review': 'Prüfen und bestätigen …',
  'alerts.condition': 'Verschwindet, sobald die Ursache behoben ist.',

  'alerts.transparency-alarm.title': 'Transparenz-Alarm',
  'alerts.transparency-alarm.account': 'Betrifft das Konto {account}.',
  'alerts.transparency-alarm.gate': 'Bis zur Bestätigung gibt dieses Gerät keine Schlüssel an andere Konten weiter.',
  'alerts.transparency-conflicts.title': 'Konflikte im Transparenzprotokoll',
  'alerts.transparency-conflicts.body.one':
    'Der Server hat für ein Konto {count} Mal zwei verschiedene Einträge an derselben Stelle protokolliert.',
  'alerts.transparency-conflicts.body.other':
    'Der Server hat für Konten {count} Mal zwei verschiedene Einträge an derselben Stelle protokolliert.',
  'alerts.witness-stale.title': 'Zeuge {name} ohne aktuelle Gegenzeichnung',
  'alerts.witness-stale.body':
    'Seit über 24 Stunden keine Gegenzeichnung: Der Zeuge ist ausgefallen oder der Server hält seine Gegenzeichnungen zurück.',
  'alerts.own-unwitnessed.title': 'Neuester Konto-Eintrag nicht bezeugt',
  'alerts.own-unwitnessed.body': 'Seit über 24 Stunden hat kein Zeuge den neuesten Eintrag dieses Kontos gegengezeichnet.',
  'alerts.account-change.title': 'Änderung am Konto durch „{name}“',
  'alerts.account-change.body':
    'Warst du das nicht, entferne das fremde Gerät unter Einstellungen und erneuere die Wiederherstellungscodes.',
  'alerts.device-unseen.title': '„{name}“ seit 7 Tagen nicht gesehen',
  'alerts.device-unseen.body':
    'Der Server hält die Meldungen dieses Geräts vielleicht zurück. Öffne Symbolon dort einmal oder entferne das Gerät.',
  'alerts.breakglass-request.title': 'Notfallzugriff angefragt: {name} für „{vault}“',
  'alerts.breakglass-request.body':
    'Widerspricht niemand, kommt der Zugriff {until}, sobald danach das Gerät eines Verwalters synchronisiert.',
  'alerts.breakglass-request.unmatched':
    'Dafür ist kein Notfallzugriff eingerichtet, oder einer mit einem anderen Recht. {name} kommt so nicht hinein. Gib den Zugriff selbst, oder sag {name}, welches Recht eingerichtet ist.',
  'alerts.byServer': '{when}, laut Server',
  'alerts.access-request.title': 'Zugriffsanfrage von {name} für „{vault}“',
  'alerts.vault-waits.title': '„{vault}“ wartet auf eine Freigabe',
  'alerts.vault-waits.body':
    'Jemand hat hier etwas geändert und verwaltet den Tresor nicht mehr. Bis ein Verwalter das freigibt, bleibt der Tresor für alle stehen.',
  'alerts.access-check-failed.title': 'Zugriffe in „{vault}“ nicht geprüft',
  'alerts.access-check-failed.body':
    'Abgelaufene Freigaben oder Notfallanfragen konnten nicht bearbeitet werden: {error} Der nächste Abgleich versucht es erneut.',
  'alerts.breakglass-released.title': 'Notfallzugriff freigegeben: {name} in „{vault}“',
  'alerts.breakglass-released.body':
    'Dieses Gerät hat die vorab erlaubte Freigabe erteilt, gültig bis {until}. Alle Admins des Tresors sehen sie.',
  'alerts.grant-expired.title': 'Befristeter Zugriff von {name} auf „{vault}“ beendet',
  'alerts.grant-expired.body': 'Dieses Gerät hat den Zugriff widerrufen und den Tresorschlüssel erneuert.',
  'alerts.rotation-pending.title': 'Schlüssel von „{vault}“ noch nicht erneuert',
  'alerts.rotation-pending.body':
    'Jemand wurde aus dem Tresor entfernt, aber der Schlüssel ist noch der alte: Neue Einträge könnten für ihn lesbar sein. Das Gerät eines Tresor-Admins erneuert ihn beim nächsten Abgleich.',
  'alerts.contested.title': 'Vorgang in „{vault}“ nicht fertig geworden',
  'alerts.contested.body':
    'Diese Konten ändern den Tresor gerade ständig: {name}. Deshalb wurde der Tresorschlüssel nicht erneuert oder ein Zugriff nicht beendet. Der nächste Abgleich versucht es erneut. Bleibt es dabei, sprich mit ihnen oder entziehe ihnen den Schreibzugriff.',
  'alerts.org-invited.title': 'Organisation „{name}“: wartet auf deine Aufnahme',
  'alerts.org-invited.body':
    'Der Server meldet, dass du nur eingeladen bist. Bis ein Admin dich aufnimmt, nutzt dieses Gerät die Organisation nicht und behält, was es von ihr kennt. Hat dich schon ein Admin aufgenommen und die Meldung bleibt, vertraue diesem Server nicht.',
  'alerts.vault-contradiction.title': 'Tresor „{vault}“ angehalten: Seine Änderungen widersprechen seinem Protokoll',
  'alerts.vault-contradiction.heads':
    'Ein Protokolleintrag von {name} nennt als letzte Änderung: {named}. Dieses Gerät hat bisher angenommen: {own}.',
  'alerts.vault-contradiction.none': 'keine',
  'alerts.vault-contradiction.cause':
    'Der Server oder ein früheres Mitglied mit seiner Hilfe hat Änderungen eingeschoben, ersetzt oder zurückgehalten.',
  'alerts.vault-contradiction.short':
    'Der Server hält neuere Änderungen dieses Tresors zurück. Was dieses Gerät schon angenommen hat, ist nicht in Zweifel. Bleibt die Meldung stehen, vertraue diesem Server nicht.',
  'alerts.vault-contradiction.some': 'In Zweifel, weil das Protokoll sie so nicht kennt: {entries}.',
  'alerts.vault-contradiction.nothing': 'Kein Eintrag, den dieses Gerät angenommen hat, ist in Zweifel.',
  'alerts.vault-contradiction.unknown':
    'Welche Einträge betroffen sind, ist nicht bekannt: Der Server belegt nicht, was das Protokoll nennt. Prüfe alle, die sich zuletzt geändert haben.',
  'alerts.vault-contradiction.release':
    'Ausfüllen im Browser und in anderen Apps, Auto-Type, SSH-Agent, Agenten-Anfragen und Freigabelinks geben nichts aus diesem Tresor heraus.',
  'alerts.vault-contradiction.way':
    'Die Einträge bleiben hier lesbar, ändern kannst du sie nicht. Symbolon verwirft nichts von selbst. Der Ausweg ist ein neuer Tresor, in den du übernimmst, was du geprüft hast.',
  'alerts.key-conflict.title': 'Anderer Schlüssel für {name}',
  'alerts.key-conflict.body':
    'Dein anderes Gerät kennt für dieses Konto, diese Organisation oder diese Maschine einen anderen Schlüssel als dieses Gerät. Es wurde nichts übernommen. Vergleiche die Sicherheitsnummer, bevor du etwas teilst.',

  'alerts.registration-recent.title': 'Neue Anmeldung beim Server: {what} {name}…',
  'alerts.registration-recent.body':
    'Dein Konto-Log kennt diese Anmeldung noch nicht. Fügst du gerade ein Gerät oder einen Passkey hinzu, ist das normal. Sonst beende sie.',
  'alerts.registration-unknown.title': 'Unbekannte Anmeldung beim Server: {what} {name}…',
  'alerts.registration-unknown.body':
    'Der Server lässt diese Anmeldung für dein Konto zu, aber dein Konto-Log kennt sie nicht. Deine Daten kann sie nicht lesen, doch jemand hat eine Sitzung von dir benutzt. Beende sie und prüfe deine Geräte.',
  'alerts.registration-removed.title': 'Entfernt, aber noch angemeldet: {what} {name}…',
  'alerts.registration-removed.body':
    'Diese Anmeldung wurde aus deinem Konto entfernt, gilt beim Server aber noch. Inhalte liest sie nicht. Läuft das Entfernen nicht gerade auf einem anderen Gerät, beende sie.',
  'alerts.registration-changed.title': 'Anderer Schlüssel beim Server: {what} {name}…',
  'alerts.registration-changed.body':
    'Der Server führt hier einen anderen Schlüssel als dein Konto-Log. Entferne das Gerät oder den Passkey unter Einstellungen und füge ihn neu hinzu.',
  'alerts.registration-truncated.title': 'Liste der Anmeldungen ist unvollständig',
  'alerts.registration-truncated.body':
    'Der Server meldet mehr Anmeldungen, als Symbolon liest, und weit mehr, als ein Konto hat. Frag den Betreiber des Servers.',
  'alerts.registration-check-failed.title': 'Anmeldungen beim Server nicht geprüft',
  'alerts.registration-check-failed.body':
    'Ob beim Server nur deine Geräte angemeldet sind, konnte nicht geprüft werden: {error} Der nächste Abgleich versucht es erneut.',
  'alerts.registration.kind.device': 'Gerät',
  'alerts.registration.kind.passkey': 'Passkey',
  'alerts.registration.kind.recovery': 'Wiederherstellungscode',
  'alerts.registration.kind.emergency': 'Notfallzugang',
  'alerts.registration.kind.credential': 'Passkey-Anmeldung',
  'alerts.registration.kind.other': 'Schlüssel',

  'alerts.emergency-request.title': 'Notfallzugriff auf dein Konto angefragt: {name}',
  'alerts.emergency-request.body':
    'Geben genug Vertrauenspersonen nach der Wartezeit ihren Teil frei, bekommt {name} Zugang zu deinem Konto. Willst du das nicht, widersprich jetzt.',
  'alerts.emergency-request.unverified':
    'Diese Anfrage ließ sich nicht prüfen; vielleicht ist sie gefälscht. Sie nennt dein Konto. Im Zweifel widersprich.',
  'alerts.emergency-request.readonly':
    'Dieses Gerät kann nicht widersprechen: Es gibt keinen Notfallzugang mehr, oder das Gerät darf gerade nur lesen. Nutze sonst ein anderes Gerät.',
  'alerts.emergency-used.title': 'Notfallzugriff wurde benutzt: „{name}“',
  'alerts.emergency-used.body':
    'Dieses Gerät kam über den Notfallzugang in dein Konto. Entferne es unter Einstellungen, wenn der Notfall vorbei ist oder du nichts davon weißt.',
  'alerts.emergency-trustee.title': 'Notfallanfrage von {name} für {owner}',
  'alerts.emergency-trustee.body':
    'Du bist Vertrauensperson. Frag nach, was passiert ist, bevor du etwas freigibst. Freigeben kannst du {until}, in den Einstellungen unter „Notfallzugang“.',
  'alerts.emergency-more.title.own.one': '{count} weitere Notfallanfrage gegen dein Konto',
  'alerts.emergency-more.title.own.other': '{count} weitere Notfallanfragen gegen dein Konto',
  'alerts.emergency-more.title.trustee.one': '{count} weitere Notfallanfrage deiner Kontakte',
  'alerts.emergency-more.title.trustee.other': '{count} weitere Notfallanfragen deiner Kontakte',
  'alerts.emergency-more.body': 'Alle Anfragen stehen in den Einstellungen unter „Notfallzugang“.',
  'alerts.emergency-unverified.title.one': '{count} Notfallanfrage für ein anderes Konto nicht prüfbar',
  'alerts.emergency-unverified.title.other': '{count} Notfallanfragen für andere Konten nicht prüfbar',
  'alerts.emergency-unverified.body':
    'Der Besitzer ist kein Kontakt von dir, oder die Anfrage ist nicht echt. Gib nichts frei.',
  'alerts.emergency-truncated-own.title': 'Notfallanfragen gegen dein Konto unvollständig',
  'alerts.emergency-truncated-own.body':
    'Der Server meldet mehr Anfragen, als Symbolon liest; hier können welche fehlen. Hebe den Notfallzugang im Zweifel in den Einstellungen auf und frag den Betreiber des Servers.',
  'alerts.emergency-truncated.title': 'Notfallanfragen für andere Konten unvollständig',
  'alerts.emergency-truncated.body': 'Der Server meldet mehr Anfragen, als Symbolon liest.',
  'alerts.emergency-check-failed.title': 'Notfallanfragen nicht geprüft',
  'alerts.emergency-check-failed.body':
    'Ob jemand Notfallzugriff auf dein Konto will, konnte nicht geprüft werden: {error} Der nächste Abgleich versucht es erneut.',

  'alerts.broken-chain.title': 'Tresor „{vault}“ nicht benutzbar: Seine Änderungen sind beschädigt',
  'alerts.broken-chain.body':
    'Dieses Gerät benutzt den Tresor deshalb nicht. Frag ein anderes Mitglied, ob er dort noch geht: Dann zeigt der Server den Schaden nur dir, und du solltest ihm nicht vertrauen. Sonst ist der Ausweg ein neuer Tresor.',
  'alerts.broken-chain.owed':
    'Der Tresor hat noch seinen alten Schlüssel. Ein Gerät oder Mitglied, das du entfernt hast, kennt ihn. Du kannst ihn erneuern; vorher wirst du gefragt.',
  'alerts.complete': 'Schlüssel erneuern …',
  'alerts.complete.done': 'Der Schlüssel ist erneuert.',
  'broken.title': 'Beschädigte Änderungen in „{vault}“ bestätigen?',
  'broken.reason.malformed': 'Der Server liefert für diesen Tresor etwas, das keine gültige Änderung ist.',
  'broken.reason.invalid':
    'Der Server liefert für diesen Tresor eine Änderung, bei der Unterschrift, Berechtigung oder Reihenfolge nicht stimmt.',
  'broken.end': 'Der neue Schlüssel muss die letzte Änderung des Tresors nennen. Laut Server ist das Nummer {change}:',
  'broken.final': 'Wenn du bestätigst, ist das endgültig:',
  'broken.stops':
    'Wer diese beschädigten Änderungen bekommt, kann den Tresor nie wieder benutzen. Der Ausweg ist dann ein neuer Tresor.',
  'broken.others':
    'Vielleicht zeigt der Server den Schaden nur dir, und bei anderen Mitgliedern ist alles heil. Dann können ab jetzt sie den Tresor nicht mehr benutzen. Frag vorher nach, ob er bei ihnen noch geht.',
  'broken.otherwise':
    'Wenn du nicht bestätigst, behält der Tresor seinen alten Schlüssel. Was du gerade entfernst, kennt ihn noch. Du kannst das später bei den Meldungen nachholen.',
  'broken.no': 'Nicht bestätigen',
  'broken.yes': 'Endgültig bestätigen',
  'alerts.end': 'Anmeldung beenden …',
  'alerts.end.title': '{what} {name}… beim Server abmelden?',
  'alerts.end.body':
    'Der Server beendet diese Anmeldung und ihre Sitzungen. Gehört sie doch zu einem Gerät von dir, musst du es neu hinzufügen.',
  'alerts.end.confirm': 'Anmeldung beenden',
  'alerts.end.done': 'Anmeldung beendet.',
  'alerts.veto': 'Widersprechen …',
  'alerts.veto.title': 'Notfallzugriff ablehnen?',
  'alerts.veto.body':
    'Symbolon entfernt den Notfallzugang und erneuert die Schlüssel deines Kontos. Alle offenen Anfragen enden damit. Einen neuen Notfallzugang richtest du danach in den Einstellungen ein.',
  'alerts.veto.confirm': 'Widersprechen',
  'alerts.veto.done': 'Widersprochen: Der Notfallzugang ist entfernt.',

  'alerts.change.add-authority.device': 'Gerät „{subject}“ hinzugefügt',
  'alerts.change.add-authority.passkey': 'Passkey „{subject}“ hinzugefügt',
  'alerts.change.add-authority.recovery': 'Wiederherstellungscode hinzugefügt',
  'alerts.change.add-authority.emergency': 'Notfallzugang eingerichtet',
  'alerts.change.remove-authority': '„{subject}“ entfernt',
  'alerts.change.rotate': 'Kontoschlüssel erneuert',
  'alerts.change.add-credential': 'Anmeldedaten hinzugefügt',
  'alerts.change.remove-credential': 'Anmeldedaten entfernt',
  'alerts.change.set-min-version': 'Mindestversion festgelegt',
  'alerts.change.resolve-fork': 'Abspaltung des Konto-Logs aufgelöst',
  'alerts.change.count': '{count}× {text}',

  'transparency.title': 'Transparenzprotokoll',
  'transparency.hint':
    'Der Server protokolliert jeden Konto-Eintrag in einem öffentlichen Baum. Dieses Gerät prüft, dass alle dasselbe Log sehen.',
  'transparency.local': 'Dieses Gerät liest seine eigene Kopie: Der Baum wird erst wieder geprüft, wenn der Server erreichbar ist.',
  'transparency.size': 'Baumgröße {size}',
  'transparency.witnessed': 'Bezeugt bis {witnessed}, {threshold} von {count} Zeugen nötig',
  'transparency.noWitnesses': 'Keine Zeugen eingerichtet: verglichen wird nur mit dem Baum des Servers.',
  'transparency.own.exact': 'Das Log dieses Kontos ist genau das protokollierte.',
  'transparency.own.unwitnessed': 'Das Log dieses Kontos ist protokolliert, aber noch nicht von genug Zeugen gegengezeichnet.',
  'transparency.own.contradicted': 'Das Transparenzprotokoll widerspricht dem Log dieses Kontos.',
  'transparency.own.unknown': 'Noch nicht geprüft.',
  'transparency.problem': 'Letzte Prüfung fehlgeschlagen: {error}',
  'transparency.alarm': 'Alarm „{kind}“ bei Baumgröße {size} (andere Größe {other}).',
  'transparency.alarm.account': 'Betrifft das Konto {account}.',
  'transparency.kind.rollback': 'Der Server zeigt einen kleineren Baum oder ein kürzeres Log als zuvor.',
  'transparency.kind.split': 'Der Server zeigt einen Baum, der nicht zu dem passt, den dieses Gerät kennt.',
  'transparency.kind.conflict': 'Für ein Konto stehen zwei verschiedene Einträge an derselben Stelle.',
  'transparency.kind.unlogged': 'Ein Konto-Log enthält Einträge, die das Protokoll nicht kennt.',
  'transparency.kind.mismatch': 'Ein Konto-Log weicht von den protokollierten Einträgen ab.',
  'transparency.conflicts.one': '{count} Konflikt, davon {open} nicht bestätigt',
  'transparency.conflicts.other': '{count} Konflikte, davon {open} nicht bestätigt',
  'transparency.witnesses': 'Zeugen',
  'transparency.witness': '{name} bezeugt bis {size}',
  'transparency.witness.stale': 'veraltet',
  'transparency.witness.postQuantum': 'post-quantum',
  'transparency.witness.classical': 'nur klassisch',
  'transparency.witness.invalid': 'Gegenzeichnung ungültig',
  'transparency.pqLow': 'Es werden weniger Post-Quanten-Zeugen verlangt als empfohlen.',
  'transparency.generation': 'Angekündigte Generation (jetzt {generation})',
  'transparency.generation.confirm': 'Generation bestätigen',
  'transparency.generation.done': 'Generation bestätigt',
  'transparency.witness.never': 'noch keine Gegenzeichnung',
  'transparency.edit': 'Zeugen festlegen',
  'transparency.edit.keys': 'Prüfschlüssel der Zeugen (einer pro Zeile; gleicher Name: ein Zeuge; höchstens 8 Zeugen)',
  'transparency.edit.threshold': 'Nötige Gegenzeichnungen',
  'transparency.edit.save': 'Zeugen speichern',
  'transparency.edit.saved': 'Zeugen gespeichert',
  'transparency.accept.title': 'Transparenz-Alarm bestätigen?',
  'transparency.accept.body':
    'Bestätige erst, wenn du die Ursache kennst: ein Server, der aus einer Sicherung zurückgespielt wurde, eine Abspaltung, die du aufgelöst hast, oder Sicherheitsnummern, die du neu verglichen hast. Das Gerät verwirft dann seine Sicht und prüft den Baum von vorn. Findet es wieder einen Widerspruch, bleibt der Alarm.',
  'transparency.accept.evidence': 'Befund',
  'transparency.evidence.save': 'Beweis speichern …',
  'transparency.evidence.saved': 'Der Beweis ist gespeichert. Andere können damit prüfen, was der Server unterschrieben hat.',
  'transparency.accept.check': 'Ich kenne die Ursache und habe sie geprüft.',
  'transparency.accept.confirm': 'Alarm bestätigen',
  'transparency.accept.done': 'Bestätigt; die neue Prüfung fand keinen Widerspruch.',
  'transparency.accept.again': 'Die neue Prüfung fand wieder einen Widerspruch. Der Alarm bleibt.',

  'deletion.title': 'Konto löschen',
  'deletion.hint': 'Löscht das Konto auf dem Server endgültig. Das lässt sich nicht rückgängig machen.',
  'deletion.open': 'Konto löschen …',
  'deletion.dialog.title': 'Konto „{handle}“ endgültig löschen?',
  'deletion.dialog.body':
    'Das löscht das Konto bei {server} sofort und endgültig: seine Geräte, Wiederherstellungscodes, Maschinen, Freigabelinks und jeden Tresor, den nur es öffnen kann. Geteilte Tresore behalten, was es für andere Mitglieder geschrieben hat. Wer seine Daten behalten will, exportiert vorher mit „symbolon account export“.',
  'deletion.dialog.handle': 'Zur Bestätigung den Kontonamen „{handle}“ eingeben',
  'deletion.dialog.confirm': 'Endgültig löschen',
  'deletion.blocked':
    'Nichts wurde gelöscht. Das Konto ist einziger Admin oder Besitzer dieser Tresore und Organisationen. Übergib sie zuerst oder entferne die anderen Mitglieder:',
  'deletion.blocker.vault': 'Tresor „{name}“, {members} weitere Mitglieder',
  'deletion.blocker.org': 'Organisation „{name}“, {members} weitere Mitglieder',
  'deletion.tooEarly':
    'Nichts wurde gelöscht. Dieses Gerät ist erst seit weniger als 7 Tagen im Konto; so kann niemand mit einem frisch hinzugefügten Gerät dein Konto löschen. Möglich ist es ab {date} oder sofort von einem älteren Gerät.',
  'deletion.localLeft':
    'Das Konto ist gelöscht. Die lokalen Daten dieses Geräts konnten nicht vollständig entfernt werden; lösche den Datenordner der App und unter Linux den Eintrag im Schlüsselbund von Hand.',
} as const;
