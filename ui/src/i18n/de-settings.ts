/** German texts of the settings of the desktop app (OI-75), part of de.ts. */
export const deSettings = {
  'nav.settings': 'Einstellungen',
  'settings.title': 'Einstellungen',
  'settings.hint': 'Diese Einstellungen gelten nur für dieses Gerät.',
  'settings.idle': 'Sperren nach Leerlauf',
  'settings.idle.value': '{count} min',
  'settings.clipboard': 'Zwischenablage leeren nach',
  'settings.clipboard.value': '{count} s',
  'settings.breach': 'Leak-Prüfung (Have I Been Pwned)',
  'settings.breach.hint':
    'Prüft Passwörter im Sicherheitsbericht gegen bekannte Leaks. Es verlässt nur der Anfang eines Hashes das Gerät (5 Zeichen), nie ein Passwort.',
  'settings.breach.unavailable': 'Diese Version bringt keine Leak-Prüfung mit.',
  'settings.notifications': 'Die Desktop-App bekommt keine Benachrichtigungen; sie synchronisiert beim Entsperren und bei Benutzung.',
  'settings.devices': 'Geräte',
  'settings.devices.hint': 'Ein entferntes Gerät verliert sofort den Zugang; dabei bekommt das Konto neue Schlüssel.',
  'settings.devices.current': 'dieses Gerät',
  'settings.devices.remove': 'Entfernen',
  'settings.devices.removeLabel': '{name} entfernen',
  'settings.devices.removed': '{name} entfernt, das Konto hat neue Schlüssel.',
  'settings.remove.title': '„{name}“ entfernen?',
  'settings.remove.body':
    'Das Konto bekommt neue Schlüssel, das Gerät wird beim Server gesperrt. {rotate} Tresore bekommen einen neuen Schlüssel, {anchor} werden neu verankert, {orgs} Organisationen ebenso. War das Gerät verloren, ändere die Geheimnisse der {items} Einträge, die es lesen konnte.',
  'settings.saved': 'Gespeichert',
  'settings.securityKey': 'Sicherheitsschlüssel',
  'settings.securityKey.hint':
    'Entsperrt dieses Gerät statt der Systemanmeldung, mit Berührung und PIN eines Schlüssels. Mehrere Schlüssel sind möglich, jeder entsperrt allein; die Systemanmeldung bleibt, bis du sie abschaltest. Der Server erfährt davon nichts.',
  'settings.securityKey.keys': 'Eingetragene Schlüssel',
  'settings.securityKey.key': 'Schlüssel {number}',
  'settings.securityKey.model': '{model} · Herkunft bestätigt',
  'settings.securityKey.unconfirmed': 'Herkunft nicht bestätigt',
  'settings.securityKey.enroll': 'Angeschlossenen Schlüssel einrichten',
  'settings.securityKey.enrollMore': 'Weiteren Schlüssel hinzufügen',
  'settings.securityKey.full': 'Es sind bereits {max} Schlüssel eingetragen, mehr geht nicht.',
  'settings.securityKey.enrollTouch': 'Berühre den Schlüssel viermal, jedes Mal, wenn er blinkt …',
  'settings.securityKey.unchecked':
    'Vor den Prüfungen eingerichtet – entfernen und neu hinzufügen, um nur noch mit Schlüsseln zu entsperren',
  'settings.securityKey.single':
    'Wenn du diesen Schlüssel verlierst, richte das Gerät mit dem Wiederherstellungsblatt neu ein. Ein zweiter Schlüssel verhindert das.',
  'settings.securityKey.secondTip': 'Ein zweiter Schlüssel dient als Ersatz, falls du später nur noch mit Schlüsseln entsperrst.',
  'settings.securityKey.remove': 'Entfernen',
  'settings.securityKey.removeLabel': 'Schlüssel {number} entfernen',
  'settings.securityKey.remove.title': 'Schlüssel {number} entfernen?',
  'settings.securityKey.remove.body':
    'Schlüssel {number} entsperrt dieses Gerät danach nicht mehr. Der Eintrag auf dem Schlüssel selbst bleibt; ihn löscht nur das Werkzeug des Herstellers.',
  'settings.securityKey.remove.authority':
    'Das entfernt ihn nur als Schloss dieses Geräts. Kontoschlüssel bleibt er: Den Passkey entfernst du unter „Geräte“. Ist der Schlüssel verloren, entferne ihn auch auf deinen anderen Geräten.',
  'settings.securityKey.authority': 'Kontoschlüssel',
  'settings.securityKey.deviceOnly': 'Nur für dieses Gerät',
  'settings.securityKey.pending':
    'Deine Schlüssel schützen bisher nur dieses Gerät. Als Kontoschlüssel registriert, melden sie dich auch auf einem neuen Gerät an.',
  'settings.securityKey.register': 'Als Kontoschlüssel registrieren',
  'settings.securityKey.registerLabel': 'Schlüssel {number} als Kontoschlüssel registrieren',
  'settings.securityKey.register.hint':
    'Schließe nur Schlüssel {number} an. Zwei Berührungen; danach kann sich der Schlüssel mit seiner PIN auch auf einem neuen Gerät anmelden. Ein solches Gerät bleibt unbestätigt, und alle deine Geräte erfahren davon.',
  'settings.securityKey.register.name': 'Name im Konto',
  'settings.securityKey.register.default': 'Sicherheitsschlüssel',
  'settings.securityKey.register.start': 'Registrieren',
  'settings.securityKey.register.touch': 'Berühre den Schlüssel zweimal, jedes Mal, wenn er blinkt …',
  'settings.securityKey.register.done': 'Der Schlüssel ist jetzt ein Kontoschlüssel',
  'settings.securityKey.decline': 'Nur für dieses Gerät',
  'settings.securityKey.declineLabel': 'Schlüssel {number} nur für dieses Gerät verwenden',
  'settings.securityKey.declined': 'Schlüssel {number} schützt nur dieses Gerät',
  'settings.securityKey.added': 'Sicherheitsschlüssel eingerichtet',
  'settings.securityKey.removed': 'Schlüssel entfernt',
  'settings.securityKey.keysOnly': 'Nur noch mit Sicherheitsschlüssel entsperren',
  'settings.securityKey.keysOnly.title': 'Nur noch mit Sicherheitsschlüssel entsperren?',
  'settings.securityKey.keysOnly.body':
    'Einer der eingetragenen Schlüssel bestätigt das mit Berührung und PIN, dann wird die Kopie im Schlüsselbund gelöscht. Danach öffnen nur noch die eingetragenen Schlüssel dieses Gerät, die Systemanmeldung nicht mehr. Der letzte Schlüssel lässt sich dann nicht mehr entfernen. Das Gerät bleibt als „software“ eingestuft.',
  'settings.securityKey.keysOnly.single':
    'Du hast nur einen Schlüssel eingetragen. Trage vorher einen zweiten ein: Geht der einzige verloren, hilft nur noch das Wiederherstellungsblatt.',
  'settings.securityKey.keysOnly.confirm': 'Kopie löschen',
  'settings.securityKey.keysOnly.done': 'Kopie im Schlüsselbund gelöscht',
  'settings.securityKey.keysOnly.active':
    'Nur noch die eingetragenen Schlüssel entsperren dieses Gerät; der letzte lässt sich nicht entfernen.',
  'securityKey.pin': 'PIN des Sicherheitsschlüssels',
  'securityKey.continue': 'Weiter',
  'securityKey.touch': 'Berühre den Sicherheitsschlüssel …',
  'securityKey.offer':
    'Mach deinen Sicherheitsschlüssel zum Kontoschlüssel: Dann meldest du dich mit ihm auch auf einem neuen Gerät an.',
  'securityKey.offer.open': 'Einrichten',
  'securityKey.offer.later': 'Später',
} as const;
