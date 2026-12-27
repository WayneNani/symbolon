/** German texts of the contacts screen of the desktop app (spec/13 AV-7a, OI-8), part of the reference catalogue de.ts. */
export const deContacts = {
  'nav.contacts': 'Kontakte',

  'contacts.title': 'Kontakte',
  'contacts.hint':
    'Konten, mit denen du Tresore oder eine Organisation teilst. Prüfe die Sicherheitsnummer, bevor du etwas Wichtiges teilst: Nur so merkst du, wenn ein Server dir einen fremden Schlüssel unterschiebt.',
  'contacts.empty': 'Noch keine Kontakte. Sie entstehen, wenn du jemanden hinzufügst, etwas teilst oder einer Organisation beitrittst.',
  'contacts.pin.verified': 'geprüft',
  'contacts.pin.tofu': 'nicht geprüft',
  'contacts.pin.seen': 'nur gesehen',
  'contacts.verifiedAt': 'Geprüft am {date}',
  'contacts.check': 'Prüfen',
  'contacts.show': 'Nummer zeigen',
  'contacts.verify.title': 'Sicherheitsnummer mit {name}',
  'contacts.verify.body':
    'Vergleicht die Nummer persönlich oder in einem Anruf, bei dem ihr euch an der Stimme erkennt. Eine Nachricht über einen anderen Weg reicht nicht.',
  'contacts.verify.number': 'Eure Sicherheitsnummer',
  'contacts.verify.typed': 'Nummer, die {name} dir vorliest',
  'contacts.verify.submit': 'Bestätigen',
  'contacts.verify.mismatch':
    'Die Nummern stimmen nicht überein. Teile nichts mit {name}, bis ihr den Grund kennt, und prüft noch einmal.',
  'contacts.verify.done': 'Diese Nummer hast du schon mit dem Kontakt verglichen.',
  'contacts.verify.close': 'Schließen',
  'contacts.verified': '{name} ist geprüft.',
  'contacts.server.hint': 'Zeigt der Server noch dasselbe Konto?',
  'contacts.server.check': 'Beim Server prüfen',
  'contacts.server.current': 'Der Server zeigt das Konto von {name} so, wie dieses Gerät es kennt.',
  'contacts.fork.body':
    'Das Konto-Log von {name} hat sich ab Eintrag {seq} gegabelt. Bis du entscheidest, erkennt dieses Gerät nichts von {name} an und teilt nichts mit {name}.',
  'contacts.fork.unresolved': 'Der Server zeigt keine gültige Auflösung. Teile nichts mit {name} und frag nach, was passiert ist.',
  'contacts.fork.resolved':
    'Der Server zeigt eine Auflösung (Eintrag {seq}, {hash}), die gegen deinen Pin standhält. Frag {name} persönlich oder in einem Anruf, ob {name} einen Fork des eigenen Kontos aufgelöst hat. Nur dann setz den Pin um.',
  'contacts.fork.accept': 'Pin umsetzen',
  'contacts.fork.accepted': 'Der Pin von {name} steht auf der Auflösung.',
  'contacts.key.changed':
    'Der Server zeigt für {name} einen anderen Schlüssel. Das ist ein Angriff oder ein neues Konto. Teile nichts, bis {name} dir die neue Nummer bestätigt.',
  'contacts.key.uncomparable':
    'Das Konto-Log von {name} hat sich gegabelt, und dieses Gerät kann den Fork nicht vergleichen. Neu anpinnen geht nur, wenn {name} dir die Nummer bestätigt.',
  'contacts.key.number': 'Sicherheitsnummer des Servers',
  'contacts.key.accept': 'Neu anpinnen',
  'contacts.key.accepted': '{name} ist neu angepinnt und geprüft.',
} as const;
