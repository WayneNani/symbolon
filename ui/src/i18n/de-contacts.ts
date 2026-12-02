/** German texts of the contacts screen of the desktop app (spec/13 AV-7a, OI-8), part of the reference catalogue de.ts. */
export const deContacts = {
  'nav.contacts': 'Kontakte',

  'contacts.title': 'Kontakte',
  'contacts.hint':
    'Konten, mit denen du Tresore oder eine Organisation teilst. Prüfe die Sicherheitsnummer, bevor du etwas Wichtiges teilst: Nur so merkst du, wenn ein Server dir einen fremden Schlüssel unterschiebt.',
  'contacts.empty': 'Noch keine Kontakte. Kontakte entstehen, wenn du mit jemandem teilst (symbolon contact add).',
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
} as const;
