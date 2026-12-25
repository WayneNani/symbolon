/** German texts of the vaults that wait for the acceptance of their owner (spec/05 SH-11, OI-327), part of de.ts. */
export const deConsent = {
  'nav.waiting': 'Wartende Tresore',
  'nav.waiting.count.one': '{count} Tresor wartet auf deine Entscheidung',
  'nav.waiting.count.other': '{count} Tresore warten auf deine Entscheidung',
  'nav.waiting.more': 'mindestens {count} Tresore warten auf deine Entscheidung',

  'waiting.title': 'Wartende Tresore',
  'waiting.hint':
    'Diese Tresore teilt jemand mit dir, den du noch nicht angenommen hast. Symbolon benutzt nichts daraus: Sie fehlen in Listen, Suche, Ausfüllen und Prüfungen. Erwartest du einen Tresor nicht, musst du nichts tun.',
  'waiting.empty': 'Kein Tresor wartet.',
  'waiting.more': 'Weitere anzeigen',
  'waiting.account.unknown': 'Von einem unbekannten Konto ({id}…)',
  'waiting.account.known': 'Von {name}',
  'waiting.org': 'Von einer Organisation ({id}…), der dieses Gerät nicht beigetreten ist',
  'waiting.org.body':
    'Das behauptet nur der Server. Lass dir von einem Admin der Organisation eine Einladung geben und tritt ihr bei (symbolon org join); danach ist der Tresor da.',
  'waiting.problem': 'Tresor {id}… lässt sich nicht prüfen',
  'waiting.vault': 'Tresor {id}…',
  'waiting.role.read': 'nur lesen',
  'waiting.role.write': 'lesen und schreiben',
  'waiting.role.admin': 'verwalten',
  'waiting.accept': 'Annehmen …',
  'waiting.acceptLabel': '{title} annehmen',

  'waiting.dialog.title': 'Besitzer dieses Tresors annehmen?',
  'waiting.dialog.body':
    'Danach benutzt Symbolon alle Tresore dieses Kontos: Ihre Einträge erscheinen in Listen, Suche und Ausfüllen. Frag die Person, von der du den Tresor erwartest, und vergleicht die Sicherheitsnummer persönlich oder in einem Anruf.',
  'waiting.dialog.number': 'Eure Sicherheitsnummer',
  'waiting.dialog.name': 'Name für diesen Kontakt',
  'waiting.dialog.name.hint': 'Ohne Leerzeichen, „/“ und „@“, höchstens 64 Zeichen. Nur du siehst ihn.',
  'waiting.dialog.name.invalid': 'Dieser Name geht nicht: Er ist leer, enthält ein Leerzeichen, „/“ oder „@“ oder gehört schon einem Kontakt.',
  'waiting.dialog.changed':
    'Der Server zeigt für dieses Konto jetzt einen anderen Schlüssel. Es wurde nichts angenommen. Vergleiche die Nummer neu, bevor du es noch einmal versuchst.',
  'waiting.dialog.confirm': 'Annehmen',
  'waiting.accepted': 'Angenommen: Die Tresore dieses Kontos sind jetzt da.',
} as const;
