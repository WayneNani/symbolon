/** German texts of the account maintenance of the desktop app (OI-75), part of de.ts. */
export const deAccount = {
  'recovery.title': 'Wiederherstellungscodes',
  'recovery.hint':
    'Mit einem Code holst du dein Konto auf ein neues Gerät, wenn kein anderes mehr da ist. Ein neuer Satz ersetzt alle aktiven Codes.',
  'recovery.count': '{remaining} von {total} Codes aktiv',
  'recovery.new': 'Neue Codes erzeugen',
  'recovery.ask.title': 'Neue Wiederherstellungscodes erzeugen?',
  'recovery.ask.body': 'Es entsteht ein Satz aus {total} Codes. Erst wenn du einen davon wieder eintippst, wird er gespeichert.',
  'recovery.ask.replace':
    'Es entsteht ein Satz aus {total} Codes. Die {remaining} aktiven Codes werden ungültig und das Konto bekommt neue Schlüssel, sobald du einen neuen Code wieder eintippst.',
  'recovery.ask.confirm': 'Erzeugen',
  'recovery.sheet.title': 'Deine neuen Wiederherstellungscodes',
  'recovery.sheet.description':
    'Schreibe sie jetzt auf oder drucke sie aus; sie werden nur einmal angezeigt. Jeder Code allein kann das Konto übernehmen: bewahre das Blatt sicher auf.',
  'recovery.sheet.codes': 'Codes',
  'recovery.sheet.server': 'Server',
  'recovery.sheet.account': 'Konto',
  'recovery.sheet.fingerprint': 'Konto-Fingerabdruck',
  'recovery.sheet.rpId': 'Passkey-RP-ID',
  'recovery.sheet.rpIdHint': 'Ein Gerät, das mit einem Code wiederhergestellt wird, braucht diese RP-ID.',
  'recovery.sheet.print': 'Drucken',
  'recovery.sheet.next': 'Ich habe sie notiert',
  'recovery.typeBack.label': 'Tippe einen der Codes ein',
  'recovery.typeBack.hint': 'So ist sicher, dass du sie notiert hast. Groß- und Kleinschreibung und Bindestriche sind egal.',
  'recovery.typeBack.submit': 'Codes speichern',
  'recovery.typeBack.wrong.one': 'Das ist keiner der Codes. Noch {count} Versuch.',
  'recovery.typeBack.wrong.other': 'Das ist keiner der Codes. Noch {count} Versuche.',
  'recovery.dropped': 'Kein Code stimmte; es wurde nichts gespeichert. Die bisherigen Codes gelten weiter.',
  'recovery.stored': 'Neue Wiederherstellungscodes gespeichert.',
  'recovery.storedReplaced': 'Neue Wiederherstellungscodes gespeichert; die {removed} alten gelten nicht mehr, das Konto hat neue Schlüssel.',
  'recovery.busy': 'Wird gespeichert …',
} as const;
