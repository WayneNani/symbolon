/** German texts of a page's passkey request in the desktop app (spec/14 BX-43 ff.), part of the reference catalogue de.ts. */
export const dePasskey = {
  'passkey.host': 'auf {host}',
  'passkey.account': 'Konto',
  'passkey.place': '{title} · {vault}',
  'passkey.place.shared': '{title} · {vault} (geteilt)',
  'passkey.elsewhere': 'Anderen Schlüssel oder Gerät benutzen',
  'passkey.ok': 'Verstanden',
  'passkey.working': 'Einen Moment …',

  'passkey.signIn.title': 'Mit Passkey anmelden?',
  'passkey.signIn.which': 'Mit welchem Konto?',
  'passkey.signIn.confirm': 'Anmelden',
  'passkey.signIn.changed': 'Der Eintrag hat sich geändert. Du bist nicht angemeldet. Fang auf der Webseite noch einmal an.',
  'passkey.signIn.foreign': 'Andere können oder konnten in „{vault}“ schreiben. Prüfe, ob das dein Konto ist.',

  'passkey.create.title': 'Passkey speichern?',
  'passkey.create.where': 'Wohin?',
  'passkey.create.item': 'Vorhandener Eintrag · {vault}',
  'passkey.create.new': 'Neuer Eintrag',
  'passkey.create.confirm': 'Passkey speichern',
  'passkey.create.shared': '„{vault}“ ist geteilt. Alle, die den Eintrag sehen, können sich damit anmelden.',
  'passkey.create.existing':
    'In {place} ist schon ein Passkey für dieses Konto. Er bleibt. Klappt der neue, kannst du den alten entfernen.',
  'passkey.create.unclear':
    'Der Server hat nichts bestätigt. „Erneut versuchen“ prüft zuerst, ob der Passkey schon da ist. Brichst du ab, kann im Tresor einer liegen, den die Webseite nicht kennt. Entferne ihn dann.',
  'passkey.create.retry': 'Erneut versuchen',
  'passkey.create.changed': 'Der Eintrag hat sich geändert. Es wurde nichts gespeichert. Wähle noch einmal.',

  'passkey.pin.wrong.one': 'Die PIN stimmt nicht. Noch {count} Versuch, dann sperrt sich der Schlüssel.',
  'passkey.pin.wrong.other': 'Die PIN stimmt nicht. Noch {count} Versuche, dann sperrt sich der Schlüssel.',

  'passkey.unverifiable.title': 'Hier reicht dein Schloss nicht',
  'passkey.unverifiable.body': 'Diese Seite verlangt eine PIN oder einen Fingerabdruck. Dein Computer öffnet Symbolon ohne beides.',
  'passkey.unverifiable.hint': 'In den Einstellungen kannst du einen Sicherheitsschlüssel einrichten.',

  'passkey.excluded.title': 'Hier ist schon ein Passkey',
  'passkey.excluded.body': 'Für dieses Konto ist schon einer gespeichert: {place}. Du kannst dich damit anmelden.',

  'passkey.ended.title': 'Die Webseite hat abgebrochen',
  'passkey.ended.body': 'Fang dort noch einmal an, wenn du weitermachen willst.',

  'passkey.unclear.title': 'Vielleicht doch gespeichert',
  'passkey.unclear.body': 'Im Tresor kann ein Passkey liegen, den die Webseite nicht kennt. Entferne ihn dann.',

  'passkey.orphan.title': 'Die Webseite kennt ihn nicht',
  'passkey.orphan.body': 'Der Passkey ist gespeichert, aber die Anfrage der Webseite war schon zu Ende. Entferne ihn und lege ihn neu an.',
  'passkey.orphan.keep': 'Behalten',
  'passkey.orphan.remove': 'Passkey entfernen',

  'passkey.loading.title': 'Symbolon lädt deine Einträge',
  'passkey.loading.body': 'Danach geht es mit dem Passkey weiter.',
  'passkey.loading.leave': 'Im Browser weitermachen',

  'passkey.unlock.hint': 'Dein Browser fragt nach einem Passkey. Entsperre, um weiterzumachen.',
  'passkey.unlock.leave': 'Nicht jetzt, im Browser weitermachen',

  'passkey.return.title': 'Geh zurück zum Browser',
  'passkey.return.body': 'Dort geht es weiter. Halte deinen Schlüssel oder dein Gerät bereit.',
} as const;
