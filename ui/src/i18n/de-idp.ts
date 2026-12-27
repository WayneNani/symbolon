/** German texts of the IdP login of the desktop app (spec/24 IP-8a, OI-250), part of the reference catalogue de.ts. */
export const deIdP = {
  'idp.title': 'Anmeldung bei Organisationen',
  'idp.hint':
    'Diese Organisationen verlangen eine Anmeldung bei ihrem Identitätsanbieter, bevor ihre Tresore öffnen. Die Anmeldung läuft im Browser deines Systems; Symbolon sieht dein Passwort dort nicht.',
  'idp.valid': 'angemeldet',
  'idp.needed': 'Anmeldung nötig',
  'idp.until': 'Gültig bis {date}',
  'idp.login': 'Im Browser anmelden',
  'idp.waiting': 'Warte auf die Anmeldung im Browser …',
  'idp.cancel': 'Abbrechen',
  'idp.done': 'Angemeldet bei {name}, gültig bis {date}.',
  'idp.notEnforced':
    'Der Server prüft die Richtlinie noch nicht; ein Besitzer oder Admin der Organisation richtet das mit seiner Anmeldung ein.',
  'idp.subjectChanged': 'Achtung: Das Konto beim Identitätsanbieter ist ein anderes als bei der letzten Anmeldung auf diesem Gerät.',
  'idp.cancelled': 'Anmeldung abgebrochen oder abgelaufen.',
} as const;
