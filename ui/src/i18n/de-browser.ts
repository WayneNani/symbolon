/** German texts of the browser extension screens of the desktop app (AP 2.4), part of the reference catalogue de.ts. */
export const deBrowser = {
  'nav.browser': 'Browser-Erweiterung',

  'browser.pair.title': 'Browser-Erweiterung koppeln?',
  'browser.pair.body':
    'Eine Browser-Erweiterung möchte auf passende Anmeldungen zugreifen. Koppele nur, wenn du das gerade in der Erweiterung gestartet hast.',
  'browser.pair.browser': 'Browser',
  'browser.pair.extension': 'Erweiterung',
  'browser.pair.program': 'Programm',
  'browser.pair.unknownProgram': 'unbekannt',
  'browser.pair.code': 'Code aus der Erweiterung',
  'browser.pair.code.hint': 'Die Erweiterung zeigt einen achtstelligen Code. Tippe ihn hier ein.',
  'browser.pair.wrong.one': 'Der Code stimmt nicht. Noch {count} Versuch.',
  'browser.pair.wrong.other': 'Der Code stimmt nicht. Noch {count} Versuche.',
  'browser.pair.remaining': 'Wird in {seconds} s abgelehnt',
  'browser.pair.deny': 'Ablehnen',
  'browser.pair.confirm': 'Koppeln',
  'browser.pair.done.title': 'Fast fertig',
  'browser.pair.done.body': 'Gib diesen Code in der Erweiterung ein, um die Kopplung dort abzuschließen:',
  'browser.pair.done.close': 'Fertig',
  'browser.kind.chromium': 'Chrome, Edge oder Chromium',
  'browser.kind.firefox': 'Firefox',

  'browser.list.title': 'Browser-Erweiterung',
  'browser.list.hint':
    'Gekoppelte Erweiterungen sehen nur Titel und Benutzernamen der Anmeldungen, die zur aktuellen Seite passen. Ein Passwort geben sie erst nach deiner Auswahl heraus.',
  'browser.list.empty': 'Keine Erweiterung gekoppelt. Starte die Kopplung im Menü der Erweiterung.',
  'browser.connect': 'Browser verbinden',
  'browser.connect.more': 'Weiteren Browser verbinden',
  'browser.connect.command':
    'Führe diesen Befehl einmal im Terminal aus. Er verbindet die Browser auf diesem Computer mit Symbolon, auch die aus Flatpak.',
  'browser.connect.copy': 'Befehl kopieren',
  'browser.connect.copied': 'Befehl kopiert',
  'browser.connect.restart': 'Starte den Browser neu und installiere dort die Erweiterung.',
  'browser.connect.pair': 'Öffne das Menü der Erweiterung und wähle „Mit der Desktop-App koppeln“.',
  'browser.list.created': 'Gekoppelt am {date}',
  'browser.list.remove': 'Entfernen',
  'browser.list.remove.title': 'Kopplung entfernen?',
  'browser.list.remove.body': 'Die Erweiterung verliert sofort den Zugriff. Für eine neue Nutzung muss sie neu gekoppelt werden.',
  'browser.list.removed': 'Kopplung entfernt',
  'browser.releases.show': 'Freigaben',
  'browser.releases.title': 'Freigaben an diese Erweiterung',
  'browser.releases.hint':
    'Jedes Passwort, jeder Einmalcode und jede Anmeldung mit Passkey, die an die Erweiterung ging. Steht hier etwas, das du nicht ausgewählt hast, entferne die Kopplung.',
  'browser.releases.empty': 'Noch keine Freigaben.',
  'browser.releases.since':
    'Das Protokoll war beschädigt und wurde am {date} neu begonnen. Ältere Freigaben sind nicht mehr bekannt.',
  'browser.releases.kind.login': 'Anmeldung',
  'browser.releases.kind.totp': 'Einmalcode',
  'browser.releases.kind.passkey': 'Passkey',
} as const;
