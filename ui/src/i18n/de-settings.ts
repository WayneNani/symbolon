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
  'settings.devices': 'Geräte, Passkeys und Wiederherstellungscodes stehen im Sicherheitsbericht. Geräte entfernen und neue Codes anlegen geht vorerst mit der CLI (symbolon devices rm).',
  'settings.saved': 'Gespeichert',
} as const;
