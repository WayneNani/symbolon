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
  'settings.devices.hint': 'Ein entferntes Gerät verliert sofort den Zugang; dabei bekommt das Konto neue Schlüssel. Neue Wiederherstellungscodes legt vorerst die CLI an.',
  'settings.devices.current': 'dieses Gerät',
  'settings.devices.remove': 'Entfernen',
  'settings.devices.removeLabel': '{name} entfernen',
  'settings.devices.removed': '{name} entfernt, das Konto hat neue Schlüssel.',
  'settings.remove.title': '„{name}“ entfernen?',
  'settings.remove.body':
    'Das Konto bekommt neue Schlüssel, das Gerät wird beim Server gesperrt. {rotate} Tresore bekommen einen neuen Schlüssel, {anchor} werden neu verankert, {orgs} Organisationen ebenso. War das Gerät verloren, ändere die Geheimnisse der {items} Einträge, die es lesen konnte.',
  'settings.saved': 'Gespeichert',
} as const;
