/** German texts of Auto-Type (spec/25, AP 4.3), part of de.ts. */
export const deAutoType = {
  'autotype.title': 'Auto-Type',
  'autotype.run': 'In das vorige Fenster tippen',
  'autotype.hint':
    'Symbolon verschwindet und tippt nach {seconds} s in das Fenster, das dann den Fokus hat. Beim ersten Mal fragt das System, ob Symbolon die Tastatur steuern darf. Fragt es zu einer anderen Zeit, lehne ab.',
  'autotype.countdown': 'Tippt gleich in das vorige Fenster. Zurück zu Symbolon bricht ab.',
  'autotype.cancel': 'Abbrechen',
  'autotype.typed': 'Eingetippt',
  'autotype.aborted.focus': 'Nicht getippt: Symbolon hatte den Fokus. Wechsle vorher in das Zielfenster.',
  'autotype.aborted.cancelled': 'Auto-Type abgebrochen',
  'autotype.aborted.locked': 'Auto-Type abgebrochen: Symbolon wurde gesperrt.',
  'autotype.aborted.keyboard': 'Auto-Type abgebrochen: Das System hat eine Taste nicht angenommen.',
  'autotype.aborted.closed': 'Auto-Type abgebrochen: Das System hat den Tastaturzugriff beendet.',
  'autotype.denied': 'Das System hat den Tastaturzugriff nicht erlaubt.',
  'autotype.missing': 'Der Eintrag hat keinen Wert für ein Feld der Sequenz.',
  'autotype.badValue': 'Ein Wert enthält Zeilenumbrüche oder Steuerzeichen und wird nicht getippt.',
  'autotype.sequence': 'Sequenz',
  'autotype.sequence.hint': 'Nur {USERNAME}, {PASSWORD}, {TOTP}, {TAB}, {ENTER} und {DELAY:ms}, kein freier Text. Gilt nur auf diesem Gerät.',
  'autotype.sequence.save': 'Sequenz speichern',
  'autotype.sequence.reset': 'Standard',
  'autotype.sequence.saved': 'Sequenz gespeichert',
  'autotype.sequence.invalid': 'Diese Sequenz ist nicht erlaubt.',
  'autotype.unavailable.x11':
    'Auto-Type gibt es nur unter Wayland. In einer X11-Sitzung könnte jedes Programm die getippten Zeichen mitlesen.',
  'autotype.unavailable.not-wayland': 'Auto-Type gibt es nur in einer Wayland-Sitzung.',
  'autotype.unavailable.no-portal':
    'Der Desktop bietet keine Fernsteuerung der Tastatur an (XDG-Portal „RemoteDesktop“). GNOME und KDE haben sie, Sway und Hyprland nicht.',
  'autotype.unavailable.unsupported': 'Auf diesem System gibt es kein Auto-Type.',
  'settings.autotype': 'Auto-Type',
  'settings.autotype.enabled': 'Auto-Type in andere Programme',
  'settings.autotype.hint':
    'Tippt Benutzername, Passwort oder TOTP-Code eines Eintrags in ein anderes Programm, nur wenn du im Eintrag darauf klickst. Die Zwischenablage wird nicht benutzt, in Symbolon selbst wird nie getippt.',
  'settings.autotype.consent':
    'Beim ersten Tippen nach dem Entsperren fragt das System in einem eigenen Dialog, ob Symbolon die Tastatur steuern darf. Die Erlaubnis endet mit dem Sperren oder 10 Minuten nach dem letzten Tippen.',
  'settings.autotype.limits':
    'Symbolon sieht nicht, welches Fenster den Fokus hat. Programme, die über XWayland laufen, können von anderen X11-Programmen mitgelesen werden.',
  'settings.autotype.on': 'Auto-Type eingeschaltet',
  'settings.autotype.off': 'Auto-Type ausgeschaltet',
} as const;
