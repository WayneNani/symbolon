/** German texts of the website icons of the desktop app (AP 3.11, spec/19), part of the reference catalogue de.ts. */
export const deIcons = {
  'nav.icons': 'Website-Icons',

  'icons.title': 'Website-Icons',
  'icons.hint':
    'Zeigt in der Liste das Icon der Website eines Eintrags statt des Anfangsbuchstabens. Icons sind nur Schmuck: Sie bestätigen nicht, dass eine Seite echt ist.',
  'icons.enabled': 'Website-Icons anzeigen',
  'icons.service': 'Adresse des Icon-Dienstes',
  'icons.service.hint':
    'Die Adresse nennt dir, wer deinen Symbolon-Server betreibt, zum Beispiel https://icons.example.org. Sie gilt nur für dieses Gerät.',
  'icons.save': 'Speichern',
  'icons.saved.on': 'Website-Icons eingeschaltet',
  'icons.saved.off': 'Website-Icons ausgeschaltet, gespeicherte Icons gelöscht',
  'icons.error.invalid':
    'Die Adresse muss mit https:// beginnen und darf nur einen Hostnamen und einen Port enthalten, keinen Pfad.',
  'icons.privacy.title': 'Was der Icon-Dienst erfährt',
  'icons.privacy.host':
    'Nur der Hostname aus der Adresse eines Eintrags geht an den Icon-Dienst deines Betreibers, nie Pfade, Passwörter, Benutzernamen oder andere Felder.',
  'icons.privacy.internal': 'Interne Namen (etwa .local, .lan, .internal) und IP-Adressen bleiben auf diesem Gerät.',
  'icons.privacy.account':
    'Die Anfragen tragen kein Konto und kein Gerät. Der Icon-Dienst sieht aber die IP-Adresse, von der sie kommen.',
  'icons.privacy.when': 'Icons werden im Hintergrund geladen, höchstens einmal pro Stunde, nicht beim Öffnen eines Eintrags.',
  'icons.privacy.policy': 'Eine Organisation kann Icons für ihre Team-Tresore verbieten; deren Einträge zeigen dann keine Icons.',
  'icons.privacy.off': 'Standardmäßig aus. Ausschalten löscht alle gespeicherten Icons.',
} as const;
