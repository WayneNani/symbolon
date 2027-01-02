/** The entry of the page script (world MAIN, document_start, frame 0). Wiring only. */
import { install } from '../page';

// Without them (an http page, a browser without WebAuthn) there is nothing to stand before.
if ('PublicKeyCredential' in window && 'credentials' in navigator) {
  install(window);
}
