// Entry of the desktop app (AP 2.2): the UI on the Wails bindings of the Go core (desktop.html, vite build --mode
// desktop). The dev preview keeps src/main.tsx with the FakeBackend.
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from '../App';
import { wailsBackend } from '../backend/wails';
import '../index.css';

export function mountDesktop(container: HTMLElement, globals: Parameters<typeof wailsBackend>[0]): void {
  createRoot(container).render(
    <StrictMode>
      <App backend={wailsBackend(globals)} />
    </StrictMode>,
  );
}

const root = document.getElementById('root');
if (root !== null) {
  mountDesktop(root, window as Parameters<typeof wailsBackend>[0]);
}
