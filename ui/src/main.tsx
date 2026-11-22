// Dev preview entry: the UI with the in-memory FakeBackend and sample data. The desktop app (AP 2.2) and the
// browser extension (AP 2.4) get their own entries that pass their VaultBackend to <App>.
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { FakeBackend } from './backend/fake';
import './index.css';

export function mount(container: HTMLElement): void {
  createRoot(container).render(
    <StrictMode>
      <App backend={new FakeBackend()} />
    </StrictMode>,
  );
}

const root = document.getElementById('root');
if (root !== null) {
  mount(root);
}
