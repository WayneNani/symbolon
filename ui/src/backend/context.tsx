import { createContext, useContext, type ReactNode } from 'react';
import type { AppInfo, VaultBackend } from './types';

interface BackendContextValue {
  backend: VaultBackend;
  info: AppInfo;
}

const BackendContext = createContext<BackendContextValue | null>(null);

export function BackendProvider({ backend, info, children }: BackendContextValue & { children: ReactNode }) {
  return <BackendContext value={{ backend, info }}>{children}</BackendContext>;
}

function useBackendContext(): BackendContextValue {
  const value = useContext(BackendContext);
  if (value === null) {
    throw new Error('BackendProvider missing');
  }
  return value;
}

export function useBackend(): VaultBackend {
  return useBackendContext().backend;
}

export function useAppInfo(): AppInfo {
  return useBackendContext().info;
}
