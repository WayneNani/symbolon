import type { IdPBackend, IdPLoginResult, IdPOrgView } from './idp-types';

type Call = <T>(method: string, ...args: unknown[]) => Promise<T>;

/** IdPBackend over the Wails bindings (OI-250). */
export class WailsIdP implements IdPBackend {
  constructor(private readonly call: Call) {}

  listIdPOrgs(): Promise<IdPOrgView[]> {
    return this.call('ListIdPOrgs');
  }
  idpLogin(orgId: string): Promise<IdPLoginResult> {
    return this.call('IdPLogin', orgId);
  }
  cancelIdPLogin(): Promise<void> {
    return this.call('CancelIdPLogin');
  }
}
