/**
 * The IdP login of the desktop app (spec/24 IP-8a, OI-250): orgs whose policy requires a recent login at their
 * OpenID Connect IdP before their vaults open. Optional on VaultBackend: hosts without it show no IdP card.
 *
 * Rules for implementations:
 * - The authorization URL opens in the system browser, never in the web view (RFC 8252 §8.12); the UI sees no URL,
 *   no code and no token.
 * - Until a login is recorded the org's vaults stay refused (fail closed, IP-17).
 */

export interface IdPOrgView {
  orgId: string;
  name: string;
  issuer: string;
  /** End of this device's recorded login (ISO 8601); null without one for the current policy. */
  validUntil: string | null;
  valid: boolean;
}

export interface IdPLoginResult {
  validUntil: string;
  /** False while the server has no mirror of the policy and this account cannot set it (IP-15). */
  enforced: boolean;
  /** The IdP account differs from the one of this device's previous login (IP-17). */
  subjectChanged: boolean;
}

export interface IdPBackend {
  listIdPOrgs(): Promise<IdPOrgView[]>;
  /**
   * Opens the IdP in the system browser and waits for the login (at most 5 minutes). Rejects "cancelled" when the
   * user or the IdP ended it, "unavailable" when the IdP is not reachable, "integrity" for a token that fails the
   * client's check, "invalid" without a policy or while another login runs.
   */
  idpLogin(orgId: string): Promise<IdPLoginResult>;
  /** Ends a login that waits for the browser. */
  cancelIdPLogin(): Promise<void>;
}
