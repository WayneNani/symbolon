import { describe, expect, it } from 'vitest';
import { creationJSON, requestJSON } from './json';

const bytes = (...b: number[]) => new Uint8Array(b);

describe('the JSON of the options', () => {
  it('has everything the app reads of a creation', () => {
    const view = new DataView(bytes(0, 1, 2, 3, 0).buffer, 1, 3);
    const o: PublicKeyCredentialCreationOptions = {
      rp: { id: 'example.org', name: 'Example' },
      user: { id: bytes(9).buffer, name: 'alice', displayName: 'Alice' },
      challenge: view,
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
      excludeCredentials: [{ type: 'public-key', id: bytes(4, 5), transports: ['usb'] }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'required' },
      attestation: 'direct',
      extensions: { credProps: true, prf: { eval: { first: bytes(1) } }, largeBlob: { support: 'required' } },
    };
    expect(JSON.parse(creationJSON(o, ['client-device']))).toEqual({
      rp: { id: 'example.org' },
      user: { id: 'CQ', name: 'alice' },
      challenge: 'AQID',
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
      excludeCredentials: [{ type: 'public-key', id: 'BAU' }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required' },
      hints: ['client-device'],
      extensions: { credProps: true, prf: {}, largeBlob: { support: 'required' } },
    });
  });

  it('has everything the app reads of a sign-in', () => {
    const o: PublicKeyCredentialRequestOptions = {
      rpId: 'example.org', challenge: bytes(1), userVerification: 'discouraged', allowCredentials: [{ type: 'public-key', id: bytes(2) }],
    };
    expect(JSON.parse(requestJSON(o, undefined))).toEqual({
      rpId: 'example.org', challenge: 'AQ', userVerification: 'discouraged', allowCredentials: [{ type: 'public-key', id: 'Ag' }],
    });
  });
});
