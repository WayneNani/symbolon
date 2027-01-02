/** The JSON forms of WebAuthn Level 3: the options of a page for the app, and the app's answer as what the page expects. */
import { b64, unb64, type Bytes } from '../protocol/bytes';
import type { PasskeyKind } from '../protocol/inner';

/** The bytes of a buffer, whatever window it comes from; throws for anything else. */
function encoded(v: BufferSource): string {
  return b64(ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : new Uint8Array(ArrayBuffer.prototype.slice.call(v, 0)));
}

function descriptors(list: PublicKeyCredentialDescriptor[] | undefined) {
  return list === undefined ? undefined : Array.from(list, (d) => ({ type: d.type, id: encoded(d.id) }));
}

/** The options that the app reads (29 PA-2); throws for what is no option, which the browser then answers. */
export function creationJSON(o: PublicKeyCredentialCreationOptions, hints: unknown): string {
  const e = o.extensions;
  return JSON.stringify({
    rp: { id: o.rp.id },
    user: { id: encoded(o.user.id), name: o.user.name },
    challenge: encoded(o.challenge),
    pubKeyCredParams: Array.from(o.pubKeyCredParams, (p) => ({ type: p.type, alg: p.alg })),
    excludeCredentials: descriptors(o.excludeCredentials),
    authenticatorSelection: {
      authenticatorAttachment: o.authenticatorSelection?.authenticatorAttachment,
      userVerification: o.authenticatorSelection?.userVerification,
    },
    hints,
    extensions: {
      credProps: e?.credProps,
      prf: e?.prf === undefined ? undefined : {},
      largeBlob: e?.largeBlob === undefined ? undefined : { support: e.largeBlob.support },
    },
  });
}

export function requestJSON(o: PublicKeyCredentialRequestOptions, hints: unknown): string {
  return JSON.stringify({
    rpId: o.rpId,
    challenge: encoded(o.challenge),
    allowCredentials: descriptors(o.allowCredentials),
    userVerification: o.userVerification,
    hints,
  });
}

/**
 * Whether the request can only mean a security key: every credential names its transports, and none is this device or a
 * phone. Then a locked app stays as it is (BX-44).
 */
export function securityKeyOnly(list: PublicKeyCredentialDescriptor[] | undefined): boolean {
  return (
    list !== undefined &&
    list.length > 0 &&
    Array.from(list).every((d) => d.transports !== undefined && d.transports.length > 0 && !d.transports.some((t) => t === 'internal' || t === 'hybrid'))
  );
}

interface ResponseJSON {
  id: string;
  rawId: string;
  type: string;
  authenticatorAttachment: string;
  clientExtensionResults: AuthenticationExtensionsClientOutputs;
  response: Record<string, unknown>;
}

function buffer(v: unknown): ArrayBuffer {
  const b: Bytes | null = typeof v === 'string' ? unb64(v) : null;
  if (b === null) {
    throw new TypeError('passkey: response');
  }
  return b.buffer;
}

/** An object of the browser's class whose properties hide the class's own, which only the browser can fill. */
function instance(prototype: object, values: Record<string, unknown>): object {
  const own = Object.entries(values).map(([k, value]) => [k, { value, enumerable: true }] as const);
  return Object.create(prototype, Object.fromEntries(own)) as object;
}

interface Classes {
  PublicKeyCredential: typeof PublicKeyCredential;
  AuthenticatorAttestationResponse: typeof AuthenticatorAttestationResponse;
  AuthenticatorAssertionResponse: typeof AuthenticatorAssertionResponse;
}

/** The credential for the page from the app's RegistrationResponseJSON or AuthenticationResponseJSON. */
export function credential(w: Classes, kind: PasskeyKind, text: string): Credential {
  const json = JSON.parse(text) as ResponseJSON;
  const r = json.response;
  const clientDataJSON = buffer(r['clientDataJSON']);
  const authenticatorData = buffer(r['authenticatorData']);
  let response: object;
  if (kind === 'create') {
    const publicKey = buffer(r['publicKey']);
    response = instance(w.AuthenticatorAttestationResponse.prototype, {
      clientDataJSON,
      attestationObject: buffer(r['attestationObject']),
      getAuthenticatorData: () => authenticatorData,
      getPublicKey: () => publicKey,
      getPublicKeyAlgorithm: () => r['publicKeyAlgorithm'],
      getTransports: () => r['transports'],
    });
  } else {
    const signature = buffer(r['signature']);
    const userHandle = buffer(r['userHandle']);
    response = instance(w.AuthenticatorAssertionResponse.prototype, { clientDataJSON, authenticatorData, signature, userHandle });
  }
  return instance(w.PublicKeyCredential.prototype, {
    id: json.id,
    rawId: buffer(json.rawId),
    type: json.type,
    authenticatorAttachment: json.authenticatorAttachment,
    response,
    getClientExtensionResults: () => json.clientExtensionResults,
    toJSON: () => json,
  }) as Credential;
}
