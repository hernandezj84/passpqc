// Passkeys with the WebAuthn PRF extension. This is the only authenticator that is published.
// Local testing replaces this whole file with dev/authenticator.js (see tools/dev-server.mjs).
import { equalBytes, randomBytes, toBase64Url } from './crypto.js';

export const DEV = false;
export const DB_NAME = 'vault';
export const METHOD_NAME = 'Face ID';

export class PrfUnavailableError extends Error {}

export function isSupported() {
  return Boolean(globalThis.PublicKeyCredential && navigator.credentials?.create);
}

async function evaluatePrf(passkeys) {
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId: location.hostname,
      userVerification: 'required',
      allowCredentials: passkeys.map(({ credentialId }) => ({ type: 'public-key', id: credentialId })),
      extensions: {
        prf: {
          evalByCredential: Object.fromEntries(
            passkeys.map(({ credentialId, salt }) => [toBase64Url(credentialId), { first: salt }]),
          ),
        },
      },
    },
  });
  const output = credential.getClientExtensionResults().prf?.results?.first;
  if (!output) throw new PrfUnavailableError('No PRF output');
  return { credentialId: new Uint8Array(credential.rawId), prfOutput: new Uint8Array(output) };
}

// askContinue: waits for a tap, for browsers that want a new gesture before the second prompt.
export async function register(label, askContinue) {
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: randomBytes(32),
      rp: { id: location.hostname, name: 'Vault' },
      // Random per passkey: reusing a user id can overwrite the passkey already in iCloud Keychain.
      user: { id: randomBytes(32), name: `Vault: ${label}`, displayName: `Vault: ${label}` },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: {
        authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required',
      },
      extensions: { prf: {} },
    },
  });
  if (!credential.getClientExtensionResults().prf?.enabled) throw new PrfUnavailableError('PRF disabled');
  const passkey = { credentialId: new Uint8Array(credential.rawId), salt: randomBytes(32) };
  let result;
  try {
    result = await evaluatePrf([passkey]);
  } catch (error) {
    if (error.name !== 'NotAllowedError' || !(await askContinue())) throw error;
    result = await evaluatePrf([passkey]);
  }
  return { ...passkey, prfOutput: result.prfOutput };
}

export async function unlock(passkeys) {
  const { credentialId, prfOutput } = await evaluatePrf(passkeys);
  const record = passkeys.find((passkey) => equalBytes(passkey.credentialId, credentialId));
  if (!record) throw new Error('Unknown passkey');
  return { record, prfOutput };
}
