/**
 * Optional WebAuthn PRF extension helper for hardware key / biometric unlock.
 * Note: PRF support depends on both the browser and the authenticator.
 */

type PrfResults = { first?: ArrayBuffer }
type AuthExtensionsClientOutputsWithPrf = AuthenticationExtensionsClientOutputs & {
  prf?: { enabled?: boolean; results?: PrfResults }
}

const toBuf = (u: Uint8Array): ArrayBuffer =>
  u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function' &&
    typeof navigator.credentials?.get === 'function'
  )
}

export async function registerPasskeyForVault(
  prfSalt: Uint8Array,
): Promise<{ credentialId: Uint8Array; prfSecret: Uint8Array }> {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys are not supported in this browser.')
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32))
  const userId = crypto.getRandomValues(new Uint8Array(16))

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'docSecurity' },
      user: { id: userId, name: 'vault-owner', displayName: 'docSecurity Vault Owner' },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },  // ES256
        { type: 'public-key', alg: -257 }, // RS256
      ],
      authenticatorSelection: {
        userVerification: 'required',
        residentKey: 'preferred',
      },
      timeout: 60000,
      extensions: {
        prf: { eval: { first: toBuf(prfSalt) } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null

  if (!cred) throw new Error('Passkey registration was canceled.')
  const ext = cred.getClientExtensionResults() as AuthExtensionsClientOutputsWithPrf
  const first = ext.prf?.results?.first
  if (!first) {
    throw new Error('Your browser or security key does not support the WebAuthn PRF extension.')
  }
  return {
    credentialId: new Uint8Array(cred.rawId),
    prfSecret: new Uint8Array(first),
  }
}

export async function getPasskeyPrfSecret(
  credentialId: Uint8Array,
  prfSalt: Uint8Array,
): Promise<Uint8Array> {
  if (!isWebAuthnSupported()) {
    throw new Error('Passkeys are not supported in this browser.')
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32))

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge,
      allowCredentials: [{ type: 'public-key', id: toBuf(credentialId) }],
      userVerification: 'required',
      timeout: 60000,
      extensions: {
        prf: { eval: { first: toBuf(prfSalt) } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null

  if (!assertion) throw new Error('Passkey unlock was canceled.')
  const ext = assertion.getClientExtensionResults() as AuthExtensionsClientOutputsWithPrf
  const first = ext.prf?.results?.first
  if (!first) {
    throw new Error('Passkey did not return a PRF secret.')
  }
  return new Uint8Array(first)
}
