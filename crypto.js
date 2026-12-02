// chatAbot end-to-end encryption helpers (pure WebCrypto, no dependencies).
//
// Design:
//  - Each user has an ECDH P-256 identity keypair made in the browser.
//  - The public key is shared (stored in the users collection).
//  - The private key is stored on the server only AFTER being encrypted with a key
//    derived from the user's password, so the server can never read it.
//  - The Firebase login password is NOT the real password: it is a separate PBKDF2
//    derivative, so the server never sees the real password either.
//  - Each pair of friends derives a shared AES-GCM key (ECDH + HKDF). Messages are
//    encrypted with it; the conversation id + sender are bound as AAD.

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;
const ITER = 210000;
const ECDH = { name: 'ECDH', namedCurve: 'P-256' };

export const b64 = (buf) => {
  const u = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
};
export const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const concat = (a, b) => {
  const o = new Uint8Array(a.length + b.length);
  o.set(a, 0);
  o.set(b, a.length);
  return o;
};

async function pbkdf2(password, salt, bytes = 32) {
  const k = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  return subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER }, k, bytes * 8);
}

/** The value actually sent to Firebase Auth as the "password". */
export async function authSecret(username, password) {
  return b64url(await pbkdf2(password, enc.encode('chatAbot:auth:' + username)));
}

export async function newIdentity() {
  const kp = await subtle.generateKey(ECDH, true, ['deriveBits']);
  return {
    pub: b64(await subtle.exportKey('raw', kp.publicKey)),
    pkcs8: new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey)),
  };
}

async function wrapKey(username, password, salt, usage) {
  const bits = await pbkdf2(password, concat(enc.encode('chatAbot:wrap:' + username + ':'), salt));
  return subtle.importKey('raw', bits, 'AES-GCM', false, usage);
}

export async function wrapPrivate(pkcs8, username, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await wrapKey(username, password, salt, ['encrypt']);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, pkcs8);
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

export async function unwrapPrivate(wrapped, username, password) {
  const key = await wrapKey(username, password, unb64(wrapped.salt), ['decrypt']);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(wrapped.iv) }, key, unb64(wrapped.ct)));
}

/** Non-extractable CryptoKey: can be stored in IndexedDB but never read back out. */
export function importPrivate(pkcs8) {
  return subtle.importKey('pkcs8', pkcs8, ECDH, false, ['deriveBits']);
}

export async function chatKey(privateKey, theirPubB64) {
  const pub = await subtle.importKey('raw', unb64(theirPubB64), ECDH, true, []);
  const bits = await subtle.deriveBits({ name: 'ECDH', public: pub }, privateKey, 256);
  const hk = await subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('chatAbot-v1') },
    hk,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function seal(key, text, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, enc.encode(text));
  return { iv: b64(iv), ct: b64(ct) };
}

export async function open(key, { iv, ct }, aad) {
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv), additionalData: enc.encode(aad) }, key, unb64(ct));
  return dec.decode(pt);
}

/** Same 12 groups of digits on both phones if nobody is intercepting. */
export async function fingerprint(pubA, pubB) {
  const [a, b] = [pubA, pubB].sort();
  const h = new Uint8Array(await subtle.digest('SHA-256', enc.encode(a + '|' + b)));
  const groups = [];
  for (let i = 0; i < 24; i += 2) groups.push(String(((h[i] << 8) | h[i + 1]) % 100000).padStart(5, '0'));
  return groups.join(' ');
}
