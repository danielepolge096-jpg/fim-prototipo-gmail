// Google OAuth 2.0 con Authorization Code + PKCE. Scope minimo: gmail.compose (bozze e invio; qui si usa solo la creazione di bozze).
import { createHash, randomBytes } from 'node:crypto';

export const SCOPE = 'https://www.googleapis.com/auth/gmail.compose';
const ENDPOINT_AUTH = 'https://accounts.google.com/o/oauth2/v2/auth';
export const ENDPOINT_TOKEN = 'https://oauth2.googleapis.com/token';

export function nuovaPkce() {
  const verifier = randomBytes(48).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge, state: randomBytes(24).toString('base64url') };
}

export function urlAutorizzazione({ clientId, redirectUri, challenge, state }) {
  const p = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: SCOPE,
    access_type: 'offline',
    prompt: 'consent',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return `${ENDPOINT_AUTH}?${p.toString()}`;
}

/** Scambio del codice (o rinnovo del refresh token) con il token endpoint. Non registra mai i segreti. */
export async function richiestaToken(corpo, fetchFn = fetch) {
  const r = await fetchFn(ENDPOINT_TOKEN, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(corpo).toString(),
    redirect: 'error',
  });
  const dati = await r.json().catch(() => null);
  if (!r.ok || !dati?.access_token) throw new Error(`token endpoint HTTP ${r.status}${dati?.error ? ' ' + dati.error : ''}`);
  return dati;
}
