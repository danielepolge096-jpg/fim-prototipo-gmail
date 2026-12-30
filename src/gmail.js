// Unica chiamata Gmail del prototipo: creazione di una bozza. Nessun invio.
import { messaggioBase64Url } from './mime.js';

const ENDPOINT_BOZZE = 'https://gmail.googleapis.com/gmail/v1/users/me/drafts';

/**
 * @returns {{draftId: string, messageId: string}}
 */
export async function creaBozza(accessToken, messaggio, fetchFn = fetch) {
  const r = await fetchFn(ENDPOINT_BOZZE, {
    method: 'POST',
    headers: { Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: { raw: messaggioBase64Url(messaggio) } }),
    redirect: 'error',
  });
  const dati = await r.json().catch(() => null);
  if (!r.ok || !dati?.id) throw new Error(`Gmail API HTTP ${r.status}`);
  return { draftId: dati.id, messageId: dati.message?.id ?? '' };
}

/** Link candidato alla bozza nel web Gmail. Da verificare sull'app Android: è il punto della prova. */
export function linkBozza(messageId, indiceAccount = 0) {
  return `https://mail.google.com/mail/u/${indiceAccount}/#drafts?compose=${encodeURIComponent(messageId)}`;
}
