// Cifratura AES-256-GCM dei token a riposo. La chiave arriva da TOKEN_KEY, mai dal repository.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

function chiave(base64) {
  const b = Buffer.from(String(base64 ?? ''), 'base64');
  if (b.length !== 32) throw new Error('TOKEN_KEY deve essere 32 byte in base64');
  return b;
}

export function cifra(testo, tokenKeyBase64) {
  const iv = randomBytes(12);
  const cifrario = createCipheriv('aes-256-gcm', chiave(tokenKeyBase64), iv);
  const dati = Buffer.concat([cifrario.update(String(testo), 'utf8'), cifrario.final()]);
  return { iv: iv.toString('base64'), tag: cifrario.getAuthTag().toString('base64'), dati: dati.toString('base64') };
}

export function decifra(blocco, tokenKeyBase64) {
  const decifrario = createDecipheriv('aes-256-gcm', chiave(tokenKeyBase64), Buffer.from(blocco.iv, 'base64'));
  decifrario.setAuthTag(Buffer.from(blocco.tag, 'base64'));
  return Buffer.concat([decifrario.update(Buffer.from(blocco.dati, 'base64')), decifrario.final()]).toString('utf8');
}
