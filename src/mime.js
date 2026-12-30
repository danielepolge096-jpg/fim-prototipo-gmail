// Costruzione del messaggio MIME (RFC 2822) con uno o più allegati, codificato in base64url per users.drafts.create.
import { randomBytes } from 'node:crypto';

const EMAIL = /^[^\s@<>,;"]+@[^\s@<>,;"]+\.[^\s@<>,;"]+$/;
const TIPI_ALLEGATO = ['image/jpeg', 'image/png', 'image/webp', 'image/heic'];
/** Somma dei file originali prima della codifica base64 (base64 aggiunge circa un terzo): resta sotto il limite Gmail di 25 MB. */
export const MAX_ALLEGATI_BYTE = 18 * 1024 * 1024;

function senzaRitorni(valore, campo) {
  const testo = String(valore ?? '');
  if (/[\r\n]/.test(testo)) throw new Error(`${campo}: caratteri di controllo non ammessi`);
  return testo;
}

function indirizzo(valore, campo) {
  const v = senzaRitorni(valore, campo).trim();
  if (!EMAIL.test(v)) throw new Error(`${campo}: indirizzo non valido`);
  return v;
}

/** Oggetto in RFC 2047 (UTF-8, base64), spezzato in parole di al massimo 75 caratteri. */
export function codificaOggetto(testo) {
  const t = senzaRitorni(testo, 'oggetto');
  if (/^[\x20-\x7e]*$/.test(t)) return t;
  const parole = [];
  let corrente = '';
  for (const carattere of t) {
    const prova = corrente + carattere;
    if (Buffer.byteLength(prova, 'utf8') > 45) { parole.push(corrente); corrente = carattere; }
    else corrente = prova;
  }
  if (corrente) parole.push(corrente);
  return parole.map((p) => `=?UTF-8?B?${Buffer.from(p, 'utf8').toString('base64')}?=`).join(' ');
}

function a76(testo) {
  return testo.match(/.{1,76}/g)?.join('\r\n') ?? '';
}

/** Nome sicuro e unico nel messaggio. Con l'estensione rilevata dal contenuto, se presente. */
function nomiUnivoci(allegati) {
  const usati = new Set();
  return allegati.map((a) => {
    const base = (String(a.nome ?? 'foto').replace(/\.[^.]*$/, '').replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 80)) || 'foto';
    const ext = a.estensione ?? ((String(a.nome ?? '').split('.').pop().replace(/[^A-Za-z0-9]/g, '').toLowerCase()) || 'bin');
    let nome = `${base}.${ext}`;
    let n = 2;
    while (usati.has(nome)) nome = `${base}-${n++}.${ext}`;
    usati.add(nome);
    return nome;
  });
}

/**
 * @param {{to: string, cc?: string[], oggetto: string, testo: string, allegati?: {nome: string, tipo: string, dati: Buffer, estensione?: string}[], allegato?: object}} m
 * @returns {string} messaggio RFC 2822 completo
 */
export function costruisciMessaggio(m) {
  const to = indirizzo(m.to, 'destinatario');
  const cc = (m.cc ?? []).filter(Boolean).map((c) => indirizzo(c, 'cc'));
  const elenco = m.allegati ?? (m.allegato ? [m.allegato] : []);
  if (!elenco.length) throw new Error('allegato mancante');
  let totale = 0;
  for (const a of elenco) {
    if (!Buffer.isBuffer(a.dati) || !a.dati.length) throw new Error('allegato mancante');
    if (!TIPI_ALLEGATO.includes(a.tipo)) throw new Error('tipo allegato non supportato');
    totale += a.dati.length;
  }
  if (totale > MAX_ALLEGATI_BYTE) throw new Error('allegati troppo grandi per Gmail');
  const nomi = nomiUnivoci(elenco);
  const confine = `fim-${randomBytes(12).toString('hex')}`;
  const righe = [
    `To: ${to}`,
    ...(cc.length ? [`Cc: ${cc.join(', ')}`] : []),
    `Subject: ${codificaOggetto(m.oggetto)}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/mixed; boundary="${confine}"`,
    '',
    `--${confine}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: base64',
    '',
    a76(Buffer.from(String(m.testo ?? ''), 'utf8').toString('base64')),
    '',
  ];
  elenco.forEach((a, i) => {
    righe.push(
      `--${confine}`,
      `Content-Type: ${a.tipo}; name="${nomi[i]}"`,
      'Content-Transfer-Encoding: base64',
      `Content-Disposition: attachment; filename="${nomi[i]}"`,
      '',
      a76(a.dati.toString('base64')),
      '',
    );
  });
  righe.push(`--${confine}--`, '');
  return righe.join('\r\n');
}

/** Formato richiesto da users.drafts.create: base64url del messaggio. */
export function messaggioBase64Url(m) {
  return Buffer.from(costruisciMessaggio(m), 'utf8').toString('base64url');
}
