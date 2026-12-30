// Server del prototipo. Nessuna rotta invia email: esiste solo la creazione di bozze.
// Tutte le rotte richiedono la password di accesso (HTTP Basic), tranne /salute (controllo di Render).
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { timingSafeEqual } from 'node:crypto';
import { cifra, decifra } from './cifratura.js';
import { nuovaPkce, urlAutorizzazione, richiestaToken } from './oauth.js';
import { creaBozza, linkBozza } from './gmail.js';
import { riconosciFormato } from './immagini.js';
import { MAX_ALLEGATI_BYTE } from './mime.js';

const QUI = dirname(fileURLToPath(import.meta.url));
const RADICE = resolve(QUI, '..');
const NOME_COOKIE = 'fim_gmail';
const ETA_COOKIE_S = 30 * 24 * 3600; // 30 giorni: il token Google può scadere prima (vedi README)
const SCADENZA_STATO_MS = 10 * 60 * 1000;
const LIMITE_RICHIESTA = MAX_ALLEGATI_BYTE + 2 * 1024 * 1024; // allegati più intestazioni del modulo
const MAX_FOTO = 10;

const MESSAGGI = {
  nessuna_foto: 'Seleziona almeno una foto.',
  troppe_foto: `Massimo ${MAX_FOTO} foto per bozza.`,
  foto_troppo_grandi: 'Le foto superano il limite di 18 MB: selezionane meno.',
  file_non_immagine: 'Uno dei file non è una foto JPEG, PNG, WEBP o HEIC.',
  ricollega_account: 'Il collegamento Google è scaduto: tocca "Collega account Google" e riprova.',
  account_non_collegato: 'Collega prima l\'account Google.',
  origine_non_consentita: 'Richiesta non consentita.',
  modulo_non_valido: 'Il modulo inviato non è valido.',
  corpo_troppo_grande: 'Le foto sono troppo grandi nel complesso.',
  prototipo_errore: 'Errore del prototipo. Riprova; se continua, controlla i log di Render.',
};

/** Confronto a tempo costante della password di accesso. */
export function passwordValida(intestazione, attesa) {
  if (!attesa || !intestazione?.startsWith('Basic ')) return false;
  const ricevuta = Buffer.from(intestazione.slice(6), 'base64').toString('utf8');
  const parteDopoDuePunti = ricevuta.slice(ricevuta.indexOf(':') + 1);
  const a = Buffer.from(parteDopoDuePunti);
  const b = Buffer.from(attesa);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Blocco CSRF: la richiesta deve arrivare dallo stesso sito (il browser invia Basic auth in automatico). */
function origineConsentita(req) {
  const host = req.headers.host ?? '';
  const origine = req.headers.origin;
  if (origine && origine !== `https://${host}` && origine !== `http://${host}`) return false;
  const sfs = req.headers['sec-fetch-site'];
  if (sfs && sfs !== 'same-origin' && sfs !== 'none') return false;
  return true;
}

/** Il token cifrato (AES-256-GCM con TOKEN_KEY) vive nel cookie del browser, non sul server. */
function cifraPerCookie(refresh, chiave) {
  return Buffer.from(JSON.stringify(cifra(refresh, chiave)), 'utf8').toString('base64url');
}
function decifraDaCookie(valore, chiave) {
  try { return decifra(JSON.parse(Buffer.from(valore, 'base64url').toString('utf8')), chiave); }
  catch { return null; }
}
function valoreCookie(req) {
  const voce = (req.headers.cookie ?? '').split(';').map((x) => x.trim()).find((x) => x.startsWith(NOME_COOKIE + '='));
  return voce ? voce.slice(NOME_COOKIE.length + 1) : null;
}
function cookieImpostato(valore, eta) {
  return `${NOME_COOKIE}=${valore}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${eta}`;
}

const PAGINA = `<!doctype html><html lang="it"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Prototipo bozza Gmail</title>
<style>
body{font-family:system-ui,sans-serif;font-size:19px;margin:0;padding:16px;background:#f6f7f9;color:#111}
h1{font-size:24px;margin:8px 0 12px}
label{display:block;font-weight:600;margin:14px 0 6px}
input[type=text],input[type=email],textarea{width:100%;box-sizing:border-box;font-size:19px;padding:12px;border:1px solid #9aa3ad;border-radius:10px}
textarea{min-height:120px}
.pulsante{display:block;width:100%;box-sizing:border-box;font-size:20px;padding:16px;margin:14px 0;border:0;border-radius:12px;background:#1d4ed8;color:#fff;text-align:center;text-decoration:none}
.pulsante[disabled]{background:#9aa3ad}
.secondario{background:#fff;color:#1d4ed8;border:2px solid #1d4ed8}
.avviso{font-size:16px;color:#444}
.box{background:#fff;border-radius:12px;padding:12px 14px;margin:10px 0;box-shadow:0 1px 2px rgba(0,0,0,.08)}
#esito{font-size:18px;white-space:pre-wrap}
</style></head><body>
<h1>Prototipo bozza Gmail</h1>
<div class="box" id="stato">Account Google: controllo in corso…</div>
<p class="avviso">Il collegamento Google è salvato nel browser di questo telefono. Se cambi telefono o browser, o se il collegamento scade, tocca di nuovo il pulsante qui sotto.</p>
<a class="pulsante secondario" href="/login">1. Collega o ricollega account Google</a>
<form id="f">
<label for="dest">Destinatario</label>
<input id="dest" type="email" name="destinatario" required autocomplete="off">
<label for="cc">CC (separati da virgola, facoltativo)</label>
<input id="cc" type="text" name="cc" autocomplete="off">
<label for="ogg">Oggetto</label>
<input id="ogg" type="text" name="oggetto" value="Segnalazione">
<label for="testo">Descrizione della segnalazione</label>
<textarea id="testo" name="testo">Segnalazione:

Luogo:
Data e ora:

Descrizione di quanto rilevato:

Eventuali interventi già effettuati:

Fotografie allegate: sì</textarea>
<label for="foto">Fotografie dalla galleria (originali, massimo ${MAX_FOTO})</label>
<input id="foto" type="file" name="foto" accept="image/*" multiple required>
<div class="box" id="elenco">Nessuna foto selezionata</div>
<button class="pulsante" id="invia" type="submit">2. Crea bozza con le foto</button>
</form>
<div class="box" id="esito"></div>
<p>La bozza non viene inviata: la controlli e la invii tu da Gmail.</p>
<form method="post" action="/scollega"><button class="pulsante secondario" type="submit">Dimentica il collegamento su questo telefono</button></form>
<script>
const MESSAGGI=${JSON.stringify(MESSAGGI)};
const LIMITE=${MAX_ALLEGATI_BYTE};
const $=(id)=>document.getElementById(id);
fetch('/stato').then(r=>r.json()).then(d=>{$('stato').textContent=d.collegato?'Account Google: collegato su questo telefono':'Account Google: non collegato su questo telefono. Tocca il pulsante 1.';}).catch(()=>{$('stato').textContent='Stato non disponibile.';});
$('foto').addEventListener('change',()=>{
  const f=[...$('foto').files];
  const tot=f.reduce((s,x)=>s+x.size,0);
  let t=f.length?f.length+' foto, '+(tot/1048576).toFixed(1)+' MB in totale':'Nessuna foto selezionata';
  if(tot>LIMITE) t+=' — troppo grande: selezionane meno';
  $('elenco').textContent=t;
});
$('f').addEventListener('submit',async(e)=>{
  e.preventDefault();
  const f=[...$('foto').files];
  const tot=f.reduce((s,x)=>s+x.size,0);
  if(!f.length){$('esito').textContent=MESSAGGI.nessuna_foto;return;}
  if(tot>LIMITE){$('esito').textContent=MESSAGGI.foto_troppo_grandi;return;}
  const b=$('invia'); if(b.disabled) return;
  b.disabled=true; $('esito').textContent='Creo la bozza… non toccare la pagina.';
  try{
    const r=await fetch('/bozza',{method:'POST',body:new FormData($('f'))});
    const d=await r.json().catch(()=>({}));
    if(r.status===201){
      $('esito').textContent='Bozza creata con '+d.allegati+' foto. Non è stata inviata.';
      const a=document.createElement('a'); a.href=d.link; a.target='_blank'; a.rel='noopener';
      a.className='pulsante secondario'; a.textContent='Apri la bozza in Gmail (da verificare)';
      $('esito').appendChild(document.createElement('br')); $('esito').appendChild(a);
    } else {
      $('esito').textContent=MESSAGGI[d.errore]??('Errore '+r.status+'. Riprova.');
      if(d.errore==='ricollega_account'||d.errore==='account_non_collegato'){ $('stato').textContent='Account Google: da ricollegare. Tocca il pulsante 1.'; }
    }
  }catch(err){ $('esito').textContent='Connessione non riuscita. Riprova.'; }
  finally{ b.disabled=false; }
});
</script></body></html>`;

export function creaServer(config, { fetchFn = fetch } = {}) {
  const attesa = new Map(); // state -> { verifier, creato }
  const invia = (res, stato, dati, tipo = 'application/json; charset=utf-8', extra = {}) => {
    res.writeHead(stato, { 'Content-Type': tipo, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...extra });
    res.end(typeof dati === 'string' ? dati : JSON.stringify(dati));
  };
  const errore = (codice, messaggio) => Object.assign(new Error(messaggio), { codice });
  const leggiCorpo = (req) => new Promise((ok, ko) => {
    let n = 0; const parti = [];
    req.on('data', (c) => {
      n += c.length;
      if (n > LIMITE_RICHIESTA) { ko(errore(413, 'corpo_troppo_grande')); req.destroy(); }
      else parti.push(c);
    });
    req.on('end', () => ok(Buffer.concat(parti)));
    req.on('error', ko);
  });
  const leggiRefresh = (req) => {
    const valore = valoreCookie(req);
    return valore ? decifraDaCookie(valore, config.tokenKey) : null;
  };

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      if (req.method === 'GET' && url.pathname === '/salute') {
        return invia(res, 200, 'ok', 'text/plain; charset=utf-8');
      }
      // Google deve poter raggiungere il callback OAuth senza la password Basic.
      // La richiesta è comunque protetta da state monouso e PKCE verificati più sotto.
      const callbackOAuth = req.method === 'GET' && url.pathname === '/callback';
      if (!callbackOAuth && !passwordValida(req.headers.authorization, config.password)) {
        return invia(res, 401, 'Accesso richiesto.', 'text/plain; charset=utf-8', { 'WWW-Authenticate': 'Basic realm="Prototipo FIM"' });
      }
      if (req.method === 'GET' && url.pathname === '/') {
        return invia(res, 200, PAGINA, 'text/html; charset=utf-8');
      }
      if (req.method === 'GET' && url.pathname === '/stato') {
        return invia(res, 200, { collegato: Boolean(leggiRefresh(req)) });
      }
      if (req.method === 'POST' && url.pathname === '/scollega') {
        if (!origineConsentita(req)) return invia(res, 403, { errore: 'origine_non_consentita' });
        res.writeHead(302, { Location: '/', 'Set-Cookie': cookieImpostato('', 0) });
        return res.end();
      }
      if (req.method === 'GET' && url.pathname === '/login') {
        const pkce = nuovaPkce();
        attesa.set(pkce.state, { verifier: pkce.verifier, creato: Date.now() });
        res.writeHead(302, { Location: urlAutorizzazione({ clientId: config.clientId, redirectUri: config.redirectUri, challenge: pkce.challenge, state: pkce.state }) });
        return res.end();
      }
      if (req.method === 'GET' && url.pathname === '/callback') {
        const stato = url.searchParams.get('state') ?? '';
        const voce = attesa.get(stato);
        attesa.delete(stato);
        if (!voce || Date.now() - voce.creato > SCADENZA_STATO_MS) return invia(res, 400, 'Stato OAuth non valido o scaduto. Torna alla pagina e ripeti il collegamento.', 'text/plain; charset=utf-8');
        const codice = url.searchParams.get('code');
        if (!codice) return invia(res, 400, 'Codice di autorizzazione mancante.', 'text/plain; charset=utf-8');
        const token = await richiestaToken({
          grant_type: 'authorization_code', code: codice, client_id: config.clientId, client_secret: config.clientSecret,
          redirect_uri: config.redirectUri, code_verifier: voce.verifier,
        }, fetchFn);
        if (!token.refresh_token) return invia(res, 400, 'Google non ha restituito un refresh token: ripeti il collegamento.', 'text/plain; charset=utf-8');
        res.writeHead(302, { Location: '/', 'Set-Cookie': cookieImpostato(cifraPerCookie(token.refresh_token, config.tokenKey), ETA_COOKIE_S) });
        return res.end();
      }
      if (req.method === 'POST' && url.pathname === '/bozza') {
        if (!origineConsentita(req)) return invia(res, 403, { errore: 'origine_non_consentita' });
        const corpo = await leggiCorpo(req);
        let modulo;
        try {
          modulo = await new Request('http://localhost/bozza', {
            method: 'POST', headers: { 'content-type': req.headers['content-type'] ?? '' }, body: corpo,
          }).formData();
        } catch {
          return invia(res, 400, { errore: 'modulo_non_valido' });
        }
        const refresh = leggiRefresh(req);
        if (!refresh) return invia(res, 401, { errore: 'account_non_collegato' });

        const file = modulo.getAll('foto').filter((f) => typeof f !== 'string' && f.size > 0);
        if (!file.length) return invia(res, 400, { errore: 'nessuna_foto' });
        if (file.length > MAX_FOTO) return invia(res, 400, { errore: 'troppe_foto' });
        const allegati = [];
        let totale = 0;
        for (const f of file) {
          const dati = Buffer.from(await f.arrayBuffer());
          const formato = riconosciFormato(dati);
          if (!formato) return invia(res, 400, { errore: 'file_non_immagine' });
          totale += dati.length;
          allegati.push({ nome: f.name, tipo: formato.tipo, estensione: formato.estensione, dati });
        }
        if (totale > MAX_ALLEGATI_BYTE) return invia(res, 413, { errore: 'foto_troppo_grandi' });

        let accesso;
        try {
          ({ access_token: accesso } = await richiestaToken({
            grant_type: 'refresh_token', refresh_token: refresh, client_id: config.clientId, client_secret: config.clientSecret,
          }, fetchFn));
        } catch (e) {
          if (String(e.message).includes('invalid_grant')) {
            return invia(res, 409, { errore: 'ricollega_account' }, 'application/json; charset=utf-8', { 'Set-Cookie': cookieImpostato('', 0) });
          }
          throw e;
        }
        const campo = (nome) => String(modulo.get(nome) ?? '');
        const esito = await creaBozza(accesso, {
          to: campo('destinatario'),
          cc: campo('cc').split(',').map((s) => s.trim()).filter(Boolean),
          oggetto: campo('oggetto'),
          testo: campo('testo'),
          allegati,
        }, fetchFn);
        return invia(res, 201, {
          bozza: esito.draftId, link: linkBozza(esito.messageId), allegati: allegati.length,
          nota: 'Nessun invio: la bozza è in Bozze, la invii tu da Gmail.',
        });
      }
      return invia(res, 404, { errore: 'non_trovato' });
    } catch (errore) {
      // Il dettaglio resta nel log: nessun token, nessun corpo di richiesta o risposta.
      if (errore?.codice) return invia(res, errore.codice, { errore: errore.message });
      console.error('[PROTOTIPO_ERRORE]', String(errore?.message ?? errore).slice(0, 200));
      return invia(res, 500, { errore: 'prototipo_errore' });
    }
  });
}

// Avvio diretto. Su Render le variabili arrivano dall'ambiente; in locale si può usare --env-file.
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const config = {
    clientId: process.env.GOOGLE_CLIENT_ID ?? '',
    clientSecret: process.env.GOOGLE_CLIENT_SECRET ?? '',
    tokenKey: process.env.TOKEN_KEY ?? '',
    password: process.env.PASSWORD_PROTOTIPO ?? '',
    redirectUri: process.env.REDIRECT_URI ?? 'http://localhost:8080/callback',
  };
  const mancanti = ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'TOKEN_KEY', 'PASSWORD_PROTOTIPO'].filter((k) => !process.env[k]);
  if (mancanti.length) {
    console.error(`Variabili mancanti: ${mancanti.join(', ')}`);
    process.exit(1);
  }
  const porta = Number(process.env.PORT ?? 8080);
  const host = process.env.HOST ?? '127.0.0.1';
  creaServer(config).listen(porta, host, () => console.log(`Prototipo su ${host}:${porta}`));
}
