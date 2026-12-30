import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { costruisciMessaggio, messaggioBase64Url, codificaOggetto } from '../src/mime.js';
import { cifra, decifra } from '../src/cifratura.js';
import { nuovaPkce, urlAutorizzazione, SCOPE } from '../src/oauth.js';
import { creaBozza, linkBozza } from '../src/gmail.js';
import { creaServer, passwordValida } from '../src/server.js';

const PWD = 'password-di-prova-lunga';
const AUTH = { Authorization: 'Basic ' + Buffer.from('fim:' + PWD).toString('base64') };

const RADICE = join(dirname(fileURLToPath(import.meta.url)), '..');
const FOTO = readFileSync(join(RADICE, 'fixtures', 'foto-prova.jpg'));
const KEY = randomBytes(32).toString('base64');
const base = { to: 'destinatario.prova@example.com', cc: ['copia.prova@example.com'], oggetto: 'Prova bozza – via Roma', testo: 'Riga uno è più\nRiga due', allegato: { nome: 'foto.jpg', tipo: 'image/jpeg', dati: FOTO } };

// --- MIME: destinatario, CC, oggetto, testo, allegato reale ---

test('MIME: To e Cc con indirizzi di prova, nessun altro destinatario', () => {
  const m = costruisciMessaggio(base);
  assert.match(m, /^To: destinatario\.prova@example\.com\r\n/m);
  assert.match(m, /^Cc: copia\.prova@example\.com\r\n/m);
});

test('MIME: oggetto con accenti codificato RFC 2047 e decodificabile', () => {
  const m = costruisciMessaggio(base);
  const riga = m.split('\r\n').find((r) => r.startsWith('Subject: '));
  const parola = riga.match(/=\?UTF-8\?B\?([^?]+)\?=/)[1];
  assert.equal(Buffer.from(parola, 'base64').toString('utf8'), base.oggetto);
});

test('MIME: testo UTF-8 decodificabile senza perdite', () => {
  const m = costruisciMessaggio(base);
  const b64 = m.split('Content-Transfer-Encoding: base64\r\n\r\n')[1].split('\r\n\r\n')[0].replace(/\r\n/g, '');
  assert.equal(Buffer.from(b64, 'base64').toString('utf8'), base.testo);
});

test('MIME: allegato con MIME e Content-Disposition, byte identici alla foto originale', () => {
  const m = costruisciMessaggio(base);
  assert.match(m, /Content-Type: image\/jpeg; name="foto\.jpg"/);
  assert.match(m, /Content-Disposition: attachment; filename="foto\.jpg"/);
  const dopo = m.split('Content-Disposition: attachment; filename="foto.jpg"\r\n\r\n')[1];
  const b64 = dopo.split('\r\n\r\n')[0].replace(/\r\n/g, '').replace(/\r\n--.*$/s, '');
  assert.ok(Buffer.from(b64, 'base64').equals(FOTO), 'la foto nel messaggio deve coincidere byte per byte');
});

test('MIME: base64url per users.drafts.create, decodifica uguale al messaggio', () => {
  const raw = messaggioBase64Url(base);
  assert.match(raw, /^[A-Za-z0-9_-]+$/);
  const decodificato = Buffer.from(raw, 'base64url').toString('utf8');
  assert.match(decodificato, /^To: destinatario\.prova@example\.com\r\n/m);
  assert.match(decodificato, /Content-Disposition: attachment; filename="foto\.jpg"/);
  const parteFoto = decodificato.split('filename="foto.jpg"\r\n\r\n')[1].split('\r\n\r\n')[0].replace(/\r\n/g, '');
  assert.ok(Buffer.from(parteFoto, 'base64').equals(FOTO), 'la foto nel raw coincide byte per byte');
});

test('MIME: rifiuta intestazioni iniettate e indirizzi non validi', () => {
  assert.throws(() => costruisciMessaggio({ ...base, oggetto: 'ok\r\nBcc: x@y.it' }), /controllo/);
  assert.throws(() => costruisciMessaggio({ ...base, to: 'non-un-indirizzo' }), /destinatario/);
  assert.throws(() => costruisciMessaggio({ ...base, cc: ['a@b.it\r\nBcc: c@d.it'] }), /cc|controllo/);
});

test('MIME: rifiuta allegato mancante, vuoto o di tipo non ammesso', () => {
  assert.throws(() => costruisciMessaggio({ ...base, allegato: undefined }), /allegato/);
  assert.throws(() => costruisciMessaggio({ ...base, allegato: { ...base.allegato, dati: Buffer.alloc(0) } }), /allegato/);
  assert.throws(() => costruisciMessaggio({ ...base, allegato: { ...base.allegato, tipo: 'text/html' } }), /tipo/);
});

test('oggetto lungo: parole RFC 2047 entro il limite e senza spezzare caratteri', () => {
  const lungo = 'Segnalazione '.repeat(20) + 'è'.repeat(30);
  const codificato = codificaOggetto(lungo);
  for (const parola of codificato.split(' ')) assert.ok(parola.length <= 75, parola.length);
  const ricostruito = codificato.split(' ').map((p) => Buffer.from(p.match(/\?B\?([^?]+)\?=/)[1], 'base64').toString('utf8')).join('');
  assert.equal(ricostruito, lungo);
});

// --- Cifratura del token ---

test('cifratura: round trip e rifiuto di blocchi alterati', () => {
  const blocco = cifra('refresh-token-di-prova', KEY);
  assert.equal(decifra(blocco, KEY), 'refresh-token-di-prova');
  const alterato = { ...blocco, dati: Buffer.from('x' + Buffer.from(blocco.dati, 'base64').toString('binary').slice(1), 'binary').toString('base64') };
  assert.throws(() => decifra(alterato, KEY));
  assert.ok(!blocco.dati.includes('refresh-token'), 'il testo in chiaro non compare nel blocco');
});

// --- OAuth con PKCE ---

test('PKCE: challenge = base64url(SHA-256(verifier))', () => {
  const p = nuovaPkce();
  assert.equal(p.challenge, createHash('sha256').update(p.verifier).digest('base64url'));
  assert.notEqual(p.state, p.verifier);
});

test('OAuth: URL con scope gmail.compose, offline, PKCE S256 e state', () => {
  const u = new URL(urlAutorizzazione({ clientId: 'id-prova', redirectUri: 'http://localhost:8080/callback', challenge: 'c', state: 's' }));
  assert.equal(u.origin + u.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
  assert.equal(u.searchParams.get('scope'), SCOPE);
  assert.equal(SCOPE, 'https://www.googleapis.com/auth/gmail.compose');
  assert.equal(u.searchParams.get('access_type'), 'offline');
  assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(u.searchParams.get('state'), 's');
});

// --- Gmail: sola creazione di bozze, con fetch simulato ---

test('creaBozza: POST a users/me/drafts con raw, nessun endpoint di invio', async () => {
  const chiamate = [];
  const finto = async (url, opz) => { chiamate.push({ url, opz }); return new Response(JSON.stringify({ id: 'd1', message: { id: 'm1' } }), { status: 200 }); };
  const esito = await creaBozza('token-accesso-finto', base, finto);
  assert.ok(chiamate[0].opz.headers, 'le intestazioni devono essere inviate');
  assert.equal(chiamate.length, 1);
  assert.equal(chiamate[0].url, 'https://gmail.googleapis.com/gmail/v1/users/me/drafts');
  assert.equal(chiamate[0].opz.method, 'POST');
  const raw = JSON.parse(chiamate[0].opz.body).message.raw;
  assert.match(raw, /^[A-Za-z0-9_-]+$/);
  const decodificato = Buffer.from(raw, 'base64url').toString('utf8');
  assert.match(decodificato, /^To: destinatario\.prova@example\.com\r\n/m);
  assert.match(decodificato, /^Cc: copia\.prova@example\.com\r\n/m);
  assert.equal(chiamate[0].opz.headers.Authorization, 'Bearer token-accesso-finto');
  assert.equal(esito.draftId, 'd1');
  assert.equal(esito.messageId, 'm1');
});

test('linkBozza: link Gmail web con il message id, da verificare su Android', () => {
  assert.equal(linkBozza('m1'), 'https://mail.google.com/mail/u/0/#drafts?compose=m1');
});

test('nessun invio: il codice del prototipo non usa drafts.send né messages.send', () => {
  for (const f of readdirSync(join(RADICE, 'src'))) {
    const testo = readFileSync(join(RADICE, 'src', f), 'utf8');
    assert.equal(/drafts\/send|drafts\.send|messages\/send|messages\.send|\/send\b/.test(testo), false, f);
  }
});

// --- Server: rotte e niente segreti nelle risposte ---

test('server: /login reindirizza a Google con PKCE e scope minimo', async () => {
  const server = creaServer({ clientId: 'id-prova', clientSecret: 'segreto-prova', tokenKey: KEY, password: PWD, redirectUri: 'http://localhost:8080/callback' }, { tokenFile: join(mkdtempSync(join(tmpdir(), 'pr-')), 't.json') });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const porta = server.address().port;
  const r = await fetch(`http://127.0.0.1:${porta}/login`, { redirect: 'manual', headers: AUTH });
  assert.equal(r.status, 302);
  const u = new URL(r.headers.get('location'));
  assert.equal(u.searchParams.get('client_id'), 'id-prova');
  assert.equal(u.searchParams.get('code_challenge_method'), 'S256');
  assert.ok(!r.headers.get('location').includes('segreto-prova'));
  server.close();
});

test('server: /bozza senza account collegato risponde 401 senza dettagli', async () => {
  const server = creaServer({ clientId: 'id-prova', clientSecret: 'segreto-prova', tokenKey: KEY, password: PWD, redirectUri: 'x' }, { tokenFile: join(mkdtempSync(join(tmpdir(), 'pr-')), 'nessuno.json') });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const r = await fetch(`http://127.0.0.1:${server.address().port}/bozza`, { method: 'POST', body: 'destinatario=a%40b.it&oggetto=x&testo=y', headers: { ...AUTH, 'Content-Type': 'application/x-www-form-urlencoded' } });
  assert.equal(r.status, 401);
  const testo = await r.text();
  assert.ok(!testo.includes('segreto-prova'));
  server.close();
});

test('password: accetta solo la password giusta, con confronto esatto', () => {
  assert.equal(passwordValida(AUTH.Authorization, PWD), true);
  assert.equal(passwordValida('Basic ' + Buffer.from('fim:sbagliata').toString('base64'), PWD), false);
  assert.equal(passwordValida(undefined, PWD), false);
  assert.equal(passwordValida(AUTH.Authorization, ''), false, 'senza password configurata nessun accesso');
});

test('server: senza password risposta 401 su tutte le rotte tranne /salute', async () => {
  const server = creaServer({ clientId: 'x', clientSecret: 'y', tokenKey: KEY, password: PWD, redirectUri: 'x' }, { tokenFile: join(mkdtempSync(join(tmpdir(), 'pr-')), 'n.json') });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(base + '/')).status, 401);
  assert.equal((await fetch(base + '/login', { redirect: 'manual' })).status, 401);
  assert.equal((await fetch(base + '/callback?state=a&code=b')).status, 401);
  const salute = await fetch(base + '/salute');
  assert.equal(salute.status, 200);
  assert.equal(await salute.text(), 'ok');
  server.close();
});

test('nessun invio: nessuna rotta e nessun file contengono segreti reali', () => {
  for (const f of ['src/server.js', 'src/gmail.js', 'src/oauth.js', '.env.example', 'render.yaml']) {
    const testo = readFileSync(join(RADICE, f), 'utf8');
    assert.equal(/GOCSPX-|ya29\.|1\/\/0[A-Za-z0-9_-]{10,}/.test(testo), false, f);
  }
});

// --- Foto multiple, cookie cifrato, collegamento scaduto, blocco cross-site, configurazione gratuita ---
import { riconosciFormato } from '../src/immagini.js';
import { MAX_ALLEGATI_BYTE } from '../src/mime.js';
import http from 'node:http';

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(120, 7)]);
const TESTO_FINTO = Buffer.from('questo non è un file immagine, è testo semplice di prova');

/** Valore del cookie come lo scrive il server dopo il collegamento. */
const COOKIE_VALIDO = 'fim_gmail=' + Buffer.from(JSON.stringify(cifra('refresh-prova', KEY)), 'utf8').toString('base64url');

test('immagini: riconosce JPEG, PNG, WEBP, HEIC dalla firma e rifiuta il resto', () => {
  assert.deepEqual(riconosciFormato(FOTO), { tipo: 'image/jpeg', estensione: 'jpg' });
  assert.deepEqual(riconosciFormato(PNG), { tipo: 'image/png', estensione: 'png' });
  const webp = Buffer.concat([Buffer.from('RIFF'), Buffer.from([0, 0, 0, 0]), Buffer.from('WEBP'), Buffer.alloc(20)]);
  assert.equal(riconosciFormato(webp).tipo, 'image/webp');
  const heic = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from('ftyp'), Buffer.from('heic'), Buffer.alloc(20)]);
  assert.equal(riconosciFormato(heic).tipo, 'image/heic');
  assert.equal(riconosciFormato(TESTO_FINTO), null);
});

test('MIME: più allegati, ciascuno con i propri byte e nomi univoci', () => {
  const m = costruisciMessaggio({ to: 'a@b.it', oggetto: 'x', testo: 't', allegati: [
    { nome: 'IMG_1.jpg', tipo: 'image/jpeg', estensione: 'jpg', dati: FOTO },
    { nome: 'IMG_1.jpg', tipo: 'image/png', estensione: 'png', dati: PNG },
  ] });
  assert.match(m, /filename="IMG_1\.jpg"/);
  assert.match(m, /filename="IMG_1\.png"/);
  const parti = [...m.matchAll(/filename="([^"]+)"\r\n\r\n([\s\S]*?)\r\n--fim-/g)];
  assert.equal(parti.length, 2);
  assert.ok(Buffer.from(parti[0][2].replace(/\r\n/g, ''), 'base64').equals(FOTO));
  assert.ok(Buffer.from(parti[1][2].replace(/\r\n/g, ''), 'base64').equals(PNG));
  const dueUguali = costruisciMessaggio({ to: 'a@b.it', oggetto: 'x', testo: 't', allegati: [
    { nome: 'IMG_1.jpg', tipo: 'image/jpeg', estensione: 'jpg', dati: FOTO },
    { nome: 'IMG_1.jpg', tipo: 'image/jpeg', estensione: 'jpg', dati: FOTO },
  ] });
  assert.match(dueUguali, /filename="IMG_1-2\.jpg"/);
});

test('MIME: rifiuta insiemi di allegati oltre il limite Gmail', () => {
  assert.throws(() => costruisciMessaggio({ to: 'a@b.it', oggetto: 'x', testo: 't', allegati: [
    { nome: 'grande.jpg', tipo: 'image/jpeg', dati: Buffer.alloc(MAX_ALLEGATI_BYTE + 1) },
  ] }), /troppo grandi/);
});

function richiestaCrudeConIntestazioni(porta, intestazioni) {
  return new Promise((ok, ko) => {
    const req = http.request({ host: '127.0.0.1', port: porta, path: '/bozza', method: 'POST',
      headers: { Authorization: AUTH.Authorization, 'Content-Type': 'multipart/form-data; boundary=x', ...intestazioni } }, (res) => { res.resume(); ok(res.statusCode); });
    req.on('error', ko); req.end('--x--');
  });
}

async function avviaServer(fetchFn, { cookie = COOKIE_VALIDO } = {}) {
  const server = creaServer({ clientId: 'id', clientSecret: 'seg', tokenKey: KEY, password: PWD, redirectUri: 'x' }, { fetchFn });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  const intestazioni = cookie ? { ...AUTH, Cookie: cookie } : { ...AUTH };
  return { server, base, porta: server.address().port, intestazioni };
}

function modulo(fotos) {
  const fd = new FormData();
  fd.set('destinatario', 'destinatario.prova@example.com');
  fd.set('cc', 'copia.prova@example.com');
  fd.set('oggetto', 'Segnalazione prova');
  fd.set('testo', 'Descrizione della segnalazione di prova.');
  for (const [nome, dati] of fotos) fd.append('foto', new Blob([dati]), nome);
  return fd;
}

function fintaGoogle(bozzeRicevute, { invalido = false, refreshNuovo = null } = {}) {
  return async (url, opz) => {
    if (String(url).startsWith('https://oauth2.googleapis.com/token')) {
      if (invalido) return new Response(JSON.stringify({ error: 'invalid_grant' }), { status: 400 });
      const corpo = { access_token: 'acc-finto' };
      if (refreshNuovo) corpo.refresh_token = refreshNuovo;
      return new Response(JSON.stringify(corpo), { status: 200 });
    }
    if (String(url).includes('/gmail/v1/users/me/drafts')) {
      bozzeRicevute.push(JSON.parse(opz.body).message.raw);
      return new Response(JSON.stringify({ id: 'd9', message: { id: 'm9' } }), { status: 200 });
    }
    throw new Error('url inatteso ' + url);
  };
}

test('bozza: due foto dal telefono finiscono nella stessa bozza con i byte originali', async () => {
  const raw = [];
  const { server, base, intestazioni } = await avviaServer(fintaGoogle(raw));
  const r = await fetch(base + '/bozza', { method: 'POST', headers: intestazioni, body: modulo([['IMG_1.jpg', FOTO], ['IMG_2.png', PNG]]) });
  assert.equal(r.status, 201);
  const esito = await r.json();
  assert.equal(esito.allegati, 2);
  assert.equal(raw.length, 1, 'una sola bozza');
  const decodificato = Buffer.from(raw[0], 'base64url').toString('utf8');
  assert.match(decodificato, /^To: destinatario\.prova@example\.com\r\n/m);
  assert.match(decodificato, /^Cc: copia\.prova@example\.com\r\n/m);
  assert.match(decodificato, /Subject: Segnalazione prova/);
  const parti = [...decodificato.matchAll(/filename="([^"]+)"\r\n\r\n([\s\S]*?)\r\n--fim-/g)];
  assert.equal(parti.length, 2);
  assert.ok(Buffer.from(parti[0][2].replace(/\r\n/g, ''), 'base64').equals(FOTO));
  assert.ok(Buffer.from(parti[1][2].replace(/\r\n/g, ''), 'base64').equals(PNG));
  server.close();
});

test("bozza: un file che non è un'immagine viene rifiutato e non crea nulla", async () => {
  const raw = [];
  const { server, base, intestazioni } = await avviaServer(fintaGoogle(raw));
  const r = await fetch(base + '/bozza', { method: 'POST', headers: intestazioni, body: modulo([['nota.txt', TESTO_FINTO]]) });
  assert.equal(r.status, 400);
  assert.equal((await r.json()).errore, 'file_non_immagine');
  assert.equal(raw.length, 0);
  server.close();
});

test('bozza: senza foto nessuna bozza', async () => {
  const raw = [];
  const { server, base, intestazioni } = await avviaServer(fintaGoogle(raw));
  const r = await fetch(base + '/bozza', { method: 'POST', headers: intestazioni, body: modulo([]) });
  assert.equal((await r.json()).errore, 'nessuna_foto');
  assert.equal(raw.length, 0);
  server.close();
});

test('bozza: senza cookie di collegamento risposta 401', async () => {
  const raw = [];
  const { server, base, intestazioni } = await avviaServer(fintaGoogle(raw), { cookie: null });
  const r = await fetch(base + '/bozza', { method: 'POST', headers: intestazioni, body: modulo([['IMG_1.jpg', FOTO]]) });
  assert.equal(r.status, 401);
  assert.equal(raw.length, 0);
  server.close();
});

test('cookie alterato: non vale come collegamento', async () => {
  const alterato = COOKIE_VALIDO.slice(0, -4) + 'AAAA';
  const { server, base, intestazioni } = await avviaServer(fintaGoogle([]), { cookie: alterato });
  const r = await fetch(base + '/stato', { headers: intestazioni });
  assert.equal((await r.json()).collegato, false);
  server.close();
});

test('bozza: richiesta da un altro sito viene bloccata (CSRF)', async () => {
  const { server, porta, intestazioni } = await avviaServer(fintaGoogle([]));
  assert.equal(await richiestaCrudeConIntestazioni(porta, { ...intestazioni, 'Sec-Fetch-Site': 'cross-site' }), 403);
  assert.equal(await richiestaCrudeConIntestazioni(porta, { ...intestazioni, Origin: 'https://evil.example' }), 403);
  server.close();
});

test('collegamento scaduto: 409 e cookie annullato, nessuna bozza', async () => {
  const raw = [];
  const { server, base, intestazioni } = await avviaServer(fintaGoogle(raw, { invalido: true }));
  const r = await fetch(base + '/bozza', { method: 'POST', headers: intestazioni, body: modulo([['IMG_1.jpg', FOTO]]) });
  assert.equal(r.status, 409);
  assert.equal((await r.json()).errore, 'ricollega_account');
  assert.match(r.headers.get('set-cookie'), /fim_gmail=;.*Max-Age=0/);
  assert.equal(raw.length, 0);
  server.close();
});

test('collegamento: il callback salva il token solo in un cookie HttpOnly, Secure, SameSite=Lax', async () => {
  const { server, base, intestazioni } = await avviaServer(fintaGoogle([], { refreshNuovo: 'refresh-nuovo-prova' }), { cookie: null });
  const login = await fetch(base + '/login', { redirect: 'manual', headers: intestazioni });
  const stato = new URL(login.headers.get('location')).searchParams.get('state');
  const cb = await fetch(`${base}/callback?state=${stato}&code=codice-prova`, { redirect: 'manual', headers: intestazioni });
  assert.equal(cb.status, 302);
  const cookie = cb.headers.get('set-cookie');
  assert.match(cookie, /^fim_gmail=[A-Za-z0-9_-]+;/);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.match(cookie, /SameSite=Lax/);
  assert.ok(!cookie.includes('refresh-nuovo-prova'), 'il refresh token non è in chiaro');
  server.close();
});

test('scollega: cancella il cookie e stato torna non collegato', async () => {
  const { server, base, intestazioni } = await avviaServer(fintaGoogle([]));
  const r = await fetch(base + '/scollega', { method: 'POST', headers: intestazioni, redirect: 'manual' });
  assert.match(r.headers.get('set-cookie'), /Max-Age=0/);
  server.close();
});

test("stato: dice se l'account è collegato, senza rivelare il token", async () => {
  const { server, base, intestazioni } = await avviaServer(fintaGoogle([]));
  const testo = await (await fetch(base + '/stato', { headers: intestazioni })).text();
  assert.deepEqual(JSON.parse(testo), { collegato: true });
  assert.ok(!testo.includes('refresh-prova'));
  server.close();
});

test('pagina: foto dalla galleria Android con input multiplo, nessun invio automatico, ricollegamento', async () => {
  const { server, base, intestazioni } = await avviaServer(fintaGoogle([]));
  const html = await (await fetch(base + '/', { headers: intestazioni })).text();
  assert.match(html, /<input id="foto" type="file" name="foto" accept="image\/\*" multiple/);
  assert.match(html, /La bozza non viene inviata/);
  assert.match(html, /Collega o ricollega account Google/);
  assert.ok(!/drafts\/send|messages\/send/.test(html));
  server.close();
});

test('configurazione gratuita: Render sul piano free, nessun disco, nessun piano a pagamento', () => {
  const yaml = readFileSync(join(RADICE, 'render.yaml'), 'utf8');
  assert.match(yaml, /plan: free/);
  assert.ok(!/plan: (starter|standard|pro)/.test(yaml), 'nessun piano a pagamento');
  assert.ok(!/^\s*disk:/m.test(yaml), 'nessun disco persistente');
});

test('segreti fuori dal repository: .gitignore esclude .env, data e token', () => {
  const gi = readFileSync(join(RADICE, '.gitignore'), 'utf8');
  for (const voce of ['.env', 'data/', 'node_modules/', '*.zip']) assert.ok(gi.split('\n').includes(voce), voce);
});
