import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { costruisciMessaggio, messaggioBase64Url } from '../src/mime.js';
import { cifra, decifra } from '../src/cifratura.js';
import { nuovaPkce, urlAutorizzazione, SCOPE } from '../src/oauth.js';
import { riconosciFormato } from '../src/immagini.js';
import { creaServer, passwordValida } from '../src/server.js';

const FOTO = Buffer.from([0xff,0xd8,0xff,0xe0,0,0x10,0x4a,0x46,0x49,0x46,0,1]);
const KEY = randomBytes(32).toString('base64');

test('MIME: bozza contiene destinatario, CC, testo e allegato byte per byte', () => {
  const m = { to:'destinatario@example.com', cc:['copia@example.com'], oggetto:'Prova', testo:'Descrizione', allegati:[{nome:'foto.jpg',tipo:'image/jpeg',dati:FOTO}] };
  const raw = messaggioBase64Url(m);
  const dec = Buffer.from(raw,'base64url').toString('utf8');
  assert.match(dec,/^To: destinatario@example.com/m);
  assert.match(dec,/^Cc: copia@example.com/m);
  assert.match(dec,/Content-Disposition: attachment; filename="foto.jpg"/);
  const b64=dec.split('filename="foto.jpg"\r\n\r\n')[1].split('\r\n\r\n')[0].replace(/\r\n/g,'');
  assert.deepEqual(Buffer.from(b64,'base64'),FOTO);
});

test('sicurezza: il refresh token è cifrato e autenticato', () => {
  const blocco=cifra('refresh-token-di-prova',KEY);
  assert.equal(decifra(blocco,KEY),'refresh-token-di-prova');
  assert.ok(!JSON.stringify(blocco).includes('refresh-token'));
  assert.throws(()=>decifra({...blocco,dati:Buffer.from('x').toString('base64')},KEY));
});

test('OAuth: usa PKCE S256 e scope Gmail compose', () => {
  const p=nuovaPkce();
  const u=new URL(urlAutorizzazione({clientId:'id',redirectUri:'https://example.test/callback',challenge:p.challenge,state:p.state}));
  assert.equal(u.searchParams.get('scope'),SCOPE);
  assert.equal(SCOPE,'https://www.googleapis.com/auth/gmail.compose');
  assert.equal(u.searchParams.get('code_challenge_method'),'S256');
  assert.equal(u.searchParams.get('state'),p.state);
});

test('immagini: riconosce i formati consentiti e rifiuta testo', () => {
  assert.equal(riconosciFormato(FOTO).tipo,'image/jpeg');
  const png=Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),Buffer.alloc(8)]);
  assert.equal(riconosciFormato(png).tipo,'image/png');
  assert.equal(riconosciFormato(Buffer.from('testo semplice di prova')),null);
});

test('nessuna rotta o chiamata invia email', () => {
  for (const f of readdirSync(new URL('../src/',import.meta.url))) {
    const testo=readFileSync(new URL('../src/'+f,import.meta.url),'utf8');
    assert.equal(/drafts\/send|drafts\.send|messages\/send|messages\.send/.test(testo),false,f);
  }
});

test('password: confronto esatto e nessun accesso senza password', () => {
  const auth='Basic '+Buffer.from('fim:password-prova').toString('base64');
  assert.equal(passwordValida(auth,'password-prova'),true);
  assert.equal(passwordValida(auth,'sbagliata'),false);
  assert.equal(passwordValida(undefined,'password-prova'),false);
});
