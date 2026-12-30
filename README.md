# Prototipo bozza Gmail: versione a costo zero

Crea una **bozza** in Gmail con destinatario, CC, oggetto, descrizione e una o più foto originali
scelte dalla galleria Android. **Non invia mai email.** Invii tu dalla bozza, se vuoi.

## Costi: zero

- Render, servizio web **piano Free**. Nessun disco, nessun piano a pagamento.
- Google Cloud e Gmail API: nessun costo per questo uso.
- Nessun servizio esterno, nessun Gemini, nessun database.
- Se Render ti chiede un metodo di pagamento per creare un servizio gratuito, **fermati** e dimmelo: non inserire alcuna carta.

## Limiti, senza nasconderli

1. **Il servizio gratuito si addormenta** dopo 15 minuti senza traffico. Il primo accesso dopo una pausa impiega circa un minuto.
2. **Il collegamento Google è salvato nel browser di questo telefono**, in un cookie cifrato. Non sta sul server, quindi
   sopravvive ai riavvi e alle pause. Però va rifatto se:
   - cambi telefono o browser, o cancelli i dati del browser;
   - tocchi "Dimentica il collegamento";
   - il token Google scade. **Con l'app in modalità "Test" il token può scadere dopo circa 7 giorni**, quindi ogni settimana potresti dover ricollegare;
   - cambi la variabile `TOKEN_KEY` su Render.
3. **Passare l'app in produzione** eviterebbe la scadenza settimanale, ma Google potrebbe richiedere una verifica.
   Per uno scopo sensibile come la Gmail API, la verifica può includere una valutazione di sicurezza esterna,
   che può avere un costo. **Non l'ho fatto e non va fatto senza prima controllare i costi nella console.**
4. **Foto:** massimo 10 foto e 18 MB in totale, senza ridimensionamento. Oltre, Gmail potrebbe rifiutare il messaggio.

## Cosa non è verificato

Non posso pubblicare su Render, collegare Google o aprire Gmail su un telefono da qui. Sono verificati
solo i test automatici (35/35): MIME con foto byte per byte, più allegati, limiti, riconoscimento del
formato reale delle immagini, rifiuto dei file non immagine, bozza unica, cookie cifrato e HttpOnly,
cookie alterato respinto, blocco richieste da altri siti, collegamento scaduto, password, assenza di invio.
La prova reale è nella sezione D.

## A. Preparare il servizio gratuito (solo dal telefono)

1. **Repository GitHub privato** `fim-prototipo-gmail`. Carica i file del prototipo. **Non caricare mai** `.env`,
   `data/`, né zip. Il file `.gitignore` li esclude, ma controlla comunque la lista dei file prima di caricare.
   Lo ZIP va scompattato sul telefono: GitHub mobile non lo scompatta.
2. **Render** > "New +" > "Blueprint" > scegli il repository. Il file `render.yaml` crea il servizio gratuito.
3. **Variabili** (Environment del servizio). Le segrete non vanno mai in GitHub né in chat:

| Variabile | Segreta? | Valore |
|---|---|---|
| `GOOGLE_CLIENT_ID` | no | Il Client ID già creato |
| `GOOGLE_CLIENT_SECRET` | **sì** | Il Client Secret della Google Cloud Console |
| `TOKEN_KEY` | **sì** | 32 byte casuali in base64, usati per cifrare il cookie. Generane una con un generatore online affidabile; non riusarla altrove |
| `PASSWORD_PROTOTIPO` | **sì** | Password lunga che scegli tu (almeno 20 caratteri) |
| `REDIRECT_URI` | no | `https://NOME-SERVIZIO.onrender.com/callback` (il nome mostrato da Render) |
| `HOST`, `NODE_VERSION` | no | Già impostate dal `render.yaml` |

4. **Google Cloud Console** > client OAuth > "URI di reindirizzamento autorizzati": aggiungi
   `https://NOME-SERVIZIO.onrender.com/callback`. Lascia anche quello locale. Salva.
5. Avvia il deploy, aspetta "Live", poi apri `https://NOME-SERVIZIO.onrender.com/salute`: deve comparire `ok`.

## B. Collegare Gmail dal telefono

1. Apri `https://NOME-SERVIZIO.onrender.com/`. Il browser chiede utente `fim` e la tua `PASSWORD_PROTOTIPO`.
2. Tocca **1. Collega o ricollega account Google** e accedi con l'account di prova.
3. Torni in pagina: la prima riga deve dire "collegato su questo telefono".

## C. Creare una bozza

1. Compila destinatario, CC (facoltativo), oggetto e descrizione.
2. Tocca "Fotografie dalla galleria": scegli una o più foto.
3. Tocca **2. Crea bozza con le foto**. Compare "Bozza creata con N foto. Non è stata inviata."
4. Apri Gmail con lo stesso account, cartella **Bozze**, e controlla destinatari, oggetto, descrizione e
   che tutte le foto siano presenti e si aprano. Il link "Apri la bozza in Gmail" non è ancora verificato su Android.

## D. Prova che conta (da fare tu, dal telefono)

Il prototipo è utilizzabile solo quando hai completato tutti questi passi con successo:
1. Collegamento Google dalla pagina.
2. Bozza con almeno due foto reali dalla galleria.
3. Verifica in Gmail Android: destinatari, oggetto, descrizione, foto presenti e apribili.
4. Attesa di almeno 15 minuti senza usare il servizio, poi nuova bozza: deve funzionare dopo il risveglio, senza ricollegare.
5. Solo se Google ha scaduto il token (circa 7 giorni in modalità Test) o se hai cambiato browser: tocca di nuovo il pulsante 1.

## Se qualcosa non funziona

- **"Il collegamento Google è scaduto"**: tocca il pulsante 1 e ripeti l'accesso.
- **"Account Google non collegato"**: stesso pulsante.
- **Prima apertura molto lenta**: normale sul piano gratuito, attendi un minuto.
- **"Le foto superano il limite"**: scegline meno.
- **Errore generico**: riprova; se continua, controlla i log del servizio su Render (sono visibili nel pannello).
