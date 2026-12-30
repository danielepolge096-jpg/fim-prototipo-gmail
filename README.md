# Prototipo bozza Gmail: versione a costo zero

Crea una **bozza** in Gmail con destinatario, CC, oggetto, descrizione e una o più foto originali scelte dalla galleria Android. **Non invia mai email.** Invii tu dalla bozza, se vuoi.

## Costi: zero
- Render, servizio web **piano Free**. Nessun disco, nessun piano a pagamento.
- Nessun servizio esterno, nessun database.
- Se Render chiede un metodo di pagamento per creare un servizio gratuito, fermati e non inserire alcuna carta.

## Limiti
1. Il servizio gratuito si addormenta dopo 15 minuti senza traffico. Il primo accesso dopo una pausa può impiegare circa un minuto.
2. Il collegamento Google è salvato nel browser del telefono in un cookie cifrato, non sul server. Va rifatto se cambi browser/telefono, cancelli i dati, scade il token Google o cambia TOKEN_KEY.
3. In modalità Google OAuth "Testing", il refresh token può scadere dopo circa 7 giorni.
4. Massimo 10 foto e 18 MB totali, senza ridimensionamento.

## Stato dei test
Test automatici verificati: **35/35 superati**. La prova reale con Google OAuth, Gmail API e Gmail Android non è ancora stata eseguita.

## Configurazione Render gratuita
1. In Render scegli **New + → Blueprint** e collega questo repository. Il file `render.yaml` configura il piano Free, senza disco.
2. Nella sezione Environment del servizio imposta:
   - `GOOGLE_CLIENT_ID`: il Client ID OAuth già creato.
   - `GOOGLE_CLIENT_SECRET`: il Client Secret OAuth (segreto; non inserirlo in GitHub o in chat).
   - `TOKEN_KEY`: chiave casuale di 32 byte codificata in base64.
   - `PASSWORD_PROTOTIPO`: password lunga scelta da te, almeno 20 caratteri.
   - `REDIRECT_URI`: `https://NOME-SERVIZIO.onrender.com/callback`.
   - `HOST` e `NODE_VERSION` sono già nel Blueprint.
3. In Google Cloud Console, nel client OAuth Web, aggiungi `https://NOME-SERVIZIO.onrender.com/callback` agli URI di reindirizzamento autorizzati. Conserva anche l'URI locale.
4. Attendi lo stato **Live** e verifica `https://NOME-SERVIZIO.onrender.com/salute`: deve rispondere `ok`.

**Non inserire mai segreti in GitHub o in chat.** Se Render richiede una carta o propone un piano a pagamento, fermati.

## Uso dal telefono
1. Apri l'indirizzo del servizio Render e accedi con utente `fim` e la password `PASSWORD_PROTOTIPO`.
2. Tocca **1. Collega o ricollega account Google** e completa l'accesso.
3. Compila destinatario, CC facoltativo, oggetto e descrizione.
4. Scegli una o più foto dalla galleria.
5. Tocca **2. Crea bozza con le foto**.
6. Apri Gmail con lo stesso account, vai in **Bozze** e controlla destinatari, oggetto, testo e allegati. L'apertura diretta della bozza nell'app Android non è ancora verificata.

La bozza non viene inviata automaticamente. L'invio, se desiderato, resta una tua azione manuale in Gmail.
