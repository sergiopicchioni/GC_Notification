# Genesys Cloud Notification Explorer (One-Page Demo)

One-page web app statica per dimostrare in tempo reale le **Genesys Cloud Notification API** (WebSocket), con:
- **OAuth 2.0 PKCE (`S256`)** lato browser (nessun backend o `client_secret`)
- **One-Click Demo Start** (`Avvia Demo`) e stato agente live (*Presence* / *Routing Status*)
- **Conversazioni attive**, **Live Transcription** a bolle stile chat e **AI Summary & Insights**
- **Modalità `Simula Demo`** per testare o presentare la UI anche offline
- **Pannello Diagnostica** collassabile con topic manuali, preset pack, eventi normalizzati, stream WebSocket raw e technical log

## Configurazione rapida
1. Apri l'app (su GitHub Pages o `http://localhost:...`).
2. Clicca **Impostazioni** e inserisci:
   - **Region** (es. `mypurecloud.ie`, `mypurecloud.de`, `mypurecloud.com`)
   - **OAuth Client ID (PKCE)** della tua org Genesys Cloud
   - **OAuth Scope** (default: `notifications users:readonly`)
   *(In alternativa puoi passarli via URL: `?region=mypurecloud.ie&clientId=...`)*
3. Su Genesys Cloud (**Admin → Integrations → OAuth**), assicurati che il tuo Client OAuth abbia:
   - Grant Type: **Code Authorization** (con PKCE)
   - **Authorized Redirect URIs**: l'URL esatto di `notification.html` (es. `https://<utente>.github.io/<repo>/notification.html`)
