const DEFAULT_CONFIG = {
  genesysClientId: "",
  genesysRegion: "mypurecloud.ie",
  oauthScope: "notifications users:readonly",
  appName: "Genesys Notification Explorer",
  sampleTopics: [
    "v2.users.{me}.presence",
    "v2.users.{me}.routingStatus"
  ],
  defaultDemoPacks: ["presence", "routing", "conversations", "summary"]
};

const SETTINGS_STORAGE_KEY = "gc-notify-demo-settings-v1";
const PENDING_QUICKSTART_KEY = "gc-notify-pending-quickstart";

function loadConfig() {
  let saved = {};
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (raw) saved = JSON.parse(raw);
  } catch {
    // ignore storage errors
  }

  const params = new URLSearchParams(window.location.search);
  const region = (params.get("region") || saved.genesysRegion || DEFAULT_CONFIG.genesysRegion).trim();
  const clientId = (params.get("clientId") || saved.genesysClientId || DEFAULT_CONFIG.genesysClientId).trim();
  const scope = (params.get("scope") || saved.oauthScope || DEFAULT_CONFIG.oauthScope).trim();

  return {
    ...DEFAULT_CONFIG,
    genesysRegion: region,
    genesysClientId: clientId,
    oauthScope: scope,
    genesysRedirectUri: window.location.origin + window.location.pathname,
    apiBase: "https://api." + region
  };
}

let CONFIG = loadConfig();

const PRESET_PACKS = [
  {
    id: "presence",
    label: "Presence",
    color: "pack-presence",
    topics: ["v2.users.{me}.presence"]
  },
  {
    id: "routing",
    label: "Routing Status",
    color: "pack-routing",
    topics: ["v2.users.{me}.routingStatus"]
  },
  {
    id: "conversations",
    label: "Conversations",
    color: "pack-conv",
    topics: [
      "v2.users.{me}.conversations",
      "v2.users.{me}.conversations.calls",
      "v2.users.{me}.conversations.messages",
      "v2.users.{me}.conversations.callbacks",
      "v2.users.{me}.conversations.emails"
    ]
  },
  {
    id: "queue",
    label: "Queue Observations",
    color: "pack-queue",
    topics: ["v2.users.{me}.queues"]
  },
  {
    id: "transcript",
    label: "Transcription",
    color: "pack-transcript",
    topics: [],
    note: "Si attiva selezionando una conversazione"
  },
  {
    id: "summary",
    label: "Summary",
    color: "pack-messaging",
    topics: ["v2.users.{me}.conversations.summaries"]
  }
];

const state = {
  storageAvailable: false,
  authInProgress: false,
  quickStartInProgress: false,
  token: null,
  tokenExpiry: 0,
  me: null,
  presenceStatus: null,
  routingStatus: null,
  channel: null,
  lastError: null,
  websocket: null,
  wsStatus: "idle",
  wsOpenedAt: null,
  wsLastMessageAt: null,
  wsLastHeartbeatAt: null,
  wsLastClose: null,
  wsMessageCount: 0,
  wsHeartbeatCount: 0,
  wsLastType: null,
  topics: [],
  lastSubscribeResponse: null,
  normalizedEvents: [],
  activeConversations: {},
  selectedConversationId: null,
  transcriptByConv: {},
  transcriptSubscribedConvId: null,
  conversationSummaries: {},
  selectedPacks: new Set(["presence", "routing", "conversations", "summary"]),
  expandedPacks: new Set(),
  simulationTimers: []
};

function safeStorage() {
  try {
    const key = "gc-notify-demo-test";
    sessionStorage.setItem(key, "1");
    sessionStorage.removeItem(key);
    state.storageAvailable = true;
    return sessionStorage;
  } catch {
    state.storageAvailable = false;
    return null;
  }
}

const storage = safeStorage();

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function log(message, data) {
  const ts = new Date().toLocaleTimeString("it-IT");
  const line =
    ts +
    " | " +
    message +
    (data !== undefined
      ? " :: " + (typeof data === "string" ? data : JSON.stringify(data, null, 2))
      : "");
  const el = document.getElementById("log");
  if (!el) return;
  el.textContent = (el.textContent ? el.textContent + "\n" : "") + line;
  el.scrollTop = el.scrollHeight;
}

function pushStream(message, payload) {
  const ts = new Date().toLocaleTimeString("it-IT");
  const line =
    ts +
    " | " +
    message +
    (payload !== undefined
      ? "\n" + (typeof payload === "string" ? payload : JSON.stringify(payload, null, 2))
      : "");
  const el = document.getElementById("stream");
  if (!el) return;
  el.textContent = (el.textContent ? el.textContent + "\n\n" : "") + line;
  el.scrollTop = el.scrollHeight;
}

function setError(message, err) {
  const detail = err?.message || err;
  state.lastError = detail ? `${message}: ${detail}` : message;
  log("ERRORE: " + message, detail);
}

/* =========================================================
 * OAuth PKCE
 * ========================================================= */
function generateCodeVerifier() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return btoa(String.fromCharCode(...arr))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

async function generateCodeChallenge(verifier) {
  const data = new TextEncoder().encode(verifier);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

function generateOauthState() {
  const arr = new Uint8Array(16);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, "0")).join("");
}

function setOAuthTemp(key, value) {
  try { localStorage.setItem(key, value); } catch { /* ignore */ }
  try { sessionStorage.setItem(key, value); } catch { /* ignore */ }
}

function getOAuthTemp(key) {
  try {
    const v = localStorage.getItem(key);
    if (v) return v;
  } catch { /* ignore */ }
  try {
    return sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function removeOAuthTemp(key) {
  try { localStorage.removeItem(key); } catch { /* ignore */ }
  try { sessionStorage.removeItem(key); } catch { /* ignore */ }
}

function clearStoredAuth() {
  state.token = null;
  state.tokenExpiry = 0;
  state.me = null;
  removeOAuthTemp("pkce-verifier");
  removeOAuthTemp("oauth-state");
  if (!storage) return;
  storage.removeItem("genesys-token");
  storage.removeItem("genesys-token-expiry");
  storage.removeItem(PENDING_QUICKSTART_KEY);
}

function readStoredAuth() {
  if (!storage) return null;
  const token = storage.getItem("genesys-token");
  const expiry = parseInt(storage.getItem("genesys-token-expiry") || "0", 10);
  if (token && expiry && Date.now() < expiry) {
    state.token = token;
    state.tokenExpiry = expiry;
    return token;
  }
  return null;
}

function isInsideIframe() {
  try {
    return window.self !== window.top;
  } catch {
    return true;
  }
}

function loginWithPopup(url) {
  return new Promise((resolve, reject) => {
    const popup = window.open(
      url,
      "gc-oauth-popup",
      "width=520,height=680,menubar=no,toolbar=no,location=yes,status=no"
    );

    if (!popup) {
      reject(new Error("Popup OAuth bloccato. Abilita i popup o 'allow-popups' nelle Sandbox Options di Genesys Cloud."));
      return;
    }

    let settled = false;
    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      clearInterval(closeCheck);
    };

    const onMessage = event => {
      if (event.origin !== window.location.origin) return;
      const msg = event.data || {};
      if (msg.type === "gc-oauth-complete" && msg.token) {
        settled = true;
        cleanup();
        state.token = msg.token;
        state.tokenExpiry = msg.tokenExpiry || (Date.now() + 86400 * 1000);
        if (storage) {
          storage.setItem("genesys-token", state.token);
          storage.setItem("genesys-token-expiry", String(state.tokenExpiry));
        }
        state.authInProgress = false;
        log("Token ricevuto da popup OAuth", { tokenExpiry: state.tokenExpiry });
        renderStatusAndGrids();
        resolve(state.token);
      } else if (msg.type === "gc-oauth-error") {
        settled = true;
        cleanup();
        reject(new Error(msg.error || "Autenticazione popup fallita"));
      }
    };

    const closeCheck = setInterval(() => {
      if (popup.closed && !settled) {
        settled = true;
        cleanup();
        reject(new Error("Finestra di login chiusa prima del completamento"));
      }
    }, 500);

    window.addEventListener("message", onMessage);
  });
}

async function loginGenesys() {
  if (state.authInProgress) return;
  state.authInProgress = true;
  renderStatusAndGrids();
  try {
    if (!CONFIG.genesysClientId) {
      populateSettingsForm();
      document.getElementById("settingsDrawer")?.classList.remove("hidden");
      throw new Error("Inserisci il tuo OAuth Client ID nelle Impostazioni prima di accedere");
    }
    const verifier = generateCodeVerifier();
    const challenge = await generateCodeChallenge(verifier);
    const oauthState = generateOauthState();
    setOAuthTemp("pkce-verifier", verifier);
    setOAuthTemp("oauth-state", oauthState);

    const url =
      "https://login." +
      CONFIG.genesysRegion +
      "/oauth/authorize" +
      "?response_type=code" +
      "&client_id=" +
      encodeURIComponent(CONFIG.genesysClientId) +
      "&redirect_uri=" +
      encodeURIComponent(CONFIG.genesysRedirectUri) +
      "&code_challenge=" +
      encodeURIComponent(challenge) +
      "&code_challenge_method=S256" +
      "&state=" +
      encodeURIComponent(oauthState) +
      "&scope=" +
      encodeURIComponent(CONFIG.oauthScope);

    if (isInsideIframe()) {
      log("App in iframe rilevata: avvio OAuth PKCE via popup", {
        redirectUri: CONFIG.genesysRedirectUri
      });
      await loginWithPopup(url);
      return;
    }

    log("Redirect OAuth PKCE avviato", {
      authorizeUrl: url,
      redirectUri: CONFIG.genesysRedirectUri
    });
    window.location.href = url;
  } catch (err) {
    state.authInProgress = false;
    setError("Avvio login PKCE fallito", err);
    renderStatusAndGrids();
    throw err;
  }
}

async function exchangeCodeForToken(code, returnedState) {
  const verifier = getOAuthTemp("pkce-verifier");
  const expectedState = getOAuthTemp("oauth-state");
  if (!verifier) throw new Error("PKCE verifier mancante");
  if (!expectedState || expectedState !== returnedState) {
    throw new Error("OAuth state non valido");
  }

  const res = await fetch(
    "https://login." + CONFIG.genesysRegion + "/oauth/token",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: CONFIG.genesysRedirectUri,
        client_id: CONFIG.genesysClientId,
        code_verifier: verifier
      })
    }
  );

  const data = await res.json();
  if (!res.ok || !data.access_token) {
    throw new Error(data.error_description || data.message || "Token non ricevuto");
  }

  state.token = data.access_token;
  state.tokenExpiry = Date.now() + (data.expires_in || 86400) * 1000;
  if (storage) {
    storage.setItem("genesys-token", state.token);
    storage.setItem("genesys-token-expiry", String(state.tokenExpiry));
  }
  removeOAuthTemp("pkce-verifier");
  removeOAuthTemp("oauth-state");

  log("Token ricevuto correttamente", {
    expiresIn: data.expires_in,
    tokenExpiry: state.tokenExpiry
  });
  return state.token;
}

async function ensureAuth() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const returnedState = params.get("state");
  const error = params.get("error");
  const errorDescription = params.get("error_description");
  const isPopup = !!window.opener && window.opener !== window;

  if (error) {
    const msg = errorDescription || error;
    if (isPopup) {
      window.opener.postMessage({ type: "gc-oauth-error", error: msg }, window.location.origin);
      window.close();
      return null;
    }
    throw new Error(msg);
  }

  if (code) {
    log("Code OAuth rilevato nella URL, avvio token exchange");
    try {
      await exchangeCodeForToken(code, returnedState);
      if (isPopup) {
        window.opener.postMessage(
          { type: "gc-oauth-complete", token: state.token, tokenExpiry: state.tokenExpiry },
          window.location.origin
        );
        window.close();
        return state.token;
      }
      const url = new URL(window.location.href);
      url.searchParams.delete("code");
      url.searchParams.delete("state");
      url.searchParams.delete("error");
      url.searchParams.delete("error_description");
      window.history.replaceState({}, document.title, url.toString());
      state.authInProgress = false;
      renderStatusAndGrids();
      return state.token;
    } catch (err) {
      if (isPopup) {
        window.opener.postMessage({ type: "gc-oauth-error", error: err.message }, window.location.origin);
        window.close();
        return null;
      }
      throw err;
    }
  }

  const token = readStoredAuth();
  if (token) {
    log("Token valido letto da sessionStorage");
    state.authInProgress = false;
    renderStatusAndGrids();
    return token;
  }

  state.authInProgress = false;
  renderStatusAndGrids();
  return null;
}

/* =========================================================
 * API & Channel / WebSocket
 * ========================================================= */
async function apiFetch(path, options = {}) {
  if (!state.token) throw new Error("Utente non autenticato");
  const headers = new Headers(options.headers || {});
  headers.set("Authorization", "Bearer " + state.token);
  if (!(options.body instanceof FormData) && !headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(CONFIG.apiBase + path, {
    ...options,
    headers
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!res.ok) {
    throw new Error(data?.message || data?.error || data?.error_description || ("HTTP " + res.status));
  }

  return data;
}

async function loadCurrentUser() {
  try {
    if (!state.token) throw new Error("Eseguire prima il login");
    state.me = await apiFetch("/api/v2/users/me");
    log("Utente corrente caricato", {
      id: state.me.id,
      name: state.me.name,
      email: state.me.email
    });
    renderStatusAndGrids();
    return state.me;
  } catch (err) {
    setError("Caricamento utente corrente fallito", err);
    renderStatusAndGrids();
    throw err;
  }
}

async function createNotificationChannel() {
  try {
    if (!state.token) throw new Error("Eseguire prima il login");
    const data = await apiFetch("/api/v2/notifications/channels", {
      method: "POST"
    });
    state.channel = data;
    log("Notification channel creato", data);
    renderStatusAndGrids();
    return data;
  } catch (err) {
    setError("Creazione notification channel fallita", err);
    renderStatusAndGrids();
    throw err;
  }
}

function openWebSocket() {
  return new Promise((resolve, reject) => {
    try {
      if (!state.channel?.connectUri) {
        throw new Error("Creare prima il notification channel");
      }
      if (state.websocket && state.wsStatus === "open") {
        resolve(state.websocket);
        return;
      }
      if (state.websocket && state.wsStatus === "connecting") {
        throw new Error("WebSocket già in fase di apertura");
      }

      state.wsStatus = "connecting";
      state.wsLastClose = null;
      renderStatusAndGrids();
      log("Apertura WebSocket", { connectUri: state.channel.connectUri });

      const ws = new WebSocket(state.channel.connectUri);
      state.websocket = ws;

      let settled = false;
      ws.addEventListener("open", () => {
        handleSocketOpen();
        if (!settled) {
          settled = true;
          resolve(ws);
        }
      });
      ws.addEventListener("close", ev => {
        handleSocketClose(ev);
        if (!settled) {
          settled = true;
          reject(new Error("WebSocket chiuso prima dell'apertura"));
        }
      });
      ws.addEventListener("error", ev => {
        handleSocketError(ev);
        if (!settled) {
          settled = true;
          reject(new Error("Errore apertura WebSocket"));
        }
      });
      ws.addEventListener("message", handleSocketMessage);
    } catch (err) {
      setError("Apertura WebSocket fallita", err);
      state.wsStatus = "error";
      renderStatusAndGrids();
      reject(err);
    }
  });
}

function handleSocketOpen() {
  state.wsStatus = "open";
  state.wsOpenedAt = Date.now();
  log("WebSocket aperto");
  pushStream("WebSocket OPEN");
  renderStatusAndGrids();
}

function handleSocketClose(event) {
  state.wsStatus = "closed";
  state.wsLastClose = {
    code: event?.code,
    reason: event?.reason,
    wasClean: event?.wasClean,
    at: Date.now()
  };
  log("WebSocket chiuso", state.wsLastClose);
  pushStream("WebSocket CLOSE", state.wsLastClose);
  state.websocket = null;
  renderStatusAndGrids();
}

function handleSocketError(event) {
  state.wsStatus = "error";
  log("WebSocket error", event?.message || event);
  pushStream("WebSocket ERROR", event?.message || event);
  renderStatusAndGrids();
}

function closeWebSocket() {
  if (!state.websocket) {
    log("Close WebSocket ignorato: nessun socket attivo");
    return;
  }
  log("Chiusura WebSocket richiesta dal client");
  state.websocket.close(1000, "Client requested close");
}

function clearWebSocketState(force = false) {
  if (!force && state.websocket && (state.wsStatus === "open" || state.wsStatus === "connecting")) {
    log("Pulisci stato WS ignorato: chiudere prima il socket");
    return;
  }
  state.websocket = null;
  state.wsStatus = "idle";
  state.wsOpenedAt = null;
  state.wsLastMessageAt = null;
  state.wsLastHeartbeatAt = null;
  state.wsLastClose = null;
  state.wsMessageCount = 0;
  state.wsHeartbeatCount = 0;
  state.wsLastType = null;
  renderStatusAndGrids();
  log("Stato WebSocket pulito localmente");
}

/* =========================================================
 * Event Normalization & Handling
 * ========================================================= */
function classifyWsMessage(payload) {
  const topicName = payload?.topicName || payload?.topic;
  const bodyMsg = String(payload?.eventBody?.message || "").toLowerCase();
  if (topicName && topicName === "channel.metadata") return "metadata";
  if (bodyMsg.includes("heartbeat")) return "heartbeat";
  return topicName || "unknown";
}

function normalizeEvent(payload) {
  const topicName = payload?.topicName || payload?.topic || "unknown";
  const eventBody = payload?.eventBody || {};
  const timestamp = eventBody.eventTime || eventBody.startTime || new Date().toISOString();

  // Estrai conversationId anche dal topic (es. v2.conversations.<id>.transcription)
  let topicConvId = null;
  const transMatch = topicName.match(/^v2\.conversations\.([^.]+)\.transcription$/);
  if (transMatch) topicConvId = transMatch[1];

  const conversationId =
    eventBody.conversationId ||
    eventBody.id ||
    eventBody.conversation?.id ||
    topicConvId ||
    null;

  const userId =
    eventBody.userId ||
    eventBody.participant?.userId ||
    null;

  let category = "other";
  if (topicName.includes(".presence")) category = "presence";
  else if (topicName.includes(".routingStatus")) category = "routing";
  else if (topicName.includes(".conversations.") && topicName.includes(".transcription")) {
    category = "transcript";
  } else if (topicName.includes(".conversations.") && topicName.includes(".summaries")) {
    category = "summary";
  } else if (topicName.includes(".conversations")) {
    category = "conversation";
  } else if (topicName.includes(".queues")) category = "queue";
  else if ((payload?.eventBody?.message || "").toLowerCase().includes("heartbeat")) {
    category = "heartbeat";
  }

  return {
    topicName,
    timestamp,
    conversationId,
    userId,
    category,
    raw: payload
  };
}

function extractConversationInfoFromEvent(ev) {
  const raw = ev.raw || {};
  const body = raw.eventBody || {};
  const conv = body.conversation || body;
  const id = ev.conversationId || conv.id || body.conversationId || null;
  if (!id) return null;

  const channelType =
    conv.participants?.[0]?.sessions?.[0]?.mediaType ||
    conv.participants?.[0]?.mediaType ||
    conv.mediaType ||
    body.mediaType ||
    body.sessionMediaType ||
    "unknown";

  const direction =
    conv.direction ||
    body.direction ||
    conv.participants?.[0]?.direction ||
    conv.participants?.[0]?.sessions?.[0]?.direction ||
    "";

  const userId =
    conv.participants?.find(p => p.purpose === "agent")?.userId ||
    conv.participants?.find(p => p.purpose === "customer")?.userId ||
    body.userId ||
    ev.userId ||
    null;

  const startTime = conv.startTime || conv.startDate || body.startTime || ev.timestamp;
  const endTime = conv.endTime || conv.endDate || body.endTime || null;
  const isEnded = !!endTime;
  const lastUpdate = body.eventTime || conv.lastUpdate || ev.timestamp;

  return {
    id,
    channelType,
    direction,
    userId,
    isEnded,
    startTime,
    endTime,
    lastUpdate
  };
}

function upsertActiveConversation(ev) {
  const info = extractConversationInfoFromEvent(ev);
  if (!info) return;

  const existing = state.activeConversations[info.id];
  state.activeConversations[info.id] = {
    ...(existing || {}),
    ...info
  };

  // Auto-follow transcript se abilitato e la conversazione è attiva
  const autoFollow = document.getElementById("autoFollowTranscript")?.checked;
  if (autoFollow && !info.isEnded) {
    const currentSelected = state.selectedConversationId
      ? state.activeConversations[state.selectedConversationId]
      : null;

    if (!currentSelected || currentSelected.isEnded) {
      if (state.selectedConversationId !== info.id) {
        selectConversation(info.id, true).catch(err => {
          log("Auto-subscribe transcript saltato", err.message);
        });
      }
    }
  }
}

function handlePresenceEvent(ev) {
  const body = ev.raw?.eventBody || {};
  const label =
    body.presenceDefinition?.systemPresence ||
    body.presenceDefinition?.id ||
    body.systemPresence ||
    null;
  if (label) {
    state.presenceStatus = label;
  }
}

function handleRoutingEvent(ev) {
  const body = ev.raw?.eventBody || {};
  const status = body.routingStatus?.status || body.status || null;
  if (status) {
    state.routingStatus = status;
  }
}

function handleTranscriptEvent(ev) {
  const raw = ev.raw || {};
  const body = raw.eventBody || {};
  const convId = ev.conversationId || state.transcriptSubscribedConvId || state.selectedConversationId || "default";

  if (!state.transcriptByConv[convId]) {
    state.transcriptByConv[convId] = [];
  }
  const bucket = state.transcriptByConv[convId];

  const transcripts = Array.isArray(body.transcripts) ? body.transcripts : [];
  if (transcripts.length) {
    transcripts.forEach(t => {
      const alternatives = Array.isArray(t.alternatives) ? t.alternatives : [];
      const bestAlt = alternatives[0] || {};
      const text = bestAlt.decoratedTranscript || bestAlt.transcript || "";
      if (!text) return;

      const channel = (t.channel || "").toUpperCase();
      let role = "system";
      if (channel === "EXTERNAL") role = "customer";
      else if (channel === "INTERNAL" || channel === "AGENT") role = "agent";

      const tsMs = body.transcriptionStartTimeMs || body.sessionStartTimeMs;
      const timeIso = tsMs ? new Date(tsMs).toISOString() : ev.timestamp;

      bucket.push({ timestamp: timeIso, role, text });
    });
  } else {
    const singleText = body.text || body.transcriptionText || "";
    if (singleText) {
      bucket.push({
        timestamp: ev.timestamp,
        role: body.role || "system",
        text: singleText
      });
    }
  }

  if (bucket.length > 500) {
    bucket.splice(0, bucket.length - 500);
  }
}

function handleSummaryEvent(ev) {
  const raw = ev.raw || {};
  const body = raw.eventBody || {};
  const convId = body.conversationId || ev.conversationId;
  if (!convId) return;

  const summary = body.summary || {};
  const reason = body.reason || {};
  const resolution = body.resolution || {};

  state.conversationSummaries[convId] = {
    conversationId: convId,
    mediaType: body.mediaType || "nd",
    language: body.language || "nd",
    createdDate: body.createdDate || ev.timestamp,
    queueId: body.queueId || null,
    durationMs: body.durationMs || null,
    summaryText: summary.text || "",
    summaryScore: summary.score,
    reasonText: reason.text || "",
    reasonDescription: reason.description || "",
    resolutionText: resolution.text || "",
    resolutionDescription: resolution.description || "",
    followups: Array.isArray(body.followupActions) ? body.followupActions : [],
    wrapUps: Array.isArray(body.wrapUpCodes) ? body.wrapUpCodes : [],
    entities: Array.isArray(body.extractedEntities) ? body.extractedEntities : []
  };
}

function handleIncomingPayload(payload) {
  state.wsLastMessageAt = Date.now();
  state.wsMessageCount += 1;

  const kind = typeof payload === "object" ? classifyWsMessage(payload) : "raw";
  state.wsLastType = kind;
  if (kind === "heartbeat") {
    state.wsLastHeartbeatAt = Date.now();
    state.wsHeartbeatCount += 1;
  }

  pushStream("MSG " + kind.toUpperCase(), payload);

  if (typeof payload === "object" && payload !== null) {
    const ev = normalizeEvent(payload);
    state.normalizedEvents.unshift(ev);
    if (state.normalizedEvents.length > 500) {
      state.normalizedEvents.pop();
    }

    if (ev.category === "presence") handlePresenceEvent(ev);
    else if (ev.category === "routing") handleRoutingEvent(ev);
    else if (ev.category === "conversation") upsertActiveConversation(ev);
    else if (ev.category === "transcript") handleTranscriptEvent(ev);
    else if (ev.category === "summary") handleSummaryEvent(ev);
  }

  renderLiveViews();
}

function handleSocketMessage(event) {
  let payload = event.data;
  try {
    payload = JSON.parse(event.data);
  } catch {
    // payload rimane stringa
  }
  handleIncomingPayload(payload);
}

/* =========================================================
 * Topics & Subscriptions
 * ========================================================= */
function normalizeTopic(topic) {
  let value = String(topic || "").trim();
  if (!value) return "";
  if (value.includes("{me}")) {
    if (!state.me?.id) {
      throw new Error("Placeholder {me} usato ma utente corrente non caricato");
    }
    value = value.replaceAll("{me}", state.me.id);
  }
  return value;
}

function addTopic(rawTopic) {
  try {
    const topic = String(rawTopic || "").trim();
    if (!topic) throw new Error("Topic vuoto");
    if (state.topics.includes(topic)) throw new Error("Topic già presente");
    state.topics.push(topic);
    const input = document.getElementById("topicInput");
    if (input) input.value = "";
    log("Topic aggiunto in lista", topic);
    renderTopicsSection();
    renderStatusAndGrids();
  } catch (err) {
    setError("Aggiunta topic fallita", err);
    renderStatusAndGrids();
  }
}

function removeTopic(index) {
  const removed = state.topics.splice(index, 1);
  log("Topic rimosso dalla lista", removed[0]);
  renderTopicsSection();
  renderStatusAndGrids();
}

function clearTopics() {
  state.topics = [];
  state.lastSubscribeResponse = null;
  renderTopicsSection();
  renderStatusAndGrids();
  log("Lista topic pulita");
}

function loadSampleTopics() {
  for (const topic of CONFIG.sampleTopics) {
    if (!state.topics.includes(topic)) {
      state.topics.push(topic);
    }
  }
  log("Topic di esempio caricati", CONFIG.sampleTopics);
  renderTopicsSection();
  renderStatusAndGrids();
}

async function subscribeTopics() {
  try {
    if (!state.channel?.id) throw new Error("Creare prima il notification channel");
    if (state.wsStatus !== "open") throw new Error("Aprire prima il WebSocket");
    if (!state.topics.length) throw new Error("Nessun topic in lista");

    const normalized = state.topics.map(normalizeTopic);
    const body = normalized.map(id => ({ id }));
    log("Invio subscribe topics", body);

    const response = await apiFetch(
      "/api/v2/notifications/channels/" + state.channel.id + "/subscriptions",
      {
        method: "PUT",
        body: JSON.stringify(body)
      }
    );
    state.lastSubscribeResponse = response;
    log("Subscribe completata", response);
    renderStatusAndGrids();
    return response;
  } catch (err) {
    setError("Subscribe topic fallita", err);
    renderStatusAndGrids();
    throw err;
  }
}

function buildTranscriptTopic(conversationId) {
  return `v2.conversations.${conversationId}.transcription`;
}

async function subscribeTranscriptForConversation(conversationId) {
  if (!conversationId) throw new Error("conversationId mancante");
  if (!state.channel?.id) throw new Error("Notification channel non creato");
  if (!state.websocket || state.wsStatus !== "open") {
    throw new Error("WebSocket non aperto");
  }

  // Rimuovi eventuali vecchi topic di transcription per non mescolare conversazioni
  state.topics = state.topics.filter(t => !/^v2\.conversations\.[^.]+\.transcription$/.test(t));

  const topic = buildTranscriptTopic(conversationId);
  state.topics.push(topic);
  renderTopicsSection();

  const body = state.topics.map(t => ({ id: normalizeTopic(t) }));
  log("Subscribe transcript per conversazione " + conversationId, body);

  const response = await apiFetch(
    "/api/v2/notifications/channels/" + state.channel.id + "/subscriptions",
    {
      method: "PUT",
      body: JSON.stringify(body)
    }
  );

  state.lastSubscribeResponse = response;
  state.transcriptSubscribedConvId = conversationId;
  log("Subscribe transcript completata", { conversationId });
}

async function selectConversation(id, forceSelect = false) {
  const alreadySelected = state.selectedConversationId === id;
  if (alreadySelected && !forceSelect) {
    state.selectedConversationId = null;
    state.transcriptSubscribedConvId = null;
    renderLiveViews();
    return;
  }

  state.selectedConversationId = id;
  renderLiveViews();
  log("Conversazione selezionata", id);

  // Sottoscrivi al transcript solo se abbiamo un canale WS reale aperto
  if (id && state.channel?.id && state.websocket && state.wsStatus === "open") {
    try {
      await subscribeTranscriptForConversation(id);
      renderLiveViews();
    } catch (err) {
      setError("Subscribe transcript fallita", err);
      renderLiveViews();
    }
  }
}

/* =========================================================
 * Preset Packs
 * ========================================================= */
function togglePackExpand(packId) {
  if (state.expandedPacks.has(packId)) state.expandedPacks.delete(packId);
  else state.expandedPacks.add(packId);

  const el = document.getElementById("pack-" + packId);
  if (el) el.classList.toggle("expanded", state.expandedPacks.has(packId));
}

function togglePackSelect(packId, checked) {
  if (checked) state.selectedPacks.add(packId);
  else state.selectedPacks.delete(packId);
  updateSubscribePresetBtn();
}

function updateSubscribePresetBtn() {
  const btn = document.getElementById("btn-sub-preset");
  if (!btn) return;
  const hasSelection = state.selectedPacks.size > 0;
  const wsReady =
    !!state.websocket &&
    state.websocket.readyState === WebSocket.OPEN &&
    state.wsStatus === "open";
  btn.disabled = !(hasSelection && wsReady && state.channel?.id && state.token);
}

function clearPresetSelection() {
  state.selectedPacks.clear();
  renderPresetPacks();
  updateSubscribePresetBtn();
  log("Preset packs deselezionati");
}

async function subscribePresetTopics() {
  try {
    if (!state.token) throw new Error("Utente non autenticato. Eseguire prima il login.");
    if (!state.channel?.id) throw new Error("Notification channel non creato.");
    if (!state.websocket || state.websocket.readyState !== WebSocket.OPEN || state.wsStatus !== "open") {
      throw new Error("WebSocket non aperto. Aprire prima il WebSocket.");
    }

    const topicsToAdd = [];
    PRESET_PACKS.forEach(pack => {
      if (!state.selectedPacks.has(pack.id)) return;
      if (pack.id === "transcript") return;
      pack.topics.forEach(t => {
        const resolved = t.replace("{me}", state.me?.id || "{me}");
        if (!state.topics.includes(resolved)) {
          topicsToAdd.push(resolved);
        }
      });
    });

    if (topicsToAdd.length) {
      topicsToAdd.forEach(t => state.topics.push(t));
      renderTopicsSection();
    }

    if (!state.topics.length) {
      log("Nessun topic da sottoscrivere dai pack selezionati");
      return;
    }

    await subscribeTopics();
    log("Preset sottoscritti (" + state.topics.length + " topic totali)");
  } catch (err) {
    setError("Subscribe preset fallita", err);
    renderStatusAndGrids();
  }
}

/* =========================================================
 * One-Click Demo & Simulation
 * ========================================================= */
async function quickStartDemo() {
  if (state.quickStartInProgress) return;
  state.quickStartInProgress = true;
  renderStatusAndGrids();

  try {
    if (!state.token) {
      if (storage) storage.setItem(PENDING_QUICKSTART_KEY, "1");
      await loginGenesys();
      if (!state.token) return;
      if (storage) storage.removeItem(PENDING_QUICKSTART_KEY);
    }

    if (!state.me) {
      await loadCurrentUser();
    }
    if (!state.channel?.id) {
      await createNotificationChannel();
    }
    if (state.wsStatus !== "open") {
      await openWebSocket();
    }

    // Assicura i pack demo di default selezionati se l'utente non ne ha scelti altri
    if (state.selectedPacks.size === 0) {
      CONFIG.defaultDemoPacks.forEach(id => state.selectedPacks.add(id));
      renderPresetPacks();
    }
    await subscribePresetTopics();
    log("Quick Start Demo completato e pronto");
  } catch (err) {
    setError("Quick Start fallito", err);
  } finally {
    state.quickStartInProgress = false;
    renderStatusAndGrids();
  }
}

function stopSimulationTimers() {
  state.simulationTimers.forEach(t => clearTimeout(t));
  state.simulationTimers = [];
}

function simulateDemoFlow() {
  stopSimulationTimers();
  const convId = "sim-" + Math.random().toString(36).slice(2, 10);
  const userId = state.me?.id || "agent-demo-01";
  const now = () => new Date().toISOString();

  log("Avvio simulazione demo", { convId });

  const steps = [
    {
      delay: 100,
      payload: {
        topicName: `v2.users.${userId}.presence`,
        eventBody: { presenceDefinition: { systemPresence: "Available" } }
      }
    },
    {
      delay: 250,
      payload: {
        topicName: `v2.users.${userId}.routingStatus`,
        eventBody: { routingStatus: { status: "INTERACTING" } }
      }
    },
    {
      delay: 450,
      payload: {
        topicName: `v2.users.${userId}.conversations`,
        eventBody: {
          id: convId,
          startTime: now(),
          participants: [
            { purpose: "customer", direction: "inbound", sessions: [{ mediaType: "voice" }] },
            { purpose: "agent", userId }
          ]
        }
      }
    },
    {
      delay: 900,
      payload: {
        topicName: `v2.conversations.${convId}.transcription`,
        eventBody: {
          conversationId: convId,
          transcripts: [
            { channel: "INTERNAL", alternatives: [{ decoratedTranscript: "Buongiorno, sono Marco del supporto tecnico, come posso aiutarla?" }] }
          ]
        }
      }
    },
    {
      delay: 1700,
      payload: {
        topicName: `v2.conversations.${convId}.transcription`,
        eventBody: {
          conversationId: convId,
          transcripts: [
            { channel: "EXTERNAL", alternatives: [{ decoratedTranscript: "Buongiorno! Non riesco ad accedere al portale fatture dopo il cambio password." }] }
          ]
        }
      }
    },
    {
      delay: 2500,
      payload: {
        topicName: `v2.conversations.${convId}.transcription`,
        eventBody: {
          conversationId: convId,
          transcripts: [
            { channel: "INTERNAL", alternatives: [{ decoratedTranscript: "Verifico subito il suo profilo. Può confermarmi il codice cliente?" }] }
          ]
        }
      }
    },
    {
      delay: 3300,
      payload: {
        topicName: `v2.conversations.${convId}.transcription`,
        eventBody: {
          conversationId: convId,
          transcripts: [
            { channel: "EXTERNAL", alternatives: [{ decoratedTranscript: "Certo, è IT-482910." }] }
          ]
        }
      }
    },
    {
      delay: 4100,
      payload: {
        topicName: `v2.conversations.${convId}.transcription`,
        eventBody: {
          conversationId: convId,
          transcripts: [
            { channel: "INTERNAL", alternatives: [{ decoratedTranscript: "Perfetto, ho sbloccato l'utenza e inviato il link di reset via email." }] }
          ]
        }
      }
    },
    {
      delay: 4900,
      payload: {
        topicName: `v2.users.${userId}.conversations`,
        eventBody: {
          id: convId,
          endTime: now(),
          participants: [
            { purpose: "customer", direction: "inbound", sessions: [{ mediaType: "voice" }] },
            { purpose: "agent", userId }
          ]
        }
      }
    },
    {
      delay: 5200,
      payload: {
        topicName: `v2.users.${userId}.conversations.summaries`,
        eventBody: {
          conversationId: convId,
          mediaType: "voice",
          language: "it-IT",
          createdDate: now(),
          summary: {
            text: "Il cliente ha contattato il supporto per impossibilità di accesso al portale fatture dopo il cambio password. L'agente ha verificato l'account IT-482910, sbloccato l'utenza e inviato il link di reset.",
            score: 0.94
          },
          reason: { text: "Blocco accesso portale fatture" },
          resolution: { text: "Sblocco utenza e invio link reset password" },
          followupActions: [{ text: "Verificare ricezione email di reset entro 15 minuti" }],
          wrapUpCodes: [{ name: "Supporto Accesso / Password", score: 0.91 }],
          extractedEntities: [
            { label: "Codice Cliente", value: "IT-482910" },
            { label: "Servizio", value: "Portale Fatture" }
          ]
        }
      }
    },
    {
      delay: 5500,
      payload: {
        topicName: `v2.users.${userId}.routingStatus`,
        eventBody: { routingStatus: { status: "IDLE" } }
      }
    }
  ];

  state.selectedConversationId = convId;
  state.transcriptSubscribedConvId = convId;

  steps.forEach(step => {
    const timer = setTimeout(() => {
      handleIncomingPayload(step.payload);
    }, step.delay);
    state.simulationTimers.push(timer);
  });
}

/* =========================================================
 * Rendering
 * ========================================================= */
function formatDate(ts) {
  if (!ts) return "nd";
  try {
    return new Date(ts).toLocaleString("it-IT");
  } catch {
    return String(ts);
  }
}

function renderGrid(targetId, items) {
  const host = document.getElementById(targetId);
  if (!host) return;
  host.innerHTML = items
    .map(
      item => `
      <div class="kv">
        <div class="k">${escapeHtml(item.label)}</div>
        <div class="v ${item.mono ? "mono" : ""}">
          ${item.value !== undefined && item.value !== null ? escapeHtml(item.value) : '<span class="muted">nd</span>'}
        </div>
      </div>`
    )
    .join("");
}

function renderStatusAndGrids() {
  // Badges in topbar
  const authBadge = document.getElementById("authBadge");
  if (authBadge) {
    authBadge.className = "badge " + (state.token ? "ok" : "warn");
    authBadge.textContent = state.token
      ? "Autenticato"
      : state.authInProgress
      ? "Redirect in corso..."
      : "Non autenticato";
  }

  const channelBadge = document.getElementById("channelBadge");
  if (channelBadge) {
    channelBadge.className = "badge " + (state.channel ? "ok" : "warn");
    channelBadge.textContent = state.channel ? "Canale attivo" : "Canale non creato";
  }

  const wsBadge = document.getElementById("wsBadge");
  if (wsBadge) {
    const wsClass =
      state.wsStatus === "open" ? "ok" : state.wsStatus === "error" ? "err" : "warn";
    wsBadge.className = "badge " + wsClass;
    wsBadge.textContent = "Socket " + state.wsStatus;
  }

  const hbBadge = document.getElementById("hbBadge");
  if (hbBadge) {
    const hbOk = !!state.wsLastHeartbeatAt;
    hbBadge.className = "badge " + (hbOk ? "ok" : "warn");
    hbBadge.textContent = hbOk ? "Heartbeat OK" : "Heartbeat in attesa";
  }

  const agentNamePill = document.getElementById("agentNamePill");
  if (agentNamePill) {
    agentNamePill.textContent = "Agente: " + (state.me?.name || "—");
  }
  const presencePill = document.getElementById("presencePill");
  if (presencePill) {
    presencePill.textContent = "Presence: " + (state.presenceStatus || "—");
  }
  const routingPill = document.getElementById("routingPill");
  if (routingPill) {
    routingPill.textContent = "Routing: " + (state.routingStatus || "—");
  }

  const quickStartBtn = document.getElementById("quickStartBtn");
  if (quickStartBtn) {
    quickStartBtn.disabled = state.quickStartInProgress || state.authInProgress;
    quickStartBtn.textContent = state.quickStartInProgress
      ? "Connessione in corso..."
      : state.wsStatus === "open" && state.token
      ? "Demo Connessa (Ri-sottoscrivi)"
      : "Avvia Demo (One-Click)";
  }

  // Grids inside Inspector
  renderGrid("configGrid", [
    { label: "App", value: CONFIG.appName },
    { label: "Region", value: CONFIG.genesysRegion },
    { label: "Redirect URI", value: CONFIG.genesysRedirectUri, mono: true },
    { label: "API Base", value: CONFIG.apiBase, mono: true },
    { label: "Client ID", value: CONFIG.genesysClientId, mono: true },
    { label: "OAuth Scope", value: CONFIG.oauthScope, mono: true }
  ]);

  renderGrid("sessionGrid", [
    { label: "Authenticated", value: state.token ? "sì" : "no" },
    { label: "Token expiry", value: formatDate(state.tokenExpiry) },
    { label: "User ID", value: state.me?.id || "nd", mono: true },
    { label: "Name", value: state.me?.name || "nd" },
    { label: "Email", value: state.me?.email || "nd" },
    { label: "Last error", value: state.lastError || "nd" }
  ]);

  renderGrid("channelGrid", [
    { label: "Channel ID", value: state.channel?.id || "nd", mono: true },
    { label: "Connect URI", value: state.channel?.connectUri || "nd", mono: true },
    { label: "Expires", value: state.channel?.expires ? formatDate(state.channel.expires) : "nd" },
    { label: "Last error", value: state.lastError || "nd" }
  ]);

  renderGrid("wsGrid", [
    { label: "WS status", value: state.wsStatus },
    { label: "Messages received", value: String(state.wsMessageCount) },
    { label: "Heartbeats received", value: String(state.wsHeartbeatCount) },
    { label: "Last message type", value: state.wsLastType || "nd" },
    { label: "Opened at", value: formatDate(state.wsOpenedAt) },
    { label: "Last message at", value: formatDate(state.wsLastMessageAt) }
  ]);

  updateSubscribePresetBtn();
}

function renderTopicsSection() {
  const topicsBadge = document.getElementById("topicsBadge");
  if (topicsBadge) {
    topicsBadge.className = "badge " + (state.topics.length ? "ok" : "warn");
    topicsBadge.textContent = state.topics.length
      ? `${state.topics.length} topic in lista`
      : "Nessun topic";
  }

  renderGrid("topicsGrid", [
    { label: "Topics in lista", value: String(state.topics.length) },
    { label: "Last subscribe response", value: state.lastSubscribeResponse ? "presente" : "nd" },
    { label: "Helper {me}", value: state.me?.id || "utente non caricato", mono: true },
    { label: "Last error", value: state.lastError || "nd" }
  ]);

  const host = document.getElementById("topicList");
  if (!host) return;
  if (!state.topics.length) {
    host.innerHTML = '<div class="muted">Nessun topic in lista.</div>';
    return;
  }

  host.innerHTML = state.topics
    .map((topic, idx) => {
      let normText;
      try {
        normText = normalizeTopic(topic);
      } catch (e) {
        normText = "errore: " + e.message;
      }
      return `
        <div class="topic-row">
          <div>
            <div class="mono">${escapeHtml(topic)}</div>
            <div class="muted" style="font-size:12px;">Normalizzato: ${escapeHtml(normText)}</div>
          </div>
          <div>
            <button class="danger" data-remove-topic="${idx}">Remove</button>
          </div>
        </div>`;
    })
    .join("");

  host.querySelectorAll("[data-remove-topic]").forEach(btn => {
    btn.addEventListener("click", () => {
      removeTopic(Number(btn.getAttribute("data-remove-topic")));
    });
  });
}

function renderPresetPacks() {
  const container = document.getElementById("preset-packs-container");
  if (!container) return;
  container.innerHTML = "";

  PRESET_PACKS.forEach(pack => {
    const div = document.createElement("div");
    const isExpanded = state.expandedPacks.has(pack.id);
    div.className = `preset-pack ${pack.color}${isExpanded ? " expanded" : ""}`;
    div.id = `pack-${pack.id}`;

    const isSelected = state.selectedPacks.has(pack.id);
    const isTranscript = pack.id === "transcript";

    div.innerHTML = `
      <div class="preset-pack-header">
        <span>${escapeHtml(pack.label)}</span>
        <div style="display:flex;align-items:center;gap:8px;">
          ${
            !isTranscript
              ? `<input type="checkbox" class="preset-pack-checkbox" data-pack-id="${escapeHtml(pack.id)}" ${isSelected ? "checked" : ""} style="width:15px;height:15px;cursor:pointer;" />`
              : `<span style="font-size:0.75rem;color:#f6e05e;">auto</span>`
          }
          <span style="color:#94a3b8;font-size:0.78rem;">${escapeHtml(pack.note || "")}</span>
        </div>
      </div>
      <div class="preset-pack-body">
        ${
          pack.topics.length
            ? pack.topics.map(t => `<div class="preset-topic-item">${escapeHtml(t)}</div>`).join("")
            : `<div class="preset-topic-item" style="color:#94a3b8;">${escapeHtml(pack.note || "")}</div>`
        }
      </div>
    `;
    container.appendChild(div);

    const header = div.querySelector(".preset-pack-header");
    if (header) {
      header.addEventListener("click", () => togglePackExpand(pack.id));
    }
    const checkbox = div.querySelector(".preset-pack-checkbox");
    if (checkbox) {
      checkbox.addEventListener("click", event => {
        event.stopPropagation();
        togglePackSelect(pack.id, checkbox.checked);
      });
    }
  });

  updateSubscribePresetBtn();
}

function renderActiveConversations() {
  const host = document.getElementById("active-conversations");
  if (!host) return;

  const entries = Object.values(state.activeConversations);
  if (!entries.length) {
    host.innerHTML = '<div class="muted">Nessuna conversazione rilevata. Avvia la demo o usa "Simula Demo".</div>';
    return;
  }

  entries.sort((a, b) => {
    if (a.isEnded && !b.isEnded) return 1;
    if (!a.isEnded && b.isEnded) return -1;
    return new Date(b.lastUpdate) - new Date(a.lastUpdate);
  });

  host.innerHTML = entries
    .map(conv => {
      const selected = state.selectedConversationId === conv.id;
      const last = new Date(conv.lastUpdate).toLocaleTimeString("it-IT");
      const start = conv.startTime ? new Date(conv.startTime).toLocaleTimeString("it-IT") : "nd";
      const statusLabel = conv.isEnded ? "ended" : "in progress";

      return `
        <div class="conv-row ${selected ? "selected" : ""}" data-conv-id="${escapeHtml(conv.id)}">
          <div class="conv-main">
            <span class="conv-id">${escapeHtml(conv.id)}</span>
            <span class="conv-badge ${conv.isEnded ? "ended" : "active"}">${statusLabel}</span>
          </div>
          <div class="conv-tags">
            <span class="conv-badge">${escapeHtml(conv.channelType || "unknown")}</span>
            ${conv.direction ? `<span class="conv-badge">${escapeHtml(conv.direction)}</span>` : ""}
            <span class="conv-badge">start: ${escapeHtml(start)}</span>
            <span class="conv-badge">last: ${escapeHtml(last)}</span>
          </div>
        </div>
      `;
    })
    .join("");

  host.querySelectorAll("[data-conv-id]").forEach(el => {
    el.addEventListener("click", () => {
      selectConversation(el.getAttribute("data-conv-id"));
    });
  });
}

function renderTranscript() {
  const host = document.getElementById("transcript");
  if (!host) return;

  const activeConvId = state.selectedConversationId || state.transcriptSubscribedConvId;
  const messages = activeConvId ? (state.transcriptByConv[activeConvId] || []) : [];

  if (!messages.length) {
    host.innerHTML = '<div class="muted">Nessun messaggio transcript ancora ricevuto per la conversazione selezionata.</div>';
  } else {
    const groups = [];
    let current = null;

    messages.forEach(msg => {
      const timeStr = new Date(msg.timestamp).toLocaleTimeString("it-IT");
      const roleRaw = (msg.role || "system").toLowerCase();
      const role =
        roleRaw.includes("agent") ? "agent" :
        roleRaw.includes("customer") || roleRaw.includes("caller") ? "customer" :
        "system";

      if (!current || current.role !== role) {
        current = { role, firstTime: timeStr, messages: [] };
        groups.push(current);
      }
      current.messages.push({ time: timeStr, text: msg.text });
    });

    host.innerHTML = groups
      .map(group => {
        const cls =
          group.role === "agent" ? "trans-role-agent" :
          group.role === "customer" ? "trans-role-customer" :
          "trans-role-system";

        const header = `${escapeHtml(group.firstTime)} · ${escapeHtml(group.role)}`;
        const lines = group.messages
          .map(m => `<p class="trans-text">${escapeHtml(m.text)}</p>`)
          .join("");

        return `
          <div class="${cls}">
            <div class="trans-row">
              <div class="trans-bubble">
                <div class="trans-meta">${header}</div>
                ${lines}
              </div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  const badge = document.getElementById("transcriptBadge");
  if (badge) {
    const cid = state.transcriptSubscribedConvId || state.selectedConversationId;
    badge.className = "badge " + (cid ? "ok" : "warn");
    badge.textContent = cid
      ? "Transcript attivo: " + cid
      : "Nessuna conversazione selezionata";
  }

  host.scrollTop = host.scrollHeight;
}

function renderSummaryPanel() {
  const host = document.getElementById("summaries");
  if (!host) return;

  const entries = Object.values(state.conversationSummaries);
  if (!entries.length) {
    host.innerHTML = '<div class="muted">Nessun AI summary ricevuto.</div>';
    return;
  }

  entries.sort((a, b) => new Date(b.createdDate) - new Date(a.createdDate));

  host.innerHTML = entries
    .map(s => {
      const created = s.createdDate
        ? new Date(s.createdDate).toLocaleTimeString("it-IT")
        : "nd";

      const wrapUps = s.wrapUps
        .map(w => {
          const score = w.score?.toFixed ? w.score.toFixed(2) : w.score;
          return `<div class="summary-wrapup-item">• ${escapeHtml(w.name)} <span class="muted">(${escapeHtml(score ?? "")})</span></div>`;
        })
        .join("");

      const followups = s.followups
        .map(f => `<div class="summary-followup-item">• ${escapeHtml(f.text)}</div>`)
        .join("");

      const entities = s.entities
        .map(e => `<span class="summary-tag"><span class="summary-tag-key">${escapeHtml(e.label)}:</span> ${escapeHtml(e.value)}</span>`)
        .join("");

      return `
        <div class="summary-card">
          <div class="summary-tags">
            <span class="summary-tag"><span class="summary-tag-key">Conv:</span> ${escapeHtml(s.conversationId)}</span>
            <span class="summary-tag"><span class="summary-tag-key">Media:</span> ${escapeHtml(s.mediaType)}</span>
            <span class="summary-tag"><span class="summary-tag-key">Lang:</span> ${escapeHtml(s.language)}</span>
            <span class="summary-tag"><span class="summary-tag-key">Ora:</span> ${escapeHtml(created)}</span>
          </div>

          ${s.summaryText ? `
            <div class="summary-section-title">Summary</div>
            <div class="summary-main">${escapeHtml(s.summaryText)}</div>
          ` : ""}

          ${s.reasonText || s.resolutionText ? `
            <div class="summary-section-title">Reason / Resolution</div>
            <div class="summary-main">
              ${s.reasonText ? `<strong>Reason:</strong> ${escapeHtml(s.reasonText)}<br/>` : ""}
              ${s.resolutionText ? `<strong>Resolution:</strong> ${escapeHtml(s.resolutionText)}` : ""}
            </div>
          ` : ""}

          ${followups ? `
            <div class="summary-section-title">Follow-up</div>
            <div class="summary-followup-list">${followups}</div>
          ` : ""}

          ${wrapUps ? `
            <div class="summary-section-title">Wrap-up codes</div>
            <div class="summary-wrapup-list">${wrapUps}</div>
          ` : ""}

          ${entities ? `
            <div class="summary-section-title">Entities</div>
            <div class="summary-tags">${entities}</div>
          ` : ""}
        </div>
      `;
    })
    .join("");
}

function renderNormalizedEvents() {
  const host = document.getElementById("normalized-events");
  if (!host) return;
  if (!state.normalizedEvents.length) {
    host.innerHTML = '<div class="muted">Nessun evento ancora ricevuto.</div>';
    return;
  }

  const categoryMap = {
    presence: "evt-presence",
    routing: "evt-routing",
    conversation: "evt-conversation",
    transcript: "evt-transcript",
    summary: "evt-summary",
    queue: "evt-queue",
    heartbeat: "evt-heartbeat"
  };

  host.innerHTML = state.normalizedEvents
    .map(ev => {
      const categoryClass = categoryMap[ev.category] || "evt-other";
      const timeStr = new Date(ev.timestamp).toLocaleTimeString("it-IT");
      return `
        <div class="evt-row ${categoryClass}">
          <div class="evt-main">
            <span class="mono">${escapeHtml(ev.topicName)}</span>
            ${ev.conversationId ? `<span class="evt-badge">conv: ${escapeHtml(ev.conversationId)}</span>` : ""}
            ${ev.userId ? `<span class="evt-badge">user: ${escapeHtml(ev.userId)}</span>` : ""}
          </div>
          <div class="evt-meta">
            <span>${escapeHtml(timeStr)}</span>
            <span>${escapeHtml(ev.category)}</span>
          </div>
        </div>`;
    })
    .join("");
}

function renderLiveViews() {
  renderStatusAndGrids();
  renderActiveConversations();
  renderTranscript();
  renderSummaryPanel();
  renderNormalizedEvents();
}

function renderAll() {
  renderLiveViews();
  renderTopicsSection();
  renderPresetPacks();
}

/* =========================================================
 * Settings & Cleanup
 * ========================================================= */
function populateSettingsForm() {
  const r = document.getElementById("cfgRegion");
  const c = document.getElementById("cfgClientId");
  const s = document.getElementById("cfgScope");
  const u = document.getElementById("cfgRedirectUri");
  if (r) r.value = CONFIG.genesysRegion;
  if (c) c.value = CONFIG.genesysClientId;
  if (s) s.value = CONFIG.oauthScope;
  if (u) u.value = CONFIG.genesysRedirectUri;
}

function saveSettings() {
  const region = (document.getElementById("cfgRegion")?.value || "").trim() || DEFAULT_CONFIG.genesysRegion;
  const clientId = (document.getElementById("cfgClientId")?.value || "").trim() || DEFAULT_CONFIG.genesysClientId;
  const scope = (document.getElementById("cfgScope")?.value || "").trim() || DEFAULT_CONFIG.oauthScope;

  try {
    localStorage.setItem(
      SETTINGS_STORAGE_KEY,
      JSON.stringify({ genesysRegion: region, genesysClientId: clientId, oauthScope: scope })
    );
  } catch {
    // ignore
  }

  CONFIG = loadConfig();
  populateSettingsForm();
  renderStatusAndGrids();
  document.getElementById("settingsDrawer")?.classList.add("hidden");
  log("Impostazioni salvate", { region, clientId, scope });
}

function resetSettings() {
  try {
    localStorage.removeItem(SETTINGS_STORAGE_KEY);
  } catch {
    // ignore
  }
  CONFIG = loadConfig();
  populateSettingsForm();
  renderStatusAndGrids();
  log("Impostazioni ripristinate ai valori di default");
}

function clearChannel() {
  state.channel = null;
  renderStatusAndGrids();
  log("Stato channel pulito localmente");
}

function logoutLocal() {
  stopSimulationTimers();
  closeWebSocket();
  clearStoredAuth();
  state.channel = null;
  state.presenceStatus = null;
  state.routingStatus = null;
  state.lastError = null;
  state.topics = [];
  state.lastSubscribeResponse = null;
  state.normalizedEvents = [];
  state.activeConversations = {};
  state.selectedConversationId = null;
  state.transcriptByConv = {};
  state.transcriptSubscribedConvId = null;
  state.conversationSummaries = {};
  clearWebSocketState(true);
  renderAll();
  log("Disconnessione locale completata: stato azzerato");
}

/* =========================================================
 * UI Wiring (Collapsible, Tabs, Buttons)
 * ========================================================= */
function initCollapsiblePanels() {
  document.querySelectorAll('.panel[data-collapsible="true"]').forEach(panel => {
    const btn = panel.querySelector('[data-panel-toggle="true"]');
    if (!btn) return;

    const updateLabel = () => {
      const collapsed = panel.classList.contains("collapsed");
      btn.textContent = collapsed ? "Mostra" : "Nascondi";
    };

    btn.addEventListener("click", () => {
      panel.classList.toggle("collapsed");
      updateLabel();
    });

    if (panel.getAttribute("data-collapsed") === "true") {
      panel.classList.add("collapsed");
    }
    updateLabel();
  });
}

function initInspectorTabs() {
  const buttons = document.querySelectorAll(".inspector-tabs .tab-btn");
  const contents = document.querySelectorAll(".inspector-panel .tab-content");

  buttons.forEach(btn => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      buttons.forEach(b => b.classList.remove("active"));
      contents.forEach(c => c.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(target)?.classList.add("active");
    });
  });
}

function wireEvents() {
  document.getElementById("quickStartBtn")?.addEventListener("click", quickStartDemo);
  document.getElementById("simulateBtn")?.addEventListener("click", simulateDemoFlow);
  document.getElementById("logoutBtn")?.addEventListener("click", logoutLocal);

  document.getElementById("toggleSettingsBtn")?.addEventListener("click", () => {
    populateSettingsForm();
    document.getElementById("settingsDrawer")?.classList.toggle("hidden");
  });
  document.getElementById("closeSettingsBtn")?.addEventListener("click", () => {
    document.getElementById("settingsDrawer")?.classList.add("hidden");
  });
  document.getElementById("saveSettingsBtn")?.addEventListener("click", saveSettings);
  document.getElementById("resetSettingsBtn")?.addEventListener("click", resetSettings);

  document.getElementById("loginBtn")?.addEventListener("click", loginGenesys);
  document.getElementById("loadMeBtn")?.addEventListener("click", loadCurrentUser);
  document.getElementById("createChannelBtn")?.addEventListener("click", createNotificationChannel);
  document.getElementById("clearChannelBtn")?.addEventListener("click", clearChannel);
  document.getElementById("openWsBtn")?.addEventListener("click", openWebSocket);
  document.getElementById("closeWsBtn")?.addEventListener("click", closeWebSocket);
  document.getElementById("clearWsBtn")?.addEventListener("click", () => clearWebSocketState(false));

  document.getElementById("addTopicBtn")?.addEventListener("click", () => {
    addTopic(document.getElementById("topicInput")?.value);
  });
  document.getElementById("topicInput")?.addEventListener("keydown", e => {
    if (e.key === "Enter") addTopic(document.getElementById("topicInput")?.value);
  });
  document.getElementById("subscribeTopicsBtn")?.addEventListener("click", subscribeTopics);
  document.getElementById("loadSampleTopicsBtn")?.addEventListener("click", loadSampleTopics);
  document.getElementById("clearTopicsBtn")?.addEventListener("click", clearTopics);

  document.getElementById("btn-sub-preset")?.addEventListener("click", subscribePresetTopics);
  document.getElementById("btn-clear-preset")?.addEventListener("click", clearPresetSelection);

  document.getElementById("clearLogBtn")?.addEventListener("click", () => {
    const el = document.getElementById("log");
    if (el) el.textContent = "";
  });
  document.getElementById("clearStreamBtn")?.addEventListener("click", () => {
    const el = document.getElementById("stream");
    if (el) el.textContent = "";
  });
  document.getElementById("clearNormBtn")?.addEventListener("click", () => {
    state.normalizedEvents = [];
    renderNormalizedEvents();
    log("Eventi normalizzati puliti");
  });
  document.getElementById("clearConvsBtn")?.addEventListener("click", () => {
    state.activeConversations = {};
    state.selectedConversationId = null;
    renderActiveConversations();
    renderTranscript();
    log("Elenco conversazioni attive pulito");
  });
  document.getElementById("clearTranscriptBtn")?.addEventListener("click", () => {
    const cid = state.selectedConversationId || state.transcriptSubscribedConvId;
    if (cid) delete state.transcriptByConv[cid];
    renderTranscript();
    log("Transcript pulito localmente");
  });
  document.getElementById("clearSummariesBtn")?.addEventListener("click", () => {
    state.conversationSummaries = {};
    renderSummaryPanel();
    log("Summaries puliti");
  });
}

async function init() {
  initCollapsiblePanels();
  initInspectorTabs();
  populateSettingsForm();
  wireEvents();
  renderAll();

  log("Bootstrap pagina completato", {
    redirectUri: CONFIG.genesysRedirectUri,
    storageAvailable: state.storageAvailable
  });

  try {
    await ensureAuth();
    if (state.token) {
      await loadCurrentUser();
      const pendingQuickStart = storage?.getItem(PENDING_QUICKSTART_KEY) === "1";
      if (pendingQuickStart) {
        storage.removeItem(PENDING_QUICKSTART_KEY);
        await quickStartDemo();
      }
    }
  } catch (err) {
    setError("Bootstrap auth fallito", err);
    renderStatusAndGrids();
  }
}

document.addEventListener("DOMContentLoaded", init);
