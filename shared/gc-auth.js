/**
 * Genesys Cloud Demo Suite - Shared OAuth 2.0 PKCE Helper
 * Supporta:
 * - Configurazione Client ID, Region e Scope via URL (?clientId=...&region=...&scope=...)
 * - Persistenza in localStorage/sessionStorage (sopravvive ai redirect OAuth)
 * - Login via Popup (BroadcastChannel + postMessage) e via Redirect nella stessa finestra
 * - Chiamate API autenticate con gestione automatica 401
 */
(function (global) {
  'use strict';

  const GLOBAL_CFG_KEY = 'gc_shared_auth_global_v1';

  const memoryStorage = {};
  function safeGet(storageType, key) {
    try {
      return global[storageType].getItem(key);
    } catch {
      return Object.prototype.hasOwnProperty.call(memoryStorage, key) ? memoryStorage[key] : null;
    }
  }
  function safeSet(storageType, key, val) {
    try {
      global[storageType].setItem(key, val);
    } catch {
      memoryStorage[key] = String(val);
    }
  }
  function safeRemove(storageType, key) {
    try {
      global[storageType].removeItem(key);
    } catch {
      delete memoryStorage[key];
    }
  }

  function randomString(byteLength = 32) {
    const bytes = new Uint8Array(byteLength);
    global.crypto.getRandomValues(bytes);
    return base64UrlEncode(bytes);
  }

  function base64UrlEncode(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function sha256Base64Url(plainText) {
    const data = new TextEncoder().encode(plainText);
    const digest = await global.crypto.subtle.digest('SHA-256', data);
    return base64UrlEncode(new Uint8Array(digest));
  }

  function readUrlOverrides() {
    const sp = new URLSearchParams(global.location.search);
    const clientId = (sp.get('clientId') || sp.get('client_id') || '').trim();
    const region = (sp.get('region') || sp.get('environment') || sp.get('env') || '').trim();
    const scope = (sp.get('scope') || '').trim();
    return { clientId, region, scope };
  }

  function createClient(options = {}) {
    const appKey = options.appKey || 'default';
    const defaultClientId = options.defaultClientId || '';
    const defaultRegion = options.defaultRegion || 'mypurecloud.ie';
    const defaultScope = options.defaultScope || '';
    const redirectUri = options.redirectUri || (global.location.origin + global.location.pathname);

    const cfgKey = `gc_auth_cfg_${appKey}_v1`;
    const pkceKey = `gc_auth_pkce_${appKey}_v1`;
    const channelName = `gc_oauth_channel_${appKey}`;

    function loadSaved() {
      let appSaved = {};
      let globalSaved = {};
      try {
        const raw = safeGet('localStorage', cfgKey);
        if (raw) appSaved = JSON.parse(raw);
      } catch {}
      try {
        const rawG = safeGet('localStorage', GLOBAL_CFG_KEY);
        if (rawG) globalSaved = JSON.parse(rawG);
      } catch {}
      return { appSaved, globalSaved };
    }

    function persistConfig(partial) {
      const { appSaved, globalSaved } = loadSaved();
      const nextApp = {
        clientId: partial.clientId !== undefined ? String(partial.clientId).trim() : (appSaved.clientId || ''),
        region: partial.region !== undefined ? String(partial.region).trim() : (appSaved.region || ''),
        scope: partial.scope !== undefined ? String(partial.scope).trim() : (appSaved.scope || '')
      };
      safeSet('localStorage', cfgKey, JSON.stringify(nextApp));

      // Condividi clientId e region globalmente tra le demo se valorizzati
      const nextGlobal = {
        clientId: nextApp.clientId || globalSaved.clientId || '',
        region: nextApp.region || globalSaved.region || ''
      };
      safeSet('localStorage', GLOBAL_CFG_KEY, JSON.stringify(nextGlobal));
    }

    function getConfig() {
      const url = readUrlOverrides();
      const { appSaved, globalSaved } = loadSaved();

      const clientId = url.clientId || appSaved.clientId || globalSaved.clientId || defaultClientId;
      const region = url.region || appSaved.region || globalSaved.region || defaultRegion;
      const scope = url.scope || appSaved.scope || defaultScope;

      // Se arriva clientId o region via URL, salvalo subito così sopravvive al redirect OAuth
      if (url.clientId || url.region || url.scope) {
        persistConfig({
          clientId,
          region,
          scope
        });
      }

      return {
        clientId,
        region,
        scope,
        redirectUri,
        apiBase: `https://api.${region}`,
        loginBase: `https://login.${region}`
      };
    }

    function setConfig(partial) {
      persistConfig(partial);
      return getConfig();
    }

    function tokenStorageKey(regionOverride, clientIdOverride) {
      const cfg = getConfig();
      const r = regionOverride || cfg.region;
      const cid = clientIdOverride || cfg.clientId || 'default';
      return `gc_shared_token_${r}_${cid}_v1`;
    }

    function hasRequiredScopes(grantedScope, requiredScope) {
      if (!requiredScope) return true;
      if (grantedScope === '*') return true;
      if (!grantedScope) return false;
      const grantedSet = new Set(String(grantedScope).split(/\s+/).filter(Boolean));
      const reqList = String(requiredScope).split(/\s+/).filter(Boolean);
      return reqList.every(s => grantedSet.has(s));
    }

    function getToken() {
      const cfg = getConfig();
      const key = tokenStorageKey(cfg.region, cfg.clientId);
      const raw = safeGet('sessionStorage', key) || safeGet('localStorage', key);
      if (!raw) return null;
      try {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.token && (!parsed.expiresAt || parsed.expiresAt > Date.now() + 60000)) {
          if (hasRequiredScopes(parsed.scope, cfg.scope)) {
            return parsed.token;
          }
          return null;
        }
      } catch {}
      clearToken();
      return null;
    }

    function storeToken(token, expiresInSeconds, grantedScope) {
      const cfg = getConfig();
      const key = tokenStorageKey(cfg.region, cfg.clientId);
      const expiresAt = Date.now() + ((Number(expiresInSeconds) || 3600) * 1000);
      const scopeVal = grantedScope !== undefined ? grantedScope : (cfg.scope || '*');
      const payload = JSON.stringify({ token, expiresAt, scope: scopeVal });
      safeSet('sessionStorage', key, payload);
      safeSet('localStorage', key, payload);
    }

    function clearToken() {
      const key = tokenStorageKey();
      safeRemove('sessionStorage', key);
      safeRemove('localStorage', key);
      safeRemove('sessionStorage', `gc_autopopup_tried_${appKey}`);
    }

    function isInsideIframe() {
      try {
        return global.self !== global.top;
      } catch {
        return true;
      }
    }

    function isAuthenticated() {
      return Boolean(getToken());
    }

    async function buildAuthorizeUrl(extraParams = {}) {
      const cfg = getConfig();
      if (!cfg.clientId) {
        throw new Error('Client ID OAuth mancante. Inseriscilo nelle impostazioni o via URL (?clientId=...).');
      }

      const verifier = randomString(32);
      const challenge = await sha256Base64Url(verifier);
      const oauthState = randomString(16);

      safeSet('localStorage', pkceKey, JSON.stringify({
        verifier,
        state: oauthState,
        clientId: cfg.clientId,
        region: cfg.region,
        scope: cfg.scope || '*',
        redirectUri: cfg.redirectUri,
        createdAt: Date.now()
      }));

      const authUrl = new URL(`${cfg.loginBase}/oauth/authorize`);
      authUrl.searchParams.set('response_type', 'code');
      authUrl.searchParams.set('client_id', cfg.clientId);
      authUrl.searchParams.set('redirect_uri', cfg.redirectUri);
      authUrl.searchParams.set('code_challenge', challenge);
      authUrl.searchParams.set('code_challenge_method', 'S256');
      authUrl.searchParams.set('state', oauthState);
      if (cfg.scope) {
        authUrl.searchParams.set('scope', cfg.scope);
      }
      Object.entries(extraParams).forEach(([k, v]) => {
        if (v !== undefined && v !== null) authUrl.searchParams.set(k, v);
      });

      return authUrl.toString();
    }

    async function exchangeCode(code, returnedState) {
      const rawPkce = safeGet('localStorage', pkceKey);
      safeRemove('localStorage', pkceKey);
      if (!rawPkce) {
        throw new Error('Stato PKCE mancante o scaduto. Riprova il login.');
      }

      const pkce = JSON.parse(rawPkce);
      if (pkce.state && returnedState && pkce.state !== returnedState) {
        throw new Error('OAuth state mismatch.');
      }

      const body = new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: pkce.clientId,
        code,
        redirect_uri: pkce.redirectUri,
        code_verifier: pkce.verifier
      });

      const res = await fetch(`https://login.${pkce.region}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString()
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.access_token) {
        throw new Error(data.error_description || data.error || `Token exchange fallito (${res.status})`);
      }

      setConfig({ clientId: pkce.clientId, region: pkce.region });
      storeToken(data.access_token, data.expires_in, pkce.scope || '*');
      return data.access_token;
    }

    function notifyOpener(payload) {
      try {
        const ch = new BroadcastChannel(channelName);
        ch.postMessage(payload);
        ch.close();
      } catch {}
      try {
        if (global.opener && !global.opener.closed) {
          global.opener.postMessage(payload, global.location.origin);
        }
      } catch {}
    }

    async function handleCallback() {
      const sp = new URLSearchParams(global.location.search);
      const code = sp.get('code');
      const error = sp.get('error');
      const errorDesc = sp.get('error_description');
      const returnedState = sp.get('state');
      const isPopupEntry = sp.get('gc_oauth_popup') === '1';

      // Caso 1: siamo nella popup appena aperta e dobbiamo fare redirect verso Genesys
      if (isPopupEntry && !code && !error) {
        try {
          const url = await buildAuthorizeUrl();
          global.location.replace(url);
        } catch (err) {
          notifyOpener({ type: 'gc_oauth_result', appKey, error: err.message });
          setTimeout(() => global.close(), 300);
        }
        return { handled: true, isPopup: true };
      }

      // Caso 2: siamo nel callback con ?code= o ?error=
      if (code || error) {
        const isPopup = Boolean(global.opener && !global.opener.closed) || global.name === `gc_oauth_popup_${appKey}`;
        if (error) {
          const msg = errorDesc || error;
          if (isPopup) {
            notifyOpener({ type: 'gc_oauth_result', appKey, error: msg });
            setTimeout(() => global.close(), 300);
            return { handled: true, isPopup: true, error: msg };
          }
          cleanUrlParams();
          return { handled: true, isPopup: false, error: msg };
        }

        try {
          const token = await exchangeCode(code, returnedState);
          if (isPopup) {
            notifyOpener({ type: 'gc_oauth_result', appKey, token });
            setTimeout(() => global.close(), 200);
            return { handled: true, isPopup: true, token };
          }
          cleanUrlParams();
          return { handled: true, isPopup: false, token };
        } catch (err) {
          if (isPopup) {
            notifyOpener({ type: 'gc_oauth_result', appKey, error: err.message });
            setTimeout(() => global.close(), 400);
            return { handled: true, isPopup: true, error: err.message };
          }
          cleanUrlParams();
          return { handled: true, isPopup: false, error: err.message };
        }
      }

      return { handled: false, isPopup: false };
    }

    function cleanUrlParams() {
      try {
        const url = new URL(global.location.href);
        ['code', 'state', 'error', 'error_description', 'gc_oauth_popup'].forEach(p => url.searchParams.delete(p));
        global.history.replaceState({}, document.title, url.pathname + url.search + url.hash);
      } catch {}
    }

    async function loginWithRedirect() {
      const url = await buildAuthorizeUrl();
      global.location.assign(url);
    }

    function loginWithPopup() {
      const cfg = getConfig();
      if (!cfg.clientId) {
        return Promise.reject(new Error('Client ID OAuth mancante. Inseriscilo o passalo via URL (?clientId=...).'));
      }

      return new Promise((resolve, reject) => {
        const popupUrl = new URL(cfg.redirectUri);
        popupUrl.searchParams.set('gc_oauth_popup', '1');

        const w = 520;
        const h = 660;
        const left = Math.max(0, Math.round((global.screen.width - w) / 2));
        const top = Math.max(0, Math.round((global.screen.height - h) / 2));

        const popup = global.open(
          popupUrl.toString(),
          `gc_oauth_popup_${appKey}`,
          `width=${w},height=${h},left=${left},top=${top},resizable=yes,scrollbars=yes`
        );

        if (!popup) {
          reject(new Error('Popup OAuth bloccato dal browser. Consenti i popup per questo sito.'));
          return;
        }

        let settled = false;
        let ch = null;

        function cleanup() {
          global.removeEventListener('message', onMessage);
          if (ch) {
            try { ch.close(); } catch {}
          }
          clearInterval(closedTimer);
        }

        function finishSuccess(token) {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(token);
        }

        function finishError(msg) {
          if (settled) return;
          settled = true;
          cleanup();
          reject(new Error(msg || 'Autenticazione OAuth non riuscita.'));
        }

        function onPayload(payload) {
          if (!payload || payload.type !== 'gc_oauth_result' || payload.appKey !== appKey) return;
          if (payload.error) {
            finishError(payload.error);
          } else if (payload.token) {
            finishSuccess(payload.token);
          }
        }

        function onMessage(event) {
          if (event.origin !== global.location.origin) return;
          onPayload(event.data);
        }

        global.addEventListener('message', onMessage);
        try {
          ch = new BroadcastChannel(channelName);
          ch.onmessage = (e) => onPayload(e.data);
        } catch {}

        const closedTimer = setInterval(() => {
          if (popup.closed && !settled) {
            // Controlla se il token è stato salvato in storage un attimo prima della chiusura
            const t = getToken();
            if (t) {
              finishSuccess(t);
            } else {
              finishError('Finestra di login chiusa prima del completamento.');
            }
          }
        }, 400);
      });
    }

    async function apiFetch(path, fetchOptions = {}) {
      const token = getToken();
      if (!token) {
        throw new Error('Non autenticato su Genesys Cloud.');
      }
      const cfg = getConfig();
      const url = path.startsWith('http') ? path : `${cfg.apiBase}${path.startsWith('/') ? '' : '/'}${path}`;
      const headers = Object.assign({
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/json'
      }, fetchOptions.headers || {});

      const res = await fetch(url, Object.assign({}, fetchOptions, { headers }));
      if (res.status === 401) {
        clearToken();
        throw new Error('Sessione scaduta (401). Effettua nuovamente il login.');
      }
      return res;
    }

    async function autoLoginIfIframe() {
      if (!isInsideIframe()) {
        return { attempted: false, token: getToken() };
      }
      const existing = getToken();
      if (existing) {
        return { attempted: false, token: existing };
      }
      const cfg = getConfig();
      if (!cfg.clientId) {
        return { attempted: false, token: null };
      }
      const guardKey = `gc_autopopup_tried_${appKey}`;
      if (safeGet('sessionStorage', guardKey) === '1') {
        return { attempted: false, token: null };
      }
      safeSet('sessionStorage', guardKey, '1');
      try {
        const token = await loginWithPopup();
        return { attempted: true, token };
      } catch (err) {
        return { attempted: true, token: null, error: err.message };
      }
    }

    return {
      getConfig,
      setConfig,
      getToken,
      storeToken,
      clearToken,
      isInsideIframe,
      isAuthenticated,
      handleCallback,
      loginWithPopup,
      loginWithRedirect,
      autoLoginIfIframe,
      apiFetch
    };
  }

  global.GCAuth = {
    createClient,
    readUrlOverrides
  };
})(window);
