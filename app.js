/* Wealth – private family wealth tracker.
   All data is encrypted in the browser (AES-256-GCM, key from password via PBKDF2-SHA256)
   and stored as one file in Dropbox (or, for testing, in this browser only). */
(function () {
  'use strict';

  // ---------- constants ----------
  const APP_ID = 'wealth-vault';
  const KDF_ITER = 600000;
  const BASE = 'EUR';
  const GROUPS = ['Bank accounts', 'Share plans', 'Pensions', 'Life insurance', 'Property', 'Family', 'Other'];
  const COLORS = ['#2a6fdb', '#e8833a', '#2f9e6e', '#9b59b6', '#d64550', '#14a3b8', '#b8860b', '#7f8c8d'];
  const LS_SETTINGS = 'wv_settings';
  const LS_LOCAL_VAULT = 'wv_local_vault';
  const LS_DBX = 'wv_dbx_tokens';
  const SS_PKCE = 'wv_pkce';

  // ---------- small helpers ----------
  const app = document.getElementById('app');
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const today = () => new Date().toISOString().slice(0, 10);
  const uid = () => crypto.getRandomValues(new Uint32Array(2)).join('-');
  const b64 = u8 => btoa(String.fromCharCode(...new Uint8Array(u8)));
  const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const b64url = u8 => b64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const clone = o => JSON.parse(JSON.stringify(o));

  function loadSettings() {
    try { return Object.assign({ backend: null, appKey: 'pb0ptc8o094v0oh', path: '/Wealth/wealth.vault', lockMinutes: 5 }, JSON.parse(localStorage.getItem(LS_SETTINGS) || '{}')); }
    catch (e) { return { backend: null, appKey: 'pb0ptc8o094v0oh', path: '/Wealth/wealth.vault', lockMinutes: 5 }; }
  }
  function saveSettings() { localStorage.setItem(LS_SETTINGS, JSON.stringify(settings)); }

  let settings = loadSettings();
  const state = {
    screen: 'boot', tab: 'overview', data: null, key: null, salt: null, iter: KDF_ITER, rev: null,
    modal: null, search: '', groupFilter: 'All', histView: 'total', saveStatus: 'saved', error: '',
    busy: false, lastActivity: Date.now(), importRows: null, showNumbers: {}
  };

  function toast(msg, ms) {
    const t = document.getElementById('toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toast._t); toast._t = setTimeout(() => { t.hidden = true; }, ms || 2500);
  }

  // ---------- formatting ----------
  function fmt(v, cur, compact) {
    if (v == null || isNaN(v)) return '–';
    try {
      return new Intl.NumberFormat(undefined, { style: 'currency', currency: cur || BASE, maximumFractionDigits: compact ? 0 : 2, minimumFractionDigits: compact ? 0 : 2 }).format(v);
    } catch (e) { return (cur || '') + ' ' + Number(v).toFixed(2); }
  }
  function fmtShort(v) {
    const a = Math.abs(v);
    if (a >= 1e6) return (v / 1e6).toFixed(a >= 1e7 ? 0 : 1) + 'M';
    if (a >= 1e3) return (v / 1e3).toFixed(a >= 1e4 ? 0 : 1) + 'k';
    return String(Math.round(v));
  }
  function fmtDate(d) {
    if (!d) return '';
    try { return new Date(d + 'T12:00:00').toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }); } catch (e) { return d; }
  }
  function mask(num) {
    const s = String(num || '');
    if (s.length <= 4) return s ? '••••' : '';
    return '•••• ' + s.slice(-4);
  }

  // ---------- crypto ----------
  async function deriveKey(password, salt, iter) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encryptData(data, key, salt, iter) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = new TextEncoder().encode(JSON.stringify(data));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);
    return JSON.stringify({ app: APP_ID, v: 1, kdf: { name: 'PBKDF2', hash: 'SHA-256', iter, salt: b64(salt) }, iv: b64(iv), data: b64(ct) });
  }
  function parseVault(text) {
    const o = JSON.parse(text);
    if (o.app !== APP_ID) throw new Error('This is not a Wealth data file.');
    return o;
  }
  async function decryptVault(vault, key) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.data));
    return JSON.parse(new TextDecoder().decode(pt));
  }

  // ---------- storage backends ----------
  const local = {
    label: 'This browser only',
    async load() { const t = localStorage.getItem(LS_LOCAL_VAULT); return t ? { text: t, rev: 'local' } : null; },
    async save(text) { localStorage.setItem(LS_LOCAL_VAULT, text); return 'local'; },
    async rev() { return 'local'; }
  };

  const dropbox = {
    label: 'Dropbox',
    redirectUri() { return location.origin + location.pathname; },
    tokens() { try { return JSON.parse(localStorage.getItem(LS_DBX) || 'null'); } catch (e) { return null; } },
    signedIn() { return !!(this.tokens() || {}).refresh; },
    async startLogin(useCode) {
      const verifier = b64url(crypto.getRandomValues(new Uint8Array(48)));
      const challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
      const st = b64url(crypto.getRandomValues(new Uint8Array(16)));
      const p = new URLSearchParams({
        client_id: settings.appKey, response_type: 'code', code_challenge: challenge, code_challenge_method: 'S256',
        token_access_type: 'offline', scope: 'files.content.read files.content.write files.metadata.read'
      });
      if (!useCode) { p.set('redirect_uri', this.redirectUri()); p.set('state', st); }
      sessionStorage.setItem(SS_PKCE, JSON.stringify({ verifier, state: st, useCode: !!useCode }));
      localStorage.setItem(SS_PKCE, JSON.stringify({ verifier, state: st, useCode: !!useCode }));
      const url = 'https://www.dropbox.com/oauth2/authorize?' + p.toString();
      if (useCode) window.open(url, '_blank', 'noopener'); else location.href = url;
    },
    async finishLogin(code, returnedState) {
      const saved = JSON.parse(sessionStorage.getItem(SS_PKCE) || localStorage.getItem(SS_PKCE) || 'null');
      if (!saved) throw new Error('Sign-in expired. Please try again.');
      if (!saved.useCode && saved.state !== returnedState) throw new Error('Sign-in check failed. Please try again.');
      const body = new URLSearchParams({ grant_type: 'authorization_code', code: code.trim(), client_id: settings.appKey, code_verifier: saved.verifier });
      if (!saved.useCode) body.set('redirect_uri', this.redirectUri());
      const r = await fetch('https://api.dropboxapi.com/oauth2/token', { method: 'POST', body });
      const j = await r.json();
      if (!r.ok) throw new Error('Dropbox sign-in failed: ' + (j.error_description || j.error || r.status));
      localStorage.setItem(LS_DBX, JSON.stringify({ refresh: j.refresh_token, access: j.access_token, exp: Date.now() + (j.expires_in - 60) * 1000 }));
      sessionStorage.removeItem(SS_PKCE); localStorage.removeItem(SS_PKCE);
    },
    signOut() { localStorage.removeItem(LS_DBX); },
    async token() {
      const t = this.tokens();
      if (!t || !t.refresh) throw new Error('Not signed in to Dropbox.');
      if (t.access && t.exp > Date.now()) return t.access;
      const r = await fetch('https://api.dropboxapi.com/oauth2/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: t.refresh, client_id: settings.appKey }) });
      const j = await r.json();
      if (!r.ok) { if (r.status === 400 || r.status === 401) this.signOut(); throw new Error('Dropbox sign-in expired. Please sign in again.'); }
      t.access = j.access_token; t.exp = Date.now() + (j.expires_in - 60) * 1000;
      localStorage.setItem(LS_DBX, JSON.stringify(t));
      return t.access;
    },
    arg(o) { return JSON.stringify(o).replace(/[\u007f-￿]/g, c => '\\u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4)); },
    async load() {
      const r = await fetch('https://content.dropboxapi.com/2/files/download', { method: 'POST', headers: { Authorization: 'Bearer ' + await this.token(), 'Dropbox-API-Arg': this.arg({ path: settings.path }) } });
      if (r.status === 409) {
        const j = await r.json().catch(() => ({}));
        if (JSON.stringify(j).includes('not_found')) return null;
        throw new Error('Dropbox error: ' + (j.error_summary || 409));
      }
      if (!r.ok) throw new Error('Dropbox download failed (' + r.status + ')');
      const meta = JSON.parse(r.headers.get('Dropbox-API-Result') || '{}');
      return { text: await r.text(), rev: meta.rev };
    },
    async save(text, rev) {
      const mode = rev ? { '.tag': 'update', update: rev } : { '.tag': 'add' };
      const r = await fetch('https://content.dropboxapi.com/2/files/upload', {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + await this.token(), 'Content-Type': 'application/octet-stream', 'Dropbox-API-Arg': this.arg({ path: settings.path, mode, autorename: false, mute: true }) },
        body: new TextEncoder().encode(text)
      });
      if (r.status === 409) { const e = new Error('conflict'); e.conflict = true; throw e; }
      if (!r.ok) throw new Error('Dropbox upload failed (' + r.status + ')');
      return (await r.json()).rev;
    },
    async rev() {
      const r = await fetch('https://api.dropboxapi.com/2/files/get_metadata', { method: 'POST', headers: { Authorization: 'Bearer ' + await this.token(), 'Content-Type': 'application/json' }, body: JSON.stringify({ path: settings.path }) });
      if (!r.ok) return null;
      return (await r.json()).rev;
    }
  };
  const backend = () => (settings.backend === 'dropbox' ? dropbox : local);

  // ---------- data model ----------
  function emptyData() { return { version: 1, base: BASE, accounts: [], rates: null, rateOverrides: {}, created: today() }; }
  function latest(acc) {
    if (!acc.history || !acc.history.length) return null;
    return acc.history.reduce((a, b) => (b.d >= a.d ? b : a));
  }
  function rateFor(cur) {
    if (!cur || cur === BASE) return 1;
    const o = state.data.rateOverrides && state.data.rateOverrides[cur];
    if (o) return Number(o);
    const r = state.data.rates && state.data.rates.values && state.data.rates.values[cur];
    return r ? Number(r) : null;
  }
  function toBase(v, cur) {
    if (v == null) return null;
    const r = rateFor(cur);
    return r ? v / r : null;
  }
  function activeAccounts() { return state.data.accounts.filter(a => !a.archived); }
  function balanceAt(acc, dateStr) {
    let best = null;
    for (const h of acc.history || []) if (h.d <= dateStr && (!best || h.d >= best.d)) best = h;
    return best ? best.v : null;
  }

  // ---------- saving ----------
  let saveTimer = null, saving = null;
  function changed() {
    state.saveStatus = 'pending';
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveNow, 400);
    renderStatus();
  }
  async function saveNow() {
    clearTimeout(saveTimer); saveTimer = null;
    if (!state.key) return;
    if (saving) { await saving; if (state.saveStatus !== 'pending') return; }
    state.saveStatus = 'saving'; renderStatus();
    saving = (async () => {
      try {
        state.data.updated = new Date().toISOString();
        const text = await encryptData(state.data, state.key, state.salt, state.iter);
        state.rev = await backend().save(text, state.rev);
        state.saveStatus = 'saved';
      } catch (e) {
        if (e.conflict) {
          state.saveStatus = 'saved';
          await reloadRemote('The data was changed on another device. The latest version is now loaded. Please check your last change and redo it if needed.');
        } else {
          state.saveStatus = 'error'; state.error = e.message;
        }
      } finally { saving = null; renderStatus(); }
    })();
    return saving;
  }
  async function reloadRemote(msg) {
    const f = await backend().load();
    if (!f) return;
    const v = parseVault(f.text);
    state.data = await decryptVault(v, state.key);
    state.rev = f.rev;
    state.modal = msg ? { type: 'info', title: 'Updated', text: msg } : state.modal;
    render();
  }

  // ---------- exchange rates ----------
  async function refreshRates(silent) {
    try {
      let values = null, source = '', date = today();
      try {
        const r = await fetch('https://open.er-api.com/v6/latest/' + BASE);
        const j = await r.json();
        if (j.result === 'success') { values = j.rates; source = 'open.er-api.com'; if (j.time_last_update_unix) date = new Date(j.time_last_update_unix * 1000).toISOString().slice(0, 10); }
      } catch (e) { /* try fallback */ }
      if (!values) {
        const r = await fetch('https://api.frankfurter.app/latest?from=' + BASE);
        const j = await r.json();
        values = j.rates; source = 'ECB (frankfurter.app)'; date = j.date || date;
      }
      if (!values) throw new Error('no rates');
      state.data.rates = { date, fetched: today(), source, values };
      changed();
      if (!silent) toast('Exchange rates updated');
      render();
    } catch (e) {
      if (!silent) toast('Could not update exchange rates. You can enter them manually in Settings.', 4000);
    }
  }

  // ---------- lock / unlock ----------
  async function unlock(password) {
    const f = await backend().load();
    if (!f) throw new Error('No data file found.');
    const v = parseVault(f.text);
    const salt = unb64(v.kdf.salt);
    const key = await deriveKey(password, salt, v.kdf.iter);
    let data;
    try { data = await decryptVault(v, key); } catch (e) { throw new Error('Wrong password.'); }
    Object.assign(state, { key, salt, iter: v.kdf.iter, data, rev: f.rev, screen: 'main', tab: 'overview', saveStatus: 'saved' });
    state.data.rateOverrides = state.data.rateOverrides || {};
    if (!state.data.rates || state.data.rates.fetched !== today()) refreshRates(true);
  }
  async function createVault(password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(password, salt, KDF_ITER);
    Object.assign(state, { key, salt, iter: KDF_ITER, data: emptyData(), rev: null, screen: 'main', tab: 'overview' });
    await saveNow();
    if (state.saveStatus === 'error') throw new Error(state.error);
    refreshRates(true);
  }
  async function lock() {
    if (state.saveStatus === 'pending' || saving) { try { await saveNow(); } catch (e) { /* ignore */ } }
    Object.assign(state, { key: null, salt: null, data: null, rev: null, modal: null, importRows: null, showNumbers: {}, screen: 'unlock' });
    render();
  }

  // activity tracking + auto-lock
  ['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach(ev => window.addEventListener(ev, () => { state.lastActivity = Date.now(); }, { passive: true }));
  setInterval(() => {
    if (state.key && Date.now() - state.lastActivity > (settings.lockMinutes || 5) * 60000) lock();
  }, 10000);
  document.addEventListener('visibilitychange', async () => {
    if (document.visibilityState !== 'visible' || !state.key) return;
    if (Date.now() - state.lastActivity > (settings.lockMinutes || 5) * 60000) { lock(); return; }
    if (state.saveStatus === 'saved' && !saving && settings.backend === 'dropbox') {
      try { const r = await dropbox.rev(); if (r && r !== state.rev) await reloadRemote(); } catch (e) { /* offline */ }
    }
  });

  // ---------- spreadsheet import ----------
  const COUNTRY_CUR = { PT: 'EUR', CH: 'CHF', QA: 'QAR', QATAR: 'QAR', UK: 'GBP', GB: 'GBP', IM: 'GBP', DE: 'EUR', FR: 'EUR', ES: 'EUR', US: 'USD' };
  function normCountry(c) {
    if (!c) return '';
    const s = String(c).trim();
    if (/isle of man/i.test(s)) return 'Isle of Man';
    if (/^qatar$/i.test(s)) return 'QA';
    return s.length <= 3 ? s.toUpperCase() : s;
  }
  function normHolder(h) {
    if (!h) return '';
    return String(h).replace(/\s*\+\s*/g, ' & ').replace(/\s+/g, ' ').trim();
  }
  function guessCurrency(country, text) {
    const t = (text || '').toUpperCase();
    if (/\bGBP\b/.test(t)) return 'GBP';
    if (/\bUSD\b/.test(t)) return 'USD';
    if (/\bEURO?\b/.test(t)) return 'EUR';
    if (/\bCHF\b/.test(t)) return 'CHF';
    if (country === 'Isle of Man') return 'GBP';
    return COUNTRY_CUR[String(country).toUpperCase()] || 'EUR';
  }
  function mapGroup(s) {
    const t = String(s || '').toLowerCase();
    if (/share/.test(t)) return 'Share plans';
    if (/pension/.test(t)) return 'Pensions';
    if (/life|insur/.test(t)) return 'Life insurance';
    if (/propert|real estate|house/.test(t)) return 'Property';
    if (/bank|account/.test(t)) return 'Bank accounts';
    return null;
  }
  function guessGroupFromType(type) {
    if (/mortgage|hypo/i.test(type || '')) return 'Bank accounts';
    return null;
  }
  // Turns the family spreadsheet layout (provider on first row, continuation rows below,
  // section titles like "Pension Funds") into account records.
  function parseSheet(rows) {
    const out = [];
    let group = 'Bank accounts', ctx = null;
    const cell = (r, i) => (r[i] == null ? '' : String(r[i]).trim());
    rows.forEach((r, i) => {
      if (i === 0 && /bank|provider/i.test(cell(r, 0)) && /country/i.test(cell(r, 1))) { group = mapGroup(cell(r, 0)) || group; return; }
      const [a, country, holder, number, type] = [0, 1, 2, 3, 4].map(k => cell(r, k));
      if (!a && !country && !holder && !number && !type) { ctx = null; return; }
      if (a && !country && !holder && !number && !type) { const g = mapGroup(a); if (g) { group = g; ctx = null; return; } }
      let note = '';
      if (a && a.startsWith('(') && ctx) note = a.replace(/^\(|\)$/g, '');
      else if (a) ctx = { provider: a, country: normCountry(country), holder: normHolder(holder) };
      if (!ctx) ctx = { provider: '(unknown)', country: '', holder: '' };
      if (country && !a) ctx.country = normCountry(country);
      const h = holder ? normHolder(holder) : ctx.holder;
      let url = '', t = type;
      if (/^https?:\/\//i.test(type)) { url = type; t = ''; }
      out.push({
        id: uid(), group: guessGroupFromType(t) || group, provider: ctx.provider, type: t, holder: h, country: ctx.country,
        currency: guessCurrency(ctx.country, t), number, url, username: '', notes: note, archived: false, history: []
      });
    });
    return out;
  }

  // Reads the "Assets Register" workbook layout (a sheet with a header row containing
  // Category / Institution / Ccy / Balance ...). Returns null when the file has a different layout.
  const CATEGORY_GROUP = { banking: 'Bank accounts', 'share plans': 'Share plans', pensions: 'Pensions', 'life insurance': 'Life insurance', property: 'Property', family: 'Family' };
  function parseRegister(wb) {
    for (const name of wb.names) {
      const { rows, links } = wb.sheets[name];
      const hi = rows.findIndex(r => r.some(c => /^category$/i.test(String(c || '').trim())) && r.some(c => /^institution/i.test(String(c || '').trim())));
      if (hi < 0) continue;
      const head = rows[hi].map(c => String(c || '').trim().toLowerCase());
      const col = re => head.findIndex(h => re.test(h));
      const C = {
        cat: col(/^category$/), inst: col(/^institution/), country: col(/^country$/), holder: col(/^holder|^owner/),
        ref: col(/account|policy|reference/), type: col(/^type/), asset: col(/^asset type/), qty: col(/^qty|quantity/),
        ccy: col(/^ccy$|^currency$/), bal: col(/^balance$/), inTotal: col(/^in total/), login: col(/^login/),
        pw: col(/password|pin/), notes: col(/^notes?$/), link: col(/^link$/)
      };
      const get = (r, i) => (i < 0 || r[i] == null ? '' : String(r[i]).trim());
      const out = [];
      let skippedPasswords = false;
      for (let i = hi + 1; i < rows.length; i++) {
        const r = rows[i];
        const inst = get(r, C.inst);
        if (!inst) continue;
        if (get(r, C.pw)) skippedPasswords = true;
        const cat = get(r, C.cat);
        const country = normCountry(get(r, C.country));
        let notes = get(r, C.notes);
        if (/^enter an estimated/i.test(notes)) notes = '';
        let url = C.link >= 0 ? links[XlsxLite.colName(C.link) + (i + 1)] || '' : '';
        if (!url && /^https?:\/\//i.test(get(r, C.link))) url = get(r, C.link);
        const balRaw = get(r, C.bal);
        const bal = balRaw === '' ? null : Number(balRaw);
        out.push({
          id: uid(), group: CATEGORY_GROUP[cat.toLowerCase()] || mapGroup(cat) || 'Other', provider: inst,
          type: get(r, C.type), holder: normHolder(get(r, C.holder)), country,
          currency: (get(r, C.ccy) || guessCurrency(country, get(r, C.type))).toUpperCase().slice(0, 3),
          number: get(r, C.ref), url, username: get(r, C.login), notes, assetType: get(r, C.asset), qty: get(r, C.qty),
          excluded: /^no$/i.test(get(r, C.inTotal)), archived: false,
          _balance: bal != null && !isNaN(bal) ? Math.round(bal * 100) / 100 : null
        });
      }
      // "Bank balances as of" date, if the workbook has one
      let date = today();
      for (const n of wb.names) for (const r of wb.sheets[n].rows) {
        const k = r.findIndex(c => /balances as of/i.test(String(c || '')));
        if (k >= 0) {
          const v = r.slice(k + 1).find(c => c != null && c !== '');
          if (v != null && !isNaN(Number(v))) { date = XlsxLite.serialToDate(v) || date; }
          else if (/^\d{4}-\d{2}-\d{2}/.test(String(v))) date = String(v).slice(0, 10);
          break;
        }
      }
      return { rows: out, date, skippedPasswords };
    }
    return null;
  }

  // ---------- views ----------
  function statusText() {
    return { saved: 'Saved', pending: 'Saving…', saving: 'Saving…', error: 'Not saved' }[state.saveStatus] || '';
  }
  function renderStatus() {
    const el = document.getElementById('save-status');
    if (el) { el.textContent = statusText(); el.className = 'save-status ' + state.saveStatus; el.title = state.saveStatus === 'error' ? state.error + ' (tap to retry)' : ''; }
  }

  function viewSetup() {
    const redirect = dropbox.redirectUri();
    return `
    <div class="center-card">
      <div class="logo">${logoSvg()}</div>
      <h1>Wealth</h1>
      <p class="muted">Your accounts, locked with your password. Where should the locked data file be kept?</p>
      <form data-form="setup-dropbox" class="card">
        <h2>Dropbox (recommended)</h2>
        <label>Dropbox app key<input name="appKey" value="${esc(settings.appKey)}" autocomplete="off" required placeholder="e.g. abcd1234efgh567"></label>
        <label>File location in your Dropbox<input name="path" value="${esc(settings.path)}" required></label>
        <p class="hint">Use the same shared folder as Zélia. If the shared folder appears in a different place in her Dropbox, she enters her own location here.</p>
        <details class="hint"><summary>Redirect address for the Dropbox app settings</summary><code class="copyable">${esc(redirect)}</code></details>
        <button class="primary" type="submit">Continue with Dropbox</button>
      </form>
      <div class="card">
        <h2>This browser only</h2>
        <p class="hint">For trying the app out. The data stays on this device and is not shared.</p>
        <button data-action="setup-local">Try it in this browser</button>
      </div>
    </div>`;
  }

  function viewDropboxLogin() {
    return `
    <div class="center-card">
      <div class="logo">${logoSvg()}</div>
      <h1>Connect Dropbox</h1>
      <p class="muted">Sign in once on this device. Dropbox only stores the locked file and can't read it.</p>
      <button class="primary wide" data-action="dbx-login">Sign in with Dropbox</button>
      <details class="card"><summary>Sign-in doesn't come back here? (e.g. iPhone home screen app)</summary>
        <p class="hint">1. Tap “Get a code”, approve in Dropbox and copy the code it shows. 2. Paste it below.</p>
        <button data-action="dbx-login-code">Get a code</button>
        <form data-form="dbx-code" class="row"><input name="code" placeholder="Paste code" autocomplete="off" required><button type="submit">Connect</button></form>
      </details>
      ${state.error ? `<p class="error">${esc(state.error)}</p>` : ''}
      <button class="link" data-action="reset-setup">Change storage settings</button>
    </div>`;
  }

  function viewUnlock(isNew) {
    return `
    <div class="center-card">
      <div class="logo">${logoSvg()}</div>
      <h1>${isNew ? 'Create your password' : 'Unlock'}</h1>
      <p class="muted">${isNew
        ? 'No data file yet. Choose one password that you and Zélia will both use. <strong>Write it down somewhere safe: if it is lost, the data cannot be recovered.</strong>'
        : 'Enter your shared password.'}</p>
      <form data-form="${isNew ? 'create' : 'unlock'}" class="card">
        <input type="text" name="username" value="Wealth" autocomplete="username" hidden>
        <label>Password<input type="password" name="pw" autocomplete="${isNew ? 'new-password' : 'current-password'}" required ${isNew ? 'minlength="12"' : ''} autofocus></label>
        ${isNew ? '<label>Repeat password<input type="password" name="pw2" autocomplete="new-password" required></label><p class="hint">At least 12 characters. A few random words work well, e.g. “orange-piano-sintra-cloud”.</p>' : ''}
        <button class="primary" type="submit" ${state.busy ? 'disabled' : ''}>${state.busy ? 'Working…' : isNew ? 'Create' : 'Unlock'}</button>
        ${state.error ? `<p class="error">${esc(state.error)}</p>` : ''}
      </form>
      <p class="hint">Stored in: ${esc(backend().label)}${settings.backend === 'dropbox' ? ' · ' + esc(settings.path) : ''}</p>
      <button class="link" data-action="reset-setup">Change storage settings</button>
    </div>`;
  }

  function header() {
    const tabs = [['overview', 'Overview'], ['accounts', 'Accounts'], ['history', 'History'], ['settings', 'Settings']];
    return `
    <header class="top">
      <div class="brand">${logoSvg()}<span>Wealth</span></div>
      <span id="save-status" class="save-status ${state.saveStatus}" data-action="retry-save">${statusText()}</span>
      <button class="icon-btn" data-action="lock" title="Lock">${lockSvg()}<span>Lock</span></button>
    </header>
    <nav class="tabs">${tabs.map(([k, l]) => `<button class="${state.tab === k ? 'active' : ''}" data-action="tab" data-tab="${k}">${l}</button>`).join('')}</nav>`;
  }

  function totals() {
    const res = { total: 0, assets: 0, debts: 0, missingRate: new Set(), noBalance: 0, by: { group: {}, holder: {}, country: {}, currency: {} } };
    res.excluded = 0; res.by.asset = {};
    for (const a of activeAccounts()) {
      if (a.excluded) { res.excluded++; continue; }
      const l = latest(a);
      if (!l) { res.noBalance++; continue; }
      const v = toBase(l.v, a.currency);
      if (v == null) { res.missingRate.add(a.currency); continue; }
      res.total += v; if (v >= 0) res.assets += v; else res.debts += v;
      const add = (k, key) => { key = key || '(none)'; res.by[k][key] = (res.by[k][key] || 0) + v; };
      add('group', a.group); add('holder', a.holder); add('country', a.country); add('currency', a.currency); if (a.assetType) add('asset', a.assetType);
    }
    return res;
  }

  function bars(obj) {
    const entries = Object.entries(obj).sort((a, b) => b[1] - a[1]);
    if (!entries.length) return '<p class="hint">No balances yet.</p>';
    const max = Math.max(...entries.map(e => Math.abs(e[1]))) || 1;
    return `<div class="bars">${entries.map(([k, v], i) => `
      <div class="bar-row"><span class="bar-label">${esc(k)}</span>
        <span class="bar-track"><span class="bar-fill ${v < 0 ? 'neg' : ''}" style="width:${(Math.abs(v) / max * 100).toFixed(1)}%;background:${v < 0 ? '' : COLORS[i % COLORS.length]}"></span></span>
        <span class="bar-val">${fmt(v, BASE, true)}</span></div>`).join('')}</div>`;
  }

  function viewOverview() {
    const t = totals();
    const n = activeAccounts().length;
    if (!n) return `<section class="empty card"><h2>Welcome</h2><p>Start by importing your spreadsheet, or add accounts one by one.</p>
      <div class="row"><button class="primary" data-action="open-import">Import spreadsheet</button><button data-action="add-account">Add an account</button></div></section>`;
    const rates = state.data.rates;
    return `
    <section class="hero card">
      <div class="muted">Total net worth</div>
      <div class="big">${fmt(t.total, BASE, true)}</div>
      ${t.debts < 0 ? `<div class="split"><span>Assets <b>${fmt(t.assets, BASE, true)}</b></span><span>Loans <b class="neg">${fmt(t.debts, BASE, true)}</b></span></div>` : ''}
      <div class="hint">${n} accounts${t.excluded ? ` (${t.excluded} not counted in net worth)` : ''} · rates ${rates ? 'from ' + fmtDate(rates.date) : Object.keys(state.data.rateOverrides || {}).length ? 'entered manually' : 'not loaded yet'}</div>
      ${t.noBalance ? `<div class="warn">${t.noBalance} account${t.noBalance > 1 ? 's have' : ' has'} no balance yet. <button class="link" data-action="tab" data-tab="update">Enter balances</button></div>` : ''}
      ${t.missingRate.size ? `<div class="warn">No exchange rate for ${[...t.missingRate].map(esc).join(', ')}: those accounts are left out. <button class="link" data-action="tab" data-tab="settings">Fix in Settings</button></div>` : ''}
      <button class="primary" data-action="tab" data-tab="update">Update balances</button>
    </section>
    <div class="grid">
      <section class="card"><h3>By type</h3>${bars(t.by.group)}</section>
      <section class="card"><h3>By owner</h3>${bars(t.by.holder)}</section>
      <section class="card"><h3>By country</h3>${bars(t.by.country)}</section>
      <section class="card"><h3>By currency</h3>${bars(t.by.currency)}</section>
      ${Object.keys(t.by.asset).length ? `<section class="card"><h3>By asset class</h3>${bars(t.by.asset)}</section>` : ''}
    </div>`;
  }

  function accountRow(a) {
    const l = latest(a);
    const eur = l ? toBase(l.v, a.currency) : null;
    const stale = l && (Date.now() - new Date(l.d).getTime()) > 62 * 86400000;
    return `<button class="acc-row ${a.archived ? 'archived' : ''}" data-action="view-account" data-id="${a.id}">
      <span class="acc-main"><span class="acc-title">${esc(a.provider)}</span><span class="acc-sub">${esc(a.type || '—')}${a.holder ? ' · ' + esc(a.holder) : ''}${a.country ? ' · ' + esc(a.country) : ''}${a.excluded ? ' · not in net worth' : ''}</span></span>
      <span class="acc-bal"><span class="${l && l.v < 0 ? 'neg' : ''}">${l ? fmt(l.v, a.currency) : '<span class="muted">no balance</span>'}</span>
      ${l && a.currency !== BASE ? `<span class="acc-sub">≈ ${fmt(eur, BASE, true)}</span>` : ''}
      ${l ? `<span class="acc-sub ${stale ? 'stale' : ''}">${fmtDate(l.d)}</span>` : ''}</span>
    </button>`;
  }

  function viewAccounts() {
    const q = state.search.toLowerCase();
    let list = state.data.accounts.filter(a => (state.groupFilter === 'All' ? !a.archived : state.groupFilter === 'Archived' ? a.archived : a.group === state.groupFilter && !a.archived));
    if (q) list = list.filter(a => [a.provider, a.type, a.holder, a.country, a.notes, a.currency].join(' ').toLowerCase().includes(q));
    const groups = GROUPS.filter(g => list.some(a => a.group === g));
    const chips = ['All', ...GROUPS.filter(g => state.data.accounts.some(a => a.group === g && !a.archived))];
    if (state.data.accounts.some(a => a.archived)) chips.push('Archived');
    return `
    <div class="toolbar">
      <input type="search" placeholder="Search" value="${esc(state.search)}" data-input="search">
      <button class="primary" data-action="add-account">+ Add</button>
    </div>
    <div class="chips">${chips.map(c => `<button class="chip ${state.groupFilter === c ? 'active' : ''}" data-action="filter" data-group="${esc(c)}">${esc(c)}</button>`).join('')}</div>
    ${list.length ? groups.map(g => `<section class="card list"><h3>${esc(g)}</h3>${list.filter(a => a.group === g).map(accountRow).join('')}</section>`).join('')
      : '<p class="hint center">No accounts match.</p>'}
    <div class="row center"><button data-action="open-import">Import spreadsheet</button><button data-action="tab" data-tab="update">Update balances</button></div>`;
  }

  function viewUpdate() {
    const list = activeAccounts();
    return `
    <form data-form="bulk" class="card">
      <h2>Update balances</h2>
      <p class="hint">Type the new balance for any account that changed. Leave the rest empty. Enter loans and mortgages as negative numbers.</p>
      <label class="inline">Date <input type="date" name="date" value="${today()}" required></label>
      ${GROUPS.filter(g => list.some(a => a.group === g)).map(g => `
        <h3>${esc(g)}</h3>
        ${list.filter(a => a.group === g).map(a => { const l = latest(a); return `
          <div class="bulk-row"><div><div class="acc-title">${esc(a.provider)}</div><div class="acc-sub">${esc(a.type || '—')}${a.holder ? ' · ' + esc(a.holder) : ''} · now ${l ? fmt(l.v, a.currency) : '–'}</div></div>
          <div class="amount"><input name="b_${a.id}" inputmode="decimal" placeholder="${l ? esc(l.v) : 'new'}" autocomplete="off"><span>${esc(a.currency)}</span></div></div>`; }).join('')}`).join('')}
      <div class="row sticky-actions"><button type="button" data-action="tab" data-tab="overview">Cancel</button><button class="primary" type="submit">Save balances</button></div>
    </form>`;
  }

  // ----- history chart -----
  function months() {
    let first = null;
    for (const a of state.data.accounts) for (const h of a.history || []) if (!first || h.d < first) first = h.d;
    if (!first) return [];
    const out = [];
    const d = new Date(first.slice(0, 7) + '-01T12:00:00');
    const end = new Date(); end.setDate(1);
    while (d <= end) { out.push(d.toISOString().slice(0, 7)); d.setMonth(d.getMonth() + 1); }
    return out;
  }
  function monthEnd(m) {
    const [y, mo] = m.split('-').map(Number);
    const d = new Date(Date.UTC(y, mo, 0)).toISOString().slice(0, 10);
    return d > today() ? today() : d;
  }
  function historySeries(view) {
    const ms = months();
    const keyOf = a => (view === 'total' ? 'Total' : view === 'holder' ? a.holder || '(none)' : view === 'group' ? a.group : a.currency);
    const series = {};
    for (const m of ms) {
      const end = monthEnd(m);
      for (const a of state.data.accounts) {
        if (a.excluded) continue;
        const v = balanceAt(a, end);
        if (v == null) continue;
        const e = toBase(v, a.currency); if (e == null) continue;
        const k = keyOf(a);
        series[k] = series[k] || {};
        series[k][m] = (series[k][m] || 0) + e;
      }
    }
    return { ms, series };
  }
  function lineChart(ms, series) {
    const keys = Object.keys(series).sort((a, b) => (series[b][ms[ms.length - 1]] || 0) - (series[a][ms[ms.length - 1]] || 0));
    const W = 640, H = 280, L = 56, R = 12, T = 14, B = 30;
    let min = 0, max = 0;
    keys.forEach(k => ms.forEach(m => { const v = series[k][m] || 0; min = Math.min(min, v); max = Math.max(max, v); }));
    if (max === min) max = min + 1;
    const pad = (max - min) * 0.08; max += pad; if (min < 0) min -= pad;
    const x = i => L + (ms.length === 1 ? (W - L - R) / 2 : i * (W - L - R) / (ms.length - 1));
    const y = v => T + (max - v) / (max - min) * (H - T - B);
    const ticks = 4; let grid = '';
    for (let i = 0; i <= ticks; i++) {
      const v = min + (max - min) * i / ticks;
      grid += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" class="grid"/><text x="${L - 6}" y="${y(v) + 4}" class="ylab">${fmtShort(v)}</text>`;
    }
    if (min < 0) grid += `<line x1="${L}" x2="${W - R}" y1="${y(0)}" y2="${y(0)}" class="zero"/>`;
    const step = Math.ceil(ms.length / 6);
    const xl = ms.map((m, i) => (i % step === 0 || i === ms.length - 1) ? `<text x="${x(i)}" y="${H - 8}" class="xlab" text-anchor="${ms.length > 1 && i === ms.length - 1 ? 'end' : ms.length > 1 && i === 0 ? 'start' : 'middle'}">${new Date(m + '-15').toLocaleDateString(undefined, { month: 'short', year: '2-digit' })}</text>` : '').join('');
    const lines = keys.map((k, ki) => {
      const pts = ms.map((m, i) => `${x(i).toFixed(1)},${y(series[k][m] || 0).toFixed(1)}`);
      const c = COLORS[ki % COLORS.length];
      return `<polyline points="${pts.join(' ')}" fill="none" stroke="${c}" stroke-width="2.5" stroke-linejoin="round"/>` +
        (ms.length < 30 ? ms.map((m, i) => `<circle cx="${x(i)}" cy="${y(series[k][m] || 0)}" r="3" fill="${c}"><title>${esc(k)} ${m}: ${fmt(series[k][m] || 0, BASE, true)}</title></circle>`).join('') : '');
    }).join('');
    const legend = keys.length > 1 ? `<div class="legend">${keys.map((k, i) => `<span><i style="background:${COLORS[i % COLORS.length]}"></i>${esc(k)}</span>`).join('')}</div>` : '';
    return `<svg viewBox="0 0 ${W} ${H}" class="chart" role="img" aria-label="Balance over time">${grid}${xl}${lines}</svg>${legend}`;
  }
  function viewHistory() {
    const { ms, series } = historySeries(state.histView);
    const views = [['total', 'Total'], ['holder', 'By owner'], ['group', 'By type'], ['currency', 'By currency']];
    const total = historySeries('total');
    const rows = total.ms.slice().reverse().map((m, i, arr) => {
      const v = total.series.Total ? total.series.Total[m] || 0 : 0;
      const prev = arr[i + 1] && total.series.Total ? total.series.Total[arr[i + 1]] || 0 : null;
      const diff = prev == null ? null : v - prev;
      return `<tr><td>${new Date(m + '-15').toLocaleDateString(undefined, { month: 'long', year: 'numeric' })}</td><td class="num">${fmt(v, BASE, true)}</td><td class="num ${diff < 0 ? 'neg' : 'pos'}">${diff == null ? '' : (diff >= 0 ? '+' : '') + fmt(diff, BASE, true)}</td></tr>`;
    }).join('');
    return `
    <section class="card">
      <div class="chips">${views.map(([k, l]) => `<button class="chip ${state.histView === k ? 'active' : ''}" data-action="hist-view" data-view="${k}">${l}</button>`).join('')}</div>
      ${ms.length ? lineChart(ms, series) : '<p class="hint">No balances yet. The chart fills in as you update balances over the months.</p>'}
      ${ms.length && ms.length < 2 ? '<p class="hint">Update your balances each month to see the trend build up.</p>' : ''}
      <p class="hint">Each month uses the last balance entered on or before the month's end, converted at today's exchange rates (so the trend shows changes in balances, not in exchange rates).</p>
    </section>
    ${rows ? `<section class="card"><h3>Monthly totals</h3><table class="table"><thead><tr><th>Month</th><th class="num">Total</th><th class="num">Change</th></tr></thead><tbody>${rows}</tbody></table></section>` : ''}`;
  }

  function viewSettings() {
    const r = state.data.rates;
    const curs = [...new Set(state.data.accounts.map(a => a.currency).filter(c => c && c !== BASE))].sort();
    return `
    <section class="card">
      <h2>Exchange rates</h2>
      <p class="hint">How much 1 EUR is worth in each currency. ${r ? `Updated ${fmtDate(r.date)} from ${esc(r.source)}.` : 'Not loaded yet.'} A manual rate, if set, is used instead.</p>
      <form data-form="rates">
        <table class="table"><thead><tr><th>Currency</th><th class="num">Automatic</th><th class="num">Manual</th></tr></thead><tbody>
        ${curs.map(c => `<tr><td>${esc(c)}</td><td class="num">${r && r.values[c] ? Number(r.values[c]).toFixed(4) : '–'}</td><td class="num"><input name="r_${esc(c)}" inputmode="decimal" value="${esc(state.data.rateOverrides[c] || '')}" placeholder="auto"></td></tr>`).join('') || '<tr><td colspan="3" class="hint">Only EUR accounts so far.</td></tr>'}
        </tbody></table>
        <div class="row"><button type="button" data-action="refresh-rates">Update now</button><button class="primary" type="submit">Save manual rates</button></div>
      </form>
    </section>
    <section class="card">
      <h2>Data</h2>
      <div class="row wrap">
        <button data-action="open-import">Import spreadsheet</button>
        <button data-action="export-backup">Download locked backup</button>
        <button data-action="export-csv">Export as spreadsheet (CSV)</button>
        <button data-action="restore-backup">Restore a backup</button>
      </div>
      <p class="hint">The locked backup needs the password to open. The CSV export is <b>not</b> locked: delete it after use.</p>
    </section>
    <section class="card">
      <h2>Security</h2>
      <form data-form="lock-minutes" class="row"><label class="inline">Lock automatically after <input type="number" name="m" min="1" max="60" value="${esc(settings.lockMinutes)}" style="width:5em"> minutes</label><button type="submit">Save</button></form>
      <form data-form="change-pw">
        <h3>Change password</h3>
        <input type="text" name="username" value="Wealth" autocomplete="username" hidden>
        <label>Current password<input type="password" name="old" autocomplete="current-password" required></label>
        <label>New password<input type="password" name="pw" minlength="12" autocomplete="new-password" required></label>
        <label>Repeat new password<input type="password" name="pw2" autocomplete="new-password" required></label>
        <button type="submit">Change password</button>
        <p class="hint">Tell Zélia the new password: the old one stops working on all devices.</p>
      </form>
    </section>
    <section class="card">
      <h2>Storage</h2>
      <p>${esc(backend().label)}${settings.backend === 'dropbox' ? ` · <code>${esc(settings.path)}</code>` : ''}</p>
      <div class="row wrap">
        ${settings.backend === 'dropbox' ? '<button data-action="dbx-signout">Sign out of Dropbox on this device</button>' : ''}
        <button data-action="reset-setup">Change storage settings</button>
      </div>
    </section>`;
  }

  // ----- modals -----
  function field(name, label, val, extra) { return `<label>${label}<input name="${name}" value="${esc(val)}" ${extra || ''}></label>`; }
  function modalAccountView(a) {
    const l = latest(a);
    const show = state.showNumbers[a.id];
    const hist = (a.history || []).slice().sort((x, y) => (x.d < y.d ? 1 : -1));
    return `
      <h2>${esc(a.provider)}</h2>
      <p class="muted">${esc(a.type || '')}${a.archived ? ' · archived' : ''}</p>
      <dl class="details">
        <dt>Balance</dt><dd><b class="${l && l.v < 0 ? 'neg' : ''}">${l ? fmt(l.v, a.currency) : '–'}</b>${l && a.currency !== BASE ? ` <span class="muted">≈ ${fmt(toBase(l.v, a.currency), BASE, true)}</span>` : ''}${l ? `<div class="hint">${fmtDate(l.d)}</div>` : ''}</dd>
        <dt>Type of asset</dt><dd>${esc(a.group)}${a.assetType ? ' · ' + esc(a.assetType) : ''}${a.qty ? ` · ${esc(a.qty)} shares` : ''}${a.excluded ? '<div class="hint">Not counted in net worth</div>' : ''}</dd>
        <dt>Owner</dt><dd>${esc(a.holder || '–')}</dd>
        <dt>Country</dt><dd>${esc(a.country || '–')} · ${esc(a.currency)}</dd>
        <dt>Account / policy no.</dt><dd>${a.number ? `<span class="mono">${esc(show ? a.number : mask(a.number))}</span> <button class="link" data-action="toggle-number" data-id="${a.id}">${show ? 'Hide' : 'Show'}</button> <button class="link" data-action="copy" data-what="number" data-id="${a.id}">Copy</button>` : '–'}</dd>
        <dt>Username</dt><dd>${a.username ? `<span class="mono">${esc(a.username)}</span> <button class="link" data-action="copy" data-what="username" data-id="${a.id}">Copy</button>` : '–'}</dd>
        ${a.notes ? `<dt>Notes</dt><dd class="pre">${esc(a.notes)}</dd>` : ''}
      </dl>
      ${a.url ? `<a class="button primary wide" href="${esc(safeUrl(a.url))}" target="_blank" rel="noopener noreferrer">Open login page ↗</a>` : ''}
      <form data-form="quick-balance" data-id="${a.id}" class="row">
        <input name="v" inputmode="decimal" placeholder="New balance (${esc(a.currency)})" required autocomplete="off">
        <input type="date" name="d" value="${today()}" required>
        <button type="submit">Save</button>
      </form>
      ${hist.length ? `<details><summary>Balance history (${hist.length})</summary><table class="table">${hist.map(h => `<tr><td>${fmtDate(h.d)}</td><td class="num">${fmt(h.v, a.currency)}</td><td><button class="link danger" data-action="del-history" data-id="${a.id}" data-d="${h.d}">Remove</button></td></tr>`).join('')}</table></details>` : ''}
      <div class="row modal-actions"><button data-action="close">Close</button><button class="primary" data-action="edit-account" data-id="${a.id}">Edit</button></div>`;
  }
  function modalAccountEdit(a, isNew) {
    const holders = [...new Set(state.data.accounts.map(x => x.holder).filter(Boolean))];
    const providers = [...new Set(state.data.accounts.map(x => x.provider).filter(Boolean))];
    return `
      <h2>${isNew ? 'Add account' : 'Edit account'}</h2>
      <form data-form="account" data-id="${a.id}" data-new="${isNew ? 1 : ''}">
        <label>Type of asset<select name="group">${GROUPS.map(g => `<option ${a.group === g ? 'selected' : ''}>${g}</option>`).join('')}</select></label>
        ${field('provider', 'Bank / provider', a.provider, 'required list="dl-prov"')}
        <datalist id="dl-prov">${providers.map(p => `<option value="${esc(p)}">`).join('')}</datalist>
        ${field('type', 'Account name / type', a.type, 'placeholder="e.g. Current, Savings, Mortgage"')}
        ${field('holder', 'Owner', a.holder, 'list="dl-hold"')}
        <datalist id="dl-hold">${holders.map(p => `<option value="${esc(p)}">`).join('')}</datalist>
        <div class="two">${field('country', 'Country', a.country, 'placeholder="PT, CH…"')}${field('currency', 'Currency', a.currency, 'required maxlength="3" style="text-transform:uppercase"')}</div>
        ${field('number', 'Account / policy number', a.number, 'autocomplete="off"')}
        ${field('url', 'Login page link', a.url, 'type="url" placeholder="https://"')}
        ${field('username', 'Username / customer ID', a.username, 'autocomplete="off"')}
        <div class="two">${field('assetType', 'Asset class', a.assetType || '', 'list="dl-asset" placeholder="Cash, Shares…"')}${field('qty', 'Number of shares', a.qty || '', 'inputmode="decimal"')}</div>
        <datalist id="dl-asset">${['Cash', 'Deposits', 'Shares', 'Funds & trading', 'Pension', 'Insurance', 'Property', 'Mortgage'].map(p => `<option value="${p}">`).join('')}</datalist>
        <label>Notes<textarea name="notes" rows="3">${esc(a.notes)}</textarea></label>
        ${isNew ? `<div class="two">${field('balance', 'Current balance (optional)', '', 'inputmode="decimal"')}<label>Date<input type="date" name="bdate" value="${today()}"></label></div>` : ''}
        <label class="check"><input type="checkbox" name="excluded" ${a.excluded ? 'checked' : ''}> Don't count in net worth (e.g. children's accounts)</label>
        <label class="check"><input type="checkbox" name="archived" ${a.archived ? 'checked' : ''}> Archived (closed account, left out of totals)</label>
        <p class="hint">Don't store passwords here. Keep them in a password manager.</p>
        <div class="row modal-actions">
          ${isNew ? '' : `<button type="button" class="danger" data-action="delete-account" data-id="${a.id}">Delete</button>`}
          <button type="button" data-action="close">Cancel</button><button class="primary" type="submit">Save</button>
        </div>
      </form>`;
  }
  function modalImport() {
    const imp = state.importRows;
    if (!imp) return `
      <h2>Import spreadsheet</h2>
      <p>Choose your accounts spreadsheet (.xlsx or .csv). It's read on this device only.</p>
      <p class="hint">Works with the “Assets Register” workbook (Register sheet: balances, links, login IDs) and with the simple list (provider, country, holder, number, type). Accounts already in the app are updated, not added twice. Passwords in the file are never imported.</p>
      <input type="file" accept=".xlsx,.csv" data-input="import-file">
      ${state.error ? `<p class="error">${esc(state.error)}</p>` : ''}
      <div class="row modal-actions"><button data-action="close">Cancel</button></div>`;
    const rows = imp.rows;
    const upd = rows.filter(r => r._match).length;
    const withBal = rows.filter(r => r._balance != null).length;
    const missing = imp.missing.length;
    return `
      <h2>Check the import</h2>
      <p>${rows.length} accounts found: ${rows.length - upd} new${upd ? `, ${upd} already in the app (details will be updated, balance history kept)` : ''}.${withBal ? ` ${withBal} have a balance.` : ' Currencies are guessed from the country, so please check them.'}</p>
      ${withBal ? `<label class="inline">Balances are as of <input type="date" data-input="import-date" value="${esc(imp.date)}"></label>` : ''}
      ${imp.skippedPasswords ? '<p class="hint">The file has passwords. They were left out on purpose: keep them in a password manager.</p>' : ''}
      <div class="scroll"><table class="table small"><thead><tr><th></th><th>Type</th><th>Provider</th><th>Account</th><th>Owner</th><th class="num">Balance</th></tr></thead><tbody>
      ${rows.map(r => `<tr><td>${r._match ? '<span class="muted">update</span>' : '<b>new</b>'}</td><td>${esc(r.group)}</td><td>${esc(r.provider)}</td><td>${esc(r.type)}${r.url ? ' 🔗' : ''}${r.excluded ? ' <span class="muted">(not in total)</span>' : ''}</td><td>${esc(r.holder)}</td><td class="num">${r._balance != null ? fmt(r._balance, r.currency, true) : '–'}</td></tr>`).join('')}
      </tbody></table></div>
      ${missing ? `<label class="check"><input type="checkbox" data-input="import-remove" ${imp.remove ? 'checked' : ''}> Remove the ${missing} account${missing > 1 ? 's' : ''} in the app that ${missing > 1 ? 'are' : 'is'} not in this file (${imp.missing.slice(0, 4).map(a => esc(a.provider + ' ' + (a.type || ''))).join(', ')}${missing > 4 ? '…' : ''})</label>` : ''}
      <div class="row modal-actions"><button data-action="close">Cancel</button><button class="primary" data-action="do-import">Import</button></div>`;
  }
  function safeUrl(u) {
    try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.href : '#'; } catch (e) { return '#'; }
  }
  function renderModal() {
    const m = state.modal;
    if (!m) return '';
    let inner = '';
    if (m.type === 'view') { const a = findAcc(m.id); if (!a) return ''; inner = modalAccountView(a); }
    else if (m.type === 'edit') inner = modalAccountEdit(m.acc, m.isNew);
    else if (m.type === 'import') inner = modalImport();
    else if (m.type === 'info') inner = `<h2>${esc(m.title)}</h2><p>${esc(m.text)}</p><div class="row modal-actions"><button class="primary" data-action="close">OK</button></div>`;
    else if (m.type === 'confirm') inner = `<h2>${esc(m.title)}</h2><p>${esc(m.text)}</p><div class="row modal-actions"><button data-action="close">Cancel</button><button class="primary ${m.danger ? 'danger-fill' : ''}" data-action="confirm-yes">${esc(m.yes || 'OK')}</button></div>`;
    return `<div class="modal-bg" data-action="bg-close"><div class="modal" role="dialog" aria-modal="true">${inner}</div></div>`;
  }

  function findAcc(id) { return state.data.accounts.find(a => a.id === id); }

  // ---------- render ----------
  function render() {
    const y = window.scrollY;
    const modalScroll = document.querySelector('.modal') ? document.querySelector('.modal').scrollTop : 0;
    let html = '';
    if (state.screen === 'setup') html = viewSetup();
    else if (state.screen === 'dbx-login') html = viewDropboxLogin();
    else if (state.screen === 'unlock') html = viewUnlock(false);
    else if (state.screen === 'create') html = viewUnlock(true);
    else if (state.screen === 'loading') html = `<div class="center-card"><div class="logo">${logoSvg()}</div><p class="muted">${esc(state.loadingText || 'Loading…')}</p>${state.error ? `<p class="error">${esc(state.error)}</p><button data-action="retry-start">Try again</button> <button class="link" data-action="reset-setup">Change storage settings</button>` : ''}</div>`;
    else if (state.screen === 'main') {
      const body = { overview: viewOverview, accounts: viewAccounts, history: viewHistory, settings: viewSettings, update: viewUpdate }[state.tab]();
      html = header() + `<main>${body}</main>` + renderModal();
    }
    app.innerHTML = html;
    document.body.classList.toggle('modal-open', !!state.modal);
    window.scrollTo(0, y);
    const md = document.querySelector('.modal'); if (md) md.scrollTop = modalScroll;
  }

  // ---------- start ----------
  async function start() {
    state.error = '';
    const q = new URLSearchParams(location.search);
    if (q.get('code') || q.get('error')) {
      history.replaceState(null, '', location.pathname);
      if (q.get('error')) state.error = 'Dropbox sign-in was cancelled.';
      else {
        try { await dropbox.finishLogin(q.get('code'), q.get('state')); } catch (e) { state.error = e.message; }
      }
    }
    if (!settings.backend) { state.screen = 'setup'; return render(); }
    if (settings.backend === 'dropbox' && !dropbox.signedIn()) { state.screen = 'dbx-login'; return render(); }
    state.screen = 'loading'; state.loadingText = 'Looking for your data…'; render();
    try {
      const f = await backend().load();
      state.screen = f ? 'unlock' : 'create';
    } catch (e) {
      state.error = e.message;
      if (!dropbox.signedIn() && settings.backend === 'dropbox') state.screen = 'dbx-login';
    }
    render();
  }

  // ---------- events ----------
  function num(s) {
    if (s == null) return NaN;
    let t = String(s).trim().replace(/[\s'’]/g, '');
    if (!t) return NaN;
    // accept 1.234,56 and 1,234.56 and 1234,56
    if (/,\d{1,2}$/.test(t)) t = t.replace(/\./g, '').replace(',', '.');
    else t = t.replace(/,/g, '');
    return Number(t);
  }
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name; document.body.appendChild(a); a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  function csvCell(v) { const s = String(v == null ? '' : v); return /[",;\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }

  const actions = {
    'setup-local'() { settings.backend = 'local'; saveSettings(); start(); },
    'reset-setup'() {
      state.modal = { type: 'confirm', title: 'Change storage settings?', text: 'This only changes where this device looks for the data file. Nothing is deleted.', yes: 'Change', onYes: () => { lock().then(() => { settings.backend = null; saveSettings(); state.modal = null; start(); }); } };
      if (state.screen !== 'main') { settings.backend = null; saveSettings(); state.modal = null; start(); return; }
      render();
    },
    'dbx-login'() { dropbox.startLogin(false); },
    'dbx-login-code'() { dropbox.startLogin(true); },
    'dbx-signout'() {
      state.modal = { type: 'confirm', title: 'Sign out of Dropbox?', text: 'The data file stays in Dropbox. You can sign in again any time.', yes: 'Sign out', onYes: async () => { await lock(); dropbox.signOut(); state.modal = null; start(); } };
      render();
    },
    'retry-start'() { start(); },
    lock() { lock(); },
    'retry-save'() { if (state.saveStatus === 'error') saveNow(); },
    tab(el) { state.tab = el.dataset.tab; state.modal = null; render(); window.scrollTo(0, 0); },
    filter(el) { state.groupFilter = el.dataset.group; render(); },
    'hist-view'(el) { state.histView = el.dataset.view; render(); },
    'view-account'(el) { state.modal = { type: 'view', id: el.dataset.id }; render(); },
    'edit-account'(el) { state.modal = { type: 'edit', acc: clone(findAcc(el.dataset.id)) }; render(); },
    'add-account'() {
      const g = GROUPS.includes(state.groupFilter) ? state.groupFilter : 'Bank accounts';
      state.modal = { type: 'edit', isNew: true, acc: { id: uid(), group: g, provider: '', type: '', holder: '', country: '', currency: BASE, number: '', url: '', username: '', notes: '', archived: false, history: [] } };
      render();
    },
    'delete-account'(el) {
      const a = findAcc(el.dataset.id);
      state.modal = { type: 'confirm', danger: true, title: 'Delete this account?', text: `${a.provider} ${a.type || ''} and its balance history will be removed. To keep the history, mark it as archived instead.`, yes: 'Delete',
        onYes: () => { state.data.accounts = state.data.accounts.filter(x => x.id !== a.id); state.modal = null; changed(); render(); } };
      render();
    },
    'del-history'(el) {
      const a = findAcc(el.dataset.id);
      const i = a.history.findIndex(h => h.d === el.dataset.d);
      if (i >= 0) a.history.splice(i, 1);
      changed(); render();
    },
    'toggle-number'(el) { state.showNumbers[el.dataset.id] = !state.showNumbers[el.dataset.id]; render(); },
    async copy(el) {
      const a = findAcc(el.dataset.id);
      try { await navigator.clipboard.writeText(a[el.dataset.what] || ''); toast('Copied'); } catch (e) { toast('Could not copy'); }
    },
    close() { state.modal = null; state.importRows = null; state.error = ''; render(); },
    'bg-close'(el, ev) { if (ev.target === el && state.modal && state.modal.type !== 'edit') actions.close(); },
    'confirm-yes'() { const m = state.modal; if (m && m.onYes) m.onYes(); },
    'open-import'() { state.importRows = null; state.error = ''; state.modal = { type: 'import' }; render(); },
    'do-import'() {
      const imp = state.importRows;
      const d = imp.date || today();
      let added = 0, updated = 0, removed = 0;
      const fields = ['group', 'provider', 'type', 'holder', 'country', 'currency', 'number', 'url', 'username', 'notes', 'assetType', 'qty', 'excluded'];
      for (const r of imp.rows) {
        let a = r._match ? findAcc(r._match) : null;
        if (a) {
          for (const k of fields) if (r[k] !== undefined && r[k] !== '' && r[k] !== null) a[k] = r[k];
          a.excluded = !!r.excluded; a.archived = false;
          updated++;
        } else {
          a = {}; for (const k in r) if (!k.startsWith('_')) a[k] = r[k];
          a.history = []; state.data.accounts.push(a); added++;
        }
        if (r._balance != null) { a.history = (a.history || []).filter(h => h.d !== d); a.history.push({ d, v: r._balance }); }
      }
      if (imp.remove && imp.missing.length) {
        const gone = new Set(imp.missing.map(a => a.id));
        state.data.accounts = state.data.accounts.filter(a => !gone.has(a.id)); removed = gone.size;
      }
      state.importRows = null; state.modal = null; changed();
      state.tab = 'overview'; render();
      toast([added && added + ' added', updated && updated + ' updated', removed && removed + ' removed'].filter(Boolean).join(', ') || 'Nothing changed', 3500);
      if (state.data.accounts.some(a => a.currency !== BASE && !rateFor(a.currency))) refreshRates(true);
    },
    'refresh-rates'() { refreshRates(false); },
    async 'export-backup'() {
      await saveNow();
      const text = await encryptData(state.data, state.key, state.salt, state.iter);
      download('wealth-backup-' + today() + '.vault', text, 'application/octet-stream');
    },
    'export-csv'() {
      state.modal = { type: 'confirm', title: 'Export unlocked spreadsheet?', text: 'The CSV file is not password-protected and will contain account numbers. Delete it when you are done.', yes: 'Export',
        onYes: () => {
          const head = ['Type', 'Provider', 'Account', 'Owner', 'Country', 'Currency', 'Number', 'Login link', 'Username', 'Notes', 'Balance', 'Balance date', 'Balance EUR', 'Archived'];
          const lines = [head.join(',')].concat(state.data.accounts.map(a => { const l = latest(a); return [a.group, a.provider, a.type, a.holder, a.country, a.currency, a.number, a.url, a.username, a.notes, l ? l.v : '', l ? l.d : '', l ? (toBase(l.v, a.currency) || '').toString() : '', a.archived ? 'yes' : ''].map(csvCell).join(','); }));
          download('wealth-' + today() + '.csv', '﻿' + lines.join('\n'), 'text/csv');
          state.modal = null; render();
        } };
      render();
    },
    'restore-backup'() {
      const inp = document.createElement('input'); inp.type = 'file'; inp.accept = '.vault,application/json';
      inp.onchange = async () => {
        try {
          const v = parseVault(await inp.files[0].text());
          const pw = await askPassword();
          if (pw == null) return;
          const key = await deriveKey(pw, unb64(v.kdf.salt), v.kdf.iter);
          let data; try { data = await decryptVault(v, key); } catch (e) { throw new Error('Wrong password for this backup.'); }
          state.modal = { type: 'confirm', danger: true, title: 'Replace current data?', text: `The backup has ${data.accounts.length} accounts. It will replace everything currently in the app (it will be locked with your current password).`, yes: 'Replace',
            onYes: () => { state.data = data; state.data.rateOverrides = state.data.rateOverrides || {}; state.modal = null; changed(); render(); toast('Backup restored'); } };
          render();
        } catch (e) { state.modal = { type: 'info', title: 'Restore failed', text: e.message }; render(); }
      };
      inp.click();
    }
  };

  function askPassword() {
    return new Promise(resolve => {
      // no blocking browser dialogs: use a small modal form instead
      const m = document.createElement('div');
      m.className = 'modal-bg';
      m.innerHTML = `<div class="modal"><h2>Backup password</h2><form><input type="text" name="username" value="Wealth" autocomplete="username" hidden><label>Password used when the backup was made<input type="password" name="pw" required autocomplete="current-password"></label><div class="row modal-actions"><button type="button" data-x="c">Cancel</button><button class="primary" type="submit">Open</button></div></form></div>`;
      document.body.appendChild(m);
      m.querySelector('input[type=password]').focus();
      m.querySelector('[data-x=c]').onclick = () => { m.remove(); resolve(null); };
      m.querySelector('form').onsubmit = e => { e.preventDefault(); const v = e.target.pw.value; m.remove(); resolve(v); };
    });
  }

  const forms = {
    'setup-dropbox'(f) {
      settings.appKey = f.appKey.value.trim();
      let p = f.path.value.trim(); if (!p.startsWith('/')) p = '/' + p;
      settings.path = p; settings.backend = 'dropbox'; saveSettings(); start();
    },
    async 'dbx-code'(f) {
      try { await dropbox.finishLogin(f.code.value, null); start(); } catch (e) { state.error = e.message; render(); }
    },
    async unlock(f) {
      state.busy = true; state.error = ''; render();
      try { await unlock(f.pw.value); } catch (e) { state.error = e.message; }
      state.busy = false; render();
    },
    async create(f) {
      if (f.pw.value !== f.pw2.value) { state.error = 'The two passwords are different.'; return render(); }
      if (f.pw.value.length < 12) { state.error = 'Please use at least 12 characters.'; return render(); }
      state.busy = true; state.error = ''; render();
      try { await createVault(f.pw.value); } catch (e) { state.error = e.message; state.screen = 'create'; state.key = null; }
      state.busy = false; render();
    },
    account(f) {
      const m = state.modal;
      const a = m.acc;
      ['group', 'provider', 'type', 'holder', 'country', 'number', 'url', 'username', 'notes', 'assetType', 'qty'].forEach(k => { a[k] = f[k].value.trim(); });
      a.currency = f.currency.value.trim().toUpperCase() || BASE;
      a.archived = f.archived.checked;
      a.excluded = f.excluded.checked;
      if (m.isNew) {
        const v = num(f.balance.value);
        if (!isNaN(v)) a.history.push({ d: f.bdate.value || today(), v });
        state.data.accounts.push(a);
      } else {
        const i = state.data.accounts.findIndex(x => x.id === a.id);
        state.data.accounts[i] = a;
      }
      state.modal = { type: 'view', id: a.id };
      changed(); render();
      if (a.currency !== BASE && !rateFor(a.currency)) refreshRates(true);
    },
    'quick-balance'(f) {
      const v = num(f.v.value);
      if (isNaN(v)) { toast('Please enter a number'); return; }
      const a = findAcc(f.dataset.id);
      const d = f.d.value || today();
      a.history = (a.history || []).filter(h => h.d !== d);
      a.history.push({ d, v });
      changed(); render(); toast('Balance saved');
    },
    bulk(f) {
      const d = f.date.value || today();
      let n = 0, bad = 0;
      for (const a of activeAccounts()) {
        const inp = f['b_' + a.id]; if (!inp || !inp.value.trim()) continue;
        const v = num(inp.value);
        if (isNaN(v)) { bad++; continue; }
        a.history = (a.history || []).filter(h => h.d !== d);
        a.history.push({ d, v }); n++;
      }
      if (bad) { toast(bad + ' value(s) are not numbers. Please check.', 4000); return; }
      if (n) changed();
      state.tab = 'overview'; render(); window.scrollTo(0, 0);
      toast(n ? n + ' balance' + (n > 1 ? 's' : '') + ' saved' : 'Nothing changed');
    },
    rates(f) {
      const o = {};
      for (const el of f.elements) if (el.name && el.name.startsWith('r_') && el.value.trim()) {
        const v = num(el.value); if (!isNaN(v) && v > 0) o[el.name.slice(2)] = v;
      }
      state.data.rateOverrides = o; changed(); render(); toast('Rates saved');
    },
    'lock-minutes'(f) { settings.lockMinutes = Math.min(60, Math.max(1, parseInt(f.m.value, 10) || 5)); saveSettings(); toast('Saved'); },
    async 'change-pw'(f) {
      if (f.pw.value !== f.pw2.value) { toast('The new passwords are different'); return; }
      try {
        const oldKey = await deriveKey(f.old.value, state.salt, state.iter);
        const test = JSON.parse(await encryptData({ t: 1 }, state.key, state.salt, state.iter));
        await decryptVault(test, oldKey); // throws if old password is wrong
      } catch (e) { toast('Current password is wrong'); return; }
      const salt = crypto.getRandomValues(new Uint8Array(16));
      state.key = await deriveKey(f.pw.value, salt, KDF_ITER);
      state.salt = salt; state.iter = KDF_ITER;
      await saveNow();
      f.reset();
      state.modal = { type: 'info', title: 'Password changed', text: 'Remember to tell Zélia the new password.' }; render();
    }
  };

  document.addEventListener('click', ev => {
    const el = ev.target.closest('[data-action]');
    if (!el) return;
    if (el.dataset.action === 'bg-close' && ev.target !== el) return; // clicks inside a dialog
    const fn = actions[el.dataset.action];
    if (fn) { if (el.tagName !== 'A') ev.preventDefault(); fn(el, ev); }
  });
  document.addEventListener('submit', ev => {
    const f = ev.target.closest('form[data-form]');
    if (!f) return;
    ev.preventDefault();
    const fn = forms[f.dataset.form];
    if (fn) fn(f);
  });
  document.addEventListener('input', ev => {
    const el = ev.target;
    if (el.dataset.input === 'search') {
      state.search = el.value;
      const pos = el.selectionStart; render();
      const n = document.querySelector('[data-input=search]'); if (n) { n.focus(); n.setSelectionRange(pos, pos); }
    }
  });
  document.addEventListener('change', async ev => {
    const el = ev.target;
    if (el.dataset.input === 'import-file' && el.files[0]) {
      try {
        const wb = await XlsxLite.readFile(el.files[0]);
        const reg = parseRegister(wb);
        let rows, date = today(), skippedPasswords = false;
        if (reg) ({ rows, date, skippedPasswords } = reg);
        else rows = parseSheet(wb.sheets[wb.names[0]].rows);
        if (!rows.length) throw new Error('No accounts found in this file.');
        // match with accounts already in the app: by account number, else provider + type
        const norm = x => String(x || '').toLowerCase().replace(/[^a-z0-9]/g, '');
        const used = new Set();
        const find = r => {
          const n = norm(r.number);
          let m = n && state.data.accounts.find(a => !used.has(a.id) && norm(a.number) === n);
          if (!m) m = state.data.accounts.find(a => !used.has(a.id) && norm(a.provider) === norm(r.provider) && norm(a.type) === norm(r.type));
          if (!m && !n) m = state.data.accounts.find(a => !used.has(a.id) && !norm(a.number) && norm(r.type) && norm(a.type).includes(norm(r.type).replace(/^shares/, '')) && norm(r.provider).startsWith(norm(a.provider).slice(0, 6)));
          if (m) used.add(m.id);
          return m;
        };
        rows.forEach(r => { const m = find(r); r._match = m ? m.id : null; });
        const missing = state.data.accounts.filter(a => !used.has(a.id));
        // tick "remove" by default only when those accounts hold no balances yet (a plain earlier import)
        const remove = missing.length > 0 && missing.every(a => !(a.history || []).length);
        state.importRows = { rows, date, skippedPasswords, missing, remove }; state.error = '';
      } catch (e) { state.error = 'Could not read the file: ' + e.message; }
      render();
    }
    if (el.dataset.input === 'import-date' && state.importRows) state.importRows.date = el.value;
    if (el.dataset.input === 'import-remove' && state.importRows) state.importRows.remove = el.checked;
  });
  window.addEventListener('beforeunload', ev => { if (state.saveStatus === 'pending' || state.saveStatus === 'saving') { saveNow(); ev.preventDefault(); ev.returnValue = ''; } });

  // ---------- icons ----------
  function logoSvg() { return '<svg viewBox="0 0 32 32" width="28" height="28" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#1f3a5f"/><path d="M8 22V14M13 22V10M18 22V16M23 22V8" stroke="#7fd1ae" stroke-width="3" stroke-linecap="round"/></svg>'; }
  function lockSvg() { return '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3" fill="none" stroke="currentColor" stroke-width="2"/></svg>'; }

  if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});

  // test hook (only used by automated tests on localhost)
  if (location.hostname === 'localhost' || location.hostname === '127.0.0.1') window.__wv = { state, parseSheet, settings: () => settings };

  start();
})();
