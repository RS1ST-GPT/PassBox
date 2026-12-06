/**
 * PassBox — Background Service Worker (Manifest V3)
 *
 * Central hub for the extension. Manages:
 *   - Session state (JWT + encryption key) via chrome.storage.session
 *   - Auto-lock after idle time via chrome.alarms (default 3 hours; configurable)
 *   - Vault locked on browser start, since session state is cleared when the browser closes
 *   - Secure domain-verified message routing between popup, content scripts, and backend
 *   - Offline pod caching via chrome.storage.local
 *   - Whole-vault encrypted pod with optimistic concurrency (see "Vault pod" below)
 */

if (typeof importScripts === 'function' && typeof PassBoxCrypto === 'undefined') {
  importScripts('crypto.js');
}

const DEFAULT_SERVER_URL = 'http://localhost:3000';
const DEFAULT_AUTO_LOCK_MINUTES = 180;
const ALARM_NAME = 'vault-lock';

async function getServerUrl() {
  const data = await chrome.storage.local.get('serverUrl');
  return data.serverUrl || DEFAULT_SERVER_URL;
}

async function getApiBase() {
  const serverUrl = await getServerUrl();
  return `${serverUrl.replace(/\/+$/, '')}/api`;
}

// ── Alarm-based auto-lock ────────────────────────────────────────────

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    lockVault();
  }
});

// A browser restart always requires the master password again.
chrome.runtime.onStartup.addListener(() => {
  lockVault();
});

async function getAutoLockTimeout() {
  const data = await chrome.storage.local.get('autoLockMinutes');
  return parseInt(data.autoLockMinutes, 10) || DEFAULT_AUTO_LOCK_MINUTES;
}

async function resetAutoLock() {
  const minutes = await getAutoLockTimeout();
  chrome.alarms.create(ALARM_NAME, { delayInMinutes: minutes });
}

async function lockVault() {
  await chrome.storage.session.clear();
  chrome.alarms.clear(ALARM_NAME);
  // Notify any open popups that the vault was locked
  chrome.runtime.sendMessage({ type: 'VAULT_LOCKED' }).catch(() => {});
}

// ── Session helpers ──────────────────────────────────────────────────

async function getSession() {
  const data = await chrome.storage.session.get(['jwt', 'encKeyJwk', 'email']);
  if (!data.jwt || !data.encKeyJwk) return null;

  const encryptionKey = await crypto.subtle.importKey(
    'jwk',
    data.encKeyJwk,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );

  return { jwt: data.jwt, encryptionKey, email: data.email };
}

async function saveSession(jwt, encryptionKey, email) {
  const encKeyJwk = await crypto.subtle.exportKey('jwk', encryptionKey);
  await chrome.storage.session.set({ jwt, encKeyJwk, email });
  await resetAutoLock();
}

// ── API helpers ──────────────────────────────────────────────────────

async function apiRequest(endpoint, options = {}) {
  const apiBase = await getApiBase();
  const url = `${apiBase}${endpoint}`;
  const headers = { 'Content-Type': 'application/json', ...options.headers };

  let response;
  try {
    response = await fetch(url, {
      ...options,
      headers,
    });
  } catch (netErr) {
    throw new Error(`Cannot connect to PassBox server at ${apiBase}. Please ensure your local server is running ('npm run dev').`);
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const err = new Error(data.error || `API error: ${response.status}`);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}

async function authenticatedRequest(endpoint, options = {}) {
  const session = await getSession();
  if (!session) throw new Error('Not authenticated');

  return apiRequest(endpoint, {
    ...options,
    headers: {
      ...options.headers,
      Authorization: `Bearer ${session.jwt}`,
    },
  });
}

// ── Vault pod: the whole vault as ONE encrypted blob ─────────────────
//
// Server stores { ciphertext, iv, version } per user. Plaintext layout:
//   { v: 1, items: [{ id, websiteDomain, itemType, favorite, updatedAt, deletedAt, website, username, password, ... }] }
// Writes are read-modify-write with optimistic concurrency (baseVersion).

const EMPTY_POD = { version: 0, ciphertext: null, iv: null };

// Serialize all pod read-modify-write cycles so concurrent popup/autofill actions don't race.
let podQueue = Promise.resolve();
function withPodLock(task) {
  const run = podQueue.then(task);
  podQueue = run.catch(() => {});
  return run;
}

async function cachePod(pod, email) {
  await chrome.storage.local.set({ cachedPod: { ...pod, email } });
}

/** Cached encrypted pod, only if it belongs to the given account. */
async function getCachedPod(email) {
  const data = await chrome.storage.local.get('cachedPod');
  const cached = data.cachedPod;
  if (!cached || !cached.ciphertext || cached.email !== email) return EMPTY_POD;
  return cached;
}

async function decryptPod(encryptionKey, pod) {
  if (!pod || !pod.ciphertext) return { items: [] };
  const plaintext = await self.PassBoxCrypto.decrypt(encryptionKey, pod.ciphertext, pod.iv);
  const data = JSON.parse(plaintext);
  return { items: Array.isArray(data.items) ? data.items : [] };
}

/** Builds a normalized pod item from form/import fields. */
function makePodItem(id, fields, { updatedAt, deletedAt = null } = {}) {
  const website = fields.website || fields.url || '';
  return {
    id,
    websiteDomain: website ? self.PassBoxCrypto.extractDomain(website) || null : null,
    itemType: fields.itemType || 'login',
    favorite: !!fields.favorite,
    updatedAt: updatedAt || new Date().toISOString(),
    deletedAt,
    website,
    username: fields.username || '',
    password: fields.password || '',
    notes: fields.notes || '',
    totpSecret: fields.totpSecret || '',
    cardNumber: fields.cardNumber || '',
    cardExpiry: fields.cardExpiry || '',
    cardCvv: fields.cardCvv || '',
    cardholderName: fields.cardholderName || '',
  };
}

/**
 * Latest encrypted pod from the server. If the server has no pod yet, migrates
 * any legacy per-entry rows into one. Returns EMPTY_POD for a brand-new vault.
 */
async function fetchPodFromServer(session) {
  const resp = await authenticatedRequest('/vault/pod');
  if (resp.pod) return resp.pod;
  return migrateLegacyVault(session);
}

async function migrateLegacyVault(session) {
  const legacy = await authenticatedRequest('/vault');
  if (!legacy.items || legacy.items.length === 0) return EMPTY_POD;

  const items = [];
  let unreadable = 0;
  for (const row of legacy.items) {
    try {
      const payload = JSON.parse(await self.PassBoxCrypto.decrypt(session.encryptionKey, row.ciphertext, row.iv));
      items.push(makePodItem(row.id, { ...payload, favorite: row.favorite }, {
        updatedAt: row.updatedAt,
        deletedAt: row.deletedAt || null,
      }));
    } catch (err) {
      unreadable++;
      console.error('Skipping unreadable legacy item:', row.id, err);
    }
  }

  const saved = await savePodToServer(session.encryptionKey, { items }, 0);

  // Only purge legacy rows once every one of them is safely inside the pod.
  if (unreadable === 0) {
    await authenticatedRequest('/vault/legacy', { method: 'DELETE' });
  }
  return saved;
}

async function savePodToServer(encryptionKey, data, baseVersion) {
  const { ciphertext, iv } = await self.PassBoxCrypto.encrypt(encryptionKey, JSON.stringify({ v: 1, items: data.items }));
  const resp = await authenticatedRequest('/vault/pod', {
    method: 'PUT',
    body: JSON.stringify({ ciphertext, iv, baseVersion }),
  });
  return { ciphertext, iv, version: resp.version, updatedAt: resp.updatedAt };
}

/** Refreshes the offline cache from the server; falls back to the cache when offline. */
async function loadPodForReading(session) {
  try {
    const pod = await fetchPodFromServer(session);
    await cachePod(pod, session.email);
    return pod;
  } catch {
    return getCachedPod(session.email);
  }
}

/**
 * Read-modify-write the pod. `mutate(data)` edits data.items in place and may return a value.
 * On a 409 (another device saved first), re-applies the change on top of the server's latest pod.
 */
function updatePod(mutate) {
  return withPodLock(async () => {
    const session = await getSession();
    if (!session) throw new Error('Vault is locked. Please log in.');

    let pod = await fetchPodFromServer(session);

    for (let attempt = 0; attempt < 3; attempt++) {
      const data = await decryptPod(session.encryptionKey, pod);
      const result = mutate(data);

      try {
        const saved = await savePodToServer(session.encryptionKey, data, pod.version);
        await cachePod(saved, session.email);
        return result;
      } catch (err) {
        if (err.status !== 409) throw err;
        pod = err.data?.pod || (await fetchPodFromServer(session));
      }
    }

    throw new Error('Vault is being changed too quickly. Please try again.');
  });
}

// ── Message handler ──────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then(sendResponse)
    .catch((err) => sendResponse({ error: err.message }));

  return true; // asynchronous response
});

async function handleMessage(message, sender) {
  const { type } = message;

  switch (type) {
    case 'REGISTER':
      return handleRegister(message);

    case 'LOGIN':
      return handleLogin(message);

    case 'GOOGLE_LOGIN':
      return handleGoogleLogin(message.code, message.masterPassword);

    case 'GOOGLE_AUTH_CALLBACK':
      await chrome.storage.session.set({
        pendingGoogleAuth: { code: message.code, email: message.email },
      });
      chrome.runtime.sendMessage({
        type: 'GOOGLE_AUTH_READY',
        code: message.code,
        email: message.email,
      }).catch(() => {});
      return { success: true };

    case 'GET_VAULT':
      return handleGetVault(message.includeDeleted);

    case 'SAVE_CREDENTIAL':
      return handleSaveCredential(message.data);

    case 'DELETE_CREDENTIAL':
      return handleDeleteCredential(message.id);

    case 'RESTORE_CREDENTIAL':
      return handleRestoreCredential(message.id);

    case 'EMPTY_TRASH':
      return handleEmptyTrash();

    case 'AUTOFILL':
      return handleAutofill(message.domain, sender);

    case 'GENERATE_PASSWORD':
      return handleGeneratePassword(message.options);

    case 'GET_TOTP':
      return handleGetTOTP(message.secret);

    case 'SET_LOCK_TIMEOUT':
      return handleSetLockTimeout(message.minutes);

    case 'SET_SERVER_URL':
      await chrome.storage.local.set({ serverUrl: message.url.trim().replace(/\/+$/, '') });
      return { success: true };

    case 'LOCK':
      await lockVault();
      return { success: true };

    case 'GET_STATUS':
      return handleGetStatus();

    case 'SAVE_PROMPT':
      return handleSavePrompt(message, sender);

    case 'EXPORT_VAULT':
      return handleExportVault();

    case 'IMPORT_VAULT':
      return handleImportVault(message.items);

    case 'IMPORT_GOOGLE_CSV':
      return handleImportGoogleCSV(message.csvText);

    case 'IMPORT_COMPLETE_REOPEN_POPUP':
      return handleImportCompleteReopenPopup(message);

    default:
      throw new Error(`Unknown message type: ${type}`);
  }
}

// ── Handler implementations ──────────────────────────────────────────

async function handleRegister({ email, masterPassword }) {
  const { generateSalt, deriveKeyMaterial, splitKeys } = self.PassBoxCrypto;

  const cryptoSalt = generateSalt();
  const keyMaterial = await deriveKeyMaterial(masterPassword, cryptoSalt);
  const { authToken } = await splitKeys(keyMaterial);

  await apiRequest('/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, authToken, cryptoSalt }),
  });

  return { success: true, message: 'Account created. Please log in.' };
}

async function handleLogin({ email, masterPassword }) {
  const { deriveKeyMaterial, splitKeys } = self.PassBoxCrypto;

  // Step 1: Get salt
  const cachedData = await chrome.storage.local.get(`salt_${email}`);
  let cryptoSalt = cachedData[`salt_${email}`];

  if (!cryptoSalt) {
    const saltResp = await apiRequest('/auth/salt', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
    cryptoSalt = saltResp.cryptoSalt;
  }

  // Step 2: Derive keys
  const keyMaterial = await deriveKeyMaterial(masterPassword, cryptoSalt);
  const { authToken, encryptionKey } = await splitKeys(keyMaterial);

  // Step 3: Login
  const loginResp = await apiRequest('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, authToken }),
  });

  await chrome.storage.local.set({ [`salt_${email}`]: loginResp.cryptoSalt });
  await saveSession(loginResp.token, encryptionKey, email);

  // Fetch and cache the vault pod (also migrates legacy rows on first login)
  try {
    await loadPodForReading({ jwt: loginResp.token, encryptionKey, email });
  } catch {
    // Non-fatal
  }

  return { success: true };
}

async function handleGoogleLogin(code, masterPassword) {
  if (!code || !masterPassword) {
    throw new Error('Google sign-in is incomplete.');
  }

  const prepared = await apiRequest('/auth/google/prepare', {
    method: 'POST',
    body: JSON.stringify({ code }),
  });

  let cryptoSalt = prepared.cryptoSalt || self.PassBoxCrypto.generateSalt();
  const keyMaterial = await self.PassBoxCrypto.deriveKeyMaterial(masterPassword, cryptoSalt);
  const { authToken, encryptionKey } = await self.PassBoxCrypto.splitKeys(keyMaterial);

  const loginResp = await apiRequest('/auth/google/complete', {
    method: 'POST',
    body: JSON.stringify({ code, authToken, cryptoSalt }),
  });

  await chrome.storage.local.set({ [`salt_${loginResp.email}`]: loginResp.cryptoSalt });
  await saveSession(loginResp.token, encryptionKey, loginResp.email);

  try {
    await loadPodForReading({ jwt: loginResp.token, encryptionKey, email: loginResp.email });
  } catch {
    // Non-fatal
  }

  return { success: true, email: loginResp.email };
}

async function handleGetVault(includeDeleted = false) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  const { generateTOTP, getRemainingTOTPSeconds } = self.PassBoxCrypto;

  const pod = await loadPodForReading(session);
  const { items } = await decryptPod(session.encryptionKey, pod);

  const decryptedItems = [];
  for (const item of items) {
    if (!includeDeleted && item.deletedAt) continue;

    let totpCode = '';
    let totpRemaining = 0;
    if (item.totpSecret) {
      try {
        totpCode = await generateTOTP(item.totpSecret);
        totpRemaining = getRemainingTOTPSeconds();
      } catch {
        // invalid secret
      }
    }

    decryptedItems.push({ ...item, totpCode, totpRemaining });
  }

  return { items: decryptedItems };
}

async function handleSaveCredential(data) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  const id = data.id || crypto.randomUUID();

  await updatePod((pod) => {
    const item = makePodItem(id, data);
    const index = pod.items.findIndex((existing) => existing.id === id);
    if (index >= 0) pod.items[index] = item;
    else pod.items.push(item);
  });

  return { success: true, synced: 1 };
}

/** Soft delete: moves the item to trash. */
async function handleDeleteCredential(id) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  await updatePod((pod) => {
    const item = pod.items.find((existing) => existing.id === id);
    if (!item) throw new Error('Item not found.');
    item.deletedAt = new Date().toISOString();
    item.updatedAt = item.deletedAt;
  });

  return { success: true };
}

async function handleRestoreCredential(id) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  await updatePod((pod) => {
    const item = pod.items.find((existing) => existing.id === id);
    if (!item) throw new Error('Item not found.');
    item.deletedAt = null;
    item.updatedAt = new Date().toISOString();
  });

  return { success: true };
}

async function handleEmptyTrash() {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  const purgedCount = await updatePod((pod) => {
    const before = pod.items.length;
    pod.items = pod.items.filter((item) => !item.deletedAt);
    return before - pod.items.length;
  });

  return { message: 'Trash emptied successfully.', purgedCount };
}

/**
 * Anti-Phishing Domain-Verified Autofill Handler.
 * Authenticates the sender's origin securely using sender.tab.url or sender.url,
 * preventing malicious webpages from spoofing arbitrary target domains.
 */
async function handleAutofill(domain, sender) {
  const session = await getSession();
  if (!session) return { credentials: [] };

  await resetAutoLock();

  const { extractDomain, isDomainMatch, generateTOTP } = self.PassBoxCrypto;

  // Determine the genuine page domain from sender tab URL if present
  let genuinePageHost = '';
  if (sender?.tab?.url) {
    genuinePageHost = extractDomain(sender.tab.url);
  } else if (domain) {
    genuinePageHost = extractDomain(domain);
  }

  if (!genuinePageHost) return { credentials: [] };

  let items;
  try {
    ({ items } = await decryptPod(session.encryptionKey, await getCachedPod(session.email)));
  } catch {
    return { credentials: [] };
  }

  const matches = [];

  for (const item of items) {
    if (item.deletedAt) continue;

    if (item.websiteDomain && isDomainMatch(genuinePageHost, item.websiteDomain)) {
      try {
        let totp = '';
        if (item.totpSecret) {
          totp = await generateTOTP(item.totpSecret);
        }

        matches.push({
          id: item.id,
          username: item.username || '',
          password: item.password || '',
          website: item.website || '',
          totp,
        });
      } catch {
        // Skip corrupted items
      }
    }
  }

  return { credentials: matches };
}

async function handleGeneratePassword(options = {}) {
  const { generatePassword, generatePassphrase } = self.PassBoxCrypto;

  if (options.mode === 'passphrase') {
    const passphrase = generatePassphrase(
      options.wordCount || 4,
      options.separator || '-',
      options.capitalize !== false
    );
    return { password: passphrase };
  }

  const password = generatePassword(options.length || 20, options);
  return { password };
}

async function handleGetTOTP(secret) {
  if (!secret) return { totp: '', remaining: 0 };
  const { generateTOTP, getRemainingTOTPSeconds } = self.PassBoxCrypto;
  const totp = await generateTOTP(secret);
  const remaining = getRemainingTOTPSeconds();
  return { totp, remaining };
}

async function handleSetLockTimeout(minutes) {
  const mins = parseInt(minutes, 10) || DEFAULT_AUTO_LOCK_MINUTES;
  await chrome.storage.local.set({ autoLockMinutes: mins });
  await resetAutoLock();
  return { success: true, minutes: mins };
}

async function handleGetStatus() {
  const session = await getSession();
  const timeout = await getAutoLockTimeout();
  const serverUrl = await getServerUrl();
  return {
    isAuthenticated: !!session,
    email: session?.email || null,
    autoLockMinutes: timeout,
    serverUrl,
  };
}

async function handleSavePrompt(message, sender) {
  const domain = sender.tab?.url ? self.PassBoxCrypto.extractDomain(sender.tab.url) : message.domain;

  const pending = {
    domain,
    username: message.username,
    password: message.password,
    url: sender.tab?.url || '',
    timestamp: Date.now(),
  };

  await chrome.storage.session.set({ pendingCredential: pending });

  // Show badge on active tab
  if (sender.tab?.id) {
    chrome.action.setBadgeText({ text: '!', tabId: sender.tab.id });
    chrome.action.setBadgeBackgroundColor({ color: '#667eea', tabId: sender.tab.id });
  }

  return { success: true };
}

async function handleExportVault() {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  const { items } = await handleGetVault(false);
  return {
    exportDate: new Date().toISOString(),
    format: 'passbox-json-v1',
    items,
  };
}

async function handleImportGoogleCSV(csvText) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please unlock your PassBox vault first.');

  const items = self.PassBoxCrypto.parseGooglePasswordsCSV(csvText);
  if (!items || items.length === 0) {
    throw new Error('No valid credentials found in CSV. Please verify this is a Google Password Manager export.');
  }

  return handleImportVault(items);
}

async function handleImportVault(items) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  if (!Array.isArray(items)) throw new Error('Invalid items array for import.');

  const usable = items.filter((item) => item.password || item.notes || item.username);
  if (usable.length === 0) {
    return { success: true, importedCount: 0 };
  }

  await updatePod((pod) => {
    for (const item of usable) {
      pod.items.push(makePodItem(crypto.randomUUID(), item));
    }
  });

  return { success: true, importedCount: usable.length };
}

async function handleImportCompleteReopenPopup(message) {
  const { mainWindowId, importedCount } = message;

  if (importedCount !== null && importedCount !== undefined && importedCount > 0) {
    await chrome.storage.session.set({
      pendingImportToast: `✓ Successfully imported ${importedCount} passwords!`,
    });
  }

  if (mainWindowId) {
    try {
      await chrome.windows.update(mainWindowId, { focused: true });
    } catch {}
  }

  setTimeout(async () => {
    try {
      if (chrome.action?.openPopup) {
        await chrome.action.openPopup(mainWindowId ? { windowId: mainWindowId } : undefined);
      }
    } catch (err) {
      console.log('openPopup note:', err.message);
    }
  }, 250);

  return { success: true };
}

// ── Initialize ───────────────────────────────────────────────────────
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});
resetAutoLock();
