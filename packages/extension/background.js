/**
 * PassBox — Background Service Worker (Manifest V3)
 *
 * Central hub for the extension. Manages:
 *   - Session state (JWT + encryption key) via chrome.storage.session
 *   - Auto-lock timer via chrome.alarms (configurable: 5, 15, 30, 60 min)
 *   - Secure domain-verified message routing between popup, content scripts, and backend
 *   - Offline vault caching via chrome.storage.local
 *   - Soft-delete tombstones and conflict-free sync
 */

if (typeof importScripts === 'function' && typeof PassBoxCrypto === 'undefined') {
  importScripts('crypto.js');
}

const DEFAULT_SERVER_URL = 'http://localhost:3000';
const DEFAULT_AUTO_LOCK_MINUTES = 15;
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
    throw new Error(data.error || `API error: ${response.status}`);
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

// ── Vault cache (offline support) ────────────────────────────────────

async function cacheVault(encryptedItems) {
  await chrome.storage.local.set({ cachedVault: encryptedItems });
}

async function getCachedVault() {
  const data = await chrome.storage.local.get('cachedVault');
  return data.cachedVault || [];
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

  // Fetch and cache vault
  try {
    const vaultResp = await authenticatedRequest('/vault');
    await cacheVault(vaultResp.items);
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
    const vaultResp = await authenticatedRequest('/vault');
    await cacheVault(vaultResp.items);
  } catch {
    // Non-fatal
  }

  return { success: true, email: loginResp.email };
}

async function handleGetVault(includeDeleted = false) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  const { decrypt, generateTOTP, getRemainingTOTPSeconds } = self.PassBoxCrypto;

  let encryptedItems;
  try {
    const query = includeDeleted ? '?includeDeleted=true' : '';
    const vaultResp = await authenticatedRequest(`/vault${query}`);
    encryptedItems = vaultResp.items;
    await cacheVault(encryptedItems);
  } catch {
    encryptedItems = await getCachedVault();
  }

  const decryptedItems = [];
  for (const item of encryptedItems) {
    if (!includeDeleted && item.deletedAt) continue;

    try {
      const plaintext = await decrypt(session.encryptionKey, item.ciphertext, item.iv);
      const parsed = JSON.parse(plaintext);

      let totpCode = '';
      let totpRemaining = 0;
      if (parsed.totpSecret) {
        try {
          totpCode = await generateTOTP(parsed.totpSecret);
          totpRemaining = getRemainingTOTPSeconds();
        } catch {
          // invalid secret
        }
      }

      decryptedItems.push({
        id: item.id,
        websiteDomain: item.websiteDomain,
        itemType: item.itemType || 'login',
        favorite: !!item.favorite,
        updatedAt: item.updatedAt,
        deletedAt: item.deletedAt,
        totpCode,
        totpRemaining,
        ...parsed,
      });
    } catch (err) {
      console.error('Failed to decrypt item:', item.id, err);
    }
  }

  return { items: decryptedItems };
}

async function handleSaveCredential(data) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  const { encrypt, extractDomain } = self.PassBoxCrypto;

  const payload = JSON.stringify({
    website: data.website || '',
    username: data.username || '',
    password: data.password || '',
    notes: data.notes || '',
    itemType: data.itemType || 'login',
    favorite: !!data.favorite,
    totpSecret: data.totpSecret || '',
    // Optional card/identity fields
    cardNumber: data.cardNumber || '',
    cardExpiry: data.cardExpiry || '',
    cardCvv: data.cardCvv || '',
    cardholderName: data.cardholderName || '',
  });

  const { ciphertext, iv } = await encrypt(session.encryptionKey, payload);

  let domain = '';
  if (data.website) {
    domain = extractDomain(data.website);
  }

  const syncItem = {
    id: data.id || undefined,
    websiteDomain: domain || undefined,
    itemType: data.itemType || 'login',
    favorite: !!data.favorite,
    ciphertext,
    iv,
    updatedAt: new Date().toISOString(),
  };

  const result = await authenticatedRequest('/vault/sync', {
    method: 'POST',
    body: JSON.stringify({ items: [syncItem] }),
  });

  // Refresh cached vault
  const vaultResp = await authenticatedRequest('/vault');
  await cacheVault(vaultResp.items);

  return { success: true, synced: result.synced };
}

async function handleDeleteCredential(id) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();

  await authenticatedRequest(`/vault/item/${id}`, { method: 'DELETE' });

  // Update local cache
  try {
    const vaultResp = await authenticatedRequest('/vault');
    await cacheVault(vaultResp.items);
  } catch {
    const cached = await getCachedVault();
    await cacheVault(cached.filter((item) => item.id !== id));
  }

  return { success: true };
}

async function handleRestoreCredential(id) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();
  await authenticatedRequest(`/vault/item/${id}/restore`, { method: 'POST' });

  const vaultResp = await authenticatedRequest('/vault');
  await cacheVault(vaultResp.items);
  return { success: true };
}

async function handleEmptyTrash() {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  await resetAutoLock();
  const res = await authenticatedRequest('/vault/trash', { method: 'DELETE' });

  const vaultResp = await authenticatedRequest('/vault');
  await cacheVault(vaultResp.items);
  return res;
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

  const { decrypt, extractDomain, isDomainMatch, generateTOTP } = self.PassBoxCrypto;

  // Determine the genuine page domain from sender tab URL if present
  let genuinePageHost = '';
  if (sender?.tab?.url) {
    genuinePageHost = extractDomain(sender.tab.url);
  } else if (domain) {
    genuinePageHost = extractDomain(domain);
  }

  if (!genuinePageHost) return { credentials: [] };

  const encryptedItems = await getCachedVault();
  const matches = [];

  for (const item of encryptedItems) {
    if (item.deletedAt) continue;

    if (item.websiteDomain && isDomainMatch(genuinePageHost, item.websiteDomain)) {
      try {
        const plaintext = await decrypt(session.encryptionKey, item.ciphertext, item.iv);
        const parsed = JSON.parse(plaintext);

        let totp = '';
        if (parsed.totpSecret) {
          totp = await generateTOTP(parsed.totpSecret);
        }

        matches.push({
          id: item.id,
          username: parsed.username || '',
          password: parsed.password || '',
          website: parsed.website || '',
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

  const { encrypt, extractDomain } = self.PassBoxCrypto;
  const syncItems = [];

  for (const item of items) {
    if (!item.password && !item.notes && !item.username) continue;

    const payload = JSON.stringify({
      website: item.website || item.url || '',
      username: item.username || '',
      password: item.password || '',
      notes: item.notes || '',
      itemType: item.itemType || 'login',
      totpSecret: item.totpSecret || '',
    });

    const { ciphertext, iv } = await encrypt(session.encryptionKey, payload);
    const domain = item.website ? extractDomain(item.website) : '';

    syncItems.push({
      websiteDomain: domain || undefined,
      itemType: item.itemType || 'login',
      favorite: false,
      ciphertext,
      iv,
      updatedAt: new Date().toISOString(),
    });
  }

  if (syncItems.length === 0) {
    return { success: true, importedCount: 0 };
  }

  // Chunk in batches of 100 for network efficiency
  const CHUNK_SIZE = 100;
  let totalImported = 0;
  for (let i = 0; i < syncItems.length; i += CHUNK_SIZE) {
    const chunk = syncItems.slice(i, i + CHUNK_SIZE);
    await authenticatedRequest('/vault/sync', {
      method: 'POST',
      body: JSON.stringify({ items: chunk }),
    });
    totalImported += chunk.length;
  }

  // Refresh cached vault
  const vaultResp = await authenticatedRequest('/vault');
  await cacheVault(vaultResp.items);

  return { success: true, importedCount: totalImported };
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
