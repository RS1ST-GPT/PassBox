/**
 * PassBox — Background Service Worker (Manifest V3)
 *
 * Central hub for the extension. Manages:
 *   - Session state (JWT + encryption key) via chrome.storage.session
 *   - Auto-lock timer via chrome.alarms (15 minutes)
 *   - Message routing between popup, content scripts, and the backend
 *   - Offline vault caching via chrome.storage.local
 */

importScripts('crypto.js');

const API_BASE = 'http://localhost:3000/api';
const AUTO_LOCK_MINUTES = 15;
const ALARM_NAME = 'vault-lock';

// ── Alarm-based auto-lock ────────────────────────────────────────────

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARM_NAME) {
    lockVault();
  }
});

function resetAutoLock() {
  chrome.alarms.create(ALARM_NAME, { delayInMinutes: AUTO_LOCK_MINUTES });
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

  // Re-import the encryption key from JWK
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
  // Export the CryptoKey as JWK for storage in chrome.storage.session
  const encKeyJwk = await crypto.subtle.exportKey('jwk', encryptionKey);

  await chrome.storage.session.set({ jwt, encKeyJwk, email });
  resetAutoLock();
}

// ── API helpers ──────────────────────────────────────────────────────

async function apiRequest(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const headers = { 'Content-Type': 'application/json', ...options.headers };

  const response = await fetch(url, {
    ...options,
    headers,
  });

  const data = await response.json();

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

  // Return true to indicate we'll respond asynchronously
  return true;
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

    case 'GET_VAULT':
      return handleGetVault();

    case 'SAVE_CREDENTIAL':
      return handleSaveCredential(message.data);

    case 'DELETE_CREDENTIAL':
      return handleDeleteCredential(message.id);

    case 'AUTOFILL':
      return handleAutofill(message.domain);

    case 'GENERATE_PASSWORD':
      return handleGeneratePassword(message.options);

    case 'LOCK':
      await lockVault();
      return { success: true };

    case 'GET_STATUS':
      return handleGetStatus();

    case 'SAVE_PROMPT':
      return handleSavePrompt(message, sender);

    default:
      throw new Error(`Unknown message type: ${type}`);
  }
}

// ── Handler implementations ──────────────────────────────────────────

async function handleRegister({ email, masterPassword }) {
  const { generateSalt, deriveKeyMaterial, splitKeys } = self.PassBoxCrypto;

  // Generate a fresh salt client-side
  const cryptoSalt = generateSalt();

  // Derive key material and split into auth + encryption keys
  const keyMaterial = await deriveKeyMaterial(masterPassword, cryptoSalt);
  const { authToken } = await splitKeys(keyMaterial);

  // Send auth token + salt to server (NOT the master password)
  await apiRequest('/auth/register', {
    method: 'POST',
    body: JSON.stringify({ email, authToken, cryptoSalt }),
  });

  return { success: true, message: 'Account created. Please log in.' };
}

async function handleLogin({ email, masterPassword }) {
  const { deriveKeyMaterial, splitKeys } = self.PassBoxCrypto;

  // Step 1: Get the salt for this user.
  // Check local cache first (for offline / repeat logins on this device).
  const cachedData = await chrome.storage.local.get(`salt_${email}`);
  let cryptoSalt = cachedData[`salt_${email}`];

  if (!cryptoSalt) {
    // Fetch salt from the server's dedicated endpoint.
    // The salt is a public parameter in PBKDF2 — not secret.
    const saltResp = await apiRequest('/auth/salt', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
    cryptoSalt = saltResp.cryptoSalt;
  }

  // Step 2: Derive key material and split into auth + encryption keys
  const keyMaterial = await deriveKeyMaterial(masterPassword, cryptoSalt);
  const { authToken, encryptionKey } = await splitKeys(keyMaterial);

  // Step 3: Authenticate with the server
  const loginResp = await apiRequest('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ email, authToken }),
  });

  // Cache the salt locally for future logins on this device
  await chrome.storage.local.set({ [`salt_${email}`]: loginResp.cryptoSalt });

  // Store session (JWT + encryption key) in memory-only storage
  await saveSession(loginResp.token, encryptionKey, email);

  // Fetch and cache the vault
  try {
    const vaultResp = await authenticatedRequest('/vault');
    await cacheVault(vaultResp.items);
  } catch {
    // Non-fatal — user can still access cached vault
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

  let cryptoSalt = prepared.cryptoSalt;
  if (!cryptoSalt) {
    cryptoSalt = self.PassBoxCrypto.generateSalt();
  }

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
    // Non-fatal; the popup can use a previously cached vault.
  }

  return { success: true, email: loginResp.email };
}

async function handleGetVault() {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  resetAutoLock();

  const { decrypt } = self.PassBoxCrypto;

  // Try fetching fresh data from server
  let encryptedItems;
  try {
    const vaultResp = await authenticatedRequest('/vault');
    encryptedItems = vaultResp.items;
    await cacheVault(encryptedItems);
  } catch {
    // Offline — use cached data
    encryptedItems = await getCachedVault();
  }

  // Decrypt all items client-side
  const decryptedItems = [];
  for (const item of encryptedItems) {
    try {
      const plaintext = await decrypt(session.encryptionKey, item.ciphertext, item.iv);
      const parsed = JSON.parse(plaintext);
      decryptedItems.push({
        id: item.id,
        websiteDomain: item.websiteDomain,
        updatedAt: item.updatedAt,
        ...parsed,
      });
    } catch (err) {
      console.error('Failed to decrypt item:', item.id, err);
      // Skip corrupted items
    }
  }

  return { items: decryptedItems };
}

async function handleSaveCredential(data) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  resetAutoLock();

  const { encrypt } = self.PassBoxCrypto;

  // Package the credential data
  const payload = JSON.stringify({
    website: data.website || '',
    username: data.username || '',
    password: data.password || '',
    notes: data.notes || '',
  });

  // Encrypt client-side
  const { ciphertext, iv } = await encrypt(session.encryptionKey, payload);

  // Extract domain for indexing
  let domain = '';
  try {
    domain = new URL(data.website).hostname;
  } catch {
    domain = data.website || '';
  }

  const syncItem = {
    id: data.id || undefined,
    websiteDomain: domain,
    ciphertext,
    iv,
    updatedAt: new Date().toISOString(),
  };

  // Sync to server
  const result = await authenticatedRequest('/vault/sync', {
    method: 'POST',
    body: JSON.stringify({ items: [syncItem] }),
  });

  // Update local cache
  const vaultResp = await authenticatedRequest('/vault');
  await cacheVault(vaultResp.items);

  return { success: true, synced: result.synced };
}

async function handleDeleteCredential(id) {
  const session = await getSession();
  if (!session) throw new Error('Vault is locked. Please log in.');

  resetAutoLock();

  await authenticatedRequest(`/vault/item/${id}`, { method: 'DELETE' });

  // Update local cache
  try {
    const vaultResp = await authenticatedRequest('/vault');
    await cacheVault(vaultResp.items);
  } catch {
    // Remove from local cache manually
    const cached = await getCachedVault();
    await cacheVault(cached.filter((item) => item.id !== id));
  }

  return { success: true };
}

async function handleAutofill(domain) {
  const session = await getSession();
  if (!session) return { credentials: [] };

  resetAutoLock();

  const { decrypt } = self.PassBoxCrypto;

  // Search cached vault for matching domain
  const encryptedItems = await getCachedVault();
  const matches = [];

  for (const item of encryptedItems) {
    if (item.websiteDomain && domain.includes(item.websiteDomain)) {
      try {
        const plaintext = await decrypt(session.encryptionKey, item.ciphertext, item.iv);
        const parsed = JSON.parse(plaintext);
        matches.push({
          id: item.id,
          username: parsed.username,
          password: parsed.password,
          website: parsed.website,
        });
      } catch {
        // Skip items that fail to decrypt
      }
    }
  }

  return { credentials: matches };
}

async function handleGeneratePassword(options = {}) {
  const { generatePassword } = self.PassBoxCrypto;
  const password = generatePassword(options.length || 20, options);
  return { password };
}

async function handleGetStatus() {
  const session = await getSession();
  return {
    isAuthenticated: !!session,
    email: session?.email || null,
  };
}

async function handleSavePrompt(message, sender) {
  // Store the pending credential for the popup to display
  const pending = {
    domain: message.domain,
    username: message.username,
    password: message.password,
    url: sender.tab?.url || '',
    timestamp: Date.now(),
  };

  await chrome.storage.session.set({ pendingCredential: pending });

  // Show a badge on the extension icon
  chrome.action.setBadgeText({ text: '!', tabId: sender.tab?.id });
  chrome.action.setBadgeBackgroundColor({ color: '#667eea', tabId: sender.tab?.id });

  return { success: true };
}

// ── Initialize ───────────────────────────────────────────────────────

// Set session storage access level
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
