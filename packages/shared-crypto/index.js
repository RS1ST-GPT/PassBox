/**
 * @passbox/shared-crypto
 *
 * Isomorphic Web Crypto primitives for PassBox:
 *   - Zero-Knowledge PBKDF2 (600,000 iterations)
 *   - HMAC-SHA256 Context-Separated Key Splitting (Auth Token vs AES Encryption Key)
 *   - AES-256-GCM authenticated encryption/decryption with random 96-bit IVs
 *   - RFC 6238 / RFC 4226 Time-Based One-Time Password (TOTP) Authenticator
 *   - Anti-phishing strict domain matching (prevents subdomain/suffix spoofing)
 *   - High-entropy password generator & Diceware passphrase generator
 */

// Ensure Web Crypto API is accessible in both Node.js and browser contexts
const cryptoApi =
  typeof globalThis !== 'undefined' && globalThis.crypto
    ? globalThis.crypto
    : require('node:crypto').webcrypto;

const PBKDF2_ITERATIONS = 600_000;
const SALT_LENGTH = 32; // 256 bits
const IV_LENGTH = 12;   // 96 bits — recommended for AES-GCM
const KEY_LENGTH = 256;  // AES-256

// ── Utility helpers ──────────────────────────────────────────────────

function bufferToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBuffer(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBuffer(base64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(base64, 'base64'));
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// ── Domain Extraction & Strict Anti-Phishing Matching ────────────────

function extractDomain(urlOrHostname) {
  if (!urlOrHostname || typeof urlOrHostname !== 'string') return '';
  let str = urlOrHostname.trim().toLowerCase();

  // Support android:// app URIs from Google Password Manager exports
  if (str.startsWith('android://')) {
    const parts = str.replace('android://', '').split('/');
    const pkg = parts[0].split('@')[1] || parts[0];
    return pkg || str;
  }

  if (!str.includes('://')) {
    str = 'https://' + str;
  }

  try {
    const parsed = new URL(str);
    let host = parsed.hostname;
    if (host.startsWith('www.')) {
      host = host.slice(4);
    }
    return host;
  } catch {
    return urlOrHostname.toLowerCase().replace(/^www\./, '').split('/')[0].split(':')[0];
  }
}

function isDomainMatch(pageUrlOrHost, vaultUrlOrHost) {
  const pageHost = extractDomain(pageUrlOrHost);
  const vaultHost = extractDomain(vaultUrlOrHost);

  if (!pageHost || !vaultHost) return false;
  if (pageHost === vaultHost) return true;

  // Strict subdomain matching: e.g. "auth.google.com" ends with ".google.com"
  // Rejects "attackergoogle.com" or "google.com.evil.com"
  return pageHost.endsWith('.' + vaultHost);
}

// ── Key Derivation ───────────────────────────────────────────────────

function generateSalt() {
  const salt = cryptoApi.getRandomValues(new Uint8Array(SALT_LENGTH));
  return bufferToHex(salt);
}

async function deriveKeyMaterial(password, saltHex) {
  const encoder = new TextEncoder();
  const salt = hexToBuffer(saltHex);

  const baseKey = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  const keyMaterial = await cryptoApi.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    baseKey,
    512 // 64 bytes — will be split into auth + enc
  );

  return keyMaterial;
}

async function splitKeys(keyMaterial) {
  const encoder = new TextEncoder();

  const hmacKey = await cryptoApi.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const authRaw = await cryptoApi.subtle.sign(
    'HMAC',
    hmacKey,
    encoder.encode('passbox-auth')
  );
  const authToken = bufferToHex(authRaw);

  const encRaw = await cryptoApi.subtle.sign(
    'HMAC',
    hmacKey,
    encoder.encode('passbox-enc')
  );

  const encryptionKey = await cryptoApi.subtle.importKey(
    'raw',
    encRaw,
    { name: 'AES-GCM', length: KEY_LENGTH },
    true,
    ['encrypt', 'decrypt']
  );

  return { authToken, encryptionKey };
}

// ── AES-GCM Encryption / Decryption ─────────────────────────────────

async function encrypt(key, plaintext) {
  const encoder = new TextEncoder();
  const iv = cryptoApi.getRandomValues(new Uint8Array(IV_LENGTH));

  const encrypted = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(plaintext)
  );

  return {
    ciphertext: bufferToBase64(encrypted),
    iv: bufferToBase64(iv),
  };
}

async function decrypt(key, ciphertextB64, ivB64) {
  const ciphertext = base64ToBuffer(ciphertextB64);
  const iv = base64ToBuffer(ivB64);

  const decrypted = await cryptoApi.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decrypted);
}

// ── TOTP Authenticator (RFC 6238 / RFC 4226) ─────────────────────────

function base32ToBuffer(base32) {
  if (!base32) return new Uint8Array(0);
  const clean = base32.toUpperCase().replace(/[\s=-]/g, '');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const output = [];

  for (let i = 0; i < clean.length; i++) {
    const idx = alphabet.indexOf(clean[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
}

async function generateTOTP(secretBase32, timeStep = 30, digits = 6, timestamp = Date.now()) {
  const keyBytes = base32ToBuffer(secretBase32);
  if (keyBytes.length === 0) return '';

  const counter = Math.floor(timestamp / 1000 / timeStep);

  const counterBuffer = new ArrayBuffer(8);
  const view = new DataView(counterBuffer);
  const high = Math.floor(counter / 0x100000000);
  const low = counter & 0xffffffff;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const hmacKey = await cryptoApi.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const signature = await cryptoApi.subtle.sign('HMAC', hmacKey, counterBuffer);
  const sigBytes = new Uint8Array(signature);

  const offset = sigBytes[sigBytes.length - 1] & 0x0f;
  const code =
    ((sigBytes[offset] & 0x7f) << 24) |
    ((sigBytes[offset + 1] & 0xff) << 16) |
    ((sigBytes[offset + 2] & 0xff) << 8) |
    (sigBytes[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  return (code % mod).toString().padStart(digits, '0');
}

function getRemainingTOTPSeconds(timeStep = 30, timestamp = Date.now()) {
  return timeStep - (Math.floor(timestamp / 1000) % timeStep);
}

// ── Password & Passphrase Generators ─────────────────────────────────

const PASSPHRASE_WORDS = [
  'apple', 'anchor', 'arrow', 'badge', 'banner', 'beacon', 'breeze', 'bridge',
  'cabin', 'canyon', 'castle', 'cedar', 'cliff', 'cloud', 'copper', 'coral',
  'crater', 'crystal', 'dawn', 'desert', 'diamond', 'dolphin', 'dragon', 'drift',
  'eagle', 'ember', 'falcon', 'feather', 'forest', 'frost', 'galaxy', 'garden',
  'glacier', 'glade', 'granite', 'harbor', 'haven', 'hawk', 'horizon', 'island',
  'jasper', 'jungle', 'lagoon', 'lantern', 'laser', 'legacy', 'meadow', 'meteor',
  'mirage', 'monarch', 'mountain', 'nebula', 'oasis', 'ocean', 'orbit', 'orchid',
  'palace', 'panther', 'pebble', 'phoenix', 'pinnacle', 'planet', 'prairie', 'prism',
  'quartz', 'quiver', 'radar', 'rainbow', 'ranger', 'rapids', 'ravine', 'reef',
  'river', 'ruby', 'saddle', 'sail', 'sapphire', 'sequoia', 'shadow', 'shelter',
  'shield', 'sierra', 'silver', 'solstice', 'spark', 'summit', 'temple', 'thunder',
  'timber', 'topaz', 'trail', 'treasure', 'tundra', 'valley', 'vault', 'vessel',
  'voyage', 'wave', 'wild', 'willow', 'wind', 'winter', 'zenith', 'zephyr'
];

function generatePassword(length = 20, options = {}) {
  const {
    uppercase = true,
    lowercase = true,
    digits = true,
    symbols = true,
    excludeAmbiguous = false,
  } = options;

  let upperChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let lowerChars = 'abcdefghijklmnopqrstuvwxyz';
  let digitChars = '0123456789';
  let symbolChars = '!@#$%^&*()_+-=[]{}|;:,.<>?';

  if (excludeAmbiguous) {
    upperChars = upperChars.replace(/[IO]/g, '');
    lowerChars = lowerChars.replace(/[lo]/g, '');
    digitChars = digitChars.replace(/[01]/g, '');
    symbolChars = symbolChars.replace(/[|]/g, '');
  }

  let charset = '';
  const requiredChars = [];

  if (uppercase) {
    charset += upperChars;
    requiredChars.push(upperChars[cryptoApi.getRandomValues(new Uint8Array(1))[0] % upperChars.length]);
  }
  if (lowercase) {
    charset += lowerChars;
    requiredChars.push(lowerChars[cryptoApi.getRandomValues(new Uint8Array(1))[0] % lowerChars.length]);
  }
  if (digits) {
    charset += digitChars;
    requiredChars.push(digitChars[cryptoApi.getRandomValues(new Uint8Array(1))[0] % digitChars.length]);
  }
  if (symbols) {
    charset += symbolChars;
    requiredChars.push(symbolChars[cryptoApi.getRandomValues(new Uint8Array(1))[0] % symbolChars.length]);
  }

  if (charset.length === 0) {
    charset = lowerChars + upperChars + digitChars;
  }

  const randomValues = cryptoApi.getRandomValues(new Uint8Array(length));
  const passwordChars = [...requiredChars];

  for (let i = requiredChars.length; i < length; i++) {
    passwordChars.push(charset[randomValues[i] % charset.length]);
  }

  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = cryptoApi.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [passwordChars[i], passwordChars[j]] = [passwordChars[j], passwordChars[i]];
  }

  return passwordChars.join('');
}

function generatePassphrase(wordCount = 4, separator = '-', capitalize = true) {
  const words = [];
  const randomIndices = cryptoApi.getRandomValues(new Uint32Array(wordCount));

  for (let i = 0; i < wordCount; i++) {
    let word = PASSPHRASE_WORDS[randomIndices[i] % PASSPHRASE_WORDS.length];
    if (capitalize) {
      word = word.charAt(0).toUpperCase() + word.slice(1);
    }
    words.push(word);
  }

  return words.join(separator);
}

// ── Google Password Manager CSV Migration Parser ────────────────────

function parseCSV(text) {
  if (!text || typeof text !== 'string') return [];
  const clean = text.replace(/^\uFEFF/, '').trim();
  const lines = [];
  let row = [];
  let inQuotes = false;
  let currentVal = '';

  for (let i = 0; i < clean.length; i++) {
    const char = clean[i];
    const nextChar = clean[i + 1];

    if (char === '"') {
      if (inQuotes && nextChar === '"') {
        currentVal += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (char === ',' && !inQuotes) {
      row.push(currentVal.trim());
      currentVal = '';
    } else if ((char === '\r' || char === '\n') && !inQuotes) {
      if (char === '\r' && nextChar === '\n') {
        i++;
      }
      row.push(currentVal.trim());
      if (row.some((val) => val.length > 0)) {
        lines.push(row);
      }
      row = [];
      currentVal = '';
    } else {
      currentVal += char;
    }
  }

  if (currentVal.length > 0 || row.length > 0) {
    row.push(currentVal.trim());
    if (row.some((val) => val.length > 0)) {
      lines.push(row);
    }
  }

  return lines;
}

function parseGooglePasswordsCSV(csvText) {
  if (!csvText || typeof csvText !== 'string') return [];
  const rows = parseCSV(csvText);
  if (rows.length < 2) return [];

  const headers = rows[0].map((h) =>
    h.toLowerCase().trim().replace(/^["']|["']$/g, '').replace(/^\uFEFF/, '')
  );

  const nameIdx = headers.findIndex((h) => ['name', 'title', 'app', 'application', 'service', 'account name'].includes(h));
  const urlIdx = headers.findIndex((h) => ['url', 'website', 'uri', 'address', 'web', 'login url', 'site', 'domain'].includes(h));
  const userIdx = headers.findIndex((h) => ['username', 'login', 'user', 'email', 'user name', 'account', 'login name', 'id'].includes(h));
  const passIdx = headers.findIndex((h) => ['password', 'pass', 'pwd', 'credential', 'secret'].includes(h));
  const noteIdx = headers.findIndex((h) => ['note', 'notes', 'comment', 'comments', 'extra'].includes(h));

  const items = [];
  for (let i = 1; i < rows.length; i++) {
    const row = rows[i];
    const password = passIdx !== -1 ? row[passIdx] || '' : '';
    const username = userIdx !== -1 ? row[userIdx] || '' : '';
    let url = urlIdx !== -1 ? row[urlIdx] || '' : '';
    const name = nameIdx !== -1 ? row[nameIdx] || '' : '';
    const note = noteIdx !== -1 ? row[noteIdx] || '' : '';

    if (!password && !username) continue;

    if (url.startsWith('android://')) {
      const parts = url.replace('android://', '').split('/');
      const pkgPart = parts[0] ? parts[0].split('@')[1] || parts[0] : '';
      if (pkgPart) {
        url = pkgPart;
      }
    }

    const website = url || name || '';
    const notes = note || (name && name !== url ? `Imported: ${name}` : '');

    items.push({
      website,
      username,
      password,
      notes,
      itemType: 'login',
    });
  }

  return items;
}

// ── Universal Exports ────────────────────────────────────────────────

const PassBoxCrypto = {
  generateSalt,
  deriveKeyMaterial,
  splitKeys,
  encrypt,
  decrypt,
  generatePassword,
  generatePassphrase,
  generateTOTP,
  getRemainingTOTPSeconds,
  base32ToBuffer,
  extractDomain,
  isDomainMatch,
  parseGooglePasswordsCSV,
  bufferToHex,
  hexToBuffer,
  bufferToBase64,
  base64ToBuffer,
};

if (typeof self !== 'undefined') {
  self.PassBoxCrypto = PassBoxCrypto;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = PassBoxCrypto;
}
