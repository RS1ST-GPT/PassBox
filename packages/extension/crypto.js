/**
 * PassBox — Client-Side Cryptography & Security Module
 *
 * All cryptographic operations run exclusively in the browser using the
 * native Web Crypto API. The master password never leaves the device.
 *
 * Key Derivation Flow:
 *   masterPassword + salt  →  PBKDF2 (600k iterations)  →  512-bit key material
 *   key material + "passbox-auth"  →  HMAC-SHA256  →  authToken (sent to server)
 *   key material + "passbox-enc"   →  HMAC-SHA256  →  AES-256-GCM encryption key
 */

const PBKDF2_ITERATIONS = 600_000;
const SALT_LENGTH = 32; // 256 bits
const IV_LENGTH = 12;   // 96 bits — recommended for AES-GCM
const KEY_LENGTH = 256;  // AES-256

// ── Utility helpers ──────────────────────────────────────────────────

/**
 * Converts an ArrayBuffer to a hex string.
 */
function bufferToHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Converts a hex string to a Uint8Array.
 */
function hexToBuffer(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

/**
 * Converts an ArrayBuffer to a base64 string.
 */
function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Converts a base64 string to a Uint8Array.
 */
function base64ToBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// ── Domain Extraction & Strict Matching (Anti-Phishing) ───────────────

/**
 * Extracts and normalizes the hostname from any URL or string.
 * Strips protocol, port, and leading 'www.'.
 *
 * @param {string} urlOrHostname - URL or raw domain string
 * @returns {string} Normalized lowercase hostname
 */
function extractDomain(urlOrHostname) {
  if (!urlOrHostname || typeof urlOrHostname !== 'string') return '';
  let str = urlOrHostname.trim().toLowerCase();

  // Support android:// app URIs from Google Password Manager exports
  if (str.startsWith('android://')) {
    const parts = str.replace('android://', '').split('/');
    const pkg = parts[0].split('@')[1] || parts[0];
    return pkg || str;
  }

  // If missing protocol, prepend https:// for URL parsing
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

/**
 * Strictly verifies whether a page domain matches a stored vault domain.
 * Prevents subdomain phishing attacks (e.g. attacker-bank.com or bank.com.attacker.com).
 *
 * Rules:
 *   - Exact match: e.g. "github.com" === "github.com" -> true
 *   - Valid subdomain: e.g. "gist.github.com" ends with ".github.com" -> true
 *   - Phishing attempt: "attackergithub.com" or "github.com.evil.com" -> FALSE
 *
 * @param {string} pageUrlOrHost - Hostname/URL of the active web page
 * @param {string} vaultUrlOrHost - Hostname/URL stored in the vault entry
 * @returns {boolean} Whether the domain strictly matches
 */
function isDomainMatch(pageUrlOrHost, vaultUrlOrHost) {
  const pageHost = extractDomain(pageUrlOrHost);
  const vaultHost = extractDomain(vaultUrlOrHost);

  if (!pageHost || !vaultHost) return false;
  if (pageHost === vaultHost) return true;

  // Subdomain matching: pageHost must end with '.' + vaultHost
  // e.g. page = "auth.google.com", vault = "google.com" -> ".google.com" -> MATCH
  // e.g. page = "google.com.evil.com", vault = "google.com" -> does not end with ".google.com" -> NO MATCH
  return pageHost.endsWith('.' + vaultHost);
}

// ── Key Derivation ───────────────────────────────────────────────────

/**
 * Generates a cryptographically secure random salt.
 * @returns {string} Hex-encoded salt string
 */
function generateSalt() {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
  return bufferToHex(salt);
}

/**
 * Derives raw key material from the master password and salt using PBKDF2.
 * Produces 512 bits (64 bytes) of key material that will be split into
 * separate auth and encryption keys.
 *
 * @param {string} password - The user's master password
 * @param {string} saltHex - Hex-encoded salt string
 * @returns {Promise<ArrayBuffer>} 512-bit raw key material
 */
async function deriveKeyMaterial(password, saltHex) {
  const encoder = new TextEncoder();
  const salt = hexToBuffer(saltHex);

  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  const keyMaterial = await crypto.subtle.deriveBits(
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

/**
 * Splits 512-bit key material into two independent keys using HMAC-SHA256
 * with distinct context strings. This ensures the auth token and encryption
 * key are cryptographically unlinkable.
 *
 * @param {ArrayBuffer} keyMaterial - 512-bit raw key material from PBKDF2
 * @returns {Promise<{ authToken: string, encryptionKey: CryptoKey }>}
 */
async function splitKeys(keyMaterial) {
  const encoder = new TextEncoder();

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyMaterial,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  // Derive auth token: HMAC(keyMaterial, "passbox-auth")
  const authRaw = await crypto.subtle.sign(
    'HMAC',
    hmacKey,
    encoder.encode('passbox-auth')
  );
  const authToken = bufferToHex(authRaw);

  // Derive encryption key material: HMAC(keyMaterial, "passbox-enc")
  const encRaw = await crypto.subtle.sign(
    'HMAC',
    hmacKey,
    encoder.encode('passbox-enc')
  );

  // Import the derived bytes as an AES-GCM-256 CryptoKey
  const encryptionKey = await crypto.subtle.importKey(
    'raw',
    encRaw,
    { name: 'AES-GCM', length: KEY_LENGTH },
    true, // extractable for session storage
    ['encrypt', 'decrypt']
  );

  return { authToken, encryptionKey };
}

// ── AES-GCM Encryption / Decryption ─────────────────────────────────

/**
 * Encrypts a plaintext string using AES-256-GCM.
 * Generates a fresh random 96-bit IV for every encryption call.
 *
 * @param {CryptoKey} key - AES-GCM-256 encryption key
 * @param {string} plaintext - Data to encrypt (JSON string)
 * @returns {Promise<{ ciphertext: string, iv: string }>} Base64-encoded ciphertext and IV
 */
async function encrypt(key, plaintext) {
  const encoder = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoder.encode(plaintext)
  );

  return {
    ciphertext: bufferToBase64(encrypted),
    iv: bufferToBase64(iv),
  };
}

/**
 * Decrypts AES-256-GCM encrypted data.
 *
 * @param {CryptoKey} key - AES-GCM-256 encryption key
 * @param {string} ciphertextB64 - Base64-encoded ciphertext
 * @param {string} ivB64 - Base64-encoded initialization vector
 * @returns {Promise<string>} Decrypted plaintext string
 */
async function decrypt(key, ciphertextB64, ivB64) {
  const ciphertext = base64ToBuffer(ciphertextB64);
  const iv = base64ToBuffer(ivB64);

  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decrypted);
}

// ── TOTP Authenticator (RFC 6238 / RFC 4226) ─────────────────────────

/**
 * Decodes a Base32 string (standard RFC 3548 / RFC 4648) into a Uint8Array.
 */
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

/**
 * Generates an RFC 6238 Time-Based One-Time Password (TOTP).
 *
 * @param {string} secretBase32 - Base32 encoded TOTP secret
 * @param {number} timeStep - Step in seconds (default 30)
 * @param {number} digits - Output digits (default 6)
 * @param {number} timestamp - Unix timestamp in ms (default Date.now())
 * @returns {Promise<string>} 6-digit TOTP string
 */
async function generateTOTP(secretBase32, timeStep = 30, digits = 6, timestamp = Date.now()) {
  const keyBytes = base32ToBuffer(secretBase32);
  if (keyBytes.length === 0) return '';

  const counter = Math.floor(timestamp / 1000 / timeStep);

  // Convert counter to 8-byte big-endian ArrayBuffer
  const counterBuffer = new ArrayBuffer(8);
  const view = new DataView(counterBuffer);
  // High 32 bits and low 32 bits
  const high = Math.floor(counter / 0x100000000);
  const low = counter & 0xffffffff;
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const hmacKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );

  const signature = await crypto.subtle.sign('HMAC', hmacKey, counterBuffer);
  const sigBytes = new Uint8Array(signature);

  // Dynamic truncation (RFC 4226 section 5.4)
  const offset = sigBytes[sigBytes.length - 1] & 0x0f;
  const code =
    ((sigBytes[offset] & 0x7f) << 24) |
    ((sigBytes[offset + 1] & 0xff) << 16) |
    ((sigBytes[offset + 2] & 0xff) << 8) |
    (sigBytes[offset + 3] & 0xff);

  const mod = Math.pow(10, digits);
  return (code % mod).toString().padStart(digits, '0');
}

/**
 * Returns the number of seconds remaining until the current TOTP cycle expires.
 */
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

/**
 * Generates a cryptographically secure random password.
 *
 * @param {number} length - Desired password length (default: 20)
 * @param {Object} options - Character set options
 * @param {boolean} options.uppercase - Include uppercase letters (default: true)
 * @param {boolean} options.lowercase - Include lowercase letters (default: true)
 * @param {boolean} options.digits - Include digits (default: true)
 * @param {boolean} options.symbols - Include symbols (default: true)
 * @param {boolean} options.excludeAmbiguous - Exclude ambiguous characters (1, l, I, 0, O, o)
 * @returns {string} Generated password
 */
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
    requiredChars.push(upperChars[crypto.getRandomValues(new Uint8Array(1))[0] % upperChars.length]);
  }
  if (lowercase) {
    charset += lowerChars;
    requiredChars.push(lowerChars[crypto.getRandomValues(new Uint8Array(1))[0] % lowerChars.length]);
  }
  if (digits) {
    charset += digitChars;
    requiredChars.push(digitChars[crypto.getRandomValues(new Uint8Array(1))[0] % digitChars.length]);
  }
  if (symbols) {
    charset += symbolChars;
    requiredChars.push(symbolChars[crypto.getRandomValues(new Uint8Array(1))[0] % symbolChars.length]);
  }

  if (charset.length === 0) {
    charset = lowerChars + upperChars + digitChars;
  }

  const randomValues = crypto.getRandomValues(new Uint8Array(length));
  const passwordChars = [...requiredChars];

  for (let i = requiredChars.length; i < length; i++) {
    passwordChars.push(charset[randomValues[i] % charset.length]);
  }

  // Cryptographically shuffle the characters
  for (let i = passwordChars.length - 1; i > 0; i--) {
    const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1);
    [passwordChars[i], passwordChars[j]] = [passwordChars[j], passwordChars[i]];
  }

  return passwordChars.join('');
}

/**
 * Generates a Diceware-style passphrase composed of random dictionary words.
 *
 * @param {number} wordCount - Number of words (default: 4)
 * @param {string} separator - Separator between words (default: '-')
 * @param {boolean} capitalize - Capitalize each word (default: true)
 * @returns {string} Generated passphrase
 */
function generatePassphrase(wordCount = 4, separator = '-', capitalize = true) {
  const words = [];
  const randomIndices = crypto.getRandomValues(new Uint32Array(wordCount));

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

// ── Export for use in service worker & browser contexts ───────────────

if (typeof self !== 'undefined') {
  self.PassBoxCrypto = {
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
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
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
}
