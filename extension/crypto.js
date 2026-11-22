/**
 * PassBox — Client-Side Cryptography Module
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

  // Import the master password as a raw PBKDF2 key
  const baseKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveBits']
  );

  // Derive 512 bits of key material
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

  // Import key material as HMAC key for key splitting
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
    true, // extractable — needed to export as JWK for session storage
    ['encrypt', 'decrypt']
  );

  return { authToken, encryptionKey };
}

// ── AES-GCM Encryption / Decryption ─────────────────────────────────

/**
 * Encrypts a plaintext string using AES-256-GCM.
 * Generates a random 96-bit IV for each encryption operation.
 *
 * @param {CryptoKey} key - AES-GCM-256 encryption key
 * @param {string} plaintext - Data to encrypt (typically a JSON string)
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

// ── Password Generator ───────────────────────────────────────────────

/**
 * Generates a cryptographically secure random password.
 *
 * @param {number} length - Desired password length (default: 20)
 * @param {Object} options - Character set options
 * @param {boolean} options.uppercase - Include uppercase letters (default: true)
 * @param {boolean} options.lowercase - Include lowercase letters (default: true)
 * @param {boolean} options.digits - Include digits (default: true)
 * @param {boolean} options.symbols - Include symbols (default: true)
 * @returns {string} Generated password
 */
function generatePassword(length = 20, options = {}) {
  const {
    uppercase = true,
    lowercase = true,
    digits = true,
    symbols = true,
  } = options;

  let charset = '';
  if (uppercase) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  if (lowercase) charset += 'abcdefghijklmnopqrstuvwxyz';
  if (digits) charset += '0123456789';
  if (symbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

  if (charset.length === 0) {
    charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  }

  const randomValues = crypto.getRandomValues(new Uint8Array(length));
  let password = '';

  for (let i = 0; i < length; i++) {
    password += charset[randomValues[i] % charset.length];
  }

  return password;
}

// ── Export for use in service worker ──────────────────────────────────
// In MV3 service workers, we use importScripts() to load this file,
// so we attach functions to the global scope.

if (typeof self !== 'undefined') {
  self.PassBoxCrypto = {
    generateSalt,
    deriveKeyMaterial,
    splitKeys,
    encrypt,
    decrypt,
    generatePassword,
    bufferToHex,
    hexToBuffer,
    bufferToBase64,
    base64ToBuffer,
  };
}
