const { test, describe } = require('node:test');
const assert = require('node:assert');
const {
  extractDomain,
  isDomainMatch,
  generatePassword,
  generatePassphrase,
  generateTOTP,
  getRemainingTOTPSeconds,
  base32ToBuffer,
  parseGooglePasswordsCSV,
  generateSalt,
  deriveKeyMaterial,
  splitKeys,
  encrypt,
  decrypt,
} = require('../../shared-crypto/index.js');

describe('PassBox Shared Crypto (@passbox/shared-crypto)', () => {
  describe('Anti-Phishing Domain Matching', () => {
    test('extractDomain normalizes protocols, paths, ports, and www', () => {
      assert.strictEqual(extractDomain('https://www.google.com/login'), 'google.com');
      assert.strictEqual(extractDomain('http://github.com:8080/path?query=1'), 'github.com');
      assert.strictEqual(extractDomain('sub.domain.example.com'), 'sub.domain.example.com');
      assert.strictEqual(extractDomain('www.bank.co.uk'), 'bank.co.uk');
    });

    test('isDomainMatch allows exact matches', () => {
      assert.strictEqual(isDomainMatch('https://github.com/login', 'github.com'), true);
      assert.strictEqual(isDomainMatch('github.com', 'https://www.github.com'), true);
    });

    test('isDomainMatch allows valid subdomains', () => {
      assert.strictEqual(isDomainMatch('https://accounts.google.com', 'google.com'), true);
      assert.strictEqual(isDomainMatch('https://gist.github.com/new', 'github.com'), true);
    });

    test('isDomainMatch REJECTS phishing substring and suffix attacks', () => {
      // Substring attack: attacker-bank.com vs bank.com
      assert.strictEqual(isDomainMatch('https://attacker-bank.com', 'bank.com'), false);
      assert.strictEqual(isDomainMatch('https://fakebank.com', 'bank.com'), false);

      // Trailing domain attack: bank.com.attacker.com vs bank.com
      assert.strictEqual(isDomainMatch('https://bank.com.attacker.com', 'bank.com'), false);
      assert.strictEqual(isDomainMatch('https://google.com.evil.co', 'google.com'), false);
    });
  });

  describe('RFC 6238 TOTP Authenticator', () => {
    test('base32ToBuffer correctly decodes Base32 string', () => {
      const bytes = base32ToBuffer('JBSWY3DPEHPK3PXP');
      assert.ok(bytes.length > 0);
    });

    test('generateTOTP produces 6-digit zero-padded numeric string', async () => {
      const secret = 'JBSWY3DPEHPK3PXP';
      const totp = await generateTOTP(secret, 30, 6, 1700000000000);
      assert.strictEqual(totp.length, 6);
      assert.match(totp, /^\d{6}$/);
    });

    test('getRemainingTOTPSeconds returns value between 1 and 30', () => {
      const remaining = getRemainingTOTPSeconds(30);
      assert.ok(remaining >= 1 && remaining <= 30);
    });
  });

  describe('Password & Passphrase Generators', () => {
    test('generatePassword creates specified length and character sets', () => {
      const pw = generatePassword(24, {
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
      });
      assert.strictEqual(pw.length, 24);
      assert.match(pw, /[A-Z]/);
      assert.match(pw, /[a-z]/);
      assert.match(pw, /[0-9]/);
      assert.match(pw, /[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]/);
    });

    test('generatePassword can exclude ambiguous characters', () => {
      for (let i = 0; i < 10; i++) {
        const pw = generatePassword(30, { excludeAmbiguous: true });
        assert.doesNotMatch(pw, /[1lI0Oo|]/);
      }
    });

    test('generatePassphrase creates hyphen-separated capitalized words', () => {
      const phrase = generatePassphrase(4, '-');
      const parts = phrase.split('-');
      assert.strictEqual(parts.length, 4);
      parts.forEach((word) => {
        assert.match(word, /^[A-Z][a-z]+$/);
      });
    });
  });

  describe('Web Crypto Key Derivation & AES-256-GCM', () => {
    test('AES-256-GCM encrypts and decrypts roundtrip correctly', async () => {
      const salt = generateSalt();
      assert.strictEqual(salt.length, 64);

      const keyMaterial = await deriveKeyMaterial('testMasterPassword123!', salt);
      const { authToken, encryptionKey } = await splitKeys(keyMaterial);

      assert.strictEqual(authToken.length, 64);
      assert.ok(encryptionKey);

      const secretPayload = JSON.stringify({
        username: 'alice@example.com',
        password: 'SuperSecretPassword999!',
        notes: 'Top secret note',
      });

      const { ciphertext, iv } = await encrypt(encryptionKey, secretPayload);
      assert.ok(ciphertext);
      assert.ok(iv);

      const decrypted = await decrypt(encryptionKey, ciphertext, iv);
      assert.strictEqual(decrypted, secretPayload);
      const parsed = JSON.parse(decrypted);
      assert.strictEqual(parsed.password, 'SuperSecretPassword999!');
    });
  });

  describe('Google Password Manager CSV Migration', () => {
    test('parseGooglePasswordsCSV accurately parses standard Chrome export', () => {
      const sampleCsv = `name,url,username,password,note
Google,https://accounts.google.com,alice@gmail.com,AlphaPass123!,primary personal
GitHub,https://github.com/login,alice_dev,DevSecret456!,
"Netflix, Inc.",https://netflix.com/login,family@home.com,"complex,pass with comma",shared with family
`;

      const items = parseGooglePasswordsCSV(sampleCsv);
      assert.strictEqual(items.length, 3);

      assert.strictEqual(items[0].website, 'https://accounts.google.com');
      assert.strictEqual(items[0].username, 'alice@gmail.com');
      assert.strictEqual(items[0].password, 'AlphaPass123!');
      assert.strictEqual(items[0].notes, 'primary personal');

      assert.strictEqual(items[1].website, 'https://github.com/login');
      assert.strictEqual(items[1].username, 'alice_dev');
      assert.strictEqual(items[1].password, 'DevSecret456!');

      assert.strictEqual(items[2].website, 'https://netflix.com/login');
      assert.strictEqual(items[2].password, 'complex,pass with comma');
      assert.strictEqual(items[2].notes, 'shared with family');
    });

    test('parseGooglePasswordsCSV handles UTF-8 BOM, Android URIs, and header aliases', () => {
      // Windows Chrome CSV export with UTF-8 BOM (\uFEFF)
      const bomCsv = '\uFEFF' + `Name,URL,Username,Password,Notes
Spotify,android://q84hj1k9@com.spotify.music/,spotify_user,MusicSecret789!,spotify mobile
Twitter,https://x.com,twitter_handle,TweetPass000!,
"App Without URL",,offline_user,OfflinePass111!,Local account only
`;

      const items = parseGooglePasswordsCSV(bomCsv);
      assert.strictEqual(items.length, 3);

      assert.strictEqual(items[0].website, 'com.spotify.music');
      assert.strictEqual(items[0].username, 'spotify_user');
      assert.strictEqual(items[0].password, 'MusicSecret789!');
      assert.ok(items[0].notes.includes('spotify mobile'));

      assert.strictEqual(items[1].website, 'https://x.com');
      assert.strictEqual(items[1].username, 'twitter_handle');

      assert.strictEqual(items[2].website, 'App Without URL');
      assert.strictEqual(items[2].username, 'offline_user');
      assert.strictEqual(items[2].password, 'OfflinePass111!');
    });

    test('parseGooglePasswordsCSV ignores invalid or empty entries', () => {
      const invalidCsv = `name,url,username,password,note
,,,
NoCredentials,https://empty.com,,,
`;
      const items = parseGooglePasswordsCSV(invalidCsv);
      assert.strictEqual(items.length, 0);
    });
  });
});
