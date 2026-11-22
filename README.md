# PassBox 🔐

> **Zero-Knowledge Encrypted Password Manager**  
> All cryptographic operations happen exclusively on the client device using native Web Crypto APIs (`PBKDF2`, `AES-256-GCM`, `HMAC-SHA256`). The server never receives, logs, or stores your master password or encryption keys.

---

## Monorepo Architecture

```
passbox/
├── packages/
│   ├── extension/     # Chrome/Firefox Manifest V3 Extension
│   ├── server/        # Express API, PostgreSQL & Prisma ORM
│   └── shared-crypto/ # Isomorphic Web Crypto primitives (PBKDF2, AES-GCM, HMAC, TOTP)
├── docker-compose.yml # Local PostgreSQL 16 service
└── package.json       # Monorepo root workspace configuration
```

---

## Cryptographic Design

```
                               ┌────────────────────────────────────────────────────────┐
                               │                    PassBox Client                      │
                               │                (Chrome Extension MV3)                  │
                               └──────────────────────────┬─────────────────────────────┘
                                                          │
                       Master Password + Random Salt      │
                                     │                    │
                           PBKDF2 (600k iterations)       │
                                     │                    │
                           512-bit Key Material           │
                                     │                    │
                   ┌─────────────────┴─────────────────┐  │
                   │                                   │  │
             HMAC("passbox-auth")              HMAC("passbox-enc")
                   │                                   │
               authToken                       AES-256-GCM Key
          (Sent to server via TLS)              (Kept strictly client-side)
                   │                                   │
                   │                           Encrypts / Decrypts
                   │                               Vault Items
                   ▼                                   ▼
        ┌─────────────────────┐             ┌─────────────────────┐
        │   PassBox Server    │◄────────────│  Opaque Ciphertext  │
        │  (Node.js/Express)  │  Sync API   │      + 96-bit IV    │
        └──────────┬──────────┘             └─────────────────────┘
                   │
              Bcrypt Hash
                   ▼
        ┌─────────────────────┐
        │  PostgreSQL Vault   │
        └─────────────────────┘
```

---

## Key Features

- **Zero-Knowledge Architecture**: The server stores only bcrypt-hashed auth tokens and opaque ciphertext blobs.
- **Client-Side Cryptography (`@passbox/shared-crypto`)**: Key derivation with PBKDF2 (600,000 iterations), HMAC-SHA256 key splitting, AES-256-GCM with fresh 96-bit IVs.
- **Integrated TOTP Authenticator**: Generates standard 6-digit 2FA codes (RFC 6238) with live countdown timers directly in the vault.
- **Anti-Phishing Autofill**: Strict domain & subdomain matching algorithm prevents spoofing attacks (e.g. `attackergoogle.com` or `google.com.evil.com`).
- **Multi-Account In-Page Selector**: Interactive dropdown menu anchored next to input fields when multiple accounts exist for a domain.
- **In-Page Save / Update Prompts**: Instant floating banner when submitting credentials.
- **Tombstone Sync Architecture**: Soft-deletion with timestamp-based conflict resolution prevents deleted items from resurrecting on offline sync.
- **Auto-Lock & Clipboard Protection**: Configurable inactivity lock timer (5m, 15m, 30m, 1h) and automatic clipboard clearing after 30 seconds.
- **Password & Passphrase Generator**: High-entropy passwords and Diceware-style passphrases with ambiguity filtering.

---

## Getting Started

### 1. Prerequisites
- [Node.js](https://nodejs.org/) (v18+)
- [Docker](https://www.docker.com/) (for PostgreSQL)

### 2. Start PostgreSQL
```bash
docker compose up -d
```

### 3. Setup Monorepo & Start Backend
```bash
# From the repository root
npm install
npm run db:generate
npm run db:migrate
npm run dev
```

### 4. Running Tests
```bash
# Run all unit and integration tests across workspace packages
npm test
```

### 5. Load Extension in Chrome
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Enable **Developer mode** (top right toggle).
3. Click **Load unpacked**.
4. Select the `packages/extension/` directory.
5. Click the PassBox icon in your toolbar, register an account, and start managing your credentials securely!
