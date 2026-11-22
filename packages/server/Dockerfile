# Multi-stage production Dockerfile for PassBox Server
FROM node:20-alpine AS builder

WORKDIR /app

# Copy root workspace manifests
COPY package.json package-lock.json* ./
COPY packages/shared-crypto/package.json ./packages/shared-crypto/
COPY packages/server/package.json ./packages/server/

# Install dependencies
RUN npm install --workspace=@passbox/server --workspace=@passbox/shared-crypto

# Copy source files
COPY packages/shared-crypto ./packages/shared-crypto
COPY packages/server ./packages/server

# Generate Prisma Client
WORKDIR /app/packages/server
RUN npx prisma generate

# ── Runner Stage ──────────────────────────────────────────────────────
FROM node:20-alpine AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000

# Copy node_modules and built packages from builder
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/packages/shared-crypto ./packages/shared-crypto
COPY --from=builder /app/packages/server ./packages/server

WORKDIR /app/packages/server

EXPOSE 3000

CMD ["node", "src/index.js"]
