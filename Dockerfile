# syntax=docker/dockerfile:1
FROM node:20-slim AS builder

WORKDIR /app

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install --no-audit --no-fund; fi

COPY . .
RUN npm run build

FROM node:20-slim AS runner

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000

COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev --no-audit --no-fund; fi && npm cache clean --force

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/app ./app
COPY --from=builder /app/test_configs ./test_configs
COPY --from=builder /app/public ./public
COPY --from=builder /app/metadata.json ./metadata.json
COPY --from=builder /app/.env.example ./.env.example
COPY --from=builder /app/firebase-applet-config.json* ./

RUN mkdir -p /app/data /app/logs && chown -R node:node /app
USER node

EXPOSE 3000

CMD ["node", "dist/server.js"]
