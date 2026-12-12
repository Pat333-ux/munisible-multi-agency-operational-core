# Stage 1: Build TypeScript operational core
FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json* tsconfig.json ./
RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi

COPY src ./src
COPY tests ./tests
COPY database ./database

RUN npm run build && npm test

# Stage 2: Minimal production runtime
FROM node:22-alpine AS runtime

ENV NODE_ENV=production
ENV PORT=8080

WORKDIR /app

RUN addgroup -S munisible && adduser -S munisible -G munisible

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/database ./database

USER munisible

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/health || exit 1

CMD ["node", "dist/src/server.js"]
