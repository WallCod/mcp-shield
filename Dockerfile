# Stage 1: Build shield & SOC dashboard
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json tsconfig.base.json ./
COPY packages/shield/package.json packages/shield/
COPY packages/dashboard/package.json packages/dashboard/

RUN npm install

COPY packages/shield packages/shield
COPY packages/dashboard packages/dashboard

RUN npm run build

# Stage 2: Minimal non-root production image
FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=4010

COPY package.json ./
COPY packages/shield/package.json packages/shield/
RUN npm install --omit=dev -w packages/shield

COPY --from=builder /app/packages/shield/dist packages/shield/dist
COPY --from=builder /app/packages/dashboard/dist packages/dashboard/dist

USER node
EXPOSE 4010

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://localhost:4010/health || exit 1

CMD ["node", "packages/shield/dist/index.js"]
