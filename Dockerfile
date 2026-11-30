# syntax=docker/dockerfile:1.7
# Imagen única para el gateway y el upstream demo (cambia solo el comando).

FROM node:22-alpine AS base
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH
RUN corepack enable
WORKDIR /app
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./

FROM base AS build
RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --frozen-lockfile
COPY tsconfig.json tsconfig.build.json ./
COPY src src
COPY demo demo
RUN pnpm build

FROM base AS prod-deps
RUN --mount=type=cache,id=pnpm,target=/pnpm/store pnpm install --frozen-lockfile --prod

FROM node:22-alpine AS runtime
ENV NODE_ENV=production
WORKDIR /app
COPY --from=prod-deps /app/node_modules node_modules
COPY --from=build /app/dist dist
COPY package.json ./
# Destino de los checkpoints de auditoría (volumen propio, separado de la base).
RUN mkdir -p /anchors && chown node:node /anchors
USER node
EXPOSE 7400
HEALTHCHECK --interval=10s --timeout=3s --retries=5 CMD wget -qO- http://127.0.0.1:${PORT:-7400}/healthz >/dev/null || exit 1
CMD ["node", "--enable-source-maps", "dist/src/main/server.js"]
