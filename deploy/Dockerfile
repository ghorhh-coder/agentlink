# Multi-stage minimal non-root image for self-hosted AgentLink signaling (+ optional blind E2EE relay).
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci
COPY src ./src
COPY bin ./bin
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY --from=build /app/bin ./bin
COPY LICENSE SECURITY.md ./
USER node
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s CMD wget -qO- http://127.0.0.1:8787/healthz || exit 1
CMD ["node", "bin/agentlink.mjs", "signal", "--host", "0.0.0.0", "--port", "8787"]
