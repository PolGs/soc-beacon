FROM node:24-alpine AS web
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web web
# For a folder instead of a whole host name: docker build --build-arg BASE_PATH=/cases/ . The proxy in front has to remove the folder.
ARG BASE_PATH=/
RUN npx vite build web --base=$BASE_PATH

FROM node:24-alpine
WORKDIR /app
ENV NODE_ENV=production DATA_DIR=/data
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx && mkdir /data && chown node:node /data
COPY server server
COPY agents agents
COPY --from=web /app/web/dist web/dist
USER node
VOLUME /data
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD wget -qO- http://127.0.0.1:${PORT:-3000}/api/health >/dev/null || exit 1
CMD ["node", "server/main.ts"]
