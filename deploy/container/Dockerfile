# Build it from the root of this repo, which is the build context:
#   docker build -f deploy/container/Dockerfile -t valet .

FROM node:26-alpine AS build
WORKDIR /build
COPY package.json package-lock.json ./
# No install scripts: the bundler needs none, and a test-only package would otherwise compile here.
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
COPY deploy/container/server.ts ./deploy/container/server.ts
RUN npm run build:container

FROM node:26-alpine
# The server is one file, and the database it uses is the SQLite inside Node. Nothing else is
# installed, so there is nothing else in the image to keep up to date.
ENV NODE_ENV=production \
    PORT=8080 \
    VALET_DATA=/data \
    VALET_CONFIG=/config/valet.config.json
COPY --from=build /build/deploy/container/dist/server.mjs /app/server.mjs
RUN mkdir /data /config && chown node:node /data
USER node
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + process.env.PORT + '/healthz').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "/app/server.mjs"]
CMD ["serve"]
