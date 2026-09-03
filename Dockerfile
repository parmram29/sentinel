# ============================================================================
#  SENTINEL - production image
# ============================================================================
#
#  THREE STAGES, AND THE REASON IS THE FINAL SIZE AND THE FINAL RISK
#    deps     install every dependency, devDependencies included
#    build    turn the React source into static files with Vite
#    runtime  install production dependencies only, copy in dist, drop root
#
#    The devDependencies and the source of the front end stay behind in the
#    earlier stages. They never reach the machine that faces the internet.
#
#  NOTHING IS INSTALLED WITH apt, AND THAT IS THE POINT
#    The first draft of this file ran `apt-get install python3 make g++` in
#    the build stage, on the assumption that argon2 is a native addon that
#    needs compiling. It is a native addon, but it is built with prebuildify
#    and ships N-API binaries for linux-x64 (glibc AND musl) inside the
#    package. `npm ci` unpacks one and node-gyp-build loads it. There is
#    nothing to compile.
#
#    A second draft installed curl for the HEALTHCHECK. Node 22 has a global
#    fetch, so that was not needed either.
#
#    Both layers are gone, which means this image adds no packages to its base
#    at all. A container running a security auditing tool with a C compiler
#    and an HTTP client inside it is handing tools to whoever finds a way to
#    run a command in it - and every package added is another thing a scanner
#    will report a CVE against later.
#
#  WHY THE SERVER IS NOT COMPILED
#    The client is built (Vite emits static files). The server runs from
#    TypeScript through tsx, which is a regular dependency, not a dev one.
#    That is a deliberate trade: it keeps the deployed code identical to the
#    code in the repository, so a stack trace in production names a real line
#    in a real file rather than a position in a bundle. The cost is a few
#    hundred milliseconds at boot, once.
#
#  PINNED BY DIGEST, NOT BY TAG
#    `node:22-bookworm-slim` is a moving target - the same tag is a different
#    image next month. A digest is the image, exactly, for ever. Update it
#    deliberately when you want the security patches, rather than discovering
#    them because a build broke.
#
#      docker pull node:22-bookworm-slim
#      docker image inspect node:22-bookworm-slim --format '{{index .RepoDigests 0}}'

# ---------------------------------------------------------------------------
# 1. deps - the full install
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5 AS deps

WORKDIR /app

# package files first, source second. Docker caches per layer, so this layer
# is only rebuilt when the dependencies actually change - not on every edit to
# a component. It turns a three minute rebuild into a five second one.
COPY package.json package-lock.json ./

# `npm ci`, not `npm install`: exactly what the lockfile says, and a hard
# failure if package.json and the lockfile disagree. The same rule CI uses.
RUN npm ci

# ---------------------------------------------------------------------------
# 2. build - the front end
# ---------------------------------------------------------------------------
FROM deps AS build

WORKDIR /app
COPY . .

# Emits dist/. NODE_ENV is deliberately NOT set to production here: npm treats
# it as "skip devDependencies", and vite, tailwind and the react plugin are
# all devDependencies. Setting it would break the build it is meant to help.
RUN npm run build

# ---------------------------------------------------------------------------
# 3. runtime - what actually ships
# ---------------------------------------------------------------------------
FROM node:22-bookworm-slim@sha256:83f487e0a63425e5b4d146fb5e5be574bcbe1b7b843d3ebafdd95eaf7767a7e5 AS runtime

ENV NODE_ENV=production
WORKDIR /app

# A FRESH INSTALL, NOT A COPY FROM `deps`.
#
# --omit=dev is the step that removes vite, vitest, typescript, tailwind and
# the rest - most of node_modules - and it is why create-app.ts imports vite
# dynamically inside its development branch. A static import there would make
# this image fail to boot with ERR_MODULE_NOT_FOUND.
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

# The built front end, from stage 2.
COPY --from=build /app/dist ./dist

# The server, and only the server. The .dockerignore keeps tests, design
# files, docs and the reference PDFs out of the context entirely.
COPY server.ts tsconfig.json ./
COPY src ./src
COPY scripts ./scripts
COPY db ./db

# ---------------------------------------------------------------------------
# Drop root
# ---------------------------------------------------------------------------
# The node image already ships an unprivileged `node` user. This process never
# writes to the filesystem and binds a high port, so it has no use for root -
# and a container escape from root is a materially worse day than a container
# escape from uid 1000.
USER node

EXPOSE 3000

# LIVENESS, not readiness - note ?probe=live.
#
# This asks "is the process answering", nothing more. Pointing it at the
# readiness form instead would mean a database outage marks the container
# unhealthy, Docker restarts it, and the restart does not bring PostgreSQL
# back. Restarting is the right answer to a wedged process and the wrong
# answer to a sick dependency. See src/server/07-routes/health.ts.
#
# node -e rather than curl, so the image needs no HTTP client of its own. A
# non-2xx status must throw, because fetch resolves happily on a 503 and a
# healthcheck that treats every answer as healthy checks nothing.
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health?probe=live').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

# Exec form, and no `npm start` wrapper. An `npm` parent would receive SIGTERM
# and not reliably pass it on, so the drain in 8.4 would never run and every
# deploy would kill in-flight audits between their hold and their charge.
# This way tsx is PID 1 and the signal arrives where it is handled.
CMD ["node", "--import", "tsx", "server.ts"]
