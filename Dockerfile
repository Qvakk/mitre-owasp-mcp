# Stage 1: Build
FROM node:22-alpine AS builder

WORKDIR /app

COPY package*.json ./
COPY tsconfig.json ./

RUN npm install

COPY src ./src
RUN npm run build

# Stage 2: Production
FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production

COPY package*.json ./

# Only install production dependencies
RUN npm install --only=production

COPY --from=builder /app/build ./build
COPY security-sources.csv ./

# Security: Run as non-privileged user
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001 && \
    chown -R nodejs:nodejs /app

USER nodejs

# MCP servers on Stdio don't strictly need EXPOSE but good for documentation
EXPOSE 8080

CMD ["node", "build/index.js"]
