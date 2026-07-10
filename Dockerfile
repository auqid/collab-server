FROM node:24-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src

RUN npm run build && npm prune --omit=dev

EXPOSE 1234

# Heroku sets $PORT dynamically. The collab server reads COLLAB_SERVER_PORT.
# Use shell form CMD so env vars are expanded at runtime.
CMD COLLAB_SERVER_PORT=${PORT:-1234} node dist/index.js

