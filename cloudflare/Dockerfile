# Kontajner pre Cloudflare Containers. Zostavuje sa z koreňa repozitára (build_context v wrangler.jsonc).
FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY src ./src
COPY cloudflare/start.mjs ./cloudflare/start.mjs
RUN mkdir /data && chown node:node /data
USER node
EXPOSE 3000 3001
CMD ["node", "cloudflare/start.mjs"]
