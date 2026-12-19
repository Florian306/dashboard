FROM node:22-alpine

WORKDIR /app

COPY server.mjs projects.json ./
COPY public ./public

RUN mkdir -p /data

ENV NODE_ENV=production
ENV PORT=3000

EXPOSE 3000

CMD ["node", "server.mjs"]
