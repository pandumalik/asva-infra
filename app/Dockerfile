FROM node:20-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
# writable: run events and PDF reports (mounted as a volume on the VM)
RUN mkdir -p data/events data/report && chown -R node:node data
USER node
EXPOSE 8080
CMD ["node", "server.js"]
