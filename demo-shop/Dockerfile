# ASVA DEMO SERVICE: intentionally vulnerable. Runs only in the throwaway kind cluster of promote.yaml.
FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY server.js ./
# numeric, so Kubernetes can verify runAsNonRoot
USER 1000
EXPOSE 8080
CMD ["node", "server.js"]
