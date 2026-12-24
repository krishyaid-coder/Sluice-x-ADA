FROM node:22-bookworm-slim
WORKDIR /app
COPY gateway/package.json gateway/package-lock.json* ./gateway/
WORKDIR /app/gateway
RUN npm install --omit=dev
COPY gateway/src ./src
COPY fixtures /app/fixtures
ENV FIXTURES_DIR=/app/fixtures
ENV ADAP_SIGNING_KEY=/app/fixtures/demo-signing.pem
ENV TRACE_PATH=/traces/gateway.jsonl
EXPOSE 5050
CMD ["node", "--experimental-strip-types", "src/index.ts"]
