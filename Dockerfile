FROM node:20-alpine

WORKDIR /app

# Install production dependencies
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev || npm install --omit=dev

# Copy app source
COPY server.js ./
COPY lib ./lib
COPY public ./public
COPY scripts ./scripts

# Ensure runtime directories exist (mount persistent volumes here in production!)
RUN mkdir -p data private_pdfs uploads

ENV NODE_ENV=production
ENV PORT=3000
EXPOSE 3000

CMD ["node", "server.js"]
