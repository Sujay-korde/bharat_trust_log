# BTL Verifier PWA (TB-4) — Static Offline-First Build
# Serves dist/ on 127.0.0.1:4173 with strict CSP headers (connect-src 'self').
# Note: Docker daemon is not required for local native Vite dev/preview.

FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 4173
CMD ["nginx", "-g", "daemon off;"]
