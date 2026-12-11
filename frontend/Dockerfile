FROM node:22-alpine AS build

WORKDIR /workspace/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
COPY backend/app/data/mock_data.json /workspace/backend/app/data/mock_data.json
COPY backend/app/data/attack_v14_techniques.json /workspace/backend/app/data/attack_v14_techniques.json

ARG VITE_KEYCLOAK_URL=http://localhost:8081
ARG VITE_KEYCLOAK_REALM=cybercore
ARG VITE_KEYCLOAK_CLIENT_ID=cybercore-web
ARG VITE_AUTH_MODE=oidc
ARG VITE_DEMO_USERNAME=demo-user
ARG VITE_DEMO_ROLES=
ENV VITE_KEYCLOAK_URL=$VITE_KEYCLOAK_URL \
    VITE_KEYCLOAK_REALM=$VITE_KEYCLOAK_REALM \
    VITE_KEYCLOAK_CLIENT_ID=$VITE_KEYCLOAK_CLIENT_ID \
    VITE_AUTH_MODE=$VITE_AUTH_MODE \
    VITE_DEMO_USERNAME=$VITE_DEMO_USERNAME \
    VITE_DEMO_ROLES=$VITE_DEMO_ROLES
RUN npm run build

FROM nginx:1.27-alpine
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /workspace/frontend/dist /usr/share/nginx/html

EXPOSE 80
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --quiet --spider http://127.0.0.1/ || exit 1
