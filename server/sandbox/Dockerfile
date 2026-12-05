FROM alpine:3.21

RUN apk add --no-cache \
    chromium \
    python3 \
    nss \
    freetype \
    harfbuzz \
    ca-certificates \
    ttf-freefont

RUN addgroup -g 10001 -S sandbox \
    && adduser -u 10001 -S -G sandbox -h /home/sandbox sandbox

WORKDIR /app
COPY --chown=10001:10001 sandbox_agent.py /app/sandbox_agent.py

ENV HOME=/tmp/sandbox-home \
    XDG_CACHE_HOME=/tmp/xdg-cache \
    XDG_CONFIG_HOME=/tmp/xdg-config \
    BB_LISTEN_HOST=0.0.0.0 \
    BB_LISTEN_PORT=8080

EXPOSE 8080
USER 10001:10001

ENTRYPOINT ["python3", "-u", "/app/sandbox_agent.py"]
