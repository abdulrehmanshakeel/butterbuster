# ButterBuster Disposable Cloud Sandbox (`server/sandbox/`)

Hardened, non-root, read-only Alpine Linux Remote Browser Isolation container streaming viewport frames and forwarding user input over an authenticated WebSocket (`ws://127.0.0.1:<port>/ws?token=<token>`).

## Build Image (When Docker Desktop / Docker Engine Is Available)

```bash
docker build -t butterbuster-sandbox:latest server/sandbox
```

## Security Hardening Flags Applied Automatically by `butterbuster-core`

- `--rm` + immediate `docker rm -f <id>` on tab close or Destroy Sandbox
- `--read-only` root filesystem with bounded `--tmpfs /tmp:rw,noexec,nosuid,size=128m`
- `--user 10001:10001` non-root execution
- `--cap-drop=ALL` & `--security-opt=no-new-privileges:true`
- `--pids-limit=128`, `--memory=512m`, `--cpus=1.0`
- WebRTC disabled (`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`)

When Docker is not present locally (e.g., Windows dev/CI before Phase 7), `butterbuster-core` falls back cleanly to `SandboxMode::LoopbackMock` so the Desktop Sandbox Viewer UI and integration tests run end-to-end.
