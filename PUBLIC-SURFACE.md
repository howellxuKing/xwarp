# Public registration and subscription surface

XWarp is a registration-then-admin-quota panel. Users may register, and an administrator still assigns quota and expiry. Subscription and registration URLs must not reveal the admin panel port or an admin path.

The external split is:

| Surface | Who uses it | External port | Backend |
|---|---|---|---|
| Admin panel | Operators and signed-in management | Existing panel port, unchanged (50240 in current installs) | Admin API, loopback `127.0.0.1:8081` by default |
| Registration and subscription | Anonymous users and Clash clients | HTTPS 443 on the same domain | Public API, loopback `127.0.0.1:8083`, only when enabled |

Node ports, protocol settings, registration quota, and registration expiry are not part of this split.

## Settings

`config/gateway.json` (in the container, `/tpdata/trojan-panel/config/gateway.json`) is the shared file xwarp-install already writes. This backend reads only:

| Field | Meaning |
|---|---|
| `subscription_base` | Public origin for registration and subscription. Use `https://aa.xwarp.me` with no port, no path, no userinfo, and no query. `https://aa.xwarp.me:443` is accepted and normalized to the same origin. |
| `subscription_port` | Must be `443` or omitted once `subscription_base` is set. Any other port is rejected. |
| `panel_port` | Existing admin HTTPS port. It is used only to reject a public origin that collides with the panel. It is never copied into a subscription or registration URL. |
| `panel_path` | Admin path prefix, `/` or `/p-…/`. It is never copied into a public URL. |

Certificate paths in that file are ignored. They are not returned by any API.

Environment variables override the file when they are non-empty:

| Variable | Effect |
|---|---|
| `XWARP_GATEWAY_FILE` | Alternate path to `gateway.json`. Default `config/gateway.json`. |
| `XWARP_SUBSCRIPTION_BASE_URL` | Overrides `subscription_base`. |
| `XWARP_SUBSCRIPTION_PORT` | Overrides `subscription_port`. |
| `XWARP_PANEL_PORT` | Overrides `panel_port`. |
| `XWARP_PANEL_PATH` | Overrides `panel_path`. |
| `XWARP_PUBLIC_LISTEN` | `1` starts the public listener. Unset or any other value leaves it off. |
| `XWARP_PUBLIC_BIND` | Loopback only. Default `127.0.0.1`. `0.0.0.0` is rejected. |
| `XWARP_PUBLIC_PORT` | Loopback public API port. Default `8083`. Must be 1024–65535 and must not be the admin API port or 443. |

An empty `subscription_base` keeps today's relative subscription path (`/api/auth/subscribe/<token>`). The current UI resolves that against the panel origin, so the panel port remains visible until the base is set. A base that is present but not a 443 https origin does not fall back to that relative path: link issuance fails closed and the error does not echo the rejected value.

## URLs this backend issues

Once the base is valid:

- Subscription: `https://aa.xwarp.me/api/auth/subscribe/<token>`
- Registration page: `https://aa.xwarp.me/register`

Neither URL contains `:50240`, an explicit `:443`, or `panel_path`.

`GET /api/auth/setting` (anonymous) adds:

- `publicOrigin`: `https://aa.xwarp.me`, or `""` when the origin is unset or rejected
- `registerUrl`: `https://aa.xwarp.me/register`, or `""`

`registerEnable`, `registerQuota`, `registerExpireDays`, and `captchaEnable` are unchanged. Quota and expiry are still not applied as an automatic grant of traffic; the existing registration policy stays in force.

`GET /api/account/clashSubscribe` and `GET /api/account/clashSubscribeForSb` return that absolute subscription URL in `data` when the origin is ready. The subscription body still injects the PROXY, AUTO, and FALLBACK groups and the saved `clashDirectDomains` / `clashProxyDomains` lists.

Authenticated `GET /api/security/status` reports `subscriptionBase` (the normalized origin, never the raw rejected value), `registerUrl`, and `publicSurfaceReady`.

## Routing

The public listener mounts only:

- `GET /api/auth/health` → 204
- `POST /api/auth/register`
- `GET /api/auth/setting`
- `GET /api/auth/subscribe/:token`
- `GET /api/auth/generateCaptcha` (a trailing slash is allowed so the current UI redirect still works)
- `GET /api/image/logo`

A request middleware on that listener returns 404 for everything else, including if a handler is later registered by mistake. These are admin routes and must not answer on 443:

- `POST /api/auth/login`
- `/api/auth/entry/open` and `/api/auth/entry/verify`
- `/api/account/*`, `/api/node/*`, `/api/system/*`, `/api/security/*`
- any path under `panel_path`

The admin listener on 8081 still serves registration and subscription so an image upgrade does not turn them off before the proxy is updated. Login and the rest of the management API stay only on that listener.

## Upgrade an existing server

This does not require a reinstall or a node-port change.

1. Upgrade the backend image. With no public origin configured, subscription links stay relative and the public listener stays off.
2. In xwarp-install, point external 443 at the public allowlist below and set `XWARP_PUBLIC_LISTEN=1` on the backend container. Keep the panel on its current port, proxying to `127.0.0.1:8081`.
3. Set `subscription_base` to `https://<domain>` and `subscription_port` to `443`. Do this after 443 answers the allowlist, or clients will be given a 443 URL before the proxy serves it. Menu 26 already writes this base when the subscription port is 443; confirm the value does not contain the panel port or a path.
4. Restart the backend. New and rotated subscription links no longer contain the panel port. `registerUrl` becomes the 443 registration page.

Do not publish container images or deploy from this repository's change alone. xwarp-install owns the proxy and the image rollout.

## Leftover work in xwarp-install

`tools/gateway.py` already writes `subscription_base` and keeps subscription on 443, but the 443 vhost only proxies `/api/auth/subscribe/` to the admin backend (`127.0.0.1:8081`) and returns 404 for every other `/api/` path. Change that vhost, without moving the panel off its saved port:

- Proxy the allowlist above to `http://127.0.0.1:8083` (or `XWARP_PUBLIC_PORT`), not to 8081.
- Keep `location /` as the camouflage site.
- Serve the registration page at `/register` on 443. Do not alias the admin SPA (`/tpdata/trojan-panel-ui/`) on 443. A leaked subscription URL must not be able to open the management UI by using the same origin.
- Keep returning 404 for `/api/auth/subscribe/` on the panel port, as the generated gateway does today.
- Pass `XWARP_PUBLIC_LISTEN=1` into the `trojan-panel` container. Leave `XWARP_PUBLIC_BIND` at `127.0.0.1`. Do not open 8083 in the host firewall.
- Caddy installs that only redirect port 80 to the panel port need a 443 site for this allowlist. Do not move the panel listener. This is an in-place proxy edit, not a reinstall.
- Do not change node listen ports, MariaDB, Redis, or protocol settings.

## Leftover work in xwarp-ui

Subscribe copy already does `new URL(response.data, window.location.origin)`. An absolute `https://<domain>/api/auth/subscribe/<token>` is preserved, so those handlers do not need a port change. Do not prefix the panel origin when `response.data` is absolute.

`GET /api/auth/setting` is already loaded by the login and register pages. When `registerUrl` is a non-empty `https` URL with no explicit port:

- `src/views/login/index.vue` must use that absolute URL instead of `<router-link to="/register">`.
- The page served at `https://<domain>/register` must call `/api/auth/register`, `/api/auth/setting`, and `/api/auth/generateCaptcha/` on that same 443 origin. It must not set `window.__XWARP_BASE__` to the panel path, must not link to the panel origin, and must not show the panel port. After success, do not send the user to the admin login URL. Quota, expiry, the generated password, and the save-confirmation screen stay as in `REGISTRATION-POLICY.md`.

Until that UI change ships, the in-panel login page still links to `/register` on the panel port. The backend contract is `registerUrl`; the panel is not the registration surface once `registerUrl` is set.
