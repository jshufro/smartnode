# Rocket Pool Node State UI

Static viewer for the Smartnode HTTP API route `GET /api/network/statefornode`.

## Local use

Serve this folder with any static file server, then open it in a browser:

```bash
npx --yes serve .
# or: python3 -m http.server 5173
```

Defaults:

- API URL: `http://localhost:8280` (cookie `rp_api_url`)
- Bearer token: empty (cookie `rp_api_token`)
- Auto-refresh: 30 seconds (cookie `rp_refresh_secs`)

Use the **API**, **Token**, and **Refresh** buttons to change settings. Values persist in cookies on this origin.

The Smartnode API includes CORS headers so this UI can run on another origin (Cloudflare Pages / GitHub Pages) while calling your node API.

## Deploy to Cloudflare Pages

1. Push this folder (or the whole repo) to Git.
2. In Cloudflare Pages: **Create project** → connect the repo.
3. Build settings:
   - **Build command:** _(leave empty)_
   - **Build output directory:** `rocketpool-ui` (if deploying from the smartnode repo root) or `.` if this folder is the project root.
4. Deploy. Open the site, set your Smartnode API URL and bearer token.

## Deploy to GitHub Pages

1. Put this folder on a branch (or use `/docs` / Actions).
2. In repo **Settings → Pages**, set the source to the folder that contains `index.html`.
3. After publish, open the site and configure API URL + token.

If the API is only reachable on your LAN/`localhost`, open the UI from a machine that can reach that API (or expose the Smartnode API with auth and point the UI at that URL).
