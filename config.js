/**
 * Frontend runtime configuration.
 *
 * Loaded before the main app script (see <script src="/config.js"> in index.html).
 * Sets window.__API_URL__ — the base URL of the Node backend (server.js).
 *
 * Edit BACKEND_URL below to your public backend URL.
 * localhost is auto-detected so the same file works for local dev.
 *
 * Deploy layout:
 *   index.html + config.js  → Cloudflare Workers / Pages  (static)
 *   server.js + .env        → Render / Railway / Fly / VPS (Node)
 */
(function () {
  const BACKEND_URL = 'https://cast-iron.giziemelkamu2.workers.dev';   // ← change me

  const host = location.hostname;
  const isLocal =
    location.protocol === 'file:' ||
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '0.0.0.0';

  window.__API_URL__ = isLocal ? 'http://localhost:4000' : BACKEND_URL;
})();
