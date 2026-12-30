// Local test server, reachable only from this computer.
//   node tools/dev-server.mjs          PIN instead of Face ID, separate test database
//   node tools/dev-server.mjs --real   the published passkey code (Touch ID, or Chrome's own PIN)
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const real = process.argv.includes('--real');
// Separate ports, so the service worker of --real never serves cached files to test mode.
const port = Number(process.env.PORT ?? (real ? 8322 : 8321));
const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.webmanifest': 'application/manifest+json',
};

createServer(async (request, response) => {
  try {
    let { pathname } = new URL(request.url, 'http://localhost');
    pathname = path.posix.normalize(decodeURIComponent(pathname));
    if (pathname === '/') pathname = '/index.html';
    if (pathname === '/authenticator.js' && !real) pathname = '/dev/authenticator.js';
    const type = TYPES[path.extname(pathname)];
    if (!type || pathname.includes('/.')) throw new Error('Not served');
    const body = await readFile(path.join(root, pathname));
    response.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-store' }).end(body);
  } catch {
    response.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
  }
}).listen(port, '127.0.0.1', () => {
  console.log(`Vault (${real ? 'real passkeys' : 'TEST MODE, PIN'}): http://localhost:${port}`);
});
