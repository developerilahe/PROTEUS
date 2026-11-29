import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';

const frontendDir = import.meta.dirname;
const frontendDistDir = path.resolve(frontendDir, 'dist');
const rootDistDir = path.resolve(frontendDir, '..', 'dist');

function runLogged(command, args, cwd, label) {
  console.log(`[serve] ${label}: ${command} ${args.join(' ')} (cwd=${cwd})`);
  const result = spawnSync(command, args, {
    cwd,
    encoding: 'utf8',
    env: process.env,
  });

  if (result.stdout) {
    process.stdout.write(result.stdout);
  }
  if (result.stderr) {
    process.stderr.write(result.stderr);
  }
  if (result.error) {
    console.error(`[serve] ${label} failed to spawn:`, result.error);
    return false;
  }
  if (result.status !== 0) {
    console.error(
      `[serve] ${label} exited with code ${result.status}${result.signal ? ` (signal ${result.signal})` : ''}`
    );
    return false;
  }
  return true;
}

function findViteExecutable() {
  const candidates = [
    path.resolve(frontendDir, 'node_modules', '.bin', 'vite'),
    path.resolve(frontendDir, 'node_modules', 'vite', 'bin', 'vite.js'),
    path.resolve(frontendDir, '..', 'node_modules', '.bin', 'vite'),
    path.resolve(frontendDir, '..', 'node_modules', 'vite', 'bin', 'vite.js'),
  ];
  return candidates.find((candidate) => fs.existsSync(candidate)) || null;
}

function resolveDistDir() {
  const candidates = [frontendDistDir, rootDistDir];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }

  console.warn('[serve] Built frontend distribution not found; attempting fallback build...');

  try {
    const localViteBin = path.resolve(frontendDir, 'node_modules', '.bin', 'vite');
    let viteExecutable = findViteExecutable();

    if (!fs.existsSync(localViteBin) && !viteExecutable) {
      console.warn('[serve] Vite executable not found; installing frontend dependencies...');
      runLogged(
        'npm',
        ['install', '--include=dev', '--no-audit', '--no-fund'],
        frontendDir,
        'install frontend dependencies'
      );
      viteExecutable = findViteExecutable();
    }

    if (viteExecutable && viteExecutable.endsWith('.js')) {
      runLogged(process.execPath, [viteExecutable, 'build'], frontendDir, 'build frontend distribution');
    } else if (viteExecutable) {
      runLogged(viteExecutable, ['build'], frontendDir, 'build frontend distribution');
    } else {
      runLogged('npm', ['run', 'build'], frontendDir, 'build frontend distribution');
    }
  } catch (err) {
    console.error('[serve] Unexpected error during fallback build:', err);
  }

  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'index.html'))) {
      return dir;
    }
  }

  console.error(
    `[serve] Failed to locate or build dist/index.html; starting HTTP server without static bundle (requests to / will return 503).`
  );
  return frontendDistDir;
}

const distDir = resolveDistDir();
const indexPath = path.join(distDir, 'index.html');
const host = process.env.HOST || '0.0.0.0';
const rawPort = Number(process.env.PORT);
const port = Number.isFinite(rawPort) && rawPort > 0 ? rawPort : 3000;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.glb': 'model/gltf-binary',
  '.gltf': 'model/gltf+json',
  '.bin': 'application/octet-stream',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function serveFile(req, res, filePath, cacheControl) {
  fs.stat(filePath, (statErr, stats) => {
    if (statErr || !stats.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Content-Length': stats.size,
      'Cache-Control': cacheControl,
      'X-Content-Type-Options': 'nosniff',
    });

    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    const stream = fs.createReadStream(filePath);
    stream.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      }
      res.end('Internal server error');
    });
    stream.pipe(res);
  });
}

const server = http.createServer((req, res) => {
  const method = req.method || 'GET';
  if (method !== 'GET' && method !== 'HEAD') {
    if ((req.url || '').startsWith('/api/')) {
      sendJson(res, 503, { detail: 'Backend API unavailable in static frontend runtime' });
      return;
    }
    res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Method not allowed');
    return;
  }

  let pathname = '/';
  try {
    const parsedUrl = new URL(req.url || '/', 'http://localhost');
    pathname = decodeURIComponent(parsedUrl.pathname);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad request');
    return;
  }

  if (pathname === '/healthz') {
    sendJson(res, 200, { status: 'ok' });
    return;
  }

  if (pathname.startsWith('/api/')) {
    sendJson(res, 503, { detail: 'Backend API unavailable in static frontend runtime' });
    return;
  }

  const relativePath = pathname.replace(/^\/+/, '');
  const candidatePath = path.resolve(distDir, relativePath);

  if (candidatePath !== distDir && !candidatePath.startsWith(distDir + path.sep)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  fs.stat(candidatePath, (err, stats) => {
    if (!err && stats.isFile()) {
      const isHashedAsset = pathname.startsWith('/assets/');
      const cacheControl =
        candidatePath === indexPath
          ? 'no-cache'
          : isHashedAsset
            ? 'public, max-age=31536000, immutable'
            : 'public, max-age=3600';
      serveFile(req, res, candidatePath, cacheControl);
      return;
    }

    if (pathname.startsWith('/assets/') || path.extname(pathname)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }

    fs.stat(indexPath, (indexErr, indexStats) => {
      if (indexErr || !indexStats.isFile()) {
        res.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Frontend distribution not built. Run npm run build.');
        return;
      }
      serveFile(req, res, indexPath, 'no-cache');
    });
  });
});

server.listen(port, host, () => {
  console.log(`PROTEUS static server listening on http://${host}:${port}`);
});

function shutdown() {
  server.close(() => process.exit(0));
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
