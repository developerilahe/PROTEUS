#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');
const srcAssetsDir = path.resolve(frontendRoot, 'src/assets');
const distDir = path.resolve(frontendRoot, 'dist');
const distSrcAssetsDir = path.resolve(distDir, 'src/assets');
const distBundledAssetsDir = path.resolve(distDir, 'assets');
const cacheDir = path.resolve(frontendRoot, 'node_modules/.cache');
const cacheFile = path.resolve(cacheDir, 'proteus-optimize-assets.json');

const IMAGE_EXTENSIONS = new Set(['.png', '.jpg', '.jpeg', '.webp', '.avif', '.svg']);

function walkFiles(dir) {
  if (!existsSync(dir)) return [];
  const entries = readdirSync(dir, { withFileTypes: true });
  const results = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(fullPath));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (IMAGE_EXTENSIONS.has(ext)) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

function sha256(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function loadCache() {
  try {
    if (!existsSync(cacheFile)) return {};
    const parsed = JSON.parse(readFileSync(cacheFile, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function saveCache(cache) {
  try {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(cacheFile, JSON.stringify(cache, null, 2) + '\n', 'utf8');
  } catch {
    // Non-fatal if cache directory is read-only
  }
}

function optimizeSvgBuffer(buffer) {
  let text = buffer.toString('utf8');
  // Strip XML declarations/comments/editor metadata while preserving SVG structure & <text>
  text = text
    .replace(/<\?xml[^>]*\?>\s*/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<metadata[\s\S]*?<\/metadata>/gi, '')
    .replace(/\s+(?:xmlns:inkscape|xmlns:sodipodi|inkscape:[^=]+|sodipodi:[^=]+)="[^"]*"/g, '')
    .replace(/>\s+</g, '><')
    .trim();
  return Buffer.from(text + '\n', 'utf8');
}

async function loadSharp() {
  try {
    const mod = await import('sharp');
    return mod.default ?? mod;
  } catch {
    return null;
  }
}

async function compressBuffer(buffer, ext, sharpLib) {
  if (ext === '.svg') {
    return optimizeSvgBuffer(buffer);
  }
  if (!sharpLib) {
    return buffer;
  }

  const pipeline = sharpLib(buffer, { failOn: 'none', animated: false });
  switch (ext) {
    case '.png':
      return pipeline
        .png({
          compressionLevel: 9,
          adaptiveFiltering: true,
          palette: true,
          quality: 92,
          effort: 9,
        })
        .toBuffer();
    case '.jpg':
    case '.jpeg':
      return pipeline
        .jpeg({
          quality: 84,
          progressive: true,
          mozjpeg: true,
        })
        .toBuffer();
    case '.webp':
      return pipeline
        .webp({
          quality: 84,
          effort: 5,
        })
        .toBuffer();
    case '.avif':
      return pipeline
        .avif({
          quality: 72,
          effort: 5,
        })
        .toBuffer();
    default:
      return buffer;
  }
}

function syncToDist(filePath, optimizedBuffer) {
  if (!existsSync(distSrcAssetsDir)) return;
  const rel = path.relative(srcAssetsDir, filePath);
  if (!rel || rel.startsWith('..')) return;
  const targetPath = path.resolve(distSrcAssetsDir, rel);
  mkdirSync(path.dirname(targetPath), { recursive: true });
  writeFileSync(targetPath, optimizedBuffer);
}

async function optimizeDirectory(dir, sharpLib, cache, isSourceAssets) {
  const files = walkFiles(dir);
  let compressedCount = 0;
  let bytesBefore = 0;
  let bytesAfter = 0;

  for (const filePath of files) {
    const origSize = statSync(filePath).size;
    bytesBefore += origSize;

    const origBuffer = readFileSync(filePath);
    const hash = sha256(origBuffer);
    const ext = path.extname(filePath).toLowerCase();

    if (cache[filePath] === hash) {
      bytesAfter += origSize;
      if (isSourceAssets) syncToDist(filePath, origBuffer);
      continue;
    }

    try {
      const nextBuffer = await compressBuffer(origBuffer, ext, sharpLib);
      if (nextBuffer.length > 0 && nextBuffer.length < origBuffer.length) {
        writeFileSync(filePath, nextBuffer);
        cache[filePath] = sha256(nextBuffer);
        compressedCount += 1;
        bytesAfter += nextBuffer.length;
        if (isSourceAssets) syncToDist(filePath, nextBuffer);
      } else {
        cache[filePath] = hash;
        bytesAfter += origSize;
        if (isSourceAssets) syncToDist(filePath, origBuffer);
      }
    } catch (err) {
      bytesAfter += origSize;
      console.warn(`[optimize-assets] Skipped ${path.relative(frontendRoot, filePath)}:`, err?.message || err);
    }
  }

  return { scanned: files.length, compressedCount, bytesBefore, bytesAfter };
}

async function main() {
  const sharpLib = await loadSharp();
  const cache = loadCache();

  const srcReport = await optimizeDirectory(srcAssetsDir, sharpLib, cache, true);
  const distReport = existsSync(distBundledAssetsDir)
    ? await optimizeDirectory(distBundledAssetsDir, sharpLib, cache, false)
    : { scanned: 0, compressedCount: 0, bytesBefore: 0, bytesAfter: 0 };

  saveCache(cache);

  const totalScanned = srcReport.scanned + distReport.scanned;
  const totalCompressed = srcReport.compressedCount + distReport.compressedCount;
  const savedBytes =
    srcReport.bytesBefore - srcReport.bytesAfter + (distReport.bytesBefore - distReport.bytesAfter);

  if (totalScanned === 0) {
    console.log('[optimize-assets] No static images found in src/assets/ or dist/assets/.');
    return;
  }

  const savedKb = (savedBytes / 1024).toFixed(1);
  console.log(
    `[optimize-assets] Checked ${totalScanned} image(s); compressed ${totalCompressed} file(s), saved ${savedKb} KiB.`
  );
}

main().catch((err) => {
  console.error('[optimize-assets] Failed:', err);
  process.exit(1);
});
