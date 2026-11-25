#!/usr/bin/env node
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');
const srcAssetsDir = path.resolve(frontendRoot, 'src/assets');
const distSrcAssetsDir = path.resolve(frontendRoot, 'dist/src/assets');
const RASTER_EXTENSIONS = new Set(['.jpg', '.jpeg', '.png']);

function walkRasterImages(dir) {
  if (!existsSync(dir)) return [];
  const entries = readdirSync(dir, { withFileTypes: true });
  const results = [];
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkRasterImages(fullPath));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (RASTER_EXTENSIONS.has(ext)) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

async function main() {
  const files = walkRasterImages(srcAssetsDir);
  if (files.length === 0) {
    console.log('[convert-webp] No JPEG/PNG images found in src/assets/.');
    return;
  }

  let sharpLib;
  try {
    const mod = await import('sharp');
    sharpLib = mod.default ?? mod;
  } catch (err) {
    console.warn('[convert-webp] sharp unavailable; skipping WebP conversion:', err?.message || err);
    return;
  }

  let convertedCount = 0;
  let totalInputBytes = 0;
  let totalWebpBytes = 0;

  for (const filePath of files) {
    const parsed = path.parse(filePath);
    const webpPath = path.join(parsed.dir, `${parsed.name}.webp`);

    const srcStat = statSync(filePath);
    totalInputBytes += srcStat.size;

    const srcBuffer = readFileSync(filePath);
    const webpBuffer = await sharpLib(srcBuffer, { failOn: 'none', animated: false })
      .webp({
        quality: 84,
        effort: 5,
        smartSubsample: true,
      })
      .toBuffer();

    const existingSize = existsSync(webpPath) ? statSync(webpPath).size : 0;
    if (!existsSync(webpPath) || existingSize !== webpBuffer.length) {
      writeFileSync(webpPath, webpBuffer);
      convertedCount += 1;
    }
    totalWebpBytes += webpBuffer.length;

    if (existsSync(distSrcAssetsDir)) {
      const rel = path.relative(srcAssetsDir, webpPath);
      if (rel && !rel.startsWith('..')) {
        const distTarget = path.resolve(distSrcAssetsDir, rel);
        mkdirSync(path.dirname(distTarget), { recursive: true });
        writeFileSync(distTarget, webpBuffer);
      }
    }
  }

  const savedKb = ((totalInputBytes - totalWebpBytes) / 1024).toFixed(1);
  console.log(
    `[convert-webp] Processed ${files.length} JPEG/PNG file(s) -> ${convertedCount} WebP written (${savedKb} KiB delta).`
  );
}

main().catch((err) => {
  console.error('[convert-webp] Failed:', err);
  process.exit(1);
});
