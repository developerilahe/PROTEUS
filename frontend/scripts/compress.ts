#!/usr/bin/env node
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const frontendRoot = path.resolve(__dirname, '..');
const srcAssetsDir = path.resolve(frontendRoot, 'src/assets');
const distSrcAssetsDir = path.resolve(frontendRoot, 'dist/src/assets');
const RASTER_EXTENSIONS = new Set<string>(['.png', '.jpg', '.jpeg']);

interface CompressReport {
  scanned: number;
  written: number;
  inputBytes: number;
  outputBytes: number;
}

function collectRasterFiles(dir: string): string[] {
  if (!existsSync(dir)) return [];
  const entries = readdirSync(dir, { withFileTypes: true });
  const results: string[] = [];

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectRasterFiles(fullPath));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (RASTER_EXTENSIONS.has(ext)) {
        results.push(fullPath);
      }
    }
  }
  return results;
}

type SharpFactory = (
  input?: Buffer,
  options?: Record<string, unknown>
) => {
  webp: (opts: { quality: number; effort: number; smartSubsample: boolean }) => {
    toBuffer: () => Promise<Buffer>;
  };
};

export async function compressAssetsToWebp(): Promise<CompressReport> {
  const files = collectRasterFiles(srcAssetsDir);
  if (files.length === 0) {
    console.log('[compress] No PNG/JPEG images found in src/assets/.');
    return { scanned: 0, written: 0, inputBytes: 0, outputBytes: 0 };
  }

  let sharpLib: SharpFactory | null = null;

  try {
    const mod = await import('sharp');
    sharpLib = (mod.default ?? mod) as unknown as SharpFactory;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.warn(`[compress] sharp unavailable; skipping WebP pass: ${message}`);
    return { scanned: files.length, written: 0, inputBytes: 0, outputBytes: 0 };
  }

  if (!sharpLib) {
    return { scanned: files.length, written: 0, inputBytes: 0, outputBytes: 0 };
  }

  let written = 0;
  let inputBytes = 0;
  let outputBytes = 0;

  for (const filePath of files) {
    const parsed = path.parse(filePath);
    const webpPath = path.join(parsed.dir, `${parsed.name}.webp`);

    const srcStat = statSync(filePath);
    inputBytes += srcStat.size;

    const srcBuffer = readFileSync(filePath);
    const webpBuffer = await sharpLib(srcBuffer, { failOn: 'none', animated: false })
      .webp({
        quality: 84,
        effort: 5,
        smartSubsample: true,
      })
      .toBuffer();

    const prevSize = existsSync(webpPath) ? statSync(webpPath).size : 0;
    if (!existsSync(webpPath) || prevSize !== webpBuffer.length) {
      writeFileSync(webpPath, webpBuffer);
      written += 1;
    }
    outputBytes += webpBuffer.length;

    if (existsSync(distSrcAssetsDir)) {
      const rel = path.relative(srcAssetsDir, webpPath);
      if (rel && !rel.startsWith('..')) {
        const distTarget = path.resolve(distSrcAssetsDir, rel);
        mkdirSync(path.dirname(distTarget), { recursive: true });
        writeFileSync(distTarget, webpBuffer);
      }
    }
  }

  const savedKb = ((inputBytes - outputBytes) / 1024).toFixed(1);
  console.log(
    `[compress] Converted ${files.length} PNG/JPEG image(s) -> ${written} optimized WebP written (${savedKb} KiB delta).`
  );

  return { scanned: files.length, written, inputBytes, outputBytes };
}

const isEntrypoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntrypoint) {
  compressAssetsToWebp().catch((err) => {
    console.error('[compress] Failed:', err);
    process.exit(1);
  });
}
