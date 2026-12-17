import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const extractor = fileURLToPath(new URL('./extract-natives.mjs', import.meta.url));
const start = 512;

function fixture(format, split) {
  const buf = Buffer.alloc(start + 192);
  if (format === 'PE') {
    buf.write('MZ');
    buf.writeUInt32LE(64, 60);
    buf.write('PE', 64);
    buf.writeUInt16LE(0x8664, 68);
    buf.writeUInt16LE(112, 84);
    buf.writeUInt16LE(0x20b, 88);
    const names = split ? ['.bundata', '.buncode', '.bundata'] : ['.bun'];
    buf.writeUInt16LE(names.length, 70);
    names.forEach((name, i) => {
      const entry = 200 + i * 40;
      buf.write(name, entry);
      buf.writeUInt32LE(split ? 64 : 192, entry + 16);
      buf.writeUInt32LE(start + i * 64, entry + 20);
    });
  } else {
    buf.writeUInt32LE(0xfeedfacf);
    buf.writeUInt32LE(0x100000c, 4);
    const segments = split ? ['__BUN', '__BUN_CODE', '__BUN_DATA'] : ['__BUN'];
    buf.writeUInt32LE(segments.length, 16);
    buf.writeUInt32LE(segments.length * 152, 20);
    segments.forEach((name, i) => {
      const cmd = 32 + i * 152;
      buf.writeUInt32LE(0x19, cmd);
      buf.writeUInt32LE(152, cmd + 4);
      buf.write(name, cmd + 8);
      buf.writeUInt32LE(1, cmd + 64);
      const section = cmd + 72;
      buf.write(split ? (i === 1 ? '__bun_code' : '__bun_data') : '__bun', section);
      buf.write(name, section + 16);
      buf.writeBigUInt64LE(split ? 64n : 192n, section + 40);
      buf.writeUInt32LE(start + i * 64, section + 48);
    });
  }

  // One entry module, a 32-byte offsets record and trailer, then file padding.
  buf.writeBigUInt64LE(160n, start);
  const payload = buf.subarray(start + 8);
  payload.write('clihello');
  payload.writeUInt32LE(3, 16 + 4);
  payload.writeUInt32LE(3, 16 + 8);
  payload.writeUInt32LE(5, 16 + 12);
  payload.writeUInt32LE(16, 112 + 8);
  payload.writeUInt32LE(52, 112 + 12);
  payload.write('\n---- Bun! ----\n', 144);
  return buf;
}

function extract(t, buf) {
  const dir = mkdtempSync(join(tmpdir(), 'clawgod-extract-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'binary');
  writeFileSync(file, buf);
  const result = spawnSync(process.execPath, [extractor, file, dir], { encoding: 'utf8' });
  return { ...result, output: join(dir, 'cli.original.js') };
}

for (const format of ['PE', 'Mach-O']) {
  for (const split of [false, true]) {
    test(format + (split ? ' split payload' : ' legacy payload'), t => {
      const result = extract(t, fixture(format, split));
      assert.equal(result.status, 0, result.stderr);
      assert.equal(readFileSync(result.output, 'utf8'), 'hello');
    });
  }

  test(format + ' rejects invalid split lengths and trailers', t => {
    const buf = fixture(format, true);
    buf[start + 167] = 0;
    assert.match(extract(t, buf).stderr, /valid split Bun payload/);
    buf.writeBigUInt64LE(2n ** 63n, start);
    assert.match(extract(t, buf).stderr, /valid split Bun payload/);
  });
}
