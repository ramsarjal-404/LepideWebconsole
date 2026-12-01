import { spawnSync } from 'node:child_process';
import { readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, 'lint-styles.mjs');
const run = (webRoot: string) => spawnSync(process.execPath, [script, webRoot], { cwd: here, encoding: 'utf8' });

function filesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    return statSync(full).isDirectory() ? filesUnder(full) : [full];
  });
}

describe('style lint rule', () => {
  const badRoot = join(here, 'fixtures', 'bad');
  const result = run('fixtures/bad');

  it('fails on the bad fixtures', () => {
    expect(result.status).toBe(1);
  });

  // Every fixture file breaks the rule in a different way (hex, pixel fonts in several spellings, literal colours,
  // stylesheet files in src and public, foreign stylesheet imports, <style> blocks, unusual file types).
  it.each(filesUnder(badRoot).map((f) => relative(badRoot, f).split(sep).join('/')))('reports %s', (file) => {
    expect(result.stderr).toContain(`${file}:`);
  });

  it('accepts element ids, URL fragments, issue numbers in text and the design-system stylesheet', () => {
    const good = run('fixtures/good');
    expect(good.stderr).toBe('');
    expect(good.status).toBe(0);
  });
});
