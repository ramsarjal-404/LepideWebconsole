import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const script = join(here, 'lint-styles.mjs');
const run = (dir: string) => spawnSync(process.execPath, [script, dir], { cwd: here, encoding: 'utf8' });

describe('style lint rule', () => {
  it('rejects hex colours, pixel font sizes, literal colours and stylesheet files', () => {
    const result = run('fixtures/bad');
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('no-hex-colour');
    expect(result.stderr).toContain('no-px-font-size');
    expect(result.stderr).toContain('no-colour-function');
    expect(result.stderr).toContain('no-stylesheet');
    expect(result.stderr).toContain('5 finding(s)');
  });

  it('accepts element ids, URL fragments and design-system classes', () => {
    const result = run('fixtures/good');
    expect(result.status).toBe(0);
  });
});
