// The committed web API types (src/shared/api/schema.d.ts) must be what openapi-typescript makes from the committed OpenAPI document
// (stack §2). With --write the file is regenerated instead (build.ps1 openapi).
import { execSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, copyFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const committed = 'src/shared/api/schema.d.ts';
const dir = mkdtempSync(join(tmpdir(), 'lepide-api-'));
const fresh = join(dir, 'schema.d.ts');
try {
  // Fixed text and a temporary path of our own: nothing from outside is put into the command.
  execSync(`npx --yes -p typescript@5.9.3 -p openapi-typescript@7.13.0 openapi-typescript ../server/openapi/v1.json -o "${fresh}"`, { stdio: 'pipe' });
  const normalise = (t) => t.replace(/\r\n/g, '\n');
  if (process.argv.includes('--write')) {
    copyFileSync(fresh, committed);
    console.log(`Wrote ${committed}`);
  } else if (normalise(readFileSync(fresh, 'utf8')) !== normalise(readFileSync(committed, 'utf8'))) {
    console.error(`${committed} does not match ../server/openapi/v1.json. Run build.ps1 openapi.`);
    process.exit(1);
  } else {
    console.log('Web API types match the OpenAPI document.');
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
