// Style lint rule (stack §7): the web application takes its styles only from the design system.
// Rejects, in src/web/src: hex colours, pixel font sizes, and any stylesheet file.
// Exit code 1 with one line per finding; 0 when clean.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const webRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const srcRoot = process.argv[2] ? join(process.cwd(), process.argv[2]) : join(webRoot, 'src');

const STYLESHEET_EXTENSIONS = new Set(['.css', '.scss', '.sass', '.less', '.styl']);
const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.html']);

const rules = [
  {
    id: 'no-hex-colour',
    // #abc, #aabbcc, #aabbccdd inside a string, template or style value; not inside an identifier or URL fragment such as "#root".
    pattern: /(^|[^\w&/])#(?:[0-9a-fA-F]{3,4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})(?![\w-])/g,
    message: 'Hex colour. Use a design-system class or token.',
  },
  {
    id: 'no-px-font-size',
    pattern: /font-?size\s*[:=]\s*['"`]?\s*\d+(?:\.\d+)?px/gi,
    message: 'Pixel font size. Use the design-system type classes.',
  },
  {
    id: 'no-px-font-size',
    pattern: /fontSize\s*:\s*\d+(?:\.\d+)?(?=\s*[,}])/g,
    message: 'Numeric font size (pixels). Use the design-system type classes.',
  },
  {
    id: 'no-colour-function',
    pattern: /\b(?:rgba?|hsla?)\(\s*\d/g,
    message: 'Literal colour. Use a design-system class or token.',
  },
];

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) yield* walk(full);
    else yield full;
  }
}

const findings = [];
for (const file of walk(srcRoot)) {
  const ext = extname(file).toLowerCase();
  const rel = relative(webRoot, file).replaceAll('\\', '/');
  if (STYLESHEET_EXTENSIONS.has(ext)) {
    findings.push(`${rel}:1 no-stylesheet Stylesheet files are allowed only in vendor/ (the design system).`);
    continue;
  }
  if (!SOURCE_EXTENSIONS.has(ext)) continue;
  const lines = readFileSync(file, 'utf8').split(/\r?\n/);
  lines.forEach((line, i) => {
    for (const rule of rules) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(line)) findings.push(`${rel}:${i + 1} ${rule.id} ${rule.message}`);
    }
  });
}

if (findings.length > 0) {
  console.error(`Style lint: ${findings.length} finding(s)`);
  for (const f of findings) console.error(`  ${f}`);
  process.exit(1);
}
console.log('Style lint: clean');
