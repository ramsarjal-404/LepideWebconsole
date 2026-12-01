// Style lint rule (stack §7): the web application takes its styles only from the design system.
// Usage: node scripts/lint-styles.mjs [webRoot]   (default: the src/web folder)
// Scans <webRoot>/src, <webRoot>/public and <webRoot>/index.html. Rejects:
//   - stylesheet files of any kind (they belong in vendor/, i.e. the design-system packages);
//   - importing a stylesheet other than '@lepide/ds-css' (and its sub-paths);
//   - <style> blocks;
//   - hex colours and literal rgb()/hsl() colours;
//   - pixel font sizes, in any spelling (fontSize, font-size, the font shorthand, setProperty, JSX attributes),
//     including values written on the next line.
// Exit code 1 with one line per finding ("<path>:<line> <rule> <message>"); 0 when clean.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const defaultRoot = join(dirname(fileURLToPath(import.meta.url)), '..');
const webRoot = process.argv[2] ? resolve(process.cwd(), process.argv[2]) : defaultRoot;

const STYLESHEET_EXTENSIONS = new Set(['.css', '.scss', '.sass', '.less', '.styl', '.stylus', '.pcss', '.postcss', '.sss']);
const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.html', '.svg', '.md', '.json']);
const STYLESHEET_PATTERN = '(?:css|scss|sass|less|styl|stylus|pcss|postcss|sss)';

// Each pattern runs over the whole file text (so a value on the next line is still seen); \s spans line breaks.
const HEX = '#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])';
const rules = [
  {
    id: 'no-hex-colour',
    // A whole string or attribute value that is a 6- or 8-digit hex colour: '#aabbcc', "#aabbccdd".
    pattern: /['"`]#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6})['"`]/g,
    message: 'Hex colour. Use a design-system class or token.',
  },
  {
    id: 'no-hex-colour',
    // Any hex value given to a colour property, in an object, a CSS string or an attribute: color: '#abc', fill="#0f0".
    pattern: new RegExp(`(?:colou?r|background|border|fill|stroke|outline|shadow|tint|caret|accent)[\\w-]*['"]?\\s*[:=]\\s*\\{?\\s*['"\`]?[^'"\`;\\n]*${HEX}`, 'gi'),
    message: 'Hex colour. Use a design-system class or token.',
  },
  {
    id: 'no-colour-function',
    pattern: /\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch)\(\s*[\d.]/gi,
    message: 'Literal colour. Use a design-system class or token.',
  },
  {
    id: 'no-px-font-size',
    // fontSize: 14 / fontSize={12} / font-size: 12px / setProperty('font-size', '12px') / fontSize:\n '12px'
    pattern: /\bfont-?size\b['"]?\s*[:=,]\s*\{?\s*['"`]?\s*\d+(?:\.\d+)?(?:px)?(?![\w%.])/gi,
    message: 'Pixel font size. Use the design-system type classes.',
  },
  {
    id: 'no-px-font-size',
    // The font shorthand with a pixel size: font: '12px Arial'
    pattern: /\bfont['"]?\s*[:=]\s*\{?\s*['"`][^'"`]*?\d+(?:\.\d+)?px/gi,
    message: 'Pixel font size in the font shorthand. Use the design-system type classes.',
  },
  {
    id: 'no-style-block',
    pattern: /<style[\s>]/gi,
    message: '<style> block. Styles come only from the design system.',
  },
  {
    id: 'no-foreign-stylesheet',
    // import 'x.css' / import x from 'x.css' / require('x.css') / @import "x.css" / <link rel="stylesheet" href="x.css">
    pattern: new RegExp(`(?:\\bimport\\b[^'"\`;]*|\\brequire\\(\\s*|@import\\s+(?:url\\()?|href=)['"\`](?!@lepide/ds-css)[^'"\`]*\\.${STYLESHEET_PATTERN}(?:\\?[^'"\`]*)?['"\`]`, 'g'),
    message: 'Stylesheet that is not the design system. Import only @lepide/ds-css.',
  },
];

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules') continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) yield* walk(full);
    else yield full;
  }
}

function targets() {
  const files = [];
  for (const sub of ['src', 'public']) {
    const dir = join(webRoot, sub);
    if (existsSync(dir)) files.push(...walk(dir));
  }
  const index = join(webRoot, 'index.html');
  if (existsSync(index)) files.push(index);
  return files;
}

const lineOf = (text, index) => text.slice(0, index).split('\n').length;

const findings = [];
for (const file of targets()) {
  const ext = extname(file).toLowerCase();
  const rel = relative(webRoot, file).split('\\').join('/');
  if (STYLESHEET_EXTENSIONS.has(ext)) {
    findings.push(`${rel}:1 no-stylesheet Stylesheet files are allowed only in vendor/ (the design system).`);
    continue;
  }
  if (!SOURCE_EXTENSIONS.has(ext)) continue;
  const text = readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    for (const match of text.matchAll(rule.pattern)) {
      findings.push(`${rel}:${lineOf(text, match.index)} ${rule.id} ${rule.message}`);
    }
  }
}

if (findings.length > 0) {
  console.error(`Style lint: ${findings.length} finding(s)`);
  for (const f of findings) console.error(`  ${f}`);
  process.exit(1);
}
console.log('Style lint: clean');
