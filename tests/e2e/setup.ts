import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { port } from './playwright.config';

/**
 * Global set-up for the end-to-end suite: a throwaway installation made by the real `Lepide.Admin init` (own database prefix, roles, keys
 * folder and server.json, never the developer's), and the real server started from it over HTTPS in the Testing configuration
 * (core.md §9.14 hooks). Teardown stops the server and drops the installation's databases and roles.
 */
const root = resolve(import.meta.dirname, '../..');
export const adminEmail = 'admin@corp.example.com';
export const adminPassword = 'E2e-Administrator-Password-2026';

function superuserPassword(): string {
  const file = join(process.env.APPDATA ?? '', 'postgresql', 'pgpass.conf');
  const line = readFileSync(file, 'utf8').split(/\r?\n/).find((l) => /^(localhost|\*):(5432|\*):[^:]*:postgres:/.test(l));
  if (!line) {
    throw new Error(`No postgres line in ${file}.`);
  }

  return line.split(':').slice(4).join(':');
}

function psql(sql: string) {
  const exe = 'C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe';
  execFileSync(exe, ['-h', 'localhost', '-U', 'postgres', '-d', 'postgres', '-v', 'ON_ERROR_STOP=1', '-q', '-c', sql], { stdio: 'pipe' });
}

function dropInstallation(prefix: string) {
  const like = prefix.replace(/_/g, '\\_') + '%';
  const list = execFileSync('C:\\Program Files\\PostgreSQL\\17\\bin\\psql.exe',
    ['-h', 'localhost', '-U', 'postgres', '-d', 'postgres', '-At', '-c', `select datname from pg_database where datname like '${like}'`], { encoding: 'utf8' });
  for (const database of list.split(/\r?\n/).filter(Boolean)) {
    psql(`drop database if exists "${database}" with (force)`);
  }

  psql(`drop role if exists "${prefix}app"`);
  psql(`drop role if exists "${prefix}owner"`);
}

async function waitForHealth(url: string, server: ChildProcess) {
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    if (server.exitCode !== null) {
      throw new Error(`The server exited with ${server.exitCode}.`);
    }

    try {
      const response = await fetch(`${url}/api/v1/health`);
      if (response.ok) {
        return;
      }
    } catch {
      // not up yet
    }

    await new Promise((r) => setTimeout(r, 500));
  }

  throw new Error(`${url}/api/v1/health did not answer within 60 seconds.`);
}

export default async function globalSetup() {
  const prefix = `le${randomBytes(5).toString('hex')}_`;
  const dir = join(root, 'artifacts', 'e2e', prefix);
  mkdirSync(dir, { recursive: true });
  const file = (name: string, text: string) => {
    const path = join(dir, name);
    writeFileSync(path, text);
    return path;
  };

  const env = {
    ...process.env,
    LEPIDE_DB_PREFIX: prefix,
    LEPIDE_DB_APP_USER: `${prefix}app`,
    LEPIDE_DB_OWNER_USER: `${prefix}owner`,
    LEPIDE_KEYS_DIR: join(dir, 'keys'),
    LEPIDE_PACKAGES_DIR: join(dir, 'packages'),
    LEPIDE_CONFIG: join(dir, 'server.json'),
  };
  // Stands for the collector's installer: the browser tests only that it arrives under its name.
  mkdirSync(join(dir, 'packages', 'collector'), { recursive: true });
  const installer = 'not a real installer';
  file(join('packages', 'collector', 'LepideCollector-1.0.0-x64.msi'), installer);
  // The server checks the size and hash; the signature is for the collector to check, and none runs here.
  file(join('packages', 'collector', 'LepideCollector-1.0.0-x64.msi.json'), JSON.stringify({
    version: '1.0.0', sha256: createHash('sha256').update(installer).digest('hex'), sizeBytes: installer.length, minServerVersion: '1.0.0', signature: Buffer.alloc(64).toString('base64'),
  }));
  // The run's folder, for state the spec files share (the administrator's second-factor secret).
  process.env.LEPIDE_E2E_DIR = dir;
  // A self-signed test server: Node's own requests in this set-up accept it.
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

  const admin = join(root, 'src', 'tools', 'Lepide.Admin', 'bin', 'Debug', 'net10.0', 'Lepide.Admin.exe');
  if (!existsSync(admin)) {
    throw new Error('Build the solution first (build.ps1 build).');
  }

  execFileSync(admin, [
    'init', '--db-host', 'localhost', '--superuser', 'postgres', '--superuser-password-file', file('su.txt', superuserPassword()),
    '--operator-login', 'operator@corp.example.com', '--operator-password-file', file('op.txt', 'E2e-Operator-Password-2026'),
    '--tenant-name', 'Example Ltd', '--admin-email', adminEmail, '--admin-password-file', file('admin.txt', adminPassword),
    '--url', `https://localhost:${port}`, '--https-port', String(port), '--server-json', join(dir, 'server.json'),
  ], { env, stdio: 'pipe' });
  rmSync(join(dir, 'su.txt'));

  const serverDir = join(root, 'src', 'server', 'Lepide.Server');
  const server = spawn(join(serverDir, 'bin', 'Debug', 'net10.0', 'Lepide.Server.exe'), [], {
    cwd: serverDir,
    env: { ...env, ASPNETCORE_ENVIRONMENT: 'Testing', LEPIDE_HTTPS_PORT: String(port), Testing__DisableSignInLimiter: 'true' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const log: string[] = [];
  server.stdout?.on('data', (d) => log.push(String(d)));
  server.stderr?.on('data', (d) => log.push(String(d)));

  try {
    await waitForHealth(`https://localhost:${port}`, server);
  } catch (e) {
    server.kill();
    writeFileSync(join(dir, 'server.log'), log.join(''));
    dropInstallation(prefix);
    throw e;
  }

  return async () => {
    server.kill();
    writeFileSync(join(dir, 'server.log'), log.join(''));
    await new Promise((r) => setTimeout(r, 1000));
    dropInstallation(prefix);
  };
}
