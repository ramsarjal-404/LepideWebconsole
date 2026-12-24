import { createHash, generateKeyPairSync, sign, X509Certificate } from 'node:crypto';
import { port } from './playwright.config';

/** One DER element: tag, length, content. */
function der(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  const length = body.length < 128 ? Buffer.from([body.length]) : body.length < 256 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
}

/** A PKCS #10 signing request for a new RSA 3072 key, which Node cannot make by itself. */
function signingRequest(name: string): string {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const commonName = der(0x30, der(0x06, Buffer.from([0x55, 0x04, 0x03])), der(0x0c, Buffer.from(name)));
  const info = der(0x30, der(0x02, Buffer.from([0])), der(0x30, der(0x31, commonName)), publicKey.export({ type: 'spki', format: 'der' }), der(0xa0));
  const sha256WithRsa = der(0x30, der(0x06, Buffer.from('2a864886f70d01010b', 'hex')), der(0x05));
  const request = der(0x30, info, sha256WithRsa, der(0x03, Buffer.from([0]), sign('sha256', info, privateKey)));
  return `-----BEGIN CERTIFICATE REQUEST-----\n${request.toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE REQUEST-----\n`;
}

type Command = { id: string; kind: string; payload: { version: string; sha256: string; sizeBytes: number } };

/**
 * A collector that talks the collector protocol (core-collection.md §4.6) and does nothing else. The Testing build takes its certificate from a
 * header, so no TLS client certificate is needed.
 */
export class FakeCollector {
  private certificate = '';

  constructor(readonly version: string) {}

  private async send(method: string, path: string, body?: unknown): Promise<Response> {
    const response = await fetch(`https://localhost:${port}/collector/v1${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', ...(this.certificate ? { 'X-Test-Client-Certificate': this.certificate } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (!response.ok) throw new Error(`${method} ${path} answered ${response.status}: ${await response.text()}`);
    return response;
  }

  async enrol(token: string, machine: string) {
    const answer = await this.send('POST', '/enrol', {
      token, csr: signingRequest(machine), machine, version: this.version, osVersion: 'Windows Server 2022',
      capabilities: ['windows_file_server', 'windows_file_server.local'], serviceAccount: 'NT SERVICE\\LepideCollector',
    });
    const { certificate } = (await answer.json()) as { certificate: string };
    this.certificate = new X509Certificate(certificate).raw.toString('base64');
  }

  heartbeat(version = this.version, update: { status: string; error: string | null } | null = null) {
    return this.send('POST', '/heartbeat', { version, capabilities: ['windows_file_server', 'windows_file_server.local'], bufferBytes: 0, bufferLimitBytes: 1000, update });
  }

  /** The update command, skipping whatever else the server sent. */
  async updateCommand(): Promise<Command> {
    for (let i = 0; i < 6; i++) {
      const { commands } = (await (await this.send('GET', '/commands?waitSeconds=10')).json()) as { commands: Command[] };
      const update = commands.find((c) => c.kind === 'update');
      if (update) return update;
    }
    throw new Error('No update command came.');
  }

  /** Downloads the package and says whether it is the one the command names. */
  async packageMatches(command: Command): Promise<boolean> {
    const bytes = Buffer.from(await (await this.send('GET', `/packages/${command.payload.version}`)).arrayBuffer());
    return bytes.length === command.payload.sizeBytes && createHash('sha256').update(bytes).digest('hex') === command.payload.sha256;
  }

  answer(command: Command, status: 'completed' | 'failed', result: unknown) {
    return this.send('POST', `/commands/${command.id}/result`, { status, result });
  }
}
