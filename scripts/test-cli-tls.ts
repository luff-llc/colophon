// Called by test-cli.sh with the normal CLI before enabling the test-only relay mapping.
import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { loopbackTLS } from '../js/test05/loopback-tls.ts';

const [cli, work] = process.argv.slice(2);
const member = join(work, 'untrusted');
const tls = loopbackTLS(work, 'localhost');
let requests = 0;
const server = Bun.serve({
  hostname: '127.0.0.1', port: 0, tls,
  fetch() { requests++; return new Response('ready'); },
});
try {
  const url = `https://127.0.0.1:${server.port}/v1/libraries/project1`;
  // Prove the listener works with its own certificate. Only this probe trusts it.
  const probe = await fetch(url, { tls: { ca: await tls.cert.text() } });
  if (await probe.text() !== 'ready' || requests !== 1) throw new Error('loopback TLS probe failed');
  const child = Bun.spawn([cli, '--json', '--dir', member, 'join', url, '--label', 'Local', '--ask', 'reading.books:read'],
    { env: { PATH: process.env.PATH, HOME: work, COLOPHON_HOME: member }, stdin: 'ignore', stdout: 'pipe', stderr: 'inherit' });
  const reply = await new Response(child.stdout).json();
  if (await child.exited !== 4 || reply.reason !== 'transport' || !/certificat|trust|unknown ca/i.test(reply.detail) ||
      requests !== 1 || (existsSync(member) && readdirSync(member).length)) {
    throw new Error('expected certificate refusal, exit 4, no HTTP request and no saved member data');
  }
  console.log('test-cli: untrusted certificate refused before HTTP, exit 4, no member data');
} finally {
  await server.stop(true);
}
