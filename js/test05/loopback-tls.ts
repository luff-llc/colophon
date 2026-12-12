import { join } from 'node:path';

// One disposable certificate per run. Both the browser name and the CLI loopback address match.
export function loopbackTLS(work: string, host: string) {
  const key = join(work, 'key.pem'), cert = join(work, 'cert.pem');
  const made = Bun.spawnSync(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', `/CN=${host}`, '-addext', `subjectAltName=DNS:${host},IP:127.0.0.1`],
    { stdout: 'ignore', stderr: 'pipe' });
  if (made.exitCode !== 0) throw new Error(`Could not create the loopback certificate: ${made.stderr.toString()}`);
  return { key: Bun.file(key), cert: Bun.file(cert) };
}
