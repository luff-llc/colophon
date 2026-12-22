#!/usr/bin/env node
// The `colophon` command from npm: runs the Rust binary from this machine's platform package
// (@colophon/cli-<platform>-<arch>, an optional dependency installed beside this one). It adds
// nothing of its own: arguments, standard streams, the exit code and signals pass straight through.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';

const pkg = `@colophon/cli-${process.platform}-${process.arch}`;
const exe = process.platform === 'win32' ? 'colophon.exe' : 'colophon';
let binary = process.env.COLOPHON_CLI_BINARY;
if (!binary) {
  try {
    binary = createRequire(import.meta.url).resolve(`${pkg}/bin/${exe}`);
  } catch {
    process.stderr.write(`colophon: no build for ${process.platform}-${process.arch} is installed (${pkg}).\n` +
      'Install the platform package from the same release beside @colophon/cli, or build it with\n' +
      '`cargo install --locked --path crates/colophon-cli` from a checkout.\n');
    process.exit(1);
  }
}
const child = spawn(binary, process.argv.slice(2), { stdio: 'inherit' });
// A signal sent to this process (a client ending an MCP server, say) goes to the binary too, and
// this process ends only when the binary has.
for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => child.kill(signal));
child.on('error', (error) => {
  process.stderr.write(`colophon: could not run ${binary}: ${error.message}\n`);
  process.exit(1);
});
child.on('exit', (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exit(code ?? 1);
  }
});
