#!/usr/bin/env node
import { run } from './index.js';

declare const process: { argv: string[]; env: Record<string, string | undefined>; exitCode?: number };
process.exitCode = await run(process.argv.slice(2), { provisionToken: process.env.COLOPHON_PROVISION_TOKEN });
