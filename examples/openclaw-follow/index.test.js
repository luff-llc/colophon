import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as wait } from "node:timers/promises";
import { follower } from "./index.js";

// The gateway can restart its services at once: the first `follow` then says that it ended after the second began.
test("stopped and started again, one follow runs and its end is still noticed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "openclaw-follow-"));
  const log = join(dir, "started");
  const command = join(dir, "colophon");
  writeFileSync(command, `#!/bin/sh\necho $$ >> "${log}"\nexec sleep 30\n`);
  chmodSync(command, 0o755);
  const started = () => readFileSync(log, "utf8").trim().split("\n").map(Number);
  const warned = [];
  const follow = follower(command, [], { warn: (text) => warned.push(text) });
  try {
    follow.start();
    await wait(300);
    follow.stop();
    follow.start();
    await wait(500);
    assert.deepEqual(warned, []);
    assert.equal(started().length, 2);
    process.kill(started()[1]);
    await wait(300);
    assert.equal(warned.length, 1);
  } finally {
    follow.stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
