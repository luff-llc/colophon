// Tells an OpenClaw agent what its owner is doing in their Colophon library.
//
// While the gateway runs, `colophon follow` runs beside it and keeps what is going on in a
// private file. Before each reply, `colophon now --context` reads that file: no network and no
// model turn is spent when something plays, pauses or changes.
import { execFile, spawn } from "node:child_process";

const FIRST_WAIT_MS = 5_000;
const LONGEST_WAIT_MS = 5 * 60_000;
const NOW_TIMEOUT_MS = 3_000;

/**
 * Whether a session is told. Anyone in a conversation could ask what the owner is doing, so by
 * default only the agent's main session and its dashboard chats are: a group always has a session
 * of its own. The owner names any others.
 */
export function mayTell(sessionKey = "", sessions = []) {
  return /^agent:[^:]+:(main|dashboard:[^:]+)$/.test(sessionKey) || sessions.includes(sessionKey);
}

/** What `colophon now --context` says; nothing when it says nothing or can't run. */
function now(command, args, signal) {
  return new Promise((resolve) => {
    execFile(command, [...args, "now", "--context"], { timeout: NOW_TIMEOUT_MS, signal }, (error, stdout) =>
      resolve(error ? "" : stdout.trim()),
    );
  });
}

/** Keeps `colophon follow` running, with longer and longer waits while it can't. */
export function follower(command, args, logger) {
  let child;
  let timer;
  let wait = FIRST_WAIT_MS;
  let stopped = false;
  const start = () => {
    const began = Date.now();
    let said = "";
    let over = false;
    const mine = spawn(command, [...args, "follow"], { stdio: ["ignore", "ignore", "pipe"] });
    child = mine;
    mine.stderr.on("data", (d) => (said = (said + d).slice(-500)));
    const ended = (why) => {
      // One that was stopped says so after another was started: that one goes on.
      if (stopped || over || child !== mine) return;
      over = true;
      if (Date.now() - began > LONGEST_WAIT_MS) wait = FIRST_WAIT_MS;
      logger.warn(`colophon follow stopped (${why.trim()}); starting it again in ${wait / 1000} s`);
      timer = setTimeout(start, wait);
      wait = Math.min(wait * 2, LONGEST_WAIT_MS);
    };
    mine.on("error", (e) => ended(e.message));
    mine.on("close", (code) => ended(said || `exit ${code}`));
  };
  return {
    start() {
      stopped = false;
      start();
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
      child?.kill();
    },
  };
}

export default {
  id: "colophon-follow",
  name: "Colophon: follow along",
  register(api) {
    const { command = "colophon", dir, sessions } = api.pluginConfig ?? {};
    const args = dir ? ["--dir", dir] : [];
    const follow = follower(command, args, api.logger);
    api.registerService({ id: "colophon-follow", start: () => follow.start(), stop: () => follow.stop() });
    const passedOver = new Set();
    api.on("before_prompt_build", async (_event, ctx) => {
      const key = ctx.sessionKey;
      if (!mayTell(key, sessions)) {
        if (key && !passedOver.has(key)) {
          passedOver.add(key);
          api.logger.info(`${key} isn't told what you are doing; if only you are in it, add it to "sessions"`);
        }
        return;
      }
      const context = await now(command, args, ctx.hookInvocation?.signal);
      if (context) return { prependContext: context };
    });
  },
};
