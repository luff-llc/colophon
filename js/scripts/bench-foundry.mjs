// Run with Bun. Members use the same public cell and WebSocket hosts as the JS journeys.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { init } from '../src/session/index.ts';
import { BunRelayHost } from '../test05/relay-bun.ts';
import { world } from '../test06/world.ts';

const [checkout, ticksArg = '120', hzArg = '10', peersArg = '3', strideArg = '1', ...extra] = process.argv.slice(2);
const ticks = Number(ticksArg);
const hz = Number(hzArg);
const peers = Number(peersArg);
const stride = Number(strideArg);
if (!checkout || extra.length || !Number.isSafeInteger(ticks) || ticks < 1 || ticks > 10000
    || !Number.isSafeInteger(hz) || hz < 1 || hz > 100 || !Number.isSafeInteger(peers) || peers < 2 || peers > 64
    || !Number.isSafeInteger(stride) || stride < 1 || stride > ticks) {
  throw new Error('Usage: bun js/scripts/bench-foundry.mjs FOUNDRY_CHECKOUT [ticks 1..10000] [Hz 1..100] [members 2..64] [ticks per message 1..ticks]');
}

const { World, plan, defaultSeed } = await import(pathToFileURL(resolve(checkout, 'packages/web/src/world.ts')).href);
const wasm = Bun.file(process.env.FOUNDRY_WASM_PATH ?? resolve(checkout, 'packages/web/build/foundry.wasm'));
const module = await WebAssembly.compile(await wasm.arrayBuffer());
const factory = World.fromModule(module);
factory.create(defaultSeed);
const replicas = Array.from({ length: peers - 1 }, () => {
  const simulation = World.fromModule(module);
  simulation.create(defaultSeed);
  return { simulation, tick: 0, applied: [] };
});
const planner = replicas[0].simulation;
const blueprint = plan(planner, [planner.floor(0), planner.floor(-1)], -1);
assert.ok(blueprint, 'the Foreman must find a productive blueprint');
const encode = value => new TextEncoder().encode(JSON.stringify(value));
const decode = bytes => JSON.parse(new TextDecoder().decode(bytes));
const digest = snapshot => createHash('sha256').update(snapshot).digest('hex');
const percentile = (sorted, p) => Number(sorted[Math.ceil(sorted.length * p) - 1].toFixed(2));

BunRelayHost.module();
await init();
const host = new BunRelayHost();
let rateLimitNotices = 0;
let session;
try {
  session = await world(host, { namespace: 'game.foundry', cell: 'floor', peers });
  const { a: holder, b: foreman } = session;
  for (const member of session.members) {
    member.startStream();
    member.stream.on(e => { if (e.type === 'event' && e.event.code === 'rateLimited') rateLimitNotices++; });
  }
  for (const member of session.members) {
    await member.when('home stream connected', () => member.stream.live);
    await member.join();
  }
  await holder.cell.take();
  const followers = session.members.slice(1);
  await Promise.all(followers.map(m => m.when('floor holder elected', () => m.cell.state.holder === holder.id)));

  // A submission is ordered by the cell. Only the holder's subsequent approval changes either factory.
  const submitted = performance.now();
  const id = await foreman.cell.submit(encode({ type: 'proposal', proposal: blueprint.proposal, proof: blueprint.proof }));
  const isSubmission = e => Buffer.from(e.id).equals(id) && e.origin === foreman.id;
  const request = await holder.until('message', submitted, 10000, isSubmission);
  const { type, proposal, proof } = decode(request.event.payload);
  assert.equal(type, 'proposal');
  factory.approve(proposal, proof);
  const approvalId = await holder.cell.publish(encode({ type: 'approved', proposal, proof }));
  const approvedHash = digest(factory.snapshot());
  const sent = [];
  let replayError;
  const approvalTimes = await Promise.all(followers.map(async (member, index) => {
    const replica = replicas[index];
    const { simulation, applied } = replica;
    const approved = await member.until('message', submitted, 10000,
      e => Buffer.from(e.id).equals(approvalId) && e.origin === holder.id);
    const approval = decode(approved.event.payload);
    assert.equal(approval.type, 'approved');
    simulation.approve(approval.proposal, approval.proof);
    assert.equal(digest(simulation.snapshot()), approvedHash, 'approved worlds diverged');

    let lastSeq = approved.event.seq;
    member.cell.events(e => {
      if (e.event !== 'message' || replayError) return;
      try {
        const { tick } = decode(e.payload);
        assert.equal(e.origin, holder.id);
        assert.equal(e.seq, ++lastSeq, `${member.name}: ordered cell sequence gap`);
        assert.equal(tick, Math.min(ticks, replica.tick + stride), `${member.name}: unexpected factory tick`);
        simulation.tick(tick - replica.tick);
        replica.tick = tick;
        applied.push(performance.now());
      } catch (error) { replayError = error; }
    });
    return approved.at;
  }));

  // Long runs retain timestamps for the distribution, without retaining a trace of every sealed frame.
  for (const member of session.members) member.stopTracing();
  // Pace against the original schedule, without waiting for the replica to acknowledge each tick.
  const period = 1000 / hz;
  const start = performance.now();
  for (let i = 0; i < ticks; i++) {
    const delay = start + i * period - performance.now();
    if (delay > 0) await Bun.sleep(delay);
    if (replayError) throw replayError;
    factory.tick(1);
    const tick = i + 1;
    if (tick % stride === 0 || tick === ticks) {
      sent.push(performance.now());
      await holder.cell.publish(encode({ tick }));
    }
  }
  await Promise.all(followers.map((member, i) => member.when(`replay of all ${ticks} ticks`,
    () => !!replayError || replicas[i].tick === ticks)));
  if (replayError) throw replayError;
  const finalHash = digest(factory.snapshot());
  for (const [i, member] of followers.entries()) {
    assert.equal(replicas[i].applied.length, sent.length, `${member.name}: delivery count differs`);
    assert.equal(digest(replicas[i].simulation.snapshot()), finalHash, `${member.name}: final snapshots diverged`);
    assert.equal(member.cell.state.seq, holder.cell.state.seq, `${member.name}: final sequences diverged`);
  }

  assert.equal(sent.length, Math.ceil(ticks / stride));
  const applyMs = replicas.flatMap(({ applied }) => applied.map((t, i) => t - sent[i])).sort((a, b) => a - b);
  const deadlinesMissed = replicas.reduce((total, { applied }) =>
    total + applied.filter((t, i) => {
      const scheduledTick = Math.min((i + 1) * stride, ticks);
      return t > start + (scheduledTick - 1 + stride) * period;
    }).length, 0);
  console.log(JSON.stringify({
    members: peers, ticks, targetHz: hz, ticksPerMessage: stride, publications: sent.length, deliveries: applyMs.length, deadlinesMissed, rateLimitNotices, exports: factory.progress().exports,
    proposalRoundTripMs: Number((approvalTimes[0] - submitted).toFixed(2)),
    publishToReplayMs: { p50: percentile(applyMs, .50), p95: percentile(applyMs, .95), p99: percentile(applyMs, .99) },
    snapshotBytes: Buffer.byteLength(factory.snapshot()), sha256: finalHash,
  }, null, 2));
} catch (error) {
  console.error(JSON.stringify({ targetTicks: ticks, replayedByFollower: replicas.map(r => r.tick), rateLimitNotices }));
  throw error;
} finally {
  await session?.stop();
  await host.stopAll();
}
