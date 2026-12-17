import { beforeAll, expect, test } from 'bun:test';
import { chmodSync, lstatSync, mkdtempSync, readdirSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ColophonSession, glue, init, SessionError, StorageError } from '../src/session/index.js';
import { FileDeviceSecrets, FileKeyProvider, FileMedium, FilePrivateStore } from '../src/session/node.js';
import { admitted, Device, note, sameBytes } from './support.ts';

beforeAll(async () => { await init(); });
const temporary = (): string => mkdtempSync(join(tmpdir(), 'colophon-js-headless-'));

test('concurrent first opens and a reopen use the same member keys', async () => {
  const root = temporary();
  try {
    const directory = join(root, 'keys');
    const [first, second] = await Promise.all([FileKeyProvider.openOrCreate(directory), FileKeyProvider.openOrCreate(directory)]);
    const again = await FileKeyProvider.openOrCreate(directory);
    expect(await second.publicKeys()).toEqual(await first.publicKeys());
    expect(await again.publicKeys()).toEqual(await first.publicKeys());
    expect(lstatSync(directory).mode & 0o777).toBe(0o700);
    const files = readdirSync(directory);
    expect(files.length).toBe(1);
    expect(lstatSync(join(directory, files[0]!)).mode & 0o777).toBe(0o600);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('device secrets persist by account and can be removed', async () => {
  const root = temporary();
  try {
    const first = new FileDeviceSecrets(root);
    const second = new FileDeviceSecrets(root);
    const original = await first.key('account');
    const reopened = await second.key('account');
    const other = await second.key('other account');
    try {
      expect(original.lend(a => reopened.lend(b => sameBytes(a, b)))).toBe(true);
      expect(original.lend(a => other.lend(b => sameBytes(a, b)))).toBe(false);
      await second.remove('account');
      const fresh = await first.key('account');
      try { expect(original.lend(a => fresh.lend(b => sameBytes(a, b)))).toBe(false); }
      finally { fresh.close(); }
    } finally { original.close(); reopened.close(); other.close(); }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

for (const kind of ['member keys', 'device secrets']) {
  test(`${kind} refuse loose modes and symbolic links`, async () => {
    const root = temporary();
    const open = async (directory: string): Promise<void> => {
      if (kind === 'member keys') await FileKeyProvider.openOrCreate(directory);
      else (await new FileDeviceSecrets(directory).key('account')).close();
    };
    try {
      const directory = join(root, 'private');
      await open(directory);
      const file = join(directory, readdirSync(directory)[0]!);
      expect(lstatSync(directory).mode & 0o777).toBe(0o700);
      expect(lstatSync(file).mode & 0o777).toBe(0o600);
      chmodSync(directory, 0o755);
      await expect(open(directory)).rejects.toBeInstanceOf(StorageError);
      chmodSync(directory, 0o700);
      const alias = join(root, 'alias');
      symlinkSync(directory, alias, 'dir');
      await expect(open(alias)).rejects.toBeInstanceOf(StorageError);

      chmodSync(file, 0o644);
      await expect(open(directory)).rejects.toBeInstanceOf(StorageError);
      chmodSync(file, 0o600);
      const moved = join(root, 'moved');
      renameSync(file, moved);
      symlinkSync(moved, file);
      await expect(open(directory)).rejects.toBeInstanceOf(StorageError);
      rmSync(moved);
      await expect(open(directory)).rejects.toBeInstanceOf(StorageError);
      expect(lstatSync(file).isSymbolicLink()).toBe(true);
    } finally { rmSync(root, { recursive: true, force: true }); }
  });
}

test('a headless member joins, writes and resumes from its own files without an owner controller', async () => {
  const root = temporary();
  const owner = await Device.make();
  const medium = () => new FileMedium(join(root, 'records'));
  const open = async () => new ColophonSession({
    memberLabel: 'Headless member', namespaces: ['notes'], medium: medium(),
    privateStore: new FilePrivateStore(join(root, 'private')),
    keys: await FileKeyProvider.openOrCreate(join(root, 'keys')),
    deviceSecrets: new FileDeviceSecrets(join(root, 'secrets')),
  });
  const copyAuthority = async () => {
    await medium().write(owner.medium.listing().filter(e => e.path.startsWith('authority/'))
      .map(e => ({ path: e.path, bytes: owner.medium.read(e.path) })));
  };
  let member: ColophonSession | undefined;
  try {
    await owner.session.create();
    await copyAuthority();
    member = await open();
    await member.restore();
    expect(member.phase.kind).toBe('waitingForApproval');
    const request = await member.exportRequest();
    await expect(member.scanRequest(request)).rejects.toMatchObject({ code: 'noOwnerController' });
    const scanned = await owner.session.scanRequest(request);
    await expect(member.approve(scanned.request, scanned.pairing)).rejects.toMatchObject({ code: 'noOwnerController' });
    await owner.session.approve(scanned.request, scanned.pairing);
    await copyAuthority();
    await member.refresh();
    expect(member.phase.kind).toBe('ready');
    expect((await note(member, 'headless-note')).kind).toBe('saved');
    expect(await admitted(member)).toBe(1);
    const id = member.memberId;
    await member.flushCheckpoint();
    member.shutdown();

    member = await open();
    await member.restore();
    expect(member.phase.kind).toBe('ready');
    expect(member.memberId).toBe(id);
    expect(member.worker.engineForTests()!.run(e => e.open_info().mode)).toBe(glue.OpenMode.Resumed);
    const { value: view } = JSON.parse(await member.view('notes')) as { value: { admitted: { payload: unknown }[]; state: unknown } };
    expect(view.admitted.length).toBe(1);
    expect(view.admitted[0]?.payload).toEqual({ id: 'headless-note', text: 'headless-note' });
    expect(JSON.parse(await member.query('notes', 'read'))).toEqual(view.state);
    expect(await member.syncNow()).toBe(false); // This account uses only a shared folder.
    const create = member.create();
    await expect(create).rejects.toBeInstanceOf(SessionError);
    await expect(create).rejects.toMatchObject({ code: 'noOwnerController', message: 'No passkey or security key that can change this library is on this device.' });
  } finally { member?.shutdown(); owner.close(); rmSync(root, { recursive: true, force: true }); }
});
