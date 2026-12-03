// Put unrelated, non-record files in a disposable test medium. Return their relative paths.
import { lstat, mkdir, realpath, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function addFolderNoise(directory) {
  const root = await realpath(directory);
  const author = crypto.randomUUID();
  const paths = [];
  for (const parts of [['authority'], ['transitions'], ['vetoes'], ['ops', author], ['predecessor']]) {
    let parent = root;
    for (const part of parts) {
      parent = join(parent, part);
      await mkdir(parent).catch(error => { if (error.code !== 'EEXIST') throw error; });
      if (!(await lstat(parent)).isDirectory()) throw new Error(`expected a directory: ${parent}`);
    }
    const name = `fixture-${crypto.randomUUID()}.txt`;
    await writeFile(join(parent, name), 'unrelated folder file\n', { flag: 'wx' });
    paths.push([...parts, name].join('/'));
  }
  return paths;
}

if (import.meta.main) console.log(JSON.stringify(await addFolderNoise(process.argv[2])));
