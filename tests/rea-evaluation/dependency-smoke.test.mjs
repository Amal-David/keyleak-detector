import assert from 'node:assert/strict';
import { createPackageWithOptions, extractFile, listPackage } from '@electron/asar';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import test from 'node:test';
import { WebSocketServer } from 'ws';

test('ASAR uses the upgraded glob to pack local files and honor exclusions', async (t) => {
  const root = await mkdtemp(join(tmpdir(), 'keyleak-asar-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const source = join(root, 'source');
  const archive = join(root, 'fixture.asar');
  await mkdir(source);
  await writeFile(join(source, 'included.txt'), 'synthetic content');
  await writeFile(join(source, 'excluded.txt'), 'synthetic exclusion');
  await createPackageWithOptions(source, archive, {
    globOptions: { ignore: [join(source, 'excluded.txt')] },
  });
  assert.deepEqual(listPackage(archive), ['/included.txt']);
  assert.equal(extractFile(archive, 'included.txt').toString(), 'synthetic content');
});

test('ws accepts a normal handshake and sends data without a network socket', { timeout: 5000 }, async (t) => {
  const output = [];
  const transport = new Duplex({
    read() {},
    write(chunk, _encoding, done) {
      output.push(Buffer.from(chunk));
      done();
    },
  });
  const server = new WebSocketServer({ noServer: true });
  t.after(() => {
    for (const connection of server.clients) connection.terminate();
    server.close();
    transport.destroy();
  });
  const connection = once(server, 'connection');
  const request = {
    method: 'GET',
    headers: {
      upgrade: 'websocket',
      'sec-websocket-key': Buffer.alloc(16, 7).toString('base64'),
      'sec-websocket-version': '13',
    },
  };
  server.handleUpgrade(request, transport, Buffer.alloc(0), ws => server.emit('connection', ws, request));
  const [ws] = await connection;
  await new Promise((resolve, reject) => ws.send('synthetic fixture', err => err ? reject(err) : resolve()));
  assert.match(output[0].toString(), /^HTTP\/1\.1 101 /);
  assert.ok(Buffer.concat(output.slice(1)).includes(Buffer.from('synthetic fixture')));
});
