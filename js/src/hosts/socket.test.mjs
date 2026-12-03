import { expect, test } from 'bun:test';
import { webSocketFactory } from './socket.ts';

class Socket {
  static latest;
  constructor() { Socket.latest = this; }
  close() { this.closed = true; }
}

const handlers = { open() {}, message() {}, closed() {} };

test('only secure sockets and explicitly permitted loopback sockets open', () => {
  const open = webSocketFactory(Socket);
  expect(() => open('ws://localhost/stream', handlers)).toThrow();
  const local = webSocketFactory(Socket, true);
  expect(() => local('ws://127.attacker.example/stream', handlers)).toThrow();
  expect(() => local('http://localhost/stream', handlers)).toThrow();
  local('ws://[::1]/stream', handlers);
  open('wss://home.test/stream', handlers);
});

test('the socket bounds UTF-8 bytes before delivery', () => {
  const seen = [];
  webSocketFactory(Socket)('wss://home.test/', {
    ...handlers, message: s => seen.push(s.length), closed: c => seen.push(c),
  });
  const socket = Socket.latest;
  socket.onmessage({ data: 'é'.repeat(10240) });
  socket.onmessage({ data: 'é'.repeat(10241) });
  expect(seen).toEqual([10240, 1009]);
  expect(socket.closed).toBe(true);
});

test('a throwing socket handler ends the connection once', () => {
  let ends = 0;
  webSocketFactory(Socket)('wss://home.test/', {
    ...handlers, open() { throw Error(); }, closed() { ends++; throw Error(); },
  });
  const socket = Socket.latest;
  socket.onopen({});
  socket.onclose?.({ code: 1000 });
  expect(socket.closed).toBe(true);
  expect(ends).toBe(1);
});
