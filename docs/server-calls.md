# Verify Colophon calls in a Bun or Node service

Use `signRequest(session, audience, purpose, request)` from `@colophon/core/session` to sign each HTTP attempt. `session.signCall` signs only the arguments you pass it. `signRequest` constructs the same arguments as a call to a home: the HTTP method, the path and query relative to the HTTPS audience, and the lowercase hex SHA-256 digest of the body bytes. Send the resulting call in `Authorization: Colophon <call>`.

```ts
import { signRequest } from '@colophon/core/session';

const audience = 'https://tasks.example/v1';
const request = new Request(audience + '/tasks/read', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ project: 'demo' }),
});
const call = await signRequest(session, audience, 'task.read', request);
request.headers.set('Authorization', `Colophon ${call}`);
const response = await fetch(request);
```

The service configures the expected account ID and its current home URLs. `HomeAuthority` fetches public authority and pending pages and each home's signed head. It shares concurrent loads and caches the result for up to 30 seconds, the minimum policy `headMaxAge`. On each verification, the core checks signed heads against the actual policy and requires `headQuorum` fresh heads from current homes. A cache entry can still yield `stale` if the homes supplied old heads.

```ts
import { CallVerificationError, CallVerifier, FileReplayStore, HomeAuthority } from '@colophon/core/server';

const authority = new HomeAuthority({ account: operatorAccountId, homes: operatorHomeUrls });
const replayStore = FileReplayStore.open('./calls.log');
const verifier = new CallVerifier({
  audiences: ['https://tasks.example/v1'],
  purposes: ['task.read'],
  replayStore,
});

Bun.serve({
  async fetch(request) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/v1/tasks/read') {
      return new Response(null, { status: 404 });
    }
    try {
      const caller = await verifier.verify(request, authority);
      const payload = await request.json().catch(() => null);
      const project = payload?.project;
      if (typeof project !== 'string') {
        await verifier.abandon(caller);
        return new Response(null, { status: 400 });
      }
      await verifier.complete(caller, 'ok');
      return Response.json({ project, requestedBy: caller.id });
    } catch (error) {
      if (error instanceof CallVerificationError) {
        const status = ['stale', 'unavailable'].includes(error.code) ? 503 : 403;
        return new Response(null, { status });
      }
      throw error;
    }
  },
});
```

For member-only history, pass the service's own `{ entries, heads, pending?, predecessor? }` directly to `verify()`. Supply the account's held authority entries, relevant pending objects and receipts, and current homes' signed heads as envelope bytes. Include Swift predecessor entries when the account requires them. You can also supply those predecessor bytes to `HomeAuthority` when the rest of the history is public. Keep the home URLs in service configuration current as homes change.

The verifier checks the three HTTP binding fields before reserving the call. If the request differs or the binding is missing, it returns `requestMismatch` once the call passes protocol verification. In Node, pass a Fetch `Request` or an object with `method`, the absolute HTTPS `url`, `headers` and raw `Uint8Array` body bytes when there is a body. The Fetch path reads a clone so the handler can still read the request.

Use one open file store in one process, with a dedicated log path and its `.compact` sibling. For durable application effects, commit an effect record with the operation and supply `effectRecord(reservation)` to `FileReplayStore.open`. Recovery marks a pending row completed when that record has the matching call digest and abandoned when there is no record. Both outcomes retain the replay key for the Rust replay window, so a client retries with a newly signed call and a fresh request ID. Pass the verified caller to `complete` or `abandon` to identify the full replay key when multiple callers could use the same request ID.
