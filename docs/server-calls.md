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

For member-only history, pass the service's own `{ entries, heads, pending? }` directly to `verify()`. Supply the account's held authority entries, relevant pending objects and receipts, and current homes' signed heads as envelope bytes. Keep the home URLs in service configuration current as homes change.

The verifier checks the three HTTP binding fields before reserving the call. If the request differs or the binding is missing, it returns `requestMismatch` once the call passes protocol verification. In Node, pass a Fetch `Request` or an object with `method`, the absolute HTTPS `url`, `headers` and raw `Uint8Array` body bytes when there is a body. The Fetch path reads a clone so the handler can still read the request.

The path is signed and checked as the server routes it, and it has one spelling, so that no server reads it as another path than a condition on it did. Below the audience, each segment is what `encodeURIComponent` makes of its text: build a path as `'/tasks/' + encodeURIComponent(id)`. `signRequest` throws and the verifier answers `requestMismatch` for any other spelling (`%61` for `a`, `%7E` for `~`, a raw `:` or `@`, lowercase hex), for an empty, `.` or `..` segment, and for a segment whose text holds a slash, a backslash, a `;`, a `%` or a control character. Put such a value in the query or the body. A last slash is part of the path: `/tasks` and `/tasks/` are two paths. Route on the same path that you give the verifier: do not decode it a second time, and do not turn its characters into similar ones (a full-width `．` or `／` is an ordinary character here). The query is signed as it was sent and has no such rule. A home has a stricter rule of its own: it answers 400 to a path with a `%`, a backslash, or an empty, `.` or `..` segment, and decodes nothing.

Use one open file store in one process, with a dedicated log path and its `.compact` sibling. For durable application effects, commit an effect record with the operation and supply `effectRecord(reservation)` to `FileReplayStore.open`. Recovery marks a pending row completed when that record has the matching call digest and abandoned when there is no record. Both outcomes retain the replay key for the Rust replay window, so a client retries with a newly signed call and a fresh request ID. Pass the verified caller to `complete` or `abandon` to identify the full replay key when multiple callers could use the same request ID.

## Show and enforce access tiers

A page's access tier says from where it can be opened: `local`, `tailnet`, `tunnel` or `public`. The library's owner declares one for each namespace with [`colophon tier`](cli.md#access-tiers). The server says which tier each of its listeners is for, and `tierGuard` holds every HTML answer to both.

```ts
import { init } from '@colophon/core/session';
import { checkTierListener, pageTier, tierGuard, tierMark } from '@colophon/core/server';

await init();
const hostname = '127.0.0.1';
checkTierListener('tailnet', hostname);
const guarded = tierGuard('tailnet', async () => {
  const tier = await pageTier(session, ['notes']);
  return new Response(`<!doctype html><title>Notes</title><body>${tierMark(tier)}…</body>`,
    { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
});
Bun.serve({ hostname, port: 8080, fetch: (request, server) => guarded(request, server.requestIP(request)?.address) });
```

A page without the mark is answered with 500, and so is one compressed before the guard: compress after it. A page whose tier is nearer than the listener is answered with 404. A request that came through a proxy reaching further than the listener's tier, such as a public tunnel pointed at a Tailscale address, is answered with 403 before the handler runs. The guard knows a proxy by the headers it adds. One that adds none it knows, such as `ssh -R` or a raw TCP forward, looks like the listener's own network, and so does one in front of a Tailscale listener that adds only `X-Forwarded-For`, `X-Forwarded-Host` or `X-Forwarded-Proto`, because `tailscale serve` adds those too. Point such a proxy only at a `tunnel` or `public` listener. The member whose session is used needs read access to `library.tiers`; a tier it cannot read counts as `local`.

A tier is never a reason to let someone in. Verify the caller and check its grants on every tier. Answers that are not HTML pass through the guard, so a handler that serves records or files calls `tierReaches` itself with the `arrived` value it is given.
