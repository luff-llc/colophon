// Freeze the first successful signed head after activation. Preserve error responses.
export function rollback() {
  let head;
  return {
    name: 'rollback',
    matches: (method, path) => method === 'GET' && path === '/head',
    async transform(response) {
      const bytes = await response.clone().arrayBuffer();
      if (!head) {
        head = new Uint8Array(bytes);
        return;
      }
      const live = new Uint8Array(bytes);
      if (head.length === live.length && head.every((b, i) => b === live[i])) return;
      return new Response(head, { headers: { 'content-type': 'application/json' } });
    },
  };
}
