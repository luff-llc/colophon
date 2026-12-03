// Withhold the entire suffix requested by this reader.
export const withhold = {
  name: 'withhold',
  matches: (method, path) => method === 'GET' && path === '/authority',
  async transform(response) {
    const page = await response.clone().json();
    if (!page.entries.length) return;
    return Response.json({ ...page, entries: [], receipts: [], more: false });
  },
};
