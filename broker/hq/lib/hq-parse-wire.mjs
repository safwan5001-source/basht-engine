// Wire format between the broker (client) and the parse worker. One request per connection:
//   [u32 BE headerLength][header JSON][blob 0][blob 1] ...      (blob sizes are listed in the header; total capped)
// request header : { cmd, args, timeoutMs, stdoutMode, stdoutCap, stdinSize, files: [{ name, size }], outputs: [names] }
// response header: { ok, error?, code, over, bytes, stderr, stdoutSize, outputs: [{ name, size }] }
export const MAX_TOTAL = 200 * 1024 * 1024;
export const MAX_HEADER = 64 * 1024;

export function encodeFrame(header, blobs) {
  const h = Buffer.from(JSON.stringify(header), 'utf8');
  const len = Buffer.alloc(4); len.writeUInt32BE(h.length);
  return Buffer.concat([len, h, ...blobs]);
}

/**
 * Incremental decoder: feed chunks, get { header, blobs } once complete (or throw on a malformed / oversized frame).
 * Linear time (chunks are collected in a list and joined ONCE when the frame is complete: second review, finding 2).
 *   onHeader(header, sizes)  called once, as soon as the header is known and BEFORE the blobs are read: it may throw to reject early (BUSY, too large)
 *   maxTotal                 the caller's own bound on the blobs (default MAX_TOTAL): a reply larger than the request allows is refused at its header
 */
export function createDecoder(sizesOf, { onHeader = null, maxTotal = MAX_TOTAL } = {}) {
  const chunks = []; let have = 0; let header = null; let need = 0; let hl = 0; let done = false;
  function headBytes(n) { const b = Buffer.concat(chunks, have); chunks.length = 0; chunks.push(b); return b.subarray(0, n); }
  return {
    push(chunk) {
      if (done) return null;
      chunks.push(chunk); have += chunk.length;
      if (have > maxTotal + MAX_HEADER + 8) throw new Error('frame too large');
      if (header === null) {
        if (have < 4) return null;
        const head = headBytes(Math.min(have, 4 + MAX_HEADER));
        hl = head.readUInt32BE(0);
        if (hl === 0 || hl > MAX_HEADER) throw new Error('bad header length');
        if (have < 4 + hl) return null;
        header = JSON.parse(head.subarray(4, 4 + hl).toString('utf8'));
        if (!header || typeof header !== 'object' || Array.isArray(header)) throw new Error('bad header');
        const sizes = sizesOf(header);
        if (!sizes.every((n) => Number.isInteger(n) && n >= 0) || sizes.reduce((a, b) => a + b, 0) > maxTotal) throw new Error('bad blob sizes');
        header.__sizes = sizes;
        need = 4 + hl + sizes.reduce((a, b) => a + b, 0);
        if (onHeader) onHeader(header, sizes);
      }
      if (have < need) return null;
      const all = Buffer.concat(chunks, have); done = true;
      const blobs = []; let o = 4 + hl;
      for (const n of header.__sizes) { blobs.push(all.subarray(o, o + n)); o += n; }
      const h = header; delete h.__sizes;
      return { header: h, blobs };
    },
  };
}

export const requestSizes = (h) => [Number(h.stdinSize) || 0, ...(Array.isArray(h.files) ? h.files.map((f) => Number(f.size)) : [])];
export const responseSizes = (h) => [Number(h.stdoutSize) || 0, ...(Array.isArray(h.outputs) ? h.outputs.map((f) => Number(f.size)) : [])];
