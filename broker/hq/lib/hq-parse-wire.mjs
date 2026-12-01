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

/** Incremental decoder: feed chunks, get { header, blobs } once complete (or throw on a malformed / oversized frame). */
export function createDecoder(sizesOf) {
  let buf = Buffer.alloc(0); let header = null; let need = 0;
  return {
    push(chunk) {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > MAX_TOTAL + MAX_HEADER + 8) throw new Error('frame too large');
      if (header === null) {
        if (buf.length < 4) return null;
        const hl = buf.readUInt32BE(0);
        if (hl === 0 || hl > MAX_HEADER) throw new Error('bad header length');
        if (buf.length < 4 + hl) return null;
        header = JSON.parse(buf.subarray(4, 4 + hl).toString('utf8'));
        const sizes = sizesOf(header);
        if (!sizes.every((n) => Number.isInteger(n) && n >= 0) || sizes.reduce((a, b) => a + b, 0) > MAX_TOTAL) throw new Error('bad blob sizes');
        need = 4 + hl + sizes.reduce((a, b) => a + b, 0);
        header.__sizes = sizes; header.__off = 4 + hl;
      }
      if (buf.length < need) return null;
      const blobs = []; let o = header.__off;
      for (const n of header.__sizes) { blobs.push(buf.subarray(o, o + n)); o += n; }
      const h = header; delete h.__sizes; delete h.__off;
      return { header: h, blobs };
    },
  };
}

export const requestSizes = (h) => [Number(h.stdinSize) || 0, ...(Array.isArray(h.files) ? h.files.map((f) => Number(f.size)) : [])];
export const responseSizes = (h) => [Number(h.stdoutSize) || 0, ...(Array.isArray(h.outputs) ? h.outputs.map((f) => Number(f.size)) : [])];
