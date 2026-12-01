// Shared, dependency-free reader for the prebuilt local IP range shards.
export function parseIp(raw) {
  let value = raw.trim();
  if (value.startsWith('[') && value.endsWith(']')) value = value.slice(1, -1);
  function v4(text) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return null;
    const parts = text.split('.').map(Number);
    return parts.some(n => n > 255) ? null : new Uint8Array(parts);
  }
  if (!value.includes(':')) {
    const bytes = v4(value);
    return bytes ? { version: 4, bytes, prefix: bytes[0] } : null;
  }
  if (value.includes('.')) {
    const i = value.lastIndexOf(':');
    const tail = v4(value.slice(i + 1));
    if (!tail) return null;
    value = `${value.slice(0, i)}:${((tail[0] << 8) | tail[1]).toString(16)}:${((tail[2] << 8) | tail[3]).toString(16)}`;
  }
  if (!/^[\da-f:]+$/i.test(value)) return null;
  const halves = value.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.some(g => !/^[\da-f]{1,4}$/i.test(g))) return null;
  const bytes = new Uint8Array(16);
  groups.forEach((g, i) => { const n = parseInt(g, 16); bytes[i * 2] = n >> 8; bytes[i * 2 + 1] = n & 255; });
  return { version: 6, bytes, prefix: (bytes[0] << 4) | (bytes[1] >> 4) };
}

export function decodeShard(buffer) {
  const view = new DataView(buffer), bytes = new Uint8Array(buffer);
  if (buffer.byteLength < 12 || String.fromCharCode(...bytes.subarray(0, 4)) !== 'IPR1') throw new Error('数据库格式错误');
  const width = view.getUint32(4, true), count = view.getUint32(8, true);
  const stride = width * 2 + 4, end = 12 + count * stride;
  if (![4, 16].includes(width) || end > buffer.byteLength) throw new Error('数据库索引不完整');
  const fields = JSON.parse(new TextDecoder().decode(bytes.subarray(end)));
  return { view, bytes, width, count, stride, fields };
}

export function lookupShard(db, ip) {
  if (db.width !== ip.bytes.length) throw new Error('数据库 IP 版本不匹配');
  function compare(offset) {
    for (let i = 0; i < db.width; i++) {
      const d = ip.bytes[i] - db.bytes[offset + i];
      if (d) return d;
    }
    return 0;
  }
  let lo = 0, hi = db.count - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1, offset = 12 + mid * db.stride;
    if (compare(offset) < 0) hi = mid - 1;
    else if (compare(offset + db.width) > 0) lo = mid + 1;
    else {
      const fields = db.fields[db.view.getUint32(offset + db.width * 2, true)];
      if (!fields) throw new Error('数据库字段不完整');
      return fields;
    }
  }
  return null;
}
