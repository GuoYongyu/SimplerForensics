import { parseIp, decodeShard, lookupShard } from './database.js';
const cache = new Map();
let manifestPromise;
function manifest() {
  if (!manifestPromise) manifestPromise = fetch('./data/indexed/manifest.json').then(response => {
    if (!response.ok) throw new Error(`索引载入失败（${response.status}）`);
    return response.json();
  }).catch(error => { manifestPromise = null; throw error; });
  return manifestPromise;
}
async function shard(source, ip, progress) {
  const index = await manifest();
  let entry;
  // Adaptive shards use longer prefixes in dense networks.
  const head = new DataView(ip.bytes.buffer, ip.bytes.byteOffset).getUint32(0);
  for (let bits = 32; bits >= 8; bits -= 4) {
    const prefix = bits === 32 ? head : head >>> (32 - bits);
    entry = index.sources[source]?.[`${ip.version}/${bits}/${prefix.toString(16)}`];
    if (entry) break;
  }
  if (!entry) return null;
  const { size, file } = entry;
  const url = `./data/indexed/${file}`;
  if (cache.has(url)) {
    const entry = cache.get(url); cache.delete(url); cache.set(url, entry);
    progress('使用已缓存网段');
    return entry;
  }
  const promise = (async () => {
    const response = await fetch(url);
    if (!response.ok) throw new Error(`数据载入失败（${response.status}）`);
    const reader = response.body.getReader();
    const chunks = []; let received = 0;
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      chunks.push(value); received += value.length;
      progress(`加载网段 ${Math.min(100, Math.round(received / size * 100))}%`);
    }
    const bytes = new Uint8Array(received); let offset = 0;
    chunks.forEach(chunk => { bytes.set(chunk, offset); offset += chunk.length; });
    return decodeShard(bytes.buffer);
  })();
  cache.set(url, promise);
  while (cache.size > 12) cache.delete(cache.keys().next().value);
  try { return await promise; } catch (error) { cache.delete(url); throw error; }
}
self.onmessage = async ({ data: { id, address } }) => {
  const ip = parseIp(address);
  if (!ip) { self.postMessage({ id, type: 'fatal', error: '请输入有效的 IPv4 或 IPv6 地址。' }); return; }
  await Promise.all(['ip2region', 'dbip', 'iptoasn'].map(async source => {
    try {
      const db = await shard(source, ip, message => self.postMessage({ id, type: 'progress', source, message }));
      const fields = db ? lookupShard(db, ip) : null;
      self.postMessage({ id, type: 'result', source, fields });
    } catch (error) { self.postMessage({ id, type: 'result', source, error: error.message }); }
  }));
  self.postMessage({ id, type: 'done' });
};
