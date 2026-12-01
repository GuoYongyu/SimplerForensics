// Minimal Buffer-compatible Uint8Array surface used by the upstream browser-buffer search path.
class BrowserBuffer extends Uint8Array {
  static alloc(size) { return new BrowserBuffer(size); }
  static from(value) { return new BrowserBuffer(value); }
  static isBuffer(value) { return value instanceof BrowserBuffer; }
  readUInt16LE(offset) { return this[offset] | (this[offset + 1] << 8); }
  readUint16LE(offset) { return this.readUInt16LE(offset); }
  readUInt16BE(offset) { return (this[offset] << 8) | this[offset + 1]; }
  readUint16BE(offset) { return this.readUInt16BE(offset); }
  readUInt32LE(offset) { return (this[offset] | (this[offset + 1] << 8) | (this[offset + 2] << 16) | (this[offset + 3] << 24)) >>> 0; }
  readUint32LE(offset) { return this.readUInt32LE(offset); }
  copy(target, targetStart = 0, sourceStart = 0, sourceEnd = this.length) { target.set(this.subarray(sourceStart, sourceEnd), targetStart); return sourceEnd - sourceStart; }
  toString(encoding = 'utf-8', start = 0, end = this.length) { if (encoding !== 'utf-8' && encoding !== 'utf8') throw new Error(`Unsupported encoding: ${encoding}`); return new TextDecoder().decode(this.subarray(start, end)); }
}
globalThis.Buffer = BrowserBuffer;
