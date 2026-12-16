function f(s) {
  const a = Buffer.from(s);
  const b = Buffer.alloc(10);
  return Buffer.isBuffer(a) ? a : b;
}
