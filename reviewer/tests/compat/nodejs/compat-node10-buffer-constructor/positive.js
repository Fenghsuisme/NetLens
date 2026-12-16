function f(s) {
  // ruleid: compat-node10-buffer-constructor
  const a = new Buffer(s);
  // ruleid: compat-node10-buffer-constructor
  const b = Buffer(10);
  return [a, b];
}
