import util from 'util';
export function check(v) {
  if (typeof v === 'string') return 's';
  if (v === null || v === undefined) return 'n';
  return util.inspect(v);
}
