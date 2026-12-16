import util from 'util';
export function check(v) {
  // ruleid: compat-node23-util-is-removed
  if (util.isString(v)) return 's';
  // ruleid: compat-node23-util-is-removed
  if (util.isNullOrUndefined(v)) return 'n';
  return 'o';
}
