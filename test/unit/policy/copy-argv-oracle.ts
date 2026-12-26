/**
 * A test-only model of what `cp`, `mv` and `install` do with an argv on the systems there
 * are, written apart from `src/policy/write-verbs.ts`: that file reads every word as each
 * part it may have, this one parses the argv the way one getopt does and says where the
 * file lands. Whatever one of these systems writes, the reader must name.
 */

export interface CopySystem {
  name: string;
  /** Whether options are read after an operand (GNU), or the first operand ends them. */
  permute: boolean;
  /** Per verb: the letters that take a value, and every letter the system knows. */
  verbs: Record<string, { values: string; letters: string; target: boolean; directory: boolean }>;
  /** Long options, true when the value may be the next word. None on BSD. */
  long: Record<string, boolean> | null;
}

const GNU_LONG = {
  suffix: true, 'target-directory': true, mode: true, owner: true, group: true, sparse: true, 'no-preserve': true,
  'strip-program': true, verbose: false, force: false, backup: false, update: false, preserve: false,
};
const GNU_VERBS = {
  cp: { values: 'St', letters: 'abdfiHlLnPprRsStTuvxZ', target: true, directory: false },
  mv: { values: 'St', letters: 'bfinStTuvZ', target: true, directory: false },
  install: { values: 'gmoSt', letters: 'bcCdDgmopsStTvZ', target: true, directory: true },
};
const withZ = (verb: { values: string; letters: string; target: boolean; directory: boolean }) =>
  ({ ...verb, values: `${verb.values}Z` });

export const SYSTEMS: CopySystem[] = [
  { name: 'GNU', permute: true, verbs: GNU_VERBS, long: GNU_LONG },
  { name: 'GNU with POSIXLY_CORRECT', permute: false, verbs: GNU_VERBS, long: GNU_LONG },
  {
    name: 'coreutils before 8.22', permute: true, long: GNU_LONG,
    verbs: { cp: withZ(GNU_VERBS.cp), mv: withZ(GNU_VERBS.mv), install: withZ(GNU_VERBS.install) },
  },
  {
    name: 'BSD', permute: false, long: null,
    verbs: {
      cp: { values: '', letters: 'aclNnPpSsvXxfiRrHL', target: false, directory: false },
      mv: { values: '', letters: 'finhv', target: false, directory: false },
      install: { values: 'BDfghlmMNoT', letters: 'bBCcdDfghlmMNopSsTUv', target: false, directory: true },
    },
  },
];

/** What one run writes: its destinations, and the sources copied to them. Neither when it would stop with an error. */
interface Run { destinations: string[]; sources: string[] }
const FAILS: Run = { destinations: [], sources: [] };

/** The words of the argv that system writes to: none when it would stop with an error. */
export const destinationsOf = (system: CopySystem, verb: string, args: string[]): string[] =>
  run(system, verb, args).destinations;

/** The paths of the copies when the destination is a directory: each source's last segment in it. */
export function copiesOf(system: CopySystem, verb: string, args: string[]): string[] {
  const { destinations, sources } = run(system, verb, args);
  return destinations.flatMap((to) => sources.map((source) => `${to}/${source.split('/').filter((part) => part !== '').pop() ?? ''}`));
}

function run(system: CopySystem, verb: string, args: string[]): Run {
  const { values, letters, target, directory } = system.verbs[verb];
  const operands: string[] = [];
  const directories: string[] = [];
  let creates = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') { operands.push(...args.slice(i + 1)); break; }
    if (arg.startsWith('--') && system.long !== null) {
      const [name, attached] = arg.slice(2).split(/=(.*)/s);
      const matching = Object.keys(system.long).filter((long) => long === name || long.startsWith(name));
      const long = matching.includes(name) ? name : matching[0];
      if (matching.length === 0 || (long !== name && matching.length > 1)) return FAILS;
      const value = attached ?? (system.long[long] ? args[++i] : undefined);
      if (system.long[long] && value === undefined) return FAILS;
      if (long === 'target-directory') directories.push(value as string);
      continue;
    }
    if (arg.length > 1 && arg.startsWith('-')) {
      for (let j = 1; j < arg.length; j++) {
        if (!letters.includes(arg[j])) return FAILS;
        if (directory && arg[j] === 'd') creates = true;
        if (!values.includes(arg[j])) continue;
        const value = j + 1 < arg.length ? arg.slice(j + 1) : args[++i];
        if (value === undefined) return FAILS;
        if (target && arg[j] === 't') directories.push(value);
        break;
      }
      continue;
    }
    if (!system.permute) { operands.push(...args.slice(i)); break; }
    operands.push(arg);
  }
  if (creates) return { destinations: operands, sources: [] };
  if (directories.length > 0) return { destinations: directories.slice(-1), sources: operands };
  return operands.length >= 2 ? { destinations: operands.slice(-1), sources: operands.slice(0, -1) } : FAILS;
}
