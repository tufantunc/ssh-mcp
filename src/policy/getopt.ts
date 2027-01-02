/**
 * Taking a `getopt_long` command line apart, for the readers that need an option's value
 * (`sed.ts`, `option-carriers.ts`). `reader-grammar.ts` accepts or refuses an argument
 * list and returns no values; the wrappers' tables answer only where a command starts.
 */

export interface GetoptGrammar {
  /** Letters whose value is the rest of their word or, with none, the next word. */
  valued: string;
  /** Letters whose value is only ever the rest of their word (sed's `-i.bak`). */
  attached?: string;
  /** Long options that take a value, attached with `=` or as the next word. */
  valuedNames: readonly string[];
  /** Long options that take none, or only an attached one. */
  switchNames: readonly string[];
}

export interface GetoptOption {
  /** The letter, or the long name in full where the word names one. */
  name: string;
  value: string;
  /** The word its value ends in: its own, or the next one. */
  at: number;
}

export interface Getopt {
  options: GetoptOption[];
  operands: string[];
  /** The word the first operand is, or -1. */
  operandAt: number;
  /** The operands that stand behind a `--`. */
  behindDashes: string[];
  /** How many of the options stand before the first operand. */
  leading: number;
}

/** Whether `spelled` is `name`, or it cut short to no less than `shortest` characters. */
export function isAbbreviation(spelled: string, name: string, shortest: number): boolean {
  return spelled.length >= shortest && name.startsWith(spelled);
}

/**
 * The long option `spelled` stands for: a name in full before any it is a prefix of
 * (`--start` is not `--startas`). A prefix of several is refused by `getopt_long`; here
 * one that takes a value goes first, and a switch is named only when no other fits.
 */
function longOption(spelled: string, grammar: GetoptGrammar): { name: string; valued: boolean } {
  if (grammar.valuedNames.includes(spelled)) return { name: spelled, valued: true };
  if (grammar.switchNames.includes(spelled)) return { name: spelled, valued: false };
  const valued = grammar.valuedNames.find((name) => name.startsWith(spelled));
  if (valued !== undefined) return { name: valued, valued: true };
  const switches = grammar.switchNames.filter((name) => name.startsWith(spelled));
  return { name: switches.length === 1 ? switches[0] : spelled, valued: false };
}

/**
 * Options are read behind operands too, as GNU's `getopt_long` does, unless
 * `endsAtOperand`: a BSD's `getopt` takes everything from the first operand on for one.
 */
export function readGetopt(args: string[], grammar: GetoptGrammar, endsAtOperand = false): Getopt {
  const options: GetoptOption[] = [];
  const operands: string[] = [];
  let behindDashes: string[] = [];
  let leading: number | null = null;
  let operandAt = -1;
  for (let i = 0; i < args.length; i++) {
    const word = args[i];
    if (word === '--') {
      behindDashes = args.slice(i + 1);
      operands.push(...behindDashes);
      if (operandAt === -1 && behindDashes.length > 0) operandAt = i + 1;
      break;
    }
    if (word.startsWith('--')) {
      const eq = word.indexOf('=');
      const { name, valued } = longOption(word.slice(2, eq === -1 ? undefined : eq), grammar);
      const next = eq === -1 && valued ? args[++i] : undefined;
      options.push({ name, value: eq === -1 ? next ?? '' : word.slice(eq + 1), at: i });
    } else if (word.startsWith('-') && word.length > 1) {
      for (let k = 1; k < word.length; k++) {
        const name = word[k];
        const rest = word.slice(k + 1);
        if (grammar.valued.includes(name)) options.push({ name, value: rest !== '' ? rest : args[++i] ?? '', at: i });
        else if (grammar.attached?.includes(name)) options.push({ name, value: rest, at: i });
        else {
          options.push({ name, value: '', at: i });
          continue;
        }
        break;
      }
    } else {
      leading ??= options.length;
      if (operandAt === -1) operandAt = i;
      if (endsAtOperand) {
        operands.push(...args.slice(i));
        break;
      }
      operands.push(word);
    }
  }
  return { options, operands, operandAt, behindDashes, leading: leading ?? options.length };
}
