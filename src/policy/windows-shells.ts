/**
 * How PowerShell and cmd.exe find the command on their own command line
 * (GHSA-cq94-8m24-g3v3).
 *
 * PowerShell's rules are those of its `CommandLineParameterParser`: a parameter starts
 * with `/` or any dash, a second equal dash is dropped, and a name is matched without
 * case as any prefix no shorter than the one the parser lists for it. A table of
 * spellings missed most of them.
 */
import { asCommandLine } from './bash-rewrite.js';
import { isAbbreviation } from './getopt.js';

export type WindowsShell = 'pwsh' | 'powershell' | 'cmd';

/** What a command line hands to the shell it starts. */
export interface ShellHandover {
  /** The command as text, or as the base64 it arrives in. Asked for only when it is read: it may be the rest of the line. */
  command: () => string;
  encoded: boolean;
  /** It is the rest of the line, not one word of it. */
  takesRest: boolean;
  /** What it runs can be read as a command here, or is a script file by its name. */
  readable: boolean;
}

/**
 * What the shell at `words[from]` runs.
 *
 * @param atHead It is certainly the command and not a word of another one.
 */
export function readWindowsShell(shell: WindowsShell, words: string[], from: number, atHead: boolean): ShellHandover[] {
  return shell === 'cmd' ? readCmd(words, from, atHead) : readPowerShell(words, from, shell === 'powershell', atHead);
}

/** `-`, en dash, em dash and horizontal bar: `CharExtensions.IsDash`. */
const DASHES = '-\u2013\u2014\u2015';

/** The parameters that take no word of their own, each with its shortest accepted prefix. */
const SWITCHES: ReadonlyArray<readonly [name: string, shortest: number]> = [
  ['help', 1], ['?', 1], ['login', 1], ['noexit', 3], ['noprofile', 3], ['nologo', 3], ['noninteractive', 4],
  ['interactive', 1], ['sta', 3], ['mta', 3], ['noprofileloadtime', 17],
];

/**
 * The parameter name a word spells, or null for a word that is no parameter. White space
 * around it is dropped, as the parser does: `pwsh ' -c' CMD`. .NET counts U+0085 as such.
 */
function parameterName(given: string): string | null {
  const word = given.replaceAll('\u0085', ' ').trim();
  const first = word[0];
  if (first === undefined || (first !== '/' && !DASHES.includes(first))) return null;
  return word.slice(first !== '/' && word[1] === first ? 2 : 1).toLowerCase();
}

/**
 * The path of one script and arguments that PowerShell only passes on. Anything it reads
 * as more than that (`.\x.ps1; Stop-Computer`, `a.ps1 $(b)`) is a command.
 */
function isScriptFile(words: string[]): boolean {
  return /^[^\s;|&(){}$`#'"]+\.ps1$/i.test(words[0]) && !words.some((word) => /[;|&(){}$`#\n]/.test(word));
}

/**
 * Only at the head may a word that is neither a parameter nor the value of one stand
 * before the command, or be it: Windows PowerShell takes the words for the command, and
 * `pwsh` takes the first for a script file.
 */
function readPowerShell(words: string[], from: number, windowsPowerShell: boolean, atHead: boolean): ShellHandover[] {
  const found = asEarlierReleasesRead(words, from, atHead);
  const addWord = (word: string | undefined, encoded: boolean): void => {
    if (word !== undefined) found.push({ command: () => word, encoded, takesRest: false, readable: false });
  };
  const addRest = (start: number, readable: boolean): void => {
    if (start < words.length) found.push({ command: () => words.slice(start).join(' '), encoded: false, takesRest: true, readable });
  };
  /** Where a parameter may stand. More than one way to go on from each, each taken once. */
  const places = new Set([from + 1]);
  for (const i of places) {
    if (i >= words.length) continue;
    const name = parameterName(words[i]);
    if (name === null) {
      if (words[i].trim() === '' || (atHead && !windowsPowerShell)) places.add(i + 1);
      else if (atHead) addRest(i, isScriptFile(words.slice(i)));
    } else if (name === 'commandwithargs' || name === 'cwa') {
      // The words after the command are its `$args`.
      addWord(words[i + 1], false);
    } else if (isAbbreviation(name, 'command', 1)) {
      // Everything after it is the command, joined with spaces.
      addRest(i + 1, false);
    } else if (isAbbreviation(name, 'encodedcommand', 1) || name === 'ec') {
      addWord(words[i + 1], true);
      places.add(i + 2);
    } else if (isAbbreviation(name, 'file', 1)) {
      // A script file, and the words after it are the script's.
    } else if (SWITCHES.some(([full, shortest]) => isAbbreviation(name, full, shortest))) {
      places.add(i + 1);
    } else {
      // It takes the next word, whatever that looks like: `-wd -f /c CMD`. It may also be
      // a switch this table does not have, and the next word a parameter.
      places.add(i + 2);
      if (parameterName(words[i + 1] ?? '') !== null) places.add(i + 1);
    }
  }
  return found;
}

/** The program flags of earlier releases: the names in full, a word that starts with one, a cluster that holds one. */
const EARLIER_FLAG = /^-(?:[ce]|command|encodedcommand)$/i;
const EARLIER_ATTACHED = /^-(?:Command|EncodedCommand|[ce])(.+)$/;
const EARLIER_CLUSTER = /^-(?=[a-z]{2,3}$)[a-z]*?([ce])/i;

/**
 * The one word earlier releases took for the program, whatever else is found.
 *
 * It is not always PowerShell's: `-ep` takes a policy, and what follows `-File x.ps1` is
 * the script's. Such a line asked for approval, or was refused, and still does: a line is
 * not to come out lower than it did.
 */
function asEarlierReleasesRead(words: string[], from: number, atHead: boolean): ShellHandover[] {
  for (let i = from + 1; i < words.length; i++) {
    const word = words[i];
    const attached = EARLIER_ATTACHED.exec(word)?.[1];
    const flag = EARLIER_FLAG.test(word) || attached !== undefined || EARLIER_CLUSTER.test(word);
    if (!flag) {
      if (!atHead && word !== '' && !word.startsWith('-')) return [];
      continue;
    }
    const inWord = attached !== undefined && /^=|\s/.test(attached) ? attached.replace(/^=/, '') : null;
    const command = inWord ?? words[i + 1];
    return command === undefined ? [] : [{
      command: () => command, encoded: /^-e/i.test(word) || EARLIER_CLUSTER.exec(word)?.[1].toLowerCase() === 'e', takesRest: false, readable: false,
    }];
  }
  return [];
}

/** A word of cmd.exe switches that ends in the one the command follows (`/c`, `/s/c`, `/v:on/k`). */
const CMD_RUNS = /^\/{1,2}(?:[a-z](?::[a-z0-9]*)?\/)*[ckr]/i;

/**
 * A command without what cmd.exe drops before it looks the command up: `^`, its escape
 * character outside double quotes, and what may stand in front of a command, the `@` that
 * keeps it from being shown and the characters that separate words as a space does (a `;`
 * is one too, and ends a command for every reader here).
 */
function asCmdReads(command: string): string {
  return command
    .replace(/"[^"]*"|\^([\s\S])/g, (all, escaped: string | undefined) => escaped ?? all)
    .replace(/(^|[&|(])[\s@,=]+/g, '$1');
}

/**
 * The word that is the command in one of cmd.exe's, behind the words of its own that run
 * another: `call CMD`, `start "title" /b CMD`, `if exist f CMD`. -1 when there is none.
 */
export function cmdCommandWord(words: string[]): number {
  let i = 0;
  for (;;) {
    const word = words[i]?.toLowerCase();
    if (word === undefined) return -1;
    if (word === 'call') i++;
    else if (word === 'start') {
      i++;
      // A title is in quotes, which are gone by now: a space tells it, or nothing in it.
      if (words[i] === '' || /\s/.test(words[i] ?? '')) i++;
      while (words[i]?.startsWith('/')) i += /^\/(?:d|node|affinity)$/i.test(words[i]) ? 2 : 1;
    } else if (word === 'if') {
      i++;
      while (/^(?:\/i|not)$/i.test(words[i] ?? '')) i++;
      if (/^(?:exist|defined|errorlevel|cmdextversion)$/i.test(words[i] ?? '')) i += 2;
      else if (/[^=]==[^=]/.test(words[i] ?? '')) i++;
      else i += 3;
    } else return i;
  }
}

/**
 * The command `cmd.exe` runs: what follows `/c`, `/k` or `/r`, attached to it or not.
 * Away from the command word nothing may be attached (`x cmd /root/file`). Alone, a word
 * is the command line itself (`cmd /c "a & b"`); among others it keeps the quotes it came
 * in (`cmd /c findstr "error|reboot" log.txt`).
 */
function readCmd(words: string[], from: number, atHead: boolean): ShellHandover[] {
  for (let i = from + 1; i < words.length; i++) {
    const runs = CMD_RUNS.exec(words[i]);
    if (runs !== null) {
      const attached = words[i].slice(runs[0].length);
      if (attached !== '' ? !atHead : words[i + 1] === undefined) return [];
      const command = (): string => {
        const rest = [attached, ...words.slice(i + 1)].filter((word) => word !== '');
        if (rest.length === 1) return asCmdReads(rest[0]);
        // Among others, a word with a space in it was in quotes.
        const [first, ...others] = rest.map((word) => (/\s/.test(word) ? word : asCmdReads(word)));
        return asCommandLine(first === '' ? others : [first, ...others]);
      };
      return [{ command, encoded: false, takesRest: true, readable: true }];
    }
    if (!atHead && !words[i].startsWith('/')) return [];
  }
  return [];
}
