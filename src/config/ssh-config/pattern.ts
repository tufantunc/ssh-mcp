export interface PatternOptions {
  /** Host patterns: true. Include globs: false, a wildcard stays inside one path segment. */
  starMatchesSlash: boolean;
  /**
   * Host patterns: true. Include globs: false, as OpenSSH's glob runs without GLOB_PERIOD,
   * so a leading `.` must be written in the pattern to be matched.
   */
  wildLeadingDot: boolean;
  caseInsensitive?: boolean;
}

/** `*` and `?` are the only wildcards; every other character, `[` included, is literal. */
export function patternToRegExp(pattern: string, o: PatternOptions): RegExp {
  const any = o.starMatchesSlash ? '.' : '[^/]';
  const body = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, `${any}*`)
    .replace(/\?/g, any);
  const lead = !o.wildLeadingDot && !pattern.startsWith('.') ? '(?!\\.)' : '';
  return new RegExp(`^${lead}${body}$`, o.caseInsensitive ? 'is' : 's');
}

