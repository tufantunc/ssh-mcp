/**
 * Every character Unicode treats as ending a line: LF, VT, FF, CR, NEL, LS and PS.
 *
 * One set for the two places that keep a config value on one line of discovery output: the
 * schema refuses it in a `description`, and `list-connections` escapes it in a quoted value.
 * Not the shell's set (guard/sanitizer.ts), which answers a different question.
 */
export const LINE_BREAKS = /[\n\v\f\r\u0085\u2028\u2029]/u;
