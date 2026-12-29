/**
 * Waves of connections to close: each comes after every connection running through it.
 * `profileOf` gives the connection's own profile, whose `via` is the hop its live channel
 * actually runs over.
 */
export function dependentsFirst<T>(
  entries: T[],
  profileOf: (entry: T) => { name: string; via?: string },
): T[][] {
  const waves: T[][] = [];
  let remaining = entries;
  while (remaining.length > 0) {
    const bastions = new Set(remaining.map((e) => profileOf(e).via));
    const ready = remaining.filter((e) => !bastions.has(profileOf(e).name));
    // A via cycle leaves nothing ready; close the rest together rather than never.
    const wave = ready.length > 0 ? ready : remaining;
    waves.push(wave);
    remaining = remaining.filter((e) => !wave.includes(e));
  }
  return waves;
}
