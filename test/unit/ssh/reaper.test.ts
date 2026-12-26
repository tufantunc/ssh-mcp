import { describe, it, expect, vi } from 'vitest';
import { ConnectionRegistry } from '../../../src/ssh/connection-registry.js';
import { reapOnce } from '../../../src/ssh/reaper.js';
import type { AppConfig } from '../../../src/types.js';
import { makeProfile } from '../../fixtures/profile.js';
import { configOf, configWithDefaults, plant, store } from '../../helpers/registry.js';

const configWith = (...names: string[]): AppConfig => configOf(...names.map((name) => makeProfile({ name })));

/** A stand-in for SSHConnection with just what the reaper touches. */
const fakeConn = (reapExpiredSessions = vi.fn(async () => {})) => ({
  reapExpiredSessions,
  toInfo: () => ({ sessionCount: 0, lastActivity: new Date(0) }),
  close: vi.fn(async () => {}),
});

describe('reapOnce', () => {
  it('survives a connection whose profile has been removed from the config', async () => {
    const registry = new ConnectionRegistry(configWith('a'));
    const conn = fakeConn();
    store(registry, 'a', conn);
    // Not applyConfig: it takes a removed profile's connection out of the map, so the
    // reaper would never see it. This pins the reaper's own guard, should a connection
    // without a profile ever be stored by some other path.
    (registry as any).config = configWith('b');

    await expect(reapOnce(registry)).resolves.toBeUndefined();
    expect(conn.reapExpiredSessions).toHaveBeenCalledTimes(1);
    expect(registry.liveConnections()).toHaveLength(0); // idle, so reaped
  });

  it('keeps going when one connection fails to reap its sessions', async () => {
    const registry = new ConnectionRegistry(configWith('a', 'b'));
    const bad = fakeConn(vi.fn(async () => { throw new Error('boom'); }));
    const good = fakeConn();
    store(registry, 'a', bad);
    store(registry, 'b', good);

    await expect(reapOnce(registry)).resolves.toBeUndefined();
    expect(good.reapExpiredSessions).toHaveBeenCalledTimes(1);
  });
});

describe('a connection a call is holding', () => {
  const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it('is not reaped until every holder has let go, and the idle time counts from then', async () => {
    const profile = makeProfile({ name: 'a' });
    const registry = new ConnectionRegistry(configWithDefaults({ connectionIdleReapMs: 100 }, profile));
    const conn = plant(registry, profile);
    const first = conn.hold();
    const second = conn.hold();
    await pause(150);

    first();
    first(); // letting go twice must not let go for the other holder
    await pause(150); // long enough to be idle, were it not for the second holder
    await reapOnce(registry);
    expect(registry.liveConnections()).toEqual([conn]);

    second();
    await reapOnce(registry); // idle since just now, not since it connected
    expect(registry.liveConnections()).toEqual([conn]);

    await pause(150);
    await reapOnce(registry);
    expect(registry.liveConnections()).toEqual([]);
  });
});
