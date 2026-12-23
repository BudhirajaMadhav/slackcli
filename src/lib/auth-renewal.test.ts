import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { existsSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AutoLoginError, checkIdentity, renewIfDue, renewalDue, type AutoLoginOptions, type AutoLoginResult } from './auth.ts';
import { replayExpiresAt } from './browser-auth.ts';
import { CliError } from './cli-errors.ts';
import type { BrowserAuthConfig, WorkspaceConfig } from '../types/index.ts';

// Fork: a login-auto profile replays Slack's DBSC cookie (`dbd`), which lives
// about 30 minutes and only Chrome can renew, and only once it has expired. The
// CLI renews the profile through the login browser when the copy expires.
// Every value is fake.

const NOW = 1_800_000_000_000; // ms
const MIN = 60_000;

function profile(expiresInMs: number | undefined, extra: Partial<BrowserAuthConfig> = {}): BrowserAuthConfig {
  return {
    workspace_id: 'E1',
    workspace_name: 'Grid',
    workspace_url: 'https://grid.enterprise.slack.com',
    auth_type: 'browser',
    xoxd_token: 'xoxd-FAKE',
    xoxc_token: 'xoxc-FAKE',
    cookie_header: 'd=xoxd-FAKE; dbd=old',
    browser_request: { headers: { 'user-agent': 'UA/1' }, query: {}, form: {} },
    secret_backend: 'keychain',
    ...(expiresInMs === undefined ? {} : { replay_expires_at: (NOW + expiresInMs) / 1000 }),
    ...extra,
  };
}

describe('renewalDue', () => {
  it.each([
    ['no recorded expiry (parse-curl, older profiles)', profile(undefined), false],
    ['an expiry an hour away', profile(60 * MIN), false],
    // Chrome returns the same cookie until it expires, so renewing early is useless.
    ['an expiry a second away', profile(1000), false],
    ['the expiry instant', profile(0), true],
    ['an expired copy', profile(-MIN), true],
  ])('%s → %p', (_label, config, due) => {
    expect(renewalDue(config, NOW)).toBe(due);
  });

  it('never applies to an app token', () => {
    expect(renewalDue({ workspace_id: 'T1', workspace_name: 'x', auth_type: 'standard', token_type: 'bot', token: 'xoxb-FAKE' }, NOW)).toBe(false);
  });
});

describe('replayExpiresAt', () => {
  const dbd = (value: string, expires: number) => ({ name: 'dbd', domain: '.slack.com', path: '/', value, expires });

  it('reads the expiry of the dbd cookie the header replays', () => {
    expect(replayExpiresAt('b=1; d=xoxd-x; dbd=abc; x=2', [dbd('zzz', 10), dbd('abc', 1700)])).toBe(1700);
  });

  it('takes the soonest when the store holds the same value twice', () => {
    expect(replayExpiresAt('dbd=abc', [dbd('abc', 1900), dbd('abc', 1700)])).toBe(1700);
  });

  it.each([
    ['the header has no dbd', 'b=1; d=xoxd-x', [dbd('abc', 1700)]],
    ['the store holds another value', 'dbd=abc', [dbd('other', 1700)]],
    ['the cookie is a session cookie', 'dbd=abc', [dbd('abc', -1)]],
  ])('is undefined when %s', (_label, header, cookies) => {
    expect(replayExpiresAt(header, cookies)).toBeUndefined();
  });
});

describe('renewIfDue', () => {
  let dir: string;
  let lockPath: string;
  let stored: WorkspaceConfig;
  let logins: AutoLoginOptions[];

  const fresh = () => profile(25 * MIN, { cookie_header: 'd=xoxd-FAKE; dbd=new' });
  const deps = (login: (options: AutoLoginOptions) => Promise<AutoLoginResult>) => ({
    now: () => NOW,
    lookup: async () => ({ key: 'E1', config: stored }),
    login: async (options: AutoLoginOptions) => {
      logins.push(options);
      return login(options);
    },
    lockPath,
    sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, Math.min(ms, 5))),
  });
  const renewsTo = (config: WorkspaceConfig) => async () => {
    stored = config;
    return { saved: [config], failed: [] };
  };

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'slackcli-renew-'));
    lockPath = join(dir, 'renew.lock');
    stored = profile(-MIN);
    logins = [];
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('returns the profile untouched while its copy is good', async () => {
    const config = profile(20 * MIN);
    expect(await renewIfDue('E1', config, deps(renewsTo(fresh())))).toBe(config);
    expect(logins).toEqual([]);
  });

  it('renews a due profile with one headless login-auto for its workspace and backend', async () => {
    const renewed = fresh();
    expect(await renewIfDue('E1', profile(-MIN), deps(renewsTo(renewed)))).toBe(renewed);
    expect(logins).toEqual([
      { headless: true, workspaceUrl: 'https://grid.enterprise.slack.com', secretBackend: 'keychain', timeoutMs: 90_000 },
    ]);
    expect(existsSync(lockPath)).toBe(false);
  });

  it('uses the copy another process renewed while this one waited', async () => {
    stored = fresh();
    expect(await renewIfDue('E1', profile(-MIN), deps(renewsTo(profile(25 * MIN))))).toBe(stored);
    expect(logins).toEqual([]);
  });

  it('renews once when several commands find the copy due at the same time', async () => {
    const renewed = fresh();
    const slow = async () => {
      await new Promise((resolve) => setTimeout(resolve, 30));
      stored = renewed;
      return { saved: [renewed], failed: [] };
    };
    const results = await Promise.all([1, 2, 3].map(() => renewIfDue('E1', profile(-MIN), deps(slow))));
    expect(logins).toHaveLength(1);
    expect(results.every((config) => config === renewed)).toBe(true);
  });

  it('clears a lock left by a process that died mid-renewal', async () => {
    writeFileSync(lockPath, '');
    const old = (Date.now() - 10 * MIN) / 1000;
    utimesSync(lockPath, old, old);
    expect(await renewIfDue('E1', profile(-MIN), deps(renewsTo(fresh())))).toStrictEqual(fresh());
    expect(logins).toHaveLength(1);
  });

  it.each([
    ['the capture fails', async (): Promise<AutoLoginResult> => { throw new AutoLoginError('capture_timeout', 'timed out'); }, 'capture_timeout'],
    ['the workspace is not saved', async () => ({ saved: [], failed: [{ workspaceUrl: 'https://grid.enterprise.slack.com', error: 'x' }] }), 'not_captured'],
    // Chrome handed back the expired cookie instead of refreshing it.
    ['the saved copy is still expired', async () => ({ saved: [profile(-MIN)], failed: [] }), 'cookie_not_refreshed'],
  ])('stops the command with auth_failed when %s', async (_label, login, reason) => {
    const err = await renewIfDue('E1', profile(-MIN), deps(login)).catch((e) => e);
    expect(err).toBeInstanceOf(CliError);
    expect(err.code).toBe('auth_failed');
    expect(err.message).toBe(`Could not renew the browser session for "Grid" (${reason}). The command sent nothing to Slack.`);
    expect(err.message).not.toContain('xox');
    expect(existsSync(lockPath)).toBe(false);
  });

  it('leaves a profile stored under its own --profile key alone', async () => {
    const config = profile(-MIN);
    expect(await renewIfDue('my-grid', config, deps(renewsTo(fresh())))).toBe(config);
    expect(logins).toEqual([]);
  });

  it('auth whoami verifies the renewed copy, not the stale one', async () => {
    const renewed = fresh();
    const verified: WorkspaceConfig[] = [];
    await checkIdentity(undefined, {
      env: {},
      lookup: async () => ({ key: 'E1', config: profile(-MIN) }),
      renew: async () => renewed,
      createClient: (config) => {
        verified.push(config);
        return { testAuth: async () => ({ ok: true, user: 'me', user_id: 'U1', team: 'Grid', team_id: 'E1', url: '' }) };
      },
    });
    expect(verified).toEqual([renewed]);
  });
});
