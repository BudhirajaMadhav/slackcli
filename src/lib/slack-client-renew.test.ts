import { afterEach, beforeEach, describe, expect, it } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SlackClient, SlackTransportError } from './slack-client.ts';
import { RateLimiter } from './rate-limiter.ts';
import { canRenew, sessionRenewerFor, type AutoLoginOptions } from './auth.ts';
import { CliError } from './cli-errors.ts';
import type { BrowserAuthConfig, WorkspaceConfig } from '../types/index.ts';

// Fork: when Slack refuses a browser session (HTTP 401/403), for example a call
// in flight when the DBSC cookie expired, the client renews the session once
// and sends the call again once. Every value is fake.

function profile(cookie: string, extra: Partial<BrowserAuthConfig> = {}): BrowserAuthConfig {
  return {
    workspace_id: 'E1',
    workspace_name: 'Grid',
    workspace_url: 'https://grid.enterprise.slack.com',
    auth_type: 'browser',
    xoxd_token: 'xoxd-FAKE',
    xoxc_token: 'xoxc-FAKE',
    cookie_header: cookie,
    browser_request: { headers: { 'user-agent': 'UA/1' }, query: {}, form: {} },
    replay_expires_at: 1_800_000_000,
    ...extra,
  };
}

const OLD = profile('d=xoxd-FAKE; dbd=old');
const NEW = profile('d=xoxd-FAKE; dbd=new');

describe('renew and send again on a refused browser session', () => {
  const originalFetch = globalThis.fetch;
  let sent: Array<{ url: string; cookie: string | undefined }>;
  let replies: Array<number | 'ok'>;

  const reply = (status: number | 'ok') =>
    status === 'ok'
      ? Response.json({ ok: true, team_id: 'E1', team: 'Grid', user_id: 'U1', user: 'me', channel: 'C1', ts: '1.2' })
      : new Response('refused', { status });

  beforeEach(() => {
    sent = [];
    replies = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      sent.push({ url: String(url), cookie: (init.headers as Record<string, string>).cookie });
      return reply(replies.shift() ?? 'ok');
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  const client = (renewSession?: () => Promise<WorkspaceConfig>) =>
    new SlackClient(OLD, {
      rateLimiter: new RateLimiter({ maxConcurrent: 4, minIntervalMs: 0 }),
      retry: { maxRetries: 0 },
      ...(renewSession ? { renewSession } : {}),
    });

  let renewals: number;
  const renewTo = (config: WorkspaceConfig) => async () => {
    renewals += 1;
    return config;
  };
  beforeEach(() => {
    renewals = 0;
  });

  it.each([403, 401])('renews once on HTTP %d and returns the answer to the resent call', async (status) => {
    replies = [status, 'ok'];

    const result = await client(renewTo(NEW)).testAuth();

    expect(result.team_id).toBe('E1');
    expect(renewals).toBe(1);
    expect(sent.map((s) => s.cookie)).toEqual([OLD.cookie_header, NEW.cookie_header]);
  });

  it('resends a write too: Slack refused it without acting on it', async () => {
    replies = [403, 'ok'];
    await client(renewTo(NEW)).request('chat.postMessage', { channel: 'C1', text: 'hi' });
    expect(sent).toHaveLength(2);
  });

  it('still never resends a write after a 5xx, which may have been applied', async () => {
    replies = [500];
    const err = await client(renewTo(NEW)).request('chat.postMessage', { channel: 'C1', text: 'hi' }).catch((e) => e);
    expect(err).toBeInstanceOf(SlackTransportError);
    expect(sent).toHaveLength(1);
    expect(renewals).toBe(0);
  });

  it('fails when the resent call is refused too, after one renewal and one resend', async () => {
    replies = [403, 403];
    const err = await client(renewTo(NEW)).testAuth().catch((e) => e);
    expect(err).toBeInstanceOf(SlackTransportError);
    expect(err.httpStatus).toBe(403);
    expect(renewals).toBe(1);
    expect(sent).toHaveLength(2);
  });

  it('shares one renewal between calls refused at the same time', async () => {
    replies = [403, 403, 'ok', 'ok'];
    const c = client(renewTo(NEW));
    await Promise.all([c.testAuth(), c.testAuth()]);
    expect(renewals).toBe(1);
    expect(sent.slice(2).map((s) => s.cookie)).toEqual([NEW.cookie_header, NEW.cookie_header]);
  });

  it('renews at most once per client: a later refusal gets one resend, no second renewal', async () => {
    replies = [403, 'ok', 403, 403];
    const c = client(renewTo(NEW));
    await c.testAuth();
    const err = await c.testAuth().catch((e) => e);
    expect(err).toBeInstanceOf(SlackTransportError);
    expect(renewals).toBe(1);
  });

  it('reports the renewal failure instead of the 403, and sends nothing more', async () => {
    replies = [403];
    const failure = new CliError('auth_failed', 'Could not renew the browser session for "Grid" (not_captured). The command sent nothing to Slack.');
    const err = await client(async () => { throw failure; }).testAuth().catch((e) => e);
    expect(err).toBe(failure);
    expect(sent).toHaveLength(1);
  });

  it('fails as before without a renewer (parse-curl and other profiles)', async () => {
    replies = [403];
    const err = await client().testAuth().catch((e) => e);
    expect(err).toBeInstanceOf(SlackTransportError);
    expect(sent).toHaveLength(1);
  });

  it('renews and starts a Slack file download over on HTTP 403', async () => {
    replies = [403, 'ok'];
    const response = await client(renewTo(NEW)).fetchFile('https://files.slack.com/files-pri/T1-F1/x.png');
    expect(response.ok).toBe(true);
    expect(renewals).toBe(1);
    expect(sent.map((s) => s.cookie)).toEqual([OLD.cookie_header, NEW.cookie_header]);
  });
});

describe('the renewer a refused session gets', () => {
  let dir: string;
  let logins: AutoLoginOptions[];

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'slackcli-renew-refused-'));
    logins = [];
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const deps = (stored: WorkspaceConfig, saved: WorkspaceConfig[]) => ({
    lookup: async () => ({ key: 'E1', config: stored }),
    login: async (options: AutoLoginOptions) => {
      logins.push(options);
      return { saved, failed: [] };
    },
    lockPath: join(dir, 'renew.lock'),
    sleep: async () => {},
  });

  it.each([
    ['a login-auto profile under its team id', 'E1', OLD, true],
    ['a profile without a recorded expiry (parse-curl)', 'E1', profile('d=x', { replay_expires_at: undefined }), false],
    ['a profile under its own --profile key', 'my-grid', OLD, false],
  ])('exists for %s: %p', (_label, key, config, renewable) => {
    expect(canRenew(key, config)).toBe(renewable);
    expect(sessionRenewerFor(key, config) !== undefined).toBe(renewable);
  });

  it('renews through a headless login-auto even before the recorded expiry', async () => {
    const renew = sessionRenewerFor('E1', OLD, deps(OLD, [NEW]))!;
    expect(await renew()).toBe(NEW);
    expect(logins).toHaveLength(1);
  });

  it('uses the copy another process already renewed', async () => {
    const renew = sessionRenewerFor('E1', OLD, deps(NEW, [profile('d=other')]))!;
    expect(await renew()).toBe(NEW);
    expect(logins).toEqual([]);
  });

  it('fails with auth_failed when the workspace is not captured again', async () => {
    const err = await sessionRenewerFor('E1', OLD, deps(OLD, []))!().catch((e) => e);
    expect(err).toBeInstanceOf(CliError);
    expect(err.code).toBe('auth_failed');
  });
});
