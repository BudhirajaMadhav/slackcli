import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, spyOn } from 'bun:test';
import { SlackClient, setFullReplayRequiredForTests } from './slack-client.ts';
import { authenticateBrowser } from './auth.ts';
import * as workspaces from './workspaces.ts';
import { InvalidInputError } from './cli-errors.ts';
import type { BrowserAuthConfig, StandardAuthConfig } from '../types/index.ts';

// Fork policy: a browser profile calls Slack only with full replay. Enterprise
// Grid signs the user out everywhere when it sees the session from a client
// without the browser's own headers and cookies, so a profile without them
// must not make any call at all, the verifying auth.test of a login included.

const captured = {
  cookie: 'b=fakeb; d=xoxd-FAKE',
  request: { headers: { 'user-agent': 'UA/1' }, query: {}, form: {} },
};
const tokensOnly: BrowserAuthConfig = {
  workspace_id: 'T1',
  workspace_name: 'Acme',
  workspace_url: 'https://acme.slack.com',
  auth_type: 'browser',
  xoxd_token: 'xoxd-FAKE',
  xoxc_token: 'xoxc-FAKE',
};
const withReplay: BrowserAuthConfig = { ...tokensOnly, cookie_header: captured.cookie, browser_request: captured.request };

function thrownBy(fn: () => unknown): any {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return undefined;
}

describe('full replay gate', () => {
  const originalFetch = globalThis.fetch;
  let sent: Array<{ url: string; headers: Record<string, string> }>;

  // The test preload turns the gate off for upstream's tests; on here.
  beforeAll(() => setFullReplayRequiredForTests(true));
  afterAll(() => setFullReplayRequiredForTests(false));

  beforeEach(() => {
    sent = [];
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      sent.push({ url: String(url), headers: init.headers as Record<string, string> });
      return Response.json({ ok: true, team_id: 'T1', team: 'Acme', user_id: 'U1', user: 'me' });
    }) as unknown as typeof fetch;
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it.each([
    ['no captured request and no Cookie header', tokensOnly],
    ['a Cookie header but no captured request', { ...tokensOnly, cookie_header: captured.cookie }],
    ['a captured request but no Cookie header', { ...tokensOnly, browser_request: captured.request }],
  ])('refuses a browser profile with %s before building any request', (_label, config) => {
    const err = thrownBy(() => new SlackClient(config));

    expect(err).toBeInstanceOf(InvalidInputError);
    expect(err.message).toBe(
      'Workspace "Acme" has no captured browser request, so its calls cannot replay the browser. No request was sent.',
    );
    expect(err.hint).toBe('Sign in again with: slackcli auth parse-curl --login');
    expect(sent).toEqual([]);
  });

  it('names the profile when the record has one', () => {
    expect(thrownBy(() => new SlackClient({ ...tokensOnly, profile: 'grid-z' })).message).toContain('"grid-z"');
  });

  it('lets a profile with full replay call Slack, with the captured headers and Cookie header', async () => {
    await new SlackClient(withReplay).testAuth();

    expect(sent).toHaveLength(1);
    expect(sent[0].url).toBe('https://acme.slack.com/api/auth.test');
    expect(sent[0].headers).toMatchObject({ 'user-agent': 'UA/1', cookie: captured.cookie });
  });

  it('leaves an app token alone', () => {
    const standard: StandardAuthConfig = {
      workspace_id: 'T1',
      workspace_name: 'Acme',
      auth_type: 'standard',
      token_type: 'bot',
      token: 'xoxb-FAKE',
    };
    expect(thrownBy(() => new SlackClient(standard))).toBeUndefined();
  });

  it('refuses a login without a captured request: no auth.test, nothing saved', async () => {
    // Mocked, never called through: a broken gate must not write the real config.
    const save = spyOn(workspaces, 'addWorkspace').mockResolvedValue('T1');
    try {
      const err = await authenticateBrowser('xoxd-FAKE', 'xoxc-FAKE', 'https://acme.slack.com').catch((e) => e);

      expect(err).toBeInstanceOf(InvalidInputError);
      expect(sent).toEqual([]);
      expect(save).not.toHaveBeenCalled();
    } finally {
      save.mockRestore();
    }
  });

  it('can be switched off only under bun test', () => {
    const env = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      expect(() => setFullReplayRequiredForTests(false)).toThrow('only for bun test');
    } finally {
      process.env.NODE_ENV = env;
    }
  });
});
