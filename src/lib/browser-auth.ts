/**
 * Capture Slack browser-session tokens by observing a real signed-in browser.
 *
 * Slack's web client authenticates with a pair: an `xoxc-*` API token sent in
 * request bodies, and an `xoxd-*` value in the `d` cookie. The cookie is
 * HttpOnly, so page JavaScript cannot read it — it has to come from the
 * browser's own cookie store, which is why this drives CDP rather than, say,
 * injecting a script.
 *
 * Two sources are combined:
 *   - intercepted API requests, which prove a token is live and in use; and
 *   - `localConfig_v2` in localStorage, which lists every workspace the user
 *     is signed into, including ones they have not opened this session.
 * The union means one sign-in enrols every workspace. localStorage is Slack
 * client internals and may change shape without notice, so a failure to read
 * it degrades to whatever interception found rather than failing the run.
 *
 * The pure extractors below carry the parsing rules and are exported so the
 * tests can pin every request encoding Slack is known to use.
 *
 * Logging names outcomes, counts and team IDs only — never a token, a cookie,
 * a request body or a `localConfig_v2` payload.
 */

import { getLogger } from '@logtape/logtape';
import type { CapturedBrowserRequest, DbdDownloadScope } from '../types/index.ts';
import { isDbdCookieValue, snapshotBrowserRequest } from './curl-parser.ts';
import { errorMessageForLog } from './tildify.ts';
import { sanitizeUserAgent } from './user-agent.ts';
import { connectCdpSocket, createCdpSession, type CdpSession } from './cdp-client.ts';
import {
  launchBrowser,
  waitForPageTarget,
  type BrowserLaunchFailure,
  type LaunchOptions,
} from './browser-launcher.ts';

const logger = getLogger(['slackcli', 'browser-auth']);

export type CaptureFailure =
  | 'devtools_unreachable'
  | 'capture_timeout'
  | 'browser_closed'
  | 'no_cookie';

export interface CapturedWorkspace {
  workspaceUrl: string;
  xoxc: string;
  dbd?: string;
  dbdDownloadScope?: DbdDownloadScope;
  teamId?: string;
  teamName?: string;
  /**
   * The intercepted API request the token came from, replayed on every call.
   * Absent for a workspace known only from localStorage, and when Chrome did
   * not report the request's wire headers.
   */
  browserRequest?: CapturedBrowserRequest;
  /** When the DBSC cookie in `browserRequest` expires (epoch seconds). */
  replayExpiresAt?: number;
}

interface BrowserCookie {
  name?: string;
  domain?: string;
  path?: string;
  value?: string;
  partitionKey?: { topLevelSite: string; hasCrossSiteAncestor?: boolean };
  partitionKeyOpaque?: boolean;
  /** Epoch seconds; -1 or absent for a session cookie. */
  expires?: number;
}

/**
 * Slack's Device Bound Session Credentials (DBSC) cookie: Chrome renews it about
 * every 30 minutes by signing a challenge with a key only Chrome holds, at
 * https://slack.com/dbsc/RefreshSession. A replayed copy stops working when it
 * expires, so its expiry is kept with the profile.
 */
const DBSC_COOKIE = 'dbd';

/** When the DBSC cookie in a captured Cookie header expires, from the cookie store. */
export function replayExpiresAt(cookieHeader: string, cookies: BrowserCookie[]): number | undefined {
  const sent = new RegExp(`(?:^|;\\s*)${DBSC_COOKIE}=([^;]*)`).exec(cookieHeader)?.[1];
  if (sent === undefined) return undefined;
  const expiries = cookies
    .filter((c) => c.name === DBSC_COOKIE && c.value === sent && typeof c.expires === 'number' && c.expires > 0)
    .map((c) => c.expires as number);
  return expiries.length ? Math.min(...expiries) : undefined;
}

export type CaptureResult =
  | { ok: true; xoxd: string; workspaces: CapturedWorkspace[]; userAgent?: string }
  | { ok: false; reason: CaptureFailure; message: string };

type CaptureFailureResult = Extract<CaptureResult, { ok: false }>;

/** Slack API endpoints carrying the token we want. */
const SLACK_API_URL = /^https:\/\/([\w-]+(?:\.enterprise)?)\.slack\.com\/api\//i;

/**
 * The Slack web client's own host. It serves the app shell for every
 * workspace, so it is never itself a workspace origin — accepting it would
 * let a client-host API call masquerade as a distinct workspace and, since
 * workspaces are keyed by team id on save, overwrite the real entry's API
 * base with one that resolves to no particular team.
 */
const SLACK_CLIENT_HOST = 'app.slack.com';

/**
 * Gate every URL that will be paired with a session token.
 *
 * Load-bearing security boundary, not a tidiness check. Workspace URLs are
 * read out of the page's own localStorage, which is only as trustworthy as
 * whatever the browser happens to have open — and the URL becomes the host
 * that `slack-client.ts` sends the `d` cookie to. Without this gate a
 * non-Slack page can name any origin and receive the user's live session
 * credential in cleartext.
 */
export function isSlackWorkspaceUrl(candidate: string): boolean {
  return slackWorkspaceOrigin(candidate) !== null;
}

/**
 * The canonical origin (`https://team.slack.com`) of a workspace URL, or null
 * when the URL is not one. This is the only form the browser transport sends
 * credentials to (#513).
 *
 * Origin only: userinfo, an explicit port, a path beyond `/`, a query or a
 * fragment are refused rather than stripped, since none of them belongs in an
 * API base and each one is a way to make a URL read as something it is not.
 */
export function slackWorkspaceOrigin(candidate: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:') return null;
  if (parsed.username || parsed.password || parsed.port) return null;
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) return null;

  const host = parsed.hostname.toLowerCase();
  if (host === SLACK_CLIENT_HOST) return null;
  // Suffix match on a dot boundary — a plain `includes` would accept
  // `notslack.com.evil.net`.
  if (host !== 'slack.com' && !host.endsWith('.slack.com')) return null;
  return parsed.origin;
}

/**
 * Where to send the browser by default.
 *
 * Must be `/client`, not `https://app.slack.com/`. Measured 2026-08-01: a
 * returning user with a live session cookie who opens `app.slack.com/` is
 * redirected to the marketing site (`slack.com/intl/...`), which issues no API
 * calls and defines no `localConfig_v2` — so capture sees nothing and times
 * out, even though the session is perfectly valid. `/client` loads the real
 * workspace client (~47 token-bearing calls within seconds) and, for a
 * signed-out user, still redirects to sign-in first. A workspace host such as
 * `https://myteam.slack.com/` behaves identically; both end up at
 * `app.slack.com/client/<team>/<channel>`.
 */
export const SLACK_CLIENT_URL = 'https://app.slack.com/client';

/**
 * Pull an `xoxc-*` token out of a request body.
 *
 * Slack uses three encodings depending on the endpoint, and all three occur in
 * normal client traffic — `curl-parser.ts` already carries the multipart and
 * JSON cases for the copy-as-cURL flow, and urlencoded shows up on the boot
 * calls. Missing one means missing workspaces, so all three are handled here.
 */
export function extractXoxcFromPostData(postData: string): string | null {
  if (!postData?.includes('xoxc-')) return null;

  const patterns = [
    // multipart/form-data — the boundary puts the value on its own line.
    /name="token"[\s\S]*?(xoxc-[a-zA-Z0-9-]+)/,
    // application/json
    /"token"\s*:\s*"(xoxc-[a-zA-Z0-9-]+)"/,
    // application/x-www-form-urlencoded
    /(?:^|&)token=(xoxc-[a-zA-Z0-9-]+)/,
  ];

  for (const pattern of patterns) {
    const match = pattern.exec(postData);
    if (match?.[1]) return match[1];
  }
  return null;
}

/**
 * Find the `d` cookie and decode it.
 *
 * Cookies are queried unfiltered and matched on domain here rather than via a
 * `urls` filter, so an enterprise-grid host (`foo.enterprise.slack.com`) is
 * covered without enumerating hostnames. The stored value is percent-encoded,
 * matching what `curl-parser.ts` decodes out of a copied Cookie header.
 */
export function extractXoxdFromCookies(cookies: BrowserCookie[]): string | null {
  const match = cookies.find(
    (c) =>
      c.name === 'd' &&
      typeof c.value === 'string' &&
      c.value.length > 0 &&
      isSlackCookieDomain(c.domain ?? '')
  );
  if (!match?.value) return null;

  // A malformed percent-sequence makes decodeURIComponent throw; this
  // function's contract is `string | null`, and the caller reports a missing
  // cookie rather than the real cause if it escapes.
  let decoded: string;
  try {
    decoded = decodeURIComponent(match.value);
  } catch {
    return null;
  }
  return decoded.startsWith('xoxd-') ? decoded : null;
}

/**
 * Cookie-domain match, anchored on a dot boundary.
 *
 * Cookie domains may carry a leading dot (`.slack.com`). A substring test
 * would accept `notslack.com.evil.net` and hand that page's `d` value back as
 * if it were the real session.
 */
function isSlackCookieDomain(domain: string): boolean {
  const normalized = domain.toLowerCase().replace(/^\./, '');
  return normalized === 'slack.com' || normalized.endsWith('.slack.com');
}

/** A `dbd` cookie with a usable value, set by Slack itself rather than inside a third-party frame. */
function isEligibleDbdCookie(cookie: BrowserCookie): cookie is BrowserCookie & { domain: string; value: string } {
  const { name, domain, value, partitionKey, partitionKeyOpaque } = cookie;
  if (name !== 'dbd' || !domain || !isDbdCookieValue(value) || partitionKeyOpaque) return false;
  return !partitionKey || (partitionKey.topLevelSite === 'https://slack.com' && !partitionKey.hasCrossSiteAncestor);
}

/** The cookie is sent to `host` on the root or the `/api` path. */
function dbdCookieMatches(domain: string, path: string | undefined, host: string): boolean {
  const matchesHost = domain.startsWith('.')
    ? host === domain.slice(1) || host.endsWith(domain)
    : host === domain;
  return matchesHost && (!path || path === '/' || path === '/api' || path === '/api/');
}

/** A root-path cookie widens the download scope: `.slack.com` to `files`, anything else to at least `workspace`. */
function promoteDbdScope(current: DbdDownloadScope, domain: string, path: string | undefined): DbdDownloadScope {
  if (path && path !== '/') return current;
  if (domain === '.slack.com') return 'files';
  return current === 'api' ? 'workspace' : current;
}

function withWorkspaceCookie(workspace: CapturedWorkspace, cookies: BrowserCookie[]): CapturedWorkspace {
  const host = new URL(workspace.workspaceUrl).hostname;
  const values = new Set<string>();
  let dbdDownloadScope: DbdDownloadScope = 'api';
  for (const cookie of cookies) {
    if (!isEligibleDbdCookie(cookie)) continue;
    const normalized = cookie.domain.toLowerCase();
    if (!dbdCookieMatches(normalized, cookie.path, host)) continue;
    values.add(cookie.value);
    dbdDownloadScope = promoteDbdScope(dbdDownloadScope, normalized, cookie.path);
  }
  if (values.size !== 1) return workspace;
  return { ...workspace, dbd: [...values][0], dbdDownloadScope };
}

/**
 * Read every signed-in workspace out of a `localConfig_v2` payload.
 *
 * Defensive throughout: this is undocumented client state, and a shape change
 * must cost us the extra workspaces, never the run.
 */
export function extractWorkspacesFromLocalConfig(raw: string): CapturedWorkspace[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }

  const teams = (parsed as { teams?: unknown } | null)?.teams;
  if (!teams || typeof teams !== 'object') return [];

  // Per-team: one malformed entry drops that team, not its siblings.
  return Object.values(teams)
    .map(toCapturedWorkspace)
    .filter((workspace): workspace is CapturedWorkspace => workspace !== null);
}

/** The `localConfig_v2` team fields we read — each still to be narrowed. */
interface LocalConfigTeam {
  token?: unknown;
  url?: unknown;
  domain?: unknown;
  id?: unknown;
  name?: unknown;
}

/** One `localConfig_v2` team entry as a workspace, or null if unusable. */
function toCapturedWorkspace(entry: unknown): CapturedWorkspace | null {
  const team = (entry ?? {}) as LocalConfigTeam;
  const token = team.token;
  if (typeof token !== 'string' || !token.startsWith('xoxc-')) return null;

  const workspaceUrl = workspaceUrlForTeam(team);
  // The gate: this URL is about to be paired with the live session cookie.
  if (!workspaceUrl || !isSlackWorkspaceUrl(workspaceUrl)) return null;

  return {
    workspaceUrl,
    xoxc: token,
    ...(typeof team.id === 'string' ? { teamId: team.id } : {}),
    ...(typeof team.name === 'string' ? { teamName: team.name } : {}),
  };
}

/**
 * The team's origin: from `url` when it is a non-empty string, else built from
 * `domain`. An unparseable `url` yields null — it does not fall back to
 * `domain`.
 */
function workspaceUrlForTeam(team: LocalConfigTeam): string | null {
  // Reduce to an origin: Slack stores `https://team.slack.com/` but has also
  // been seen carrying a path, and this value becomes the API base that
  // every later request is built on.
  if (typeof team.url === 'string' && team.url) return safeOrigin(team.url);
  if (typeof team.domain === 'string' && team.domain) {
    return `https://${encodeURIComponent(team.domain)}.slack.com`;
  }
  return null;
}

/**
 * Merge intercepted and localStorage-derived workspaces.
 *
 * Keyed on workspace URL. Intercepted tokens are preferred on conflict: they
 * were observed authenticating a live request, whereas a localStorage entry
 * can be a stale leftover from a workspace the user has since left.
 */
export function mergeWorkspaces(
  intercepted: CapturedWorkspace[],
  fromLocalConfig: CapturedWorkspace[]
): CapturedWorkspace[] {
  const byUrl = new Map<string, CapturedWorkspace>();
  for (const workspace of fromLocalConfig) {
    byUrl.set(workspace.workspaceUrl, workspace);
  }
  for (const workspace of intercepted) {
    const existing = byUrl.get(workspace.workspaceUrl);
    byUrl.set(
      workspace.workspaceUrl,
      existing ? { ...existing, ...workspace } : workspace
    );
  }
  return [...byUrl.values()];
}

/** Origin of a URL, or null if it does not parse. */
function safeOrigin(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/** Workspace origin for a Slack API URL, or null when it is not one. */
export function slackOriginFromApiUrl(url: string): string | null {
  const match = SLACK_API_URL.exec(url);
  if (!match) return null;
  const origin = `https://${match[1]}.slack.com`;
  // Rejects the client host, which serves every workspace and belongs to none.
  return isSlackWorkspaceUrl(origin) ? origin : null;
}

export const DEFAULT_CAPTURE_TIMEOUT_MS = 5 * 60 * 1000;

export interface CaptureOptions {
  /** Overall budget for the user to finish signing in. */
  timeoutMs?: number;
  /**
   * `xoxc-*` tokens Slack has already refused. Both sources skip them, so a
   * profile still holding an expired session keeps the capture waiting for a
   * fresh sign-in instead of returning the same dead token again.
   */
  rejectedTokens?: ReadonlySet<string>;
  /** Only affects guidance text: with no window, "sign in" is unactionable. */
  headless?: boolean;
  /** Where to send the browser; defaults to the Slack web client. */
  startUrl?: string;
  onProgress?: (line: string) => void;
  /** Seams for tests. */
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
}

const defaultSleep = (ms: number): Promise<void> =>
  new Promise((r) => setTimeout(r, ms));

const POLL_INTERVAL_MS = 500;

/** Ceiling on waiting for additional workspaces to finish booting. */
const SETTLE_BUDGET_MS = 3_000;

/** How many times capture reloads the page after Slack rotated the session cookie. */
const ROTATION_RELOADS = 2;
/** How long one reload waits for requests carrying the new session cookie. */
const ROTATION_WAIT_MS = 20_000;

/**
 * Match the intercepted requests to the session cookie, and recover when Slack
 * rotated the `d` cookie while the client loaded: the requests seen so far
 * carry the old cookie and the store already holds the new one, so none can be
 * replayed. Seen live on 2026-12-23 (9 of 9, and 20 of 20, other session).
 * Reload, so the client sends requests with the new cookie, and match again.
 */
async function recaptureAfterRotation(
  session: CdpSession,
  interceptors: Interceptors,
  cookieStore: { xoxd: string; cookies: BrowserCookie[] },
  { deadline, sleep, now }: { deadline: number; sleep: (ms: number) => Promise<void>; now: () => number },
): Promise<{ xoxd: string; cookies: BrowserCookie[] }> {
  let store = cookieStore;
  let rotated = interceptors.attach(store.xoxd);
  for (let reload = 1; rotated.length > 0 && reload <= ROTATION_RELOADS && now() < deadline; reload += 1) {
    logger.info('Session cookie changed during capture for {count} workspaces; reloading ({reload} of {max})', {
      count: rotated.length,
      reload,
      max: ROTATION_RELOADS,
    });
    for (const origin of rotated) interceptors.forget(origin);
    try {
      await session.send('Page.reload');
    } catch (err) {
      logger.warn('Reload after a session cookie change failed: {error}', { error: errorMessageForLog(err) });
      break;
    }
    const waitUntil = Math.min(deadline, now() + ROTATION_WAIT_MS);
    while (!rotated.every((origin) => interceptors.ready(origin)) && now() < waitUntil) {
      await sleep(POLL_INTERVAL_MS);
    }
    store = (await readSessionCookies(session)) ?? store;
    rotated = interceptors.attach(store.xoxd);
  }
  return store;
}

/**
 * Drive an attached CDP session until Slack tokens are captured.
 *
 * Takes an established session rather than opening one so the whole capture
 * policy — what counts as a hit, when to give up, how sources combine — is
 * testable against a fake session with no browser involved.
 */
export async function captureSlackTokens(
  session: CdpSession,
  options: CaptureOptions = {}
): Promise<CaptureResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_CAPTURE_TIMEOUT_MS;
  const sleep = options.sleep ?? defaultSleep;
  const now = options.now ?? (() => Date.now());
  const onProgress = options.onProgress ?? (() => {});
  const rejected = options.rejectedTokens ?? new Set<string>();

  logger.info('Token capture started (timeout {timeout_ms} ms)', {
    timeout_ms: timeoutMs,
    headless: Boolean(options.headless),
    rejected_tokens: rejected.size,
  });

  const intercepted = new Map<string, CapturedWorkspace>();
  const interceptors = registerInterceptors(session, intercepted, rejected);

  const setupFailure = await startCapture(session, options.startUrl ?? SLACK_CLIENT_URL);
  if (setupFailure) return logFailure(setupFailure);

  onProgress('Waiting for Slack sign-in in the browser window…');

  // Poll BOTH sources. Interception proves a token is live, but it only sees
  // the attached tab and only while Slack happens to be calling — so waiting
  // on it alone means a valid, fully signed-in session can time out. Reading
  // localStorage each tick makes the two sources genuine alternatives rather
  // than a primary and a decoration: either one alone is enough to finish.
  const deadline = now() + timeoutMs;
  const poll: PollState = { fromLocalConfig: [], consecutiveProbeFailures: 0, rejected };
  let outcome: PollOutcome = 'waiting';
  while (outcome === 'waiting' && now() < deadline) {
    outcome = await pollOnce(session, intercepted, poll);
    if (outcome === 'waiting') await sleep(POLL_INTERVAL_MS);
  }

  if (outcome === 'session_lost') {
    return logFailure({
      ok: false,
      reason: 'browser_closed',
      message:
        'The browser was closed before sign-in completed.\n' +
        '   Run the command again and leave the window open until it finishes.',
    });
  }

  // Checked against the sources rather than `outcome`: a token intercepted
  // during the final sleep still counts.
  if (poll.fromLocalConfig.length === 0 && intercepted.size === 0) {
    return logFailure(captureTimeout(options.headless));
  }

  const fromLocalConfig = await settleWorkspaces(session, poll.fromLocalConfig, rejected, {
    deadline,
    sleep,
    now,
  });

  logger.info('Slack session detected: {intercepted} intercepted, {local_config} from localStorage', {
    intercepted: intercepted.size,
    local_config: fromLocalConfig.length,
  });
  onProgress('Session detected — reading tokens…');

  let cookieStore = await readSessionCookies(session);
  if (!cookieStore) {
    return logFailure({
      ok: false,
      reason: 'no_cookie',
      message:
        'Signed-in session found, but the `d` session cookie was not readable.\n' +
        '   Try again, or fall back to: slackcli auth parse-curl --login',
    });
  }

  cookieStore = await recaptureAfterRotation(session, interceptors, cookieStore, { deadline, sleep, now });
  const workspaces = mergeWorkspaces([...intercepted.values()], fromLocalConfig)
    .map((workspace) => withWorkspaceCookie(workspace, cookieStore.cookies))
    .map((workspace) => {
      const expiresAt = workspace.browserRequest && replayExpiresAt(workspace.browserRequest.cookie, cookieStore.cookies);
      return expiresAt === undefined ? workspace : { ...workspace, replayExpiresAt: expiresAt };
    });
  const userAgent = await readUserAgent(session);
  logger.info('Token capture succeeded: {workspaces} workspaces', {
    workspaces: workspaces.length,
    team_ids: workspaces.flatMap((w) => (w.teamId ? [w.teamId] : [])),
    user_agent_captured: Boolean(userAgent),
  });
  return { ok: true, xoxd: cookieStore.xoxd, workspaces, ...(userAgent ? { userAgent } : {}) };
}

/** Record a capture failure's typed reason; the message is guidance, not data. */
function logFailure(result: CaptureFailureResult): CaptureResult {
  logger.warn('Token capture failed: {reason}', { reason: result.reason });
  return result;
}

/** An intercepted API request, as `Network.requestWillBeSent` reports it. */
export interface InterceptedRequest {
  url: string;
  postData: string;
  /** The page-level headers; Chrome adds Cookie, sec-fetch-* and others later. */
  headers: Record<string, unknown>;
}

/**
 * The request to replay for an intercepted API call: Chrome's wire headers
 * (`Network.requestWillBeSentExtraInfo`, the only place the Cookie header
 * and the network stack's headers appear) over the page-level ones. Null when
 * the Cookie header sent does not hold the session cookie read from the
 * store — a request from before the sign-in finished.
 */
/** Why a request does or does not carry the captured session, for the log. */
function sessionCookieOutcome(
  request: InterceptedRequest,
  wireHeaders: Record<string, unknown> | undefined,
  xoxd: string
): 'no_wire_headers' | 'no_cookie_header' | 'no_d_cookie' | 'other_session' | 'session' {
  if (!wireHeaders) return 'no_wire_headers';
  const header = Object.entries({ ...request.headers, ...wireHeaders })
    .find(([name, value]) => name.toLowerCase() === 'cookie' && typeof value === 'string')?.[1] as string | undefined;
  if (!header) return 'no_cookie_header';
  const value = /(?:^|;\s*)d=([^;]+)/.exec(header)?.[1];
  if (!value) return 'no_d_cookie';
  try {
    return decodeURIComponent(value) === xoxd ? 'session' : 'other_session';
  } catch {
    return 'other_session';
  }
}

export function browserRequestFrom(
  request: InterceptedRequest,
  wireHeaders: Record<string, unknown>,
  xoxd: string
): CapturedBrowserRequest | null {
  const headers = new Map<string, string>();
  for (const source of [request.headers, wireHeaders]) {
    for (const [name, value] of Object.entries(source ?? {})) {
      if (typeof value === 'string') headers.set(name.toLowerCase(), value);
    }
  }
  const cookie = headers.get('cookie') ?? '';
  const sessionCookie = /(?:^|;\s*)d=([^;]+)/.exec(cookie)?.[1];
  let decoded: string | undefined;
  try {
    decoded = sessionCookie && decodeURIComponent(sessionCookie);
  } catch {
    return null;
  }
  if (decoded !== xoxd) return null;
  return { cookie, request: snapshotBrowserRequest(request.url, headers, request.postData) };
}

/**
 * How many requests' wire headers are kept while waiting for a request event
 * that has not arrived yet: Chrome does not order the two events. Wire headers
 * of a request already known to carry a token are kept apart and never
 * evicted, however many requests the client makes while it loads.
 */
const WIRE_HEADERS_KEPT = 200;

/**
 * How many token-carrying requests are kept per workspace as replay candidates:
 * the latest ones, since a fresh sign-in's first calls can carry a `d` cookie
 * Slack replaces moments later.
 */
const CANDIDATES_PER_WORKSPACE = 20;

type Candidate = InterceptedRequest & { requestId: unknown; wire?: Record<string, unknown> };

/**
 * Record the first `xoxc-*` token seen on each workspace's API traffic, and the
 * requests that carried it.
 *
 * Writes into the caller's map: the capture reads it after every poll, so
 * the handler and the loop must share the one instance. Returns the step that
 * attaches a recorded request to each workspace, run once the session cookie
 * is known: the latest request carrying that token whose wire headers Chrome
 * reported and whose Cookie header holds the session. Chrome does not report
 * wire headers for every request, and a fresh sign-in's first requests can
 * carry a replaced session cookie, so several recent requests are candidates.
 */
interface Interceptors {
  /**
   * Attach to each intercepted workspace the latest request that holds the
   * session `xoxd`. Returns the workspaces whose requests all carried another
   * session: Slack rotated the `d` cookie after they went out.
   */
  attach: (xoxd: string) => string[];
  /** Drop a workspace's requests and token, to record them afresh. */
  forget: (origin: string) => void;
  /** Whether a workspace has a request with the wire headers Chrome reported. */
  ready: (origin: string) => boolean;
}

function registerInterceptors(
  session: CdpSession,
  intercepted: Map<string, CapturedWorkspace>,
  rejected: ReadonlySet<string>
): Interceptors {
  const candidates = new Map<string, Candidate[]>();
  const candidateById = new Map<unknown, Candidate>();
  const earlyWire = new Map<unknown, Record<string, unknown>>();

  session.on('Network.requestWillBeSent', (params: any) => {
    const url = params?.request?.url;
    const postData = params?.request?.postData;
    if (typeof url !== 'string' || typeof postData !== 'string') return;

    const origin = slackOriginFromApiUrl(url);
    if (!origin) return;

    const xoxc = extractXoxcFromPostData(postData);
    if (!xoxc || rejected.has(xoxc)) return;
    const known = intercepted.get(origin);
    // Only requests carrying the recorded token: another token's request
    // belongs to another session and is never replayed with this one.
    if (known && known.xoxc !== xoxc) return;
    if (!known) {
      intercepted.set(origin, { workspaceUrl: origin, xoxc });
      logger.debug('xoxc token found on an intercepted API request ({count} workspaces so far)', {
        count: intercepted.size,
      });
    }

    const candidate: Candidate = { requestId: params.requestId, url, postData, headers: params.request.headers ?? {} };
    const wire = earlyWire.get(params.requestId);
    if (wire) {
      candidate.wire = wire;
      earlyWire.delete(params.requestId);
    }
    const list = candidates.get(origin) ?? [];
    list.push(candidate);
    if (list.length > CANDIDATES_PER_WORKSPACE) candidateById.delete(list.shift()?.requestId);
    candidates.set(origin, list);
    candidateById.set(params.requestId, candidate);
  });

  session.on('Network.requestWillBeSentExtraInfo', (params: any) => {
    if (params?.requestId === undefined || !params.headers) return;
    const candidate = candidateById.get(params.requestId);
    if (candidate) {
      candidate.wire = params.headers;
      return;
    }
    earlyWire.set(params.requestId, params.headers);
    if (earlyWire.size > WIRE_HEADERS_KEPT) earlyWire.delete(earlyWire.keys().next().value);
  });

  const attach = (xoxd: string): string[] => {
    const rotated: string[] = [];
    for (const [origin, list] of candidates) {
      const workspace = intercepted.get(origin);
      if (!workspace) continue;
      // Newest first: the latest request is the likeliest to carry the session
      // cookie the store holds now.
      for (const candidate of [...list].reverse()) {
        const browserRequest = candidate.wire && browserRequestFrom(candidate, candidate.wire, xoxd);
        if (browserRequest) {
          workspace.browserRequest = browserRequest;
          break;
        }
      }
      // Counts only, never a value: enough to tell a missing report, a request
      // sent without the session cookie and one sent with another session apart.
      const outcomes: Record<string, number> = {};
      for (const candidate of list) {
        const outcome = sessionCookieOutcome(candidate, candidate.wire, xoxd);
        outcomes[outcome] = (outcomes[outcome] ?? 0) + 1;
      }
      logger.info('Browser request for {workspace_url}: {kept} ({with_wire} of {requests} requests had wire headers)', {
        workspace_url: origin,
        kept: workspace.browserRequest ? 'kept' : 'not kept',
        requests: list.length,
        with_wire: list.filter((candidate) => candidate.wire).length,
        outcomes,
      });
      if (!workspace.browserRequest && outcomes.other_session) rotated.push(origin);
    }
    return rotated;
  };

  const forget = (origin: string): void => {
    for (const candidate of candidates.get(origin) ?? []) candidateById.delete(candidate.requestId);
    candidates.delete(origin);
    intercepted.delete(origin);
  };

  const ready = (origin: string): boolean => (candidates.get(origin) ?? []).some((candidate) => candidate.wire);

  return { attach, forget, ready };
}

/** Enable the CDP domains the capture uses and open Slack. Null on success. */
async function startCapture(
  session: CdpSession,
  startUrl: string
): Promise<CaptureFailureResult | null> {
  try {
    await session.send('Network.enable');
    await session.send('Runtime.enable');
    await session.send('Page.navigate', { url: startUrl });
    return null;
  } catch (err: any) {
    logger.warn('Capture setup failed: {error}', { error: errorMessageForLog(err) });
    return {
      ok: false,
      reason: 'devtools_unreachable',
      message: `Lost the browser connection: ${err?.message ?? 'unknown error'}`,
    };
  }
}

type PollOutcome = 'waiting' | 'found' | 'session_lost';

interface PollState {
  /** The latest localStorage read. */
  fromLocalConfig: CapturedWorkspace[];
  consecutiveProbeFailures: number;
  rejected: ReadonlySet<string>;
}

/**
 * One tick of the sign-in wait: read localStorage, stop if either source has
 * a token, otherwise probe that the browser is still there.
 */
async function pollOnce(
  session: CdpSession,
  intercepted: Map<string, CapturedWorkspace>,
  state: PollState
): Promise<PollOutcome> {
  state.fromLocalConfig = await readWorkspacesFromLocalStorage(session, state.rejected);
  if (state.fromLocalConfig.length > 0 || intercepted.size > 0) return 'found';

  if (await sessionAlive(session)) {
    state.consecutiveProbeFailures = 0;
  } else if (++state.consecutiveProbeFailures >= LIVENESS_FAILURES_BEFORE_DEAD) {
    return 'session_lost';
  }
  return 'waiting';
}

function captureTimeout(headless: boolean | undefined): CaptureFailureResult {
  return {
    ok: false,
    reason: 'capture_timeout',
    // Headless has no window, so "complete sign-in in the browser window" is
    // advice the user cannot act on. The real cause there is almost always a
    // saved session that has since expired.
    message: headless
      ? 'No Slack session was detected before the timeout.\n' +
        '   The saved browser session has probably expired — re-run without --headless\n' +
        '   and sign in again.'
      : 'No Slack session was detected before the timeout.\n' +
        '   Make sure you completed sign-in in the browser window.',
  };
}

/**
 * Wait for additional workspaces to finish booting.
 *
 * A workspace beyond the first surfaces a beat later, as the client boots
 * each one — so re-read until the count stops growing rather than waiting a
 * fixed interval. Two stable reads end it, which costs the common
 * single-workspace case one poll instead of the full settle budget.
 */
async function settleWorkspaces(
  session: CdpSession,
  initial: CapturedWorkspace[],
  rejected: ReadonlySet<string>,
  timing: { deadline: number; sleep: (ms: number) => Promise<void>; now: () => number }
): Promise<CapturedWorkspace[]> {
  let fromLocalConfig = initial;
  const settleDeadline = Math.min(timing.now() + SETTLE_BUDGET_MS, timing.deadline);
  let stableReads = 0;
  while (timing.now() < settleDeadline && stableReads < 2) {
    await timing.sleep(POLL_INTERVAL_MS);
    const settled = await readWorkspacesFromLocalStorage(session, rejected);
    if (settled.length > fromLocalConfig.length) {
      fromLocalConfig = settled;
      stableReads = 0;
    } else {
      stableReads += 1;
    }
  }
  return fromLocalConfig;
}

/**
 * Read the `d` cookie from the browser's whole cookie store.
 *
 * `Storage.getCookies` is the browser-wide call. `Network.getCookies` returns
 * cookies *for the current URL* — which happens to work while the tab sits on
 * Slack, and silently returns nothing when sign-in has parked it on an SSO or
 * IdP origin. It stays as a fallback for older protocol builds.
 */
async function readSessionCookies(session: CdpSession): Promise<{ xoxd: string; cookies: BrowserCookie[] } | null> {
  for (const method of ['Storage.getCookies', 'Network.getCookies'] as const) {
    try {
      const result = await session.send<{ cookies?: BrowserCookie[] }>(method);
      const cookies = result?.cookies ?? [];
      const found = extractXoxdFromCookies(cookies);
      logger.debug('Session cookie via {method}: {outcome} ({cookies} cookies)', {
        method,
        outcome: found ? 'found' : 'not found',
        cookies: cookies.length,
      });
      if (found) return { xoxd: found, cookies };
    } catch (err) {
      logger.debug('Session cookie via {method} failed: {error}', { method, error: errorMessageForLog(err) });
      // Try the next method; a session that is truly gone fails both and the
      // caller reports no_cookie.
    }
  }
  return null;
}

/**
 * The User-Agent of the page Slack signed in on, so later requests replay the
 * session's own browser (see user-agent.ts). Read from the page rather than
 * `Browser.getVersion` because that is what Slack itself saw. Undefined when
 * unreadable; the caller then stores none. Never throws.
 */
async function readUserAgent(session: CdpSession): Promise<string | undefined> {
  try {
    const evaluated = await session.send<{ result?: { value?: unknown } }>('Runtime.evaluate', {
      expression: 'navigator.userAgent',
      returnByValue: true,
    });
    return sanitizeUserAgent(evaluated?.result?.value);
  } catch (err) {
    logger.debug('User-Agent read failed: {error}', { error: errorMessageForLog(err) });
    return undefined;
  }
}

/** Read signed-in workspaces from Slack's localStorage. Never throws. */
async function readWorkspacesFromLocalStorage(
  session: CdpSession,
  rejected: ReadonlySet<string>
): Promise<CapturedWorkspace[]> {
  try {
    const evaluated = await session.send<{ result?: { value?: string } }>(
      'Runtime.evaluate',
      {
        expression: "localStorage.getItem('localConfig_v2')",
        returnByValue: true,
      }
    );
    const raw = evaluated?.result?.value;
    if (typeof raw !== 'string') return [];
    return extractWorkspacesFromLocalConfig(raw).filter((workspace) => !rejected.has(workspace.xoxc));
  } catch {
    // Undocumented client state, and the tab may be mid-navigation.
    return [];
  }
}

/**
 * Cheap liveness probe.
 *
 * Without a probe the wait loop is a bare sleep: a user who closes the browser
 * waits out the entire timeout — five minutes by default — and is then told to
 * complete sign-in in a window that no longer exists.
 *
 * A single failure is NOT death. This exact call fails transiently whenever the
 * tab renavigates and tears down its execution context, which is precisely what
 * an SSO redirect does — so treating one error as fatal aborts the sign-in the
 * command exists to perform, at the moment the user is typing their password.
 * Only a sustained run of failures counts.
 */
const LIVENESS_FAILURES_BEFORE_DEAD = 4;

async function sessionAlive(session: CdpSession): Promise<boolean> {
  try {
    await session.send('Runtime.evaluate', { expression: '1', returnByValue: true });
    return true;
  } catch {
    return false;
  }
}

/** How long a browser that acknowledged `Browser.close` gets to exit on its own. */
export const BROWSER_EXIT_GRACE_MS = 5_000;

/** How long to wait for the browser to acknowledge `Browser.close`. */
const BROWSER_CLOSE_ACK_TIMEOUT_MS = 5_000;

/**
 * Ask the browser to quit; true only if it acknowledged within `timeoutMs`.
 * A timeout or a rejected command (browser already gone, command unavailable)
 * is false, so the caller falls back to signals straight away. Exported for tests.
 */
export async function requestBrowserClose(
  session: Pick<CdpSession, 'send'>,
  timeoutMs = BROWSER_CLOSE_ACK_TIMEOUT_MS
): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      session.send('Browser.close').then(() => true),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), timeoutMs);
      }),
    ]);
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export type BrowserSessionFailure = BrowserLaunchFailure | 'devtools_unreachable';

export type BrowserSessionResult =
  | { ok: true; session: CdpSession; stop: () => Promise<void> }
  | { ok: false; reason: BrowserSessionFailure; message: string };

/**
 * Launch a browser and attach a CDP session to its page target.
 *
 * The IO edge of the capture: everything it composes is covered elsewhere,
 * and every early return releases the browser it already started — a failure
 * here must never strand a window on the user's desktop.
 */
export async function openBrowserSession(
  options: LaunchOptions = {}
): Promise<BrowserSessionResult> {
  const launched = await launchBrowser(options);
  if (!launched.ok) return launched;

  const wsUrl = await waitForPageTarget(launched.port);
  if (!wsUrl) {
    logger.warn('No page target on DevTools port {port}', {
      port: launched.port,
      reason: 'devtools_unreachable',
    });
    await launched.stop();
    return {
      ok: false,
      reason: 'devtools_unreachable',
      message: 'The browser started but exposed no page to attach to.',
    };
  }

  // Captured before the closures below so the narrowed type survives.
  const stopBrowser = launched.stop;

  try {
    const socket = await connectCdpSocket(wsUrl);
    const session = createCdpSession(socket);

    // Signal reaping lives in `launchBrowser`, registered the moment the child
    // exists — the window between spawn and attach is seconds long and is
    // exactly when a user interrupts, so covering only this point would leave
    // the common case orphaning a signed-in browser.
    let stopped = false;
    const stop = async (): Promise<void> => {
      if (stopped) return;
      stopped = true;

      // Ask Chrome to quit itself before resorting to signals. Only the browser
      // can reap its own renderer/GPU/utility helpers and release the profile
      // locks — signalling the parent leaves the helpers orphaned, and killing
      // them outright leaves the profile in a state Chrome refuses to reopen.
      // Best effort: if it does not oblige, `stopBrowser` still escalates.
      const closing = await requestBrowserClose(session);

      session.close();
      // Once it has agreed to quit, let it finish before any signal: a SIGTERM
      // during that shutdown loses the run's cookie changes (#569).
      await stopBrowser(closing ? { exitGraceMs: BROWSER_EXIT_GRACE_MS } : {});
    };

    return { ok: true, session, stop };
  } catch (err: any) {
    logger.warn('Could not attach to the browser: {error}', {
      error: errorMessageForLog(err),
      reason: 'devtools_unreachable',
    });
    await launched.stop();
    return {
      ok: false,
      reason: 'devtools_unreachable',
      message: err?.message ?? 'Could not attach to the browser.',
    };
  }
}
