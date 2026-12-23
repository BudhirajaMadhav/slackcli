// Test-only preload (bunfig.toml, and fake-slack-preload.ts for CLI
// subprocesses). The CLI refuses to call Slack for a browser profile without a
// captured browser request; upstream's tests exercise that profile's request
// path, so the gate is off for them. slack-client-replay-gate.test.ts turns it
// back on to test the gate itself.
import { setFullReplayRequiredForTests } from '../lib/slack-client.ts';

setFullReplayRequiredForTests(false);
