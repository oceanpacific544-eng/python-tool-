import assert from 'node:assert/strict';
import test from 'node:test';
import { analyzeSocialFootprint } from './socialFootprint.ts';

test('analyzeSocialFootprint validates empty and malformed inputs safely', async () => {
  await assert.rejects(() => analyzeSocialFootprint({}), /Provide at least one identifier/);
  await assert.rejects(() => analyzeSocialFootprint({ username: 'bad/user?x=1' }), /Username must be/);
  await assert.rejects(() => analyzeSocialFootprint({ email: 'not-an-email' }), /Invalid email/);
});

test('analyzeSocialFootprint aggregates username, email, and phone results with mocked network', async () => {
  const mockFetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('api.github.com/users/octocat')) {
      return new Response('{}', { status: 200 });
    }
    if (url.includes('gitlab.com/api/v4/users')) {
      return new Response('[{"id":1}]', { status: 200 });
    }
    if (url.includes('reddit.com')) {
      return new Response('{}', { status: 404 });
    }
    if (url.includes('dev.to')) {
      return new Response('{}', { status: 404 });
    }
    if (url.includes('hacker-news.firebaseio.com')) {
      return new Response('null', { status: 200 });
    }
    if (url.includes('hub.docker.com')) {
      return new Response('{}', { status: 404 });
    }
    if (url.includes('pypi.org')) {
      return new Response('', { status: 404 });
    }
    if (url.includes('t.me/octocat')) {
      return new Response('<div class="tgme_page_title">Octo</div>', { status: 200 });
    }
    if (url.includes('en.gravatar.com')) {
      return new Response('{}', { status: 200 });
    }
    if (url.includes('t.me/+919876543210')) {
      return new Response('<html></html>', { status: 200 });
    }
    if (url.includes('wa.me/919876543210')) {
      return new Response('', { status: 200 });
    }
    return new Response('', { status: 404 });
  }) as typeof fetch;

  const mockMx = async () => [{ exchange: 'aspmx.l.google.com', priority: 1 }];

  const resp = await analyzeSocialFootprint(
    {
      username: 'octocat',
      email: 'octocat@example.com',
      phone: '+919876543210',
    },
    { fetchImpl: mockFetch, resolveMxImpl: mockMx }
  );

  assert.equal(resp.query.username, 'octocat');
  assert.equal(resp.summary.emailDomainInfo?.hasMxRecords, true);
  assert.equal(resp.summary.emailDomainInfo?.providerHint, 'Google / Gmail Workspace');
  assert.equal(resp.summary.phoneEligibility?.messagingCapable, true);
  assert.ok(resp.summary.foundCount >= 5);
  assert.ok(resp.summary.manualPivotCount >= 4);
  assert.equal(
    resp.results.find((r) => r.platform === 'GitHub')?.status,
    'found'
  );
  assert.equal(
    resp.results.find((r) => r.platform === 'Gravatar / WordPress.com')?.status,
    'found'
  );
});
