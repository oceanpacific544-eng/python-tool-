import assert from 'node:assert/strict';
import test from 'node:test';
import {
  AbstractIpIntelligenceError,
  lookupIpIntelligence,
  validateIpAddress,
} from './abstractIpIntelligence.ts';

test('validateIpAddress accepts valid IPv4 and IPv6 and rejects invalid input', () => {
  assert.deepEqual(validateIpAddress(' 8.8.8.8 '), { ipAddress: '8.8.8.8', ipVersion: 4 });
  assert.deepEqual(validateIpAddress('2001:4860:4860::8888'), {
    ipAddress: '2001:4860:4860::8888',
    ipVersion: 6,
  });

  for (const bad of ['', '   ', 'example.com', '999.999.999.999', '8.8.8.8/24', null, 123]) {
    assert.throws(
      () => validateIpAddress(bad),
      (err: unknown) => err instanceof AbstractIpIntelligenceError && err.code === 'INVALID_INPUT' && err.statusCode === 400
    );
  }
});

test('lookupIpIntelligence fails fast when ABSTRACT_IP_INTELLIGENCE_API_KEY is missing without calling fetch', async () => {
  const prev = process.env.ABSTRACT_IP_INTELLIGENCE_API_KEY;
  delete process.env.ABSTRACT_IP_INTELLIGENCE_API_KEY;
  let fetchCalled = false;

  try {
    await assert.rejects(
      () =>
        lookupIpIntelligence('8.8.8.8', {
          fetchImpl: (async () => {
            fetchCalled = true;
            return new Response('{}');
          }) as typeof fetch,
        }),
      (err: unknown) =>
        err instanceof AbstractIpIntelligenceError &&
        err.code === 'MISSING_API_KEY' &&
        err.statusCode === 503
    );
    assert.equal(fetchCalled, false);
  } finally {
    if (prev !== undefined) process.env.ABSTRACT_IP_INTELLIGENCE_API_KEY = prev;
  }
});

test('lookupIpIntelligence queries Abstract endpoint and returns minimal typed result', async () => {
  let capturedUrl = '';
  const mockFetch = (async (input: RequestInfo | URL) => {
    capturedUrl = String(input);
    return new Response(
      JSON.stringify({
        ip_address: '8.8.8.8',
        location: {
          city: 'Mountain View',
          region: 'California',
          country: 'United States',
          country_code: 'US',
          continent: 'North America',
          latitude: 37.4056,
          longitude: -122.0775,
        },
        timezone: {
          name: 'America/Los_Angeles',
          abbreviation: 'PST',
          utc_offset: -8,
        },
        asn: {
          asn: 15169,
          name: 'GOOGLE',
          domain: 'google.com',
          type: 'hosting',
        },
        security: {
          is_vpn: false,
          is_proxy: false,
          is_tor: false,
          is_hosting: true,
          is_relay: false,
          is_mobile: false,
          is_abuse: false,
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  }) as typeof fetch;

  const result = await lookupIpIntelligence('8.8.8.8', {
    apiKey: 'test-secret-key',
    fetchImpl: mockFetch,
  });

  const parsedUrl = new URL(capturedUrl);
  assert.equal(parsedUrl.origin + parsedUrl.pathname, 'https://ip-intelligence.abstractapi.com/v1/');
  assert.equal(parsedUrl.searchParams.get('ip_address'), '8.8.8.8');
  assert.equal(parsedUrl.searchParams.get('api_key'), 'test-secret-key');

  assert.deepEqual(result, {
    ipAddress: '8.8.8.8',
    ipVersion: 4,
    location: {
      city: 'Mountain View',
      region: 'California',
      country: 'United States',
      countryCode: 'US',
      continent: 'North America',
      latitude: 37.4056,
      longitude: -122.0775,
    },
    timezone: {
      name: 'America/Los_Angeles',
      abbreviation: 'PST',
      utcOffset: -8,
    },
    asn: {
      number: 15169,
      name: 'GOOGLE',
      domain: 'google.com',
      type: 'hosting',
    },
    security: {
      isVpn: false,
      isProxy: false,
      isTor: false,
      isHosting: true,
      isRelay: false,
      isMobile: false,
      isAbuse: false,
    },
  });
});

test('lookupIpIntelligence preserves null for unknown or unavailable fields without guessing', async () => {
  const mockFetch = (async () =>
    new Response(
      JSON.stringify({
        ip_address: '2001:4860:4860::8888',
        location: { city: '', country: null },
        timezone: {},
        asn: { asn: null, name: '' },
        security: { is_vpn: null },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    )) as typeof fetch;

  const result = await lookupIpIntelligence('2001:4860:4860::8888', {
    apiKey: 'test-secret-key',
    fetchImpl: mockFetch,
  });

  assert.equal(result.ipVersion, 6);
  assert.equal(result.location.city, null);
  assert.equal(result.location.country, null);
  assert.equal(result.location.latitude, null);
  assert.equal(result.timezone.name, null);
  assert.equal(result.timezone.utcOffset, null);
  assert.equal(result.asn.number, null);
  assert.equal(result.asn.name, null);
  assert.equal(result.security.isVpn, null);
  assert.equal(result.security.isTor, null);
});

test('lookupIpIntelligence handles auth error, rate limit, timeout, and upstream failures without leaking key', async () => {
  const fakeKey = 'super-sensitive-key-12345';

  await assert.rejects(
    () =>
      lookupIpIntelligence('8.8.8.8', {
        apiKey: fakeKey,
        fetchImpl: (async () => new Response('Unauthorized', { status: 401 })) as typeof fetch,
      }),
    (err: unknown) =>
      err instanceof AbstractIpIntelligenceError &&
      err.code === 'AUTH_ERROR' &&
      err.statusCode === 502 &&
      !err.message.includes(fakeKey)
  );

  await assert.rejects(
    () =>
      lookupIpIntelligence('8.8.8.8', {
        apiKey: fakeKey,
        fetchImpl: (async () => new Response('Too Many Requests', { status: 429 })) as typeof fetch,
      }),
    (err: unknown) =>
      err instanceof AbstractIpIntelligenceError &&
      err.code === 'RATE_LIMITED' &&
      err.statusCode === 429 &&
      !err.message.includes(fakeKey)
  );

  await assert.rejects(
    () =>
      lookupIpIntelligence('8.8.8.8', {
        apiKey: fakeKey,
        fetchImpl: (async () => new Response('Bad Gateway', { status: 503 })) as typeof fetch,
      }),
    (err: unknown) =>
      err instanceof AbstractIpIntelligenceError &&
      err.code === 'UPSTREAM_ERROR' &&
      err.statusCode === 502 &&
      !err.message.includes(fakeKey)
  );

  await assert.rejects(
    () =>
      lookupIpIntelligence('8.8.8.8', {
        apiKey: fakeKey,
        timeoutMs: 15,
        fetchImpl: ((_url: RequestInfo | URL, init?: RequestInit) =>
          new Promise((_resolve, reject) => {
            init?.signal?.addEventListener('abort', () => {
              const abortErr = new Error('The operation was aborted');
              abortErr.name = 'AbortError';
              reject(abortErr);
            });
          })) as typeof fetch,
      }),
    (err: unknown) =>
      err instanceof AbstractIpIntelligenceError &&
      err.code === 'TIMEOUT' &&
      err.statusCode === 504 &&
      !err.message.includes(fakeKey)
  );
});
