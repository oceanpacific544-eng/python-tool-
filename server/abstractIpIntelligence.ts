import { isIP } from 'node:net';

const ABSTRACT_IP_INTELLIGENCE_ENDPOINT = 'https://ip-intelligence.abstractapi.com/v1/';
const REQUEST_TIMEOUT_MS = 10_000;

export type IpIntelligenceErrorCode =
  | 'INVALID_INPUT'
  | 'MISSING_API_KEY'
  | 'AUTH_ERROR'
  | 'RATE_LIMITED'
  | 'TIMEOUT'
  | 'UPSTREAM_ERROR';

export class AbstractIpIntelligenceError extends Error {
  readonly code: IpIntelligenceErrorCode;
  readonly statusCode: number;

  constructor(code: IpIntelligenceErrorCode, message: string, statusCode: number) {
    super(message);
    this.name = 'AbstractIpIntelligenceError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface IpIntelligenceResult {
  ipAddress: string;
  ipVersion: 4 | 6;
  location: {
    city: string | null;
    region: string | null;
    country: string | null;
    countryCode: string | null;
    continent: string | null;
    latitude: number | null;
    longitude: number | null;
  };
  timezone: {
    name: string | null;
    abbreviation: string | null;
    utcOffset: number | null;
  };
  asn: {
    number: number | null;
    name: string | null;
    domain: string | null;
    type: string | null;
  };
  security: {
    isVpn: boolean | null;
    isProxy: boolean | null;
    isTor: boolean | null;
    isHosting: boolean | null;
    isRelay: boolean | null;
    isMobile: boolean | null;
    isAbuse: boolean | null;
  };
}

export interface LookupIpIntelligenceOptions {
  apiKey?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

function toNullableString(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function toNullableNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function toNullableBoolean(value: unknown): boolean | null {
  return typeof value === 'boolean' ? value : null;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

export function validateIpAddress(rawIp: unknown): { ipAddress: string; ipVersion: 4 | 6 } {
  if (typeof rawIp !== 'string') {
    throw new AbstractIpIntelligenceError(
      'INVALID_INPUT',
      'ip_address must be a non-empty IPv4 or IPv6 string.',
      400
    );
  }

  const trimmed = rawIp.trim();
  if (!trimmed) {
    throw new AbstractIpIntelligenceError(
      'INVALID_INPUT',
      'ip_address is required and cannot be empty.',
      400
    );
  }

  const version = isIP(trimmed);
  if (version !== 4 && version !== 6) {
    throw new AbstractIpIntelligenceError(
      'INVALID_INPUT',
      'ip_address must be a valid IPv4 or IPv6 address.',
      400
    );
  }

  return { ipAddress: trimmed, ipVersion: version };
}

export async function lookupIpIntelligence(
  rawIp: unknown,
  options: LookupIpIntelligenceOptions = {}
): Promise<IpIntelligenceResult> {
  const { ipAddress, ipVersion } = validateIpAddress(rawIp);

  const apiKey = (options.apiKey ?? process.env.ABSTRACT_IP_INTELLIGENCE_API_KEY ?? '').trim();
  if (!apiKey) {
    throw new AbstractIpIntelligenceError(
      'MISSING_API_KEY',
      'Server configuration error: ABSTRACT_IP_INTELLIGENCE_API_KEY is not configured.',
      503
    );
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;

  const url = new URL(ABSTRACT_IP_INTELLIGENCE_ENDPOINT);
  url.searchParams.set('api_key', apiKey);
  url.searchParams.set('ip_address', ipAddress);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  let response: Response;
  try {
    response = await fetchFn(url.toString(), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: controller.signal,
    });
  } catch (err) {
    if (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
      throw new AbstractIpIntelligenceError(
        'TIMEOUT',
        'Abstract IP Intelligence request timed out after 10 seconds.',
        504
      );
    }
    throw new AbstractIpIntelligenceError(
      'UPSTREAM_ERROR',
      'Unable to reach Abstract IP Intelligence upstream service.',
      502
    );
  } finally {
    clearTimeout(timer);
  }

  if (response.status === 401 || response.status === 403) {
    throw new AbstractIpIntelligenceError(
      'AUTH_ERROR',
      'Abstract IP Intelligence authentication failed. Verify ABSTRACT_IP_INTELLIGENCE_API_KEY.',
      502
    );
  }

  if (response.status === 429) {
    throw new AbstractIpIntelligenceError(
      'RATE_LIMITED',
      'Abstract IP Intelligence rate limit exceeded. Please retry later.',
      429
    );
  }

  if (response.status === 400 || response.status === 422) {
    throw new AbstractIpIntelligenceError(
      'INVALID_INPUT',
      'Abstract IP Intelligence rejected the supplied ip_address parameter.',
      400
    );
  }

  if (!response.ok) {
    throw new AbstractIpIntelligenceError(
      'UPSTREAM_ERROR',
      `Abstract IP Intelligence returned upstream status ${response.status}.`,
      502
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await response.json();
  } catch {
    throw new AbstractIpIntelligenceError(
      'UPSTREAM_ERROR',
      'Abstract IP Intelligence returned an invalid JSON payload.',
      502
    );
  }

  const root = asRecord(rawBody);
  const location = asRecord(root.location);
  const timezone = asRecord(root.timezone);
  const asn = asRecord(root.asn);
  const security = asRecord(root.security);

  return {
    ipAddress: toNullableString(root.ip_address) ?? ipAddress,
    ipVersion,
    location: {
      city: toNullableString(location.city),
      region: toNullableString(location.region),
      country: toNullableString(location.country),
      countryCode: toNullableString(location.country_code),
      continent: toNullableString(location.continent),
      latitude: toNullableNumber(location.latitude),
      longitude: toNullableNumber(location.longitude),
    },
    timezone: {
      name: toNullableString(timezone.name),
      abbreviation: toNullableString(timezone.abbreviation),
      utcOffset: toNullableNumber(timezone.utc_offset),
    },
    asn: {
      number: toNullableNumber(asn.asn),
      name: toNullableString(asn.name),
      domain: toNullableString(asn.domain),
      type: toNullableString(asn.type),
    },
    security: {
      isVpn: toNullableBoolean(security.is_vpn),
      isProxy: toNullableBoolean(security.is_proxy),
      isTor: toNullableBoolean(security.is_tor),
      isHosting: toNullableBoolean(security.is_hosting),
      isRelay: toNullableBoolean(security.is_relay),
      isMobile: toNullableBoolean(security.is_mobile),
      isAbuse: toNullableBoolean(security.is_abuse),
    },
  };
}
