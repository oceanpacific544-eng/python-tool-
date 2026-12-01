import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import { parsePhoneNumberFromString } from 'libphonenumber-js/max';

export type PlatformCheckStatus = 'found' | 'not_found' | 'manual_pivot' | 'error';

export interface SocialPlatformResult {
  platform: string;
  category: 'Social & Messaging' | 'Developer & Tech' | 'Community & Media' | 'Identity & Profile';
  inputType: 'username' | 'email' | 'phone';
  status: PlatformCheckStatus;
  confidence: 'Verified Public API' | 'HTTP Status' | 'DNS / MX' | 'Deep-Link Surface';
  profileUrl: string | null;
  details: string;
  latencyMs: number;
}

export interface SocialFootprintResponse {
  query: {
    email: string | null;
    username: string | null;
    phone: string | null;
  };
  summary: {
    totalPlatformsChecked: number;
    foundCount: number;
    notFoundCount: number;
    manualPivotCount: number;
    emailDomainInfo: {
      domain: string;
      hasMxRecords: boolean;
      providerHint: string | null;
    } | null;
    phoneEligibility: {
      e164: string | null;
      isValid: boolean;
      lineType: string | null;
      messagingCapable: boolean;
    } | null;
  };
  results: SocialPlatformResult[];
  checkedAtUtc: string;
  totalDurationMs: number;
}

export interface SocialFootprintOptions {
  fetchImpl?: typeof fetch;
  resolveMxImpl?: (domain: string) => Promise<Array<{ exchange: string; priority: number }>>;
}

const USERNAME_REGEX = /^[a-zA-Z0-9._-]{2,32}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const USER_AGENT = 'TraceGrid-OSINT-Academic/1.0';

async function timedFetch(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit = {}
): Promise<{ response: Response | null; latencyMs: number; error: string | null }> {
  const started = performance.now();
  try {
    const response = await fetchFn(url, {
      ...init,
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/json, text/html;q=0.9',
        ...(init.headers || {}),
      },
      signal: AbortSignal.timeout(4500),
    });
    return {
      response,
      latencyMs: Number((performance.now() - started).toFixed(1)),
      error: null,
    };
  } catch (err) {
    return {
      response: null,
      latencyMs: Number((performance.now() - started).toFixed(1)),
      error: err instanceof Error ? err.message : 'Request failed',
    };
  }
}

function classifyMxProvider(mxRecords: Array<{ exchange: string }>): string | null {
  const joined = mxRecords.map((m) => m.exchange.toLowerCase()).join(' ');
  if (!joined) return null;
  if (joined.includes('google') || joined.includes('gmail')) return 'Google / Gmail Workspace';
  if (joined.includes('outlook') || joined.includes('protection.outlook')) return 'Microsoft 365 / Outlook';
  if (joined.includes('protonmail') || joined.includes('proton.ch')) return 'Proton Mail';
  if (joined.includes('yahoodns')) return 'Yahoo Mail';
  if (joined.includes('icloud') || joined.includes('apple')) return 'Apple iCloud Mail';
  if (joined.includes('zoho')) return 'Zoho Mail';
  return mxRecords[0]?.exchange || 'Custom Mail Server';
}

async function checkUsernamePlatforms(
  username: string,
  fetchFn: typeof fetch
): Promise<SocialPlatformResult[]> {
  const safeUser = encodeURIComponent(username);

  const checks: Array<() => Promise<SocialPlatformResult>> = [
    async () => {
      const url = `https://api.github.com/users/${safeUser}`;
      const profileUrl = `https://github.com/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'GitHub',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      if (response.status === 200) {
        return {
          platform: 'GitHub',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'found',
          confidence: 'Verified Public API',
          profileUrl,
          details: 'Public GitHub account exists for this handle.',
          latencyMs,
        };
      }
      if (response.status === 404) {
        return {
          platform: 'GitHub',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'not_found',
          confidence: 'Verified Public API',
          profileUrl: null,
          details: 'No public GitHub account registered.',
          latencyMs,
        };
      }
      return {
        platform: 'GitHub',
        category: 'Developer & Tech',
        inputType: 'username',
        status: 'manual_pivot',
        confidence: 'HTTP Status',
        profileUrl,
        details: `API returned HTTP ${response.status}; verify manually.`,
        latencyMs,
      };
    },

    async () => {
      const url = `https://gitlab.com/api/v4/users?username=${safeUser}`;
      const profileUrl = `https://gitlab.com/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'GitLab',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      if (response.ok) {
        const data = (await response.json().catch(() => [])) as unknown[];
        const found = Array.isArray(data) && data.length > 0;
        return {
          platform: 'GitLab',
          category: 'Developer & Tech',
          inputType: 'username',
          status: found ? 'found' : 'not_found',
          confidence: 'Verified Public API',
          profileUrl: found ? profileUrl : null,
          details: found ? 'Public GitLab user record matched.' : 'Username not found on GitLab.',
          latencyMs,
        };
      }
      return {
        platform: 'GitLab',
        category: 'Developer & Tech',
        inputType: 'username',
        status: 'manual_pivot',
        confidence: 'HTTP Status',
        profileUrl,
        details: `GitLab API returned HTTP ${response.status}.`,
        latencyMs,
      };
    },

    async () => {
      const url = `https://www.reddit.com/user/${safeUser}/about.json`;
      const profileUrl = `https://www.reddit.com/user/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'Reddit',
          category: 'Community & Media',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      if (response.status === 200) {
        return {
          platform: 'Reddit',
          category: 'Community & Media',
          inputType: 'username',
          status: 'found',
          confidence: 'Verified Public API',
          profileUrl,
          details: 'Active or suspended public Reddit profile returned.',
          latencyMs,
        };
      }
      if (response.status === 404) {
        return {
          platform: 'Reddit',
          category: 'Community & Media',
          inputType: 'username',
          status: 'not_found',
          confidence: 'Verified Public API',
          profileUrl: null,
          details: 'No Reddit account registered under this handle.',
          latencyMs,
        };
      }
      return {
        platform: 'Reddit',
        category: 'Community & Media',
        inputType: 'username',
        status: 'manual_pivot',
        confidence: 'HTTP Status',
        profileUrl,
        details: `Reddit rate-limited or blocked check (HTTP ${response.status}).`,
        latencyMs,
      };
    },

    async () => {
      const url = `https://dev.to/api/users/by_username?url=${safeUser}`;
      const profileUrl = `https://dev.to/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'DEV Community',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      return {
        platform: 'DEV Community',
        category: 'Developer & Tech',
        inputType: 'username',
        status: response.status === 200 ? 'found' : response.status === 404 ? 'not_found' : 'manual_pivot',
        confidence: 'Verified Public API',
        profileUrl: response.status === 200 ? profileUrl : null,
        details: response.status === 200 ? 'DEV.to profile verified.' : 'No DEV.to profile found.',
        latencyMs,
      };
    },

    async () => {
      const url = `https://hacker-news.firebaseio.com/v0/user/${safeUser}.json`;
      const profileUrl = `https://news.ycombinator.com/user?id=${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'Hacker News',
          category: 'Community & Media',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      if (response.ok) {
        const body = await response.json().catch(() => null);
        const found = Boolean(body && typeof body === 'object');
        return {
          platform: 'Hacker News',
          category: 'Community & Media',
          inputType: 'username',
          status: found ? 'found' : 'not_found',
          confidence: 'Verified Public API',
          profileUrl: found ? profileUrl : null,
          details: found ? 'Hacker News user record found.' : 'No Hacker News account for handle.',
          latencyMs,
        };
      }
      return {
        platform: 'Hacker News',
        category: 'Community & Media',
        inputType: 'username',
        status: 'manual_pivot',
        confidence: 'HTTP Status',
        profileUrl,
        details: `HTTP ${response.status} received.`,
        latencyMs,
      };
    },

    async () => {
      const url = `https://hub.docker.com/v2/users/${safeUser}/`;
      const profileUrl = `https://hub.docker.com/u/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'Docker Hub',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'error',
          confidence: 'Verified Public API',
          profileUrl,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      return {
        platform: 'Docker Hub',
        category: 'Developer & Tech',
        inputType: 'username',
        status: response.status === 200 ? 'found' : response.status === 404 ? 'not_found' : 'manual_pivot',
        confidence: 'Verified Public API',
        profileUrl: response.status === 200 ? profileUrl : null,
        details: response.status === 200 ? 'Docker Hub namespace exists.' : 'Not registered on Docker Hub.',
        latencyMs,
      };
    },

    async () => {
      const url = `https://pypi.org/user/${safeUser}/`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url, { method: 'HEAD' });
      if (!response) {
        return {
          platform: 'PyPI',
          category: 'Developer & Tech',
          inputType: 'username',
          status: 'error',
          confidence: 'HTTP Status',
          profileUrl: url,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      return {
        platform: 'PyPI',
        category: 'Developer & Tech',
        inputType: 'username',
        status: response.status === 200 ? 'found' : response.status === 404 ? 'not_found' : 'manual_pivot',
        confidence: 'HTTP Status',
        profileUrl: response.status === 200 ? url : null,
        details: response.status === 200 ? 'PyPI maintainer profile exists.' : 'No PyPI user profile.',
        latencyMs,
      };
    },

    async () => {
      const url = `https://t.me/${safeUser}`;
      const { response, latencyMs, error } = await timedFetch(fetchFn, url);
      if (!response) {
        return {
          platform: 'Telegram (Username)',
          category: 'Social & Messaging',
          inputType: 'username',
          status: 'error',
          confidence: 'HTTP Status',
          profileUrl: url,
          details: error || 'Network timeout',
          latencyMs,
        };
      }
      if (response.status === 200) {
        const html = await response.text().catch(() => '');
        const hasTitle = html.includes('tgme_page_title');
        return {
          platform: 'Telegram (Username)',
          category: 'Social & Messaging',
          inputType: 'username',
          status: hasTitle ? 'found' : 'not_found',
          confidence: 'HTTP Status',
          profileUrl: hasTitle ? url : null,
          details: hasTitle
            ? 'Public Telegram user/channel profile resolved.'
            : 'No public Telegram username found.',
          latencyMs,
        };
      }
      return {
        platform: 'Telegram (Username)',
        category: 'Social & Messaging',
        inputType: 'username',
        status: 'manual_pivot',
        confidence: 'Deep-Link Surface',
        profileUrl: url,
        details: `Returned HTTP ${response.status}; verify manually.`,
        latencyMs,
      };
    },

    // Major mainstream social networks enforce anti-bot login walls; provide transparent manual pivots
    async () => ({
      platform: 'Instagram',
      category: 'Social & Messaging',
      inputType: 'username',
      status: 'manual_pivot',
      confidence: 'Deep-Link Surface',
      profileUrl: `https://www.instagram.com/${safeUser}/`,
      details: 'Requires authenticated browser session (anti-bot login wall blocks automated API checks).',
      latencyMs: 0,
    }),
    async () => ({
      platform: 'X (Twitter)',
      category: 'Social & Messaging',
      inputType: 'username',
      status: 'manual_pivot',
      confidence: 'Deep-Link Surface',
      profileUrl: `https://x.com/${safeUser}`,
      details: 'Requires authenticated X session or official API bearer token.',
      latencyMs: 0,
    }),
    async () => ({
      platform: 'LinkedIn',
      category: 'Social & Messaging',
      inputType: 'username',
      status: 'manual_pivot',
      confidence: 'Deep-Link Surface',
      profileUrl: `https://www.linkedin.com/in/${safeUser}`,
      details: 'LinkedIn blocks unauthenticated profile enumeration (HTTP 999); open link for manual review.',
      latencyMs: 0,
    }),
  ];

  return Promise.all(checks.map((fn) => fn()));
}

async function checkEmailPlatforms(
  email: string,
  fetchFn: typeof fetch,
  resolveMxFn: (domain: string) => Promise<Array<{ exchange: string; priority: number }>>
): Promise<{
  domainInfo: { domain: string; hasMxRecords: boolean; providerHint: string | null };
  results: SocialPlatformResult[];
}> {
  const normalized = email.trim().toLowerCase();
  const domain = normalized.split('@')[1] || '';
  const md5Hex = createHash('md5').update(normalized).digest('hex');

  const [gravatarOutcome, mxOutcome] = await Promise.all([
    timedFetch(fetchFn, `https://en.gravatar.com/${md5Hex}.json`),
    (async () => {
      const started = performance.now();
      try {
        const records = await resolveMxFn(domain);
        return {
          hasMx: records.length > 0,
          provider: classifyMxProvider(records),
          latencyMs: Number((performance.now() - started).toFixed(1)),
        };
      } catch {
        return {
          hasMx: false,
          provider: null,
          latencyMs: Number((performance.now() - started).toFixed(1)),
        };
      }
    })(),
  ]);

  const results: SocialPlatformResult[] = [];

  if (gravatarOutcome.response?.status === 200) {
    results.push({
      platform: 'Gravatar / WordPress.com',
      category: 'Identity & Profile',
      inputType: 'email',
      status: 'found',
      confidence: 'Verified Public API',
      profileUrl: `https://en.gravatar.com/${md5Hex}`,
      details: 'Public Gravatar / Automattic profile matched via email MD5 hash.',
      latencyMs: gravatarOutcome.latencyMs,
    });
  } else if (gravatarOutcome.response?.status === 404) {
    results.push({
      platform: 'Gravatar / WordPress.com',
      category: 'Identity & Profile',
      inputType: 'email',
      status: 'not_found',
      confidence: 'Verified Public API',
      profileUrl: null,
      details: 'No public Gravatar profile linked to this email.',
      latencyMs: gravatarOutcome.latencyMs,
    });
  } else {
    results.push({
      platform: 'Gravatar / WordPress.com',
      category: 'Identity & Profile',
      inputType: 'email',
      status: 'manual_pivot',
      confidence: 'HTTP Status',
      profileUrl: `https://en.gravatar.com/${md5Hex}`,
      details: gravatarOutcome.error || `HTTP ${gravatarOutcome.response?.status} received.`,
      latencyMs: gravatarOutcome.latencyMs,
    });
  }

  results.push({
    platform: `Email Mail Exchange (${domain})`,
    category: 'Identity & Profile',
    inputType: 'email',
    status: mxOutcome.hasMx ? 'found' : 'not_found',
    confidence: 'DNS / MX',
    profileUrl: null,
    details: mxOutcome.hasMx
      ? `Active MX records found (${mxOutcome.provider}).`
      : 'No active MX mail-exchange records found for this domain.',
    latencyMs: mxOutcome.latencyMs,
  });

  if (mxOutcome.provider?.includes('Google')) {
    results.push({
      platform: 'Google Account Ecosystem',
      category: 'Identity & Profile',
      inputType: 'email',
      status: 'found',
      confidence: 'DNS / MX',
      profileUrl: null,
      details: 'Domain routes mail through Google MX servers (Gmail / Google Workspace login compatible).',
      latencyMs: 0,
    });
  } else if (mxOutcome.provider?.includes('Microsoft')) {
    results.push({
      platform: 'Microsoft 365 / Entra ID',
      category: 'Identity & Profile',
      inputType: 'email',
      status: 'found',
      confidence: 'DNS / MX',
      profileUrl: null,
      details: 'Domain routes mail through Microsoft 365 / Outlook MX infrastructure.',
      latencyMs: 0,
    });
  }

  results.push({
    platform: 'Breach & Account Recovery Pivot',
    category: 'Identity & Profile',
    inputType: 'email',
    status: 'manual_pivot',
    confidence: 'Deep-Link Surface',
    profileUrl: `https://haveibeenpwned.com/`,
    details: 'Avoids unauthorized password-reset probing; verify breach-based app registrations via authorized HIBP API key.',
    latencyMs: 0,
  });

  return {
    domainInfo: {
      domain,
      hasMxRecords: mxOutcome.hasMx,
      providerHint: mxOutcome.provider,
    },
    results,
  };
}

async function checkPhoneSocialApps(
  rawPhone: string,
  fetchFn: typeof fetch
): Promise<{
  eligibility: { e164: string | null; isValid: boolean; lineType: string | null; messagingCapable: boolean };
  results: SocialPlatformResult[];
}> {
  const parsed = parsePhoneNumberFromString(rawPhone.trim());
  if (!parsed) {
    return {
      eligibility: { e164: null, isValid: false, lineType: null, messagingCapable: false },
      results: [
        {
          platform: 'Phone Parsing Check',
          category: 'Social & Messaging',
          inputType: 'phone',
          status: 'error',
          confidence: 'Deep-Link Surface',
          profileUrl: null,
          details: 'Invalid phone syntax. Provide E.164 format with country code (e.g., +919876543210).',
          latencyMs: 0,
        },
      ],
    };
  }

  const isValid = parsed.isValid();
  const lineType = parsed.getType() || 'UNKNOWN';
  const e164 = parsed.number;
  const digits = e164.replace(/^\+/, '');
  const messagingCapable =
    isValid && (lineType === 'MOBILE' || lineType === 'FIXED_LINE_OR_MOBILE' || lineType === 'VOIP');

  if (!messagingCapable) {
    return {
      eligibility: { e164, isValid, lineType, messagingCapable: false },
      results: [
        {
          platform: 'WhatsApp / Telegram / Signal',
          category: 'Social & Messaging',
          inputType: 'phone',
          status: 'not_found',
          confidence: 'Deep-Link Surface',
          profileUrl: null,
          details: `Number classified as ${lineType} (valid=${isValid}); consumer mobile-app logins unlikely.`,
          latencyMs: 0,
        },
      ],
    };
  }

  const tgUrl = `https://t.me/+${digits}`;
  const waUrl = `https://wa.me/${digits}`;

  const [tgOutcome, waOutcome] = await Promise.all([
    timedFetch(fetchFn, tgUrl),
    timedFetch(fetchFn, waUrl, { method: 'HEAD' }),
  ]);

  const tgHtml = tgOutcome.response?.status === 200 ? await tgOutcome.response.text().catch(() => '') : '';
  const tgFound = tgHtml.includes('tgme_page_title');

  const results: SocialPlatformResult[] = [
    {
      platform: 'Telegram (Phone)',
      category: 'Social & Messaging',
      inputType: 'phone',
      status: tgFound ? 'found' : tgOutcome.response ? 'manual_pivot' : 'error',
      confidence: tgFound ? 'HTTP Status' : 'Deep-Link Surface',
      profileUrl: tgUrl,
      details: tgFound
        ? 'Public Telegram profile resolved for this phone number.'
        : 'Privacy settings may hide phone-to-profile resolution; verify manually.',
      latencyMs: tgOutcome.latencyMs,
    },
    {
      platform: 'WhatsApp',
      category: 'Social & Messaging',
      inputType: 'phone',
      status: 'manual_pivot',
      confidence: 'Deep-Link Surface',
      profileUrl: waUrl,
      details: waOutcome.response
        ? `Public wa.me deep-link active (HTTP ${waOutcome.response.status}); registration requires client-side chat check.`
        : 'wa.me deep-link generated for manual verification.',
      latencyMs: waOutcome.latencyMs,
    },
    {
      platform: 'Signal / Viber / Snapchat / Truecaller',
      category: 'Social & Messaging',
      inputType: 'phone',
      status: 'manual_pivot',
      confidence: 'Deep-Link Surface',
      profileUrl: null,
      details: 'Mobile-capable E.164 line; requires authorized device contact-sync or official partner API (no silent scraping).',
      latencyMs: 0,
    },
  ];

  return {
    eligibility: { e164, isValid, lineType, messagingCapable: true },
    results,
  };
}

export async function analyzeSocialFootprint(
  input: {
    email?: string;
    username?: string;
    phone?: string;
  },
  options: SocialFootprintOptions = {}
): Promise<SocialFootprintResponse> {
  const started = performance.now();
  const fetchFn = options.fetchImpl ?? fetch;
  const resolveMxFn = options.resolveMxImpl ?? ((d: string) => dns.resolveMx(d));

  const email = input.email?.trim() || null;
  const username = input.username?.trim() || null;
  const phone = input.phone?.trim() || null;

  if (!email && !username && !phone) {
    throw new Error('Provide at least one identifier: Email, Username, or Phone Number.');
  }

  if (username && !USERNAME_REGEX.test(username)) {
    throw new Error('Username must be 2–32 characters using only letters, numbers, dots, underscores, or hyphens.');
  }

  if (email && !EMAIL_REGEX.test(email)) {
    throw new Error('Invalid email address format.');
  }

  const [usernameRes, emailRes, phoneRes] = await Promise.all([
    username ? checkUsernamePlatforms(username, fetchFn) : Promise.resolve([]),
    email ? checkEmailPlatforms(email, fetchFn, resolveMxFn) : Promise.resolve(null),
    phone ? checkPhoneSocialApps(phone, fetchFn) : Promise.resolve(null),
  ]);

  const results: SocialPlatformResult[] = [
    ...usernameRes,
    ...(emailRes?.results || []),
    ...(phoneRes?.results || []),
  ];

  const foundCount = results.filter((r) => r.status === 'found').length;
  const notFoundCount = results.filter((r) => r.status === 'not_found').length;
  const manualPivotCount = results.filter((r) => r.status === 'manual_pivot').length;

  return {
    query: { email, username, phone },
    summary: {
      totalPlatformsChecked: results.length,
      foundCount,
      notFoundCount,
      manualPivotCount,
      emailDomainInfo: emailRes?.domainInfo || null,
      phoneEligibility: phoneRes?.eligibility || null,
    },
    results,
    checkedAtUtc: new Date().toISOString(),
    totalDurationMs: Number((performance.now() - started).toFixed(1)),
  };
}
