import { createHash, webcrypto } from 'node:crypto';
import os from 'node:os';
import {
  CountryCode,
  NumberType,
  parsePhoneNumberFromString,
} from 'libphonenumber-js/max';

const subtle = webcrypto.subtle;

export interface GeoHint {
  regionLabel: string;
  countryName: string;
  lat: number;
  lon: number;
  precisionRadiusKm: number;
  timezones: string[];
  carrierHint?: string;
}

export interface OsintMetadata {
  source: 'numverify' | 'abstractapi' | 'offline_libphonenumber' | 'offline_fallback';
  onlineLookup: boolean;
  carrier?: string | null;
  lineType?: string | null;
  location?: string | null;
  countryName?: string | null;
  note?: string;
  fallbackReason?: string;
}

export interface ForensicResult {
  inputNumber: string;
  validSyntax: boolean;
  isValidNumber: boolean;
  isPossibleNumber: boolean;
  e164: string | null;
  internationalFormat: string | null;
  nationalFormat: string | null;
  rfc3966: string | null;
  countryCallingCode: string | null;
  isoRegion: string | null;
  countryName: string | null;
  carrierName: string;
  lineType: string;
  timezones: string[];
  locationDescription: string;
  latitude: number | null;
  longitude: number | null;
  precisionRadiusKm: number | null;
  osmUrl: string | null;
  googleMapsUrl: string | null;
  osintMetadata: OsintMetadata;
  analyzedAtUtc: string;
  latencyMs: number;
  error: string | null;
}

export interface AuditEntry {
  seq: number;
  timestampUtc: string;
  action: string;
  maskedTarget: string;
  status: string;
  latencyMs: number;
  encryptionMode: string;
  details: Record<string, string | number | boolean>;
  prevHash: string;
  entryHash: string;
}

interface EncryptedSession {
  id: string;
  aesKey: webcrypto.CryptoKey;
  createdAt: number;
  lastUsedAt: number;
}

const REGION_DISPLAY = new Intl.DisplayNames(['en'], { type: 'region' });

function safeCountryName(iso: string | undefined): string | null {
  if (!iso) return null;
  try {
    return REGION_DISPLAY.of(iso.toUpperCase()) ?? iso.toUpperCase();
  } catch {
    return iso.toUpperCase();
  }
}

const NUMBER_TYPE_LABELS: Record<string, string> = {
  MOBILE: 'Mobile',
  FIXED_LINE: 'Fixed Line',
  FIXED_LINE_OR_MOBILE: 'Fixed Line or Mobile',
  TOLL_FREE: 'Toll-Free',
  PREMIUM_RATE: 'Premium Rate',
  SHARED_COST: 'Shared Cost',
  VOIP: 'VoIP',
  PERSONAL_NUMBER: 'Personal Number',
  PAGER: 'Pager',
  UAN: 'Universal Access Number (UAN)',
  VOICEMAIL: 'Voicemail',
};

const INDIA_PREFIX_MAP: Array<{
  prefix: string;
  circle: string;
  carrier: string;
  lat: number;
  lon: number;
  radius: number;
}> = [
  { prefix: '9876', circle: 'Punjab Telecom Circle', carrier: 'Bharti Airtel (Original Block)', lat: 31.1471, lon: 75.3412, radius: 140 },
  { prefix: '9810', circle: 'Delhi NCR Telecom Circle', carrier: 'Bharti Airtel (Original Block)', lat: 28.6139, lon: 77.2090, radius: 35 },
  { prefix: '9811', circle: 'Delhi NCR Telecom Circle', carrier: 'Vodafone Idea (Original Block)', lat: 28.7041, lon: 77.1025, radius: 35 },
  { prefix: '9820', circle: 'Mumbai Metro Circle', carrier: 'Vodafone Idea (Original Block)', lat: 19.0760, lon: 72.8777, radius: 35 },
  { prefix: '9821', circle: 'Mumbai Metro Circle', carrier: 'Bharti Airtel (Original Block)', lat: 19.0760, lon: 72.8777, radius: 35 },
  { prefix: '9845', circle: 'Karnataka Telecom Circle', carrier: 'Bharti Airtel (Original Block)', lat: 12.9716, lon: 77.5946, radius: 180 },
  { prefix: '9840', circle: 'Chennai Metro Circle', carrier: 'Bharti Airtel (Original Block)', lat: 13.0827, lon: 80.2707, radius: 35 },
  { prefix: '9849', circle: 'Andhra Pradesh & Telangana Circle', carrier: 'Bharti Airtel (Original Block)', lat: 17.3850, lon: 78.4867, radius: 190 },
  { prefix: '9830', circle: 'Kolkata Metro Circle', carrier: 'Vodafone Idea (Original Block)', lat: 22.5726, lon: 88.3639, radius: 35 },
  { prefix: '9825', circle: 'Gujarat Telecom Circle', carrier: 'Vodafone Idea (Original Block)', lat: 22.2587, lon: 71.1924, radius: 200 },
  { prefix: '70', circle: 'India National Mobile Block', carrier: 'Reliance Jio / Multi-Circle', lat: 20.5937, lon: 78.9629, radius: 950 },
  { prefix: '80', circle: 'India Mobile Allocation', carrier: 'Reliance Jio / Airtel', lat: 20.5937, lon: 78.9629, radius: 950 },
  { prefix: '94', circle: 'India Public Sector Circle', carrier: 'BSNL Mobile', lat: 21.1458, lon: 79.0882, radius: 950 },
  { prefix: '11', circle: 'New Delhi Landline Zone', carrier: 'MTNL / Bharti Fixed Line', lat: 28.6139, lon: 77.2090, radius: 30 },
  { prefix: '22', circle: 'Mumbai Landline Zone', carrier: 'MTNL / Tata Fixed Line', lat: 19.0760, lon: 72.8777, radius: 30 },
  { prefix: '80', circle: 'Bengaluru Landline Zone', carrier: 'BSNL / Airtel Fixed Line', lat: 12.9716, lon: 77.5946, radius: 35 },
];

const NANP_AREA_CODES: Record<string, { label: string; lat: number; lon: number; radius: number; tz: string }> = {
  '201': { label: 'New Jersey (Jersey City / Hackensack)', lat: 40.7178, lon: -74.0431, radius: 35, tz: 'America/New_York' },
  '206': { label: 'Washington (Seattle Metro)', lat: 47.6062, lon: -122.3321, radius: 40, tz: 'America/Los_Angeles' },
  '212': { label: 'New York (Manhattan)', lat: 40.7831, lon: -73.9712, radius: 20, tz: 'America/New_York' },
  '213': { label: 'California (Los Angeles)', lat: 34.0522, lon: -118.2437, radius: 30, tz: 'America/Los_Angeles' },
  '305': { label: 'Florida (Miami)', lat: 25.7617, lon: -80.1918, radius: 40, tz: 'America/New_York' },
  '312': { label: 'Illinois (Chicago)', lat: 41.8781, lon: -87.6298, radius: 35, tz: 'America/Chicago' },
  '404': { label: 'Georgia (Atlanta)', lat: 33.7490, lon: -84.3880, radius: 45, tz: 'America/New_York' },
  '415': { label: 'California (San Francisco)', lat: 37.7749, lon: -122.4194, radius: 30, tz: 'America/Los_Angeles' },
  '416': { label: 'Ontario (Toronto, Canada)', lat: 43.6532, lon: -79.3832, radius: 35, tz: 'America/Toronto' },
  '512': { label: 'Texas (Austin)', lat: 30.2672, lon: -97.7431, radius: 45, tz: 'America/Chicago' },
  '617': { label: 'Massachusetts (Boston)', lat: 42.3601, lon: -71.0589, radius: 35, tz: 'America/New_York' },
  '650': { label: 'California (Silicon Valley / San Mateo)', lat: 37.4419, lon: -122.1430, radius: 35, tz: 'America/Los_Angeles' },
  '713': { label: 'Texas (Houston)', lat: 29.7604, lon: -95.3698, radius: 45, tz: 'America/Chicago' },
  '800': { label: 'North America Toll-Free Block', lat: 39.8283, lon: -98.5795, radius: 1800, tz: 'America/New_York' },
  '888': { label: 'North America Toll-Free Block', lat: 39.8283, lon: -98.5795, radius: 1800, tz: 'America/New_York' },
};

const ISO_META: Record<string, GeoHint> = {
  IN: { regionLabel: 'India National Telecom Grid', countryName: 'India', lat: 20.5937, lon: 78.9629, precisionRadiusKm: 1100, timezones: ['Asia/Kolkata'], carrierHint: 'Indian Telecom Operator (MNP Eligible)' },
  US: { regionLabel: 'United States NANP Grid', countryName: 'United States', lat: 39.8283, lon: -98.5795, precisionRadiusKm: 1800, timezones: ['America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles'], carrierHint: 'NANP Carrier Block' },
  CA: { regionLabel: 'Canada NANP Grid', countryName: 'Canada', lat: 56.1304, lon: -106.3468, precisionRadiusKm: 2000, timezones: ['America/Toronto', 'America/Vancouver'], carrierHint: 'Canadian Carrier Block' },
  GB: { regionLabel: 'United Kingdom Telecom Grid', countryName: 'United Kingdom', lat: 55.3781, lon: -3.4360, precisionRadiusKm: 420, timezones: ['Europe/London'], carrierHint: 'UK Ofcom Allocated Block' },
  DE: { regionLabel: 'Germany BNetzA Telecom Grid', countryName: 'Germany', lat: 51.1657, lon: 10.4515, precisionRadiusKm: 380, timezones: ['Europe/Berlin'], carrierHint: 'German Mobile / Fixed Block' },
  FR: { regionLabel: 'France ARCEP Telecom Grid', countryName: 'France', lat: 46.2276, lon: 2.2137, precisionRadiusKm: 420, timezones: ['Europe/Paris'], carrierHint: 'French Telecom Block' },
  SG: { regionLabel: 'Singapore IMDA National Grid', countryName: 'Singapore', lat: 1.3521, lon: 103.8198, precisionRadiusKm: 25, timezones: ['Asia/Singapore'], carrierHint: 'Singtel / StarHub / M1 Block' },
  AE: { regionLabel: 'United Arab Emirates TDRA Grid', countryName: 'United Arab Emirates', lat: 23.4241, lon: 53.8478, precisionRadiusKm: 200, timezones: ['Asia/Dubai'], carrierHint: 'Etisalat / du Block' },
  AU: { regionLabel: 'Australia ACMA Numbering Grid', countryName: 'Australia', lat: -25.2744, lon: 133.7751, precisionRadiusKm: 1800, timezones: ['Australia/Sydney', 'Australia/Perth'], carrierHint: 'Telstra / Optus / Vodafone AU' },
  JP: { regionLabel: 'Japan MIC Numbering Grid', countryName: 'Japan', lat: 36.2048, lon: 138.2529, precisionRadiusKm: 550, timezones: ['Asia/Tokyo'], carrierHint: 'NTT Docomo / KDDI / SoftBank' },
  BR: { regionLabel: 'Brazil Anatel Telecom Grid', countryName: 'Brazil', lat: -14.2350, lon: -51.9253, precisionRadiusKm: 1800, timezones: ['America/Sao_Paulo'], carrierHint: 'Vivo / Claro / TIM Brasil' },
  ZA: { regionLabel: 'South Africa ICASA Grid', countryName: 'South Africa', lat: -30.5595, lon: 22.9375, precisionRadiusKm: 700, timezones: ['Africa/Johannesburg'], carrierHint: 'Vodacom / MTN / Cell C' },
};

export function maskPhoneNumber(raw: string): string {
  const cleaned = raw.replace(/[^+\d]/g, '');
  if (cleaned.length <= 6) return '***';
  return `${cleaned.slice(0, 4)}****${cleaned.slice(-3)}`;
}

export class ForensicsSecurityEngine {
  private sessions = new Map<string, EncryptedSession>();
  private auditEntries: AuditEntry[] = [];
  private lastHash = '0'.repeat(64);
  private latencies: number[] = [];
  private totalProcessed = 0;
  private peakThroughput = 0;
  private readonly startTime = Date.now();

  async createEcdhSession(clientPublicJwk: webcrypto.JsonWebKey): Promise<{
    sessionId: string;
    serverPublicJwk: webcrypto.JsonWebKey;
  }> {
    const serverPair = await subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey']
    );

    const clientPubKey = await subtle.importKey(
      'jwk',
      clientPublicJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );

    const aesKey = await subtle.deriveKey(
      { name: 'ECDH', public: clientPubKey },
      serverPair.privateKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );

    const serverPublicJwk = await subtle.exportKey('jwk', serverPair.publicKey);
    const sessionId = webcrypto.randomUUID();
    const now = Date.now();

    // Evict expired sessions (> 2 hours)
    for (const [id, sess] of this.sessions.entries()) {
      if (now - sess.lastUsedAt > 2 * 60 * 60 * 1000) {
        this.sessions.delete(id);
      }
    }

    this.sessions.set(sessionId, {
      id: sessionId,
      aesKey,
      createdAt: now,
      lastUsedAt: now,
    });

    this.recordAudit('crypto_ecdh_handshake', 'session', 'established', 0.4, 'AES-256-GCM', {
      curve: 'P-256',
      sessionPrefix: sessionId.slice(0, 8),
    });

    return { sessionId, serverPublicJwk };
  }

  async decryptEnvelope<T>(sessionId: string, ivB64: string, ciphertextB64: string): Promise<T> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new Error('Encrypted session expired or unknown. Re-establishing handshake required.');
    }
    session.lastUsedAt = Date.now();
    const iv = Buffer.from(ivB64, 'base64');
    const ciphertext = Buffer.from(ciphertextB64, 'base64');
    const plaintext = await subtle.decrypt(
      { name: 'AES-GCM', iv },
      session.aesKey,
      ciphertext
    );
    return JSON.parse(Buffer.from(plaintext).toString('utf-8')) as T;
  }

  async encryptEnvelope(sessionId: string, payload: unknown): Promise<{ iv: string; ciphertext: string }> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      throw new Error('Encrypted session not found.');
    }
    session.lastUsedAt = Date.now();
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(payload));
    const encrypted = await subtle.encrypt(
      { name: 'AES-GCM', iv },
      session.aesKey,
      encoded
    );
    return {
      iv: Buffer.from(iv).toString('base64'),
      ciphertext: Buffer.from(encrypted).toString('base64'),
    };
  }

  recordAudit(
    action: string,
    target: string,
    status: string,
    latencyMs: number,
    encryptionMode: string,
    details: Record<string, string | number | boolean> = {}
  ): AuditEntry {
    const core = {
      seq: this.auditEntries.length + 1,
      timestampUtc: new Date().toISOString(),
      action,
      maskedTarget: target ? (target.startsWith('batch') || target === 'session' ? target : maskPhoneNumber(target)) : 'none',
      status,
      latencyMs: Number(latencyMs.toFixed(2)),
      encryptionMode,
      details,
      prevHash: this.lastHash,
    };
    const canonical = JSON.stringify(core);
    const entryHash = createHash('sha256').update(canonical).digest('hex');
    const entry: AuditEntry = { ...core, entryHash };
    this.auditEntries.push(entry);
    if (this.auditEntries.length > 500) {
      this.auditEntries.shift();
    }
    this.lastHash = entryHash;
    return entry;
  }

  verifyAuditChain(): boolean {
    if (this.auditEntries.length === 0) return true;
    let expectedPrev = this.auditEntries[0].prevHash;
    for (const item of this.auditEntries) {
      if (item.prevHash !== expectedPrev) return false;
      const { entryHash, ...core } = item;
      const computed = createHash('sha256').update(JSON.stringify(core)).digest('hex');
      if (computed !== entryHash) return false;
      expectedPrev = computed;
    }
    return true;
  }

  getAuditEntries(limit = 100): AuditEntry[] {
    return [...this.auditEntries].slice(-limit).reverse();
  }

  trackMetrics(latencyMs: number, count = 1, throughputPerSec = 0): void {
    this.totalProcessed += count;
    this.latencies.push(latencyMs);
    if (this.latencies.length > 500) this.latencies.shift();
    if (throughputPerSec > this.peakThroughput) {
      this.peakThroughput = throughputPerSec;
    }
  }

  getHealthMetrics() {
    const mem = process.memoryUsage();
    const sorted = [...this.latencies].sort((a, b) => a - b);
    const avg = sorted.length ? sorted.reduce((acc, v) => acc + v, 0) / sorted.length : 0;
    const p95 = sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] : 0;

    return {
      uptimeSeconds: Number(((Date.now() - this.startTime) / 1000).toFixed(1)),
      nodeVersion: process.version,
      platform: `${os.platform()} (${os.arch()})`,
      cpuCount: os.cpus().length,
      loadAvg1m: Number((os.loadavg()[0] || 0).toFixed(2)),
      heapUsedMb: Number((mem.heapUsed / (1024 * 1024)).toFixed(1)),
      rssMb: Number((mem.rss / (1024 * 1024)).toFixed(1)),
      totalProcessed: this.totalProcessed,
      avgLatencyMs: Number(avg.toFixed(2)),
      p95LatencyMs: Number(p95.toFixed(2)),
      peakThroughputPerSec: Number(this.peakThroughput.toFixed(1)),
      activeEncryptedSessions: this.sessions.size,
      auditChainIntact: this.verifyAuditChain(),
      totalAuditEvents: this.auditEntries.length,
    };
  }
}

function resolveRegionMetadata(
  iso: string | undefined,
  nationalNumber: string,
  numberType: NumberType
): GeoHint {
  const isoUpper = (iso || '').toUpperCase();

  if (isoUpper === 'IN') {
    for (const rule of INDIA_PREFIX_MAP) {
      if (nationalNumber.startsWith(rule.prefix)) {
        return {
          regionLabel: rule.circle,
          countryName: 'India',
          lat: rule.lat,
          lon: rule.lon,
          precisionRadiusKm: rule.radius,
          timezones: ['Asia/Kolkata'],
          carrierHint: rule.carrier,
        };
      }
    }
  }

  if ((isoUpper === 'US' || isoUpper === 'CA') && nationalNumber.length >= 3) {
    const npa = nationalNumber.slice(0, 3);
    const area = NANP_AREA_CODES[npa];
    if (area) {
      return {
        regionLabel: area.label,
        countryName: safeCountryName(isoUpper) || isoUpper,
        lat: area.lat,
        lon: area.lon,
        precisionRadiusKm: area.radius,
        timezones: [area.tz],
        carrierHint: numberType === 'TOLL_FREE' ? 'NANP Toll-Free Service' : 'NANP Regional Exchange',
      };
    }
  }

  if (isoUpper === 'GB') {
    if (nationalNumber.startsWith('20')) {
      return {
        regionLabel: 'Greater London Fixed Zone',
        countryName: 'United Kingdom',
        lat: 51.5072,
        lon: -0.1276,
        precisionRadiusKm: 35,
        timezones: ['Europe/London'],
        carrierHint: 'BT / Openreach / Virgin Media',
      };
    }
    if (nationalNumber.startsWith('7')) {
      return {
        regionLabel: 'United Kingdom Mobile Allocation',
        countryName: 'United Kingdom',
        lat: 53.4808,
        lon: -2.2426,
        precisionRadiusKm: 350,
        timezones: ['Europe/London'],
        carrierHint: 'EE / Vodafone UK / O2 / Three',
      };
    }
  }

  if (isoUpper && ISO_META[isoUpper]) {
    return ISO_META[isoUpper];
  }

  return {
    regionLabel: safeCountryName(isoUpper) ? `${safeCountryName(isoUpper)} Telecom Region` : 'International Numbering Zone',
    countryName: safeCountryName(isoUpper) || 'Unknown',
    lat: 20.0,
    lon: 0.0,
    precisionRadiusKm: 2500,
    timezones: ['UTC'],
    carrierHint: 'Original Carrier Block Unmapped',
  };
}

export async function queryOsintProviders(
  e164: string,
  provider: string,
  overrideApiKey?: string
): Promise<OsintMetadata> {
  const numverifyKey = (provider === 'numverify' ? overrideApiKey : '') || process.env.NUMVERIFY_API_KEY || '';
  const abstractKey = (provider === 'abstract' ? overrideApiKey : '') || process.env.ABSTRACTAPI_PHONE_KEY || '';

  if ((provider === 'auto' || provider === 'numverify') && numverifyKey) {
    try {
      const url = new URL('https://apilayer.net/api/validate');
      url.searchParams.set('access_key', numverifyKey);
      url.searchParams.set('number', e164.replace(/^\+/, ''));
      url.searchParams.set('format', '1');
      const resp = await fetch(url.toString(), { signal: AbortSignal.timeout(5000) });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = (await resp.json()) as Record<string, unknown>;
      if (data.valid !== undefined) {
        return {
          source: 'numverify',
          onlineLookup: true,
          carrier: (data.carrier as string) || null,
          lineType: (data.line_type as string) || null,
          location: (data.location as string) || null,
          countryName: (data.country_name as string) || null,
        };
      }
    } catch (err) {
      return {
        source: 'offline_fallback',
        onlineLookup: false,
        fallbackReason: `Numverify lookup failed (${err instanceof Error ? err.message : 'network error'}); fell back to offline libphonenumber metadata.`,
      };
    }
  }

  if ((provider === 'auto' || provider === 'abstract') && abstractKey) {
    try {
      const url = new URL('https://phonevalidation.abstractapi.com/v1/');
      url.searchParams.set('api_key', abstractKey);
      url.searchParams.set('phone', e164);
      const resp = await fetch(url.toString(), { signal: AbortSignal.timeout(5000) });
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = (await resp.json()) as Record<string, unknown>;
      const countryObj = (data.country as Record<string, unknown> | undefined) || {};
      return {
        source: 'abstractapi',
        onlineLookup: true,
        carrier: (data.carrier as string) || null,
        lineType: (data.type as string) || null,
        location: (data.location as string) || null,
        countryName: (countryObj.name as string) || null,
      };
    } catch (err) {
      return {
        source: 'offline_fallback',
        onlineLookup: false,
        fallbackReason: `AbstractAPI lookup failed (${err instanceof Error ? err.message : 'network error'}); fell back to offline libphonenumber metadata.`,
      };
    }
  }

  return {
    source: 'offline_libphonenumber',
    onlineLookup: false,
    note: 'No external OSINT API key configured; operating in zero-leakage offline libphonenumber mode.',
  };
}

export async function analyzeSingleNumber(
  rawInput: string,
  options: {
    defaultRegion?: string;
    enableOsint?: boolean;
    osintProvider?: string;
    osintApiKey?: string;
  } = {}
): Promise<ForensicResult> {
  const started = performance.now();
  const cleaned = (rawInput || '').trim();
  const defaultRegion = ((options.defaultRegion || 'US').toUpperCase()) as CountryCode;

  if (!cleaned) {
    const latencyMs = Number((performance.now() - started).toFixed(2));
    return {
      inputNumber: rawInput,
      validSyntax: false,
      isValidNumber: false,
      isPossibleNumber: false,
      e164: null,
      internationalFormat: null,
      nationalFormat: null,
      rfc3966: null,
      countryCallingCode: null,
      isoRegion: null,
      countryName: null,
      carrierName: 'Unknown',
      lineType: 'Unknown',
      timezones: [],
      locationDescription: 'Empty Input',
      latitude: null,
      longitude: null,
      precisionRadiusKm: null,
      osmUrl: null,
      googleMapsUrl: null,
      osintMetadata: { source: 'offline_libphonenumber', onlineLookup: false },
      analyzedAtUtc: new Date().toISOString(),
      latencyMs,
      error: 'Phone number input cannot be empty.',
    };
  }

  const parsed = parsePhoneNumberFromString(cleaned, defaultRegion);
  if (!parsed) {
    const latencyMs = Number((performance.now() - started).toFixed(2));
    return {
      inputNumber: cleaned,
      validSyntax: false,
      isValidNumber: false,
      isPossibleNumber: false,
      e164: null,
      internationalFormat: null,
      nationalFormat: null,
      rfc3966: null,
      countryCallingCode: null,
      isoRegion: null,
      countryName: null,
      carrierName: 'Unknown',
      lineType: 'Unknown',
      timezones: [],
      locationDescription: 'Unparseable Number',
      latitude: null,
      longitude: null,
      precisionRadiusKm: null,
      osmUrl: null,
      googleMapsUrl: null,
      osintMetadata: { source: 'offline_libphonenumber', onlineLookup: false },
      analyzedAtUtc: new Date().toISOString(),
      latencyMs,
      error: 'Unable to parse phone number syntax. Include a +country dial code (e.g., +919876543210).',
    };
  }

  const isValid = parsed.isValid();
  const isPossible = parsed.isPossible();
  const numType = parsed.getType();
  const lineType = (numType && NUMBER_TYPE_LABELS[numType]) || 'Unknown / Mixed';
  const geo = resolveRegionMetadata(parsed.country, parsed.nationalNumber, numType);
  const e164 = parsed.number;

  const osintMetadata = options.enableOsint
    ? await queryOsintProviders(e164, options.osintProvider || 'auto', options.osintApiKey)
    : {
        source: 'offline_libphonenumber' as const,
        onlineLookup: false,
        note: 'Offline libphonenumber metadata extraction completed.',
      };

  const carrierName = osintMetadata.carrier || geo.carrierHint || 'Unassigned / Unknown';
  const locationDesc = osintMetadata.location || geo.regionLabel;
  const osmUrl = `https://www.openstreetmap.org/?mlat=${geo.lat.toFixed(4)}&mlon=${geo.lon.toFixed(4)}#map=7/${geo.lat.toFixed(4)}/${geo.lon.toFixed(4)}`;
  const googleMapsUrl = `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${geo.lat.toFixed(4)},${geo.lon.toFixed(4)}`)}`;
  const latencyMs = Number((performance.now() - started).toFixed(2));

  return {
    inputNumber: cleaned,
    validSyntax: true,
    isValidNumber: isValid,
    isPossibleNumber: isPossible,
    e164,
    internationalFormat: parsed.formatInternational(),
    nationalFormat: parsed.formatNational(),
    rfc3966: parsed.getURI(),
    countryCallingCode: `+${parsed.countryCallingCode}`,
    isoRegion: parsed.country || null,
    countryName: osintMetadata.countryName || geo.countryName,
    carrierName,
    lineType: osintMetadata.lineType || lineType,
    timezones: geo.timezones,
    locationDescription: locationDesc,
    latitude: geo.lat,
    longitude: geo.lon,
    precisionRadiusKm: geo.precisionRadiusKm,
    osmUrl,
    googleMapsUrl,
    osintMetadata,
    analyzedAtUtc: new Date().toISOString(),
    latencyMs,
    error: null,
  };
}

export function buildForensicReportBundle(records: ForensicResult[], caseId = 'CASE-DF-2026') {
  const body = {
    schemaVersion: '1.0.0',
    caseId,
    generatedAtUtc: new Date().toISOString(),
    recordCount: records.length,
    records,
  };
  const canonical = JSON.stringify(body);
  const payloadDigest = createHash('sha256').update(canonical).digest('hex');

  return {
    ...body,
    chainOfCustody: {
      hashAlgorithm: 'SHA-256',
      payloadDigest,
      canonicalization: 'canonical-json-v1',
    },
  };
}

export function formatReportAsCsv(records: ForensicResult[], caseId = 'CASE-DF-2026'): string {
  const bundle = buildForensicReportBundle(records, caseId);
  const headers = [
    'input_number',
    'is_valid_number',
    'e164',
    'international_format',
    'country_calling_code',
    'iso_region',
    'country_name',
    'carrier_name',
    'line_type',
    'location_description',
    'latitude',
    'longitude',
    'timezones',
    'analyzed_at_utc',
    'report_sha256',
  ];

  const escapeCsv = (val: unknown) => {
    const str = val === null || val === undefined ? '' : String(val);
    if (/[",\n\r]/.test(str)) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  };

  const rows = records.map((rec) =>
    [
      rec.inputNumber,
      rec.isValidNumber,
      rec.e164,
      rec.internationalFormat,
      rec.countryCallingCode,
      rec.isoRegion,
      rec.countryName,
      rec.carrierName,
      rec.lineType,
      rec.locationDescription,
      rec.latitude,
      rec.longitude,
      rec.timezones.join('; '),
      rec.analyzedAtUtc,
      bundle.chainOfCustody.payloadDigest,
    ]
      .map(escapeCsv)
      .join(',')
  );

  return [headers.join(','), ...rows].join('\n');
}

export function formatReportAsTxt(records: ForensicResult[], caseId = 'CASE-DF-2026'): string {
  const bundle = buildForensicReportBundle(records, caseId);
  const lines = [
    '========================================================================',
    'DIGITAL FORENSICS REPORT — PHONE NUMBER & TELECOM OSINT ANALYSIS',
    '========================================================================',
    `Case Reference   : ${bundle.caseId}`,
    `Generated (UTC)  : ${bundle.generatedAtUtc}`,
    `Total Records    : ${bundle.recordCount}`,
    `SHA-256 Digest   : ${bundle.chainOfCustody.payloadDigest}`,
    '------------------------------------------------------------------------',
  ];

  records.forEach((rec, idx) => {
    lines.push(
      `[${idx + 1}] Target Input     : ${rec.inputNumber}`,
      `    Valid Number     : ${rec.isValidNumber} (Possible: ${rec.isPossibleNumber})`,
      `    E.164 Format     : ${rec.e164 ?? 'N/A'}`,
      `    International    : ${rec.internationalFormat ?? 'N/A'}`,
      `    Country / ISO    : ${rec.countryName ?? 'Unknown'} (${rec.isoRegion ?? '-'}) [${rec.countryCallingCode ?? '-'}]`,
      `    Carrier / Block  : ${rec.carrierName}`,
      `    Line Type        : ${rec.lineType}`,
      `    Telecom Region   : ${rec.locationDescription}`,
      `    Coordinates      : ${rec.latitude ?? 'N/A'}, ${rec.longitude ?? 'N/A'}`,
      `    Timezones        : ${rec.timezones.join(', ') || 'N/A'}`,
      `    OSM Map Link     : ${rec.osmUrl ?? 'N/A'}`,
      `    Timestamp (UTC)  : ${rec.analyzedAtUtc}`,
      '------------------------------------------------------------------------'
    );
  });

  return lines.join('\n');
}
