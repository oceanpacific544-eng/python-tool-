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

export interface BatchResponse {
  totalProcessed: number;
  validCount: number;
  invalidCount: number;
  durationMs: number;
  throughputPerSec: number;
  results: ForensicResult[];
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

export interface HealthMetrics {
  uptimeSeconds: number;
  nodeVersion: string;
  platform: string;
  cpuCount: number;
  loadAvg1m: number;
  heapUsedMb: number;
  rssMb: number;
  totalProcessed: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  peakThroughputPerSec: number;
  activeEncryptedSessions: number;
  auditChainIntact: boolean;
  totalAuditEvents: number;
}

export interface ToolkitFile {
  path: string;
  content: string;
}

export interface CryptoEnvelopeTrace {
  sessionId: string;
  algorithm: string;
  ivPreview: string;
  ciphertextBytes: number;
  timestamp: string;
}

export interface SocialPlatformResult {
  platform: string;
  category: 'Social & Messaging' | 'Developer & Tech' | 'Community & Media' | 'Identity & Profile';
  inputType: 'username' | 'email' | 'phone';
  status: 'found' | 'not_found' | 'manual_pivot' | 'error';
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

