import { useEffect, useState } from 'react';
import { RefreshCw, ShieldCheck, ShieldAlert } from 'lucide-react';
import { cryptoClient } from '../lib/e2eCrypto';
import type { AuditEntry, CryptoEnvelopeTrace, HealthMetrics } from '../types/forensics';

export function HealthAndAuditPanel() {
  const [metrics, setMetrics] = useState<HealthMetrics | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [chainIntact, setChainIntact] = useState<boolean>(true);
  const [loading, setLoading] = useState<boolean>(true);
  const [lastTrace, setLastTrace] = useState<CryptoEnvelopeTrace | null>(cryptoClient.getLastTrace());

  const fetchTelemetry = async () => {
    setLoading(true);
    try {
      const [metricsResp, auditResp] = await Promise.all([
        fetch('/api/health/metrics'),
        fetch('/api/audit'),
      ]);
      if (metricsResp.ok) {
        setMetrics(await metricsResp.json());
      }
      if (auditResp.ok) {
        const auditData = await auditResp.json();
        setAuditEntries(auditData.entries || []);
        setChainIntact(Boolean(auditData.chainIntact));
      }
      setLastTrace(cryptoClient.getLastTrace());
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchTelemetry();
    const timer = setInterval(fetchTelemetry, 5000);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex items-center justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Real-Time System Health &amp; Cryptographic Channel</h2>
            <p className="text-xs text-slate-500 mt-1">
              Live Node.js runtime telemetry, ECDH P-256 + AES-256-GCM session metrics, and latency distribution.
            </p>
          </div>
          <button
            type="button"
            onClick={fetchTelemetry}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh Metrics
          </button>
        </div>

        {metrics ? (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-y-5 gap-x-6 pt-2 border-t border-slate-200">
            <div>
              <span className="text-xs text-slate-500">Runtime Uptime</span>
              <p className="text-lg font-semibold font-mono text-slate-900 tabular-nums mt-0.5">
                {metrics.uptimeSeconds}s
              </p>
              <span className="text-xs text-slate-500">{metrics.nodeVersion} · {metrics.platform}</span>
            </div>
            <div>
              <span className="text-xs text-slate-500">Memory Footprint</span>
              <p className="text-lg font-semibold font-mono text-slate-900 tabular-nums mt-0.5">
                {metrics.heapUsedMb} MB
              </p>
              <span className="text-xs text-slate-500">RSS {metrics.rssMb} MB · Load {metrics.loadAvg1m}</span>
            </div>
            <div>
              <span className="text-xs text-slate-500">Parse Latency (Avg / P95)</span>
              <p className="text-lg font-semibold font-mono text-slate-900 tabular-nums mt-0.5">
                {metrics.avgLatencyMs} / {metrics.p95LatencyMs} ms
              </p>
              <span className="text-xs text-slate-500">Peak {metrics.peakThroughputPerSec} num/s</span>
            </div>
            <div>
              <span className="text-xs text-slate-500">Encrypted Sessions &amp; Volume</span>
              <p className="text-lg font-semibold font-mono text-slate-900 tabular-nums mt-0.5">
                {metrics.activeEncryptedSessions} active
              </p>
              <span className="text-xs text-slate-500">{metrics.totalProcessed} total records analyzed</span>
            </div>
          </div>
        ) : (
          <div className="py-8 text-xs text-slate-500">Loading runtime telemetry...</div>
        )}

        {lastTrace && (
          <div className="mt-5 pt-4 border-t border-slate-200 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-600">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-700" />
              <span className="font-medium text-slate-900">End-to-End Transit Encryption Active</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{lastTrace.algorithm}</span>
            </div>
            <div className="font-mono text-slate-500 tabular-nums">
              Session {lastTrace.sessionId.slice(0, 8)} · IV {lastTrace.ivPreview} · {lastTrace.ciphertextBytes} bytes
            </div>
          </div>
        )}
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Tamper-Evident Security Audit Log</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Append-only SHA-256 hash-chained log with masked subscriber digits for compliance tracking.
            </p>
          </div>
          <div className="flex items-center gap-2 text-xs font-medium">
            {chainIntact ? (
              <span className="inline-flex items-center gap-1.5 text-emerald-700">
                <ShieldCheck className="w-4 h-4" />
                SHA-256 Hash Chain Verified
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 text-red-700">
                <ShieldAlert className="w-4 h-4" />
                Hash Chain Mismatch Detected
              </span>
            )}
          </div>
        </div>

        {auditEntries.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No audit events recorded yet. Analyze a phone number or run a batch stream to generate SHA-256 chained audit records.
          </div>
        ) : (
          <div className="overflow-x-auto max-h-[380px]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 sticky top-0">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Seq</th>
                  <th className="py-2.5 px-4 font-medium">UTC Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Action</th>
                  <th className="py-2.5 px-4 font-medium">Masked Target</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Transit Crypto</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  <th className="py-2.5 px-4 font-medium">Entry SHA-256</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {auditEntries.map((entry) => (
                  <tr key={entry.seq} className="hover:bg-slate-50">
                    <td className="py-2.5 px-4 font-mono text-slate-500 tabular-nums">#{entry.seq}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 tabular-nums">
                      {entry.timestampUtc.replace('T', ' ').slice(0, 19)}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-900">{entry.action}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-700">{entry.maskedTarget}</td>
                    <td className="py-2.5 px-4">
                      <span
                        className={
                          entry.status === 'error' || entry.status === 'invalid'
                            ? 'text-red-700 font-medium'
                            : 'text-emerald-700 font-medium'
                        }
                      >
                        {entry.status}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600">{entry.encryptionMode}</td>
                    <td className="py-2.5 px-4 font-mono text-right text-slate-600 tabular-nums">
                      {entry.latencyMs.toFixed(2)} ms
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-500">
                      {entry.entryHash.slice(0, 16)}...
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
