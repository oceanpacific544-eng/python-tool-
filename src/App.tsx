import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  CheckCircle2,
  Database,
  Download,
  FileCode2,
  KeyRound,
  Menu,
  Scale,
  Search,
  ShieldCheck,
  UserSearch,
  X,
  XCircle,
} from 'lucide-react';
import { BatchStreamPanel } from './components/BatchStreamPanel';
import { HealthAndAuditPanel } from './components/HealthAndAuditPanel';
import { LeafletGeoMap } from './components/LeafletGeoMap';
import { LegalCompliancePanel } from './components/LegalCompliancePanel';
import { PythonToolkitPanel } from './components/PythonToolkitPanel';
import { SocialFootprintPanel } from './components/SocialFootprintPanel';
import { cryptoClient } from './lib/e2eCrypto';
import type { ForensicResult } from './types/forensics';

type NavSection = 'lookup' | 'social' | 'batch' | 'health' | 'python' | 'legal';

const PRESET_NUMBERS = [
  { label: 'India Mobile (+91)', value: '+919876543210', region: 'IN' },
  { label: 'US San Francisco (+1)', value: '+14155552671', region: 'US' },
  { label: 'UK London (+44)', value: '+442079460958', region: 'GB' },
  { label: 'US Toll-Free (+1 800)', value: '+18005550199', region: 'US' },
];

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof Search }> = [
  { id: 'lookup', label: 'Single Target Lookup', icon: Search },
  { id: 'social', label: 'Social Footprint', icon: UserSearch },
  { id: 'batch', label: 'Batch Stream (CSV/JSON)', icon: Database },
  { id: 'health', label: 'System Health & Audit', icon: Activity },
  { id: 'python', label: 'Python CLI & CI/CD', icon: FileCode2 },
  { id: 'legal', label: 'Legal & Compliance', icon: Scale },
];

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('lookup');
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);

  const [phoneInput, setPhoneInput] = useState<string>('+919876543210');
  const [regionHint, setRegionHint] = useState<string>('IN');
  const [caseId, setCaseId] = useState<string>('CASE-DF-2026-01');
  const [enableOsint, setEnableOsint] = useState<boolean>(false);
  const [osintProvider, setOsintProvider] = useState<'auto' | 'numverify' | 'abstract'>('auto');
  const [osintApiKey, setOsintApiKey] = useState<string>('');

  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [currentResult, setCurrentResult] = useState<ForensicResult | null>(null);
  const [history, setHistory] = useState<ForensicResult[]>([]);
  const [exportMenuOpen, setExportMenuOpen] = useState<boolean>(false);
  const [e2eReady, setE2eReady] = useState<boolean>(false);

  const runAnalysis = async (num: string, region: string) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const result = await cryptoClient.postEncrypted<ForensicResult>('/api/analyze', {
        number: num,
        region,
        enableOsint,
        osintProvider,
        osintApiKey: osintApiKey.trim() || undefined,
      });
      setE2eReady(Boolean(cryptoClient.getSessionId()));
      setCurrentResult(result);
      if (result.error) {
        setErrorMsg(result.error);
      }
      setHistory((prev) => {
        const filtered = prev.filter((item) => item.inputNumber !== result.inputNumber);
        return [result, ...filtered].slice(0, 15);
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to complete forensic lookup.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runAnalysis('+919876543210', 'IN');
  }, []);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    runAnalysis(phoneInput, regionHint);
  };

  const handleExport = async (records: ForensicResult[], format: 'json' | 'csv' | 'txt') => {
    if (!records.length) return;
    setExportMenuOpen(false);
    const resp = await fetch('/api/export', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        records,
        format,
        caseId,
      }),
    });
    if (!resp.ok) return;
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `${caseId || 'forensic_report'}.${format}`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  const activeNavLabel = NAV_ITEMS.find((item) => item.id === activeSection)?.label || 'Workspace';

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-white border-r border-slate-200">
        <div className="h-16 px-6 flex items-center border-b border-slate-200">
          <span className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap">
            TraceGrid
          </span>
        </div>

        <nav className="flex-1 p-4 space-y-1" aria-label="Workspace Navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveSection(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors text-left whitespace-nowrap ${
                  isActive
                    ? 'bg-slate-100 text-blue-700'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <div className="flex items-center gap-1.5 font-medium text-slate-700">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-700 shrink-0" />
            <span>{e2eReady ? 'E2E AES-256-GCM Active' : 'Initializing ECDH Channel'}</span>
          </div>
          <p className="text-slate-500">Academic OSINT &amp; Forensics Edition</p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-900/40" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-white border-r border-slate-200 flex flex-col z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200">
              <span className="text-lg font-bold tracking-tight text-slate-900">TraceGrid</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                className="p-2 text-slate-600 hover:text-slate-900"
                aria-label="Close navigation"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="p-4 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveSection(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md text-left ${
                      activeSection === item.id
                        ? 'bg-slate-100 text-blue-700'
                        : 'text-slate-600 hover:bg-slate-50'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary export action on right */}
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">Forensics Workbench</span>
              <span className="text-slate-300 hidden sm:inline">/</span>
              <h1 className="font-semibold text-slate-900 truncate">{activeNavLabel}</h1>
            </div>
          </div>

          <div className="relative shrink-0">
            <button
              type="button"
              onClick={() => setExportMenuOpen((prev) => !prev)}
              disabled={history.length === 0}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Download className="w-3.5 h-3.5" />
              Export Forensic Report
            </button>

            {exportMenuOpen && history.length > 0 && (
              <div className="absolute right-0 mt-2 w-56 bg-white border border-slate-200 rounded-md shadow-lg py-1 z-30">
                <button
                  type="button"
                  onClick={() => handleExport(currentResult ? [currentResult] : history, 'json')}
                  className="w-full text-left px-4 py-2 text-xs text-slate-700 hover:bg-slate-50"
                >
                  Current Target (.JSON + SHA-256)
                </button>
                <button
                  type="button"
                  onClick={() => handleExport(currentResult ? [currentResult] : history, 'txt')}
                  className="w-full text-left px-4 py-2 text-xs text-slate-700 hover:bg-slate-50"
                >
                  Current Target (.TXT Evidence Log)
                </button>
                <button
                  type="button"
                  onClick={() => handleExport(history, 'csv')}
                  className="w-full text-left px-4 py-2 text-xs text-slate-700 hover:bg-slate-50 border-t border-slate-100"
                >
                  Session History ({history.length} records .CSV)
                </button>
              </div>
            )}
          </div>
        </header>

        <main className="flex-1 p-6 max-w-[1360px] w-full mx-auto">
          {activeSection === 'lookup' && (
            <div className="space-y-6">
              {/* Target Input Bar */}
              <section className="bg-white border border-slate-200 rounded-lg p-6">
                <form onSubmit={handleSubmit} className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
                    <div className="md:col-span-5">
                      <label htmlFor="target-phone" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Target Phone Number (E.164 or Regional)
                      </label>
                      <input
                        id="target-phone"
                        type="text"
                        value={phoneInput}
                        onChange={(e) => setPhoneInput(e.target.value)}
                        placeholder="+919876543210"
                        className="w-full font-mono text-sm px-3.5 py-2.5 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                        required
                      />
                    </div>

                    <div className="md:col-span-2">
                      <label htmlFor="region-hint" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Default ISO Region
                      </label>
                      <input
                        id="region-hint"
                        type="text"
                        maxLength={2}
                        value={regionHint}
                        onChange={(e) => setRegionHint(e.target.value.toUpperCase())}
                        className="w-full font-mono text-sm px-3.5 py-2.5 bg-white border border-slate-300 rounded-md uppercase focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>

                    <div className="md:col-span-3">
                      <label htmlFor="case-id" className="block text-xs font-medium text-slate-700 mb-1.5">
                        Case Reference ID
                      </label>
                      <input
                        id="case-id"
                        type="text"
                        value={caseId}
                        onChange={(e) => setCaseId(e.target.value)}
                        className="w-full font-mono text-sm px-3.5 py-2.5 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                      />
                    </div>

                    <div className="md:col-span-2">
                      <button
                        type="submit"
                        disabled={loading}
                        className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
                      >
                        <Search className="w-4 h-4" />
                        {loading ? 'Analyzing...' : 'Analyze'}
                      </button>
                    </div>
                  </div>

                  {/* Quick Test Presets & Optional OSINT Caller-ID Hook */}
                  <div className="pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs text-slate-500">Sample targets:</span>
                      {PRESET_NUMBERS.map((preset) => (
                        <button
                          key={preset.value}
                          type="button"
                          onClick={() => {
                            setPhoneInput(preset.value);
                            setRegionHint(preset.region);
                            runAnalysis(preset.value, preset.region);
                          }}
                          className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors whitespace-nowrap"
                        >
                          {preset.label}
                        </button>
                      ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={enableOsint}
                          onChange={(e) => setEnableOsint(e.target.checked)}
                          className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                        />
                        Enable OSINT Caller-ID Hook
                      </label>

                      {enableOsint && (
                        <div className="flex items-center gap-2">
                          <select
                            value={osintProvider}
                            onChange={(e) => setOsintProvider(e.target.value as 'auto' | 'numverify' | 'abstract')}
                            className="text-xs px-2.5 py-1.5 border border-slate-300 rounded bg-white text-slate-700"
                          >
                            <option value="auto">Auto (Env Key)</option>
                            <option value="numverify">Numverify API</option>
                            <option value="abstract">AbstractAPI</option>
                          </select>
                          <div className="relative">
                            <KeyRound className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                            <input
                              type="password"
                              value={osintApiKey}
                              onChange={(e) => setOsintApiKey(e.target.value)}
                              placeholder="Optional session API key"
                              className="pl-8 pr-2.5 py-1.5 text-xs border border-slate-300 rounded bg-white w-44 focus:outline-none focus:ring-2 focus:ring-blue-600"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                </form>

                {errorMsg && (
                  <div className="mt-4 p-3 bg-red-50 border border-red-200 rounded-md flex items-center gap-2 text-xs text-red-800">
                    <XCircle className="w-4 h-4 shrink-0" />
                    <span>{errorMsg}</span>
                  </div>
                )}
              </section>

              {/* Results & Map Grid */}
              {currentResult && (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
                  {/* Left: Metadata & Formats */}
                  <section className="lg:col-span-6 bg-white border border-slate-200 rounded-lg overflow-hidden">
                    <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
                      <div>
                        <h2 className="text-sm font-semibold text-slate-900">Extracted Telecom &amp; Format Metadata</h2>
                        <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                          {currentResult.analyzedAtUtc.replace('T', ' ').slice(0, 19)} UTC · {currentResult.latencyMs} ms
                        </p>
                      </div>
                      <div className="flex items-center gap-1.5 text-xs font-semibold">
                        {currentResult.isValidNumber ? (
                          <span className="inline-flex items-center gap-1 text-emerald-700">
                            <CheckCircle2 className="w-4 h-4" />
                            Valid Number
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-red-700">
                            <XCircle className="w-4 h-4" />
                            Invalid / Unassigned
                          </span>
                        )}
                      </div>
                    </div>

                    <dl className="divide-y divide-slate-200 text-xs">
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">E.164 Canonical</dt>
                        <dd className="col-span-2 font-mono font-semibold text-slate-900">{currentResult.e164 || 'N/A'}</dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">International Format</dt>
                        <dd className="col-span-2 font-mono text-slate-900">{currentResult.internationalFormat || 'N/A'}</dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">National / RFC 3966</dt>
                        <dd className="col-span-2 font-mono text-slate-700">
                          {currentResult.nationalFormat || 'N/A'}
                          {currentResult.rfc3966 ? ` · ${currentResult.rfc3966}` : ''}
                        </dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">Country &amp; Dial Code</dt>
                        <dd className="col-span-2 text-slate-900">
                          {currentResult.countryName || 'Unknown'} ({currentResult.isoRegion || '—'}){' '}
                          <span className="font-mono text-slate-600">{currentResult.countryCallingCode || ''}</span>
                        </dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">Carrier / Operator Block</dt>
                        <dd className="col-span-2 font-medium text-slate-900">{currentResult.carrierName}</dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">Line Type</dt>
                        <dd className="col-span-2 text-slate-900">{currentResult.lineType}</dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">Telecom Circle / Region</dt>
                        <dd className="col-span-2 text-slate-900">{currentResult.locationDescription}</dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">Timezones</dt>
                        <dd className="col-span-2 font-mono text-slate-700">
                          {currentResult.timezones.join(', ') || 'N/A'}
                        </dd>
                      </div>
                      <div className="px-5 py-3 grid grid-cols-3 gap-4">
                        <dt className="text-slate-500 font-medium">OSINT Enrichment</dt>
                        <dd className="col-span-2 text-slate-600">
                          <span className="font-mono text-slate-900">{currentResult.osintMetadata.source}</span>
                          {currentResult.osintMetadata.fallbackReason && (
                            <span className="block text-amber-700 mt-0.5">{currentResult.osintMetadata.fallbackReason}</span>
                          )}
                          {currentResult.osintMetadata.note && (
                            <span className="block text-slate-500 mt-0.5">{currentResult.osintMetadata.note}</span>
                          )}
                        </dd>
                      </div>
                    </dl>

                    <div className="px-5 py-3 bg-slate-50 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs text-slate-500">Chain-of-Custody Export (SHA-256)</span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleExport([currentResult], 'json')}
                          className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded hover:bg-slate-50"
                        >
                          .JSON
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExport([currentResult], 'txt')}
                          className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded hover:bg-slate-50"
                        >
                          .TXT
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExport([currentResult], 'csv')}
                          className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded hover:bg-slate-50"
                        >
                          .CSV
                        </button>
                      </div>
                    </div>
                  </section>

                  {/* Right: Leaflet Map */}
                  <div className="lg:col-span-6">
                    <LeafletGeoMap
                      latitude={currentResult.latitude}
                      longitude={currentResult.longitude}
                      precisionRadiusKm={currentResult.precisionRadiusKm}
                      locationLabel={currentResult.locationDescription}
                      osmUrl={currentResult.osmUrl}
                      googleMapsUrl={currentResult.googleMapsUrl}
                    />
                  </div>
                </div>
              )}

              {/* Session Investigation Queue */}
              {history.length > 0 && (
                <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-slate-900">Recent Target Queue</h2>
                    <span className="text-xs text-slate-500 tabular-nums">{history.length} targets in session</span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                        <tr>
                          <th className="py-2.5 px-5 font-medium">E.164 / Input</th>
                          <th className="py-2.5 px-4 font-medium">Status</th>
                          <th className="py-2.5 px-4 font-medium">Country</th>
                          <th className="py-2.5 px-4 font-medium">Line Type</th>
                          <th className="py-2.5 px-4 font-medium">Region</th>
                          <th className="py-2.5 px-5 font-medium text-right">Action</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {history.map((item) => (
                          <tr key={item.inputNumber + item.analyzedAtUtc} className="hover:bg-slate-50">
                            <td className="py-2.5 px-5 font-mono text-slate-900">{item.e164 || item.inputNumber}</td>
                            <td className="py-2.5 px-4">
                              <span className={item.isValidNumber ? 'text-emerald-700 font-medium' : 'text-red-700 font-medium'}>
                                {item.isValidNumber ? 'Valid' : 'Invalid'}
                              </span>
                            </td>
                            <td className="py-2.5 px-4 text-slate-700">
                              {item.countryName ? `${item.countryName} (${item.isoRegion})` : 'Unknown'}
                            </td>
                            <td className="py-2.5 px-4 text-slate-700">{item.lineType}</td>
                            <td className="py-2.5 px-4 text-slate-600">{item.locationDescription}</td>
                            <td className="py-2.5 px-5 text-right">
                              <button
                                type="button"
                                onClick={() => setCurrentResult(item)}
                                className="text-xs font-medium text-blue-700 hover:text-blue-900"
                              >
                                Inspect
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </div>
          )}

          {activeSection === 'social' && <SocialFootprintPanel />}

          {activeSection === 'batch' && (
            <BatchStreamPanel
              onBatchComplete={(records) => setHistory((prev) => [...records.slice(0, 10), ...prev].slice(0, 15))}
              onExportFormat={handleExport}
            />
          )}

          {activeSection === 'health' && <HealthAndAuditPanel />}

          {activeSection === 'python' && <PythonToolkitPanel />}

          {activeSection === 'legal' && <LegalCompliancePanel />}
        </main>
      </div>
    </div>
  );
}
