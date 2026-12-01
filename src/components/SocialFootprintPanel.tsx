import { useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Download,
  ExternalLink,
  MinusCircle,
  Search,
  ShieldAlert,
  UserSearch,
} from 'lucide-react';
import { cryptoClient } from '../lib/e2eCrypto';
import type { SocialFootprintResponse, SocialPlatformResult } from '../types/forensics';

export function SocialFootprintPanel() {
  const [email, setEmail] = useState<string>('');
  const [username, setUsername] = useState<string>('octocat');
  const [phone, setPhone] = useState<string>('+919876543210');

  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<SocialFootprintResponse | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'found' | 'not_found' | 'manual_pivot'>('all');

  const runScan = async (e?: FormEvent) => {
    if (e) e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const response = await cryptoClient.postEncrypted<SocialFootprintResponse>('/api/social-footprint', {
        email: email.trim() || undefined,
        username: username.trim() || undefined,
        phone: phone.trim() || undefined,
      });
      setData(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete social footprint scan.');
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadJson = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `social_footprint_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredResults: SocialPlatformResult[] = (data?.results || []).filter((item) => {
    if (statusFilter === 'all') return true;
    return item.status === statusFilter;
  });

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Social Media &amp; Account Login Presence Finder
            </h2>
            <p className="text-xs text-slate-500 mt-1">
              Check public platform presence across Email, Username, and Phone Number via non-intrusive OSINT APIs and DNS/MX checks.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              setEmail('torvalds@linux-foundation.org');
              setUsername('torvalds');
              setPhone('+14155552671');
            }}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors whitespace-nowrap"
          >
            Load Sample Identity
          </button>
        </div>

        <form onSubmit={runScan} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          <div className="md:col-span-4">
            <label htmlFor="sf-email" className="block text-xs font-medium text-slate-700 mb-1.5">
              Email Address (Optional)
            </label>
            <input
              id="sf-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@example.com"
              className="w-full font-mono text-sm px-3.5 py-2.5 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="md:col-span-3">
            <label htmlFor="sf-username" className="block text-xs font-medium text-slate-700 mb-1.5">
              Username / Handle (Optional)
            </label>
            <input
              id="sf-username"
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="octocat"
              className="w-full font-mono text-sm px-3.5 py-2.5 bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="md:col-span-3">
            <label htmlFor="sf-phone" className="block text-xs font-medium text-slate-700 mb-1.5">
              Phone Number E.164 (Optional)
            </label>
            <input
              id="sf-phone"
              type="text"
              value={phone}
              onChange={(e) => setPhone(e.target.value)}
              placeholder="+919876543210"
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
              {loading ? 'Scanning...' : 'Check Apps'}
            </button>
          </div>
        </form>

        {error && (
          <div className="mt-4 p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-800">
            {error}
          </div>
        )}
      </section>

      {!data && !loading && (
        <section className="bg-white border border-slate-200 rounded-lg p-10 text-center space-y-3">
          <UserSearch className="w-8 h-8 text-slate-400 mx-auto" />
          <h3 className="text-sm font-semibold text-slate-900">Ready to Enumerate Social &amp; Platform Presence</h3>
          <p className="text-xs text-slate-500 max-w-lg mx-auto">
            Enter any combination of Email, Username, or Phone Number above and click Check Apps to discover how many platforms have a registered public profile or compatible login ecosystem.
          </p>
          <button
            type="button"
            onClick={() => runScan()}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 rounded-md"
          >
            Run Initial Scan
          </button>
        </section>
      )}

      {data && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-8 text-xs">
              <div>
                <span className="text-slate-500">Platforms Checked</span>
                <p className="font-mono font-semibold text-base text-slate-900 tabular-nums">
                  {data.summary.totalPlatformsChecked}
                </p>
              </div>
              <div>
                <span className="text-slate-500">Accounts / Profiles Found</span>
                <p className="font-mono font-semibold text-base text-emerald-700 tabular-nums">
                  {data.summary.foundCount}
                </p>
              </div>
              <div>
                <span className="text-slate-500">Not Registered</span>
                <p className="font-mono font-semibold text-base text-slate-700 tabular-nums">
                  {data.summary.notFoundCount}
                </p>
              </div>
              <div>
                <span className="text-slate-500">Protected / Manual Pivot</span>
                <p className="font-mono font-semibold text-base text-amber-700 tabular-nums">
                  {data.summary.manualPivotCount}
                </p>
              </div>
              <div>
                <span className="text-slate-500">Scan Time</span>
                <p className="font-mono font-semibold text-base text-slate-900 tabular-nums">
                  {data.totalDurationMs} ms
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              Export JSON
            </button>
          </div>

          {(data.summary.emailDomainInfo || data.summary.phoneEligibility) && (
            <div className="px-6 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center gap-6 text-xs text-slate-600">
              {data.summary.emailDomainInfo && (
                <div>
                  <span className="font-medium text-slate-800">Email MX:</span>{' '}
                  <span className="font-mono">{data.summary.emailDomainInfo.domain}</span>{' '}
                  <span aria-hidden="true">·</span>{' '}
                  <span>
                    {data.summary.emailDomainInfo.hasMxRecords
                      ? data.summary.emailDomainInfo.providerHint
                      : 'No MX records'}
                  </span>
                </div>
              )}
              {data.summary.phoneEligibility && (
                <div>
                  <span className="font-medium text-slate-800">Phone App Eligibility:</span>{' '}
                  <span className="font-mono">{data.summary.phoneEligibility.e164 || 'Invalid'}</span>{' '}
                  <span aria-hidden="true">·</span>{' '}
                  <span>
                    {data.summary.phoneEligibility.messagingCapable
                      ? `Mobile/VoIP Capable (${data.summary.phoneEligibility.lineType})`
                      : `Ineligible (${data.summary.phoneEligibility.lineType || 'Invalid'})`}
                  </span>
                </div>
              )}
            </div>
          )}

          <div className="px-6 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Showing {filteredResults.length} of {data.results.length} platform checks
            </span>
            <div className="flex items-center gap-1 p-0.5 bg-slate-100 rounded-md">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'found', label: 'Found' },
                  { id: 'not_found', label: 'Not Found' },
                  { id: 'manual_pivot', label: 'Manual Pivot' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                    statusFilter === tab.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 text-slate-600 border-b border-slate-200">
                <tr>
                  <th className="py-2.5 px-5 font-medium">Platform</th>
                  <th className="py-2.5 px-4 font-medium">Identifier</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Verification Method</th>
                  <th className="py-2.5 px-4 font-medium">Details</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  <th className="py-2.5 px-5 font-medium text-right">Link</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredResults.map((row, idx) => (
                  <tr key={`${row.platform}-${row.inputType}-${idx}`} className="hover:bg-slate-50">
                    <td className="py-3 px-5 font-medium text-slate-900">
                      {row.platform}
                      <span className="block text-[11px] font-normal text-slate-500">{row.category}</span>
                    </td>
                    <td className="py-3 px-4 font-mono text-slate-700 capitalize">{row.inputType}</td>
                    <td className="py-3 px-4">
                      {row.status === 'found' && (
                        <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Found
                        </span>
                      )}
                      {row.status === 'not_found' && (
                        <span className="inline-flex items-center gap-1.5 font-medium text-slate-500">
                          <MinusCircle className="w-3.5 h-3.5" />
                          Not Found
                        </span>
                      )}
                      {row.status === 'manual_pivot' && (
                        <span className="inline-flex items-center gap-1.5 font-medium text-amber-700">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Manual Pivot
                        </span>
                      )}
                      {row.status === 'error' && (
                        <span className="inline-flex items-center gap-1.5 font-medium text-red-700">
                          <ShieldAlert className="w-3.5 h-3.5" />
                          Unavailable
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-600">{row.confidence}</td>
                    <td className="py-3 px-4 text-slate-600 max-w-md">{row.details}</td>
                    <td className="py-3 px-4 font-mono text-right text-slate-500 tabular-nums">
                      {row.latencyMs > 0 ? `${row.latencyMs} ms` : '—'}
                    </td>
                    <td className="py-3 px-5 text-right">
                      {row.profileUrl ? (
                        <a
                          href={row.profileUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-blue-700 hover:text-blue-900 font-medium whitespace-nowrap"
                        >
                          Open
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
