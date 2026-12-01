import { useState, type ChangeEvent } from 'react';
import { Download, FileSpreadsheet, Play, Search, Upload } from 'lucide-react';
import { cryptoClient } from '../lib/e2eCrypto';
import type { BatchResponse, ForensicResult } from '../types/forensics';

interface BatchStreamPanelProps {
  onBatchComplete: (records: ForensicResult[]) => void;
  onExportFormat: (records: ForensicResult[], format: 'json' | 'csv' | 'txt') => void;
}

const SAMPLE_CSV = `number,notes
+919876543210,Punjab Mobile Investigation
+14155552671,San Francisco Wireline
+442079460958,London Financial Desk
+18005550199,Toll-Free Support Line
+6561234567,Singapore Regional Node
+49301234567,Berlin Office Line
+971501234567,Dubai Mobile Target
invalid-entry-001,Malformed Test String`;

const SAMPLE_JSON = JSON.stringify(
  [
    { number: '+919820112233', label: 'Mumbai Circle' },
    { number: '+12125550144', label: 'Manhattan Line' },
    { number: '+61291234567', label: 'Sydney Allocation' },
    { number: '+81312345678', label: 'Tokyo Fixed' },
    { number: '+33142685500', label: 'Paris Numbering' },
  ],
  null,
  2
);

export function BatchStreamPanel({ onBatchComplete, onExportFormat }: BatchStreamPanelProps) {
  const [format, setFormat] = useState<'csv' | 'json'>('csv');
  const [rawText, setRawText] = useState<string>(SAMPLE_CSV);
  const [defaultRegion, setDefaultRegion] = useState<string>('US');
  const [searchFilter, setSearchFilter] = useState<string>('');
  const [validityFilter, setValidityFilter] = useState<'all' | 'valid' | 'invalid'>('all');
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [batchData, setBatchData] = useState<BatchResponse | null>(null);

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setFormat(file.name.toLowerCase().endsWith('.json') ? 'json' : 'csv');
    setRawText(text);
  };

  const handleLoadStressStream = () => {
    const base = [
      '+919876543210',
      '+919820112233',
      '+14155552671',
      '+12125550144',
      '+442079460958',
      '+6561234567',
      '+49301234567',
      '+971501234567',
      '+18005550199',
      '999-bad-syntax',
    ];
    const lines = ['number'];
    for (let i = 0; i < 250; i++) {
      lines.push(base[i % base.length]);
    }
    setFormat('csv');
    setRawText(lines.join('\n'));
  };

  const handleProcessStream = async () => {
    setLoading(true);
    setError(null);
    try {
      const response = await cryptoClient.postEncrypted<BatchResponse>('/api/batch', {
        rawText,
        format,
        region: defaultRegion,
      });
      setBatchData(response);
      onBatchComplete(response.results);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Batch stream processing failed.');
    } finally {
      setLoading(false);
    }
  };

  const filteredResults = (batchData?.results || []).filter((item) => {
    if (validityFilter === 'valid' && !item.isValidNumber) return false;
    if (validityFilter === 'invalid' && item.isValidNumber) return false;
    if (!searchFilter.trim()) return true;
    const q = searchFilter.toLowerCase();
    return (
      item.inputNumber.toLowerCase().includes(q) ||
      (item.countryName || '').toLowerCase().includes(q) ||
      item.carrierName.toLowerCase().includes(q) ||
      item.locationDescription.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-5">
          <div>
            <h2 className="text-base font-semibold text-slate-900">High-Volume CSV &amp; JSON Batch Stream</h2>
            <p className="text-xs text-slate-500 mt-1">
              Chunked concurrent ingestion encrypted in transit via ECDH P-256 + AES-256-GCM.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <div className="flex items-center p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => {
                  setFormat('csv');
                  setRawText(SAMPLE_CSV);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  format === 'csv' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                CSV Stream
              </button>
              <button
                type="button"
                onClick={() => {
                  setFormat('json');
                  setRawText(SAMPLE_JSON);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  format === 'json' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                JSON Array
              </button>
            </div>
            <button
              type="button"
              onClick={handleLoadStressStream}
              className="px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap"
            >
              Load 250-Record Stream
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-4 gap-4 mb-4">
          <div className="lg:col-span-3">
            <label htmlFor="batch-stream-input" className="block text-xs font-medium text-slate-700 mb-1.5">
              Input Payload ({format.toUpperCase()})
            </label>
            <textarea
              id="batch-stream-input"
              rows={7}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              className="w-full font-mono text-xs bg-slate-50 border border-slate-300 rounded-md p-3 text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              placeholder={format === 'csv' ? 'number\n+919876543210' : '["+919876543210"]'}
            />
          </div>

          <div className="flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div>
                <label htmlFor="batch-region" className="block text-xs font-medium text-slate-700 mb-1.5">
                  Fallback ISO Region
                </label>
                <input
                  id="batch-region"
                  type="text"
                  maxLength={2}
                  value={defaultRegion}
                  onChange={(e) => setDefaultRegion(e.target.value.toUpperCase())}
                  className="w-full font-mono text-xs px-3 py-2 border border-slate-300 rounded-md bg-white uppercase focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <label className="flex items-center justify-center gap-2 px-3 py-2.5 border border-dashed border-slate-300 rounded-md text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer">
                <Upload className="w-3.5 h-3.5" />
                Upload .CSV or .JSON
                <input type="file" accept=".csv,.json,.txt" onChange={handleFileUpload} className="sr-only" />
              </label>
            </div>

            <button
              type="button"
              onClick={handleProcessStream}
              disabled={loading}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" />
              {loading ? 'Processing Stream...' : 'Run Batch Analysis'}
            </button>
          </div>
        </div>

        {error && (
          <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-800">
            {error}
          </div>
        )}
      </section>

      {batchData && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-6 text-xs">
              <div>
                <span className="text-slate-500">Processed</span>
                <p className="font-mono font-semibold text-sm text-slate-900 tabular-nums">{batchData.totalProcessed}</p>
              </div>
              <div>
                <span className="text-slate-500">Valid Numbers</span>
                <p className="font-mono font-semibold text-sm text-emerald-700 tabular-nums">{batchData.validCount}</p>
              </div>
              <div>
                <span className="text-slate-500">Invalid / Errors</span>
                <p className="font-mono font-semibold text-sm text-red-700 tabular-nums">{batchData.invalidCount}</p>
              </div>
              <div>
                <span className="text-slate-500">Stream Latency</span>
                <p className="font-mono font-semibold text-sm text-slate-900 tabular-nums">{batchData.durationMs} ms</p>
              </div>
              <div>
                <span className="text-slate-500">Throughput</span>
                <p className="font-mono font-semibold text-sm text-blue-700 tabular-nums">{batchData.throughputPerSec} num/s</p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onExportFormat(batchData.results, 'json')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                JSON (SHA-256)
              </button>
              <button
                type="button"
                onClick={() => onExportFormat(batchData.results, 'csv')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
              >
                <FileSpreadsheet className="w-3.5 h-3.5" />
                CSV
              </button>
              <button
                type="button"
                onClick={() => onExportFormat(batchData.results, 'txt')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                TXT Report
              </button>
            </div>
          </div>

          <div className="px-6 py-3 bg-slate-50 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
            <div className="relative flex-1 min-w-[220px] max-w-sm">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Filter by number, country, carrier..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div className="flex items-center gap-1 p-0.5 bg-slate-200/70 rounded-md">
              {(['all', 'valid', 'invalid'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setValidityFilter(tab)}
                  className={`px-2.5 py-1 text-xs font-medium rounded capitalize transition-colors whitespace-nowrap ${
                    validityFilter === tab ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto max-h-[420px]">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="bg-slate-50 text-slate-600 border-b border-slate-200 sticky top-0">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Input Target</th>
                  <th className="py-2.5 px-4 font-medium">Validity</th>
                  <th className="py-2.5 px-4 font-medium">E.164</th>
                  <th className="py-2.5 px-4 font-medium">Country / ISO</th>
                  <th className="py-2.5 px-4 font-medium">Line Type</th>
                  <th className="py-2.5 px-4 font-medium">Carrier Block</th>
                  <th className="py-2.5 px-4 font-medium">Telecom Region</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredResults.slice(0, 200).map((row, idx) => (
                  <tr key={`${row.inputNumber}-${idx}`} className="hover:bg-slate-50">
                    <td className="py-2.5 px-4 font-mono text-slate-900">{row.inputNumber}</td>
                    <td className="py-2.5 px-4 font-medium">
                      <span className={row.isValidNumber ? 'text-emerald-700' : 'text-red-700'}>
                        {row.isValidNumber ? 'Valid' : 'Invalid'}
                      </span>
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-700">{row.e164 || '—'}</td>
                    <td className="py-2.5 px-4 text-slate-700">
                      {row.countryName ? `${row.countryName} (${row.isoRegion})` : 'Unknown'}
                    </td>
                    <td className="py-2.5 px-4 text-slate-700">{row.lineType}</td>
                    <td className="py-2.5 px-4 text-slate-700">{row.carrierName}</td>
                    <td className="py-2.5 px-4 text-slate-600">{row.locationDescription}</td>
                    <td className="py-2.5 px-4 font-mono text-right text-slate-500 tabular-nums">
                      {row.latencyMs.toFixed(2)} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {filteredResults.length > 200 && (
            <div className="px-6 py-2.5 bg-slate-50 border-t border-slate-200 text-xs text-slate-500">
              Showing first 200 of {filteredResults.length} filtered records. Export JSON/CSV/TXT to inspect the complete dataset.
            </div>
          )}
        </section>
      )}
    </div>
  );
}
