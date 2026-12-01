import { useEffect, useState } from 'react';
import { Check, Copy, Download, Terminal } from 'lucide-react';
import type { ToolkitFile } from '../types/forensics';

const PLATFORM_GUIDES = {
  windows: {
    label: 'Windows (CMD / PowerShell)',
    commands: `# 1. Navigate into python_toolkit and create virtual environment
cd python_toolkit
python -m venv .venv
.venv\\Scripts\\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Single investigation + SHA-256 PDF report
python app.py --number +919876543210 --region IN --case-id CASE-2026-01 --export pdf

# 4. Batch CSV enrichment & CDR night-activity link analysis
python app.py --batch sample_numbers.csv --export json
python app.py --cdr sample_cdr.csv --export pdf

# 5. Launch NumTrace-DF Dark-Mode Flask Dashboard
python app.py --web --port 5000`,
  },
  linux: {
    label: 'Linux (Ubuntu / Debian / Kali)',
    commands: `# 1. Create and activate isolated Python 3 environment
cd python_toolkit
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Single lookup, CDR night-activity analysis & PDF report
python3 app.py --number +919876543210 --region IN --export pdf
python3 app.py --cdr sample_cdr.csv --export json

# 4. Run automated unit tests
pytest -v tests/test_analyzer.py

# 5. Start NumTrace-DF Web Dashboard
python3 app.py --web --host 127.0.0.1 --port 5000`,
  },
  termux: {
    label: 'Android (Termux)',
    commands: `# 1. Update Termux repositories and install Python 3
pkg update && pkg upgrade -y
pkg install python -y

# 2. Install core packages (pure-Python PDF 1.4 fallback works without ReportLab)
cd python_toolkit
pip install phonenumbers requests rich Flask pytest

# 3. Run CLI lookup & CDR night-activity detection
python app.py --number +919876543210 --region IN --export pdf
python app.py --cdr sample_cdr.csv

# 4. Launch Flask Web Dashboard in mobile browser
python app.py --web --host 127.0.0.1 --port 5000`,
  },
} as const;

export function PythonToolkitPanel() {
  const [files, setFiles] = useState<ToolkitFile[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('app.py');
  const [osTab, setOsTab] = useState<'windows' | 'linux' | 'termux'>('windows');
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    fetch('/api/toolkit/files')
      .then((r) => r.json())
      .then((data) => {
        if (Array.isArray(data.files)) {
          setFiles(data.files);
        }
      })
      .catch(() => {});
  }, []);

  const activeFile = files.find((f) => f.path === selectedPath) || files[0];

  const handleCopy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadFile = (file: ToolkitFile) => {
    const blob = new Blob([file.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = file.path.split('/').pop() || 'file.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Cross-Platform Installation &amp; Execution Guide</h2>
            <p className="text-xs text-slate-500 mt-1">
              Pure Python 3 CLI + Flask package verified for Windows, Linux, and Android Termux.
            </p>
          </div>
          <div className="flex items-center p-1 bg-slate-100 rounded-md">
            {(Object.keys(PLATFORM_GUIDES) as Array<keyof typeof PLATFORM_GUIDES>).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setOsTab(key)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  osTab === key ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {PLATFORM_GUIDES[key].label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative bg-slate-950 text-slate-100 rounded-md p-4 font-mono text-xs overflow-x-auto">
          <button
            type="button"
            onClick={() => handleCopy(PLATFORM_GUIDES[osTab].commands)}
            className="absolute top-3 right-3 inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded transition-colors"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
          <pre className="leading-relaxed pr-20">{PLATFORM_GUIDES[osTab].commands}</pre>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-slate-600" />
            <h2 className="text-base font-semibold text-slate-900">Deliverable Source Code, Tests &amp; CI/CD Pipeline</h2>
          </div>
          {activeFile && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy(activeFile.content)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50"
              >
                <Copy className="w-3.5 h-3.5" />
                Copy Source
              </button>
              <button
                type="button"
                onClick={() => handleDownloadFile(activeFile)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
              >
                <Download className="w-3.5 h-3.5" />
                Download {activeFile.path.split('/').pop()}
              </button>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-4">
          <div className="border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50 p-3 space-y-1">
            {files.map((file) => (
              <button
                key={file.path}
                type="button"
                onClick={() => setSelectedPath(file.path)}
                className={`w-full text-left px-3 py-2 rounded text-xs font-mono transition-colors truncate ${
                  selectedPath === file.path
                    ? 'bg-white text-blue-700 font-semibold border border-slate-200'
                    : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                {file.path}
              </button>
            ))}
          </div>

          <div className="lg:col-span-3 bg-slate-950 text-slate-100 p-4 overflow-auto max-h-[540px]">
            <pre className="font-mono text-xs leading-relaxed">
              {activeFile ? activeFile.content : 'Loading deliverable files...'}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
}
