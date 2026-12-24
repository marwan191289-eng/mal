import { useState } from 'react';
import { Check, Code2, Copy, Download } from 'lucide-react';
import { LabId, Language } from '../types/cyberlab';
import { PYTHON_COMPANION_TOOLS } from '../data/pythonScripts';

interface PythonToolPanelProps {
  labId: LabId;
  lang: Language;
  onLog: (action: string, detail: string) => void;
}

export function PythonToolPanel({ labId, lang, onLog }: PythonToolPanelProps) {
  const tool = PYTHON_COMPANION_TOOLS[labId];
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(tool.code);
      setCopied(true);
      onLog('Python Script Copied', tool.filename);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      onLog('Clipboard Notice', `Unable to copy ${tool.filename}`);
    }
  };

  const handleDownload = () => {
    const blob = new Blob([tool.code], { type: 'text/x-python' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = tool.filename;
    a.click();
    URL.revokeObjectURL(url);
    onLog('Python Script Downloaded', tool.filename);
  };

  return (
    <section className="rounded-xl border border-slate-800/90 bg-[#0b111a] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 border-b border-slate-800/80">
        <div className="flex items-center gap-3 min-w-0">
          <Code2 className="w-5 h-5 text-cyan-400 shrink-0" />
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-slate-100 truncate">
              {lang === 'ar' ? tool.titleAr : tool.titleEn}
            </h3>
            <p className="text-xs text-slate-400 font-mono truncate" dir="ltr">
              {tool.filename} · Python 3.10+ stdlib only
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-slate-700/80 bg-slate-900/70 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? (lang === 'ar' ? 'تم النسخ' : 'Copied') : lang === 'ar' ? 'نسخ الكود' : 'Copy Code'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{lang === 'ar' ? 'تحميل .py' : 'Download .py'}</span>
          </button>
        </div>
      </div>
      <pre
        dir="ltr"
        className="p-5 text-xs leading-relaxed text-slate-300 font-mono overflow-x-auto max-h-96 bg-[#070b11]"
      >
        <code>{tool.code}</code>
      </pre>
    </section>
  );
}
