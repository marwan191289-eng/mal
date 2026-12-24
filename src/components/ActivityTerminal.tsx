import { useState } from 'react';
import { Bell, CheckCheck, ChevronDown, ChevronUp, Terminal, Trash2 } from 'lucide-react';
import { UI_COPY } from '../data/translations';
import { ActivityLogEntry, Language, SecurityAlert } from '../types/cyberlab';

interface ActivityTerminalProps {
  lang: Language;
  logs: ActivityLogEntry[];
  alerts: SecurityAlert[];
  expanded: boolean;
  onToggleExpand: () => void;
  onClearLogs: () => void;
  onAcknowledgeAll: () => void;
}

export function ActivityTerminal({
  lang,
  logs,
  alerts,
  expanded,
  onToggleExpand,
  onClearLogs,
  onAcknowledgeAll,
}: ActivityTerminalProps) {
  const [panelTab, setPanelTab] = useState<'logs' | 'alerts'>('logs');
  const unreadCount = alerts.filter((a) => !a.acknowledged).length;

  return (
    <section
      className="rounded-xl border border-slate-800 bg-[#080d14] overflow-hidden"
      dir={lang === 'ar' ? 'rtl' : 'ltr'}
    >
      {/* Header bar */}
      <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              setPanelTab('logs');
              if (!expanded) onToggleExpand();
            }}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
              panelTab === 'logs'
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>{UI_COPY.global.activityTerminal[lang]}</span>
            <span className="font-mono tabular-nums text-[11px]" dir="ltr">({logs.length})</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setPanelTab('alerts');
              if (!expanded) onToggleExpand();
            }}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
              panelTab === 'alerts'
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            <Bell className="w-3.5 h-3.5" />
            <span>{UI_COPY.global.securityAlerts[lang]}</span>
            <span className="font-mono tabular-nums text-[11px]" dir="ltr">
              ({unreadCount} / {alerts.length})
            </span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          {panelTab === 'logs' ? (
            <button
              type="button"
              onClick={onClearLogs}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded text-xs text-slate-400 hover:text-rose-300 transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{UI_COPY.global.clearLogs[lang]}</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onAcknowledgeAll}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded text-xs text-slate-400 hover:text-emerald-300 transition-colors cursor-pointer"
            >
              <CheckCheck className="w-3.5 h-3.5" />
              <span>{UI_COPY.global.acknowledgeAll[lang]}</span>
            </button>
          )}

          <button
            type="button"
            onClick={onToggleExpand}
            aria-label="Toggle SOC terminal panel"
            className="p-1.5 rounded-lg border border-slate-800 text-slate-300 hover:text-white cursor-pointer"
          >
            {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronUp className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="max-h-64 overflow-y-auto bg-[#05080d] divide-y divide-slate-800/60">
          {panelTab === 'logs' ? (
            logs.length === 0 ? (
              <p className="p-4 text-xs text-slate-500 font-mono">
                {lang === 'ar' ? 'السجل فارغ حالياً.' : 'Activity log cleared.'}
              </p>
            ) : (
              logs.map((entry) => (
                <div
                  key={entry.id}
                  className="px-4 py-2.5 text-xs font-mono flex flex-wrap items-center justify-between gap-2"
                  dir="ltr"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="text-slate-500 tabular-nums shrink-0">{entry.timestamp}</span>
                    <span className="text-cyan-400 uppercase shrink-0">[{entry.lab}]</span>
                    <span className="text-slate-200 font-semibold shrink-0">{entry.action}</span>
                    <span className="text-slate-400 truncate">{entry.detail}</span>
                  </div>
                  <span
                    className={`uppercase text-[10px] font-semibold shrink-0 ${
                      entry.severity === 'critical' || entry.severity === 'high'
                        ? 'text-rose-400'
                        : entry.severity === 'medium'
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                    }`}
                  >
                    {entry.severity}
                  </span>
                </div>
              ))
            )
          ) : alerts.length === 0 ? (
            <p className="p-4 text-xs text-slate-400">{UI_COPY.global.noAlerts[lang]}</p>
          ) : (
            alerts.map((alert) => (
              <div key={alert.id} className="px-4 py-3 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`font-semibold ${
                      alert.severity === 'critical' || alert.severity === 'high'
                        ? 'text-rose-300'
                        : 'text-amber-300'
                    }`}
                  >
                    [{alert.severity.toUpperCase()}] {alert.title}
                  </span>
                  <span className="font-mono tabular-nums text-[11px] text-slate-500" dir="ltr">
                    {alert.timestamp} · {alert.acknowledged ? 'ACK' : 'NEW'}
                  </span>
                </div>
                <p className="text-slate-400 font-mono text-[11px]" dir="ltr">
                  {alert.description}
                </p>
              </div>
            ))
          )}
        </div>
      )}
    </section>
  );
}
