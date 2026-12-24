/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { ActivityTerminal } from './components/ActivityTerminal';
import { Sidebar } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { AndroidSecurityLab } from './components/labs/AndroidSecurityLab';
import { ImageSecurityLab } from './components/labs/ImageSecurityLab';
import { MalwareAnalysisLab } from './components/labs/MalwareAnalysisLab';
import { UrlSecurityLab } from './components/labs/UrlSecurityLab';
import { UI_COPY } from './data/translations';
import {
  ActivityLogEntry,
  CyberLabReport,
  ExerciseProgress,
  LabId,
  LabTelemetrySummary,
  Language,
  SecurityAlert,
  Severity,
} from './types/cyberlab';

const STORAGE_KEYS = {
  lang: 'cyberlabx_lang_v1',
  progress: 'cyberlabx_progress_v1',
  metrics: 'cyberlabx_metrics_v1',
};

const DEFAULT_PROGRESS: ExerciseProgress = {
  image: false,
  url: false,
  android: false,
  malware: false,
};

const DEFAULT_METRICS: LabTelemetrySummary = {
  imageInspectedCount: 0,
  stegoOperationsCount: 0,
  urlsAnalyzedCount: 0,
  phishingSimTested: false,
  manifestsAuditedCount: 0,
  androidEventsSimulated: 0,
  socEventsGenerated: 3,
  socAlertsTriggered: 2,
};

function readStorage<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return { ...fallback, ...JSON.parse(raw) };
  } catch {
    return fallback;
  }
}

export default function App() {
  const [activeLab, setActiveLab] = useState<LabId>('image');
  const [lang, setLang] = useState<Language>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEYS.lang);
      return saved === 'en' || saved === 'ar' ? saved : 'ar';
    } catch {
      return 'ar';
    }
  });
  const [progress, setProgress] = useState<ExerciseProgress>(() =>
    readStorage(STORAGE_KEYS.progress, DEFAULT_PROGRESS)
  );
  const [metrics, setMetrics] = useState<LabTelemetrySummary>(() =>
    readStorage(STORAGE_KEYS.metrics, DEFAULT_METRICS)
  );

  const [logs, setLogs] = useState<ActivityLogEntry[]>([
    {
      id: 'boot-1',
      timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
      lab: 'system',
      action: 'Sandbox Initialized',
      detail: 'CYBER LAB X local browser environment ready (zero external connections)',
      severity: 'info',
    },
  ]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [terminalExpanded, setTerminalExpanded] = useState(true);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.lang, lang);
    } catch {
      // Ignore storage quota errors
    }
  }, [lang]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.progress, JSON.stringify(progress));
    } catch {
      // Ignore storage quota errors
    }
  }, [progress]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEYS.metrics, JSON.stringify(metrics));
    } catch {
      // Ignore storage quota errors
    }
  }, [metrics]);

  const appendLog = useCallback(
    (lab: LabId | 'system', action: string, detail: string, severity: Severity = 'info') => {
      const entry: ActivityLogEntry = {
        id: `log-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
        lab,
        action,
        detail,
        severity,
      };
      setLogs((prev) => [entry, ...prev].slice(0, 60));
    },
    []
  );

  const appendAlert = useCallback(
    (
      lab: LabId,
      title: string,
      description: string,
      severity: Exclude<Severity, 'info'>
    ) => {
      const alert: SecurityAlert = {
        id: `alt-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
        lab,
        title,
        description,
        severity,
        acknowledged: false,
      };
      setAlerts((prev) => [alert, ...prev].slice(0, 30));
    },
    []
  );

  const markExerciseComplete = useCallback((lab: LabId) => {
    setProgress((prev) => (prev[lab] ? prev : { ...prev, [lab]: true }));
  }, []);

  const handleExportReport = () => {
    const completedCount = Object.values(progress).filter(Boolean).length;
    const report: CyberLabReport = {
      platform: 'CYBER LAB X',
      generatedAt: new Date().toISOString(),
      disclaimer:
        'Educational & fictional simulation report generated locally inside CYBER LAB X. Contains zero real credentials or malware.',
      language: lang,
      learningProgress: {
        completedExercises: progress,
        completionPercent: Math.round((completedCount / 4) * 100),
      },
      labMetrics: metrics,
      alerts,
      recentActivityLogs: logs.slice(0, 25),
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberlabx-report-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    appendLog('system', 'JSON Report Exported', 'Downloaded local educational simulation report', 'info');
  };

  const handleResetSimulation = () => {
    setProgress(DEFAULT_PROGRESS);
    setMetrics(DEFAULT_METRICS);
    setAlerts([]);
    setLogs([
      {
        id: `reset-${Date.now()}`,
        timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
        lab: 'system',
        action: 'Simulation Reset',
        detail: 'All progress, alerts, and metrics restored to clean initial state',
        severity: 'info',
      },
    ]);
    try {
      localStorage.removeItem(STORAGE_KEYS.progress);
      localStorage.removeItem(STORAGE_KEYS.metrics);
    } catch {
      // Ignore storage errors
    }
  };

  const unreadAlerts = alerts.filter((a) => !a.acknowledged).length;

  return (
    <div className="min-h-screen bg-[#060a10] text-slate-100 flex">
      <Sidebar
        activeLab={activeLab}
        onSelectLab={setActiveLab}
        lang={lang}
        onToggleLang={setLang}
        progress={progress}
        onExportReport={handleExportReport}
        onResetSimulation={handleResetSimulation}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col soc-grid-bg">
        <TopBar
          activeLab={activeLab}
          onSelectLab={setActiveLab}
          lang={lang}
          unreadAlerts={unreadAlerts}
          onToggleTerminal={() => setTerminalExpanded((v) => !v)}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-6 space-y-6">
          {/* Quiet Isolation Notice */}
          <div
            className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400 pb-2"
            dir={lang === 'ar' ? 'rtl' : 'ltr'}
          >
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{UI_COPY.global.isolatedBadge[lang]}</span>
            </div>
            <span className="font-mono tabular-nums text-[11px] text-slate-400" dir="ltr">
              Images: {metrics.imageInspectedCount} · URLs: {metrics.urlsAnalyzedCount} · Manifests: {metrics.manifestsAuditedCount} · SOC Events: {metrics.socEventsGenerated}
            </span>
          </div>

          {/* Active Laboratory */}
          {activeLab === 'image' && (
            <ImageSecurityLab
              lang={lang}
              exerciseCompleted={progress.image}
              onCompleteExercise={() => markExerciseComplete('image')}
              onLog={(action, detail, sev) => appendLog('image', action, detail, sev)}
              onAlert={(title, desc, sev) => appendAlert('image', title, desc, sev)}
              onIncrementInspect={() =>
                setMetrics((m) => ({ ...m, imageInspectedCount: m.imageInspectedCount + 1 }))
              }
              onIncrementStego={() =>
                setMetrics((m) => ({ ...m, stegoOperationsCount: m.stegoOperationsCount + 1 }))
              }
            />
          )}

          {activeLab === 'url' && (
            <UrlSecurityLab
              lang={lang}
              exerciseCompleted={progress.url}
              onCompleteExercise={() => markExerciseComplete('url')}
              onLog={(action, detail, sev) => appendLog('url', action, detail, sev)}
              onAlert={(title, desc, sev) => appendAlert('url', title, desc, sev)}
              onIncrementUrlAnalyzed={() =>
                setMetrics((m) => ({ ...m, urlsAnalyzedCount: m.urlsAnalyzedCount + 1 }))
              }
              onMarkPhishingTested={() =>
                setMetrics((m) => ({ ...m, phishingSimTested: true }))
              }
            />
          )}

          {activeLab === 'android' && (
            <AndroidSecurityLab
              lang={lang}
              exerciseCompleted={progress.android}
              onCompleteExercise={() => markExerciseComplete('android')}
              onLog={(action, detail, sev) => appendLog('android', action, detail, sev)}
              onAlert={(title, desc, sev) => appendAlert('android', title, desc, sev)}
              onIncrementManifestAudit={() =>
                setMetrics((m) => ({ ...m, manifestsAuditedCount: m.manifestsAuditedCount + 1 }))
              }
              onIncrementAndroidSim={() =>
                setMetrics((m) => ({ ...m, androidEventsSimulated: m.androidEventsSimulated + 1 }))
              }
            />
          )}

          {activeLab === 'malware' && (
            <MalwareAnalysisLab
              lang={lang}
              exerciseCompleted={progress.malware}
              onCompleteExercise={() => markExerciseComplete('malware')}
              onLog={(action, detail, sev) => appendLog('malware', action, detail, sev)}
              onAlert={(title, desc, sev) => appendAlert('malware', title, desc, sev)}
              onSocMetricsUpdate={(eventsDelta, alertsDelta) =>
                setMetrics((m) => ({
                  ...m,
                  socEventsGenerated: m.socEventsGenerated + eventsDelta,
                  socAlertsTriggered: m.socAlertsTriggered + alertsDelta,
                }))
              }
            />
          )}

          {/* Global Interactive SOC Activity Terminal & Alerts */}
          <ActivityTerminal
            lang={lang}
            logs={logs}
            alerts={alerts}
            expanded={terminalExpanded}
            onToggleExpand={() => setTerminalExpanded((v) => !v)}
            onClearLogs={() => setLogs([])}
            onAcknowledgeAll={() =>
              setAlerts((prev) => prev.map((a) => ({ ...a, acknowledged: true })))
            }
          />
        </main>
      </div>
    </div>
  );
}
