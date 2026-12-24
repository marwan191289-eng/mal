import { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Camera,
  CheckCircle2,
  FileCode2,
  FolderOpen,
  MapPin,
  Mic,
  ShieldAlert,
  Smartphone,
  Users,
  Wifi,
} from 'lucide-react';
import { Language, Severity } from '../../types/cyberlab';
import {
  ANDROID_PERMISSIONS,
  AndroidPermissionKey,
  ManifestAnalysisResult,
  SAMPLE_MANIFESTS,
  VIRTUAL_APP_PROFILES,
  parseAndroidManifest,
} from '../../utils/manifestParser';
import { PythonToolPanel } from '../PythonToolPanel';

interface AndroidSecurityLabProps {
  lang: Language;
  exerciseCompleted: boolean;
  onCompleteExercise: () => void;
  onLog: (action: string, detail: string, severity?: Severity) => void;
  onAlert: (title: string, description: string, severity: Exclude<Severity, 'info'>) => void;
  onIncrementManifestAudit: () => void;
  onIncrementAndroidSim: () => void;
}

type AndroidTab = 'simulator' | 'manifest' | 'risks' | 'python';

interface SimulatedPhoneEvent {
  id: string;
  time: string;
  type: string;
  detail: string;
  severity: 'medium' | 'high';
}

const PERMISSION_ICONS: Record<AndroidPermissionKey, typeof Camera> = {
  CAMERA: Camera,
  RECORD_AUDIO: Mic,
  READ_CONTACTS: Users,
  ACCESS_FINE_LOCATION: MapPin,
  READ_EXTERNAL_STORAGE: FolderOpen,
  POST_NOTIFICATIONS: Bell,
};

export function AndroidSecurityLab({
  lang,
  exerciseCompleted,
  onCompleteExercise,
  onLog,
  onAlert,
  onIncrementManifestAudit,
  onIncrementAndroidSim,
}: AndroidSecurityLabProps) {
  const [activeTab, setActiveTab] = useState<AndroidTab>('simulator');
  const [selectedProfileId, setSelectedProfileId] = useState<string>(VIRTUAL_APP_PROFILES[2].id);
  const [enabledPerms, setEnabledPerms] = useState<AndroidPermissionKey[]>(
    VIRTUAL_APP_PROFILES[2].permissions
  );
  const [phoneScreenLocked, setPhoneScreenLocked] = useState(false);
  const [phoneEvents, setPhoneEvents] = useState<SimulatedPhoneEvent[]>([
    {
      id: 'init-1',
      time: '09:00:12',
      type: 'Virtual App Installed',
      detail: 'com.sim.flashlight.ultra initialized inside isolated emulator',
      severity: 'medium',
    },
  ]);

  // Manifest Inspector state
  const [manifestXml, setManifestXml] = useState(SAMPLE_MANIFESTS[0].xml);
  const [manifestResult, setManifestResult] = useState<ManifestAnalysisResult>(() =>
    parseAndroidManifest(SAMPLE_MANIFESTS[0].xml)
  );

  // Exercise state
  const [exChoice, setExChoice] = useState('');
  const [exFeedback, setExFeedback] = useState<'idle' | 'correct' | 'wrong'>('idle');

  const activeProfile =
    VIRTUAL_APP_PROFILES.find((p) => p.id === selectedProfileId) || VIRTUAL_APP_PROFILES[0];

  const permissionRiskScore = useMemo(() => {
    const sum = enabledPerms.reduce((acc, key) => {
      const spec = ANDROID_PERMISSIONS.find((p) => p.key === key);
      return acc + (spec?.riskScore ?? 0);
    }, 0);
    return Math.min(100, sum);
  }, [enabledPerms]);

  const overprivilegedMismatch =
    activeProfile.id === 'flashlight-suspect' &&
    (enabledPerms.includes('READ_CONTACTS') ||
      enabledPerms.includes('RECORD_AUDIO') ||
      enabledPerms.includes('ACCESS_FINE_LOCATION'));

  const selectProfile = (profileId: string) => {
    const prof = VIRTUAL_APP_PROFILES.find((p) => p.id === profileId);
    if (!prof) return;
    setSelectedProfileId(prof.id);
    setEnabledPerms(prof.permissions);
    onLog('Virtual App Switched', `${prof.name} (${prof.permissions.length} permissions)`, 'info');
  };

  const togglePermission = (key: AndroidPermissionKey) => {
    setEnabledPerms((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  const triggerSimulatedEvent = (
    kind: 'unusual_perm' | 'background' | 'network' | 'excessive_data'
  ) => {
    const now = new Date().toLocaleTimeString('en-GB', { hour12: false });
    let evt: SimulatedPhoneEvent;

    if (kind === 'unusual_perm') {
      evt = {
        id: `sim-${Date.now()}`,
        time: now,
        type: lang === 'ar' ? 'طلب صلاحية غير معتاد' : 'Unusual Permission Request',
        detail: `${activeProfile.packageName} requested READ_CONTACTS while user tapped "LED Brightness"`,
        severity: 'high',
      };
    } else if (kind === 'background') {
      setPhoneScreenLocked(true);
      evt = {
        id: `sim-${Date.now()}`,
        time: now,
        type: lang === 'ar' ? 'نشاط مفاجئ في الخلفية' : 'Unexpected Background Activity',
        detail: 'Simulated BackgroundTelemetryService woke up while virtual screen was locked',
        severity: 'high',
      };
    } else if (kind === 'network') {
      evt = {
        id: `sim-${Date.now()}`,
        time: now,
        type: lang === 'ar' ? 'محاولة اتصال شبكي مشبوه' : 'Suspicious Network Attempt',
        detail: 'Blocked simulated outbound POST to 198.51.100.42:8443 (TEST-NET-2)',
        severity: 'high',
      };
    } else {
      evt = {
        id: `sim-${Date.now()}`,
        time: now,
        type: lang === 'ar' ? 'وصول مفرط للبيانات الوهمية' : 'Excessive Data Access Simulation',
        detail: 'App enumerated 1,240 dummy contacts and /sim_sdcard/Downloads index',
        severity: 'medium',
      };
    }

    setPhoneEvents((prev) => [evt, ...prev].slice(0, 12));
    onIncrementAndroidSim();
    onLog('Android Sim Behavior', `${evt.type}: ${evt.detail}`, evt.severity);
    onAlert(
      lang === 'ar' ? `محاكاة أندرويد: ${evt.type}` : `Android Sim: ${evt.type}`,
      evt.detail,
      evt.severity
    );
  };

  const handleAnalyzeManifest = () => {
    const res = parseAndroidManifest(manifestXml);
    setManifestResult(res);
    onIncrementManifestAudit();

    if (res.valid) {
      onLog(
        'Manifest Audited',
        `${res.packageName}: ${res.permissions.length} permissions, score ${res.riskScore}/100`,
        res.riskScore >= 60 ? 'high' : 'info'
      );
      if (res.riskScore >= 60) {
        onAlert(
          lang === 'ar' ? 'تحذير صلاحيات AndroidManifest' : 'Overprivileged AndroidManifest Detected',
          `${res.packageName} scored ${res.riskScore}/100 with ${res.securityFlags.length} insecure flags.`,
          'high'
        );
      }
    }
  };

  const handleVerifyExercise = () => {
    if (exChoice === 'least_privilege') {
      setExFeedback('correct');
      onCompleteExercise();
      onLog('Lab 3 Exercise Passed', 'Android permission risk & manifest audit verified', 'info');
    } else {
      setExFeedback('wrong');
    }
  };

  const tabs: { id: AndroidTab; en: string; ar: string }[] = [
    { id: 'simulator', en: '1. Virtual Phone & Behaviour Sim', ar: '1. الهاتف الافتراضي ومحاكاة السلوك' },
    { id: 'manifest', en: '2. AndroidManifest Inspector', ar: '2. فاحص AndroidManifest.xml' },
    { id: 'risks', en: '3. Permission Risks & Quiz', ar: '3. مخاطر الصلاحيات والتمرين' },
    { id: 'python', en: '4. Python Tool', ar: '4. أداة بايثون' },
  ];

  return (
    <div className="space-y-6" dir={lang === 'ar' ? 'rtl' : 'ltr'}>
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-800/80">
        <div className="space-y-1.5 max-w-2xl">
          <p className="text-xs font-mono text-emerald-400">
            MODULE 03 · {lang === 'ar' ? 'مختبر أمن تطبيقات أندرويد' : 'ANDROID APPLICATION SECURITY LAB'}
          </p>
          <h2 className="text-2xl font-semibold text-slate-100">
            {lang === 'ar'
              ? 'محاكي الهاتف الافتراضي، تحليل الصلاحيات، وفحص AndroidManifest.xml'
              : 'Virtual Android Device, Permission Analyzer & Manifest Inspector'}
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            {lang === 'ar'
              ? 'بيئة محاكاة معزولة بالكامل لا تصل مطلقاً إلى كاميرا جهازك أو جهات اتصالك أو موقعك الحقيقي؛ تستخدم بيانات وهمية لتوضيح مخاطر الصلاحيات المفرطة.'
              : '100% virtual smartphone sandbox using dummy events only — never accesses your real camera, microphone, contacts, location, or files.'}
          </p>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1.5 rounded-xl bg-[#0b111a] border border-slate-800/80">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              activeTab === tab.id
                ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            {lang === 'ar' ? tab.ar : tab.en}
          </button>
        ))}
      </div>

      {/* TAB 1: VIRTUAL DEVICE + BEHAVIOUR SIMULATOR */}
      {activeTab === 'simulator' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Virtual Smartphone */}
          <div className="lg:col-span-5 flex justify-center">
            <div className="w-full max-w-[340px] rounded-[28px] border-2 border-slate-700 bg-[#070b11] p-4 shadow-xl space-y-4">
              {/* Phone Status Bar */}
              <div className="flex items-center justify-between px-2 text-[11px] font-mono text-slate-400" dir="ltr">
                <span>SIM-OS 14</span>
                <span className="text-emerald-400">VIRTUAL SANDBOX</span>
                <Wifi className="w-3.5 h-3.5 text-cyan-400" />
              </div>

              {/* Active Virtual App Card */}
              <div className="rounded-xl border border-slate-800 bg-[#0d1520] p-3.5 space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Smartphone className="w-4 h-4 text-cyan-400" />
                    <span className="text-sm font-semibold text-slate-100">{activeProfile.name}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setPhoneScreenLocked((v) => !v)}
                    className="text-[11px] font-mono text-slate-300 underline cursor-pointer"
                  >
                    {phoneScreenLocked
                      ? lang === 'ar'
                        ? 'فتح القفل'
                        : 'Unlock'
                      : lang === 'ar'
                        ? 'قفل الشاشة'
                        : 'Lock Screen'}
                  </button>
                </div>
                <p className="text-[11px] font-mono text-slate-400" dir="ltr">
                  {activeProfile.packageName}
                </p>
                <p className="text-xs text-slate-300">
                  {lang === 'ar' ? activeProfile.statedPurpose.ar : activeProfile.statedPurpose.en}
                </p>
              </div>

              {/* Permission Risk Meter */}
              <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-3.5 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-400">
                    {lang === 'ar' ? 'تقييم خطورة الصلاحيات' : 'Permission Exposure'}
                  </span>
                  <span
                    className={`font-mono font-semibold tabular-nums ${
                      permissionRiskScore >= 65
                        ? 'text-rose-400'
                        : permissionRiskScore >= 30
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                    }`}
                    dir="ltr"
                  >
                    {permissionRiskScore}/100
                  </span>
                </div>
                <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full transition-all ${
                      permissionRiskScore >= 65
                        ? 'bg-rose-500'
                        : permissionRiskScore >= 30
                          ? 'bg-amber-400'
                          : 'bg-emerald-400'
                    }`}
                    style={{ width: `${Math.max(5, permissionRiskScore)}%` }}
                  />
                </div>
                {overprivilegedMismatch && (
                  <p className="text-[11px] text-rose-300 pt-1">
                    {lang === 'ar'
                      ? 'تنبيه عدم تطابق: تطبيق مصباح يطلب صلاحيات جهات الاتصال والموقع والميكروفون!'
                      : 'Purpose mismatch: A flashlight utility is requesting Contacts, Location, and Microphone!'}
                  </p>
                )}
              </div>

              {/* Phone Telemetry Stream */}
              <div className="rounded-xl border border-slate-800 bg-[#05080d] p-3 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span>{lang === 'ar' ? 'سجل سلوك التطبيق الوهمي' : 'Virtual Device Event Log'}</span>
                  <span className={phoneScreenLocked ? 'text-amber-300' : 'text-emerald-400'}>
                    {phoneScreenLocked ? 'LOCKED' : 'ACTIVE'}
                  </span>
                </div>
                <div className="max-h-48 overflow-y-auto space-y-2 pr-1">
                  {phoneEvents.map((ev) => (
                    <div key={ev.id} className="p-2 rounded bg-[#0b111a] border border-slate-800/80 text-[11px]">
                      <div className="flex items-center justify-between font-mono">
                        <span className={ev.severity === 'high' ? 'text-rose-400' : 'text-amber-300'}>
                          {ev.type}
                        </span>
                        <span className="text-slate-500 tabular-nums" dir="ltr">{ev.time}</span>
                      </div>
                      <p className="text-slate-300 mt-0.5 font-mono leading-snug" dir="ltr">
                        {ev.detail}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* Controls: Profile Selector, Permission Toggles, Behaviour Triggers */}
          <div className="lg:col-span-7 space-y-5">
            {/* App Profile Switcher */}
            <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar' ? '1. اختر تطبيقاً افتراضياً للمحاكاة' : '1. Select Simulated App Profile'}
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                {VIRTUAL_APP_PROFILES.map((prof) => {
                  const active = prof.id === selectedProfileId;
                  return (
                    <button
                      key={prof.id}
                      type="button"
                      onClick={() => selectProfile(prof.id)}
                      className={`p-3 rounded-lg border text-start transition-colors cursor-pointer ${
                        active
                          ? 'border-emerald-400 bg-emerald-500/10 text-slate-100'
                          : 'border-slate-800 bg-[#070b11] text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold">{prof.name}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums" dir="ltr">
                        {prof.permissions.length} perms
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Interactive Permission Analyzer */}
            <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar' ? '2. محلل الصلاحيات (بدّل الصلاحيات لمراقبة الأثر)' : '2. Interactive Permission Analyzer'}
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {ANDROID_PERMISSIONS.map((perm) => {
                  const Icon = PERMISSION_ICONS[perm.key];
                  const checked = enabledPerms.includes(perm.key);
                  return (
                    <button
                      key={perm.key}
                      type="button"
                      onClick={() => togglePermission(perm.key)}
                      className={`flex items-center justify-between gap-3 p-3 rounded-lg border text-start transition-colors cursor-pointer ${
                        checked
                          ? perm.protectionLevel === 'Dangerous'
                            ? 'border-rose-500/50 bg-rose-950/20 text-slate-100'
                            : 'border-cyan-500/40 bg-cyan-950/20 text-slate-100'
                          : 'border-slate-800 bg-[#070b11] text-slate-400'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <Icon className="w-4 h-4 shrink-0 text-cyan-400" />
                        <div className="min-w-0">
                          <div className="text-xs font-medium truncate">
                            {lang === 'ar' ? perm.label.ar : perm.label.en}
                          </div>
                          <div className="text-[10px] font-mono text-slate-400 truncate" dir="ltr">
                            {perm.protectionLevel} · +{perm.riskScore}
                          </div>
                        </div>
                      </div>
                      <span className="text-[11px] font-mono shrink-0">
                        {checked ? 'GRANTED' : 'DENIED'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Suspicious Behaviour Simulator */}
            <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-3">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-amber-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {lang === 'ar'
                    ? '3. محاكي السلوك المشبوه (أحداث وهمية آمنة)'
                    : '3. Suspicious Behaviour Simulator (Safe Fictional Events)'}
                </h3>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => triggerSimulatedEvent('unusual_perm')}
                  className="px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#070b11] text-xs font-medium text-slate-200 hover:border-amber-400 text-start cursor-pointer"
                >
                  {lang === 'ar' ? 'محاكاة طلب صلاحية غير معتاد' : 'Simulate Unusual Permission Prompt'}
                </button>
                <button
                  type="button"
                  onClick={() => triggerSimulatedEvent('background')}
                  className="px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#070b11] text-xs font-medium text-slate-200 hover:border-amber-400 text-start cursor-pointer"
                >
                  {lang === 'ar' ? 'محاكاة نشاط مفاجئ في الخلفية' : 'Simulate Unexpected Background Service'}
                </button>
                <button
                  type="button"
                  onClick={() => triggerSimulatedEvent('network')}
                  className="px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#070b11] text-xs font-medium text-slate-200 hover:border-rose-400 text-start cursor-pointer"
                >
                  {lang === 'ar' ? 'محاكاة اتصال شبكي مشبوه' : 'Simulate Outbound C2 Beacon'}
                </button>
                <button
                  type="button"
                  onClick={() => triggerSimulatedEvent('excessive_data')}
                  className="px-3.5 py-2.5 rounded-lg border border-slate-700 bg-[#070b11] text-xs font-medium text-slate-200 hover:border-rose-400 text-start cursor-pointer"
                >
                  {lang === 'ar' ? 'محاكاة وصول مفرط للبيانات الوهمية' : 'Simulate Excessive Data Enumeration'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: ANDROID MANIFEST INSPECTOR */}
      {activeTab === 'manifest' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div className="flex items-center gap-2">
                <FileCode2 className="w-5 h-5 text-cyan-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {lang === 'ar' ? 'محرر وفاحص AndroidManifest.xml' : 'AndroidManifest.xml Input'}
                </h3>
              </div>
              <div className="flex gap-2">
                {SAMPLE_MANIFESTS.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    onClick={() => {
                      setManifestXml(sample.xml);
                      const res = parseAndroidManifest(sample.xml);
                      setManifestResult(res);
                      onIncrementManifestAudit();
                    }}
                    className="px-2.5 py-1 rounded border border-slate-700 bg-[#070b11] text-[11px] text-slate-300 hover:border-cyan-400 cursor-pointer"
                  >
                    {lang === 'ar' ? sample.label.ar : sample.label.en}
                  </button>
                ))}
              </div>
            </div>

            <textarea
              dir="ltr"
              rows={15}
              value={manifestXml}
              onChange={(e) => setManifestXml(e.target.value)}
              className="w-full rounded-lg bg-[#070b11] border border-slate-700 p-3.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-400"
            />

            <button
              type="button"
              onClick={handleAnalyzeManifest}
              className="px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 cursor-pointer"
            >
              {lang === 'ar' ? 'تحليل ملف Manifest محلياً' : 'Audit AndroidManifest.xml'}
            </button>
          </div>

          <div className="lg:col-span-6 rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar' ? 'نتائج فحص الصلاحيات والأمان' : 'Manifest Security Audit Findings'}
              </h3>
              {manifestResult.valid && (
                <span className="font-mono text-xs font-semibold text-cyan-300 tabular-nums" dir="ltr">
                  Score: {manifestResult.riskScore}/100
                </span>
              )}
            </div>

            {!manifestResult.valid ? (
              <div className="p-4 rounded-lg border border-rose-500/40 bg-rose-950/20 text-xs text-rose-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{manifestResult.error}</span>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="text-xs text-slate-400 flex items-center justify-between" dir="ltr">
                  <span>Package: <strong className="text-slate-100 font-mono">{manifestResult.packageName}</strong></span>
                  <span className="font-mono tabular-nums">Exported nodes: {manifestResult.exportedComponentsCount}</span>
                </div>

                {manifestResult.securityFlags.length > 0 && (
                  <div className="space-y-2">
                    <p className="text-xs font-semibold text-amber-300">
                      {lang === 'ar' ? 'إعدادات تطبيق غير محصّنة:' : 'Insecure Application Flags:'}
                    </p>
                    {manifestResult.securityFlags.map((flag, i) => (
                      <div key={i} className="p-3 rounded-lg bg-[#070b11] border border-amber-500/30 text-xs space-y-1">
                        <div className="font-mono text-amber-300" dir="ltr">{flag.flag}</div>
                        <p className="text-slate-300">{lang === 'ar' ? flag.explanation.ar : flag.explanation.en}</p>
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-2">
                  <p className="text-xs font-semibold text-slate-200">
                    {lang === 'ar' ? `الصلاحيات المصرح عنها (${manifestResult.permissions.length}):` : `Declared Permissions (${manifestResult.permissions.length}):`}
                  </p>
                  <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                    {manifestResult.permissions.map((p, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#070b11] border border-slate-800 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2" dir="ltr">
                          <span className="font-mono text-slate-100">{p.shortName}</span>
                          <span
                            className={`font-mono uppercase text-[11px] ${
                              p.riskLevel === 'high'
                                ? 'text-rose-400'
                                : p.riskLevel === 'medium'
                                  ? 'text-amber-300'
                                  : 'text-emerald-400'
                            }`}
                          >
                            {p.riskLevel} risk
                          </span>
                        </div>
                        <p className="text-slate-400">{lang === 'ar' ? p.note.ar : p.note.en}</p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: PERMISSION RISK GUIDE + INTERACTIVE EXERCISE */}
      {activeTab === 'risks' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {ANDROID_PERMISSIONS.map((perm) => {
              const Icon = PERMISSION_ICONS[perm.key];
              return (
                <div key={perm.key} className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <Icon className="w-4 h-4 text-emerald-400" />
                      <h4 className="text-sm font-semibold text-slate-100">
                        {lang === 'ar' ? perm.label.ar : perm.label.en}
                      </h4>
                    </div>
                    <span className="text-[11px] font-mono text-slate-400" dir="ltr">{perm.protectionLevel}</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {lang === 'ar' ? perm.whySensitive.ar : perm.whySensitive.en}
                  </p>
                  <p className="text-[11px] text-amber-300/90 pt-1">
                    {lang === 'ar' ? perm.abuseExample.ar : perm.abuseExample.en}
                  </p>
                </div>
              );
            })}
          </div>

          <div className="rounded-xl border border-emerald-500/30 bg-[#0b131e] p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-emerald-400" />
                <h4 className="text-sm font-semibold text-emerald-300">
                  {lang === 'ar' ? 'تمرين تفاعلي — تدقيق صلاحيات أندرويد' : 'Interactive Exercise — Android Permission Auditing'}
                </h4>
              </div>
              {exerciseCompleted && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>{lang === 'ar' ? 'مكتمل' : 'Completed'}</span>
                </span>
              )}
            </div>

            <p className="text-sm text-slate-200">
              {lang === 'ar'
                ? 'ما هو المبدأ الأمني الأساسي عند مراجعة ملف AndroidManifest.xml لتطبيق آلة حاسبة أو مصباح؟'
                : 'Which security principle applies when auditing the AndroidManifest.xml of a simple calculator or flashlight app?'}
            </p>

            <div className="space-y-2">
              {[
                {
                  id: 'grant_all',
                  en: 'Grant all permissions upfront so the app never prompts the user later.',
                  ar: 'منح جميع الصلاحيات مسبقاً حتى لا يطلب التطبيق أذونات لاحقاً.',
                },
                {
                  id: 'least_privilege',
                  en: 'Least Privilege: flag dangerous permissions (Contacts, Mic, GPS) and debuggable=true flags that exceed the app’s stated function.',
                  ar: 'مبدأ أقل الصلاحيات (Least Privilege): رفض ورصد الصلاحيات الحساسة وإعداد debuggable=true التي تتجاوز وظيفة التطبيق.',
                },
                {
                  id: 'cleartext',
                  en: 'Set usesCleartextTraffic="true" to speed up network connections.',
                  ar: 'تفعيل usesCleartextTraffic="true" لتسريع الاتصال غير المشفر.',
                },
              ].map((opt) => (
                <label
                  key={opt.id}
                  className={`flex items-start gap-3 p-3 rounded-lg border text-xs cursor-pointer ${
                    exChoice === opt.id
                      ? 'border-emerald-400 bg-emerald-500/10 text-slate-100'
                      : 'border-slate-800 bg-[#070b11] text-slate-300'
                  }`}
                >
                  <input
                    type="radio"
                    name="android-exercise"
                    value={opt.id}
                    checked={exChoice === opt.id}
                    onChange={() => setExChoice(opt.id)}
                    className="mt-0.5 accent-emerald-400"
                  />
                  <span>{lang === 'ar' ? opt.ar : opt.en}</span>
                </label>
              ))}
            </div>

            <div className="flex items-center gap-4 flex-wrap">
              <button
                type="button"
                onClick={handleVerifyExercise}
                className="px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 cursor-pointer"
              >
                {lang === 'ar' ? 'تحقق من الإجابة' : 'Verify Answer'}
              </button>
              {exFeedback === 'correct' && (
                <span className="text-xs text-emerald-400">
                  {lang === 'ar' ? 'ممتاز! تم تسجيل إتمام مختبر أندرويد.' : 'Correct! Android Security Lab exercise completed.'}
                </span>
              )}
              {exFeedback === 'wrong' && (
                <span className="text-xs text-rose-400">
                  {lang === 'ar' ? 'حاول مرة أخرى — فكّر في مبدأ Least Privilege.' : 'Try again — focus on Least Privilege and production hardening.'}
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: PYTHON TOOL */}
      {activeTab === 'python' && <PythonToolPanel labId="android" lang={lang} onLog={(a, d) => onLog(a, d, 'info')} />}
    </div>
  );
}
