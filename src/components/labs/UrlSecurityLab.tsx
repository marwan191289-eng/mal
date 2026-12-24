import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Globe,
  Link2,
  Lock,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Language, Severity } from '../../types/cyberlab';
import {
  URL_COMPARISON_EXAMPLES,
  URL_PRESETS,
  UrlAnalysisResult,
  analyzeUrl,
} from '../../utils/urlAnalyzer';
import { PythonToolPanel } from '../PythonToolPanel';

interface UrlSecurityLabProps {
  lang: Language;
  exerciseCompleted: boolean;
  onCompleteExercise: () => void;
  onLog: (action: string, detail: string, severity?: Severity) => void;
  onAlert: (title: string, description: string, severity: Exclude<Severity, 'info'>) => void;
  onIncrementUrlAnalyzed: () => void;
  onMarkPhishingTested: () => void;
}

type UrlTab = 'analyzer' | 'phishing' | 'comparison' | 'python';

export function UrlSecurityLab({
  lang,
  exerciseCompleted,
  onCompleteExercise,
  onLog,
  onAlert,
  onIncrementUrlAnalyzed,
  onMarkPhishingTested,
}: UrlSecurityLabProps) {
  const [activeTab, setActiveTab] = useState<UrlTab>('analyzer');
  const [urlInput, setUrlInput] = useState(URL_PRESETS[2].url);
  const [analysis, setAnalysis] = useState<UrlAnalysisResult>(() => analyzeUrl(URL_PRESETS[2].url));

  // Phishing simulation state (fictional dummy inputs only, never stored or transmitted)
  const [simUser, setSimUser] = useState('student_demo_01');
  const [simPass, setSimPass] = useState('DummyTrain#2026');
  const [simSubmittedNotice, setSimSubmittedNotice] = useState(false);

  // Exercise state
  const [quizChoice, setQuizChoice] = useState('');
  const [quizStatus, setQuizStatus] = useState<'idle' | 'correct' | 'wrong'>('idle');

  const handleAnalyze = (targetUrl = urlInput) => {
    const res = analyzeUrl(targetUrl);
    setAnalysis(res);
    onIncrementUrlAnalyzed();

    if (!res.valid) {
      onLog('URL Syntax Error', targetUrl, 'low');
      return;
    }

    const sev: Severity =
      res.riskLevel === 'critical'
        ? 'critical'
        : res.riskLevel === 'high'
          ? 'high'
          : res.riskLevel === 'moderate'
            ? 'medium'
            : 'info';

    onLog('URL Analyzed', `${res.hostname} (Heuristic score: ${res.score}/100)`, sev);

    if (res.score >= 45) {
      onAlert(
        lang === 'ar' ? 'مؤشرات تصيد مرتفعة في الرابط' : 'Elevated Heuristic Phishing Indicators',
        `Inspected ${res.hostname}: score ${res.score}/100 (${res.findings.length} rules triggered).`,
        res.score >= 70 ? 'critical' : 'high'
      );
    }
  };

  const handlePhishingSimSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    // Never store, transmit, or retain real credentials. Immediately clear dummy password.
    setSimPass('');
    setSimSubmittedNotice(true);
    onMarkPhishingTested();
    onLog(
      'Phishing Simulation Triggered',
      'Fictional training login submitted locally (no data stored or transmitted)',
      'medium'
    );
  };

  const handleVerifyQuiz = () => {
    if (quizChoice === 'rightmost') {
      setQuizStatus('correct');
      onCompleteExercise();
      onLog('Lab 2 Exercise Passed', 'Subdomain spoofing & URL inspection verified', 'info');
    } else {
      setQuizStatus('wrong');
    }
  };

  const tabs: { id: UrlTab; en: string; ar: string }[] = [
    { id: 'analyzer', en: '1. URL Analyzer & Risk Score', ar: '1. محلل الروابط وتقييم المخاطر' },
    { id: 'phishing', en: '2. Phishing Login Simulation', ar: '2. محاكاة صفحة التصيد' },
    { id: 'comparison', en: '3. URL Comparison & Quiz', ar: '3. مقارنة الروابط والتمرين' },
    { id: 'python', en: '4. Python Tool', ar: '4. أداة بايثون' },
  ];

  return (
    <div className="space-y-6" dir={lang === 'ar' ? 'rtl' : 'ltr'}>
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-800/80">
        <div className="space-y-1.5 max-w-2xl">
          <p className="text-xs font-mono text-cyan-400">
            MODULE 02 · {lang === 'ar' ? 'مختبر أمن الروابط والوعي بالتصيد' : 'URL SECURITY & PHISHING AWARENESS'}
          </p>
          <h2 className="text-2xl font-semibold text-slate-100">
            {lang === 'ar'
              ? 'تفكيك الروابط المشبوهة، النطاقات المضللة، ومحاكاة التصيد'
              : 'Heuristic URL Inspector & Safe Phishing Awareness Simulation'}
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            {lang === 'ar'
              ? 'افحص بنية أي رابط دون فتحه أو الاتصال به مطلقاً: البروتوكول، النطاق الحقيقي، النطاقات الفرعية، عناوين IP، وترميز الأحرف الخادع.'
              : 'Safely inspect URL anatomy locally without opening links or sending requests: protocol, hostname, subdomains, IP hosts, Punycode, and heuristic risk scoring.'}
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
                ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/40'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            {lang === 'ar' ? tab.ar : tab.en}
          </button>
        ))}
      </div>

      {/* TAB 1: ANALYZER */}
      {activeTab === 'analyzer' && (
        <div className="space-y-6">
          {/* Input + Presets */}
          <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <input
                  type="text"
                  dir="ltr"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example.com/login"
                  className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-4 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
                />
              </div>
              <button
                type="button"
                onClick={() => handleAnalyze(urlInput)}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-xs hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Link2 className="w-4 h-4" />
                <span>{lang === 'ar' ? 'فحص الرابط محلياً' : 'Inspect URL Safely'}</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-400">
                {lang === 'ar' ? 'نماذج اختبار سريعة:' : 'Test presets:'}
              </span>
              {URL_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => {
                    setUrlInput(preset.url);
                    handleAnalyze(preset.url);
                  }}
                  className="px-2.5 py-1 rounded-md border border-slate-700/80 bg-[#070b11] text-xs text-slate-300 hover:border-cyan-400/60 hover:text-cyan-300 transition-colors whitespace-nowrap cursor-pointer"
                >
                  {lang === 'ar' ? preset.label.ar : preset.label.en}
                </button>
              ))}
            </div>

            <p className="text-xs text-slate-400">
              {lang === 'ar'
                ? 'أمان: هذه الأداة تحلل النص برمجياً فقط ولا تفتح الرابط أو ترسل أي طلب شبكة مطلقاً.'
                : 'Safety guarantee: URLs are parsed strictly as strings in memory and are never opened or fetched.'}
            </p>
          </div>

          {!analysis.valid ? (
            <div className="p-4 rounded-xl border border-rose-500/40 bg-rose-950/20 text-sm text-rose-200 flex items-center gap-3">
              <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0" />
              <span>{analysis.error}</span>
            </div>
          ) : (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
              {/* Parsed Breakdown */}
              <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0b111a] overflow-hidden">
                <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-cyan-400" />
                    <h3 className="text-sm font-semibold text-slate-100">
                      {lang === 'ar' ? 'تفكيك أجزاء الرابط (URL Anatomy)' : 'Parsed URL Anatomy'}
                    </h3>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-400" dir="ltr">
                    {analysis.length} chars
                  </span>
                </div>

                <div className="divide-y divide-slate-800/70 text-xs">
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'البروتوكول (Protocol)' : 'Protocol'}</span>
                    <span
                      dir="ltr"
                      className={`col-span-2 font-mono ${
                        analysis.protocol === 'https:' ? 'text-emerald-400' : 'text-amber-300'
                      }`}
                    >
                      {analysis.protocol}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'النطاق المسجل الفعلي (Registered Domain)' : 'Registered Domain Owner'}</span>
                    <span dir="ltr" className="col-span-2 font-mono font-semibold text-cyan-300 break-all">
                      {analysis.registeredDomain}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'اسم المضيف الكامل (Hostname)' : 'Full Hostname'}</span>
                    <span dir="ltr" className="col-span-2 font-mono text-slate-100 break-all">
                      {analysis.hostname}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'النطاقات الفرعية (Subdomains)' : 'Subdomains'}</span>
                    <span dir="ltr" className="col-span-2 font-mono text-slate-200 break-all">
                      {analysis.subdomains.length > 0 ? analysis.subdomains.join(' · ') : '(none)'}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'عنوان IP / رموز مشبوهة' : 'IP Host / Suspicious Chars'}</span>
                    <span dir="ltr" className="col-span-2 font-mono text-slate-200">
                      IP-based: {analysis.isIpAddress ? 'YES' : 'NO'} · Suspicious chars: {analysis.hasSuspiciousChars ? 'YES' : 'NO'}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-4 px-5 py-3">
                    <span className="text-slate-400">{lang === 'ar' ? 'المسار والمعاملات (Path & Query)' : 'Path & Query'}</span>
                    <span dir="ltr" className="col-span-2 font-mono text-slate-300 break-all">
                      {analysis.pathAndQuery || '/'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Heuristic Risk Score */}
              <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-400">
                    {lang === 'ar' ? 'مؤشر المخاطرة التقديري (Heuristic Score)' : 'Educational Heuristic Risk Score'}
                  </span>
                  <span
                    className={`text-xs font-semibold uppercase ${
                      analysis.riskLevel === 'critical' || analysis.riskLevel === 'high'
                        ? 'text-rose-400'
                        : analysis.riskLevel === 'moderate'
                          ? 'text-amber-300'
                          : 'text-emerald-400'
                    }`}
                  >
                    {analysis.riskLevel}
                  </span>
                </div>

                <div className="flex items-baseline gap-2" dir="ltr">
                  <span className="text-4xl font-display font-bold tabular-nums text-slate-100">
                    {analysis.score}
                  </span>
                  <span className="text-sm font-mono text-slate-400">/ 100</span>
                </div>

                <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full transition-all ${
                      analysis.score >= 70
                        ? 'bg-rose-500'
                        : analysis.score >= 45
                          ? 'bg-orange-400'
                          : analysis.score >= 20
                            ? 'bg-amber-400'
                            : 'bg-emerald-400'
                    }`}
                    style={{ width: `${Math.max(4, analysis.score)}%` }}
                  />
                </div>

                <p className="text-[11px] text-slate-400 leading-relaxed">
                  {lang === 'ar'
                    ? 'تنبيه تعليمي: هذه الدرجة استدلالية (Heuristic) لتوضيح المؤشرات، وليست دليلاً قاطعاً على أن الرابط خبيث أو آمن.'
                    : 'Educational disclaimer: This score is purely heuristic based on structural patterns — never definitive proof that a URL is malicious or safe.'}
                </p>

                <div className="pt-3 border-t border-slate-800 space-y-2.5">
                  <p className="text-xs font-semibold text-slate-200">
                    {lang === 'ar' ? 'المؤشرات المرصودة:' : 'Triggered Heuristic Indicators:'}
                  </p>
                  {analysis.findings.length === 0 ? (
                    <div className="flex items-center gap-2 text-xs text-emerald-400">
                      <ShieldCheck className="w-4 h-4 shrink-0" />
                      <span>
                        {lang === 'ar'
                          ? 'لم يتم رصد أنماط تصيد شائعة في بنية هذا الرابط.'
                          : 'No common structural phishing heuristics triggered.'}
                      </span>
                    </div>
                  ) : (
                    <ul className="space-y-2.5">
                      {analysis.findings.map((f) => (
                        <li key={f.id} className="p-3 rounded-lg bg-[#070b11] border border-slate-800 space-y-1">
                          <div className="flex items-center justify-between gap-2 text-xs font-semibold">
                            <span className={f.severity === 'high' ? 'text-rose-300' : 'text-amber-300'}>
                              {lang === 'ar' ? f.title.ar : f.title.en}
                            </span>
                            <span className="font-mono tabular-nums text-slate-400" dir="ltr">+{f.weight}</span>
                          </div>
                          <p className="text-xs text-slate-400 leading-relaxed">
                            {lang === 'ar' ? f.explanation.ar : f.explanation.en}
                          </p>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 2: PHISHING SIMULATION */}
      {activeTab === 'phishing' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Isolated Fictional Browser Mockup */}
          <div className="lg:col-span-7 rounded-xl border border-amber-500/40 bg-[#0b111a] overflow-hidden">
            <div className="px-4 py-2.5 bg-amber-500/15 border-b border-amber-500/30 flex items-center justify-between gap-3">
              <span className="text-xs font-mono font-bold tracking-wider text-amber-300" dir="ltr">
                CYBERSECURITY TRAINING SIMULATION
              </span>
              <span className="text-[11px] text-amber-200">
                {lang === 'ar' ? 'نموذج تدريبي معزول · بيانات وهمية فقط' : 'Isolated Training Frame · Fictional Data Only'}
              </span>
            </div>

            {/* Simulated Address Bar showing Red Flags */}
            <div className="px-4 py-3 bg-[#070b11] border-b border-slate-800 flex items-center gap-2 text-xs font-mono" dir="ltr">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span className="text-rose-300">Not Secure · http://</span>
              <span className="text-slate-300 truncate">
                secure-portal.example-bank.<span className="text-rose-400 underline">verify-session.example.net</span>/login
              </span>
            </div>

            <form onSubmit={handlePhishingSimSubmit} className="p-6 max-w-md mx-auto space-y-4">
              <div className="text-center space-y-1">
                <Lock className="w-7 h-7 text-slate-400 mx-auto" />
                <h3 className="text-base font-semibold text-slate-100">
                  {lang === 'ar' ? 'بوابة المثال الوهمي لتسجيل الدخول' : 'ExampleBank Fictional Sign-In Portal'}
                </h3>
                <p className="text-xs text-amber-300 font-mono">CYBERSECURITY TRAINING SIMULATION</p>
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs text-slate-300">
                  {lang === 'ar' ? 'اسم المستخدم الوهمي (Fictional Username Only)' : 'Fictional Username (Do Not Use Real Data)'}
                </label>
                <input
                  type="text"
                  dir="ltr"
                  value={simUser}
                  onChange={(e) => setSimUser(e.target.value)}
                  className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-3 py-2 text-sm font-mono text-slate-100"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs text-slate-300">
                  {lang === 'ar' ? 'كلمة مرور تدريبية وهمية (Dummy Password)' : 'Fictional Dummy Password'}
                </label>
                <input
                  type="password"
                  dir="ltr"
                  value={simPass}
                  onChange={(e) => setSimPass(e.target.value)}
                  placeholder="DummyTrain#2026"
                  className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-3 py-2 text-sm font-mono text-slate-100"
                />
              </div>

              <button
                type="submit"
                className="w-full py-2.5 rounded-lg bg-amber-400 text-slate-950 font-semibold text-xs hover:bg-amber-300 transition-colors cursor-pointer"
              >
                {lang === 'ar' ? 'محاكاة الإرسال (لا يتم حفظ أو إرسال أي بيانات)' : 'Simulate Submit (Zero Storage / Zero Network)'}
              </button>

              {simSubmittedNotice && (
                <div className="p-3.5 rounded-lg border border-emerald-500/40 bg-emerald-950/25 text-xs text-emerald-200 space-y-1">
                  <p className="font-semibold">
                    {lang === 'ar'
                      ? 'محاكاة تعليمية: لم يتم حفظ أو إرسال أي كلمة مرور!'
                      : 'Training Feedback: Zero credentials were stored or transmitted.'}
                  </p>
                  <p className="text-slate-300">
                    {lang === 'ar'
                      ? 'في هجوم التصيد الحقيقي، كان المهاجم سيلتقط البيانات لأن الموقع يستخدم HTTP غير مشفر ونطاقاً مضللاً (verify-session.example.net).'
                      : 'On a real phishing site, submitting that form would have sent your dummy input to "verify-session.example.net" over unencrypted HTTP.'}
                  </p>
                </div>
              )}
            </form>
          </div>

          {/* Phishing Red Flags Explainer */}
          <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center gap-2 text-rose-400">
              <ShieldAlert className="w-5 h-5" />
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar' ? 'علامات التحذير في هذه المحاكاة' : 'Phishing Red Flags Demonstrated'}
              </h3>
            </div>

            <ul className="space-y-3 text-xs text-slate-300">
              <li className="p-3 rounded-lg bg-[#070b11] border border-slate-800">
                <strong className="text-slate-100 block mb-1">
                  {lang === 'ar' ? '1. غياب التشفير (http://)' : '1. Unencrypted HTTP Transport'}
                </strong>
                {lang === 'ar'
                  ? 'لا توجد شهادة HTTPS موثوقة، ما يعرض المدخلات للانكشاف عبر الشبكة.'
                  : 'Lacks TLS encryption and organizational identity certificate verification.'}
              </li>
              <li className="p-3 rounded-lg bg-[#070b11] border border-slate-800">
                <strong className="text-slate-100 block mb-1">
                  {lang === 'ar' ? '2. خداع النطاق الفرعي (Subdomain Spoofing)' : '2. Subdomain Brand Spoofing'}
                </strong>
                {lang === 'ar'
                  ? 'المالك الفعلي للرابط هو verify-session.example.net وليس example-bank.'
                  : 'The registered owner is verify-session.example.net, while "example-bank" is just a subdomain.'}
              </li>
              <li className="p-3 rounded-lg bg-[#070b11] border border-slate-800">
                <strong className="text-slate-100 block mb-1">
                  {lang === 'ar' ? '3. الاستعجال النفسي (Urgency)' : '3. Artificial Urgency Prompts'}
                </strong>
                {lang === 'ar'
                  ? 'تضغط صفحات التصيد على المستخدم بعبارات مثل "تحقق فوراً قبل إغلاق الحساب" لمنعه من التدقيق في شريط العنوان.'
                  : 'Phishing pages rush victims with fake account-suspension warnings so they skip inspecting the address bar.'}
              </li>
            </ul>
          </div>
        </div>
      )}

      {/* TAB 3: URL COMPARISON & EXERCISE */}
      {activeTab === 'comparison' && (
        <div className="space-y-6">
          <div className="rounded-xl border border-slate-800 bg-[#0b111a] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center gap-2">
              <Eye className="w-5 h-5 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar'
                  ? 'مقارنة أنماط الروابط الشرعية والمضللة'
                  : 'Side-by-Side URL Technique Comparison'}
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#070b11] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-5 py-3 font-medium">{lang === 'ar' ? 'النمط' : 'Pattern'}</th>
                    <th className="px-5 py-3 font-medium">{lang === 'ar' ? 'المثال' : 'Example URL'}</th>
                    <th className="px-5 py-3 font-medium">{lang === 'ar' ? 'المالك الحقيقي' : 'Actual Host'}</th>
                    <th className="px-5 py-3 font-medium">{lang === 'ar' ? 'التفسير' : 'Indicator'}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {URL_COMPARISON_EXAMPLES.map((row, idx) => (
                    <tr key={idx} className="hover:bg-slate-900/40">
                      <td className="px-5 py-3.5 font-medium text-slate-200 whitespace-nowrap">
                        {lang === 'ar' ? row.type.ar : row.type.en}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-cyan-300" dir="ltr">
                        {row.exampleUrl}
                      </td>
                      <td className="px-5 py-3.5 font-mono text-amber-300 whitespace-nowrap" dir="ltr">
                        {row.realTarget}
                      </td>
                      <td className="px-5 py-3.5 text-slate-400">
                        {lang === 'ar' ? row.indicator.ar : row.indicator.en}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Interactive Exercise */}
          <div className="rounded-xl border border-cyan-500/30 bg-[#0b131e] p-5 space-y-4">
            <div className="flex items-center justify-between gap-3">
              <h4 className="text-sm font-semibold text-cyan-300">
                {lang === 'ar' ? 'تمرين تفاعلي — تحديد المالك الحقيقي للرابط' : 'Interactive Exercise — Identify the True Domain Owner'}
              </h4>
              {exerciseCompleted && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400 font-medium">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>{lang === 'ar' ? 'مكتمل' : 'Completed'}</span>
                </span>
              )}
            </div>

            <p className="text-sm text-slate-200">
              {lang === 'ar' ? 'في الرابط التالي، من هو الخادم الفعلي الذي سيتصل به المتصفح؟' : 'In the URL below, which entity actually owns the destination server?'}
            </p>
            <p className="p-3 rounded bg-[#070b11] border border-slate-800 font-mono text-xs text-cyan-300 break-all" dir="ltr">
              https://paypal.com.account-check.verify-portal.example.org/login
            </p>

            <div className="space-y-2">
              {[
                { id: 'paypal', en: 'paypal.com (because it appears first)', ar: 'paypal.com (لأنه يظهر أولاً في اليسار)' },
                { id: 'rightmost', en: 'example.org (the rightmost registered domain before the path "/")', ar: 'example.org (النطاق المسجل الأخير قبل المسار "/")' },
                { id: 'account', en: 'account-check (because it is in the middle)', ar: 'account-check (لأنه في منتصف العنوان)' },
              ].map((opt) => (
                <label
                  key={opt.id}
                  className={`flex items-start gap-3 p-3 rounded-lg border text-xs cursor-pointer ${
                    quizChoice === opt.id
                      ? 'border-cyan-400 bg-cyan-500/10 text-slate-100'
                      : 'border-slate-800 bg-[#070b11] text-slate-300'
                  }`}
                >
                  <input
                    type="radio"
                    name="url-exercise"
                    value={opt.id}
                    checked={quizChoice === opt.id}
                    onChange={() => setQuizChoice(opt.id)}
                    className="mt-0.5 accent-cyan-400"
                  />
                  <span>{lang === 'ar' ? opt.ar : opt.en}</span>
                </label>
              ))}
            </div>

            <div className="flex items-center gap-4 flex-wrap">
              <button
                type="button"
                onClick={handleVerifyQuiz}
                className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-xs hover:bg-cyan-400 cursor-pointer"
              >
                {lang === 'ar' ? 'تحقق من الإجابة' : 'Verify Answer'}
              </button>
              {quizStatus === 'correct' && (
                <span className="text-xs text-emerald-400">
                  {lang === 'ar' ? 'صحيح! النطاق الأيمن قبل أول "/" هو المالك الحقيقي.' : 'Correct! Always read the registered domain right-to-left before the first "/".'}
                </span>
              )}
              {quizStatus === 'wrong' && (
                <span className="text-xs text-rose-400">
                  {lang === 'ar' ? 'حاول مجدداً — تذكر أن الأجزاء اليسرى مجرد نطاقات فرعية.' : 'Try again — everything to the left of the registered domain is just a subdomain.'}
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: PYTHON TOOL */}
      {activeTab === 'python' && <PythonToolPanel labId="url" lang={lang} onLog={(a, d) => onLog(a, d, 'info')} />}
    </div>
  );
}
