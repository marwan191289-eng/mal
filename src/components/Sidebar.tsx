import {
  CheckCircle2,
  Cpu,
  Download,
  Image as ImageIcon,
  Languages,
  Link2,
  RotateCcw,
  ShieldCheck,
  Smartphone,
  X,
} from 'lucide-react';
import { UI_COPY } from '../data/translations';
import { ExerciseProgress, LabId, Language } from '../types/cyberlab';

interface SidebarProps {
  activeLab: LabId;
  onSelectLab: (lab: LabId) => void;
  lang: Language;
  onToggleLang: (lang: Language) => void;
  progress: ExerciseProgress;
  onExportReport: () => void;
  onResetSimulation: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const LAB_ITEMS: { id: LabId; icon: typeof ImageIcon }[] = [
  { id: 'image', icon: ImageIcon },
  { id: 'url', icon: Link2 },
  { id: 'android', icon: Smartphone },
  { id: 'malware', icon: Cpu },
];

export function Sidebar({
  activeLab,
  onSelectLab,
  lang,
  onToggleLang,
  progress,
  onExportReport,
  onResetSimulation,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const completedCount = Object.values(progress).filter(Boolean).length;
  const pct = Math.round((completedCount / 4) * 100);

  const content = (
    <div
      className="flex flex-col h-full bg-[#080d14] border-e border-slate-800/90 text-slate-200"
      dir={lang === 'ar' ? 'rtl' : 'ltr'}
    >
      {/* Brand Block */}
      <div className="px-5 py-5 border-b border-slate-800/80 flex items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center shrink-0">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="min-w-0">
            <div className="font-display font-bold text-sm tracking-wide text-slate-100 truncate">
              {UI_COPY.brand}
            </div>
            <div className="text-[11px] text-slate-400 truncate">
              {lang === 'ar' ? 'مختبر الأمن السيبراني' : 'Educational SOC'}
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation"
          className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-slate-100 cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation */}
      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-6">
        <div className="space-y-1">
          <p className="px-3 pb-1.5 text-[11px] font-medium text-slate-400">
            {lang === 'ar' ? 'المختبرات التعليمية (4)' : 'Interactive Laboratories'}
          </p>
          {LAB_ITEMS.map((item, idx) => {
            const Icon = item.icon;
            const active = activeLab === item.id;
            const done = progress[item.id];
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectLab(item.id);
                  onCloseMobile();
                }}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-xs font-medium transition-colors text-start cursor-pointer ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                    : 'text-slate-300 hover:bg-slate-900/70 hover:text-slate-100 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-emerald-400' : 'text-cyan-400/80'}`} />
                  <span className="truncate">
                    0{idx + 1}. {UI_COPY.nav[item.id][lang]}
                  </span>
                </span>
                {done && <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />}
              </button>
            );
          })}
        </div>

        {/* Learning Progress Tracker */}
        <div className="mx-1 rounded-xl border border-slate-800 bg-[#0b111a] p-4 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-300">{UI_COPY.global.learningProgress[lang]}</span>
            <span className="font-mono tabular-nums text-emerald-400 font-semibold" dir="ltr">
              {completedCount}/4 · {pct}%
            </span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-emerald-400 to-cyan-400 transition-all"
              style={{ width: `${Math.max(4, pct)}%` }}
            />
          </div>
          <p className="text-[11px] text-slate-400">
            {completedCount} / 4 {UI_COPY.global.exercisesCompleted[lang]}
          </p>
        </div>

        {/* Language Switcher */}
        <div className="mx-1 rounded-xl border border-slate-800 bg-[#0b111a] p-3 space-y-2">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Languages className="w-3.5 h-3.5 text-cyan-400" />
            <span>{lang === 'ar' ? 'لغة الشرح والواجهة' : 'Interface Language'}</span>
          </div>
          <div className="grid grid-cols-2 gap-1 p-1 rounded-lg bg-[#070b11] border border-slate-800">
            <button
              type="button"
              onClick={() => onToggleLang('ar')}
              className={`py-1.5 rounded text-xs font-medium transition-colors cursor-pointer ${
                lang === 'ar'
                  ? 'bg-emerald-500/20 text-emerald-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              العربية
            </button>
            <button
              type="button"
              onClick={() => onToggleLang('en')}
              className={`py-1.5 rounded text-xs font-medium transition-colors cursor-pointer ${
                lang === 'en'
                  ? 'bg-cyan-500/20 text-cyan-300'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              English
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Actions */}
      <div className="p-3 border-t border-slate-800/80 space-y-2">
        <button
          type="button"
          onClick={onExportReport}
          className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 transition-colors whitespace-nowrap cursor-pointer"
        >
          <Download className="w-3.5 h-3.5 shrink-0" />
          <span>{UI_COPY.global.exportReport[lang]}</span>
        </button>
        <button
          type="button"
          onClick={onResetSimulation}
          className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg border border-slate-700/80 bg-[#0b111a] text-xs font-medium text-slate-300 hover:border-rose-500/50 hover:text-rose-300 transition-colors whitespace-nowrap cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5 shrink-0" />
          <span>{UI_COPY.global.resetSim[lang]}</span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-72 shrink-0 h-screen sticky top-0">{content}</aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={onCloseMobile} />
          <div className="relative z-10 w-72 max-w-[85vw] h-full">{content}</div>
        </div>
      )}
    </>
  );
}
