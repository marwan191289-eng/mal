import { Bell, Menu } from 'lucide-react';
import { UI_COPY } from '../data/translations';
import { LabId, Language } from '../types/cyberlab';

interface TopBarProps {
  activeLab: LabId;
  onSelectLab: (lab: LabId) => void;
  lang: Language;
  unreadAlerts: number;
  onToggleTerminal: () => void;
  onOpenMobileMenu: () => void;
}

const NAV_IDS: LabId[] = ['image', 'url', 'android', 'malware'];

export function TopBar({
  activeLab,
  onSelectLab,
  lang,
  unreadAlerts,
  onToggleTerminal,
  onOpenMobileMenu,
}: TopBarProps) {
  return (
    <header
      className="sticky top-0 z-30 flex items-center justify-between gap-8 px-4 sm:px-6 py-3.5 bg-[#060a10]/95 backdrop-blur border-b border-slate-800/90"
      dir={lang === 'ar' ? 'rtl' : 'ltr'}
    >
      {/* Zone 1: Brand Title (single line) */}
      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden p-1.5 rounded-lg border border-slate-800 text-slate-300 hover:text-white cursor-pointer"
        >
          <Menu className="w-4 h-4" />
        </button>
        <span className="font-display text-base font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0">
          {UI_COPY.brand}
        </span>
      </div>

      {/* Zone 2: 4 concise single-line nav links */}
      <nav className="hidden md:flex items-center gap-6 text-xs font-medium">
        {NAV_IDS.map((id) => {
          const active = activeLab === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onSelectLab(id)}
              className={`whitespace-nowrap shrink-0 py-1 border-b-2 transition-colors cursor-pointer ${
                active
                  ? 'border-emerald-400 text-emerald-300'
                  : 'border-transparent text-slate-400 hover:text-slate-100'
              }`}
            >
              {UI_COPY.shortNav[id][lang]}
            </button>
          );
        })}
      </nav>

      {/* Zone 3: 1 primary action */}
      <div className="shrink-0">
        <button
          type="button"
          onClick={onToggleTerminal}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-[#0b111a] text-xs font-medium text-slate-200 hover:border-cyan-400/60 hover:text-cyan-300 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Bell className={`w-3.5 h-3.5 ${unreadAlerts > 0 ? 'text-amber-400' : 'text-cyan-400'}`} />
          <span>{UI_COPY.global.securityAlerts[lang]}</span>
          <span className="font-mono tabular-nums text-emerald-400" dir="ltr">
            ({unreadAlerts})
          </span>
        </button>
      </div>
    </header>
  );
}
