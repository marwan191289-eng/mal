import { Language } from '../types/cyberlab';

export interface LocalizedText {
  en: string;
  ar: string;
}

export const t = (text: LocalizedText, lang: Language): string => text[lang];

export const UI_COPY = {
  brand: 'CYBER LAB X',
  subtitle: {
    en: 'Local Educational Security Operations Sandbox',
    ar: 'بيئة تدريب محلية وآمنة للأمن السيبراني (SOC Sandbox)',
  },
  nav: {
    image: { en: 'Image Security Lab', ar: 'مختبر أمن الصور (Image Lab)' },
    url: { en: 'URL Security Lab', ar: 'مختبر أمن الروابط (URL Lab)' },
    android: { en: 'Android Security Lab', ar: 'مختبر أمن أندرويد (Android Lab)' },
    malware: { en: 'Malware Analysis Lab', ar: 'مختبر تحليل البرمجيات الخبيثة (SOC)' },
  },
  shortNav: {
    image: { en: 'Image Lab', ar: 'أمن الصور' },
    url: { en: 'URL Lab', ar: 'أمن الروابط' },
    android: { en: 'Android Lab', ar: 'أمن أندرويد' },
    malware: { en: 'Malware SOC', ar: 'تحليل البرمجيات' },
  },
  global: {
    learningProgress: { en: 'Learning Progress', ar: 'تقدم التعلّم' },
    exercisesCompleted: { en: 'exercises completed', ar: 'تمارين مكتملة' },
    activityTerminal: { en: 'SOC Activity Terminal', ar: 'سجل نشاط العمليات الأمنية (Activity Log)' },
    securityAlerts: { en: 'Security Alerts', ar: 'التنبيهات الأمنية (Alerts)' },
    exportReport: { en: 'Export JSON Report', ar: 'تصدير التقرير (JSON)' },
    resetSim: { en: 'Reset Simulation', ar: 'إعادة ضبط المحاكاة' },
    isolatedBadge: { en: 'Local Browser Sandbox · Zero External Transmission', ar: 'محاكاة محلية في المتصفح · لا يتم إرسال أي بيانات خارجياً' },
    clearLogs: { en: 'Clear Log', ar: 'مسح السجل' },
    acknowledgeAll: { en: 'Acknowledge All', ar: 'تأكيد قراءة الكل' },
    noAlerts: { en: 'No active alerts triggered yet. Interact with any lab to observe detections.', ar: 'لا توجد تنبيهات نشطة حالياً. تفاعل مع المختبرات لمراقبة الاكتشافات.' },
    exerciseComplete: { en: 'Exercise Completed', ar: 'تم إكمال التمرين بنجاح' },
    exercisePrompt: { en: 'Interactive Learning Exercise', ar: 'تمرين تعليمي تفاعلي' },
    checkAnswer: { en: 'Verify Answer', ar: 'تحقق من الإجابة' },
    tryAgain: { en: 'Not quite right — review the clues above and try again.', ar: 'الإجابة غير دقيقة — راجع المؤشرات أعلاه وحاول مجدداً.' },
    correctFeedback: { en: 'Correct! Lab exercise recorded in your Learning Progress Tracker.', ar: 'إجابة صحيحة! تم تسجيل إتمام التمرين في متتبع التعلّم.' },
  },
} as const;
