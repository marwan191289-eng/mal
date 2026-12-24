import { LocalizedText } from '../data/translations';

export type SocEventCategory =
  | 'file_activity'
  | 'process_behavior'
  | 'failed_logins'
  | 'network_connection'
  | 'app_permissions';

export interface SocSimulatedEvent {
  id: string;
  timestamp: string;
  host: string;
  category: SocEventCategory;
  processName: string;
  summary: LocalizedText;
  technicalDetail: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  suspicious: boolean;
  matchedRuleId?: string;
  matchedRuleName?: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  category: SocEventCategory;
  enabled: boolean;
  severity: 'medium' | 'high' | 'critical';
  conditionSummary: string;
  description: LocalizedText;
}

export const INITIAL_DETECTION_RULES: DetectionRule[] = [
  {
    id: 'RULE-FILE-01',
    name: 'Rapid Bulk File Rename Pattern',
    category: 'file_activity',
    enabled: true,
    severity: 'critical',
    conditionSummary: 'file.rename_rate > 30/min AND ext == ".locked_sim"',
    description: {
      en: 'Detects simulated ransomware-like mass extension renaming in user document folders.',
      ar: 'يكتشف أنماط إعادة التسمية الجماعية السريعة للملفات (سلوك مشابه لـ Ransomware) في بيئة المحاكاة.',
    },
  },
  {
    id: 'RULE-PROC-02',
    name: 'Encoded Command Interpreter Child Process',
    category: 'process_behavior',
    enabled: true,
    severity: 'high',
    conditionSummary: 'parent in [calc_sim, doc_viewer] AND child == shell_sim -enc',
    description: {
      en: 'Flags unexpected command-shell spawning from benign productivity applications.',
      ar: 'يرصد تشغيل مفسر الأوامر ببيانات مشفرة من تطبيقات مكتبية غير معتادة على ذلك.',
    },
  },
  {
    id: 'RULE-AUTH-03',
    name: 'Repeated Authentication Failure Burst',
    category: 'failed_logins',
    enabled: true,
    severity: 'medium',
    conditionSummary: 'auth.failures >= 10 within 60s from single TEST-NET IP',
    description: {
      en: 'Identifies simulated credential-stuffing or brute-force login attempts.',
      ar: 'يرصد محاولات الدخول الفاشلة المتكررة (Brute-Force Simulation) ضد حسابات الخادم الوهمي.',
    },
  },
  {
    id: 'RULE-NET-04',
    name: 'Unusual Outbound Beaconing Port',
    category: 'network_connection',
    enabled: true,
    severity: 'high',
    conditionSummary: 'dst_ip in RFC5737_TESTNET AND dst_port in [4444, 8443]',
    description: {
      en: 'Detects simulated periodic outbound connections to unverified external endpoints.',
      ar: 'يكتشف محاولات الاتصال الصادرة الدورية نحو منافذ غير قياسية في عناوين اختبارية.',
    },
  },
  {
    id: 'RULE-PERM-05',
    name: 'Privilege / Accessibility Abuse Indicator',
    category: 'app_permissions',
    enabled: true,
    severity: 'high',
    conditionSummary: 'app.permission_change == "ACCESSIBILITY_SIM" without user_prompt',
    description: {
      en: 'Alerts when a simulated utility app requests elevated device or contact access silently.',
      ar: 'ينبه عند طلب تطبيق خدمي صلاحيات موسعة أو وصولاً غير مبرر للبيانات في الخلفية.',
    },
  },
];

interface FictionalEventTemplate {
  category: SocEventCategory;
  host: string;
  processName: string;
  summary: LocalizedText;
  technicalDetail: string;
  suspicious: boolean;
  baseSeverity: 'low' | 'medium' | 'high' | 'critical';
}

const EVENT_TEMPLATES: FictionalEventTemplate[] = [
  {
    category: 'file_activity',
    host: 'WS-FINANCE-04.sim.local',
    processName: 'doc_indexer_sim.exe',
    summary: {
      en: 'Routine read-only indexing of fictional quarterly archive',
      ar: 'فهرسة روتينية للقراءة فقط في مجلد الأرشيف الوهمي',
    },
    technicalDetail: 'action=READ path=/sim_docs/q4_summary.txt bytes=4096 status=BENIGN',
    suspicious: false,
    baseSeverity: 'low',
  },
  {
    category: 'file_activity',
    host: 'WS-FINANCE-04.sim.local',
    processName: 'unknown_updater_sim.bin',
    summary: {
      en: 'Simulated rapid rename of 48 dummy files to .locked_sim',
      ar: 'محاكاة إعادة تسمية سريعة لـ 48 ملفاً وهمياً بالامتداد .locked_sim',
    },
    technicalDetail: 'action=RENAME count=48 rate=42/min target=/sim_sandbox/*.locked_sim',
    suspicious: true,
    baseSeverity: 'critical',
  },
  {
    category: 'process_behavior',
    host: 'WS-ENG-11.sim.local',
    processName: 'invoice_preview_sim.exe',
    summary: {
      en: 'Document viewer spawned encoded shell simulation process',
      ar: 'عارض مستندات أطلق عملية طرفية وهمية بمعاملات مشفرة',
    },
    technicalDetail: 'parent=invoice_preview_sim.exe child=shell_sim.exe args="-enc ZHVtbXlfc2FmZV90ZXh0"',
    suspicious: true,
    baseSeverity: 'high',
  },
  {
    category: 'failed_logins',
    host: 'AUTH-GW-01.sim.local',
    processName: 'sshd_sim',
    summary: {
      en: '14 consecutive failed SSH logins for fictional user "ops_admin"',
      ar: '14 محاولة دخول SSH فاشلة متتالية للمستخدم الوهمي "ops_admin"',
    },
    technicalDetail: 'src=203.0.113.88 (TEST-NET-3) user=ops_admin failures=14 window=38s',
    suspicious: true,
    baseSeverity: 'medium',
  },
  {
    category: 'network_connection',
    host: 'WS-ENG-11.sim.local',
    processName: 'browser_sim.exe',
    summary: {
      en: 'Standard HTTPS connection to internal educational mirror',
      ar: 'اتصال HTTPS قياسي بالخادم التعليمي الداخلي',
    },
    technicalDetail: 'dst=192.0.2.10 (TEST-NET-1) port=443 proto=TLS1.3 status=ALLOW',
    suspicious: false,
    baseSeverity: 'low',
  },
  {
    category: 'network_connection',
    host: 'WS-HR-02.sim.local',
    processName: 'helper_daemon_sim',
    summary: {
      en: 'Unexpected outbound beacon attempt to port 4444',
      ar: 'محاولة اتصال صادرة غير متوقعة نحو المنفذ 4444',
    },
    technicalDetail: 'dst=198.51.100.77 (TEST-NET-2) port=4444 interval=15s bytes=128',
    suspicious: true,
    baseSeverity: 'high',
  },
  {
    category: 'app_permissions',
    host: 'ANDROID-EMU-07',
    processName: 'com.sim.flashlight.ultra',
    summary: {
      en: 'Simulated utility app queried contacts & accessibility service',
      ar: 'تطبيق مصباح محاكى حاول الوصول إلى جهات الاتصال وخدمة Accessibility',
    },
    technicalDetail: 'pkg=com.sim.flashlight.ultra perm=READ_CONTACTS+ACCESSIBILITY_SIM screen=LOCKED',
    suspicious: true,
    baseSeverity: 'high',
  },
];

export function evaluateEventAgainstRules(
  event: Omit<SocSimulatedEvent, 'matchedRuleId' | 'matchedRuleName' | 'severity'> & {
    baseSeverity: SocSimulatedEvent['severity'];
  },
  rules: DetectionRule[]
): SocSimulatedEvent {
  if (!event.suspicious) {
    return {
      ...event,
      severity: event.baseSeverity,
    };
  }

  const matched = rules.find((r) => r.enabled && r.category === event.category);
  if (matched) {
    return {
      ...event,
      severity: matched.severity,
      matchedRuleId: matched.id,
      matchedRuleName: matched.name,
    };
  }

  return {
    ...event,
    severity: event.baseSeverity,
  };
}

export function generateNextSimulatedEvent(
  rules: DetectionRule[],
  forcedCategory?: SocEventCategory
): SocSimulatedEvent {
  const pool = forcedCategory
    ? EVENT_TEMPLATES.filter((t) => t.category === forcedCategory && t.suspicious)
    : EVENT_TEMPLATES;
  const template = pool[Math.floor(Math.random() * pool.length)] || EVENT_TEMPLATES[0];

  const baseEvent = {
    id: `EVT-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
    timestamp: new Date().toLocaleTimeString('en-GB', { hour12: false }),
    host: template.host,
    category: template.category,
    processName: template.processName,
    summary: template.summary,
    technicalDetail: template.technicalDetail,
    suspicious: template.suspicious,
    baseSeverity: template.baseSeverity,
  };

  return evaluateEventAgainstRules(baseEvent, rules);
}

export interface ThreatClassificationInfo {
  id: 'trojan' | 'spyware' | 'ransomware' | 'worm' | 'adware';
  name: string;
  mechanism: LocalizedText;
  indicators: LocalizedText;
  defense: LocalizedText;
}

export const THREAT_CLASSIFICATIONS: ThreatClassificationInfo[] = [
  {
    id: 'trojan',
    name: 'Trojan',
    mechanism: {
      en: 'Disguises itself inside a seemingly useful or legitimate program (such as a cracked installer or utility app) to trick users into running it.',
      ar: 'يتنكر داخل برنامج يبدو مفيداً أو شرعياً (مثل أداة مجانية أو أداة تثبيت) لخداع المستخدم لتشغيله.',
    },
    indicators: {
      en: 'Unexpected child processes, unsigned binaries, and permission mismatches relative to the stated app purpose.',
      ar: 'تشغيل عمليات فرعية غير متوقعة، ملفات غير موقعة رقمياً، أو طلب صلاحيات لا تتناسب مع وظيفة التطبيق.',
    },
    defense: {
      en: 'Verify cryptographic signatures (SHA-256), download only from official repositories, and enforce least-privilege accounts.',
      ar: 'التحقق من البصمة الرقمية (SHA-256)، التحميل من المتاجر الرسمية فقط، وتطبيق مبدأ أقل الصلاحيات (Least Privilege).',
    },
  },
  {
    id: 'spyware',
    name: 'Spyware',
    mechanism: {
      en: 'Operates silently in the background to monitor user activity, capture keystrokes, or collect contacts, location, and browsing history.',
      ar: 'يعمل بصمت في الخلفية لمراقبة نشاط المستخدم أو جمع جهات الاتصال والموقع وسجل الاستخدام.',
    },
    indicators: {
      en: 'Periodic small outbound network beacons, background microphone/location access while screen is locked.',
      ar: 'إرسال بيانات صغيرة بشكل دوري في الخلفية، أو الوصول للميكروفون والموقع أثناء قفل الشاشة.',
    },
    defense: {
      en: 'Audit OS privacy dashboards, inspect outbound firewall logs, and revoke unnecessary background permissions.',
      ar: 'مراجعة لوحة الخصوصية في النظام، مراقبة الاتصالات الصادرة، وإلغاء صلاحيات الخلفية غير الضرورية.',
    },
  },
  {
    id: 'ransomware',
    name: 'Ransomware',
    mechanism: {
      en: 'Encrypts or locks user and organizational files rapidly, then demands payment in exchange for a decryption key.',
      ar: 'يقوم بتشفير ملفات المستخدم أو المؤسسة بسرعة كبيرة ثم يطلب فدية مالية مقابل مفتاح فك التشفير.',
    },
    indicators: {
      en: 'High-volume file rename/modify bursts, unfamiliar file extensions appended across directories, and backup deletion attempts.',
      ar: 'تعديل أو إعادة تسمية أعداد كبيرة من الملفات خلال ثوانٍ، ظهور امتدادات غريبة، ومحاولات تعطيل النسخ الاحتياطي.',
    },
    defense: {
      en: 'Maintain immutable offline backups (3-2-1 rule), segment networks, and configure behavioral EDR file-rate alerts.',
      ar: 'الاحتفاظ بنسخ احتياطية معزولة (قاعدة 3-2-1)، عزل الشبكة، وتفعيل تنبيهات السلوك غير الطبيعي للملفات.',
    },
  },
  {
    id: 'worm',
    name: 'Worm',
    mechanism: {
      en: 'Self-replicates across networks by exploiting unpatched services or weak credentials without requiring user interaction.',
      ar: 'ينسخ نفسه وينتشر تلقائياً عبر الشبكات مستغلاً ثغرات غير محدثة أو كلمات مرور ضعيفة دون تدخل المستخدم.',
    },
    indicators: {
      en: 'Sudden internal port scanning spikes (SMB/SSH/RDP), lateral authentication failures, and bandwidth saturation.',
      ar: 'ارتفاع مفاجئ في مسح المنافذ الداخلية، محاولات تسجيل دخول متكررة بين الأجهزة، وزيادة غير مبررة في حركة الشبكة.',
    },
    defense: {
      en: 'Apply timely security patches, disable unused network ports, and enforce internal network micro-segmentation.',
      ar: 'تطبيق التحديثات الأمنية دورياً، إغلاق المنافذ غير المستخدمة، وتقسيم الشبكة الداخلية (Segmentation).',
    },
  },
  {
    id: 'adware',
    name: 'Adware',
    mechanism: {
      en: 'Injects intrusive advertisements, browser redirects, or deceptive notification pop-ups to generate illicit ad revenue.',
      ar: 'يعرض إعلانات مزعجة أو يعيد توجيه المتصفح أو يرسل إشعارات مضللة لتحقيق أرباح إعلانية غير مشروعة.',
    },
    indicators: {
      en: 'Changed default search engine, unwanted browser extensions, and spam push notifications.',
      ar: 'تغيير محرك البحث الافتراضي، ظهور إضافات متصفح مجهولة، وإشعارات نظام مزيفة متكررة.',
    },
    defense: {
      en: 'Review installed browser extensions, disable suspicious notification permissions, and avoid bundled installers.',
      ar: 'مراجعة إضافات المتصفح، حظر إشعارات المواقع المشبوهة، وتجنب حزم التثبيت المجمعة.',
    },
  },
];

export interface IrTrainingPhase {
  phase: 'Detection' | 'Investigation' | 'Containment' | 'Recovery' | 'Prevention';
  title: LocalizedText;
  objective: LocalizedText;
  scenarioQuestion: LocalizedText;
  options: { id: string; label: LocalizedText; correct: boolean }[];
}

export const IR_TRAINING_PHASES: IrTrainingPhase[] = [
  {
    phase: 'Detection',
    title: { en: '1. Detection', ar: '1. الاكتشاف (Detection)' },
    objective: {
      en: 'Spot anomalous telemetry early using SIEM rules and baseline deviations before widespread impact.',
      ar: 'رصد الأنشطة الشاذة مبكراً عبر قواعد SIEM ومؤشرات الانحراف عن السلوك الطبيعي.',
    },
    scenarioQuestion: {
      en: 'Alert RULE-FILE-01 fires on WS-FINANCE-04 (48 dummy files renamed). What is your immediate first step?',
      ar: 'ظهر تنبيه RULE-FILE-01 على الجهاز WS-FINANCE-04. ما هي الخطوة الأولى الصحيحة؟',
    },
    options: [
      {
        id: 'triage',
        label: {
          en: 'Triage the alert, verify host/process context, and log an incident ticket',
          ar: 'فرز التنبيه والتحقق من تفاصيل الجهاز والعملية وفتح سجل حادثة',
        },
        correct: true,
      },
      {
        id: 'ignore',
        label: {
          en: 'Delete the log alert so the dashboard looks clean',
          ar: 'حذف التنبيه من السجل لتبدو لوحة المراقبة نظيفة',
        },
        correct: false,
      },
    ],
  },
  {
    phase: 'Investigation',
    title: { en: '2. Investigation', ar: '2. التحقيق (Investigation)' },
    objective: {
      en: 'Trace root cause: identify parent process, SHA-256 hash, patient-zero vector, and lateral scope.',
      ar: 'تتبع السبب الجذري: تحديد العملية الأب وبصمة SHA-256 ونقطة البداية ونطاق الانتشار.',
    },
    scenarioQuestion: {
      en: 'Which artifact best confirms whether the suspicious binary appeared on other workstations?',
      ar: 'ما هو المؤشر الأفضل للتحقق من وجود الملف المشتبه به على أجهزة أخرى؟',
    },
    options: [
      {
        id: 'hash',
        label: {
          en: 'Search the SIEM/EDR for the file SHA-256 hash and parent process tree',
          ar: 'البحث في سجلات SIEM/EDR عن بصمة SHA-256 وشجرة العمليات الأب',
        },
        correct: true,
      },
      {
        id: 'wallpaper',
        label: {
          en: 'Check the desktop wallpaper resolution on the host',
          ar: 'فحص دقة خلفية الشاشة على الجهاز',
        },
        correct: false,
      },
    ],
  },
  {
    phase: 'Containment',
    title: { en: '3. Containment', ar: '3. الاحتواء (Containment)' },
    objective: {
      en: 'Stop spread immediately without destroying volatile forensic evidence needed for analysis.',
      ar: 'إيقاف الانتشار فوراً دون تدمير الأدلة الرقمية اللازمة للتحليل.',
    },
    scenarioQuestion: {
      en: 'WS-FINANCE-04 shows active outbound C2 simulation beacons. What contains the threat safely?',
      ar: 'يُظهر الجهاز اتصالاً صادراً مشبوهاً نشطاً. ما الإجراء الصحيح للاحتواء؟',
    },
    options: [
      {
        id: 'isolate',
        label: {
          en: 'Network-isolate the affected host via EDR/VLAN and revoke active session tokens',
          ar: 'عزل الجهاز شبكياً عبر EDR/VLAN وإلغاء جلسات الدخول النشطة',
        },
        correct: true,
      },
      {
        id: 'format',
        label: {
          en: 'Immediately wipe all servers in the organization before scoping',
          ar: 'مسح جميع خوادم المؤسسة فوراً قبل تحديد نطاق الإصابة',
        },
        correct: false,
      },
    ],
  },
  {
    phase: 'Recovery',
    title: { en: '4. Recovery', ar: '4. التعافي (Recovery)' },
    objective: {
      en: 'Restore verified clean backups, patch the entry vulnerability, and monitor closely before reconnecting.',
      ar: 'استعادة النسخ الاحتياطية النظيفة وسد الثغرة ومراقبة الجهاز قبل إعادته للشبكة.',
    },
    scenarioQuestion: {
      en: 'Before rejoining WS-FINANCE-04 to production, what must be verified?',
      ar: 'قبل إعادة الجهاز WS-FINANCE-04 إلى الشبكة الإنتاجية، ما الذي يجب التأكد منه؟',
    },
    options: [
      {
        id: 'clean-restore',
        label: {
          en: 'Clean OS/backup restoration, patched vulnerabilities, rotated credentials, and clean scan',
          ar: 'استعادة من نسخة نظيفة، تطبيق التحديثات، تدوير كلمات المرور، وفحص أمني شامل',
        },
        correct: true,
      },
      {
        id: 'rename-back',
        label: {
          en: 'Simply rename the affected files manually and plug the cable back in',
          ar: 'إعادة تسمية الملفات يدوياً وإعادة توصيل الشبكة فقط',
        },
        correct: false,
      },
    ],
  },
  {
    phase: 'Prevention',
    title: { en: '5. Prevention', ar: '5. الوقاية (Prevention)' },
    objective: {
      en: 'Turn lessons learned into stronger detection rules, user phishing awareness, and least-privilege controls.',
      ar: 'تحويل الدروس المستفادة إلى قواعد كشف أقوى وتوعية المستخدمين وتطبيق أقل الصلاحيات.',
    },
    scenarioQuestion: {
      en: 'How should the SOC team reduce the chance of a repeat incident?',
      ar: 'كيف يقلل فريق SOC احتمالية تكرار الحادثة مستقبلاً؟',
    },
    options: [
      {
        id: 'harden',
        label: {
          en: 'Update SIEM detection rules, enforce MFA, verify offline backups, and run phishing drills',
          ar: 'تحديث قواعد الكشف، تفعيل MFA، اختبار النسخ الاحتياطي، وإجراء تدريبات توعوية',
        },
        correct: true,
      },
      {
        id: 'disable-alerts',
        label: {
          en: 'Turn off SIEM logging to save disk space',
          ar: 'إيقاف تسجيل الأحداث في SIEM لتوفير المساحة',
        },
        correct: false,
      },
    ],
  },
];
