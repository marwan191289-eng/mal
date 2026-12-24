import { LocalizedText } from '../data/translations';

export interface UrlHeuristicFinding {
  id: string;
  weight: number;
  severity: 'low' | 'medium' | 'high';
  title: LocalizedText;
  explanation: LocalizedText;
  matchedValue?: string;
}

export interface UrlAnalysisResult {
  valid: boolean;
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  subdomains: string[];
  registeredDomain: string;
  port: string;
  pathAndQuery: string;
  length: number;
  isIpAddress: boolean;
  hasSuspiciousChars: boolean;
  score: number; // 0 to 100
  riskLevel: 'low' | 'moderate' | 'high' | 'critical';
  findings: UrlHeuristicFinding[];
  error?: string;
}

const BRAND_KEYWORDS = [
  'paypal',
  'microsoft',
  'google',
  'apple',
  'amazon',
  'netflix',
  'bank',
  'chase',
  'wellsfargo',
  'office365',
  'icloud',
  'dropbox',
  'login',
  'signin',
  'verify',
  'security',
  'account',
  'update',
];

const TYPOSQUAT_PATTERNS: { regex: RegExp; target: string }[] = [
  { regex: /paypa[1l!]/i, target: 'paypal' },
  { regex: /micros[0o]ft|rnicrosoft/i, target: 'microsoft' },
  { regex: /g[0o]{2}gle|go0gle/i, target: 'google' },
  { regex: /app[1l]e/i, target: 'apple' },
  { regex: /arnazon|amaz[0o]n/i, target: 'amazon' },
];

export const URL_PRESETS: {
  id: string;
  label: LocalizedText;
  category: LocalizedText;
  url: string;
}[] = [
  {
    id: 'legit',
    label: { en: 'Standard HTTPS Portal', ar: 'بوابة HTTPS قياسية' },
    category: { en: 'Legitimate Pattern', ar: 'نمط شرعي' },
    url: 'https://portal.university-example.edu/student/dashboard',
  },
  {
    id: 'lookalike',
    label: { en: 'Lookalike Typosquatting', ar: 'نطاق مقلّد (Typosquatting)' },
    category: { en: 'Lookalike Domain', ar: 'نطاق مشابه مضلل' },
    url: 'http://paypa1-security-check.example.com/auth/login',
  },
  {
    id: 'subdomain',
    label: { en: 'Misleading Subdomains', ar: 'نطاقات فرعية مضللة' },
    category: { en: 'Subdomain Spoofing', ar: 'تزييف النطاق الفرعي' },
    url: 'https://microsoft.com.account-verify.session-portal.example.net/signin',
  },
  {
    id: 'ip-url',
    label: { en: 'Raw IPv4 + Encoded Path', ar: 'عنوان IP مباشر مع ترميز مشبوه' },
    category: { en: 'IP-Based & Encoded', ar: 'عنوان IP وترميز' },
    url: 'http://198.51.100.42:8080/login?redirect=%68%74%74%70%3a%2f%2fverify-user.example&token=session_9948271625341827364518273645',
  },
  {
    id: 'at-trick',
    label: { en: 'Userinfo (@) & Punycode', ar: 'خدعة @ وترميز Punycode' },
    category: { en: 'Suspicious Characters', ar: 'رموز وعناوين خادعة' },
    url: 'https://secure-bank.example@xn--pple-43d.example.org/confirm-credentials',
  },
];

export const URL_COMPARISON_EXAMPLES: {
  type: LocalizedText;
  exampleUrl: string;
  realTarget: string;
  indicator: LocalizedText;
}[] = [
  {
    type: { en: 'Legitimate Domain', ar: 'نطاق شرعي' },
    exampleUrl: 'https://accounts.google.com/signin',
    realTarget: 'google.com',
    indicator: {
      en: 'Registered domain directly before the first "/" is the authentic organization.',
      ar: 'النطاق المسجل (Registered Domain) قبل أول "/" يعود فعلاً للمؤسسة الأصلية.',
    },
  },
  {
    type: { en: 'Lookalike Domain (Typosquatting / Homoglyph)', ar: 'نطاق مقلّد (Typosquatting / Homoglyph)' },
    exampleUrl: 'https://g00gle-verify.example.com/login',
    realTarget: 'example.com',
    indicator: {
      en: 'Substitutes "0" for "o" or mixes Cyrillic glyphs (xn-- Punycode) to fool visual inspection.',
      ar: 'يستبدل الرقم "0" بحرف "o" أو يستخدم حروفاً متشابهة شكلاً (Homoglyphs / Punycode) لخداع العين.',
    },
  },
  {
    type: { en: 'Misleading Subdomains', ar: 'نطاقات فرعية مضللة (Subdomains)' },
    exampleUrl: 'https://paypal.com.billing-update.example.net/auth',
    realTarget: 'example.net',
    indicator: {
      en: 'Attackers place trusted brand names on the left; only the rightmost domain before "/" owns the site.',
      ar: 'يضع المهاجم اسم العلامة الموثوقة على اليسار كنطاق فرعي، بينما المالك الحقيقي هو النطاق الأخير على اليمين.',
    },
  },
  {
    type: { en: 'Encoded Characters & @ Obfuscation', ar: 'الترميز المئوي وخدعة الرمز @' },
    exampleUrl: 'https://trusted-bank.example@192.0.2.55/%6c%6f%67%69%6e',
    realTarget: '192.0.2.55',
    indicator: {
      en: 'Everything before "@" is treated as username info; the browser actually connects to what follows "@".',
      ar: 'كل ما قبل "@" يُعامل كبيانات مستخدم، والمتصفح يتصل فعلياً بالعنوان الذي يلي "@" مباشرة.',
    },
  },
];

function isIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

export function analyzeUrl(rawInput: string): UrlAnalysisResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalizedUrl: '',
      protocol: '',
      hostname: '',
      subdomains: [],
      registeredDomain: '',
      port: '',
      pathAndQuery: '',
      length: 0,
      isIpAddress: false,
      hasSuspiciousChars: false,
      score: 0,
      riskLevel: 'low',
      findings: [],
      error: 'Please enter a URL to inspect.',
    };
  }

  // Reject dangerous pseudo-schemes safely without executing
  if (/^(javascript|data|vbscript):/i.test(trimmed)) {
    return {
      valid: true,
      normalizedUrl: trimmed,
      protocol: trimmed.split(':')[0].toLowerCase() + ':',
      hostname: '(none — script/data URI)',
      subdomains: [],
      registeredDomain: '(none)',
      port: '',
      pathAndQuery: trimmed,
      length: trimmed.length,
      isIpAddress: false,
      hasSuspiciousChars: true,
      score: 95,
      riskLevel: 'critical',
      findings: [
        {
          id: 'dangerous-scheme',
          weight: 95,
          severity: 'high',
          title: { en: 'Executable / Non-HTTP URI Scheme', ar: 'مخطط رابط تنفيذي غير قياسي' },
          explanation: {
            en: 'Schemes like javascript: or data: can execute code or render spoofed content directly in the browser.',
            ar: 'مخططات مثل javascript: أو data: قد تُستخدم لتنفيذ شيفرة أو عرض محتوى مزيف دون الاتصال بخادم موثوق.',
          },
          matchedValue: trimmed.split(':')[0],
        },
      ],
    };
  }

  const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `http://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      normalizedUrl: trimmed,
      protocol: '',
      hostname: '',
      subdomains: [],
      registeredDomain: '',
      port: '',
      pathAndQuery: '',
      length: trimmed.length,
      isIpAddress: false,
      hasSuspiciousChars: false,
      score: 0,
      riskLevel: 'low',
      findings: [],
      error: 'Invalid URL syntax. Provide a well-formed URL such as https://example.com/login.',
    };
  }

  const findings: UrlHeuristicFinding[] = [];
  const hostname = parsed.hostname.toLowerCase();
  const hostParts = hostname.split('.').filter(Boolean);
  const ipDetected = isIpv4(hostname) || hostname.startsWith('[') || /^\d+$/.test(hostname);

  const registeredDomain =
    ipDetected || hostParts.length < 2 ? hostname : hostParts.slice(-2).join('.');
  const subdomains = ipDetected || hostParts.length <= 2 ? [] : hostParts.slice(0, -2);

  // 1. Protocol check
  if (parsed.protocol !== 'https:') {
    findings.push({
      id: 'insecure-protocol',
      weight: 18,
      severity: 'medium',
      title: { en: 'Unencrypted Protocol (Non-HTTPS)', ar: 'بروتوكول غير مشفر (Non-HTTPS)' },
      explanation: {
        en: 'Data submitted over HTTP is sent in plaintext and lacks TLS server identity verification.',
        ar: 'البيانات المرسلة عبر HTTP تكون غير مشفرة ولا توفر التحقق من هوية الخادم عبر شهادة TLS.',
      },
      matchedValue: parsed.protocol,
    });
  }

  // 2. IP-based URL
  if (ipDetected) {
    findings.push({
      id: 'ip-based-host',
      weight: 30,
      severity: 'high',
      title: { en: 'IP-Based Hostname', ar: 'استخدام عنوان IP بدلاً من اسم النطاق' },
      explanation: {
        en: 'Legitimate services rarely ask users to sign in via a raw IP address; attackers use IPs to bypass domain reputation filters.',
        ar: 'نادراً ما تطلب الخدمات الموثوقة تسجيل الدخول عبر عنوان IP مباشر؛ يُستخدم ذلك لتفادي فلاتر سمعة النطاقات.',
      },
      matchedValue: hostname,
    });
  }

  // 3. @ Userinfo trick
  if (parsed.username || parsed.password || trimmed.includes('@')) {
    findings.push({
      id: 'userinfo-at',
      weight: 32,
      severity: 'high',
      title: { en: 'Userinfo (@) Redirection Trick', ar: 'خدعة الرمز @ في الرابط' },
      explanation: {
        en: 'The "@" symbol masks the real destination host: browsers ignore text before "@" and connect to the host after it.',
        ar: 'الرمز "@" يخفي الوجهة الحقيقية؛ يتجاهل المتصفح الجزء الذي يسبقه ويتصل بالمضيف الذي يليه.',
      },
      matchedValue: parsed.username ? `${parsed.username}@${hostname}` : '@',
    });
  }

  // 4. Excessive subdomains / brand-in-subdomain
  if (subdomains.length >= 2) {
    findings.push({
      id: 'many-subdomains',
      weight: 16,
      severity: 'medium',
      title: { en: 'Deep Subdomain Nesting', ar: 'تعدد النطاقات الفرعية (Subdomains)' },
      explanation: {
        en: 'Multiple subdomains push the real registered domain out of view on mobile screens.',
        ar: 'كثرة النطاقات الفرعية تدفع النطاق الحقيقي بعيداً عن مجال الرؤية، خاصة على شاشات الهواتف.',
      },
      matchedValue: subdomains.join('.'),
    });
  }

  const subJoined = subdomains.join('.');
  const spoofedBrandInSub = BRAND_KEYWORDS.find((kw) => subJoined.includes(kw));
  if (spoofedBrandInSub) {
    findings.push({
      id: 'brand-in-subdomain',
      weight: 26,
      severity: 'high',
      title: { en: 'Sensitive Brand/Auth Keyword in Subdomain', ar: 'كلمة علامة تجارية أو توثيق داخل النطاق الفرعي' },
      explanation: {
        en: `Found "${spoofedBrandInSub}" in subdomain while actual domain owner is "${registeredDomain}".`,
        ar: `تم رصد "${spoofedBrandInSub}" داخل النطاق الفرعي بينما المالك الفعلي للنطاق هو "${registeredDomain}".`,
      },
      matchedValue: `${subJoined} → ${registeredDomain}`,
    });
  }

  // 5. Typosquatting / lookalike patterns
  const typoMatch = TYPOSQUAT_PATTERNS.find((p) => p.regex.test(hostname));
  if (typoMatch) {
    findings.push({
      id: 'typosquatting',
      weight: 30,
      severity: 'high',
      title: { en: 'Lookalike / Typosquatting Pattern', ar: 'نمط تقليد بصري للنطاق (Typosquatting)' },
      explanation: {
        en: `Hostname mimics "${typoMatch.target}" using character substitution (e.g., 1 for l, 0 for o, rn for m).`,
        ar: `اسم المضيف يحاكي "${typoMatch.target}" عبر استبدال أحرف متشابهة بصرياً لخداع المستخدم.`,
      },
      matchedValue: hostname,
    });
  }

  // 6. Punycode / Non-ASCII homoglyphs
  const hasNonAscii = /[^\x20-\x7e]/.test(trimmed);
  if (hostname.includes('xn--') || hasNonAscii) {
    findings.push({
      id: 'idn-punycode',
      weight: 28,
      severity: 'high',
      title: { en: 'Punycode (xn--) or Non-ASCII Homoglyph', ar: 'ترميز Punycode أو أحرف غير لاتينية متشابهة' },
      explanation: {
        en: 'Internationalized domains (xn--) can disguise Cyrillic or Greek lookalike letters as Latin brand names.',
        ar: 'نطاقات IDN المرمزة بـ (xn--) قد تُستغل لاستبدال أحرف لاتينية بأحرف من أبجديات أخرى مطابقة في الشكل.',
      },
      matchedValue: hostname,
    });
  }

  // 7. Excessive URL length
  if (trimmed.length > 75) {
    const heavy = trimmed.length > 120;
    findings.push({
      id: 'excessive-length',
      weight: heavy ? 16 : 9,
      severity: heavy ? 'medium' : 'low',
      title: { en: 'Excessive URL Length', ar: 'طول مفرط في الرابط' },
      explanation: {
        en: 'Unusually long URLs (over 75–120 characters) are often used to hide suspicious parameters or redirect targets.',
        ar: 'الروابط الطويلة جداً تُستخدم غالباً لإخفاء معاملات إعادة التوجيه أو تشتيت انتباه المستخدم.',
      },
      matchedValue: `${trimmed.length} chars`,
    });
  }

  // 8. Percent-encoding density
  const encodedMatches = trimmed.match(/%[0-9a-fA-F]{2}/g) || [];
  if (encodedMatches.length >= 4) {
    findings.push({
      id: 'heavy-encoding',
      weight: 16,
      severity: 'medium',
      title: { en: 'Heavy Percent-Encoding Obfuscation', ar: 'تعتيم عبر الترميز المئوي الكثيف (%XX)' },
      explanation: {
        en: 'Encoding ordinary ASCII characters (%68%74%74%70) obscures keywords and redirect destinations from quick inspection.',
        ar: 'ترميز الأحرف العادية بنسبة مئوية يخفي الكلمات المفتاحية ووجهات التحويل عن الفحص السريع.',
      },
      matchedValue: `${encodedMatches.length} encoded sequences`,
    });
  }

  // 9. Suspicious hyphen density in domain
  const hyphenCount = (registeredDomain.match(/-/g) || []).length;
  if (hyphenCount >= 2) {
    findings.push({
      id: 'hyphenated-domain',
      weight: 12,
      severity: 'low',
      title: { en: 'Multi-Hyphenated Domain Name', ar: 'كثرة الشرطات (-) في اسم النطاق' },
      explanation: {
        en: 'Phishing campaigns frequently register multi-hyphen domains like "secure-account-check" to appear official.',
        ar: 'تكثُر الشرطات في النطاقات المسجلة لحملات التصيد مثل "secure-account-check" لإضفاء طابع رسمي زائف.',
      },
      matchedValue: registeredDomain,
    });
  }

  const score = Math.min(
    100,
    findings.reduce((sum, f) => sum + f.weight, 0)
  );
  const riskLevel: UrlAnalysisResult['riskLevel'] =
    score >= 70 ? 'critical' : score >= 45 ? 'high' : score >= 20 ? 'moderate' : 'low';

  return {
    valid: true,
    normalizedUrl: parsed.href,
    protocol: parsed.protocol,
    hostname,
    subdomains,
    registeredDomain,
    port: parsed.port || (parsed.protocol === 'https:' ? '443 (default)' : '80 (default)'),
    pathAndQuery: `${parsed.pathname}${parsed.search}${parsed.hash}`,
    length: trimmed.length,
    isIpAddress: ipDetected,
    hasSuspiciousChars:
      trimmed.includes('@') || hostname.includes('xn--') || hasNonAscii || encodedMatches.length >= 4,
    score,
    riskLevel,
    findings,
  };
}
