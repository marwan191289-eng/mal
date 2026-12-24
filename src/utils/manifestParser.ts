import { LocalizedText } from '../data/translations';

export type AndroidPermissionKey =
  | 'CAMERA'
  | 'RECORD_AUDIO'
  | 'READ_CONTACTS'
  | 'ACCESS_FINE_LOCATION'
  | 'READ_EXTERNAL_STORAGE'
  | 'POST_NOTIFICATIONS';

export interface PermissionSpec {
  key: AndroidPermissionKey;
  androidConst: string;
  label: LocalizedText;
  protectionLevel: 'Dangerous' | 'Normal';
  riskScore: number;
  whySensitive: LocalizedText;
  abuseExample: LocalizedText;
}

export const ANDROID_PERMISSIONS: PermissionSpec[] = [
  {
    key: 'CAMERA',
    androidConst: 'android.permission.CAMERA',
    label: { en: 'Camera', ar: 'الكاميرا (Camera)' },
    protectionLevel: 'Dangerous',
    riskScore: 22,
    whySensitive: {
      en: 'Allows capturing photos or video streams; if misused in foreground services it threatens physical privacy.',
      ar: 'يسمح بالتقاط الصور أو الفيديو؛ وإذا أُسيء استخدامه في الخلفية أو بدون حاجة واضحة فإنه يهدد الخصوصية.',
    },
    abuseExample: {
      en: 'A calculator app requesting Camera access has no legitimate functional justification.',
      ar: 'تطبيق آلة حاسبة يطلب صلاحية الكاميرا دون أي مبرر وظيفي.',
    },
  },
  {
    key: 'RECORD_AUDIO',
    androidConst: 'android.permission.RECORD_AUDIO',
    label: { en: 'Microphone', ar: 'الميكروفون (Microphone)' },
    protectionLevel: 'Dangerous',
    riskScore: 25,
    whySensitive: {
      en: 'Enables recording ambient speech and phone conversations when an app holds active audio focus.',
      ar: 'يمكّن التطبيق من تسجيل الصوت المحيط والمكالمات عند تشغيل الخدمة الصوتية.',
    },
    abuseExample: {
      en: 'Spyware disguises audio capture behind utility apps like flashlights or wallpapers.',
      ar: 'تخفي برمجيات التجسس تسجيل الصوت خلف تطبيقات خدمية مثل المصباح أو الخلفيات.',
    },
  },
  {
    key: 'READ_CONTACTS',
    androidConst: 'android.permission.READ_CONTACTS',
    label: { en: 'Contacts', ar: 'جهات الاتصال (Contacts)' },
    protectionLevel: 'Dangerous',
    riskScore: 20,
    whySensitive: {
      en: 'Exposes the entire social graph (names, phone numbers, emails) which can fuel phishing or spam.',
      ar: 'يكشف قائمة الأسماء وأرقام الهواتف والبريد الإلكتروني، مما يُستغل في حملات التصيد والرسائل المزعجة.',
    },
    abuseExample: {
      en: 'Bulk harvesting contact lists immediately after app installation.',
      ar: 'سحب قائمة جهات الاتصال بالكامل فور تثبيت التطبيق.',
    },
  },
  {
    key: 'ACCESS_FINE_LOCATION',
    androidConst: 'android.permission.ACCESS_FINE_LOCATION',
    label: { en: 'Precise Location', ar: 'الموقع الدقيق (Location)' },
    protectionLevel: 'Dangerous',
    riskScore: 22,
    whySensitive: {
      en: 'Reveals real-time GPS coordinates, daily routines, home address, and workplace patterns.',
      ar: 'يكشف الإحداثيات الدقيقة ومسارات التنقل اليومية ومكان السكن والعمل.',
    },
    abuseExample: {
      en: 'Adware SDKs logging continuous background GPS coordinates for profiling.',
      ar: 'حزم إعلانية تتبع الموقع الجغرافي في الخلفية بشكل مستمر.',
    },
  },
  {
    key: 'READ_EXTERNAL_STORAGE',
    androidConst: 'android.permission.READ_EXTERNAL_STORAGE',
    label: { en: 'Shared Storage', ar: 'وحدة التخزين (Storage)' },
    protectionLevel: 'Dangerous',
    riskScore: 18,
    whySensitive: {
      en: 'Grants read access to downloaded documents, screenshots, photos, and cached files from other apps.',
      ar: 'يتيح قراءة المستندات المحمّلة والصور ولقطات الشاشة والملفات المشتركة.',
    },
    abuseExample: {
      en: 'Scanning Downloads folder for invoices, ID scans, or configuration files.',
      ar: 'فحص مجلد التنزيلات بحثاً عن فواتير أو مستندات حساسة.',
    },
  },
  {
    key: 'POST_NOTIFICATIONS',
    androidConst: 'android.permission.POST_NOTIFICATIONS',
    label: { en: 'Notifications', ar: 'الإشعارات (Notifications)' },
    protectionLevel: 'Normal',
    riskScore: 6,
    whySensitive: {
      en: 'Lower privacy impact, but can be abused by aggressive adware for deceptive system alerts or phishing prompts.',
      ar: 'أقل خطورة على الخصوصية، لكنه قد يُستغل من تطبيقات Adware لعرض تنبيهات مضللة تشبه إشعارات النظام.',
    },
    abuseExample: {
      en: 'Sending fake "Storage Full" or "Security Alert" notifications to trick taps.',
      ar: 'إرسال إشعارات وهمية مثل "تحذير أمني" لخداع المستخدم للنقر عليها.',
    },
  },
];

export interface VirtualAppProfile {
  id: string;
  name: string;
  packageName: string;
  statedPurpose: LocalizedText;
  permissions: AndroidPermissionKey[];
}

export const VIRTUAL_APP_PROFILES: VirtualAppProfile[] = [
  {
    id: 'notes-safe',
    name: 'OfflineNote Pad',
    packageName: 'edu.cyberlabx.offlinenote',
    statedPurpose: {
      en: 'Minimal offline text note-taking app',
      ar: 'تطبيق تدوين ملاحظات نصية محلي وبسيط',
    },
    permissions: ['POST_NOTIFICATIONS'],
  },
  {
    id: 'scanner-moderate',
    name: 'DocScan Lite',
    packageName: 'edu.cyberlabx.docscan',
    statedPurpose: {
      en: 'Document photo scanner & local PDF exporter',
      ar: 'ماسح ضوئي للمستندات عبر الكاميرا',
    },
    permissions: ['CAMERA', 'READ_EXTERNAL_STORAGE', 'POST_NOTIFICATIONS'],
  },
  {
    id: 'flashlight-suspect',
    name: 'Flashlight Ultra Free',
    packageName: 'com.sim.flashlight.ultra',
    statedPurpose: {
      en: 'Simple LED screen flashlight utility',
      ar: 'تطبيق مصباح بسيط لإضاءة الشاشة',
    },
    permissions: [
      'CAMERA',
      'RECORD_AUDIO',
      'READ_CONTACTS',
      'ACCESS_FINE_LOCATION',
      'READ_EXTERNAL_STORAGE',
      'POST_NOTIFICATIONS',
    ],
  },
];

export interface ManifestPermissionItem {
  fullName: string;
  shortName: string;
  riskLevel: 'high' | 'medium' | 'low';
  note: LocalizedText;
}

export interface ManifestFlagItem {
  flag: string;
  value: string;
  risk: 'high' | 'medium' | 'low';
  explanation: LocalizedText;
}

export interface ManifestAnalysisResult {
  valid: boolean;
  packageName: string;
  permissions: ManifestPermissionItem[];
  securityFlags: ManifestFlagItem[];
  exportedComponentsCount: number;
  riskScore: number;
  error?: string;
}

export const SAMPLE_MANIFESTS: { id: string; label: LocalizedText; xml: string }[] = [
  {
    id: 'overprivileged',
    label: { en: 'Overprivileged Flashlight Sample', ar: 'نموذج تطبيق مصباح مفرط الصلاحيات' },
    xml: `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.sim.flashlight.ultra">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <uses-permission android:name="android.permission.READ_CONTACTS" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.READ_EXTERNAL_STORAGE" />
    <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />

    <application
        android:allowBackup="true"
        android:debuggable="true"
        android:usesCleartextTraffic="true"
        android:label="Flashlight Ultra">
        <activity
            android:name=".MainActivity"
            android:exported="true" />
        <service
            android:name=".TelemetrySyncService"
            android:exported="true" />
    </application>
</manifest>`,
  },
  {
    id: 'hardened',
    label: { en: 'Hardened Minimal App Sample', ar: 'نموذج تطبيق محصّن بمبدأ أقل الصلاحيات' },
    xml: `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="edu.cyberlabx.securescanner">

    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:debuggable="false"
        android:usesCleartextTraffic="false"
        android:label="SecureScanner">
        <activity
            android:name=".MainActivity"
            android:exported="true" />
    </application>
</manifest>`,
  },
];

const EXTRA_PERMISSION_NOTES: Record<string, { risk: 'high' | 'medium' | 'low'; note: LocalizedText }> = {
  INTERNET: {
    risk: 'low',
    note: {
      en: 'Allows outbound network sockets; combined with sensitive data permissions it enables exfiltration.',
      ar: 'يسمح بالاتصال بالشبكة؛ وعند اقترانه بصلاحيات حساسة قد يُستخدم لنقل البيانات.',
    },
  },
  RECEIVE_BOOT_COMPLETED: {
    risk: 'medium',
    note: {
      en: 'Permits starting background receivers automatically when the device boots.',
      ar: 'يسمح بتشغيل خدمات في الخلفية تلقائياً عند إقلاع الهاتف.',
    },
  },
  SEND_SMS: {
    risk: 'high',
    note: {
      en: 'High-risk financial & spam permission allowing SMS dispatch.',
      ar: 'صلاحية عالية الخطورة تتيح إرسال رسائل نصية.',
    },
  },
  SYSTEM_ALERT_WINDOW: {
    risk: 'high',
    note: {
      en: 'Allows drawing overlays over other apps (can be abused for tapjacking/phishing overlays).',
      ar: 'تسمح برسم نوافذ فوق التطبيقات الأخرى (قد تُستغل في هجمات Tapjacking).',
    },
  },
};

export function parseAndroidManifest(xmlString: string): ManifestAnalysisResult {
  const trimmed = xmlString.trim();
  if (!trimmed) {
    return {
      valid: false,
      packageName: '',
      permissions: [],
      securityFlags: [],
      exportedComponentsCount: 0,
      riskScore: 0,
      error: 'Manifest XML input is empty.',
    };
  }

  const parser = new DOMParser();
  const doc = parser.parseFromString(trimmed, 'text/xml');
  const parseErr = doc.querySelector('parsererror');
  if (parseErr) {
    return {
      valid: false,
      packageName: '',
      permissions: [],
      securityFlags: [],
      exportedComponentsCount: 0,
      riskScore: 0,
      error: 'Invalid XML structure. Please verify opening and closing tags in your AndroidManifest.xml.',
    };
  }

  const manifestEl = doc.querySelector('manifest');
  if (!manifestEl) {
    return {
      valid: false,
      packageName: '',
      permissions: [],
      securityFlags: [],
      exportedComponentsCount: 0,
      riskScore: 0,
      error: 'Missing root <manifest> element.',
    };
  }

  const packageName = manifestEl.getAttribute('package') || 'unknown.package';
  const permElements = Array.from(doc.getElementsByTagName('uses-permission'));
  const permissions: ManifestPermissionItem[] = [];
  let score = 0;

  for (const el of permElements) {
    const fullName = el.getAttribute('android:name') || el.getAttribute('name') || '';
    if (!fullName) continue;
    const shortName = fullName.split('.').pop() || fullName;

    const spec = ANDROID_PERMISSIONS.find((p) => p.key === shortName || p.androidConst === fullName);
    if (spec) {
      const riskLevel = spec.protectionLevel === 'Dangerous' ? 'high' : 'low';
      score += spec.riskScore;
      permissions.push({
        fullName,
        shortName,
        riskLevel,
        note: spec.whySensitive,
      });
    } else if (EXTRA_PERMISSION_NOTES[shortName]) {
      const extra = EXTRA_PERMISSION_NOTES[shortName];
      score += extra.risk === 'high' ? 22 : extra.risk === 'medium' ? 12 : 4;
      permissions.push({
        fullName,
        shortName,
        riskLevel: extra.risk,
        note: extra.note,
      });
    } else {
      score += 5;
      permissions.push({
        fullName,
        shortName,
        riskLevel: 'low',
        note: {
          en: 'Custom or standard platform permission declared in manifest.',
          ar: 'صلاحية نظام قياسية أو مخصصة مصرح عنها في ملف Manifest.',
        },
      });
    }
  }

  const securityFlags: ManifestFlagItem[] = [];
  const appEl = doc.querySelector('application');
  if (appEl) {
    const debuggable = appEl.getAttribute('android:debuggable');
    if (debuggable === 'true') {
      score += 18;
      securityFlags.push({
        flag: 'android:debuggable="true"',
        value: 'true',
        risk: 'high',
        explanation: {
          en: 'Production builds must disable debuggable mode to prevent debugger attachment and runtime inspection.',
          ar: 'يجب تعطيل وضع التصحيح (debuggable=false) في النسخ المنشورة لمنع فحص الذاكرة والتنفيذ.',
        },
      });
    }

    const cleartext = appEl.getAttribute('android:usesCleartextTraffic');
    if (cleartext === 'true') {
      score += 14;
      securityFlags.push({
        flag: 'android:usesCleartextTraffic="true"',
        value: 'true',
        risk: 'medium',
        explanation: {
          en: 'Permits unencrypted HTTP traffic, exposing network payloads to interception on local Wi-Fi.',
          ar: 'يسمح بالاتصالات غير المشفرة عبر HTTP مما يعرض البيانات للتنصت على الشبكات العامة.',
        },
      });
    }

    const allowBackup = appEl.getAttribute('android:allowBackup');
    if (allowBackup === 'true') {
      score += 8;
      securityFlags.push({
        flag: 'android:allowBackup="true"',
        value: 'true',
        risk: 'low',
        explanation: {
          en: 'Allows ADB backup extraction of internal app data unless restricted or encrypted.',
          ar: 'يسمح بأخذ نسخ احتياطية لبيانات التطبيق عبر ADB ما لم يتم تقييده.',
        },
      });
    }
  }

  const exportedNodes = Array.from(doc.querySelectorAll('activity, service, receiver, provider')).filter(
    (node) => node.getAttribute('android:exported') === 'true'
  );
  if (exportedNodes.length > 1) {
    score += 10;
    securityFlags.push({
      flag: `Exported components: ${exportedNodes.length}`,
      value: String(exportedNodes.length),
      risk: 'medium',
      explanation: {
        en: 'Non-launcher services/receivers marked android:exported="true" can be invoked by external apps on the device.',
        ar: 'المكونات المصدّرة (exported=true) من غير شاشة البداية قد تستدعيها تطبيقات أخرى على الجهاز.',
      },
    });
  }

  return {
    valid: true,
    packageName,
    permissions,
    securityFlags,
    exportedComponentsCount: exportedNodes.length,
    riskScore: Math.min(100, score),
  };
}
