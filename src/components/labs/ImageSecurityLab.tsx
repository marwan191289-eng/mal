import { useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Eye,
  FileSearch,
  Image as ImageIcon,
  Layers,
  Lock,
  ShieldAlert,
  Sparkles,
  Trash2,
  Unlock,
  Upload,
} from 'lucide-react';
import { Language, Severity } from '../../types/cyberlab';
import {
  ImageMetadataReport,
  StegoExtractResult,
  analyzeImageFile,
  decodeMessageFromPngDataUrl,
  encodeMessageIntoPngDataUrl,
  generateSamplePngFile,
  injectPngTextMetadata,
  stripPngMetadata,
} from '../../utils/steganography';
import { PythonToolPanel } from '../PythonToolPanel';

interface ImageSecurityLabProps {
  lang: Language;
  exerciseCompleted: boolean;
  onCompleteExercise: () => void;
  onLog: (action: string, detail: string, severity?: Severity) => void;
  onAlert: (title: string, description: string, severity: Exclude<Severity, 'info'>) => void;
  onIncrementInspect: () => void;
  onIncrementStego: () => void;
}

type ImageLabTab = 'inspector' | 'stego' | 'metadata_edit' | 'education' | 'python';

export function ImageSecurityLab({
  lang,
  exerciseCompleted,
  onCompleteExercise,
  onLog,
  onAlert,
  onIncrementInspect,
  onIncrementStego,
}: ImageSecurityLabProps) {
  const [activeTab, setActiveTab] = useState<ImageLabTab>('inspector');
  const [currentFile, setCurrentFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string>('');
  const [report, setReport] = useState<ImageMetadataReport | null>(null);
  const [error, setError] = useState<string>('');
  const [loading, setLoading] = useState(false);

  // Steganography state
  const [secretMessage, setSecretMessage] = useState(
    'CYBER_LAB_X_TRAINING_NOTE: Harmless educational LSB payload.'
  );
  const [stegoOutputUrl, setStegoOutputUrl] = useState<string>('');
  const [stegoBytesUsed, setStegoBytesUsed] = useState<number>(0);
  const [extractResult, setExtractResult] = useState<StegoExtractResult | null>(null);
  const [extractPreviewUrl, setExtractPreviewUrl] = useState<string>('');

  // Harmless Metadata Manipulation state
  const [metaKey, setMetaKey] = useState('LabAuthor');
  const [metaValue, setMetaValue] = useState('CYBER LAB X Student - Safe PNG tEXt Note');
  const [metaStatus, setMetaStatus] = useState('');

  // Exercise state
  const [selectedAnswer, setSelectedAnswer] = useState<string>('');
  const [exerciseFeedback, setExerciseFeedback] = useState<'idle' | 'correct' | 'wrong'>('idle');

  const fileInputRef = useRef<HTMLInputElement>(null);
  const extractInputRef = useRef<HTMLInputElement>(null);

  const processFile = async (file: File) => {
    setError('');
    setLoading(true);
    setStegoOutputUrl('');
    setMetaStatus('');

    try {
      const lower = file.name.toLowerCase();
      const allowedMime = file.type === 'image/png' || file.type === 'image/jpeg';
      const allowedExt = lower.endsWith('.png') || lower.endsWith('.jpg') || lower.endsWith('.jpeg');
      if (!allowedMime && !allowedExt) {
        throw new Error(
          lang === 'ar'
            ? 'يُسمح فقط بملفات PNG أو JPG/JPEG داخل هذا المختبر.'
            : 'Only PNG and JPG/JPEG image files are accepted in this laboratory.'
        );
      }
      if (file.size > 15 * 1024 * 1024) {
        throw new Error(
          lang === 'ar' ? 'حجم الصورة يتجاوز الحد الآمن (15 MB).' : 'Image exceeds the 15 MB local sandbox limit.'
        );
      }

      const result = await analyzeImageFile(file);
      setCurrentFile(file);
      setPreviewUrl(result.dataUrl);
      setReport(result.report);
      onIncrementInspect();

      if (result.report.extensionSpoofSuspected) {
        onLog('Extension Mismatch', `${file.name} -> magic ${result.report.detectedSignature}`, 'high');
        onAlert(
          lang === 'ar' ? 'تنبيه: عدم تطابق امتداد الصورة' : 'Image Signature Mismatch Detected',
          `${file.name} declares "${result.report.declaredMime}" but magic bytes indicate ${result.report.detectedSignature}.`,
          'high'
        );
      } else {
        onLog(
          'Image Inspected',
          `${file.name} (${result.report.width}x${result.report.height}, SHA-256 ${result.report.sha256.slice(0, 12)}...)`,
          'info'
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to analyze file.';
      setError(msg);
      onLog('Image Inspection Error', msg, 'medium');
    } finally {
      setLoading(false);
    }
  };

  const handleLoadSample = async (variant: 'badge' | 'schematic') => {
    try {
      const sampleFile = await generateSamplePngFile(variant);
      await processFile(sampleFile);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate sample PNG.');
    }
  };

  const handleEncodeStego = async () => {
    setError('');
    if (!previewUrl || !report) {
      setError(
        lang === 'ar'
          ? 'يرجى تحميل صورة PNG أولاً أو اختيار عينة PNG جاهزة.'
          : 'Please upload a PNG image or load a sample PNG carrier first.'
      );
      return;
    }
    if (report.detectedSignature !== 'PNG') {
      setError(
        lang === 'ar'
          ? 'إخفاء LSB يتطلب صورة PNG غير مضغوطة بفقدان، لأن ضغط JPEG يدمر البتات الأقل أهمية.'
          : 'LSB steganography requires a lossless PNG image. Lossy JPEG compression destroys least-significant bits.'
      );
      return;
    }

    try {
      const encoded = await encodeMessageIntoPngDataUrl(previewUrl, secretMessage);
      setStegoOutputUrl(encoded.stegoDataUrl);
      setStegoBytesUsed(encoded.payloadBytes);
      onIncrementStego();
      onLog(
        'LSB Steganography Embedded',
        `Embedded ${encoded.payloadBytes} UTF-8 bytes into ${report.fileName}`,
        'low'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Steganography encoding failed.');
    }
  };

  const handleDownloadStego = () => {
    if (!stegoOutputUrl) return;
    const a = document.createElement('a');
    a.href = stegoOutputUrl;
    a.download = 'cyberlabx_stego.png';
    a.click();
    onLog('Stego PNG Downloaded', 'cyberlabx_stego.png', 'info');
  };

  const handleExtractUpload = async (file: File) => {
    setError('');
    setExtractResult(null);
    try {
      const reader = new FileReader();
      reader.onload = async () => {
        const dataUrl = String(reader.result || '');
        setExtractPreviewUrl(dataUrl);
        try {
          const decoded = await decodeMessageFromPngDataUrl(dataUrl);
          setExtractResult(decoded);
          onIncrementStego();
          if (decoded.found) {
            onLog(
              'LSB Message Extracted',
              `Recovered ${decoded.byteLength} bytes from ${file.name}`,
              'medium'
            );
            onAlert(
              lang === 'ar' ? 'تم استخراج رسالة مخفية (LSB)' : 'Hidden LSB Payload Extracted',
              `Detected "CLX1" steganography marker (${decoded.byteLength} bytes) in ${file.name}.`,
              'medium'
            );
          } else {
            onLog('LSB Scan Clean', `${file.name}: no CLX1 stego signature found.`, 'info');
          }
        } catch (decodeErr) {
          setError(decodeErr instanceof Error ? decodeErr.message : 'Extraction failed.');
        }
      };
      reader.readAsDataURL(file);
    } catch {
      setError('Failed to read image for extraction.');
    }
  };

  const handleUseGeneratedInExtractor = async () => {
    if (!stegoOutputUrl) return;
    setExtractPreviewUrl(stegoOutputUrl);
    const decoded = await decodeMessageFromPngDataUrl(stegoOutputUrl);
    setExtractResult(decoded);
    onIncrementStego();
    onLog('LSB Verification', `Self-verified ${decoded.byteLength} bytes from generated PNG`, 'info');
  };

  const handleInjectMetadata = async () => {
    setError('');
    setMetaStatus('');
    if (!currentFile) return;
    try {
      const updated = await injectPngTextMetadata(currentFile, metaKey, metaValue);
      await processFile(updated);
      setMetaStatus(
        lang === 'ar'
          ? `تمت إضافة مقطع tEXt آمن (${metaKey}) وإعادة فحص الصورة.`
          : `Added harmless PNG tEXt chunk (${metaKey}) and re-inspected binary.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Metadata injection failed.');
    }
  };

  const handleStripMetadata = async () => {
    setError('');
    setMetaStatus('');
    if (!currentFile) return;
    try {
      const { cleanedFile, removedChunks } = await stripPngMetadata(currentFile);
      await processFile(cleanedFile);
      setMetaStatus(
        removedChunks.length > 0
          ? lang === 'ar'
            ? `تم تنظيف المقاطع: ${removedChunks.join(', ')}`
            : `Sanitized metadata chunks: ${removedChunks.join(', ')}`
          : lang === 'ar'
            ? 'لا توجد مقاطع نصية أو EXIF لإزالتها.'
            : 'No optional tEXt/iTXt/eXIf metadata chunks were present.'
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Metadata sanitization failed.');
    }
  };

  const handleDownloadCurrent = () => {
    if (!currentFile) return;
    const url = URL.createObjectURL(currentFile);
    const a = document.createElement('a');
    a.href = url;
    a.download = currentFile.name;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleVerifyExercise = () => {
    if (selectedAnswer === 'magic_lsb') {
      setExerciseFeedback('correct');
      onCompleteExercise();
      onLog('Lab 1 Exercise Passed', 'Image signature & LSB steganography check completed', 'info');
    } else {
      setExerciseFeedback('wrong');
    }
  };

  const tabs: { id: ImageLabTab; labelEn: string; labelAr: string }[] = [
    { id: 'inspector', labelEn: '1. Metadata Inspector', labelAr: '1. فحص البيانات الوصفية' },
    { id: 'stego', labelEn: '2. LSB Steganography', labelAr: '2. إخفاء البيانات (LSB)' },
    { id: 'metadata_edit', labelEn: '3. Safe Metadata Lab', labelAr: '3. تعديل وتنظيف Metadata' },
    { id: 'education', labelEn: '4. Threats & Lesson', labelAr: '4. الشرح والتمرين' },
    { id: 'python', labelEn: '5. Python Tool', labelAr: '5. أداة بايثون' },
  ];

  return (
    <div className="space-y-6" dir={lang === 'ar' ? 'rtl' : 'ltr'}>
      {/* Lab Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-5 border-b border-slate-800/80">
        <div className="space-y-1.5 max-w-2xl">
          <p className="text-xs font-mono text-emerald-400">
            MODULE 01 · {lang === 'ar' ? 'مختبر أمن الصور والتحليل الجنائي' : 'IMAGE SECURITY & FORENSICS SANDBOX'}
          </p>
          <h2 className="text-2xl font-semibold text-slate-100">
            {lang === 'ar'
              ? 'فحص الصور، البصمات السحرية، وإخفاء البيانات (LSB Steganography)'
              : 'Image Metadata Inspector & Safe LSB Steganography Lab'}
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            {lang === 'ar'
              ? 'تعلّم كيف يتم تحليل الصور محلياً داخل المتصفح لاكتشاف تزوير الامتدادات (Extension Spoofing) وفحص مقاطع PNG وحساب SHA-256، وتجربة إخفاء رسائل نصية غير ضارة.'
              : 'Inspect PNG/JPG binary headers, compute local SHA-256 hashes, manipulate harmless PNG tEXt chunks, and encode/extract LSB steganography locally with zero external uploads.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleLoadSample('badge')}
            className="px-3.5 py-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {lang === 'ar' ? 'تحميل عينة PNG (1)' : 'Load Sample PNG #1'}
          </button>
          <button
            type="button"
            onClick={() => handleLoadSample('schematic')}
            className="px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-900/70 text-xs font-medium text-slate-200 hover:border-slate-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {lang === 'ar' ? 'تحميل عينة PNG (2)' : 'Load Sample PNG #2'}
          </button>
        </div>
      </div>

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1.5 rounded-xl bg-[#0b111a] border border-slate-800/80">
        {tabs.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                active
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {lang === 'ar' ? tab.labelAr : tab.labelEn}
            </button>
          );
        })}
      </div>

      {error && (
        <div className="flex items-start gap-3 p-4 rounded-xl border border-rose-500/40 bg-rose-950/25 text-rose-200 text-sm">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}

      {/* TAB 1: METADATA INSPECTOR */}
      {activeTab === 'inspector' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Upload + Preview */}
          <div className="lg:col-span-5 space-y-4">
            <div
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => e.preventDefault()}
              onDrop={(e) => {
                e.preventDefault();
                const file = e.dataTransfer.files?.[0];
                if (file) processFile(file);
              }}
              className="rounded-xl border border-dashed border-slate-700 hover:border-emerald-400/70 bg-[#0b111a] p-6 text-center cursor-pointer transition-colors"
            >
              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,.png,.jpg,.jpeg"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) processFile(f);
                }}
              />
              <Upload className="w-8 h-8 text-emerald-400 mx-auto mb-3" />
              <p className="text-sm font-medium text-slate-200">
                {lang === 'ar' ? 'اسحب صورة PNG أو JPG هنا أو انقر للاختيار' : 'Drop PNG or JPG image here, or click to select'}
              </p>
              <p className="text-xs text-slate-400 mt-1">
                {lang === 'ar'
                  ? 'يعمل الفحص بالكامل محلياً في المتصفح (Zero Uploads)'
                  : '100% local browser inspection · Zero network upload'}
              </p>
            </div>

            {previewUrl ? (
              <div className="rounded-xl border border-slate-800 bg-[#0b111a] overflow-hidden">
                <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
                  <span className="flex items-center gap-2">
                    <ImageIcon className="w-4 h-4 text-cyan-400" />
                    <span>{lang === 'ar' ? 'معاينة آمنة للصورة' : 'Safe Image Preview'}</span>
                  </span>
                  {report && (
                    <span className="font-mono tabular-nums text-slate-300" dir="ltr">
                      {report.width} × {report.height} px
                    </span>
                  )}
                </div>
                <div className="p-4 bg-[#070b11] flex items-center justify-center min-h-52">
                  <img
                    src={previewUrl}
                    alt={report?.fileName || 'Uploaded lab image'}
                    referrerPolicy="no-referrer"
                    className="max-h-64 w-auto rounded border border-slate-800 object-contain"
                  />
                </div>
              </div>
            ) : (
              <div className="rounded-xl border border-slate-800/80 bg-[#0b111a] p-6 text-center text-xs text-slate-400">
                {loading
                  ? lang === 'ar'
                    ? 'جاري تحليل البايتات وحساب بصمة SHA-256...'
                    : 'Inspecting binary headers & computing SHA-256...'
                  : lang === 'ar'
                    ? 'لم يتم اختيار صورة بعد. يمكنك رفع صورة أو الضغط على "تحميل عينة PNG (1)" بالأعلى.'
                    : 'No image loaded yet. Upload a PNG/JPG or click "Load Sample PNG #1" above.'}
              </div>
            )}
          </div>

          {/* Metadata Table */}
          <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0b111a] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5">
                <FileSearch className="w-5 h-5 text-emerald-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {lang === 'ar' ? 'تقرير البصمة والبيانات الوصفية (Metadata Report)' : 'Binary & Metadata Inspection Report'}
                </h3>
              </div>
              {report && (
                <span
                  className={`text-xs font-medium ${
                    report.extensionSpoofSuspected ? 'text-rose-400' : 'text-emerald-400'
                  }`}
                >
                  {report.extensionSpoofSuspected
                    ? lang === 'ar'
                      ? 'تحذير: اشتباه تزوير امتداد'
                      : 'WARNING: Extension Mismatch'
                    : lang === 'ar'
                      ? 'توقيع ملف متطابق'
                      : 'Signature Verified'}
                </span>
              )}
            </div>

            {report ? (
              <div className="divide-y divide-slate-800/70 text-sm">
                <div className="grid grid-cols-3 gap-4 px-5 py-3">
                  <span className="text-slate-400 text-xs">{lang === 'ar' ? 'اسم الملف (File Name)' : 'File Name'}</span>
                  <span className="col-span-2 font-mono text-xs text-slate-100 break-all" dir="ltr">
                    {report.fileName}
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-4 px-5 py-3">
                  <span className="text-slate-400 text-xs">{lang === 'ar' ? 'حجم الملف (File Size)' : 'File Size'}</span>
                  <span className="col-span-2 font-mono tabular-nums text-xs text-slate-100" dir="ltr">
                    {report.formattedSize} ({report.fileSizeBytes.toLocaleString()} bytes)
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-4 px-5 py-3">
                  <span className="text-slate-400 text-xs">{lang === 'ar' ? 'نوع MIME والتوقيع الفعلي' : 'MIME Type & Magic Bytes'}</span>
                  <div className="col-span-2 space-y-1" dir="ltr">
                    <div className="font-mono text-xs text-slate-100">
                      Declared: {report.declaredMime} · Detected Signature: <span className="text-cyan-300">{report.detectedSignature}</span>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      Header Hex: {report.magicBytesHex}
                    </div>
                  </div>
                </div>
                <div className="grid grid-cols-3 gap-4 px-5 py-3">
                  <span className="text-slate-400 text-xs">{lang === 'ar' ? 'الأبعاد والسعة القصوى لـ LSB' : 'Dimensions & LSB Capacity'}</span>
                  <span className="col-span-2 font-mono tabular-nums text-xs text-slate-100" dir="ltr">
                    {report.width} × {report.height} px · Max Stego Payload: ~{report.maxStegoCapacityBytes.toLocaleString()} bytes
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-4 px-5 py-3">
                  <span className="text-slate-400 text-xs">{lang === 'ar' ? 'بصمة التجزئة SHA-256' : 'SHA-256 Hash'}</span>
                  <span className="col-span-2 font-mono text-xs text-emerald-300 break-all" dir="ltr">
                    {report.sha256}
                  </span>
                </div>

                {report.pngChunks.length > 0 && (
                  <div className="px-5 py-3.5 space-y-2">
                    <p className="text-xs text-slate-400">
                      {lang === 'ar' ? 'مقاطع بنية PNG المكتشفة (PNG Chunks)' : 'Parsed PNG Binary Chunks'}
                    </p>
                    <div className="flex flex-wrap gap-2 text-xs font-mono text-slate-300" dir="ltr">
                      {report.pngChunks.map((c, idx) => (
                        <span key={`${c.type}-${idx}`} className="text-slate-300">
                          {c.type}({c.length}B){idx < report.pngChunks.length - 1 ? ' ·' : ''}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="px-5 py-3.5 space-y-1.5">
                  <p className="text-xs text-slate-400">
                    {lang === 'ar' ? 'ملاحظات البيانات الوصفية (EXIF / tEXt)' : 'Embedded Metadata Observations'}
                  </p>
                  {report.metadataNotes.length === 0 ? (
                    <p className="text-xs text-slate-500">
                      {lang === 'ar'
                        ? 'لم يتم العثور على مقاطع EXIF أو tEXt نصية مضمنة.'
                        : 'No embedded EXIF, comment, or tEXt metadata chunks found.'}
                    </p>
                  ) : (
                    <ul className="space-y-1 text-xs font-mono text-amber-300" dir="ltr">
                      {report.metadataNotes.map((n, i) => (
                        <li key={i}>• {n}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            ) : (
              <div className="p-8 text-center text-sm text-slate-400">
                {lang === 'ar'
                  ? 'ارفع صورة PNG أو JPG لعرض الأبعاد، نوع MIME، التوقيع الثنائي (Magic Bytes)، وبصمة SHA-256.'
                  : 'Upload a PNG or JPG image to inspect dimensions, MIME type, magic bytes, PNG chunks, and SHA-256.'}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: LSB STEGANOGRAPHY */}
      {activeTab === 'stego' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Embed Panel */}
          <section className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
              <div className="flex items-center gap-2.5">
                <Lock className="w-5 h-5 text-emerald-400" />
                <h3 className="text-sm font-semibold text-slate-100">
                  {lang === 'ar' ? 'إخفاء رسالة نصية في صورة PNG (LSB Encode)' : 'Embed Text Message via LSB Steganography'}
                </h3>
              </div>
              {report && (
                <span className="text-xs font-mono text-slate-400 tabular-nums" dir="ltr">
                  {report.detectedSignature} · {report.width}×{report.height}
                </span>
              )}
            </div>

            {!report ? (
              <div className="p-4 rounded-lg bg-[#070b11] border border-slate-800 text-xs text-slate-300 space-y-3">
                <p>
                  {lang === 'ar'
                    ? 'اختر صورة PNG أولاً لتضمين الرسالة داخل البتات الأقل أهمية (Least Significant Bits).'
                    : 'Select a PNG carrier image first to embed a harmless message into RGB least-significant bits.'}
                </p>
                <button
                  type="button"
                  onClick={() => handleLoadSample('badge')}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 font-medium cursor-pointer"
                >
                  {lang === 'ar' ? 'تحميل صورة PNG جاهزة الآن' : 'Load Sample PNG Carrier Now'}
                </button>
              </div>
            ) : (
              <>
                <div className="text-xs text-slate-400 flex items-center justify-between">
                  <span>{lang === 'ar' ? 'الصورة المختارة:' : 'Active carrier:'} <strong className="text-slate-200 font-mono">{report.fileName}</strong></span>
                  <span className="font-mono tabular-nums" dir="ltr">Cap: {report.maxStegoCapacityBytes.toLocaleString()} B</span>
                </div>

                <div className="space-y-2">
                  <label className="block text-xs font-medium text-slate-300">
                    {lang === 'ar' ? 'الرسالة النصية غير الضارة المراد إخفاؤها:' : 'Harmless text message to hide:'}
                  </label>
                  <textarea
                    rows={3}
                    value={secretMessage}
                    onChange={(e) => setSecretMessage(e.target.value)}
                    className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-3.5 py-2.5 text-sm text-slate-100 font-mono focus:outline-none focus:border-emerald-400"
                    placeholder="Enter harmless educational message..."
                  />
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleEncodeStego}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Sparkles className="w-4 h-4" />
                    <span>{lang === 'ar' ? 'تضمين الرسالة (LSB Encode)' : 'Hide Message in PNG'}</span>
                  </button>

                  {stegoOutputUrl && (
                    <button
                      type="button"
                      onClick={handleDownloadStego}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-cyan-500/50 bg-cyan-500/10 text-cyan-300 font-medium text-xs hover:bg-cyan-500/20 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Download className="w-4 h-4" />
                      <span>{lang === 'ar' ? 'تحميل الصورة المعدلة' : 'Download Stego PNG'}</span>
                    </button>
                  )}
                </div>

                {stegoOutputUrl && (
                  <div className="pt-3 border-t border-slate-800 space-y-3">
                    <div className="flex items-center justify-between text-xs text-emerald-300">
                      <span>
                        {lang === 'ar'
                          ? `تم التضمين بنجاح (${stegoBytesUsed} بايت). الصورة تبدو مطابقة تماماً للعين البشرية!`
                          : `Encoded ${stegoBytesUsed} bytes cleanly. Visually identical to the original carrier.`}
                      </span>
                      <button
                        type="button"
                        onClick={handleUseGeneratedInExtractor}
                        className="text-cyan-300 underline hover:text-cyan-200 cursor-pointer"
                      >
                        {lang === 'ar' ? 'اختبار الاستخراج مباشرة' : 'Test Extract Now'}
                      </button>
                    </div>
                    <img
                      src={stegoOutputUrl}
                      alt="Steganography output PNG"
                      referrerPolicy="no-referrer"
                      className="max-h-44 rounded border border-slate-800 bg-[#070b11]"
                    />
                  </div>
                )}
              </>
            )}
          </section>

          {/* Extract Panel */}
          <section className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-4">
            <div className="flex items-center gap-2.5 pb-3 border-b border-slate-800/80">
              <Unlock className="w-5 h-5 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">
                {lang === 'ar' ? 'استخراج الرسالة المخفية من PNG (LSB Decode)' : 'Upload & Extract Hidden LSB Message'}
              </h3>
            </div>

            <div
              onClick={() => extractInputRef.current?.click()}
              className="rounded-lg border border-dashed border-slate-700 hover:border-cyan-400/70 bg-[#070b11] p-5 text-center cursor-pointer transition-colors"
            >
              <input
                ref={extractInputRef}
                type="file"
                accept="image/png,.png"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) handleExtractUpload(f);
                }}
              />
              <Eye className="w-6 h-6 text-cyan-400 mx-auto mb-2" />
              <p className="text-xs font-medium text-slate-200">
                {lang === 'ar'
                  ? 'ارفع صورة cyberlabx_stego.png المحمّلة لإعادة استخراج الرسالة'
                  : 'Upload the downloaded cyberlabx_stego.png to extract the hidden message'}
              </p>
            </div>

            {extractPreviewUrl && (
              <img
                src={extractPreviewUrl}
                alt="Uploaded steganography test image"
                referrerPolicy="no-referrer"
                className="max-h-36 rounded border border-slate-800"
              />
            )}

            {extractResult && (
              <div
                className={`p-4 rounded-lg border text-xs space-y-2 ${
                  extractResult.found
                    ? 'border-emerald-500/40 bg-emerald-950/20 text-emerald-100'
                    : 'border-amber-500/40 bg-amber-950/20 text-amber-200'
                }`}
              >
                {extractResult.found ? (
                  <>
                    <div className="flex items-center justify-between font-semibold text-emerald-300">
                      <span>{lang === 'ar' ? 'تم استخراج الرسالة المخفية:' : 'Extracted Hidden Message:'}</span>
                      <span className="font-mono tabular-nums" dir="ltr">{extractResult.byteLength} bytes</span>
                    </div>
                    <p className="p-3 rounded bg-[#070b11] border border-emerald-500/30 font-mono text-sm text-slate-100 break-words" dir="ltr">
                      {extractResult.message}
                    </p>
                  </>
                ) : (
                  <p>{extractResult.error}</p>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 3: HARMLESS METADATA MANIPULATION */}
      {activeTab === 'metadata_edit' && (
        <div className="rounded-xl border border-slate-800 bg-[#0b111a] p-6 space-y-5">
          <div className="flex items-start justify-between gap-4 flex-wrap pb-4 border-b border-slate-800">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Layers className="w-5 h-5 text-cyan-400" />
                <h3 className="text-base font-semibold text-slate-100">
                  {lang === 'ar'
                    ? 'تعديل وتنظيف البيانات الوصفية غير الضارة (PNG tEXt Chunks)'
                    : 'Harmless PNG Metadata Manipulation & Sanitization'}
                </h3>
              </div>
              <p className="text-xs text-slate-400">
                {lang === 'ar'
                  ? 'توضح هذه التجربة كيف تحمل الصور بيانات وصفية مثل التعليقات أو اسم المؤلف (tEXt)، وكيف يتم فحصها أو إزالتها دفاعياً لحماية الخصوصية.'
                  : 'Demonstrates how lossless PNG binaries store non-pixel tEXt metadata chunks—and how defenders strip metadata to protect privacy.'}
              </p>
            </div>
            {currentFile && (
              <button
                type="button"
                onClick={handleDownloadCurrent}
                className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 bg-slate-900 text-xs font-medium text-slate-200 hover:border-cyan-400 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>{lang === 'ar' ? 'تحميل الصورة الحالية' : 'Download Current PNG'}</span>
              </button>
            )}
          </div>

          {!report || report.detectedSignature !== 'PNG' ? (
            <div className="p-4 rounded-lg bg-[#070b11] border border-slate-800 text-xs text-slate-300 flex items-center justify-between flex-wrap gap-3">
              <span>
                {lang === 'ar'
                  ? 'يرجى تحميل صورة PNG في علامة التبويب الأولى أو تحميل عينة PNG للبدء.'
                  : 'Load a PNG image first to practice harmless tEXt chunk manipulation and sanitization.'}
              </span>
              <button
                type="button"
                onClick={() => handleLoadSample('schematic')}
                className="px-3 py-1.5 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-300 cursor-pointer"
              >
                {lang === 'ar' ? 'تحميل عينة PNG' : 'Load Sample PNG'}
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
              <div className="space-y-3">
                <label className="block text-xs font-medium text-slate-300">
                  {lang === 'ar' ? 'اسم المفتاح (tEXt Keyword):' : 'Chunk Keyword:'}
                </label>
                <input
                  type="text"
                  dir="ltr"
                  value={metaKey}
                  onChange={(e) => setMetaKey(e.target.value)}
                  className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-3 py-2 text-xs font-mono text-slate-100"
                />
                <label className="block text-xs font-medium text-slate-300">
                  {lang === 'ar' ? 'القيمة النصية غير الضارة:' : 'Harmless Metadata Value:'}
                </label>
                <input
                  type="text"
                  value={metaValue}
                  onChange={(e) => setMetaValue(e.target.value)}
                  className="w-full rounded-lg bg-[#070b11] border border-slate-700 px-3 py-2 text-xs font-mono text-slate-100"
                />
                <div className="flex flex-wrap gap-2.5 pt-2">
                  <button
                    type="button"
                    onClick={handleInjectMetadata}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-xs hover:bg-cyan-400 cursor-pointer"
                  >
                    <span>{lang === 'ar' ? 'إضافة مقطع tEXt آمن' : 'Add Harmless tEXt Chunk'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleStripMetadata}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-rose-500/40 bg-rose-500/10 text-rose-300 font-medium text-xs hover:bg-rose-500/20 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>{lang === 'ar' ? 'تنظيف البيانات الوصفية' : 'Strip Optional Metadata'}</span>
                  </button>
                </div>
                {metaStatus && <p className="text-xs text-emerald-300 pt-1">{metaStatus}</p>}
              </div>

              <div className="rounded-lg bg-[#070b11] border border-slate-800 p-4 space-y-2">
                <p className="text-xs font-semibold text-slate-200">
                  {lang === 'ar' ? 'مقاطع tEXt و Metadata الحالية داخل الصورة:' : 'Live Metadata Notes in Active Image:'}
                </p>
                {report.metadataNotes.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    {lang === 'ar' ? 'الصورة نظيفة ولا تحتوي مقاطع نصية.' : 'Clean PNG: no tEXt or eXIf chunks present.'}
                  </p>
                ) : (
                  <ul className="space-y-1.5 text-xs font-mono text-amber-300" dir="ltr">
                    {report.metadataNotes.map((note, idx) => (
                      <li key={idx}>• {note}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 4: EDUCATION & INTERACTIVE EXERCISE */}
      {activeTab === 'education' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {[
              {
                titleEn: 'Malformed Image Files & Parser Vulnerabilities',
                titleAr: 'الملفات المشوهة وثغرات محللات الصور (Image Parser Vulnerabilities)',
                bodyEn:
                  'Browsers and OS viewers rely on native decoding libraries (libpng, libjpeg, WebP). Malformed chunk lengths or crafted headers historically caused memory corruption (buffer overflows) when parsers trusted unvalidated file dimensions.',
                bodyAr:
                  'تعتمد المتصفحات وأنظمة التشغيل على مكتبات فك ترميز الصور. قد تؤدي ملفات الصور ذات الرؤوس المشوهة (Malformed Headers) أو الأطوال غير الصالحة إلى ثغرات ذاكرة في المحلل إذا لم يتم التحقق من الحدود الصارمة للملف.',
              },
              {
                titleEn: 'Embedded Metadata (EXIF / XMP / tEXt)',
                titleAr: 'البيانات الوصفية المضمنة (Embedded Metadata)',
                bodyEn:
                  'Cameras store GPS coordinates, device models, and timestamps in EXIF segments, while PNG allows tEXt/iTXt chunks. Defenders strip metadata on upload to prevent unintended privacy leaks or hidden text strings.',
                bodyAr:
                  'تخزن الصور معلومات مثل نوع الكاميرا وإحداثيات GPS داخل EXIF أو نصوص داخل مقاطع tEXt في PNG. يقوم المدافعون بتنظيف هذه البيانات عند الرفع لحماية الخصوصية ومنع إخفاء نصوص داخلها.',
              },
              {
                titleEn: 'Suspicious File Extensions & Magic Bytes',
                titleAr: 'الامتدادات المشبوهة ومطابقة التوقيع الثنائي (Magic Bytes)',
                bodyEn:
                  'Attack campaigns sometimes use double extensions (invoice.pdf.exe) or rename a binary with a .jpg extension. Security scanners verify the actual Magic Bytes (e.g. 89 50 4E 47 for PNG) rather than trusting filenames.',
                bodyAr:
                  'يلجأ المهاجمون أحياناً لامتدادات مزدوجة أو تغيير امتداد ملف تنفيذي إلى .jpg. لذلك تفحص أنظمة الحماية البايتات السحرية (Magic Bytes) الأولى للملف وليس الاسم فقط.',
              },
              {
                titleEn: 'Steganography vs. Malware Exploitation',
                titleAr: 'الفرق بين Steganography واستغلال الثغرات (Exploitation)',
                bodyEn:
                  'LSB Steganography hides passive data inside pixel noise—it does NOT execute code on its own. Exploitation targets a bug in the decoder itself. Defense involves re-encoding untrusted images and validating binary signatures.',
                bodyAr:
                  'تقنية Steganography تخفي بيانات خاملة داخل وحدات البكسل ولا تُنفّذ كوداً بمفردها، بينما الاستغلال (Exploitation) يستهدف خطأ برمجياً في محلل الصور نفسه. الحماية تكون بإعادة ترميز الصور غير الموثوقة والتحقق من التوقيع.',
              },
            ].map((card, i) => (
              <div key={i} className="rounded-xl border border-slate-800 bg-[#0b111a] p-5 space-y-2">
                <div className="flex items-center gap-2 text-emerald-400">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <h4 className="text-sm font-semibold text-slate-100">
                    {lang === 'ar' ? card.titleAr : card.titleEn}
                  </h4>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {lang === 'ar' ? card.bodyAr : card.bodyEn}
                </p>
              </div>
            ))}
          </div>

          {/* Interactive Exercise */}
          <div className="rounded-xl border border-cyan-500/30 bg-[#0b131e] p-5 space-y-4">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <h4 className="text-sm font-semibold text-cyan-300">
                {lang === 'ar' ? 'تمرين تفاعلي — مختبر أمن الصور' : 'Interactive Exercise — Image Security Verification'}
              </h4>
              {exerciseCompleted && (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>{lang === 'ar' ? 'مكتمل' : 'Completed'}</span>
                </span>
              )}
            </div>

            <p className="text-sm text-slate-200">
              {lang === 'ar'
                ? 'لماذا يفشل استخراج رسالة LSB Steganography غالباً إذا تم حفظ الصورة بصيغة JPEG بدلاً من PNG، وكيف نتحقق من نوع الملف الحقيقي؟'
                : 'Why does LSB Steganography fail when a carrier image is re-saved as JPEG instead of PNG, and how should a security tool verify the real file type?'}
            </p>

            <div className="space-y-2">
              {[
                {
                  id: 'filename',
                  en: 'Check only the file extension string (.png) because filenames cannot be forged.',
                  ar: 'الاعتماد على امتداد اسم الملف (.png) فقط لأنه لا يمكن تغييره.',
                },
                {
                  id: 'magic_lsb',
                  en: 'JPEG uses lossy compression that alters RGB LSB bits, and real type must be verified via binary Magic Bytes (e.g. 89 50 4E 47).',
                  ar: 'لأن ضغط JPEG الفاقد للبيانات يغيّر البتات الأقل أهمية (LSB)، ويجب التحقق من نوع الملف الحقيقي عبر Magic Bytes.',
                },
                {
                  id: 'sha_only',
                  en: 'Wait for an antivirus to open the image automatically without inspecting headers.',
                  ar: 'الانتظار حتى يفتح النظام الملف تلقائياً دون فحص الترويسة الثنائية.',
                },
              ].map((opt) => (
                <label
                  key={opt.id}
                  className={`flex items-start gap-3 p-3 rounded-lg border text-xs cursor-pointer transition-colors ${
                    selectedAnswer === opt.id
                      ? 'border-cyan-400 bg-cyan-500/10 text-slate-100'
                      : 'border-slate-800 bg-[#070b11] text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <input
                    type="radio"
                    name="image-exercise"
                    value={opt.id}
                    checked={selectedAnswer === opt.id}
                    onChange={() => setSelectedAnswer(opt.id)}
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
              {exerciseFeedback === 'correct' && (
                <span className="text-xs text-emerald-400">
                  {lang === 'ar' ? 'إجابة صحيحة! تم تسجيل إتمام مختبر الصور.' : 'Correct! Image Security Lab recorded as completed.'}
                </span>
              )}
              {exerciseFeedback === 'wrong' && (
                <span className="text-xs text-rose-400">
                  {lang === 'ar' ? 'حاول مجدداً — راجع دور Magic Bytes وضغط JPEG.' : 'Try again — review how lossy JPEG compression and Magic Bytes work.'}
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: PYTHON TOOL */}
      {activeTab === 'python' && <PythonToolPanel labId="image" lang={lang} onLog={(a, d) => onLog(a, d, 'info')} />}
    </div>
  );
}
