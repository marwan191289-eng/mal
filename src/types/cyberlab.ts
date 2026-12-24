export type LabId = 'image' | 'url' | 'android' | 'malware';

export type Language = 'en' | 'ar';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface ActivityLogEntry {
  id: string;
  timestamp: string;
  lab: LabId | 'system';
  action: string;
  detail: string;
  severity: Severity;
}

export interface SecurityAlert {
  id: string;
  timestamp: string;
  lab: LabId;
  title: string;
  description: string;
  severity: Exclude<Severity, 'info'>;
  acknowledged: boolean;
}

export interface ExerciseProgress {
  image: boolean;
  url: boolean;
  android: boolean;
  malware: boolean;
}

export interface LabTelemetrySummary {
  imageInspectedCount: number;
  stegoOperationsCount: number;
  urlsAnalyzedCount: number;
  phishingSimTested: boolean;
  manifestsAuditedCount: number;
  androidEventsSimulated: number;
  socEventsGenerated: number;
  socAlertsTriggered: number;
}

export interface CyberLabReport {
  platform: 'CYBER LAB X';
  generatedAt: string;
  disclaimer: string;
  language: Language;
  learningProgress: {
    completedExercises: ExerciseProgress;
    completionPercent: number;
  };
  labMetrics: LabTelemetrySummary;
  alerts: SecurityAlert[];
  recentActivityLogs: ActivityLogEntry[];
}
