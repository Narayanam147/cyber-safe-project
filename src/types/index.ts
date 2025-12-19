// Core Types for Cyber Police System

export interface ThreatSignature {
  id: string;
  name: string;
  type: ThreatType;
  severity: SeverityLevel;
  pattern: string | RegExp;
  hash?: string;
  description: string;
  indicators: string[];
  remediation?: RemediationAction[];
}

export enum ThreatType {
  VIRUS = 'virus',
  TROJAN = 'trojan',
  ROOTKIT = 'rootkit',
  SPYWARE = 'spyware',
  ADWARE = 'adware',
  RANSOMWARE = 'ransomware',
  WORM = 'worm',
  BACKDOOR = 'backdoor',
  KEYLOGGER = 'keylogger',
  EXPLOIT = 'exploit',
  CRYPTOMINER = 'cryptominer',
  SUSPICIOUS_BEHAVIOR = 'suspicious_behavior',
  UNKNOWN = 'unknown'
}

export enum SeverityLevel {
  CRITICAL = 'critical',
  HIGH = 'high',
  MEDIUM = 'medium',
  LOW = 'low',
  INFO = 'info'
}

export interface ScanResult {
  id: string;
  timestamp: Date;
  scanType: ScanType;
  path: string;
  threatsFound: DetectedThreat[];
  filesScanned: number;
  duration: number;
  status: ScanStatus;
}

export enum ScanType {
  QUICK = 'quick',
  FULL = 'full',
  CUSTOM = 'custom',
  MEMORY = 'memory',
  REGISTRY = 'registry',
  NETWORK = 'network'
}

export enum ScanStatus {
  IN_PROGRESS = 'in_progress',
  COMPLETED = 'completed',
  FAILED = 'failed',
  CANCELLED = 'cancelled'
}

export interface DetectedThreat {
  id: string;
  signature: ThreatSignature;
  filePath?: string;
  processId?: number;
  registryKey?: string;
  detectionMethod: DetectionMethod;
  timestamp: Date;
  quarantined: boolean;
  repaired: boolean;
  details: ThreatDetails;
}

export enum DetectionMethod {
  SIGNATURE = 'signature',
  HEURISTIC = 'heuristic',
  BEHAVIORAL = 'behavioral',
  MEMORY_SCAN = 'memory_scan',
  NETWORK_ANALYSIS = 'network_analysis',
  INTEGRITY_CHECK = 'integrity_check'
}

export interface ThreatDetails {
  fileHash?: string;
  fileSize?: number;
  creationDate?: Date;
  modificationDate?: Date;
  permissions?: string;
  ownerInfo?: string;
  digitalSignature?: boolean;
  parentProcess?: string;
  commandLine?: string;
  networkConnections?: NetworkConnection[];
  registryModifications?: RegistryModification[];
}

export interface NetworkConnection {
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  protocol: string;
  state: string;
}

export interface RegistryModification {
  key: string;
  value: string;
  data: string;
  action: 'create' | 'modify' | 'delete';
}

export interface RemediationAction {
  type: RemediationType;
  target: string;
  description: string;
  requiresReboot?: boolean;
}

export enum RemediationType {
  DELETE_FILE = 'delete_file',
  TERMINATE_PROCESS = 'terminate_process',
  REMOVE_REGISTRY_KEY = 'remove_registry_key',
  BLOCK_NETWORK = 'block_network',
  RESTORE_FILE = 'restore_file',
  QUARANTINE = 'quarantine',
  REPAIR_SYSTEM_FILE = 'repair_system_file'
}

export interface QuarantineItem {
  id: string;
  originalPath: string;
  quarantinePath: string;
  threat: DetectedThreat;
  timestamp: Date;
  canRestore: boolean;
}

export interface ScanOptions {
  path: string;
  scanType: ScanType;
  deepScan?: boolean;
  followSymlinks?: boolean;
  scanArchives?: boolean;
  scanMemory?: boolean;
  scanRegistry?: boolean;
  maxFileSize?: number;
  excludePaths?: string[];
  autoRepair?: boolean;
  autoQuarantine?: boolean;
}

export interface SystemInfo {
  platform: 'windows' | 'linux' | 'darwin';
  arch: string;
  version: string;
  hostname: string;
  isAdmin: boolean;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  path: string;
  commandLine: string;
  parentPid: number;
  cpuUsage: number;
  memoryUsage: number;
  connections: NetworkConnection[];
  suspiciousScore: number;
}

export interface RepairResult {
  success: boolean;
  threatId: string;
  actionsPerformed: RemediationAction[];
  errors?: string[];
  requiresReboot: boolean;
}

export interface ScanProgress {
  scanId: string;
  currentFile: string;
  filesScanned: number;
  threatsFound: number;
  percentComplete: number;
  estimatedTimeRemaining: number;
}

// Legacy interface for backward compatibility
export interface MalwareSignature extends ThreatSignature {}

export interface ScanReport {
  timestamp: Date;
  scannedFiles: number;
  infectedFiles: number;
  vulnerabilitiesFound: number;
  details: string[];
}