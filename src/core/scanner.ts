import * as fs from 'fs';
import * as path from 'path';
import { DetectedThreat, ScanOptions, ScanResult, ScanType, ScanStatus } from '../types';
import { SignatureEngine } from './signatureEngine';

export class Scanner {
  private signatureEngine: SignatureEngine;
  private scannedFiles: number = 0;
  private threatsFound: DetectedThreat[] = [];
  private isScanning: boolean = false;

  constructor() {
    this.signatureEngine = new SignatureEngine();
  }

  /**
   * Perform a file system scan
   */
  async scan(options: ScanOptions): Promise<ScanResult> {
    const startTime = Date.now();
    this.scannedFiles = 0;
    this.threatsFound = [];
    this.isScanning = true;

    console.log(`\n🔍 Starting ${options.scanType} scan on: ${options.path}`);
    console.log('─'.repeat(60));

    try {
      await this.scanDirectory(options.path, options);
      
      const duration = Date.now() - startTime;
      const result: ScanResult = {
        id: `SCAN-${Date.now()}`,
        timestamp: new Date(),
        scanType: options.scanType,
        path: options.path,
        threatsFound: this.threatsFound,
        filesScanned: this.scannedFiles,
        duration,
        status: ScanStatus.COMPLETED
      };

      this.printSummary(result);
      return result;

    } catch (error: any) {
      console.error('Scan failed:', error.message);
      return {
        id: `SCAN-${Date.now()}`,
        timestamp: new Date(),
        scanType: options.scanType,
        path: options.path,
        threatsFound: this.threatsFound,
        filesScanned: this.scannedFiles,
        duration: Date.now() - startTime,
        status: ScanStatus.FAILED
      };
    } finally {
      this.isScanning = false;
    }
  }

  /**
   * Recursively scan directory
   */
  private async scanDirectory(dirPath: string, options: ScanOptions): Promise<void> {
    try {
      const entries = fs.readdirSync(dirPath, { withFileTypes: true });

      for (const entry of entries) {
        if (!this.isScanning) break;

        const fullPath = path.join(dirPath, entry.name);

        // Check exclusions
        if (this.shouldExclude(fullPath, options.excludePaths || [])) {
          continue;
        }

        if (entry.isDirectory()) {
          await this.scanDirectory(fullPath, options);
        } else if (entry.isFile()) {
          await this.scanFile(fullPath, options);
        }
      }
    } catch (error: any) {
      // Silently skip permission errors
      if (error.code !== 'EACCES' && error.code !== 'EPERM') {
        // console.error(`Error scanning ${dirPath}:`, error.message);
      }
    }
  }

  /**
   * Scan individual file
   */
  private async scanFile(filePath: string, options: ScanOptions): Promise<void> {
    try {
      const stats = fs.statSync(filePath);
      
      // Check file size limit
      if (options.maxFileSize && stats.size > options.maxFileSize) {
        return;
      }

      this.scannedFiles++;
      
      // Progress indicator
      if (this.scannedFiles % 100 === 0) {
        process.stdout.write(`\r📄 Files scanned: ${this.scannedFiles} | Threats: ${this.threatsFound.length}`);
      }

      // Scan with signature engine
      const threats = await this.signatureEngine.scanFile(filePath);
      
      if (threats.length > 0) {
        this.threatsFound.push(...threats);
        console.log(`\n⚠️  THREAT DETECTED: ${filePath}`);
        threats.forEach(t => console.log(`   └─ ${t.signature.name} (${t.signature.severity})`));
      }

      // Deep scan with behavioral analysis
      if (options.deepScan) {
        await this.deepScanFile(filePath);
      }

    } catch (error: any) {
      // Skip files that can't be read
    }
  }

  /**
   * Deep scan with behavioral analysis
   */
  private async deepScanFile(filePath: string): Promise<void> {
    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      const analysis = this.signatureEngine.analyzeBehavior(content);
      
      if (analysis.suspicious) {
        const threat: DetectedThreat = {
          id: `THREAT-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
          signature: {
            id: 'BEHAVIORAL-001',
            name: 'Suspicious Behavior Detected',
            type: 'suspicious_behavior' as any,
            severity: 'medium' as any,
            pattern: 'behavioral',
            description: 'File exhibits suspicious behavioral patterns',
            indicators: analysis.indicators
          },
          filePath,
          detectionMethod: 'behavioral' as any,
          timestamp: new Date(),
          quarantined: false,
          repaired: false,
          details: {
            fileHash: this.signatureEngine.calculateFileHash(filePath)
          }
        };
        
        this.threatsFound.push(threat);
        console.log(`\n⚠️  SUSPICIOUS BEHAVIOR: ${filePath}`);
        console.log(`   └─ Indicators: ${analysis.indicators.join(', ')}`);
      }
    } catch (error) {
      // Binary files - skip
    }
  }

  /**
   * Check if path should be excluded
   */
  private shouldExclude(filePath: string, excludePaths: string[]): boolean {
    return excludePaths.some(exclude => filePath.includes(exclude));
  }

  /**
   * Print scan summary
   */
  private printSummary(result: ScanResult): void {
    console.log('\n\n' + '═'.repeat(60));
    console.log('📊 SCAN SUMMARY');
    console.log('═'.repeat(60));
    console.log(`✓ Files Scanned: ${result.filesScanned}`);
    console.log(`⚠️  Threats Found: ${result.threatsFound.length}`);
    console.log(`⏱️  Duration: ${(result.duration / 1000).toFixed(2)}s`);
    console.log(`📍 Path: ${result.path}`);
    
    if (result.threatsFound.length > 0) {
      console.log('\n🚨 DETECTED THREATS:');
      result.threatsFound.forEach((threat, index) => {
        console.log(`\n${index + 1}. ${threat.signature.name}`);
        console.log(`   Type: ${threat.signature.type}`);
        console.log(`   Severity: ${threat.signature.severity}`);
        console.log(`   File: ${threat.filePath}`);
        console.log(`   Method: ${threat.detectionMethod}`);
      });
    }
    console.log('═'.repeat(60));
  }

  /**
   * Stop ongoing scan
   */
  stopScan(): void {
    this.isScanning = false;
    console.log('\n⏸️  Scan stopped by user');
  }

  /**
   * Quick scan of current directory
   */
  async quickScan(): Promise<ScanResult> {
    const options: ScanOptions = {
      path: process.cwd(),
      scanType: ScanType.QUICK,
      deepScan: false,
      maxFileSize: 10 * 1024 * 1024, // 10MB
      excludePaths: ['node_modules', '.git', 'dist']
    };

    return this.scan(options);
  }
}