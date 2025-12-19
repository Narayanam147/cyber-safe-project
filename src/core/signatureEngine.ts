import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import { ThreatSignature, DetectionMethod, DetectedThreat, ThreatType, SeverityLevel } from '../types';

export class SignatureEngine {
  private signatures: Map<string, ThreatSignature> = new Map();
  private signatureFilePath: string;

  constructor(signatureFilePath: string = './signatures/signatures.json') {
    this.signatureFilePath = signatureFilePath;
    this.loadSignatures();
  }

  /**
   * Load threat signatures from JSON file
   */
  private loadSignatures(): void {
    try {
      const data = fs.readFileSync(this.signatureFilePath, 'utf-8');
      const sigData = JSON.parse(data);
      
      if (sigData.signatures && Array.isArray(sigData.signatures)) {
        sigData.signatures.forEach((sig: any) => {
          this.signatures.set(sig.id, sig as ThreatSignature);
        });
        console.log(`✓ Loaded ${this.signatures.size} threat signatures`);
      }
    } catch (error) {
      console.error('Failed to load signatures:', error);
      this.loadDefaultSignatures();
    }
  }

  /**
   * Load default signatures if file doesn't exist
   */
  private loadDefaultSignatures(): void {
    const defaultSignatures: ThreatSignature[] = [
      {
        id: 'SIG-001',
        name: 'Generic Trojan Pattern',
        type: ThreatType.TROJAN,
        severity: SeverityLevel.HIGH,
        pattern: 'CreateRemoteThread|WriteProcessMemory|VirtualAllocEx',
        description: 'Detects common trojan injection patterns',
        indicators: ['CreateRemoteThread', 'WriteProcessMemory', 'VirtualAllocEx']
      }
    ];

    defaultSignatures.forEach(sig => this.signatures.set(sig.id, sig));
  }

  /**
   * Scan file content against all signatures
   */
  async scanFile(filePath: string): Promise<DetectedThreat[]> {
    const threats: DetectedThreat[] = [];

    try {
      const fileContent = fs.readFileSync(filePath, 'utf-8');
      const fileHash = this.calculateFileHash(filePath);
      const stats = fs.statSync(filePath);

      // Check against all signatures
      for (const [id, signature] of this.signatures) {
        if (this.matchesSignature(fileContent, signature) || 
            (signature.hash && signature.hash === fileHash)) {
          
          threats.push({
            id: `THREAT-${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
            signature,
            filePath,
            detectionMethod: signature.hash ? DetectionMethod.SIGNATURE : DetectionMethod.HEURISTIC,
            timestamp: new Date(),
            quarantined: false,
            repaired: false,
            details: {
              fileHash,
              fileSize: stats.size,
              creationDate: stats.birthtime,
              modificationDate: stats.mtime,
              permissions: stats.mode.toString(8)
            }
          });
        }
      }
    } catch (error: any) {
      if (error.code !== 'EISDIR') {
        // Silently skip non-text files
      }
    }

    return threats;
  }

  /**
   * Check if content matches a signature pattern
   */
  private matchesSignature(content: string, signature: ThreatSignature): boolean {
    try {
      const pattern = typeof signature.pattern === 'string' 
        ? new RegExp(signature.pattern, 'i') 
        : signature.pattern;
      
      return pattern.test(content);
    } catch (error) {
      return false;
    }
  }

  /**
   * Calculate SHA-256 hash of a file
   */
  public calculateFileHash(filePath: string): string {
    try {
      const fileBuffer = fs.readFileSync(filePath);
      const hash = crypto.createHash('sha256');
      hash.update(fileBuffer);
      return hash.digest('hex');
    } catch (error) {
      return '';
    }
  }

  /**
   * Add new signature to the engine
   */
  addSignature(signature: ThreatSignature): void {
    this.signatures.set(signature.id, signature);
  }

  /**
   * Update signatures from external source
   */
  async updateSignatures(): Promise<number> {
    console.log('Updating threat signatures...');
    // In production, this would fetch from a remote server
    this.loadSignatures();
    return this.signatures.size;
  }

  /**
   * Get all loaded signatures
   */
  getSignatures(): ThreatSignature[] {
    return Array.from(this.signatures.values());
  }

  /**
   * Get signature by ID
   */
  getSignature(id: string): ThreatSignature | undefined {
    return this.signatures.get(id);
  }

  /**
   * Behavioral analysis - check for suspicious patterns
   */
  analyzeBehavior(content: string): { suspicious: boolean; indicators: string[] } {
    const suspiciousIndicators: string[] = [];
    
    const behaviorPatterns = [
      { pattern: /eval\s*\(/gi, indicator: 'Dynamic code execution (eval)' },
      { pattern: /exec\s*\(/gi, indicator: 'Command execution' },
      { pattern: /base64_decode/gi, indicator: 'Base64 decoding (possible obfuscation)' },
      { pattern: /CreateObject\s*\(/gi, indicator: 'COM object creation' },
      { pattern: /WScript\.Shell/gi, indicator: 'Windows Script Host access' },
      { pattern: /cmd\.exe|powershell\.exe/gi, indicator: 'Shell execution' },
      { pattern: /\\registry\\|HKEY_/gi, indicator: 'Registry access' },
      { pattern: /socket|connect|bind|listen/gi, indicator: 'Network operations' }
    ];

    behaviorPatterns.forEach(({ pattern, indicator }) => {
      if (pattern.test(content)) {
        suspiciousIndicators.push(indicator);
      }
    });

    return {
      suspicious: suspiciousIndicators.length > 2,
      indicators: suspiciousIndicators
    };
  }
}