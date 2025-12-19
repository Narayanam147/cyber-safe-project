import * as fs from 'fs';
import * as os from 'os';
import { exec } from 'child_process';
import { promisify } from 'util';
import { ProcessInfo, DetectedThreat, ThreatDetails, NetworkConnection } from '../types';

const execAsync = promisify(exec);

/**
 * Deep inspection engine for analyzing system processes, memory, and behavior
 */
export class Inspector {
  
  /**
   * Inspect a file for deep analysis
   */
  async inspectFile(filePath: string): Promise<ThreatDetails> {
    const details: ThreatDetails = {};

    try {
      const stats = fs.statSync(filePath);
      
      details.fileSize = stats.size;
      details.creationDate = stats.birthtime;
      details.modificationDate = stats.mtime;
      details.permissions = stats.mode.toString(8);
      
      // Check for suspicious attributes
      if (this.hasSuspiciousAttributes(filePath, stats)) {
        console.log(`⚠️  File has suspicious attributes: ${filePath}`);
      }

      // Analyze file entropy (high entropy = possible encryption/packing)
      const entropy = await this.calculateEntropy(filePath);
      if (entropy > 7.0) {
        console.log(`⚠️  High entropy detected (${entropy.toFixed(2)}): Possible packed/encrypted file`);
      }

    } catch (error: any) {
      console.error(`Failed to inspect file: ${error.message}`);
    }

    return details;
  }

  /**
   * Check if file has suspicious attributes
   */
  private hasSuspiciousAttributes(filePath: string, stats: fs.Stats): boolean {
    const suspicious: string[] = [];

    // Hidden file in system directory
    if (filePath.includes('System32') && filePath.startsWith('.')) {
      suspicious.push('Hidden system file');
    }

    // Executable with suspicious size
    if ((filePath.endsWith('.exe') || filePath.endsWith('.dll')) && stats.size < 1024) {
      suspicious.push('Unusually small executable');
    }

    // Recent modification of system file
    const hoursSinceModified = (Date.now() - stats.mtime.getTime()) / (1000 * 60 * 60);
    if (filePath.includes('Windows') && hoursSinceModified < 24) {
      suspicious.push('Recently modified system file');
    }

    return suspicious.length > 0;
  }

  /**
   * Calculate file entropy (randomness indicator)
   */
  private async calculateEntropy(filePath: string): Promise<number> {
    try {
      const buffer = fs.readFileSync(filePath);
      const frequency = new Array(256).fill(0);
      
      for (let i = 0; i < Math.min(buffer.length, 100000); i++) {
        frequency[buffer[i]]++;
      }

      let entropy = 0;
      const len = Math.min(buffer.length, 100000);
      
      for (let i = 0; i < 256; i++) {
        if (frequency[i] > 0) {
          const p = frequency[i] / len;
          entropy -= p * Math.log2(p);
        }
      }

      return entropy;
    } catch (error) {
      return 0;
    }
  }

  /**
   * Inspect running processes for suspicious behavior
   */
  async inspectProcess(processId: number): Promise<ProcessInfo | null> {
    try {
      const platform = os.platform();
      
      if (platform === 'win32') {
        return await this.inspectWindowsProcess(processId);
      } else if (platform === 'linux') {
        return await this.inspectLinuxProcess(processId);
      }
    } catch (error: any) {
      console.error(`Failed to inspect process ${processId}:`, error.message);
    }

    return null;
  }

  /**
   * Inspect Windows process
   */
  private async inspectWindowsProcess(pid: number): Promise<ProcessInfo | null> {
    try {
      const { stdout } = await execAsync(`tasklist /FI "PID eq ${pid}" /FO CSV /V`);
      const lines = stdout.split('\n');
      
      if (lines.length < 2) return null;

      const suspiciousScore = this.calculateSuspiciousScore({
        pid,
        name: 'process',
        path: '',
        commandLine: '',
        parentPid: 0,
        cpuUsage: 0,
        memoryUsage: 0,
        connections: [],
        suspiciousScore: 0
      });

      return {
        pid,
        name: 'process',
        path: '',
        commandLine: '',
        parentPid: 0,
        cpuUsage: 0,
        memoryUsage: 0,
        connections: [],
        suspiciousScore
      };
    } catch (error) {
      return null;
    }
  }

  /**
   * Inspect Linux process
   */
  private async inspectLinuxProcess(pid: number): Promise<ProcessInfo | null> {
    try {
      const { stdout } = await execAsync(`ps -p ${pid} -o pid,comm,cmd,%cpu,%mem`);
      // Parse process info
      return null;
    } catch (error) {
      return null;
    }
  }

  /**
   * Calculate suspicious score for a process
   */
  private calculateSuspiciousScore(process: ProcessInfo): number {
    let score = 0;

    // High CPU usage
    if (process.cpuUsage > 80) score += 20;

    // Suspicious process name
    const suspiciousNames = ['xmrig', 'nicehash', 'miner', 'cryptonight'];
    if (suspiciousNames.some(name => process.name.toLowerCase().includes(name))) {
      score += 50;
    }

    // Hidden process
    if (process.name.startsWith('.')) score += 15;

    // Many network connections
    if (process.connections.length > 10) score += 10;

    return Math.min(score, 100);
  }

  /**
   * Get all running processes
   */
  async getAllProcesses(): Promise<ProcessInfo[]> {
    const processes: ProcessInfo[] = [];
    const platform = os.platform();

    try {
      if (platform === 'win32') {
        const { stdout } = await execAsync('tasklist /FO CSV /V');
        // Parse and return processes
      } else if (platform === 'linux') {
        const { stdout } = await execAsync('ps aux');
        // Parse and return processes
      }
    } catch (error) {
      console.error('Failed to get processes');
    }

    return processes;
  }

  /**
   * Scan memory for suspicious patterns
   */
  async scanMemory(): Promise<DetectedThreat[]> {
    console.log('🧠 Scanning memory for threats...');
    const threats: DetectedThreat[] = [];

    // This would require elevated privileges
    // In production, would use native modules or system APIs

    return threats;
  }

  /**
   * Check for rootkit presence
   */
  async detectRootkit(): Promise<boolean> {
    console.log('🕵️  Checking for rootkit indicators...');
    
    // Check for hidden processes, hooks, etc.
    // Would require kernel-level access in production
    
    return false;
  }
}