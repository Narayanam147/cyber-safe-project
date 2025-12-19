import * as fs from 'fs';
import * as path from 'path';
import { exec } from 'child_process';
import { promisify } from 'util';
import { DetectedThreat, RepairResult, RemediationType, RemediationAction } from '../types';

const execAsync = promisify(exec);

/**
 * Automated repair and remediation engine
 */
export class RepairEngine {
  private backupDir: string = './backups';
  private quarantineDir: string = './quarantine';

  constructor() {
    this.ensureDirectories();
  }

  /**
   * Ensure required directories exist
   */
  private ensureDirectories(): void {
    [this.backupDir, this.quarantineDir].forEach(dir => {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    });
  }

  /**
   * Repair detected threat
   */
  async repairThreat(threat: DetectedThreat): Promise<RepairResult> {
    console.log(`\n🔧 Attempting to repair threat: ${threat.signature.name}`);
    
    const actionsPerformed: RemediationAction[] = [];
    const errors: string[] = [];
    let requiresReboot = false;

    try {
      // Create backup before any action
      if (threat.filePath) {
        await this.createBackup(threat.filePath);
      }

      // Execute remediation actions
      if (threat.signature.remediation) {
        for (const action of threat.signature.remediation) {
          try {
            await this.executeAction(action, threat);
            actionsPerformed.push(action);
            
            if (action.requiresReboot) {
              requiresReboot = true;
            }
          } catch (error: any) {
            errors.push(`Failed to execute ${action.type}: ${error.message}`);
          }
        }
      } else {
        // Default action: quarantine
        if (threat.filePath) {
          await this.quarantineFile(threat.filePath);
          actionsPerformed.push({
            type: RemediationType.QUARANTINE,
            target: threat.filePath,
            description: 'File moved to quarantine'
          });
        }
      }

      console.log(`✓ Repair completed. Actions: ${actionsPerformed.length}, Errors: ${errors.length}`);

      return {
        success: errors.length === 0,
        threatId: threat.id,
        actionsPerformed,
        errors: errors.length > 0 ? errors : undefined,
        requiresReboot
      };

    } catch (error: any) {
      console.error(`✗ Repair failed: ${error.message}`);
      return {
        success: false,
        threatId: threat.id,
        actionsPerformed,
        errors: [error.message],
        requiresReboot: false
      };
    }
  }

  /**
   * Execute a single remediation action
   */
  private async executeAction(action: RemediationAction, threat: DetectedThreat): Promise<void> {
    console.log(`  ➤ Executing: ${action.description}`);

    switch (action.type) {
      case RemediationType.DELETE_FILE:
        await this.deleteFile(action.target);
        break;

      case RemediationType.QUARANTINE:
        await this.quarantineFile(action.target);
        break;

      case RemediationType.TERMINATE_PROCESS:
        await this.terminateProcess(parseInt(action.target));
        break;

      case RemediationType.REMOVE_REGISTRY_KEY:
        await this.removeRegistryKey(action.target);
        break;

      case RemediationType.BLOCK_NETWORK:
        await this.blockNetwork(action.target);
        break;

      case RemediationType.RESTORE_FILE:
        await this.restoreFile(action.target);
        break;

      case RemediationType.REPAIR_SYSTEM_FILE:
        await this.repairSystemFile(action.target);
        break;
    }
  }

  /**
   * Delete a file safely
   */
  private async deleteFile(filePath: string): Promise<void> {
    if (fs.existsSync(filePath)) {
      fs.unlinkSync(filePath);
      console.log(`    ✓ Deleted: ${filePath}`);
    }
  }

  /**
   * Move file to quarantine
   */
  async quarantineFile(filePath: string): Promise<string> {
    if (!fs.existsSync(filePath)) {
      throw new Error('File not found');
    }

    const fileName = path.basename(filePath);
    const quarantinePath = path.join(this.quarantineDir, `${Date.now()}-${fileName}`);
    
    fs.renameSync(filePath, quarantinePath);
    console.log(`    ✓ Quarantined: ${filePath} → ${quarantinePath}`);
    
    return quarantinePath;
  }

  /**
   * Create backup of file
   */
  private async createBackup(filePath: string): Promise<void> {
    if (!fs.existsSync(filePath)) return;

    const fileName = path.basename(filePath);
    const backupPath = path.join(this.backupDir, `${Date.now()}-${fileName}`);
    
    fs.copyFileSync(filePath, backupPath);
    console.log(`    ✓ Backup created: ${backupPath}`);
  }

  /**
   * Terminate a process
   */
  private async terminateProcess(pid: number): Promise<void> {
    try {
      if (process.platform === 'win32') {
        await execAsync(`taskkill /F /PID ${pid}`);
      } else {
        await execAsync(`kill -9 ${pid}`);
      }
      console.log(`    ✓ Terminated process: ${pid}`);
    } catch (error: any) {
      console.error(`    ✗ Failed to terminate process: ${error.message}`);
    }
  }

  /**
   * Remove Windows registry key
   */
  private async removeRegistryKey(keyPath: string): Promise<void> {
    if (process.platform !== 'win32') {
      console.log('    ⊘ Registry operations only available on Windows');
      return;
    }

    try {
      await execAsync(`reg delete "${keyPath}" /f`);
      console.log(`    ✓ Removed registry key: ${keyPath}`);
    } catch (error: any) {
      console.error(`    ✗ Failed to remove registry key: ${error.message}`);
    }
  }

  /**
   * Block network connection
   */
  private async blockNetwork(target: string): Promise<void> {
    console.log(`    ➤ Blocking network: ${target}`);
    // Would integrate with firewall in production
  }

  /**
   * Restore file from backup
   */
  async restoreFile(filePath: string): Promise<void> {
    const fileName = path.basename(filePath);
    const backups = fs.readdirSync(this.backupDir)
      .filter(f => f.endsWith(fileName))
      .sort()
      .reverse();

    if (backups.length === 0) {
      throw new Error('No backup found');
    }

    const backupPath = path.join(this.backupDir, backups[0]);
    fs.copyFileSync(backupPath, filePath);
    console.log(`    ✓ Restored from backup: ${fileName}`);
  }

  /**
   * Repair system file using SFC (Windows) or package manager (Linux)
   */
  private async repairSystemFile(filePath: string): Promise<void> {
    if (process.platform === 'win32') {
      console.log('    ➤ Running System File Checker...');
      await execAsync('sfc /scannow');
    } else {
      console.log('    ➤ Use package manager to verify system files');
    }
  }

  /**
   * Batch repair multiple threats
   */
  async repairMultiple(threats: DetectedThreat[]): Promise<RepairResult[]> {
    const results: RepairResult[] = [];
    
    console.log(`\n🔧 Repairing ${threats.length} threats...`);
    
    for (const threat of threats) {
      const result = await this.repairThreat(threat);
      results.push(result);
    }

    const successCount = results.filter(r => r.success).length;
    console.log(`\n✓ Repair summary: ${successCount}/${threats.length} successful`);

    return results;
  }
}