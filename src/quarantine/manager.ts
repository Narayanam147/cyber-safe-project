export class QuarantineManager {
    private quarantinedFiles: Set<string>;

    constructor() {
        this.quarantinedFiles = new Set();
    }

    quarantineFile(filePath: string): void {
        this.quarantinedFiles.add(filePath);
        console.log(`File quarantined: ${filePath}`);
    }

    restoreFile(filePath: string): void {
        if (this.quarantinedFiles.has(filePath)) {
            this.quarantinedFiles.delete(filePath);
            console.log(`File restored: ${filePath}`);
        } else {
            console.log(`File not found in quarantine: ${filePath}`);
        }
    }

    listQuarantinedFiles(): string[] {
        return Array.from(this.quarantinedFiles);
    }
}