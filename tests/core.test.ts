import { Scanner } from '../src/core/scanner';
import { Inspector } from '../src/core/inspector';

describe('Core Functionality Tests', () => {
    let scanner: Scanner;
    let inspector: Inspector;

    beforeEach(() => {
        scanner = new Scanner();
        inspector = new Inspector();
    });

    describe('Scanner Tests', () => {
        test('should scan for malware', async () => {
            const result = await scanner.scanForMalware();
            expect(result).toBeDefined();
            expect(result).toHaveProperty('malwareFound');
        });

        test('should scan for vulnerabilities', async () => {
            const result = await scanner.scanForVulnerabilities();
            expect(result).toBeDefined();
            expect(result).toHaveProperty('vulnerabilitiesFound');
        });
    });

    describe('Inspector Tests', () => {
        test('should inspect a file for suspicious behavior', async () => {
            const result = await inspector.inspectFile('path/to/file');
            expect(result).toBeDefined();
            expect(result).toHaveProperty('suspicious');
        });

        test('should inspect a process for suspicious behavior', async () => {
            const result = await inspector.inspectProcess('processId');
            expect(result).toBeDefined();
            expect(result).toHaveProperty('suspicious');
        });
    });
});