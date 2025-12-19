import express from 'express';
import { setRoutes } from './api/routes';
import { Storage } from './db/storage';
import { Scanner } from './core/scanner';
import { Inspector } from './core/inspector';
import { SignatureEngine } from './core/signatureEngine';
import { RepairEngine } from './core/repairEngine';
import { WindowsAgent } from './agents/windowsAgent';
import { LinuxAgent } from './agents/linuxAgent';
import { QuarantineManager } from './quarantine/manager';

const app = express();
const port = process.env.PORT || 3000;

// Middleware
app.use(express.json());

// Initialize core components
const storage = new Storage();
const scanner = new Scanner();
const inspector = new Inspector();
const signatureEngine = new SignatureEngine();
const repairEngine = new RepairEngine();
const windowsAgent = new WindowsAgent(scanner, inspector, signatureEngine, repairEngine);
const linuxAgent = new LinuxAgent(scanner, inspector, signatureEngine, repairEngine);
const quarantineManager = new QuarantineManager();

// Set up routes
setRoutes(app, windowsAgent, linuxAgent, quarantineManager);

// Start the server
app.listen(port, () => {
    console.log(`Cyber Police server is running on http://localhost:${port}`);
});