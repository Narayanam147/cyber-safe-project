import { Router } from 'express';
import { WindowsAgent } from '../agents/windowsAgent';
import { LinuxAgent } from '../agents/linuxAgent';

const router = Router();

router.post('/scan/windows', async (req, res) => {
    const agent = new WindowsAgent();
    try {
        const report = await agent.performScan();
        res.status(200).json(report);
    } catch (error) {
        res.status(500).json({ error: 'Failed to perform scan on Windows' });
    }
});

router.post('/scan/linux', async (req, res) => {
    const agent = new LinuxAgent();
    try {
        const report = await agent.performScan();
        res.status(200).json(report);
    } catch (error) {
        res.status(500).json({ error: 'Failed to perform scan on Linux' });
    }
});

router.post('/report', (req, res) => {
    const { report } = req.body;
    // Logic to handle the report (e.g., save to database)
    res.status(200).json({ message: 'Report received successfully' });
});

export const setRoutes = (app) => {
    app.use('/api', router);
};