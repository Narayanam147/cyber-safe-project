import request from 'supertest';
import { app } from '../src/api/server';

describe('API Endpoints', () => {
    it('should respond with a 200 status for the scan endpoint', async () => {
        const response = await request(app).post('/api/scan').send({
            target: 'C:\\path\\to\\scan' // Example path for Windows
        });
        expect(response.status).toBe(200);
        expect(response.body).toHaveProperty('report');
    });

    it('should respond with a 200 status for the report endpoint', async () => {
        const response = await request(app).get('/api/report');
        expect(response.status).toBe(200);
        expect(response.body).toHaveProperty('reports');
    });

    it('should return a 400 status for invalid scan requests', async () => {
        const response = await request(app).post('/api/scan').send({});
        expect(response.status).toBe(400);
        expect(response.body).toHaveProperty('error');
    });
});