import fs from 'fs';
import axios from 'axios';
import path from 'path';

const SIGNATURES_URL = 'https://example.com/malware-signatures.json';
const SIGNATURES_FILE_PATH = path.join(__dirname, '../signatures/signatures.json');

async function updateSignatures() {
    try {
        const response = await axios.get(SIGNATURES_URL);
        const signatures = response.data;

        fs.writeFileSync(SIGNATURES_FILE_PATH, JSON.stringify(signatures, null, 2));
        console.log('Signatures updated successfully.');
    } catch (error) {
        console.error('Error updating signatures:', error);
    }
}

updateSignatures();