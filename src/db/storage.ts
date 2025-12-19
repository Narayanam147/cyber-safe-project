export class Storage {
    private storage: Map<string, any>;

    constructor() {
        this.storage = new Map();
    }

    saveData(key: string, data: any): void {
        this.storage.set(key, data);
    }

    loadData(key: string): any | undefined {
        return this.storage.get(key);
    }
}