export class SubconverterCoreError extends Error {
    code;
    details;
    constructor(code, message, details) {
        super(message);
        this.name = 'SubconverterCoreError';
        this.code = code;
        this.details = details;
    }
}
//# sourceMappingURL=errors.js.map