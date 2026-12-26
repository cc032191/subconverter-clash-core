export declare const NODE_LINE_BREAK: RegExp;
export declare function encodeBase64Utf8(value: string): string;
export declare function encodeBase64UrlUtf8(value: string): string;
export declare function decodeBase64Utf8(value: string): string;
export declare function safeDecodeURIComponent(value: string): string;
export declare function sanitizeSingleLineText(value: string, maxCodePoints: number): string;
export declare function sanitizeSurrogates(value: string): string;
export declare function parseNodeDisplayName(content: string, fallbackName?: string): string;
export declare function isRecord(value: unknown): value is Record<string, unknown>;
//# sourceMappingURL=encoding.d.ts.map