export declare const NODE_LINE_BREAK: RegExp;
export declare function encodeBase64Utf8(value: string): string;
export declare function encodeBase64UrlUtf8(value: string): string;
export declare function decodeBase64Utf8(value: string): string;
export declare function safeDecodeURIComponent(value: string): string;
export declare function sanitizeSingleLineText(value: string, maxCodePoints: number): string;
export declare function sanitizeSurrogates(value: string): string;
/** Decode the original, case-sensitive payload before URL parsing can alter it. */
export declare function decodeSudokuShortLink(line: string): {
    server: string;
    port: unknown;
    key: string;
    name: string;
} | undefined;
export declare function readFragmentName(line: string): string;
export declare function parseNodeDisplayName(content: string, fallbackName?: string): string;
export declare function isRecord(value: unknown): value is Record<string, unknown>;
