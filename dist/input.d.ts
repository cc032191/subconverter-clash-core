export interface NodeSourceRow {
    /** Original share link, trimmed only at the ends. Contains credentials. */
    data: string;
    /** Zero-based physical line index, including blank and comment lines. */
    lineIndex: number;
    /** One-based position among node lines. */
    sourcePosition: number;
    type: string;
    name: string;
}
export declare function nodeSourceLines(sourceText: string): Generator<{
    data: string;
    lineIndex: number;
    sourcePosition: number;
}, void, unknown>;
export declare function sourceProtocol(data: string): string;
export declare function sourceLabel(data: string, position: number): string;
/** Check a decoded, one-link-per-line list without requiring Clash compatibility. */
export declare function parseNodeSourceForStorage(sourceText: string): NodeSourceRow[];
