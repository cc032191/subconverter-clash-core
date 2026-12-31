/**
 * Generates a digit-only Clash temporary marker prefix like `_482910384719203_`.
 * Contains no ASCII letters so it never triggers ACL4SSR country/region/rate regexes
 * (such as `KR`, `PK`, `CN`, `DE`, `CA`, `NF`, `2x`).
 */
export declare function createClashMarkerPrefix(): string;
export declare function formatClashMarker(prefix: string, oneBasedIndex: number): string;
export declare function createClashMarkerPattern(prefix: string): RegExp;
export declare function createClashMarkerPresencePattern(prefix: string): RegExp;
export declare function formatMarkedNodeName(baseName: string, prefix: string, oneBasedIndex: number): string;
/**
 * Injects a temporary marker into a share link copy without mutating the original source.
 */
export declare function injectClashMarkerIntoLink(link: string, type: string, labeledName: string): string;
export declare function markVmess(parsed: Record<string, unknown>, label: string): string;
export declare function markSsr(connection: string, params: URLSearchParams, label: string): string;
