export interface Hysteria2PortSettings {
    uri: URL;
    originalPort: string | undefined;
    portRange: string | undefined;
    queryRange: string | undefined;
    ports: string | undefined;
    needsFixedPort: boolean;
}
export declare function isHysteria2Protocol(type: string): boolean;
export declare function normalizePortList(value: unknown): string | undefined;
export declare function firstPortInList(ports: string): number;
export declare function readHysteria2Ports(uri: URL): string | undefined;
export declare function parseHysteria2PortSettings(line: string): Hysteria2PortSettings | undefined;
export declare function normalizeSha256Fingerprint(value: unknown): string | undefined;
export declare function readHysteria2Pin(query: URLSearchParams): string | undefined;
/**
 * Prepares a Hysteria2 share link for subconverter-ng:
 * - If the port is omitted, defaults to :443 (per Hysteria2 URI spec).
 * - If the authority contains a port range (e.g. :20000-20100), splits it into
 *   the first fixed port plus ?mport=20000-20100.
 * - Validates certificate pins and drops blank port and pin placeholders
 *   so Go's url.Values.Get can see a later valid value.
 * - Otherwise returns the original link untouched.
 */
export declare function prepareHysteria2ClashLink(line: string): string;
/** Validate the effective pin before any link can be passed through unmarked. */
export declare function prepareHysteria2Copy(line: string): {
    link: string;
    uri: URL;
    pin: string | undefined;
} | undefined;
