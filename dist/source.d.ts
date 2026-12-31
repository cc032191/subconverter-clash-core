export interface ClashEchOptions {
    enable: true;
    config?: string;
    'query-server-name'?: string;
}
export interface ParsedSourceConnection {
    type: string;
    server: string;
    port: string;
    credential: string;
    name: string;
    /** Explicit UDP preference from source link; undefined means unspecified. */
    udp?: boolean;
    /** Explicit TLS certificate verification skip flag; undefined means defer to converter. */
    skipVerify?: boolean;
    ipVersion?: string;
    hysteria2Pin?: string;
    hysteria2HopInterval?: string;
    hysteria2Up?: string;
    hysteria2Down?: string;
    echOpts?: ClashEchOptions;
}
export declare const LOCAL_PROXY_TYPES: Set<string>;
/**
 * Protocols that subconverter-ng 0.16.0 defaulted to `udp: true`,
 * whereas subconverter-ng 0.18.0 and later omit `udp` when not explicitly declared in the share link.
 */
export declare const UDP_DEFAULT_PROTOCOLS: Set<string>;
export declare function hasEmbeddedNodeLink(line: string): boolean;
export declare function normalizeProtocolType(type: string): string;
export declare function normalizeHost(host: string): string;
export declare function isValidPort(port: string): boolean;
export declare function parseBooleanSetting(value: unknown, allowYesNoOnOff?: boolean): boolean | undefined;
/**
 * Parses Hysteria2 hop-interval values into whole-second Mihomo strings:
 * e.g. `17`, `17s`, `15-30`, `15s-30s`, `0`.
 */
export declare function parseHysteria2HopInterval(value: string | null): string | undefined;
/**
 * Parses Hysteria2 bandwidth values (`up`/`down`) and converts fractional rates
 * (e.g. `1.5 Gbps`, `0.5`) to equivalent integer units that Mihomo accepts (`1500 Mbps`, `500 Kbps`).
 */
export declare function parseHysteria2Bandwidth(value: string | null): string | undefined;
/**
 * Parses a single share link into connection identity fields and recoverable Clash parameters.
 * Returns `undefined` when the link cannot be parsed or verified locally.
 */
export declare function parseSourceConnection(rawLine: string): ParsedSourceConnection | undefined;
export declare function prepareSourceCopy(line: string): {
    link: string;
    mark: ((label: string) => string) | undefined;
    connection: ParsedSourceConnection | undefined;
};
export declare function extractConvertedProxyConnection(proxy: Record<string, unknown>): ParsedSourceConnection | null;
export declare function connectionIdentityKey(node: Pick<ParsedSourceConnection, 'type' | 'server' | 'port' | 'credential'>): string;
export declare function diffConnectionIdentity(expected: Pick<ParsedSourceConnection, 'type' | 'server' | 'port' | 'credential'>, actual: Pick<ParsedSourceConnection, 'type' | 'server' | 'port' | 'credential'>): string[];
export declare function describeUnverifiedSourceLine(line: string): string;
