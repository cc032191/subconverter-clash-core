export type ClashRoutingSafety = 'off' | 'audit' | 'strict';
export interface ClashRoutingOptions {
    /** Optional policy for the maintained ACL4SSR_Online template. Edits only in strict mode. */
    routingPreset?: 'acl4ssr-online';
    /** Additional exact proxy/group names whose traffic must not fall through to direct. */
    protectedGroups?: readonly string[];
}
export interface ClashRoutingIssue {
    code: 'direct_mode' | 'global_selection' | 'unknown_mode' | 'missing_rules' | 'missing_final' | 'unsupported_rule' | 'direct_path' | 'empty_group' | 'group_cycle' | 'group_depth' | 'empty_fallback' | 'unresolved_target' | 'duplicate_name' | 'dynamic_provider' | 'udp_fallthrough' | 'template_mismatch' | 'insecure_tls';
    severity: 'error' | 'warning';
    /** Name only, never the full rule or node. */
    target?: string;
    /** First observed chain of choices for a nested exit. */
    path?: string[];
    /** One-based position in the evaluated rules. */
    ruleNumber?: number;
}
type Section = Record<string, unknown>;
interface RoutingResult {
    issues: ClashRoutingIssue[];
    groups?: Section[];
    rules?: string[];
}
export declare function auditClashRouting(config: Section, options?: ClashRoutingOptions): ClashRoutingIssue[];
export declare function checkClashRouting(config: Section, options: ClashRoutingOptions, strict: boolean): RoutingResult;
export {};
