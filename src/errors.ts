import type { ClashRoutingIssue } from './clash-routing.js';

export type SubconverterCoreErrorCode =
  | 'clash_routing_unsafe'
  | 'hysteria2_ports_invalid'
  | 'hysteria2_ports_conflict'
  | 'hysteria2_url_invalid'
  | 'clash_source_all_unverified'
  | 'clash_source_node_invalid'
  | 'clash_yaml_invalid'
  | 'clash_structure_invalid'
  | 'clash_node_count_mismatch'
  | 'clash_server_blank'
  | 'clash_no_real_nodes'
  | 'clash_node_marker_missing'
  | 'clash_node_marker_invalid'
  | 'clash_node_marker_duplicate'
  | 'clash_node_marker_in_output'
  | 'clash_node_identity_mismatch'
  | 'clash_partial_references_invalid'
  | 'clash_dns_strip_failed'
  | 'clash_alias_error';

export interface SubconverterCoreErrorDetails {
  routingIssues?: ClashRoutingIssue[];
  /** 0-based index in the source lines array when applicable. */
  sourceIndex?: number;
  /** 1-based node position when applicable. */
  nodeIndex?: number;
  protocol?: string;
  fields?: string[];
  detail?: string;
}

export class SubconverterCoreError extends Error {
  readonly code: SubconverterCoreErrorCode;
  readonly details?: SubconverterCoreErrorDetails;

  constructor(
    code: SubconverterCoreErrorCode,
    message: string,
    details?: SubconverterCoreErrorDetails
  ) {
    super(message);
    this.name = 'SubconverterCoreError';
    this.code = code;
    this.details = details;
  }
}
