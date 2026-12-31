export { parseNodeSourceForStorage, type NodeSourceRow } from './input.js';

export {
  CLASH_RENDERER_VERSION,
  prepareClashConverterSource,
  preserveClashAliases,
  processClashProfile,
  type ClashConversionResult,
  type ClashMarkerEntry,
  type ClashMarkers,
  type SkippedClashSource,
  type ClashSectionTransform,
  type ClashTransformedSections,
  type PrepareClashSourceOptions,
  type PreparedClashSource,
  type ProcessClashProfileOptions
} from './clash.js';

export {
  clashMissingCount,
  evaluateClashCoverageUpdate,
  type ClashCoverage,
  type ClashCoverageDecision,
  type ClashMissingSource
} from './coverage.js';

export {
  decodeBase64Utf8,
  encodeBase64UrlUtf8,
  encodeBase64Utf8,
  NODE_LINE_BREAK,
  parseNodeDisplayName,
  safeDecodeURIComponent,
  sanitizeSingleLineText,
  sanitizeSurrogates
} from './encoding.js';

export {
  SubconverterCoreError,
  type SubconverterCoreErrorCode,
  type SubconverterCoreErrorDetails
} from './errors.js';

export {
  firstPortInList,
  isHysteria2Protocol,
  normalizePortList,
  parseHysteria2PortSettings,
  prepareHysteria2ClashLink,
  readHysteria2Ports,
  type Hysteria2PortSettings
} from './hysteria2.js';

export {
  createClashMarkerPattern,
  createClashMarkerPrefix,
  createClashMarkerPresencePattern,
  formatClashMarker,
  formatMarkedNodeName,
  injectClashMarkerIntoLink
} from './markers.js';

export {
  connectionIdentityKey,
  describeUnverifiedSourceLine,
  diffConnectionIdentity,
  extractConvertedProxyConnection,
  isValidPort,
  LOCAL_PROXY_TYPES,
  normalizeHost,
  normalizeProtocolType,
  parseBooleanSetting,
  parseHysteria2Bandwidth,
  parseHysteria2HopInterval,
  parseSourceConnection,
  UDP_DEFAULT_PROTOCOLS,
  type ClashEchOptions,
  type ParsedSourceConnection
} from './source.js';
