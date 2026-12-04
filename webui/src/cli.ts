import { exec, spawn } from 'kernelsu-alt'
import { isValidPackageName, normalizeScoopTargets, parseScoopTarget } from './package_name'
import {
  ANDROID_SECURITY_BULLETIN_MIRROR_URL,
  ANDROID_SECURITY_BULLETIN_URL,
  isSecurityPatchDate,
} from './security_patch'

const MODULE_ROOT = '/data/adb/modules/oh_my_keymint'
const HOT_UPDATE_ROOT = '/data/adb/omk'
const SUPPORTED_ABIS = ['arm64-v8a', 'x86_64'] as const
type SupportedAbi = typeof SUPPORTED_ABIS[number]
type HelperPaths = { abi: SupportedAbi, inject: string, keymint: string }
const KEYBOX_BASE64_CHUNK_BYTES = 48 * 1024
const MAX_BULLETIN_BYTES = 2 * 1024 * 1024
const MAX_PIF_CATALOG_BYTES = 64 * 1024
const MAX_PIF_STATE_BYTES = 2 * 1024
const MAX_DIAGNOSTICS_JSON_BYTES = 8 * 1024
const MAX_KEYBOX_INSPECTOR_JSON_BYTES = 32 * 1024
const MAX_RKP_ISSUED_JSON_BYTES = 512 * 1024
const MAX_APP_PATCH_LEVELS_JSON_BYTES = 64 * 1024
const MAX_PIF_DEVICES = 64
const MAX_PIF_MODEL_LENGTH = 128
const MAX_PIF_PRODUCT_LENGTH = 128
const MAX_PIF_FINGERPRINT_LENGTH = 1024
const PIF_PRODUCT_RE = /^[a-z0-9][a-z0-9_]*$/

export const MAX_KEYBOX_XML_BYTES = 64 * 1024
// Every helper call settles even when the host never reports its exit, so a
// stalled binary can no longer leave a dialog or the whole view stuck busy.
const DEFAULT_RUN_TIMEOUT_MS = 60_000

export interface PifDevice {
  model: string
  product: string
}

export interface EnabledPifFingerprintState {
  enabled: true
  model: string
  product: string
  fingerprint: string
  security_patch: string
  device_initial_sdk_int: number
  spoof_build: boolean
  spoof_props: boolean
  spoof_vending_build: boolean
}

export type PifFingerprintState = {
  enabled: false
} | EnabledPifFingerprintState

export type KeyboxSource = 'google_hardware' | 'google_remote' | 'unknown'
export type KeyboxLevel = 'tee' | 'strongbox' | 'unknown'
export interface SoterIdentityState {
  version: number
  enabled: boolean
  identities: { id: string, name: string, cpu_id: string }[]
  apps: Record<string, { identity: string, cpu_id: string }>
}
export type PlayIntegrityStatus = 'not_checked'
export type KeyboxRevocationStatus =
  | 'not_checked'
  | 'checking'
  | 'not_listed'
  | 'suspended'
  | 'revoked'
  | 'unknown'

export interface KeyboxState {
  valid: boolean
  bundled: boolean
  source: KeyboxSource
  level: KeyboxLevel
  play_integrity: PlayIntegrityStatus
  revocation: KeyboxRevocationStatus
}

export interface KeyboxChainInspector {
  algorithm: 'RSA' | 'EC'
  chain_length: number
  serials: string[]
  leaf_subject: string
  leaf_issuer: string
  valid_from: string
  valid_until: string
  certificates: KeyboxCertificateInspector[]
}

export interface KeyboxCertificateInspector {
  serial: string
  subject: string
  issuer: string
  valid_from: string
  valid_until: string
}

export interface KeyboxInspector {
  valid: boolean
  bundled: boolean
  rsa: KeyboxChainInspector | null
  ec: KeyboxChainInspector | null
}

export interface RkpIssuedArtifact {
  id: string
  created_at: number
  chain_subjects: string[]
}

export type RkpProtocol = 'auto' | 'v1' | 'v2' | 'v1-native'

export interface AppPatchLevels {
  os_patchlevel: string | null
  vendor_patchlevel: string | null
  boot_patchlevel: string | null
}

export type AppPatchProfiles = Record<string, AppPatchLevels>

export function isAppPatchLevel(value: string | null, boot = false): boolean {
  return value === null || value === 'auto' || isSecurityPatchDate(value)
    || (boot && /^\d+$/.test(value) && Number(value) <= 0xffff_ffff)
}

function parseAppPatchProfiles(output: string): AppPatchProfiles {
  const parsed = parseCanonicalJson(output, 'app patch levels')
  if (!isRecord(parsed) || !hasOnlyKeys(parsed, ['app_patch_levels'])
      || !isRecord(parsed.app_patch_levels)) {
    throw new Error('OMK returned invalid app patch levels')
  }
  const profiles = Object.create(null) as AppPatchProfiles
  const fields = ['os_patchlevel', 'vendor_patchlevel', 'boot_patchlevel'] as const
  for (const [target, value] of Object.entries(parsed.app_patch_levels)) {
    const selector = parseScoopTarget(target)
    if (!selector || selector.kind === 'uid' || !isRecord(value)
        || Object.keys(value).some(field => !(fields as readonly string[]).includes(field))) {
      throw new Error('OMK returned an invalid app patch profile')
    }
    const profile: AppPatchLevels = { os_patchlevel: null, vendor_patchlevel: null, boot_patchlevel: null }
    for (const field of fields) {
      const level = value[field]
      if (level === undefined || level === null || level === 'auto') continue
      if (typeof level !== 'string' || !isAppPatchLevel(level, field === 'boot_patchlevel')) {
        throw new Error('OMK returned an invalid app patch level')
      }
      profile[field] = level
    }
    profiles[selector.target] = profile
  }
  return profiles
}

export type ServiceDiagnosticStatus = 'running' | 'stopped' | 'configured' | 'disabled' | 'unknown' | 'available' | 'unavailable' | 'error'

export interface ServiceDiagnostic {
  status: ServiceDiagnosticStatus
  pid: number | null
}

export interface DiagnosticsState {
  keymint: ServiceDiagnostic
  keystore2: ServiceDiagnostic
  injector: ServiceDiagnostic
  tee: HardwareDiagnostic
  strongbox: HardwareDiagnostic
  rkp_tee: ServiceDiagnostic
  rkp_strongbox: ServiceDiagnostic
  selinux: 'enforcing' | 'permissive' | 'unknown'
}

export interface HardwareDiagnostic {
  status: 'available' | 'unavailable' | 'error'
  version: number | null
  name: string | null
}

function parseCanonicalJson(output: string, description: string): unknown {
  let parsed: unknown
  try {
    parsed = JSON.parse(output)
  } catch {
    throw new Error(`OMK returned invalid ${description}`)
  }
  if (JSON.stringify(parsed) !== output) {
    throw new Error(`OMK returned non-canonical ${description}`)
  }
  return parsed
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function hasOnlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(value)
  return keys.length === allowed.length && keys.every((key, index) => key === allowed[index])
}

function parseRkpIssuedArtifact(value: unknown): RkpIssuedArtifact {
  if (!isRecord(value)
      || !hasOnlyKeys(value, ['id', 'created_at', 'chain_subjects'])
      || typeof value.id !== 'string'
      || !/^[a-f0-9]{32}$/.test(value.id)
      || typeof value.created_at !== 'number'
      || !Number.isSafeInteger(value.created_at)
      || value.created_at < 0 || value.created_at > 253402300799
      || !Array.isArray(value.chain_subjects)
      || value.chain_subjects.length < 1 || value.chain_subjects.length > 8
      || !value.chain_subjects.every(subject => typeof subject === 'string'
        && subject.length > 0 && subject.length <= 512
        && !/[\u0000-\u001f\u007f]/.test(subject))) {
    throw new Error('OMK returned invalid issued RKP metadata')
  }
  return {
    id: value.id,
    created_at: value.created_at,
    chain_subjects: value.chain_subjects as string[],
  }
}

export interface SoterCallStats {
  hal: number
  service: number
  refused: number
  updatedAt: number
  /** Calls per caller uid, keyed by the canonical decimal uid. */
  apps: Record<string, number>
}

const SOTER_CALL_KEYS = ['hal', 'service', 'refused', 'updated_at'] as const
const MAX_SOTER_CALL_WITH_APPS = 512

export function parseSoterCallStats(raw: string): SoterCallStats {
  const value = parseCanonicalJson(raw, 'SOTER statistics')
  if (!isRecord(value)) throw new Error('OMK returned invalid SOTER statistics')

  // Published snapshots carry the per-caller table; snapshots written by an
  // older module omit it and are still accepted.
  const withApps = Object.keys(value).length === SOTER_CALL_KEYS.length + 1
  const expected = withApps ? [...SOTER_CALL_KEYS, 'apps'] : [...SOTER_CALL_KEYS]
  if (!hasOnlyKeys(value, expected)) throw new Error('OMK returned invalid SOTER statistics')

  const counts = SOTER_CALL_KEYS.map(key => value[key])
  if (counts.some(count => !Number.isSafeInteger(count) || (count as number) < 0)) {
    throw new Error('OMK returned invalid SOTER statistics')
  }

  const apps: Record<string, number> = {}
  if (withApps) {
    const table = value.apps
    if (!isRecord(table) || Object.keys(table).length > MAX_SOTER_CALL_WITH_APPS) {
      throw new Error('OMK returned invalid SOTER statistics')
    }
    for (const [uid, calls] of Object.entries(table)) {
      if (!/^(0|[1-9][0-9]{0,9})$/.test(uid)
          || !Number.isSafeInteger(calls) || (calls as number) < 0) {
        throw new Error('OMK returned invalid SOTER statistics')
      }
      apps[uid] = calls as number
    }
  }

  return {
    hal: value.hal as number,
    service: value.service as number,
    refused: value.refused as number,
    updatedAt: value.updated_at as number,
    apps,
  }
}

function parseRkpIssuedList(output: string): RkpIssuedArtifact[] {
  const parsed = parseCanonicalJson(output, 'issued RKP list')
  if (!isRecord(parsed) || !hasOnlyKeys(parsed, ['artifacts'])
      || !Array.isArray(parsed.artifacts) || parsed.artifacts.length > 16) {
    throw new Error('OMK returned invalid issued RKP list')
  }
  const artifacts = parsed.artifacts.map(parseRkpIssuedArtifact)
  if (new Set(artifacts.map(artifact => artifact.id)).size !== artifacts.length) {
    throw new Error('OMK returned duplicate issued RKP items')
  }
  return artifacts
}

function isSafeText(value: unknown, maxLength: number): value is string {
  return typeof value === 'string'
    && value.length > 0
    && value.length <= maxLength
    && value.trim() === value
    && !/[\u0000-\u001f\u007f]/.test(value)
}

function isPifProduct(value: unknown): value is string {
  return isSafeText(value, MAX_PIF_PRODUCT_LENGTH) && PIF_PRODUCT_RE.test(value)
}

function parsePifDevice(value: unknown): PifDevice {
  if (!isRecord(value)
      || !hasOnlyKeys(value, ['model', 'product'])
      || !isSafeText(value.model, MAX_PIF_MODEL_LENGTH)
      || !isPifProduct(value.product)) {
    throw new Error('OMK returned an invalid PIF device')
  }
  return { model: value.model, product: value.product }
}

function parsePifState(output: string): PifFingerprintState {
  const parsed = parseCanonicalJson(output, 'PIF fingerprint state')
  if (!isRecord(parsed) || typeof parsed.enabled !== 'boolean') {
    throw new Error('OMK returned an invalid PIF fingerprint state')
  }
  if (!parsed.enabled) {
    if (!hasOnlyKeys(parsed, ['enabled'])) {
      throw new Error('OMK returned an invalid disabled PIF fingerprint state')
    }
    return { enabled: false }
  }
  if (!hasOnlyKeys(parsed, [
        'enabled', 'model', 'product', 'fingerprint', 'security_patch',
        'device_initial_sdk_int', 'spoof_build', 'spoof_props', 'spoof_vending_build',
      ])
      || !isSafeText(parsed.model, MAX_PIF_MODEL_LENGTH)
      || !isPifProduct(parsed.product)
      || !isSafeText(parsed.fingerprint, MAX_PIF_FINGERPRINT_LENGTH)
      || !isSafeText(parsed.security_patch, 10)
      || !isSecurityPatchDate(parsed.security_patch)
      || typeof parsed.device_initial_sdk_int !== 'number'
      || !Number.isInteger(parsed.device_initial_sdk_int)
      || parsed.device_initial_sdk_int <= 0
      || parsed.device_initial_sdk_int > 2147483647
      || typeof parsed.spoof_build !== 'boolean'
      || typeof parsed.spoof_props !== 'boolean'
      || typeof parsed.spoof_vending_build !== 'boolean') {
    throw new Error('OMK returned an invalid enabled PIF fingerprint state')
  }
  return {
    enabled: true,
    model: parsed.model,
    product: parsed.product,
    fingerprint: parsed.fingerprint,
    security_patch: parsed.security_patch,
    device_initial_sdk_int: parsed.device_initial_sdk_int,
    spoof_build: parsed.spoof_build,
    spoof_props: parsed.spoof_props,
    spoof_vending_build: parsed.spoof_vending_build,
  }
}

function parseKeyboxState(output: string): KeyboxState {
  const parsed = parseCanonicalJson(output, 'Keybox state')
  if (!isRecord(parsed)
      || !hasOnlyKeys(
        parsed,
        ['valid', 'bundled', 'source', 'level', 'play_integrity', 'revocation'],
      )
      || typeof parsed.valid !== 'boolean'
      || typeof parsed.bundled !== 'boolean'
      || (parsed.source !== 'google_hardware'
        && parsed.source !== 'google_remote'
        && parsed.source !== 'unknown')
      || (parsed.level !== 'tee'
        && parsed.level !== 'strongbox'
        && parsed.level !== 'unknown')
      || parsed.play_integrity !== 'not_checked'
      || (parsed.revocation !== 'not_checked'
        && parsed.revocation !== 'not_listed'
        && parsed.revocation !== 'suspended'
        && parsed.revocation !== 'revoked'
        && parsed.revocation !== 'unknown')
      || (!parsed.valid && parsed.bundled)) {
    throw new Error('OMK returned an invalid Keybox state')
  }
  return {
    valid: parsed.valid,
    bundled: parsed.bundled,
    source: parsed.source,
    level: parsed.level,
    play_integrity: parsed.play_integrity,
    revocation: parsed.revocation,
  }
}

function parseKeyboxChainInspector(value: unknown, algorithm: KeyboxChainInspector['algorithm']): KeyboxChainInspector {
  if (!isRecord(value)
      || !hasOnlyKeys(
        value,
        ['algorithm', 'chain_length', 'serials', 'leaf_subject', 'leaf_issuer', 'valid_from', 'valid_until', 'certificates'],
      )
      || value.algorithm !== algorithm
      || typeof value.chain_length !== 'number'
      || !Number.isSafeInteger(value.chain_length)
      || value.chain_length < 1
      || value.chain_length > 16
      || !Array.isArray(value.serials)
      || value.serials.length !== value.chain_length
      || value.serials.some(serial => !isSafeText(serial, 256))
      || !isSafeText(value.leaf_subject, 2048)
      || !isSafeText(value.leaf_issuer, 2048)
      || !isSafeText(value.valid_from, 128)
      || !isSafeText(value.valid_until, 128)
      || !Array.isArray(value.certificates)
      || value.certificates.length !== value.chain_length
      || value.certificates.some(certificate => {
        if (!isRecord(certificate)
            || !hasOnlyKeys(certificate, ['serial', 'subject', 'issuer', 'valid_from', 'valid_until'])
            || !isSafeText(certificate.serial, 256)
            || !isSafeText(certificate.subject, 2048)
            || !isSafeText(certificate.issuer, 2048)
            || !isSafeText(certificate.valid_from, 128)
            || !isSafeText(certificate.valid_until, 128)) {
          return true
        }
        return false
      })) {
    throw new Error('OMK returned an invalid Keybox certificate chain')
  }
  return {
    algorithm,
    chain_length: value.chain_length,
    serials: value.serials,
    leaf_subject: value.leaf_subject,
    leaf_issuer: value.leaf_issuer,
    valid_from: value.valid_from,
    valid_until: value.valid_until,
    certificates: value.certificates.map(certificate => ({
      serial: certificate.serial as string,
      subject: certificate.subject as string,
      issuer: certificate.issuer as string,
      valid_from: certificate.valid_from as string,
      valid_until: certificate.valid_until as string,
    })),
  }
}

function parseKeyboxInspector(output: string): KeyboxInspector {
  const parsed = parseCanonicalJson(output, 'Keybox inspector')
  if (!isRecord(parsed)
      || !hasOnlyKeys(parsed, ['valid', 'bundled', 'rsa', 'ec'])
      || typeof parsed.valid !== 'boolean'
      || typeof parsed.bundled !== 'boolean'
      || (parsed.rsa !== null && parsed.rsa === undefined)
      || (parsed.ec !== null && parsed.ec === undefined)
      || (!parsed.valid && parsed.bundled)) {
    throw new Error('OMK returned an invalid Keybox inspector')
  }
  const rsa = parsed.rsa === null ? null : parseKeyboxChainInspector(parsed.rsa, 'RSA')
  const ec = parsed.ec === null ? null : parseKeyboxChainInspector(parsed.ec, 'EC')
  return { valid: parsed.valid, bundled: parsed.bundled, rsa, ec }
}

function parseServiceDiagnostic(value: unknown): ServiceDiagnostic {
  if (!isRecord(value)
      || !hasOnlyKeys(value, ['status', 'pid'])
      || (value.status !== 'running'
        && value.status !== 'stopped'
        && value.status !== 'configured'
        && value.status !== 'disabled'
        && value.status !== 'available'
        && value.status !== 'unavailable'
        && value.status !== 'error'
        && value.status !== 'unknown')
      || (value.pid !== null
        && (typeof value.pid !== 'number' || !Number.isSafeInteger(value.pid) || value.pid < 1))) {
    throw new Error('OMK returned an invalid service diagnostic')
  }
  return { status: value.status, pid: value.pid }
}

function parseHardwareDiagnostic(value: unknown): HardwareDiagnostic {
  if (!isRecord(value)
      || !hasOnlyKeys(value, ['status', 'version', 'name'])
      || (value.status !== 'available' && value.status !== 'unavailable' && value.status !== 'error')
      || (value.version !== null && (typeof value.version !== 'number' || !Number.isSafeInteger(value.version) || value.version < 0))
      || (value.name !== null && !isSafeText(value.name, 512))) {
    throw new Error('OMK returned an invalid hardware diagnostic')
  }
  return { status: value.status, version: value.version, name: value.name }
}

function parseDiagnostics(output: string): DiagnosticsState {
  const parsed = parseCanonicalJson(output, 'service diagnostics')
  if (!isRecord(parsed)
      || !hasOnlyKeys(parsed, ['keymint', 'keystore2', 'injector', 'tee', 'strongbox', 'rkp_tee', 'rkp_strongbox', 'selinux'])
      || (parsed.selinux !== 'enforcing' && parsed.selinux !== 'permissive' && parsed.selinux !== 'unknown')) {
    throw new Error('OMK returned invalid service diagnostics')
  }
  return {
    keymint: parseServiceDiagnostic(parsed.keymint),
    keystore2: parseServiceDiagnostic(parsed.keystore2),
    injector: parseServiceDiagnostic(parsed.injector),
    tee: parseHardwareDiagnostic(parsed.tee),
    strongbox: parseHardwareDiagnostic(parsed.strongbox),
    rkp_tee: parseServiceDiagnostic(parsed.rkp_tee),
    rkp_strongbox: parseServiceDiagnostic(parsed.rkp_strongbox),
    selinux: parsed.selinux,
  }
}

function encodeBase64Bytes(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize))
  }
  return btoa(binary)
}

function encodeBase64Utf8(value: string): string {
  return encodeBase64Bytes(new TextEncoder().encode(value))
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function normalizeAbiToken(value: string): SupportedAbi | null {
  switch (value.trim()) {
    case 'arm64-v8a':
    case 'aarch64':
      return 'arm64-v8a'
    case 'x86_64':
    case 'amd64':
      return 'x86_64'
    default:
      return null
  }
}

function parseSupportedAbi(output: string): SupportedAbi | null {
  const tokens = output.split(/[\s,]+/).filter(Boolean)
  for (const token of tokens) {
    const abi = normalizeAbiToken(token)
    if (abi !== null) return abi
  }
  return null
}

export class Cli {
  async getSoterLocal(): Promise<SoterIdentityState> {
    const { keymint } = await this.#getHelperPaths()
    return this.#parseSoterLocal(await this.#run(keymint, ['--webui-get-soter-local'], 256 * 1024))
  }

  async changeSoterLocal(change: { action: 'enabled', enabled: boolean }
    | { action: 'remove', id: string }
    | { action: 'add', name: string }
    | { action: 'apps', targets: string[], identity: string }
    | { action: 'app', target: string, identity: string | null, cpu_id: string }): Promise<SoterIdentityState> {
    const encoded = encodeBase64Utf8(JSON.stringify(change))
    if (encoded.length > 120 * 1024) throw new Error('SOTER request exceeds the command size limit')
    const { keymint } = await this.#getHelperPaths()
    return this.#parseSoterLocal(await this.#run(keymint,
      ['--webui-set-soter-local-base64', encoded], 256 * 1024))
  }

  #parseSoterLocal(output: string): SoterIdentityState {
    const state = parseCanonicalJson(output, 'local SOTER')
    if (!isRecord(state) || state.version !== 1 || typeof state.enabled !== 'boolean'
        || !Array.isArray(state.identities) || state.identities.length > 32 || !isRecord(state.apps)
        || !state.identities.every(item => isRecord(item) && typeof item.id === 'string'
          && /^[a-f0-9]{32}$/.test(item.id) && typeof item.name === 'string'
          && typeof item.cpu_id === 'string' && /^(?:[a-f0-9]{32}|[a-f0-9]{36})$/.test(item.cpu_id))
        || !Object.entries(state.apps).every(([key, app]) => {
          const target = parseScoopTarget(key)
          return target?.kind === 'package-user' && isRecord(app)
            && typeof app.identity === 'string' && typeof app.cpu_id === 'string'
        })) throw new Error('Invalid local SOTER identity response')
    return state as unknown as SoterIdentityState
  }
  #helperPaths: Promise<HelperPaths> | null = null

  async clearGmsCache(): Promise<void> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-clear-gms-cache'], 65536, 90_000)
    const report: unknown = JSON.parse(output)
    if (!isRecord(report) || !Array.isArray(report.errors)
        || !report.errors.every((error: unknown) => typeof error === 'string')
        || !Array.isArray(report.processes) || typeof report.cleared_cache_dirs !== 'number') {
      throw new Error('OMK returned an unexpected cache cleanup result')
    }
    if (report.errors.length) throw new Error(report.errors.join('; '))
  }

  async repairRkp(): Promise<void> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-repair-rkp', '--confirm-persistent-write'], 256, 150_000)
    if (output !== 'rkp_tool_completed') throw new Error('OMK returned an unexpected RKP tool result')
  }

  async issueRkpKeybox(protocol: RkpProtocol = 'auto', includeFingerprint = false, fingerprint = ''): Promise<RkpIssuedArtifact> {
    if (!['auto', 'v1', 'v2', 'v1-native'].includes(protocol)) throw new Error('Invalid RKP protocol')
    const value = fingerprint.trim()
    if (typeof includeFingerprint !== 'boolean' || new TextEncoder().encode(value).length > 1024 || /[\x00-\x1f\x7f-\x9f]/u.test(value)) {
      throw new Error('Invalid RKP build fingerprint')
    }
    const args = ['--webui-rkp-issue', '--confirm-issuance', protocol]
    if (includeFingerprint) args.push('--include-fingerprint')
    if (value) args.push('--fingerprint-base64', encodeBase64Utf8(value))
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      args,
      MAX_RKP_ISSUED_JSON_BYTES,
      180_000,
    )
    return parseRkpIssuedArtifact(parseCanonicalJson(output, 'issued RKP metadata'))
  }

  async listIssuedRkpKeyboxes(): Promise<RkpIssuedArtifact[]> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-rkp-list'], MAX_RKP_ISSUED_JSON_BYTES)
    return parseRkpIssuedList(output)
  }

  async importIssuedRkpKeybox(id: string): Promise<void> {
    if (!/^[a-f0-9]{32}$/.test(id)) throw new Error('Invalid issued RKP item ID')
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-rkp-import', id, '--confirm-replace'],
      256,
      90_000,
    )
    if (output !== 'rkp_imported') throw new Error('OMK returned an unexpected RKP import result')
  }

  async removeIssuedRkpKeybox(id: string): Promise<void> {
    if (!/^[a-f0-9]{32}$/.test(id)) throw new Error('Invalid issued RKP item ID')
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-rkp-remove', id, '--confirm-remove'],
      256,
      90_000,
    )
    if (output !== 'rkp_removed') throw new Error('OMK returned an unexpected RKP removal result')
  }

  async purgeAppKeys(uid: number): Promise<string[]> {
    if (!Number.isSafeInteger(uid) || uid < 10000 || uid > 199999) {
      throw new Error('Invalid application UID')
    }
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-purge-app-keys', String(uid), '--confirm-purge'],
      65536,
      60_000,
    )
    const parsed: unknown = JSON.parse(output)
    if (!isRecord(parsed) || !Array.isArray(parsed.deleted)
        || !parsed.deleted.every((item: unknown) => typeof item === 'string')) {
      throw new Error('OMK returned an unexpected key reset result')
    }
    return parsed.deleted
  }

  async getAppPatchLevels(): Promise<AppPatchProfiles> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-get-app-patch-levels'], MAX_APP_PATCH_LEVELS_JSON_BYTES)
    return parseAppPatchProfiles(output)
  }

  async getStrongboxFeatureMask(): Promise<boolean> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-get-strongbox-feature-mask'], 256)
    const state = parseCanonicalJson(output, 'StrongBox feature mask')
    if (!isRecord(state) || !hasOnlyKeys(state, ['enabled']) || typeof state.enabled !== 'boolean') {
      throw new Error('OMK returned an invalid StrongBox feature-mask state')
    }
    return state.enabled
  }

  async setStrongboxFeatureMask(enabled: boolean): Promise<void> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-set-strongbox-feature-mask', enabled ? '1' : '0'],
      256,
    )
    if (output !== 'strongbox_feature_mask_saved') {
      throw new Error('OMK returned an unexpected StrongBox feature-mask result')
    }
    if (await this.getStrongboxFeatureMask() !== enabled) {
      throw new Error('StrongBox feature-mask state did not match the saved value')
    }
  }

  async getSoterStats(): Promise<SoterCallStats> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-get-soter-stats'], 512)
    return parseSoterCallStats(output)
  }

  async startApplication(packageName: string, userId: number): Promise<void> {
    if (!isValidPackageName(packageName) || !Number.isSafeInteger(userId) || userId < 0) {
      throw new Error('Invalid application launch target')
    }
    // `am start -p <package>` does not resolve a launcher activity on every
    // Android release, so resolve the component first and start it explicitly.
    const resolved = await exec(
      `/system/bin/cmd package resolve-activity --brief --user ${userId} -a android.intent.action.MAIN -c android.intent.category.LAUNCHER ${shellQuote(packageName)}`,
    )
    const component = resolved.stdout
      .split('\n')
      .map(line => line.trim())
      .filter(line => line.includes('/'))
      .pop()
    if (resolved.errno !== 0 || !component || /no activity found/i.test(`${resolved.stdout}${resolved.stderr}`)) {
      throw new Error(`No launcher activity found for ${packageName}`)
    }
    const result = await exec(`/system/bin/am start --user ${userId} -n ${shellQuote(component)}`)
    if (result.errno !== 0 || /error:|exception/i.test(`${result.stdout}\n${result.stderr}`)) {
      throw new Error(result.stderr.trim() || result.stdout.trim() || 'Unable to launch application')
    }
  }

  async forceStopApplication(packageName: string, userId: number): Promise<void> {
    if (!isValidPackageName(packageName) || !Number.isSafeInteger(userId) || userId < 0) {
      throw new Error('Invalid application stop target')
    }
    const result = await exec(`/system/bin/am force-stop --user ${userId} ${shellQuote(packageName)}`)
    if (result.errno !== 0 || result.stderr.trim()) {
      throw new Error(result.stderr.trim() || result.stdout.trim() || 'Unable to stop application')
    }
  }

  /**
   * Reboot the device so the StrongBox mask is applied from a fresh boot.
   *
   * The mask is installed by the Zygisk payload, which only reaches processes
   * that start after it is loaded, and `SystemConfig` keeps the feature map it
   * built when `system_server` started. Restarting only the Android userspace
   * cannot guarantee either, so the WebUI reboots the whole device.
   */
  async reboot(): Promise<void> {
    const { errno, stderr } = await exec('/system/bin/reboot')
    if (errno !== 0) {
      throw new Error(stderr.trim() || `reboot exited with ${errno}`)
    }
  }

  async setAppPatchLevels(target: string, levels: AppPatchLevels): Promise<void> {
    const selector = parseScoopTarget(target)
    if (!selector || selector.kind === 'uid'
        || !isAppPatchLevel(levels.os_patchlevel)
        || !isAppPatchLevel(levels.vendor_patchlevel)
        || !isAppPatchLevel(levels.boot_patchlevel, true)) {
      throw new Error('Invalid app patch-level configuration')
    }
    const effective: AppPatchLevels = {
      os_patchlevel: levels.os_patchlevel === 'auto' ? null : levels.os_patchlevel,
      vendor_patchlevel: levels.vendor_patchlevel === 'auto' ? null : levels.vendor_patchlevel,
      boot_patchlevel: levels.boot_patchlevel === 'auto' ? null : levels.boot_patchlevel,
    }
    const payload = encodeBase64Utf8(JSON.stringify({ target: selector.target, ...effective }))
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-set-app-patch-levels-base64', payload], 256)
    if (output !== 'app_patch_levels_saved') throw new Error('OMK returned an unexpected app patch result')
    const profiles = await this.getAppPatchLevels()
    if (JSON.stringify(profiles[selector.target]) !== JSON.stringify(effective)) {
      throw new Error('App patch-level configuration read-back did not match the saved values')
    }
  }

  async getScoop(): Promise<string[]> {
    const output = await this.#runInject(['--webui-get-scoop'])
    let parsed: unknown
    try {
      parsed = JSON.parse(output)
    } catch {
      throw new Error('OMK returned an invalid package list')
    }
    return normalizeScoopTargets(parsed)
  }

  async setScoop(packages: string[]): Promise<void> {
    const normalized = normalizeScoopTargets(packages)
    const payload = encodeBase64Utf8(JSON.stringify(normalized))
    await this.#runInject(['--webui-set-scoop', payload])
  }

  async updateScoop(added: string[], removed: string[]): Promise<string[]> {
    const payload = encodeBase64Utf8(JSON.stringify({
      added: normalizeScoopTargets(added), removed: normalizeScoopTargets(removed),
    }))
    const output = await this.#runInject(['--webui-update-scoop', payload])
    return normalizeScoopTargets(parseCanonicalJson(output, 'package list'))
  }

  async getAutoTargets(): Promise<boolean> {
    const output = await this.#runInject(['--webui-get-auto-targets'])
    const state = parseCanonicalJson(output, 'automatic package selection')
    if (!isRecord(state) || !hasOnlyKeys(state, ['enabled']) || typeof state.enabled !== 'boolean') {
      throw new Error('OMK returned an invalid automatic package selection state')
    }
    return state.enabled
  }

  async setAutoTargets(enabled: boolean): Promise<void> {
    const output = await this.#runInject(['--webui-set-auto-targets', enabled ? '1' : '0'])
    const state = parseCanonicalJson(output, 'automatic package selection')
    if (!isRecord(state) || state.enabled !== enabled) {
      throw new Error('Automatic package selection was not saved')
    }
  }

  async installKeybox(contents: Uint8Array): Promise<void> {
    if (contents.byteLength > MAX_KEYBOX_XML_BYTES) {
      throw new Error(`keybox.xml exceeds the ${MAX_KEYBOX_XML_BYTES} byte limit`)
    }

    const payload = encodeBase64Bytes(contents)
    const chunks: string[] = []
    for (let offset = 0; offset < payload.length; offset += KEYBOX_BASE64_CHUNK_BYTES) {
      chunks.push(payload.slice(offset, offset + KEYBOX_BASE64_CHUNK_BYTES))
    }
    const { keymint } = await this.#getHelperPaths()
    await this.#run(keymint, ['--webui-install-keybox', ...chunks])
  }

  async exportLogs(): Promise<string> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-export-logs'], 4096, 60_000)
    // The helper prints the archive path it created on shared storage.
    if (!/^\/[^\s]+\.tar$/.test(output)) {
      throw new Error('OMK returned an unexpected log export result')
    }
    return output
  }

  async getKeyboxState(): Promise<KeyboxState> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-get-keybox-state'], 256)
    return parseKeyboxState(output)
  }

  async getKeyboxInspector(): Promise<KeyboxInspector> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-get-keybox-inspector'],
      MAX_KEYBOX_INSPECTOR_JSON_BYTES,
    )
    return parseKeyboxInspector(output)
  }

  async getDiagnostics(): Promise<DiagnosticsState> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-get-diagnostics'], MAX_DIAGNOSTICS_JSON_BYTES)
    return parseDiagnostics(output)
  }

  async checkKeyboxRevocation(): Promise<KeyboxRevocationStatus> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-check-keybox-revocation'], 256, 25_000)
    if (output !== 'not_listed' && output !== 'suspended' && output !== 'revoked') {
      throw new Error('OMK returned an invalid Keybox revocation status')
    }
    return output
  }

  async syncSecurityPatch(date: string): Promise<string> {
    if (!isSecurityPatchDate(date)) {
      throw new Error('Invalid security-patch date')
    }

    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-sync-security-patch', date])
    const firstDayFallback = date.endsWith('-05') ? `${date.slice(0, 8)}01` : null
    if (output !== date && output !== firstDayFallback) {
      throw new Error('OMK returned an unexpected security-patch date')
    }
    return output
  }

  async restoreDefaultSecurityPatch(): Promise<void> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(keymint, ['--webui-sync-security-patch', 'auto'])
    if (output !== 'auto') {
      throw new Error('OMK returned an unexpected security-patch mode')
    }
  }

  async getSystemSecurityPatch(): Promise<string> {
    let probe: Awaited<ReturnType<typeof exec>>
    try {
      probe = await exec(
        `/system/bin/sh -c ${shellQuote('/system/bin/getprop ro.build.version.security_patch')}`,
      )
    } catch (error) {
      throw new Error(`Unable to read the system security patch: ${error instanceof Error ? error.message : String(error)}`)
    }
    if (probe.errno !== 0) {
      throw new Error(
        `Unable to read the system security patch: ${probe.stderr.trim() || `shell exited with code ${probe.errno}`}`,
      )
    }

    const patch = probe.stdout.trim()
    if (!isSecurityPatchDate(patch)) {
      throw new Error('Android returned an invalid system security-patch date')
    }
    return patch
  }

  async getTeeStatus(): Promise<void> {
    const output = await this.#runInject(['--webui-get-tee-status'])
    if (output !== 'normal') {
      throw new Error('OMK returned an unexpected TEE status')
    }
  }

  async fetchSecurityBulletin(): Promise<string> {
    let lastError: Error | null = null
    for (const url of [ANDROID_SECURITY_BULLETIN_URL, ANDROID_SECURITY_BULLETIN_MIRROR_URL]) {
      try {
        const { keymint } = await this.#getHelperPaths()
        return await this.#run(
          keymint,
          ['--webui-fetch-security-bulletin', url],
          MAX_BULLETIN_BYTES + 1024,
          30_000,
        )
      } catch (error) {
        lastError = error instanceof Error ? error : new Error(String(error))
      }
    }
    throw new Error(`Unable to download the Android Security Bulletin: ${lastError?.message ?? 'network request failed'}`)
  }

  async getPifFingerprintState(): Promise<PifFingerprintState> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-get-pif-fingerprint-state'],
      MAX_PIF_STATE_BYTES,
    )
    return parsePifState(output)
  }

  async listPifDevices(): Promise<PifDevice[]> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-list-pif-devices'],
      MAX_PIF_CATALOG_BYTES,
    )
    const parsed = parseCanonicalJson(output, 'PIF device catalog')
    if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > MAX_PIF_DEVICES) {
      throw new Error('OMK returned an invalid PIF device catalog')
    }

    const devices = parsed.map(parsePifDevice)
    if (new Set(devices.map(device => device.product)).size !== devices.length) {
      throw new Error('OMK returned duplicate PIF products')
    }
    return devices
  }

  async applyPifFingerprint(
    product: string,
    spoofBuild = true,
    spoofProps = true,
    spoofVendingBuild = false,
  ): Promise<EnabledPifFingerprintState> {
    if (!isPifProduct(product)) throw new Error('Invalid PIF product')
    if (typeof spoofBuild !== 'boolean' || typeof spoofProps !== 'boolean'
        || typeof spoofVendingBuild !== 'boolean') {
      throw new Error('Invalid PIF spoofing options')
    }
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      [
        '--webui-apply-pif-fingerprint', product,
        spoofBuild ? '1' : '0', spoofProps ? '1' : '0', spoofVendingBuild ? '1' : '0',
      ],
      MAX_PIF_STATE_BYTES,
    )
    const state = parsePifState(output)
    if (!state.enabled || state.product !== product
        || state.spoof_build !== spoofBuild || state.spoof_props !== spoofProps
        || state.spoof_vending_build !== spoofVendingBuild) {
      throw new Error('OMK returned an unexpected PIF fingerprint state')
    }
    return state
  }

  async disablePifFingerprint(): Promise<PifFingerprintState> {
    const { keymint } = await this.#getHelperPaths()
    const output = await this.#run(
      keymint,
      ['--webui-disable-pif-fingerprint'],
      MAX_PIF_STATE_BYTES,
    )
    const state = parsePifState(output)
    if (state.enabled) throw new Error('OMK did not disable PIF fingerprint spoofing')
    return state
  }

  async #runInject(args: string[]): Promise<string> {
    const { inject } = await this.#getHelperPaths()
    return this.#run(inject, args)
  }

  async #getHelperPaths(): Promise<HelperPaths> {
    if (this.#helperPaths !== null) return this.#helperPaths

    const pending = this.#detectHelperPaths()
    this.#helperPaths = pending.catch(error => {
      this.#helperPaths = null
      throw error
    })
    return this.#helperPaths
  }

  async #detectHelperPaths(): Promise<HelperPaths> {
    let abiProbe: Awaited<ReturnType<typeof exec>>
    try {
      abiProbe = await exec(
        `/system/bin/sh -c ${shellQuote('/system/bin/getprop ro.product.cpu.abilist; /system/bin/getprop ro.product.cpu.abi; /system/bin/uname -m 2>/dev/null || :')}`,
      )
    } catch (error) {
      throw new Error(`Unable to detect the Android ABI: ${error instanceof Error ? error.message : String(error)}`)
    }
    if (abiProbe.errno !== 0) {
      throw new Error(
        `Unable to detect the Android ABI: ${abiProbe.stderr.trim() || `shell exited with code ${abiProbe.errno}`}`,
      )
    }

    const abi = parseSupportedAbi(abiProbe.stdout)
    if (abi === null) {
      throw new Error('Unsupported Android ABI: OMK provides arm64-v8a and x86_64 binaries')
    }

    const roots = [HOT_UPDATE_ROOT, `${MODULE_ROOT}/libs/${abi}`]
    for (const root of roots) {
      const inject = `${root}/inject`
      const keymint = `${root}/keymint`
      const check = await exec(
        `/system/bin/sh -c ${shellQuote(`[ -x ${shellQuote(inject)} ] && [ -x ${shellQuote(keymint)} ]`)}`,
      )
      if (check.errno === 0) return { abi, inject, keymint }
    }

    throw new Error(`OMK ${abi} helper binaries are not installed`)
  }

  #run(
    binary: string,
    args: string[],
    maxOutputBytes = Number.POSITIVE_INFINITY,
    timeoutMs = DEFAULT_RUN_TIMEOUT_MS,
  ): Promise<string> {
    return new Promise((resolve, reject) => {
      let stdout = ''
      let stderr = ''
      let stdoutBytes = 0
      let stderrBytes = 0
      let outputTooLarge = false
      let settled = false
      let timer: number | null = null
      const process = spawn(binary, args)
      const stopTimer = () => {
        if (timer !== null) {
          window.clearTimeout(timer)
          timer = null
        }
      }
      // The host shim exposes no way to signal the child, so a stalled helper is
      // abandoned here: the promise settles, the UI stops waiting, and the process
      // exits on its own (helpers bound their own work internally).
      timer = window.setTimeout(() => {
        if (settled) return
        settled = true
        timer = null
        reject(new Error(`OMK helper timed out after ${Math.round(timeoutMs / 1000)}s`))
      }, timeoutMs)

      process.stdout.on('data', (chunk: string) => {
        if (outputTooLarge || settled) return
        stdoutBytes += new TextEncoder().encode(chunk).byteLength
        if (stdoutBytes > maxOutputBytes) {
          outputTooLarge = true
          return
        }
        stdout += chunk
      })
      process.stderr.on('data', (chunk: string) => {
        if (settled || stderrBytes >= 8192) return
        const remaining = 8192 - stderrBytes
        const encoded = new TextEncoder().encode(chunk)
        stderrBytes += encoded.byteLength
        stderr += new TextDecoder().decode(encoded.subarray(0, remaining))
      })
      process.on('exit', (code: number | null) => {
        stopTimer()
        if (settled) return
        settled = true
        if (outputTooLarge) {
          reject(new Error('command output exceeds the configured limit'))
        } else if (code === 0) {
          resolve(stdout.trim())
        } else {
          reject(new Error(stderr.trim() || `OMK helper exited with code ${code ?? 'unknown'}`))
        }
      })
      process.on('error', (error: Error) => {
        stopTimer()
        if (settled) return
        settled = true
        reject(new Error(`Unable to run the OMK helper: ${error.message}`))
      })
    })
  }
}
