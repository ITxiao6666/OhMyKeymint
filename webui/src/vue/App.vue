<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import {
  MiuixDialog,
  MiuixRadioButtonPreference,
  MiuixSwitchPreference,
  MiuixIcon,
  MiuixButton,
  MiuixNavigationBar,
  MiuixProgressIndicator,
  MiuixSnackbarHost,
  showSnackbar,
} from 'miuix-vue'
import { All, GridView, Settings, Tune } from 'miuix-vue/icons'
import { afterPaint, AppList, type AppListSnapshot } from '../app_list/app_list'
import {
  Cli,
  type DiagnosticsState,
  type KeyboxRevocationStatus,
  type RkpIssuedArtifact,
  type RkpProtocol,
} from '../cli'
import { ConfigOhMyKeyMint } from '../config_ohmykeymint'
import { FileSelector } from '../file_selector/file_selector'
import { History } from '../history'
import { i18n } from '../i18n'
import { fetchLatestSecurityPatch } from '../security_patch'
import { isDev } from '../utils/dev'
import HomeView, { type KeyboxStatus, type ModuleStatus, type TeeStatus } from './HomeView.vue'
import PifFingerprintDialog from './PifFingerprintDialog.vue'
import SettingsView from './SettingsView.vue'
import SoterIdentityDialog from './SoterIdentityDialog.vue'
import ApplicationsView from './ApplicationsView.vue'
import ToolsView, { type ToolEvent } from './ToolsView.vue'
import FileBrowserSheet from './FileBrowserSheet.vue'
import './app.scss'

const cli = new Cli()
const config = new ConfigOhMyKeyMint(cli)
const appList = new AppList(config)
const fileSelector = new FileSelector()
const history = new History()
const pageScroller = document.getElementById('app')!

const pageIndex = ref(0)
const pageDirection = ref(1)
const pageScrollPositions = [0, 0, 0, 0]
const targetsLoading = ref(false)
const targetsSaving = ref(false)
const targetsSaveError = ref(false)
let targetsSavePromise: Promise<boolean> | null = null
let targetsSaveRequested = false
const targetsRefreshing = ref(false)
const applicationProfileOpen = ref(false)
const snapshot = shallowRef<AppListSnapshot>(appList.getSnapshot())
const moduleStatus = ref<ModuleStatus>('loading')
const keyboxStatus = ref<KeyboxStatus>('loading')
const keyboxSource = ref<'google_hardware' | 'google_remote' | 'unknown'>('unknown')
const keyboxLevel = ref<'tee' | 'strongbox' | 'unknown'>('unknown')
const keyboxRevocation = ref<KeyboxRevocationStatus>('not_checked')
const keyboxExpiry = ref<number | null>(null)
const diagnostics = shallowRef<DiagnosticsState | null>(null)
const diagnosticsStatus = ref<'loading' | 'ready' | 'error'>('loading')
const teeStatus = ref<TeeStatus>('loading')
const securityPatch = ref<string | null>(null)
const spoofedDevice = ref<string | null | undefined>(undefined)
const securityPatchBusy = ref<'sync' | 'restore' | null>(null)
const maintenanceBusy = ref<'gms' | 'rkp' | null>(null)
const gmsConfirmOpen = ref(false)
const rkpOpen = ref(false)
const rkpError = ref('')
const rkpIssueOpen = ref(false)
const rkpIssueConfirmOpen = ref(false)
const rkpImportConfirmOpen = ref(false)
const rkpIssueBusy = ref(false)
const rkpProtocol = ref<RkpProtocol>('auto')
const rkpIncludeFingerprint = ref(false)
const rkpFingerprint = ref('')
const rkpProtocols: RkpProtocol[] = ['auto', 'v2', 'v1', 'v1-native']
const rkpListBusy = ref(false)
const rkpIssuanceBusy = computed(() => rkpIssueBusy.value || rkpListBusy.value || rkpRemoveBusy.value)
const rkpIssueError = ref('')
const rkpIssuedArtifacts = ref<RkpIssuedArtifact[]>([])
const rkpRemoveConfirmOpen = ref(false)
const pendingRkpRemove = ref<RkpIssuedArtifact | null>(null)
const rkpRemoveBusy = ref(false)
const pendingRkpImport = ref<RkpIssuedArtifact | null>(null)
const pifOpen = ref(false)
const soterLocalOpen = ref(false)
const soterLocalDialog = ref<InstanceType<typeof SoterIdentityDialog> | null>(null)
const keyboxOpen = ref(false)
const selectedKeybox = ref<{ name: string, contents: Uint8Array } | null>(null)
const keyboxBusy = ref(false)
const applicationsView = ref<InstanceType<typeof ApplicationsView> | null>(null)
const settingsView = ref<InstanceType<typeof SettingsView> | null>(null)
const toolsView = ref<InstanceType<typeof ToolsView> | null>(null)
const pifDialog = ref<InstanceType<typeof PifFingerprintDialog> | null>(null)

const pageIds = ['home', 'tools', 'apps', 'settings'] as const
const navItems = computed(() => [
  { label: i18n.t('nav_home') === 'nav_home' ? 'Home' : i18n.t('nav_home') },
  { label: i18n.t('nav_tools') === 'nav_tools' ? 'Tools' : i18n.t('nav_tools') },
  { label: i18n.t('nav_apps') === 'nav_apps' ? 'Apps' : i18n.t('nav_apps') },
  { label: i18n.t('nav_settings') === 'nav_settings' ? 'Settings' : i18n.t('nav_settings') },
])

let unsubscribeAppList: (() => void) | null = null
let unsubscribeFileSelector: (() => void) | null = null
let keydownListener: ((event: KeyboardEvent) => void) | null = null
let pageHistoryActive = false
const overlayHistory = new Set<string>()
let targetsRefreshTimer: number | null = null
let navigationElement: HTMLElement | null = null
let navigationPointerId: number | null = null
let navigationPointerStartX = 0
let navigationPointerStartIndex = 0
let navigationPointerSlotWidth = 1
let navigationPointerLeft = 0
let navigationPointerWidth = 1
let navigationPointerX = 0
let navigationFrame: number | null = null
let navigationWasDragged = false
let navigationSuppressClick = false

// KernelSU's floating bar keeps its drag/spring interaction independent from
// the optional liquid-glass surface treatment.  The same gesture therefore
// remains available when the bar is rendered as a regular floating surface.
function floatingNavigationEnabled(): boolean {
  const root = document.documentElement
  return root.dataset.floatingBottomBar === 'true'
}

function clampNavigationIndex(index: number): number {
  return Math.max(0, Math.min(pageIds.length - 1, index))
}

function onNavigationPointerDown(event: PointerEvent): void {
  if (!navigationElement || !floatingNavigationEnabled() || !event.isPrimary || event.button !== 0
      || navigationPointerId !== null) return
  const bounds = navigationElement.getBoundingClientRect()
  navigationPointerLeft = bounds.left
  navigationPointerWidth = Math.max(1, bounds.width)
  navigationPointerSlotWidth = Math.max(
    1,
    (bounds.width - 8) / pageIds.length,
  )
  navigationPointerId = event.pointerId
  navigationPointerStartX = event.clientX
  navigationPointerX = event.clientX
  navigationPointerStartIndex = Math.floor(clampNavigationIndex(
    (event.clientX - navigationPointerLeft - 4) / navigationPointerSlotWidth,
  ))
  navigationWasDragged = false
  navigationElement.classList.add('is-pressing')
  navigationElement.style.setProperty('--omk-liquid-nav-index', String(navigationPointerStartIndex))
  navigationElement.style.setProperty('--omk-liquid-nav-scale', '1.392857')
  navigationElement.style.setProperty('--omk-liquid-nav-panel-offset', '0px')
  navigationElement.style.setProperty(
    '--omk-liquid-nav-highlight-x',
    `${event.clientX - bounds.left}px`,
  )
  try { navigationElement.setPointerCapture(event.pointerId) } catch { /* WebView may reject capture. */ }
  event.preventDefault()
}

function onNavigationPointerMove(event: PointerEvent): void {
  if (!navigationElement || navigationPointerId !== event.pointerId) return
  navigationPointerX = event.clientX
  if (Math.abs(event.clientX - navigationPointerStartX) > 1) {
    navigationWasDragged = true
  }
  // A gesture only paints once per display frame. Use the geometry captured
  // before pressing, not a layout read after moving the floating surface.
  if (navigationFrame === null) navigationFrame = window.requestAnimationFrame(paintNavigationDrag)
  event.preventDefault()
}

function paintNavigationDrag(): void {
  navigationFrame = null
  if (!navigationElement || navigationPointerId === null) return
  if (navigationWasDragged) navigationElement.classList.add('is-dragging')
  const position = navigationPointerStartIndex
    + (navigationPointerX - navigationPointerStartX) / navigationPointerSlotWidth
  navigationElement.style.setProperty('--omk-liquid-nav-index', String(clampNavigationIndex(position)))
  const distance = navigationPointerX - navigationPointerStartX
  const fraction = Math.min(1, Math.abs(distance) / navigationPointerWidth)
  const rubberBand = Math.sign(distance) * 4 * (1 - (1 - fraction) ** 2)
  navigationElement.style.setProperty('--omk-liquid-nav-panel-offset', `${rubberBand}px`)
  navigationElement.style.setProperty(
    '--omk-liquid-nav-highlight-x',
    `${navigationPointerX - navigationPointerLeft}px`,
  )
}

function onNavigationPointerUp(event: PointerEvent): void {
  if (!navigationElement || navigationPointerId !== event.pointerId) return
  if (navigationFrame !== null) window.cancelAnimationFrame(navigationFrame)
  navigationFrame = null
  const target = navigationWasDragged
    ? Math.round(clampNavigationIndex(navigationPointerStartIndex
      + (event.clientX - navigationPointerStartX) / navigationPointerSlotWidth))
    : navigationPointerStartIndex
  navigationSuppressClick = navigationWasDragged
  navigationPointerId = null
  navigationWasDragged = false
  navigationElement.classList.remove('is-pressing', 'is-dragging')
  navigationElement.style.setProperty('--omk-liquid-nav-scale', '1')
  navigationElement.style.setProperty('--omk-liquid-nav-panel-offset', '0px')
  navigationElement.style.setProperty('--omk-liquid-nav-highlight-x', '50%')
  navigationElement.style.setProperty('--omk-liquid-nav-index', String(target))
  try { navigationElement.releasePointerCapture(event.pointerId) } catch { /* Already released. */ }
  if (target !== pageIndex.value) setPage(target)
  window.setTimeout(() => { navigationSuppressClick = false }, 120)
  event.preventDefault()
}

function onNavigationClickCapture(event: Event): void {
  if (!navigationSuppressClick) return
  navigationSuppressClick = false
  event.preventDefault()
  event.stopImmediatePropagation()
}

function onNavigationPointerCancel(event: PointerEvent): void {
  if (!navigationElement || navigationPointerId !== event.pointerId) return
  if (navigationFrame !== null) window.cancelAnimationFrame(navigationFrame)
  navigationFrame = null
  navigationPointerId = null
  navigationWasDragged = false
  navigationSuppressClick = false
  navigationElement.classList.remove('is-pressing', 'is-dragging')
  navigationElement.style.setProperty('--omk-liquid-nav-scale', '1')
  navigationElement.style.setProperty('--omk-liquid-nav-panel-offset', '0px')
  navigationElement.style.setProperty('--omk-liquid-nav-highlight-x', '50%')
  navigationElement.style.setProperty('--omk-liquid-nav-index', String(pageIndex.value))
}

function notify(message: string, error = false): void {
  void showSnackbar({ message, duration: error ? 6000 : 'long', withDismissAction: true })
}

function setPage(index: number): void {
  if (index < 0 || index >= pageIds.length || index === pageIndex.value) return
  // Write the slide direction before the page flips so the entering page's first
  // frame already animates from the correct side.
  pageDirection.value = index > pageIndex.value ? 1 : -1
  pageIndex.value = index
  if (index !== 0 && !pageHistoryActive) {
    pageHistoryActive = true
    history.push('main-page', () => {
      pageHistoryActive = false
      pageIndex.value = 0
    })
  } else if (index === 0 && pageHistoryActive) {
    pageHistoryActive = false
    history.consume('main-page')
  }
}

// Package installation happens outside the WebUI.  Refresh when Android
// brings the WebView back to the foreground so a newly installed app appears
// without requiring the user to close and reopen the app page. The short
// debounce lets the page paint before crossing the synchronous package bridge.
function scheduleTargetsRefresh(): void {
  if (pageIndex.value !== 2
      || document.visibilityState !== 'visible'
      || targetsLoading.value
      || targetsSaving.value
      || targetsRefreshTimer !== null) return
  targetsRefreshTimer = window.setTimeout(() => {
    targetsRefreshTimer = null
    if (pageIndex.value === 2 && document.visibilityState === 'visible' && !targetsLoading.value && !targetsSaving.value) {
      void reloadApps()
    }
  }, 180)
}

function refreshTargetsWhenForegrounded(): void {
  if (document.visibilityState === 'visible') scheduleTargetsRefresh()
}

function onApplicationsOverlayOpen(): void {
  const key = 'applications-overlay'
  if (overlayHistory.has(key)) return
  overlayHistory.add(key)
  history.push(key, () => {
    overlayHistory.delete(key)
    applicationsView.value?.dismissOverlay()
    if (applicationsView.value?.hasOverlay()) void nextTick(onApplicationsOverlayOpen)
  })
}

function onSettingsOverlayOpen(): void {
  const key = 'settings-overlay'
  if (overlayHistory.has(key)) return
  overlayHistory.add(key)
  history.push(key, () => {
    overlayHistory.delete(key)
    settingsView.value?.dismissOverlay()
  })
}

function onToolsOverlayOpen(): void {
  const key = 'tools-overlay'
  if (overlayHistory.has(key)) return
  overlayHistory.add(key)
  history.push(key, () => {
    overlayHistory.delete(key)
    toolsView.value?.dismissOverlay()
  })
}

function onToolsOverlayClose(): void {
  const key = 'tools-overlay'
  if (overlayHistory.delete(key)) history.consume(key)
}

function onSettingsOverlayClose(): void {
  const key = 'settings-overlay'
  if (overlayHistory.delete(key)) history.consume(key)
}

function onApplicationsOverlayClose(): void {
  const key = 'applications-overlay'
  if (overlayHistory.delete(key)) history.consume(key)
}

function handleEscape(): void {
  if (soterLocalOpen.value) { soterLocalDialog.value?.requestClose(); return }
  if (rkpIssueOpen.value && rkpIssueBusy.value) return
  if (pageIndex.value === 2 && applicationsView.value?.dismissOverlay()) return
  if (history.size > 0) history.back()
}

async function reloadApps(): Promise<void> {
  if (targetsLoading.value || targetsSaving.value) return
  targetsRefreshing.value = appList.getEntries().length > 0
  targetsLoading.value = true
  try {
    // Present the refresh state before entering the synchronous WebView bridge.
    await afterPaint()
    await config.refresh()
    await appList.fetch()
    snapshot.value = appList.getSnapshot()
    moduleStatus.value = config.isWritable ? 'ready' : 'error'
  } catch (error) {
    moduleStatus.value = 'error'
    console.error('Unable to load OMK configuration:', error)
    notify(i18n.t('prompt_load_error'), true)
  } finally {
    targetsRefreshing.value = false
    targetsLoading.value = false
  }
}

function saveTargets(): Promise<boolean> {
  if (targetsLoading.value || !config.isWritable) return Promise.resolve(false)
  targetsSaveRequested = true
  targetsSaveError.value = false
  if (targetsSavePromise) return targetsSavePromise
  targetsSaving.value = true
  // Assign the promise before starting work so immediate callers share the queue.
  targetsSavePromise = Promise.resolve().then(async () => {
    try {
      do {
        targetsSaveRequested = false
        await afterPaint()
        await appList.save()
        snapshot.value = appList.getSnapshot()
      } while (targetsSaveRequested)
      return true
    } catch (error) {
      targetsSaveRequested = false
      targetsSaveError.value = true
      console.error('Unable to save OMK targets:', error)
      notify(i18n.t('prompt_save_error'), true)
      return false
    } finally {
      targetsSaving.value = false
      targetsSavePromise = null
    }
  })
  return targetsSavePromise
}

async function refreshIdentity(force = false): Promise<void> {
  // The refresh path always queries the current backend state; keep the
  // parameter for callers that request an explicit refresh after a mutation.
  void force
  if (isDev()) {
    keyboxStatus.value = 'custom'
    keyboxSource.value = 'google_remote'
    keyboxLevel.value = 'tee'
    keyboxRevocation.value = 'not_listed'
    teeStatus.value = 'normal'
    securityPatch.value = '2026-08-01'
    spoofedDevice.value = 'Google Pixel 9 Pro'
    return
  }
  try {
    await afterPaint()
    const [keybox, patch, tee, pif] = await Promise.allSettled([
      cli.getKeyboxState(),
      cli.getSystemSecurityPatch(),
      cli.getTeeStatus(),
      cli.getPifFingerprintState(),
    ])
    if (keybox.status === 'fulfilled') {
      const value = keybox.value
      keyboxStatus.value = value.valid ? (value.bundled ? 'bundled' : 'custom') : 'invalid'
      keyboxSource.value = value.source
      keyboxLevel.value = value.level
      keyboxRevocation.value = value.valid ? 'checking' : value.revocation
      if (value.valid) void loadKeyboxExpiry()
      else keyboxExpiry.value = null
    } else {
      keyboxStatus.value = 'error'
      keyboxExpiry.value = null
    }
    if (patch.status === 'fulfilled') securityPatch.value = patch.value
    if (tee.status === 'fulfilled') teeStatus.value = 'normal'
    else teeStatus.value = 'error'
    if (pif.status === 'fulfilled') {
      spoofedDevice.value = pif.value.enabled
        ? (/^google\s/i.test(pif.value.model) ? pif.value.model : `Google ${pif.value.model}`)
        : null
    }
    // The revocation check is a network round trip, so it must not gate the
    // local identity fields or the caller's await. Its result is only applied
    // while the same keybox identity is still on screen.
    if (keybox.status === 'fulfilled' && keybox.value.valid) {
      const identity = keyboxStatus.value
      void cli.checkKeyboxRevocation()
        .then(status => { if (keyboxStatus.value === identity) keyboxRevocation.value = status })
        .catch(() => { if (keyboxStatus.value === identity) keyboxRevocation.value = 'unknown' })
    }
  } catch (error) {
    console.error('Unable to load OMK identity:', error)
  }
}

/// Earliest notAfter across every certificate the installed Keybox presents.
///
/// The chain stops verifying as soon as its first certificate expires, and a
/// locally issued RKP keybox can carry a leaf that lives only days, so the Home
/// card warns before an app starts failing attestation for no visible reason.
async function loadKeyboxExpiry(): Promise<void> {
  try {
    const inspector = await cli.getKeyboxInspector()
    const stamps: number[] = []
    for (const chain of [inspector.rsa, inspector.ec]) {
      if (!chain) continue
      for (const certificate of chain.certificates) {
        const at = Date.parse(certificate.valid_until)
        if (Number.isFinite(at)) stamps.push(at)
      }
    }
    keyboxExpiry.value = stamps.length ? Math.min(...stamps) : null
  } catch (error) {
    console.error('Unable to read the Keybox expiry:', error)
    keyboxExpiry.value = null
  }
}

async function refreshDiagnostics(): Promise<void> {
  diagnosticsStatus.value = 'loading'
  if (isDev()) {
    diagnostics.value = {
      keymint: { status: 'running', pid: 1234 },
      keystore2: { status: 'running', pid: 1240 },
      injector: { status: 'running', pid: 1250 },
      tee: { status: 'available', version: 300, name: 'TEE KeyMint' },
      strongbox: { status: 'unavailable', version: null, name: null },
      rkp_tee: { status: 'available', pid: null },
      rkp_strongbox: { status: 'unavailable', pid: null },
      selinux: 'enforcing',
    }
    diagnosticsStatus.value = 'ready'
    return
  }

  await afterPaint()
  const [state] = await Promise.allSettled([
    cli.getDiagnostics(),
  ])
  if (state.status === 'fulfilled') {
    diagnostics.value = state.value
    diagnosticsStatus.value = 'ready'
  } else {
    diagnosticsStatus.value = 'error'
    console.error('Unable to load OMK service diagnostics:', state.reason)
  }
}

async function chooseKeybox(): Promise<void> {
  try {
    const selected = await fileSelector.getSystemFileContent('xml')
    if (selected) {
      selectedKeybox.value = selected
      keyboxOpen.value = true
    }
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true)
  }
}

async function installKeybox(): Promise<void> {
  const selected = selectedKeybox.value
  if (!selected || keyboxBusy.value) return
  keyboxBusy.value = true
  try {
    await afterPaint()
    if (!isDev()) await cli.installKeybox(selected.contents)
    notify(i18n.t('prompt_keybox_replaced'))
    keyboxOpen.value = false
    selectedKeybox.value = null
    await Promise.all([refreshIdentity(true), refreshDiagnostics()])
  } catch (error) {
    notify(i18n.t('prompt_keybox_replace_error', error instanceof Error ? error.message : String(error)), true)
  } finally {
    keyboxBusy.value = false
  }
}

async function applyPatchDate(date: string): Promise<void> {
  if (securityPatchBusy.value !== null) return
  securityPatchBusy.value = 'sync'
  try {
    await afterPaint()
    const applied = isDev() ? date : await cli.syncSecurityPatch(date)
    securityPatch.value = applied
    notify(i18n.t('prompt_security_patch_custom_applied', applied))
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true)
  } finally {
    securityPatchBusy.value = null
  }
}

async function syncPatch(restore: boolean): Promise<void> {
  if (securityPatchBusy.value !== null) return
  securityPatchBusy.value = restore ? 'restore' : 'sync'
  try {
    await afterPaint()
    if (restore) {
      if (!isDev()) await cli.restoreDefaultSecurityPatch()
      await refreshIdentity(true)
      notify(i18n.t('prompt_security_patch_restored_default'))
    } else {
      const date = await fetchLatestSecurityPatch(() => cli.fetchSecurityBulletin())
      const applied = isDev() ? date : await cli.syncSecurityPatch(date)
      securityPatch.value = applied
      notify(i18n.t('prompt_security_patch_sync_complete', applied))
    }
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true)
  } finally {
    securityPatchBusy.value = null
  }
}

async function clearGmsCache(): Promise<void> {
  if (maintenanceBusy.value !== null) return
  maintenanceBusy.value = 'gms'
  try {
    await afterPaint()
    if (isDev()) {
      notify(i18n.t('maintenance_preview_only'))
      return
    }
    await cli.clearGmsCache()
    notify(i18n.t('gms_cache_cleared'))
    gmsConfirmOpen.value = false
  } catch (error) {
    notify(error instanceof Error ? error.message : String(error), true)
  } finally {
    maintenanceBusy.value = null
  }
}

async function repairRkp(): Promise<void> {
  if (maintenanceBusy.value !== null) return
  maintenanceBusy.value = 'rkp'
  rkpError.value = ''
  try {
    await afterPaint()
    if (isDev()) {
      notify(i18n.t('maintenance_preview_only'))
      return
    }
    await cli.repairRkp()
    notify(i18n.t('rkp_tool_completed'))
    rkpOpen.value = false
  } catch (error) {
    rkpError.value = error instanceof Error ? error.message : String(error)
    notify(rkpError.value, true)
  } finally {
    maintenanceBusy.value = null
  }
}

async function refreshRkpIssuedArtifacts(): Promise<void> {
  if (rkpListBusy.value) return
  if (isDev()) {
    rkpIssuedArtifacts.value = []
    return
  }
  rkpListBusy.value = true
  try {
    rkpIssuedArtifacts.value = await cli.listIssuedRkpKeyboxes()
    rkpIssueError.value = ''
  } catch (error) {
    rkpIssueError.value = error instanceof Error ? error.message : String(error)
  } finally {
    rkpListBusy.value = false
  }
}

async function openRkpIssue(): Promise<void> {
  if (rkpIssuanceBusy.value) return
  rkpIssueOpen.value = true
  rkpIssueError.value = ''
  await afterPaint()
  await refreshRkpIssuedArtifacts()
}

async function issueRkpKeybox(): Promise<void> {
  if (rkpIssuanceBusy.value || !rkpIssueConfirmOpen.value) return
  rkpIssueBusy.value = true
  rkpIssueError.value = ''
  try {
    await afterPaint()
    if (isDev()) {
      notify(i18n.t('maintenance_preview_only'))
      rkpIssueConfirmOpen.value = false
      return
    }
    const artifact = await cli.issueRkpKeybox(rkpProtocol.value, rkpIncludeFingerprint.value, rkpFingerprint.value)
    rkpIssuedArtifacts.value = [artifact, ...rkpIssuedArtifacts.value.filter(item => item.id !== artifact.id)]
    notify(i18n.t('rkp_issue_completed'))
    rkpIssueConfirmOpen.value = false
  } catch (error) {
    rkpIssueError.value = error instanceof Error ? error.message : String(error)
    notify(rkpIssueError.value, true)
  } finally {
    rkpIssueBusy.value = false
  }
}

function requestRkpImport(artifact: RkpIssuedArtifact): void {
  if (rkpIssuanceBusy.value) return
  rkpIssueError.value = ''
  pendingRkpImport.value = artifact
  rkpImportConfirmOpen.value = true
}

async function importRkpKeybox(): Promise<void> {
  const artifact = pendingRkpImport.value
  if (!artifact || rkpIssuanceBusy.value || !rkpImportConfirmOpen.value) return
  rkpIssueBusy.value = true
  rkpIssueError.value = ''
  try {
    await afterPaint()
    if (isDev()) {
      notify(i18n.t('maintenance_preview_only'))
      rkpImportConfirmOpen.value = false
      pendingRkpImport.value = null
      return
    }
    await cli.importIssuedRkpKeybox(artifact.id)
    notify(i18n.t('rkp_import_completed'))
    rkpImportConfirmOpen.value = false
    pendingRkpImport.value = null
    await refreshRkpIssuedArtifacts()
    await refreshIdentity(true)
  } catch (error) {
    rkpIssueError.value = error instanceof Error ? error.message : String(error)
    notify(rkpIssueError.value, true)
  } finally {
    rkpIssueBusy.value = false
  }
}

function requestRkpRemove(artifact: RkpIssuedArtifact): void {
  if (rkpIssuanceBusy.value) return
  rkpIssueError.value = ''
  pendingRkpRemove.value = artifact
  rkpRemoveConfirmOpen.value = true
}

async function removeRkpKeybox(): Promise<void> {
  const artifact = pendingRkpRemove.value
  if (!artifact || rkpIssuanceBusy.value || !rkpRemoveConfirmOpen.value) return
  rkpRemoveBusy.value = true
  rkpIssueError.value = ''
  try {
    await afterPaint()
    if (isDev()) {
      notify(i18n.t('maintenance_preview_only'))
      rkpRemoveConfirmOpen.value = false
      pendingRkpRemove.value = null
      return
    }
    await cli.removeIssuedRkpKeybox(artifact.id)
    rkpIssuedArtifacts.value = rkpIssuedArtifacts.value.filter(item => item.id !== artifact.id)
    notify(i18n.t('rkp_remove_completed'))
    rkpRemoveConfirmOpen.value = false
    pendingRkpRemove.value = null
  } catch (error) {
    rkpIssueError.value = error instanceof Error ? error.message : String(error)
    notify(rkpIssueError.value, true)
  } finally {
    rkpRemoveBusy.value = false
  }
}

function formatRkpCreatedAt(timestamp: number): string {
  return new Date(timestamp * 1000).toLocaleString(i18n.lang)
}

function onTool(event: ToolEvent): void {
  switch (event) {
    case 'installKeybox': void chooseKeybox(); break
    case 'syncSecurityPatch': void syncPatch(false); break
    case 'restoreSecurityPatch': void syncPatch(true); break
    case 'spoofPif': pifOpen.value = true; break
    case 'clearGmsCache': gmsConfirmOpen.value = true; break
    case 'repairRkp': rkpError.value = ''; rkpOpen.value = true; break
    case 'issueRkp': void openRkpIssue(); break
    case 'openSoterLocal': soterLocalOpen.value = true; break
  }
}

// The dock is fixed to the viewport bottom; when the soft keyboard opens it
// would sit right above the keyboard and cover the list, so hide it instead.
// The dock stays pinned to the bottom of the screen. When the soft keyboard
// opens the layout viewport shrinks above it, so offset the dock by the
// keyboard height to keep it at the physical bottom instead of floating above
// the keyboard.
const keyboardInset = ref(0)
let baseViewportHeight = window.innerHeight
function updateKeyboardInset(): void {
  const viewport = window.visualViewport
  if (!viewport) return
  const covered = baseViewportHeight - (viewport.height + viewport.offsetTop)
  if (covered > 120) {
    keyboardInset.value = covered
  } else {
    keyboardInset.value = 0
    baseViewportHeight = window.innerHeight
  }
}

onMounted(async () => {
  pageScroller.addEventListener('scroll', onPageScroll, { passive: true })
  window.visualViewport?.addEventListener('resize', updateKeyboardInset)
  window.visualViewport?.addEventListener('scroll', updateKeyboardInset)
  updateTitleCollapse()
  navigationElement = document.querySelector<HTMLElement>('.main-navigation')
  navigationElement?.style.setProperty('--omk-liquid-nav-index', String(pageIndex.value))
  navigationElement?.style.setProperty('--omk-liquid-nav-scale', '1')
  navigationElement?.addEventListener('pointerdown', onNavigationPointerDown)
  navigationElement?.addEventListener('pointermove', onNavigationPointerMove)
  navigationElement?.addEventListener('pointerup', onNavigationPointerUp)
  navigationElement?.addEventListener('pointercancel', onNavigationPointerCancel)
  navigationElement?.addEventListener('click', onNavigationClickCapture, true)
  keydownListener = event => {
    if (event.key === 'Escape') {
      event.preventDefault()
      handleEscape()
    }
  }
  window.addEventListener('keydown', keydownListener)
  document.addEventListener('visibilitychange', refreshTargetsWhenForegrounded)
  window.addEventListener('focus', refreshTargetsWhenForegrounded)
  unsubscribeAppList = appList.subscribe(value => { snapshot.value = value })
  unsubscribeFileSelector = fileSelector.subscribe(() => {
    if (fileSelector.open && !overlayHistory.has('file-selector')) {
      overlayHistory.add('file-selector')
      history.push('file-selector', () => fileSelector.cancel())
    } else if (!fileSelector.open && overlayHistory.delete('file-selector')) {
      history.consume('file-selector')
    }
  })
  // Enumerate installed packages only when the Applications tab opens. Avoid
  // calling the synchronous Android package bridge during home startup.
  await Promise.all([refreshIdentity(), refreshDiagnostics()])
})

onBeforeUnmount(() => {
  pageScroller.removeEventListener('scroll', onPageScroll)
  window.visualViewport?.removeEventListener('resize', updateKeyboardInset)
  window.visualViewport?.removeEventListener('scroll', updateKeyboardInset)
  if (titleCollapseFrame !== 0) cancelAnimationFrame(titleCollapseFrame)
  if (navigationFrame !== null) window.cancelAnimationFrame(navigationFrame)
  navigationFrame = null
  if (targetsRefreshTimer !== null) {
    window.clearTimeout(targetsRefreshTimer)
    targetsRefreshTimer = null
  }
  document.removeEventListener('visibilitychange', refreshTargetsWhenForegrounded)
  window.removeEventListener('focus', refreshTargetsWhenForegrounded)
  if (keydownListener !== null) window.removeEventListener('keydown', keydownListener)
  navigationElement?.removeEventListener('pointerdown', onNavigationPointerDown)
  navigationElement?.removeEventListener('pointermove', onNavigationPointerMove)
  navigationElement?.removeEventListener('pointerup', onNavigationPointerUp)
  navigationElement?.removeEventListener('pointercancel', onNavigationPointerCancel)
  navigationElement?.removeEventListener('click', onNavigationClickCapture, true)
  navigationElement = null
  unsubscribeAppList?.()
  unsubscribeFileSelector?.()
  history.destroy()
})

// Drive the MIUIX large-title collapse from the shared page scroller.
const TITLE_COLLAPSE_DISTANCE = 48
let titleCollapseFrame = 0
let titleCollapseValue = -1

function updateTitleCollapse(): void {
  titleCollapseFrame = 0
  const value = Math.min(1, Math.max(0, pageScroller.scrollTop / TITLE_COLLAPSE_DISTANCE))
  const rounded = Math.round(value * 100) / 100
  if (rounded === titleCollapseValue) return
  titleCollapseValue = rounded
  pageScroller.style.setProperty('--omk-title-collapse', String(rounded))
}

function onPageScroll(): void {
  if (titleCollapseFrame === 0) titleCollapseFrame = requestAnimationFrame(updateTitleCollapse)
}

watch(pageIndex, (index, previousIndex) => {
  pageScrollPositions[previousIndex] = pageScroller.scrollTop
  void nextTick(() => {
    if (pageIndex.value === index) {
      pageScroller.scrollTo(0, pageScrollPositions[index] ?? 0)
      updateTitleCollapse()
    }
  })
  if (index === 2 && appList.getEntries().length === 0) {
    window.setTimeout(() => { if (pageIndex.value === 2) void reloadApps() }, 180)
  }
  if (navigationPointerId === null) {
    navigationElement?.style.setProperty('--omk-liquid-nav-index', String(index))
  }
})

watch(pifOpen, open => {
  if (open && !overlayHistory.has('pif-fingerprint')) {
    overlayHistory.add('pif-fingerprint')
    history.push('pif-fingerprint', () => {
      overlayHistory.delete('pif-fingerprint')
      pifDialog.value?.requestClose()
    })
  } else if (!open && overlayHistory.delete('pif-fingerprint')) history.consume('pif-fingerprint')
})
watch(soterLocalOpen, open => {
  if (open && !overlayHistory.has('soter-local')) {
    overlayHistory.add('soter-local')
    history.push('soter-local', () => {
      overlayHistory.delete('soter-local')
      if (soterLocalDialog.value?.requestClose() === false) {
        void nextTick(() => {
          if (soterLocalOpen.value) {
            overlayHistory.add('soter-local')
            history.push('soter-local', () => {
              overlayHistory.delete('soter-local')
              soterLocalDialog.value?.requestClose()
            })
          }
        })
      }
    })
  } else if (!open && overlayHistory.delete('soter-local')) history.consume('soter-local')
})
watch(keyboxOpen, open => {
  if (open && !overlayHistory.has('keybox')) {
    overlayHistory.add('keybox')
    history.push('keybox', () => { if (!keyboxBusy.value) keyboxOpen.value = false })
  } else if (!open && overlayHistory.delete('keybox')) history.consume('keybox')
})
function trackRkpOverlay(): void {
  if (!rkpOpen.value || overlayHistory.has('rkp')) return
  overlayHistory.add('rkp')
  history.push('rkp', () => {
    overlayHistory.delete('rkp')
    if (maintenanceBusy.value === 'rkp') void nextTick(trackRkpOverlay)
    else rkpOpen.value = false
  })
}
watch(rkpOpen, open => {
  if (open) trackRkpOverlay()
  else if (overlayHistory.delete('rkp')) history.consume('rkp')
})
function trackRkpIssuanceOverlay(key: 'rkp-issuance' | 'rkp-issue-confirm' | 'rkp-import-confirm' | 'rkp-remove-confirm', open: boolean): void {
  if (!open || overlayHistory.has(key)) return
  overlayHistory.add(key)
  history.push(key, () => {
    overlayHistory.delete(key)
    if (rkpIssueBusy.value) void nextTick(() => trackRkpIssuanceOverlay(key, true))
    else if (key === 'rkp-issuance') rkpIssueOpen.value = false
    else if (key === 'rkp-issue-confirm') rkpIssueConfirmOpen.value = false
    else if (key === 'rkp-import-confirm') rkpImportConfirmOpen.value = false
    else rkpRemoveConfirmOpen.value = false
  })
}
watch(rkpIssueOpen, open => {
  if (open) trackRkpIssuanceOverlay('rkp-issuance', true)
  else if (overlayHistory.delete('rkp-issuance')) history.consume('rkp-issuance')
})
watch(rkpIssueConfirmOpen, open => {
  if (open) trackRkpIssuanceOverlay('rkp-issue-confirm', true)
  else if (overlayHistory.delete('rkp-issue-confirm')) history.consume('rkp-issue-confirm')
})
watch(rkpImportConfirmOpen, open => {
  if (open) trackRkpIssuanceOverlay('rkp-import-confirm', true)
  else if (overlayHistory.delete('rkp-import-confirm')) history.consume('rkp-import-confirm')
})
watch(rkpRemoveConfirmOpen, open => {
  if (open) trackRkpIssuanceOverlay('rkp-remove-confirm', true)
  else if (overlayHistory.delete('rkp-remove-confirm')) history.consume('rkp-remove-confirm')
})
</script>

<template>
  <div class="omk-app">
    <main class="page-host" :style="{ '--omk-page-direction': pageDirection }">
      <Transition name="page-switch">
        <HomeView
          v-show="pageIndex === 0"
          :keybox-status="keyboxStatus"
          :keybox-source="keyboxSource"
          :keybox-level="keyboxLevel"
          :keybox-revocation="keyboxRevocation"
          :keybox-expiry="keyboxExpiry"
          :diagnostics="diagnostics"
          :diagnostics-status="diagnosticsStatus"
          :tee-status="teeStatus"
          :security-patch="securityPatch"
          :spoofed-device="spoofedDevice"
          @refresh-diagnostics="refreshDiagnostics"
        />
      </Transition>
      <Transition name="page-switch">
        <ToolsView
          v-show="pageIndex === 1"
          :cli="cli"
          :security-patch-busy="securityPatchBusy"
          :maintenance-busy="maintenanceBusy"
          ref="toolsView"
          :rkp-issuance-busy="rkpIssuanceBusy"
          :security-patch="securityPatch"
          @overlay-open="onToolsOverlayOpen"
          @overlay-close="onToolsOverlayClose"
          @install-keybox="onTool('installKeybox')"
          @sync-security-patch="onTool('syncSecurityPatch')"
          @restore-security-patch="onTool('restoreSecurityPatch')"
          @apply-security-patch="applyPatchDate"
          @spoof-pif="onTool('spoofPif')"
          @clear-gms-cache="onTool('clearGmsCache')"
          @repair-rkp="onTool('repairRkp')"
          @issue-rkp="onTool('issueRkp')"
          @open-soter-local="onTool('openSoterLocal')"
        />
      </Transition>
      <Transition name="page-switch">
        <ApplicationsView
          v-show="pageIndex === 2"
          ref="applicationsView"
          :app-list="appList"
          :cli="cli"
          :loading="targetsLoading"
          :refreshing="targetsRefreshing"
          :saving="targetsSaving"
          :save-error="targetsSaveError"
          :apply-enabled="snapshot.isWritable"
          :active="pageIndex === 2"
          :save-selection="saveTargets"
          :refresh="reloadApps"
          @overlay-open="onApplicationsOverlayOpen"
          @overlay-close="onApplicationsOverlayClose"
          @profile-change="applicationProfileOpen = $event"
        />
      </Transition>
      <Transition name="page-switch">
        <SettingsView
          v-show="pageIndex === 3"
          ref="settingsView"
          :cli="cli"
          @overlay-open="onSettingsOverlayOpen"
          @overlay-close="onSettingsOverlayClose"
        />
      </Transition>
    </main>

    <Teleport to="body">
      <div
        v-show="pageIndex !== 2 || !applicationProfileOpen"
        class="navigation-dock"
        :style="keyboardInset > 0 ? { transform: `translateY(${keyboardInset}px)` } : undefined"
      >
        <MiuixNavigationBar
          :model-value="pageIndex"
          :items="navItems"
          :data-active-index="pageIndex"
          class="main-navigation"
          @update:model-value="setPage"
        >
          <template #icon="{ index }">
            <MiuixIcon :icon="index === 0 ? All : index === 1 ? Tune : index === 2 ? GridView : Settings" :size="24" />
          </template>
        </MiuixNavigationBar>
      </div>
    </Teleport>

    <FileBrowserSheet :selector="fileSelector" />

    <MiuixDialog
      v-model="keyboxOpen"
      :title="i18n.t('replace_keybox_title')"
      :close-on-click-modal="!keyboxBusy"
    >
      <template #default="{ close }">
        <div class="confirm-sheet">
          <p>{{ selectedKeybox ? i18n.t('replace_keybox_selected_file', selectedKeybox.name) : '' }}</p>
          <div class="confirm-actions">
            <MiuixButton :disabled="keyboxBusy" @click="close">
              {{ i18n.t('functional_button_cancel') }}
            </MiuixButton>
            <MiuixButton type="primary" :disabled="keyboxBusy" @click="installKeybox">
              <MiuixProgressIndicator v-if="keyboxBusy" type="circular" :size="18" />
              {{ i18n.t('functional_button_replace') }}
            </MiuixButton>
          </div>
        </div>
      </template>
    </MiuixDialog>

    <PifFingerprintDialog
      ref="pifDialog"
      v-model="pifOpen"
      :cli="cli"
      @notify="notify"
      @changed="refreshIdentity(true)"
    />
    <MiuixDialog
      :model-value="gmsConfirmOpen"
      :title="i18n.t('gms_cache_confirm_title')"
      :close-on-click-modal="maintenanceBusy !== 'gms'"
      @update:model-value="value => { if (maintenanceBusy !== 'gms') gmsConfirmOpen = value }"
    >
      <div class="confirm-sheet" :aria-busy="maintenanceBusy === 'gms'">
        <p>{{ i18n.t('gms_cache_confirm_warning') }}</p>
        <div class="confirm-actions">
          <MiuixButton :disabled="maintenanceBusy === 'gms'" @click="gmsConfirmOpen = false">
            {{ i18n.t('functional_button_cancel') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="maintenanceBusy !== null" @click="clearGmsCache">
            <MiuixProgressIndicator v-if="maintenanceBusy === 'gms'" type="circular" :size="18" />
            {{ i18n.t('gms_cache_confirm') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixDialog
      :model-value="rkpOpen"
      :title="i18n.t('tools_repair_rkp')"
      :close-on-click-modal="maintenanceBusy !== 'rkp'"
      @update:model-value="value => { if (maintenanceBusy !== 'rkp') rkpOpen = value }"
    >
      <div class="confirm-sheet">
        <p>{{ i18n.t('rkp_repair_warning') }}</p>
        <p v-if="rkpError" role="alert">{{ rkpError }}</p>
        <div class="confirm-actions">
          <MiuixButton :disabled="maintenanceBusy === 'rkp'" @click="rkpOpen = false">
            {{ i18n.t('functional_button_cancel') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="maintenanceBusy !== null" @click="repairRkp">
            <MiuixProgressIndicator v-if="maintenanceBusy === 'rkp'" type="circular" :size="18" />
            {{ i18n.t('rkp_repair_confirm') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixDialog
      :model-value="rkpIssueOpen"
      :title="i18n.t('tools_issue_rkp')"
      :close-on-click-modal="!rkpIssueBusy"
      @update:model-value="value => { if (!rkpIssueBusy && !rkpIssueConfirmOpen && !rkpImportConfirmOpen && !rkpRemoveConfirmOpen) rkpIssueOpen = value }"
    >
      <div class="confirm-sheet rkp-sheet" :aria-busy="rkpIssuanceBusy">
        <section class="rkp-section">
          <header class="rkp-section__header">
            <h3 class="rkp-section__title">{{ i18n.t('rkp_section_protocol') }}</h3>
          </header>
          <p class="rkp-section__hint">{{ i18n.t('rkp_issue_description') }}</p>
          <div class="rkp-protocol-options" role="radiogroup" :aria-label="i18n.t('rkp_protocol')">
            <MiuixRadioButtonPreference
              v-for="protocol in rkpProtocols"
              :key="protocol"
              :model-value="rkpProtocol === protocol"
              :title="i18n.t(`rkp_protocol_${protocol}`)"
              :disabled="rkpIssuanceBusy || rkpIssueConfirmOpen"
              @select="rkpProtocol = protocol"
            />
          </div>
        </section>

        <section class="rkp-section">
          <header class="rkp-section__header">
            <h3 class="rkp-section__title">{{ i18n.t('rkp_section_signing') }}</h3>
          </header>
          <MiuixSwitchPreference
            v-model="rkpIncludeFingerprint"
            :title="i18n.t('rkp_include_fingerprint')"
            :summary="i18n.t('rkp_include_fingerprint_desc')"
            :disabled="rkpIssuanceBusy || rkpIssueConfirmOpen"
          />
          <label class="rkp-field">
            <span class="rkp-field__label">{{ i18n.t('rkp_fingerprint') }}</span>
            <input v-model="rkpFingerprint" :disabled="rkpIssuanceBusy || rkpIssueConfirmOpen"
              maxlength="1024" spellcheck="false" autocapitalize="none" autocomplete="off"
              :placeholder="i18n.t('rkp_fingerprint_placeholder')">
          </label>
        </section>

        <section class="rkp-section">
          <header class="rkp-section__header">
            <h3 class="rkp-section__title">{{ i18n.t('rkp_section_issued') }}</h3>
            <span v-if="rkpIssuedArtifacts.length" class="rkp-section__badge">{{ rkpIssuedArtifacts.length }}</span>
          </header>
          <p v-if="rkpIssueError" class="rkp-alert" role="alert">{{ rkpIssueError }}</p>
          <p v-if="rkpListBusy" class="rkp-loading" role="status">
            <MiuixProgressIndicator type="circular" :size="18" />
            {{ i18n.t('rkp_list_loading') }}
          </p>
          <div v-if="rkpIssuedArtifacts.length" class="rkp-issued-list">
            <article v-for="artifact in rkpIssuedArtifacts" :key="artifact.id" class="rkp-issued-item">
              <div class="rkp-issued-item__metadata">
                <strong>{{ formatRkpCreatedAt(artifact.created_at) }}</strong>
                <span v-for="(subject, index) in artifact.chain_subjects" :key="`${artifact.id}-${index}`">{{ subject }}</span>
              </div>
              <div class="rkp-issued-item__actions">
                <MiuixButton class="rkp-issued-item__action" :disabled="rkpIssuanceBusy" @click="requestRkpImport(artifact)">
                  {{ i18n.t('rkp_import_button') }}
                </MiuixButton>
                <MiuixButton class="rkp-issued-item__action rkp-issued-item__action--danger" :disabled="rkpIssuanceBusy" @click="requestRkpRemove(artifact)">
                  {{ i18n.t('rkp_remove_button') }}
                </MiuixButton>
              </div>
            </article>
          </div>
          <p v-else-if="!rkpListBusy && !rkpIssueError" class="rkp-section__hint">{{ i18n.t('rkp_issued_empty') }}</p>
        </section>

        <div class="confirm-actions">
          <MiuixButton :disabled="rkpIssuanceBusy" @click="refreshRkpIssuedArtifacts">
            {{ i18n.t('rkp_refresh_list') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="rkpIssuanceBusy" @click="rkpIssueConfirmOpen = true">
            <MiuixProgressIndicator v-if="rkpIssueBusy" type="circular" :size="18" />
            {{ i18n.t('rkp_issue_button') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixDialog
      :model-value="rkpIssueConfirmOpen"
      :title="i18n.t('rkp_issue_confirm_title')"
      :close-on-click-modal="!rkpIssueBusy"
      @update:model-value="value => { if (!rkpIssueBusy) rkpIssueConfirmOpen = value }"
    >
      <div class="confirm-sheet" :aria-busy="rkpIssueBusy">
        <p>{{ i18n.t('rkp_issue_warning') }}</p>
        <p>{{ i18n.t('rkp_protocol') }}: {{ i18n.t(`rkp_protocol_${rkpProtocol}`) }}</p>
        <p>{{ i18n.t(rkpIncludeFingerprint ? 'rkp_include_fingerprint_on' : 'rkp_include_fingerprint_off') }}</p>
        <p>{{ i18n.t('rkp_fingerprint') }}: {{ rkpFingerprint.trim() || i18n.t('rkp_fingerprint_placeholder') }}</p>
        <p v-if="rkpIssueError" role="alert">{{ rkpIssueError }}</p>
        <p v-if="rkpIssueBusy" role="status">{{ i18n.t('rkp_issue_running') }}</p>
        <div class="confirm-actions">
          <MiuixButton :disabled="rkpIssueBusy" @click="rkpIssueConfirmOpen = false">
            {{ i18n.t('functional_button_cancel') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="rkpIssueBusy" @click="issueRkpKeybox">
            <MiuixProgressIndicator v-if="rkpIssueBusy" type="circular" :size="18" />
            {{ i18n.t('rkp_issue_confirm') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixDialog
      :model-value="rkpRemoveConfirmOpen"
      :title="i18n.t('rkp_remove_confirm_title')"
      :close-on-click-modal="!rkpRemoveBusy"
      @update:model-value="value => { if (!rkpRemoveBusy) rkpRemoveConfirmOpen = value }"
    >
      <div class="confirm-sheet" :aria-busy="rkpRemoveBusy">
        <p>{{ i18n.t('rkp_remove_warning') }}</p>
        <p v-if="pendingRkpRemove">{{ formatRkpCreatedAt(pendingRkpRemove.created_at) }}<br>{{ pendingRkpRemove.chain_subjects.join(' · ') }}</p>
        <p v-if="rkpIssueError" role="alert">{{ rkpIssueError }}</p>
        <p v-if="rkpRemoveBusy" role="status">{{ i18n.t('rkp_remove_running') }}</p>
        <div class="confirm-actions">
          <MiuixButton :disabled="rkpRemoveBusy" @click="rkpRemoveConfirmOpen = false">
            {{ i18n.t('functional_button_cancel') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="rkpRemoveBusy" @click="removeRkpKeybox">
            <MiuixProgressIndicator v-if="rkpRemoveBusy" type="circular" :size="18" />
            {{ i18n.t('rkp_remove_confirm') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixDialog
      :model-value="rkpImportConfirmOpen"
      :title="i18n.t('rkp_import_confirm_title')"
      :close-on-click-modal="!rkpIssueBusy"
      @update:model-value="value => { if (!rkpIssueBusy) rkpImportConfirmOpen = value }"
    >
      <div class="confirm-sheet" :aria-busy="rkpIssueBusy">
        <p>{{ i18n.t('rkp_import_warning') }}</p>
        <p v-if="pendingRkpImport">{{ formatRkpCreatedAt(pendingRkpImport.created_at) }}<br>{{ pendingRkpImport.chain_subjects.join(' · ') }}</p>
        <p v-if="rkpIssueError" role="alert">{{ rkpIssueError }}</p>
        <p v-if="rkpIssueBusy" role="status">{{ i18n.t('rkp_import_running') }}</p>
        <div class="confirm-actions">
          <MiuixButton :disabled="rkpIssueBusy" @click="rkpImportConfirmOpen = false">
            {{ i18n.t('functional_button_cancel') }}
          </MiuixButton>
          <MiuixButton type="primary" :disabled="rkpIssueBusy" @click="importRkpKeybox">
            <MiuixProgressIndicator v-if="rkpIssueBusy" type="circular" :size="18" />
            {{ i18n.t('rkp_import_confirm') }}
          </MiuixButton>
        </div>
      </div>
    </MiuixDialog>
    <MiuixSnackbarHost />
    <SoterIdentityDialog ref="soterLocalDialog" v-model="soterLocalOpen" :cli="cli" />
  </div>
</template>
