export const boot = JSON.parse(globalThis.document?.getElementById('koi-boot')?.textContent || '{"pond":true}');
export const IS_POND = boot.pond;

const PREFS_KEY = 'koi.ui.prefs.v1';
const DISMISSED_KEY = 'koi.ui.dismissed.v1';

const defaultPrefs = {
  density: 'comfortable',
  text: 'standard',
  motion: 'system',
  suggestions: 'on',
  group: 'category',
};

function loadPrefs() {
  try {
    return Object.assign({}, defaultPrefs, JSON.parse(localStorage.getItem(PREFS_KEY) || '{}'));
  } catch (_) {
    return Object.assign({}, defaultPrefs);
  }
}
export function savePrefs(p) {
  try { localStorage.setItem(PREFS_KEY, JSON.stringify(p)); } catch (_) {}
}
function loadDismissed() {
  try { return new Set(JSON.parse(localStorage.getItem(DISMISSED_KEY) || '[]')); } catch (_) { return new Set(); }
}
export function saveDismissed(set) {
  try { localStorage.setItem(DISMISSED_KEY, JSON.stringify(Array.from(set))); } catch (_) {}
}

export const state = {
  view: 'services',
  netSection: 'routes',
  settingsSection: 'screen',
  prefs: loadPrefs(),
  dismissedSuggestions: loadDismissed(),
  svcFilter: 'all',
  svcSearch: '',
  mdnsSearch: '',
  machinesSearch: '',
  selectedMachineKey: null,
  expandedRowId: null,
  explainCache: {},
  status: null,
  httpsInfo: null,
  cryptoPosture: null,
  governance: null,
  onboardingQr: null,
  services: [],
  endpoints: [],
  evidence: [],
  mdns_records: [],
  dns_records: [],
  machines: [],
  links: [],
  knocks: [],
  offers: [],
  udp_bindings: [],
  attention: [],
  activity: [],
  eligible: [],
  incomingInvites: [],
  uncheckedEligible: new Set(),
  selectedKnocks: new Set(),
  recoveryWords: [],
  spotChecks: [],
  qrCardGenerated: false,
  pendingRemoveKey: null,
  connected: false,
};
