import * as api from './api.js';
import { compileHighlightTerms, compileRules, escapeHtml, renderLineSegments } from './highlight.js';

const ROW_HEIGHT = 21;
const PAGE_SIZE = 200;
const MAX_CACHE_PAGES = 40;
const HISTORY_KEY = 'klogg_next_search_history';
const SPLIT_KEY = 'klogg_next_split_ratio';

class PageCache {
  constructor(maxPages = MAX_CACHE_PAGES) {
    this.maxPages = maxPages;
    this.pages = new Map();
    this.inflight = new Map();
  }

  clear() {
    this.pages.clear();
    this.inflight.clear();
  }

  invalidateFrom(lineIndex) {
    const startPage = Math.floor(lineIndex / PAGE_SIZE);
    for (const key of this.pages.keys()) {
      if (key >= startPage) this.pages.delete(key);
    }
  }

  getRow(index) {
    const pageIdx = Math.floor(index / PAGE_SIZE);
    const page = this.pages.get(pageIdx);
    if (!page) return null;
    // Touch LRU
    this.pages.delete(pageIdx);
    this.pages.set(pageIdx, page);
    return page[index - pageIdx * PAGE_SIZE] ?? null;
  }

  async ensureRange(start, end, fetcher) {
    const firstPage = Math.max(0, Math.floor(start / PAGE_SIZE));
    const lastPage = Math.max(firstPage, Math.floor(end / PAGE_SIZE));
    const promises = [];
    for (let p = firstPage; p <= lastPage; p++) {
      if (this.pages.has(p)) continue;
      if (this.inflight.has(p)) {
        promises.push(this.inflight.get(p));
        continue;
      }
      const req = fetcher(p * PAGE_SIZE, PAGE_SIZE)
        .then((rows) => {
          if (this.pages.size >= this.maxPages) {
            const oldestKey = this.pages.keys().next().value;
            this.pages.delete(oldestKey);
          }
          this.pages.set(p, rows);
        })
        .catch(() => {})
        .finally(() => {
          this.inflight.delete(p);
        });
      this.inflight.set(p, req);
      promises.push(req);
    }
    if (promises.length > 0) {
      await Promise.all(promises);
      return true;
    }
    return false;
  }
}

const state = {
  tabs: new Map(), // fileId -> tabState
  activeFileId: null,
  sseUnsub: null,
  rules: [],
  compiledRules: [],
  wrapLines: false,
  searchOpts: { regex: true, case_sensitive: false, whole_word: false, boolean: true },
  searchHistory: loadJson(HISTORY_KEY, []),
  splitRatio: Number(localStorage.getItem(SPLIT_KEY)) || 0.36,
  browseCurrentPath: '',
  browseParentPath: '',
  draftRules: [],
  pendingG: false,
  pendingGTimer: null,
  flashLine: null,
  flashTimer: null,
  mode: 'explorer',
  logsAnalyzed: false,
  chatOpen: false,
  analysis: null,
  chatHistory: [],
  llmStatus: null,
  reportData: null,
};

const LOG_SLOT_DEFS = [
  { id: 'auth', title: '1. Auth / Login', hint: 'SSH, login success/fail, auth.log, Security 4624/4625' },
  { id: 'process', title: '2. Process / Execution', hint: 'PowerShell, cmd, bash, sudo, process.log, Sysmon' },
  { id: 'files', title: '3. File Activity', hint: 'Reads, writes, deletes, archive staging (files.jsonl)' },
  { id: 'network', title: '4. Network / Firewall', hint: 'SRC/DST connections, outbound exfil, firewall/DNS' },
  { id: 'system', title: '5. Windows System / Event', hint: 'Event Viewer TSV/CSV exports (DCOM, 1102, 6008)' },
  { id: 'app', title: '6. App / Web Logs', hint: 'Apache/Nginx access, HTTP 4xx/5xx, API errors' },
];

function loadJson(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function saveHistory(query) {
  const trimmed = query.trim();
  if (!trimmed) return;
  state.searchHistory = [trimmed, ...state.searchHistory.filter((q) => q !== trimmed)].slice(0, 25);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(state.searchHistory));
  } catch {
    // Ignore storage quota errors
  }
}

function createTabState(status) {
  return {
    id: status.id,
    status,
    mainCache: new PageCache(50),
    filteredCache: new PageCache(30),
    search: null,
    compiledTerms: [],
    selectedLine: 0,
    activeMatchLine: null,
    selectedMatchIndex: -1,
    mainScrollTop: 0,
    filteredScrollTop: 0,
    followTail: true,
    filteredVisible: false,
    lastRevision: status.revision ?? 0,
    lastLineCount: status.line_count ?? 0,
    lastSearchId: null,
    lastMatchCount: 0,
  };
}

function activeTab() {
  return state.activeFileId ? state.tabs.get(state.activeFileId) || null : null;
}

const el = {
  app: document.getElementById('app'),
  tabList: document.getElementById('tab-list'),
  btnOpen: document.getElementById('btn-open'),
  btnEmptyOpen: document.getElementById('btn-empty-open'),
  btnEmptyUpload: document.getElementById('btn-empty-upload'),
  heroOpenForm: document.getElementById('hero-open-form'),
  heroPathInput: document.getElementById('hero-path-input'),
  tabBar: document.getElementById('tab-bar'),
  searchBar: document.getElementById('search-bar'),
  mainPaneHeader: document.getElementById('main-pane-header'),
  chatFab: document.getElementById('chat-fab'),
  btnTabAdd: document.getElementById('btn-tab-add'),
  btnTail: document.getElementById('btn-tail'),
  btnWrap: document.getElementById('btn-wrap'),
  btnGoto: document.getElementById('btn-goto'),
  btnHighlighters: document.getElementById('btn-highlighters'),
  btnExport: document.getElementById('btn-export'),
  btnHelp: document.getElementById('btn-help'),
  searchInput: document.getElementById('search-input'),
  btnHistory: document.getElementById('btn-history'),
  historyDropdown: document.getElementById('history-dropdown'),
  optRegex: document.getElementById('opt-regex'),
  optCase: document.getElementById('opt-case'),
  optWord: document.getElementById('opt-word'),
  optBool: document.getElementById('opt-bool'),
  btnFind: document.getElementById('btn-find'),
  btnPrev: document.getElementById('btn-prev'),
  btnNext: document.getElementById('btn-next'),
  btnClearSearch: document.getElementById('btn-clear-search'),
  searchStats: document.getElementById('search-stats'),
  searchStatsText: document.getElementById('search-stats-text'),
  searchProgressTrack: document.getElementById('search-progress-track'),
  searchProgressFill: document.getElementById('search-progress-fill'),
  workspace: document.getElementById('workspace'),
  mainPaneMeta: document.getElementById('main-pane-meta'),
  mainScroller: document.getElementById('main-scroller'),
  mainSpacer: document.getElementById('main-spacer'),
  mainViewport: document.getElementById('main-viewport'),
  overviewCanvas: document.getElementById('overview-canvas'),
  emptyState: document.getElementById('empty-state'),
  analyzeGate: document.getElementById('analyze-gate'),
  analyzeGateIdle: document.getElementById('analyze-gate-idle'),
  analyzeGateSubtitle: document.getElementById('analyze-gate-subtitle'),
  analyzeGateFiles: document.getElementById('analyze-gate-files'),
  analyzeEngine: document.getElementById('analyze-engine'),
  engineDialWrap: document.getElementById('engine-dial-wrap'),
  engineArc: document.getElementById('engine-arc'),
  engineTicks: document.getElementById('engine-ticks'),
  engineNeedle: document.getElementById('engine-needle'),
  engineHubRing: document.getElementById('engine-hub-ring'),
  engineRpm: document.getElementById('engine-rpm'),
  engineStage: document.getElementById('engine-stage'),
  engDots: [
    document.getElementById('eng-dot-1'),
    document.getElementById('eng-dot-2'),
    document.getElementById('eng-dot-3'),
    document.getElementById('eng-dot-4'),
  ],
  btnGateAnalyze: document.getElementById('btn-gate-analyze'),
  btnGateBackUpload: document.getElementById('btn-gate-back-upload'),
  splitResizer: document.getElementById('split-resizer'),
  filteredPane: document.getElementById('filtered-pane'),
  filteredPaneMeta: document.getElementById('filtered-pane-meta'),
  filteredScroller: document.getElementById('filtered-scroller'),
  filteredSpacer: document.getElementById('filtered-spacer'),
  filteredViewport: document.getElementById('filtered-viewport'),
  btnCollapseFiltered: document.getElementById('btn-collapse-filtered'),
  statSize: document.getElementById('stat-size'),
  statLines: document.getElementById('stat-lines'),
  statEncoding: document.getElementById('stat-encoding'),
  statIndexing: document.getElementById('stat-indexing'),
  statCursor: document.getElementById('stat-cursor'),
  statBookmarks: document.getElementById('stat-bookmarks'),
  statTail: document.getElementById('stat-tail'),
  statSse: document.getElementById('stat-sse'),
  toastContainer: document.getElementById('toast-container'),
  // Modals
  browsePathInput: document.getElementById('browse-path-input'),
  browseList: document.getElementById('browse-list'),
  btnBrowseUp: document.getElementById('btn-browse-up'),
  btnBrowseGo: document.getElementById('btn-browse-go'),
  btnBrowseOpenDirect: document.getElementById('btn-browse-open-direct'),
  formGoto: document.getElementById('form-goto'),
  gotoInput: document.getElementById('goto-input'),
  gotoLabel: document.getElementById('goto-label'),
  hlRulesList: document.getElementById('hl-rules-list'),
  btnHlAdd: document.getElementById('btn-hl-add'),
  btnHlSave: document.getElementById('btn-hl-save'),
  // CyberTrace UI
  modeUpload: document.getElementById('mode-upload'),
  modeExplorer: document.getElementById('mode-explorer'),
  modeTimeline: document.getElementById('mode-timeline'),
  modeEvidence: document.getElementById('mode-evidence'),
  modeReport: document.getElementById('mode-report'),
  viewUpload: document.getElementById('view-upload'),
  viewExplorer: document.getElementById('view-explorer'),
  viewTimeline: document.getElementById('view-timeline'),
  viewEvidence: document.getElementById('view-evidence'),
  viewReport: document.getElementById('view-report'),
  multiDropzone: document.getElementById('multi-dropzone'),
  inputMultiUpload: document.getElementById('input-multi-upload'),
  uploadSlotsGrid: document.getElementById('upload-slots-grid'),
  uploadPillarsPreview: document.getElementById('upload-pillars-preview'),
  btnUploadDemo: document.getElementById('btn-upload-demo'),
  btnUploadClear: document.getElementById('btn-upload-clear'),
  chkReplaceUploads: document.getElementById('chk-replace-uploads'),
  btnUploadAnalyze: document.getElementById('btn-upload-analyze'),
  reportEngineMeta: document.getElementById('report-engine-meta'),
  reportBody: document.getElementById('report-body'),
  btnReportDlHtml: document.getElementById('btn-report-dl-html'),
  btnReportDlMd: document.getElementById('btn-report-dl-md'),
  btnIncident: document.getElementById('btn-incident'),
  btnEmptyIncident: document.getElementById('btn-empty-incident'),
  btnExportReport: document.getElementById('btn-export-report'),
  btnEvidenceReport: document.getElementById('btn-evidence-report'),
  btnEvidenceRefresh: document.getElementById('btn-evidence-refresh'),
  btnRefreshAnalysis: document.getElementById('btn-refresh-analysis'),
  timelineSummaryText: document.getElementById('timeline-summary-text'),
  timelineRiskFilter: document.getElementById('timeline-risk-filter'),
  timelineSearchFilter: document.getElementById('timeline-search-filter'),
  timelineList: document.getElementById('timeline-list'),
  evidenceBody: document.getElementById('evidence-body'),
  statRisk: document.getElementById('stat-risk'),
  chatDrawer: document.getElementById('chat-drawer'),
  btnChatToggle: document.getElementById('btn-chat-toggle'),
  btnChatClose: document.getElementById('btn-chat-close'),
  chatChips: document.getElementById('chat-chips'),
  chatMessages: document.getElementById('chat-messages'),
  chatForm: document.getElementById('chat-form'),
  chatInput: document.getElementById('chat-input'),
  btnLlmStatus: document.getElementById('btn-llm-status'),
  btnLlmSettings: document.getElementById('btn-llm-settings'),
  llmStatusText: document.getElementById('llm-status-text'),
  llmProvider: document.getElementById('llm-provider'),
  llmModel: document.getElementById('llm-model'),
  llmOllamaUrl: document.getElementById('llm-ollama-url'),
  llmOpenaiUrl: document.getElementById('llm-openai-url'),
  llmDetectedBox: document.getElementById('llm-detected-box'),
  btnLlmRefresh: document.getElementById('btn-llm-refresh'),
  btnLlmSave: document.getElementById('btn-llm-save'),
};

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

function formatNumber(n) {
  return Number(n || 0).toLocaleString();
}

function toast(message, kind = 'info') {
  const node = document.createElement('div');
  node.className = `toast ${kind}`;
  node.textContent = message;
  el.toastContainer.appendChild(node);
  setTimeout(() => node.remove(), 3400);
}

function openModal(id) {
  document.getElementById(id)?.classList.remove('hidden');
}

function closeModal(id) {
  document.getElementById(id)?.classList.add('hidden');
}

function anyModalOpen() {
  return Boolean(document.querySelector('.modal:not(.hidden)'));
}

// ---------- Tabs & SSE ----------

function renderTabs() {
  syncExplorerChrome();
  el.tabList.innerHTML = '';
  for (const tab of state.tabs.values()) {
    const item = document.createElement('div');
    item.className = `tab ${tab.id === state.activeFileId ? 'active' : ''}`;
    item.role = 'tab';
    item.title = tab.status.path;

    if (tab.status.indexing) {
      const spin = document.createElement('span');
      spin.className = 'spinner';
      item.appendChild(spin);
    }

    const name = document.createElement('span');
    name.className = 'tab-name';
    name.textContent = tab.status.name;
    item.appendChild(name);

    const badge = document.createElement('span');
    badge.className = 'tab-badge';
    badge.textContent = formatNumber(tab.status.line_count);
    item.appendChild(badge);

    const closeBtn = document.createElement('button');
    closeBtn.className = 'tab-close';
    closeBtn.textContent = '×';
    closeBtn.title = 'Close tab';
    closeBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      closeTab(tab.id);
    });
    item.appendChild(closeBtn);

    item.addEventListener('click', () => activateTab(tab.id));
    el.tabList.appendChild(item);
  }
}

function setSseBadge(connected) {
  if (!el.statSse) return;
  el.statSse.classList.toggle('connected', connected);
  el.statSse.classList.toggle('disconnected', !connected);
  el.statSse.innerHTML = `<span class="sse-dot"></span> ${connected ? 'Live' : 'Offline'}`;
}

function connectSse(fileId) {
  if (state.sseUnsub) {
    state.sseUnsub();
    state.sseUnsub = null;
  }
  state.sseUnsub = api.subscribeFileStream(fileId, {
    onOpen: () => setSseBadge(true),
    onError: () => setSseBadge(false),
    onStatus: (status) => {
      const tab = state.tabs.get(status.id);
      if (!tab) return;
      const revChanged = status.revision !== tab.lastRevision;
      const grew = status.line_count > tab.lastLineCount;
      tab.status = status;
      if (revChanged) {
        tab.mainCache.clear();
        tab.filteredCache.clear();
      } else if (grew) {
        tab.mainCache.invalidateFrom(Math.max(0, tab.lastLineCount - 1));
      }
      tab.lastRevision = status.revision ?? 0;
      tab.lastLineCount = status.line_count ?? 0;
      renderTabs();
      if (tab.id === state.activeFileId) {
        updateChrome();
        renderMainView();
        if (grew && status.tail_enabled && tab.followTail) {
          scrollMainToLine(Math.max(0, status.line_count - 1), false);
        }
        drawOverview();
      }
    },
    onSearch: (searchStatus) => {
      const tab = state.tabs.get(searchStatus.file_id);
      if (!tab) return;
      if (tab.search && tab.search.id !== searchStatus.id) return;
      const idChanged = tab.lastSearchId !== searchStatus.id;
      const countChanged = searchStatus.match_count !== tab.lastMatchCount;
      tab.search = searchStatus;
      tab.lastSearchId = searchStatus.id;
      if (idChanged) {
        tab.filteredCache.clear();
        tab.compiledTerms = compileHighlightTerms(
          searchStatus.highlight_terms || [],
          searchStatus.case_sensitive,
          searchStatus.regex,
          searchStatus.whole_word
        );
      } else if (countChanged) {
        tab.filteredCache.invalidateFrom(Math.max(0, tab.lastMatchCount - 1));
      }
      tab.lastMatchCount = searchStatus.match_count ?? 0;
      if (tab.id === state.activeFileId) {
        updateSearchChrome();
        if (tab.filteredVisible) renderFilteredView();
        renderMainView();
        drawOverview();
      }
    },
  });
}

function activateTab(fileId) {
  const tab = state.tabs.get(fileId);
  if (!tab) return;
  state.activeFileId = fileId;
  state.logsAnalyzed = true;
  el.emptyState.classList.add('hidden');
  if (el.analyzeGate) el.analyzeGate.classList.add('hidden');
  el.searchInput.value = tab.search?.query || '';
  if (tab.search) {
    state.searchOpts = {
      regex: Boolean(tab.search.regex),
      case_sensitive: Boolean(tab.search.case_sensitive),
      whole_word: Boolean(tab.search.whole_word),
      boolean: Boolean(tab.search.boolean),
    };
    syncOptionPills();
  }
  el.mainScroller.scrollTop = tab.mainScrollTop;
  el.filteredScroller.scrollTop = tab.filteredScrollTop;
  renderTabs();
  updateChrome();
  updateSearchChrome();
  connectSse(fileId);
  renderMainView();
  renderFilteredView();
  drawOverview();
}

async function openLogFile(path) {
  try {
    const file = await api.openFile(path);
    if (!state.tabs.has(file.id)) {
      state.tabs.set(file.id, createTabState(file));
    } else {
      state.tabs.get(file.id).status = file;
    }
    state.logsAnalyzed = true;
    activateTab(file.id);
    toast(`Opened ${file.name}`, 'success');
  } catch (err) {
    toast(err.message || 'Failed to open file', 'error');
  }
}

async function closeTab(fileId) {
  try {
    await api.closeFile(fileId);
  } catch {
    // Still drop locally
  }
  state.tabs.delete(fileId);
  if (state.activeFileId === fileId) {
    const next = state.tabs.keys().next().value || null;
    if (next) {
      activateTab(next);
    } else {
      state.activeFileId = null;
      if (state.sseUnsub) {
        state.sseUnsub();
        state.sseUnsub = null;
      }
      el.emptyState.classList.remove('hidden');
      renderTabs();
      updateChrome();
      updateSearchChrome();
      el.mainViewport.innerHTML = '';
      el.filteredViewport.innerHTML = '';
      drawOverview();
    }
  } else {
    renderTabs();
  }
}

// ---------- Chrome Updates ----------

function syncOptionPills() {
  el.optRegex.classList.toggle('active', state.searchOpts.regex);
  el.optCase.classList.toggle('active', state.searchOpts.case_sensitive);
  el.optWord.classList.toggle('active', state.searchOpts.whole_word);
  el.optBool.classList.toggle('active', state.searchOpts.boolean);
}

function updateChrome() {
  const tab = activeTab();
  if (!tab) {
    el.mainPaneMeta.textContent = 'No file open';
    el.statSize.textContent = '—';
    el.statLines.textContent = '0 lines';
    el.statEncoding.textContent = '—';
    el.statIndexing.classList.add('hidden');
    el.statCursor.textContent = 'Ln 0';
    el.statBookmarks.textContent = '★ 0';
    if (el.statRisk) el.statRisk.classList.add('hidden');
    if (el.statTail) el.statTail.textContent = 'Tail: Off';
    if (el.btnTail) el.btnTail.classList.remove('active');
    return;
  }
  const s = tab.status;
  el.mainPaneMeta.textContent = s.path;
  el.statSize.textContent = formatBytes(s.size);
  el.statLines.textContent = `${formatNumber(s.line_count)} lines`;
  el.statEncoding.textContent = s.encoding || 'utf-8';
  if (s.indexing) {
    el.statIndexing.classList.remove('hidden');
    el.statIndexing.textContent = `Indexing ${Math.round((s.progress || 0) * 100)}%`;
  } else {
    el.statIndexing.classList.add('hidden');
  }
  el.statCursor.textContent = `Ln ${formatNumber(tab.selectedLine + 1)}`;
  el.statBookmarks.textContent = `★ ${(s.bookmarks || []).length}`;
  if (el.statTail) el.statTail.textContent = s.tail_enabled ? 'Tail: On' : 'Tail: Off';
  if (el.btnTail) el.btnTail.classList.toggle('active', Boolean(s.tail_enabled));
}

function updateSearchChrome() {
  const tab = activeTab();
  const s = tab?.search;
  if (!s) {
    el.searchStats.classList.remove('error');
    el.searchStatsText.textContent = 'Ready';
    el.searchProgressTrack.classList.add('hidden');
    el.filteredPane.classList.add('hidden');
    el.splitResizer.classList.add('hidden');
    return;
  }

  if (s.error) {
    el.searchStats.classList.add('error');
    el.searchStatsText.textContent = s.error;
    el.searchStatsText.title = s.error;
    el.searchProgressTrack.classList.add('hidden');
  } else {
    el.searchStats.classList.remove('error');
    el.searchStatsText.title = '';
    const countLabel = `${formatNumber(s.match_count)} match${s.match_count === 1 ? '' : 'es'}`;
    const timeLabel = s.elapsed_ms ? ` · ${s.elapsed_ms.toFixed(0)}ms` : '';
    el.searchStatsText.textContent = s.running ? `${countLabel} (scanning…)` : `${countLabel}${timeLabel}`;
    if (s.running) {
      el.searchProgressTrack.classList.remove('hidden');
      el.searchProgressFill.style.width = `${Math.max(4, Math.round((s.progress || 0) * 100))}%`;
    } else {
      el.searchProgressTrack.classList.add('hidden');
    }
  }

  el.filteredPaneMeta.textContent = `${formatNumber(s.match_count)} matches`;
  const showFiltered = Boolean(tab.filteredVisible && !s.error);
  el.filteredPane.classList.toggle('hidden', !showFiltered);
  el.splitResizer.classList.toggle('hidden', !showFiltered);
  if (showFiltered) {
    el.filteredPane.style.height = `${Math.max(15, Math.min(72, state.splitRatio * 100))}%`;
  }
}

// ---------- Virtualized Main View ----------

let mainRenderRaf = 0;
function renderMainView() {
  if (mainRenderRaf) return;
  mainRenderRaf = requestAnimationFrame(() => {
    mainRenderRaf = 0;
    doRenderMainView();
  });
}

function doRenderMainView() {
  const tab = activeTab();
  if (!tab) return;
  const total = tab.status.line_count || 0;
  el.mainSpacer.style.height = `${total * ROW_HEIGHT}px`;

  if (total === 0) {
    el.mainViewport.innerHTML = '';
    return;
  }

  const scrollTop = el.mainScroller.scrollTop;
  const height = el.mainScroller.clientHeight || 600;
  const firstVisible = Math.floor(scrollTop / ROW_HEIGHT);
  const visibleCount = Math.ceil(height / ROW_HEIGHT) + 6;
  const start = Math.max(0, firstVisible - 3);
  const end = Math.min(total - 1, firstVisible + visibleCount);

  el.mainViewport.style.transform = `translateY(${start * ROW_HEIGHT}px)`;

  const bookmarks = new Set(tab.status.bookmarks || []);
  const frag = document.createDocumentFragment();
  let missing = false;

  for (let i = start; i <= end; i++) {
    const rowData = tab.mainCache.getRow(i);
    if (!rowData) missing = true;
    const text = rowData ? rowData.text : '';
    const { html, wholeLineStyle } = rowData
      ? renderLineSegments(text, state.compiledRules, tab.compiledTerms)
      : { html: '<span style="color:var(--text-dim)">…</span>', wholeLineStyle: '' };

    const row = document.createElement('div');
    const classes = ['log-row'];
    if (i === tab.selectedLine) classes.push('selected');
    if (i === tab.activeMatchLine) classes.push('match-row');
    if (bookmarks.has(i)) classes.push('bookmarked');
    if (i === state.flashLine) classes.push('flash');
    row.className = classes.join(' ');
    row.dataset.line = String(i);
    if (wholeLineStyle) row.style.cssText = wholeLineStyle;

    row.innerHTML =
      `<div class="gutter" title="Toggle bookmark"><span class="bookmark-star">★</span><span>${i + 1}</span></div>` +
      `<div class="line-text">${html}</div>`;
    frag.appendChild(row);
  }

  el.mainViewport.innerHTML = '';
  el.mainViewport.appendChild(frag);

  if (missing) {
    tab.mainCache
      .ensureRange(start, end, async (s, c) => {
        const res = await api.getLines(tab.id, s, c);
        return res.lines || [];
      })
      .then((loaded) => {
        if (loaded && tab.id === state.activeFileId) renderMainView();
      });
  }
}

function scrollMainToLine(lineNo, flash = false) {
  const tab = activeTab();
  if (!tab) return;
  const maxLine = Math.max(0, (tab.status.line_count || 1) - 1);
  const target = Math.max(0, Math.min(maxLine, lineNo));
  tab.selectedLine = target;
  const viewH = el.mainScroller.clientHeight || 500;
  const targetTop = Math.max(0, target * ROW_HEIGHT - viewH * 0.35);
  el.mainScroller.scrollTop = targetTop;
  tab.mainScrollTop = targetTop;
  tab.followTail = target >= maxLine - 2;
  if (flash) {
    state.flashLine = target;
    clearTimeout(state.flashTimer);
    state.flashTimer = setTimeout(() => {
      state.flashLine = null;
      renderMainView();
    }, 1150);
  }
  updateChrome();
  renderMainView();
  drawOverview();
}

// ---------- Virtualized Filtered View ----------

let filteredRenderRaf = 0;
function renderFilteredView() {
  if (filteredRenderRaf) return;
  filteredRenderRaf = requestAnimationFrame(() => {
    filteredRenderRaf = 0;
    doRenderFilteredView();
  });
}

function doRenderFilteredView() {
  const tab = activeTab();
  if (!tab || !tab.search || !tab.filteredVisible) return;
  const total = tab.search.match_count || 0;
  el.filteredSpacer.style.height = `${total * ROW_HEIGHT}px`;

  if (total === 0) {
    el.filteredViewport.innerHTML =
      '<div style="padding:14px 16px;color:var(--text-dim);font-family:var(--mono)">No matching lines.</div>';
    return;
  }

  const scrollTop = el.filteredScroller.scrollTop;
  const height = el.filteredScroller.clientHeight || 220;
  const firstVisible = Math.floor(scrollTop / ROW_HEIGHT);
  const visibleCount = Math.ceil(height / ROW_HEIGHT) + 5;
  const start = Math.max(0, firstVisible - 2);
  const end = Math.min(total - 1, firstVisible + visibleCount);

  el.filteredViewport.style.transform = `translateY(${start * ROW_HEIGHT}px)`;

  const frag = document.createDocumentFragment();
  let missing = false;

  for (let i = start; i <= end; i++) {
    const rowData = tab.filteredCache.getRow(i);
    if (!rowData) missing = true;
    const { html, wholeLineStyle } = rowData
      ? renderLineSegments(rowData.text, state.compiledRules, tab.compiledTerms)
      : { html: '<span style="color:var(--text-dim)">…</span>', wholeLineStyle: '' };

    const row = document.createElement('div');
    row.className = `log-row ${i === tab.selectedMatchIndex ? 'selected' : ''}`;
    row.dataset.line = rowData ? String(rowData.no) : '';
    row.dataset.matchIndex = String(i);
    if (wholeLineStyle) row.style.cssText = wholeLineStyle;

    const lineNum = rowData ? rowData.no + 1 : '—';
    row.innerHTML =
      `<div class="match-idx">#${i + 1}</div>` +
      `<div class="gutter" style="width:64px;min-width:64px;justify-content:flex-end"><span>${lineNum}</span></div>` +
      `<div class="line-text">${html}</div>`;
    frag.appendChild(row);
  }

  el.filteredViewport.innerHTML = '';
  el.filteredViewport.appendChild(frag);

  if (missing) {
    const sid = tab.search.id;
    tab.filteredCache
      .ensureRange(start, end, async (s, c) => {
        const res = await api.getSearchLines(tab.id, sid, s, c);
        return res.lines || [];
      })
      .then((loaded) => {
        if (loaded && tab.id === state.activeFileId && tab.search?.id === sid) {
          renderFilteredView();
        }
      });
  }
}

// ---------- Match Overview Canvas ----------

function drawOverview() {
  const canvas = el.overviewCanvas;
  const ctx = canvas.getContext('2d');
  const rect = canvas.getBoundingClientRect();
  const w = Math.max(18, Math.round(rect.width || 22));
  const h = Math.max(60, Math.round(rect.height || 300));
  if (canvas.width !== w || canvas.height !== h) {
    canvas.width = w;
    canvas.height = h;
  }

  ctx.clearRect(0, 0, w, h);
  ctx.fillStyle = '#F4ECDD';
  ctx.fillRect(0, 0, w, h);

  const tab = activeTab();
  if (!tab || !tab.status.line_count) return;
  const totalLines = tab.status.line_count;

  // Histogram density bars
  const hist = tab.search?.histogram || [];
  if (hist.length > 0) {
    const maxVal = Math.max(1, ...hist);
    const barH = h / hist.length;
    for (let i = 0; i < hist.length; i++) {
      if (hist[i] <= 0) continue;
      const intensity = Math.min(1, 0.35 + 0.65 * (hist[i] / maxVal));
      ctx.fillStyle = `rgba(82, 82, 91, ${intensity.toFixed(2)})`;
      ctx.fillRect(3, i * barH, w - 6, Math.max(2, barH));
    }
  }

  // Bookmarks ticks
  const bookmarks = tab.status.bookmarks || [];
  ctx.fillStyle = '#2D6A4F';
  for (const ln of bookmarks) {
    const y = (ln / totalLines) * h;
    ctx.fillRect(1, y - 1, w - 2, 2);
  }

  // Active viewport thumb
  const scrollerH = el.mainScroller.clientHeight || h;
  const totalPx = Math.max(1, totalLines * ROW_HEIGHT);
  const vpTop = (el.mainScroller.scrollTop / totalPx) * h;
  const vpH = Math.max(10, (scrollerH / totalPx) * h);
  ctx.fillStyle = 'rgba(43, 33, 24, 0.14)';
  ctx.fillRect(0, vpTop, w, vpH);
  ctx.strokeStyle = 'rgba(43, 33, 24, 0.38)';
  ctx.lineWidth = 1;
  ctx.strokeRect(0.5, vpTop + 0.5, w - 1, Math.max(8, vpH - 1));
}

function overviewJumpFromEvent(ev) {
  const tab = activeTab();
  if (!tab || !tab.status.line_count) return;
  const rect = el.overviewCanvas.getBoundingClientRect();
  const ratio = Math.max(0, Math.min(1, (ev.clientY - rect.top) / rect.height));
  scrollMainToLine(Math.floor(ratio * tab.status.line_count), false);
}

// ---------- Search Actions ----------

async function runSearch() {
  const tab = activeTab();
  if (!tab) return;
  const query = el.searchInput.value.trim();
  if (!query) {
    await clearSearch();
    return;
  }
  saveHistory(query);
  el.historyDropdown.classList.add('hidden');
  try {
    const search = await api.startSearch(tab.id, {
      query,
      regex: state.searchOpts.regex,
      case_sensitive: state.searchOpts.case_sensitive,
      whole_word: state.searchOpts.whole_word,
      boolean: state.searchOpts.boolean,
      buckets: 120,
    });
    if (tab.search && tab.search.id === search.id && !tab.search.running && search.running) {
      return;
    }
    tab.search = search;
    tab.lastSearchId = search.id;
    tab.lastMatchCount = search.match_count || 0;
    tab.filteredCache.clear();
    tab.filteredVisible = true;
    tab.selectedMatchIndex = -1;
    tab.compiledTerms = compileHighlightTerms(
      search.highlight_terms || [],
      search.case_sensitive,
      search.regex,
      search.whole_word
    );
    updateSearchChrome();
    renderMainView();
    renderFilteredView();
    drawOverview();
  } catch (err) {
    toast(err.message || 'Search failed', 'error');
  }
}

async function clearSearch() {
  const tab = activeTab();
  if (!tab) return;
  if (tab.search?.id) {
    api.cancelSearch(tab.id, tab.search.id).catch(() => {});
  }
  tab.search = null;
  tab.lastSearchId = null;
  tab.compiledTerms = [];
  tab.activeMatchLine = null;
  tab.selectedMatchIndex = -1;
  tab.filteredVisible = false;
  tab.filteredCache.clear();
  el.searchInput.value = '';
  updateSearchChrome();
  renderMainView();
  drawOverview();
}

async function jumpMatch(direction = 'next') {
  const tab = activeTab();
  if (!tab || !tab.search?.id || tab.search.match_count === 0) return;
  const baseLine = tab.selectedLine + (direction === 'next' ? 1 : -1);
  try {
    const res = await api.findNearestMatch(tab.id, tab.search.id, Math.max(0, baseLine), direction);
    if (res.found && res.no !== null && res.no !== undefined) {
      tab.activeMatchLine = res.no;
      tab.selectedMatchIndex = res.match_index;
      scrollMainToLine(res.no, true);
      if (tab.filteredVisible) {
        const viewH = el.filteredScroller.clientHeight || 200;
        el.filteredScroller.scrollTop = Math.max(0, res.match_index * ROW_HEIGHT - viewH * 0.35);
        renderFilteredView();
      }
    } else {
      toast(direction === 'next' ? 'No more matches below' : 'No more matches above');
    }
  } catch (err) {
    toast(err.message || 'Failed to jump to match', 'error');
  }
}

function renderHistoryDropdown() {
  if (state.searchHistory.length === 0) {
    el.historyDropdown.innerHTML = '<div class="history-item" style="color:var(--text-dim)">No recent searches</div>';
    return;
  }
  el.historyDropdown.innerHTML = '';
  for (const q of state.searchHistory) {
    const item = document.createElement('div');
    item.className = 'history-item';
    item.textContent = q;
    item.addEventListener('click', () => {
      el.searchInput.value = q;
      el.historyDropdown.classList.add('hidden');
      runSearch();
    });
    el.historyDropdown.appendChild(item);
  }
}

// ---------- Bookmarks & Tail ----------

async function toggleBookmarkAt(line) {
  const tab = activeTab();
  if (!tab) return;
  try {
    const bookmarks = await api.toggleBookmark(tab.id, line);
    tab.status.bookmarks = bookmarks;
    updateChrome();
    renderMainView();
    drawOverview();
  } catch (err) {
    toast(err.message || 'Failed to toggle bookmark', 'error');
  }
}

function jumpNextBookmark() {
  const tab = activeTab();
  const bms = tab?.status?.bookmarks || [];
  if (!bms.length) {
    toast('No bookmarks set (press m on a line)');
    return;
  }
  const next = bms.find((ln) => ln > tab.selectedLine) ?? bms[0];
  scrollMainToLine(next, true);
}

async function toggleTail() {
  const tab = activeTab();
  if (!tab) return;
  try {
    const enabled = await api.setTail(tab.id, !tab.status.tail_enabled);
    tab.status.tail_enabled = enabled;
    tab.followTail = enabled;
    updateChrome();
    if (enabled) {
      scrollMainToLine(Math.max(0, tab.status.line_count - 1), false);
    }
    toast(enabled ? 'Live tail enabled' : 'Live tail paused');
  } catch (err) {
    toast(err.message || 'Failed to toggle tail', 'error');
  }
}

function toggleWrap() {
  state.wrapLines = !state.wrapLines;
  el.app.classList.toggle('wrap-lines', state.wrapLines);
  if (el.btnWrap) el.btnWrap.classList.toggle('active', state.wrapLines);
}

// ---------- File Browser ----------

async function loadBrowse(path = '') {
  try {
    const res = await api.browseDirectory(path);
    state.browseCurrentPath = res.path;
    state.browseParentPath = res.parent;
    el.browsePathInput.value = res.path;
    el.browseList.innerHTML = '';

    for (const entry of res.entries || []) {
      const row = document.createElement('div');
      row.className = 'browse-entry';
      row.innerHTML =
        `<span>${entry.is_dir ? '📁' : '📄'}</span>` +
        `<span class="entry-name">${escapeHtml(entry.name)}</span>` +
        `<span class="entry-size">${entry.is_dir ? '' : formatBytes(entry.size)}</span>`;
      row.addEventListener('click', () => {
        if (entry.is_dir) {
          loadBrowse(entry.path);
        } else {
          closeModal('modal-browser');
          openLogFile(entry.path);
        }
      });
      el.browseList.appendChild(row);
    }
  } catch (err) {
    toast(err.message || 'Failed to browse directory', 'error');
  }
}

// ---------- Highlighters Editor ----------

async function openHighlightersModal() {
  try {
    state.rules = await api.getHighlighters();
    state.draftRules = structuredClone(state.rules);
    renderDraftRules();
    openModal('modal-highlighters');
  } catch (err) {
    toast(err.message || 'Failed to load highlighters', 'error');
  }
}

function renderDraftRules() {
  el.hlRulesList.innerHTML = '';
  state.draftRules.forEach((rule, idx) => {
    const row = document.createElement('div');
    row.className = 'hl-row';

    const enabled = document.createElement('input');
    enabled.type = 'checkbox';
    enabled.checked = Boolean(rule.enabled);
    enabled.title = 'Enabled';
    enabled.addEventListener('change', () => (rule.enabled = enabled.checked));

    const name = document.createElement('input');
    name.className = 'text-input';
    name.value = rule.name || '';
    name.placeholder = 'Rule name';
    name.addEventListener('input', () => (rule.name = name.value));

    const pattern = document.createElement('input');
    pattern.className = 'text-input';
    pattern.value = rule.pattern || '';
    pattern.placeholder = 'Regex pattern';
    pattern.addEventListener('input', () => (rule.pattern = pattern.value));

    const fg = document.createElement('input');
    fg.type = 'color';
    fg.title = 'Text color';
    fg.value = /^#[0-9a-fA-F]{6}$/.test(rule.color || '') ? rule.color : '#e6edf3';
    fg.addEventListener('input', () => (rule.color = fg.value));

    const bg = document.createElement('input');
    bg.type = 'color';
    bg.title = 'Background color (optional)';
    bg.value = /^#[0-9a-fA-F]{6}$/.test(rule.background || '') ? rule.background : '#161922';
    bg.addEventListener('input', () => (rule.background = bg.value));

    const boldLabel = document.createElement('label');
    boldLabel.className = 'hl-flag-label';
    const bold = document.createElement('input');
    bold.type = 'checkbox';
    bold.checked = Boolean(rule.bold);
    bold.addEventListener('change', () => (rule.bold = bold.checked));
    boldLabel.append(bold, 'B');

    const lineLabel = document.createElement('label');
    lineLabel.className = 'hl-flag-label';
    const wholeLine = document.createElement('input');
    wholeLine.type = 'checkbox';
    wholeLine.checked = Boolean(rule.whole_line);
    wholeLine.addEventListener('change', () => (rule.whole_line = wholeLine.checked));
    lineLabel.append(wholeLine, 'Line');

    const del = document.createElement('button');
    del.className = 'btn-ghost';
    del.textContent = '×';
    del.title = 'Delete rule';
    del.addEventListener('click', () => {
      state.draftRules.splice(idx, 1);
      renderDraftRules();
    });

    row.append(enabled, name, pattern, fg, bg, boldLabel, lineLabel, del);
    el.hlRulesList.appendChild(row);
  });
}

// ---------- CyberTrace Mode Switching, Forensics & Chatbot ----------

function setMode(mode) {
  state.mode = mode;
  [
    [el.modeUpload, el.viewUpload, 'upload'],
    [el.modeExplorer, el.viewExplorer, 'explorer'],
    [el.modeTimeline, el.viewTimeline, 'timeline'],
    [el.modeEvidence, el.viewEvidence, 'evidence'],
    [el.modeReport, el.viewReport, 'report'],
  ].forEach(([btn, panel, id]) => {
    btn.classList.toggle('active', id === mode);
    panel.classList.toggle('hidden', id !== mode);
  });
  if (mode === 'explorer') {
    syncExplorerChrome();
    if (state.logsAnalyzed && state.activeFileId) {
      renderMainView();
      renderFilteredView();
      drawOverview();
    }
  } else if (mode === 'upload') {
    renderUploadSlots();
  } else if (mode === 'report') {
    loadReportView(false);
  } else {
    runForensicsAnalysis(false);
  }
}

function renderAnalyzeGate() {
  if (!el.analyzeGate) return;
  const count = state.tabs.size;
  if (el.analyzeGateSubtitle) {
    el.analyzeGateSubtitle.textContent =
      `${count} log file${count === 1 ? '' : 's'} uploaded — click Analyze to run correlation and show the logs.`;
  }
  if (el.analyzeGateFiles) {
    el.analyzeGateFiles.innerHTML = '';
    for (const tab of state.tabs.values()) {
      const pill = document.createElement('span');
      pill.className = 'analyze-file-pill';
      pill.textContent = tab.status?.name || 'log';
      el.analyzeGateFiles.appendChild(pill);
    }
  }
}

function buildEngineTicks() {
  const g = el.engineTicks;
  if (!g || g.childNodes.length > 0) return;
  const cx = 130;
  const cy = 112;
  const total = 16; // 0 to 8 (x1000 RPM) in half-steps
  for (let i = 0; i <= total; i++) {
    const frac = i / total;
    const deg = -122 + frac * 244;
    const rad = ((deg - 90) * Math.PI) / 180;
    const isMajor = i % 2 === 0;
    const r1 = isMajor ? 68 : 73;
    const r2 = 79;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', (cx + Math.cos(rad) * r1).toFixed(1));
    line.setAttribute('y1', (cy + Math.sin(rad) * r1).toFixed(1));
    line.setAttribute('x2', (cx + Math.cos(rad) * r2).toFixed(1));
    line.setAttribute('y2', (cy + Math.sin(rad) * r2).toFixed(1));
    line.setAttribute('stroke-width', isMajor ? '2.4' : '1.4');
    if (frac >= 0.78) line.setAttribute('stroke', 'rgba(255, 110, 48, 0.85)');
    g.appendChild(line);
  }
}

function setEngineVisual(frac, stageText, dotCount, mode = 'rev') {
  const clamped = Math.max(0, Math.min(1, frac));
  // Arc length for 244-deg radius-100 arc ≈ 425; SVG path actually uses half-circle+ (~395).
  const arcLen = el.engineArc ? el.engineArc.getTotalLength() : 395;
  if (el.engineArc) {
    el.engineArc.style.strokeDasharray = String(arcLen.toFixed(1));
    el.engineArc.style.strokeDashoffset = String((arcLen * (1 - clamped)).toFixed(1));
  }
  const angle = -122 + clamped * 244;
  if (el.engineNeedle) {
    el.engineNeedle.setAttribute('transform', `rotate(${angle.toFixed(1)} 130 112)`);
  }
  if (el.engineRpm) {
    el.engineRpm.textContent = (clamped * 8).toFixed(1);
  }
  if (el.engineHubRing) {
    el.engineHubRing.setAttribute('stroke', mode === 'online' ? '#52B788' : '#E85D04');
    el.engineHubRing.setAttribute('opacity', String((0.35 + clamped * 0.65).toFixed(2)));
  }
  if (el.engineStage) {
    el.engineStage.textContent = stageText;
    el.engineStage.classList.toggle('online', mode === 'online');
  }
  if (el.engineDialWrap) {
    el.engineDialWrap.classList.toggle('cranking', mode === 'crank' || mode === 'peak');
    el.engineDialWrap.classList.toggle('online', mode === 'online');
  }
  el.engDots.forEach((dot, idx) => {
    if (!dot) return;
    dot.classList.toggle('online', mode === 'online' && idx < dotCount);
    dot.classList.toggle('active', mode !== 'online' && idx < dotCount);
  });
}

function playEngineStartAnimation(workPromise) {
  buildEngineTicks();
  if (el.analyzeGateIdle) el.analyzeGateIdle.classList.add('hidden');
  if (el.analyzeEngine) {
    el.analyzeEngine.classList.remove('hidden', 'engine-exit');
  }

  let workDone = false;
  workPromise.finally(() => {
    workDone = true;
  });

  return new Promise((resolve) => {
    const start = performance.now();
    const easeOutCubic = (t) => 1 - Math.pow(1 - t, 3);
    const easeInOut = (t) => (t < 0.5 ? 2 * t * t : 1 - Math.pow(-2 * t + 2, 2) / 2);

    function frame(now) {
      const elapsed = now - start;

      // Phase 1: Ignition crank & wobble (0 -> 450ms)
      if (elapsed < 450) {
        const t = elapsed / 450;
        const wobble = Math.sin(t * Math.PI * 5) * 0.045;
        const frac = Math.max(0.02, t * 0.22 + wobble);
        setEngineVisual(frac, 'Igniting analyzer…', 1, 'crank');
        requestAnimationFrame(frame);
        return;
      }

      // Phase 2: Punchy rev sweep up to redline (450 -> 1250ms)
      if (elapsed < 1250) {
        const t = (elapsed - 450) / 800;
        const frac = 0.22 + easeOutCubic(t) * 0.70;
        setEngineVisual(frac, 'Correlating logs & clocks…', 2, 'rev');
        requestAnimationFrame(frame);
        return;
      }

      // Phase 3: High-RPM scan hold until 1950ms AND backend finishes
      if (elapsed < 1950 || !workDone) {
        const flutter = Math.sin((elapsed - 1250) * 0.024) * 0.032;
        const frac = 0.89 + flutter;
        setEngineVisual(frac, 'Scoring threats & gaps…', 3, 'peak');
        requestAnimationFrame(frame);
        return;
      }

      // Phase 4: Smooth settle to ready + green online flash (450ms)
      const settleStart = Math.max(1950, elapsed);
      function settleFrame(tNow) {
        const st = Math.min(1, (tNow - settleStart) / 450);
        const frac = 0.89 - easeInOut(st) * 0.62;
        setEngineVisual(frac, 'Engine online', 4, 'online');
        if (st < 1) {
          requestAnimationFrame(settleFrame);
        } else {
          if (el.analyzeEngine) el.analyzeEngine.classList.add('engine-exit');
          setTimeout(() => {
            if (el.analyzeEngine) el.analyzeEngine.classList.add('hidden');
            if (el.analyzeGateIdle) el.analyzeGateIdle.classList.remove('hidden');
            resolve();
          }, 220);
        }
      }
      requestAnimationFrame(settleFrame);
    }

    requestAnimationFrame(frame);
  });
}

async function runAnalyzeAndReveal(targetMode = 'explorer') {
  if (state.tabs.size === 0) {
    toast('Upload log files first', 'error');
    setMode('upload');
    return;
  }
  const btn = el.btnGateAnalyze;
  if (btn) {
    btn.disabled = true;
    btn.textContent = 'Analyzing…';
  }
  try {
    state.logsAnalyzed = true;
    const analysisPromise = runForensicsAnalysis(true);
    // Play car-engine tachometer startup only when clicking Analyze inside the Logs tab
    if (targetMode === 'explorer' && state.mode === 'explorer' && el.analyzeEngine) {
      await playEngineStartAnimation(analysisPromise);
    }
    await analysisPromise;
    const firstId = state.activeFileId || state.tabs.keys().next().value;
    if (firstId) activateTab(firstId);
    setMode(targetMode);
    if (targetMode === 'explorer') {
      toast('Logs analyzed and ready', 'success');
    }
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Analyze';
    }
  }
}

function renderUploadSlots() {
  const byType = new Map();
  if (state.analysis?.files) {
    for (const f of state.analysis.files) {
      if (!byType.has(f.log_type)) byType.set(f.log_type, []);
      byType.get(f.log_type).push(f);
    }
  } else if (state.tabs.size > 0) {
    for (const tab of state.tabs.values()) {
      const st = tab.status || {};
      const lt = st.log_type;
      if (!lt) continue;
      if (!byType.has(lt)) byType.set(lt, []);
      byType.get(lt).push({
        file_name: st.name || 'log',
        total_lines: st.line_count || 0,
        primary_format: 'ready',
      });
    }
  }
  el.uploadSlotsGrid.innerHTML = '';
  for (const slot of LOG_SLOT_DEFS) {
    const matched = byType.get(slot.id) || [];
    const card = document.createElement('div');
    card.className = `upload-slot ${matched.length ? 'loaded' : ''}`;
    const fileListHtml = matched.length
      ? matched.map((m) => `<div class="slot-file">✓ ${escapeHtml(m.file_name)} (${formatNumber(m.total_lines)} lines · ${escapeHtml(m.primary_format)})</div>`).join('')
      : '<div class="muted" style="font-style:italic">Drop file or click to upload…</div>';
    card.innerHTML =
      `<div class="slot-head"><span class="slot-title">${escapeHtml(slot.title)}</span>` +
      `<span class="badge ${matched.length ? 'badge-proven' : 'badge-info'}">${matched.length ? 'Loaded' : 'Empty'}</span></div>` +
      `<div class="slot-hint">${escapeHtml(slot.hint)}</div>` +
      fileListHtml;
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.log,.txt,.json,.jsonl,.csv,.tsv';
    input.className = 'hidden';
    input.addEventListener('change', async () => {
      if (input.files?.length) {
        await handleUploadedFiles(Array.from(input.files), slot.id);
        input.value = '';
      }
    });
    card.appendChild(input);
    card.addEventListener('click', () => input.click());
    card.addEventListener('dragover', (ev) => {
      ev.preventDefault();
      card.classList.add('dragover');
    });
    card.addEventListener('dragleave', () => card.classList.remove('dragover'));
    card.addEventListener('drop', async (ev) => {
      ev.preventDefault();
      card.classList.remove('dragover');
      if (ev.dataTransfer?.files?.length) {
        await handleUploadedFiles(Array.from(ev.dataTransfer.files), slot.id);
      }
    });
    el.uploadSlotsGrid.appendChild(card);
  }

  el.uploadPillarsPreview.innerHTML = '';
  for (const p of state.analysis?.pillars || []) {
    const c = document.createElement('div');
    c.className = 'pillar-card';
    c.innerHTML =
      `<span class="badge ${badgeClass(p.status === 'ALERT' ? 'high' : p.status === 'SOLVED' || p.status === 'VERIFIED' ? 'proven' : 'inferred')}">${escapeHtml(p.status)}</span>` +
      `<div style="font-weight:800;margin-top:5px">${escapeHtml(p.title)}</div>` +
      `<div class="pillar-metric">${escapeHtml(p.metric)}</div>` +
      `<div class="muted">${escapeHtml(p.detail)}</div>`;
    el.uploadPillarsPreview.appendChild(c);
  }
}

async function clearAllOpenTabs() {
  try {
    await api.clearAllFiles();
  } catch {
    // Still reset local state cleanly
  }
  state.tabs.clear();
  state.activeFileId = null;
  state.logsAnalyzed = false;
  state.analysis = null;
  state.reportData = null;
  if (state.sseUnsub) {
    state.sseUnsub();
    state.sseUnsub = null;
  }
  el.statRisk.classList.add('hidden');
  el.emptyState.classList.remove('hidden');
  if (el.analyzeGate) el.analyzeGate.classList.add('hidden');
  el.mainViewport.innerHTML = '';
  el.filteredViewport.innerHTML = '';
  if (el.mainPaneMeta) el.mainPaneMeta.textContent = 'No file open';
  if (el.filteredPane) el.filteredPane.classList.add('hidden');
  if (el.splitResizer) el.splitResizer.classList.add('hidden');
  renderTabs();
  updateChrome();
  updateSearchChrome();
  renderUploadSlots();
  drawOverview();
}

async function handleUploadedFiles(files, forcedLogType = '') {
  if (!files.length) return;
  // When dropping a fresh batch (no specific slot), replace prior logs if checked
  if (!forcedLogType && el.chkReplaceUploads?.checked && state.tabs.size > 0) {
    await clearAllOpenTabs();
  }
  let uploadedCount = 0;
  for (const file of files) {
    try {
      toast(`Uploading ${file.name}…`);
      const st = await api.uploadLogFile(file, forcedLogType);
      if (!state.tabs.has(st.id)) {
        state.tabs.set(st.id, createTabState(st));
      } else {
        state.tabs.get(st.id).status = st;
      }
      uploadedCount += 1;
      toast(`Uploaded ${st.name} → ${st.log_type_label || st.log_type}`, 'success');
    } catch (err) {
      toast(`Upload failed for ${file.name}: ${err.message}`, 'error');
    }
  }
  if (uploadedCount > 0) {
    // Keep logs hidden until the user goes to Logs and clicks Analyze
    state.logsAnalyzed = false;
    state.activeFileId = null;
    state.analysis = null;
    state.reportData = null;
    el.statRisk.classList.add('hidden');
    el.mainViewport.innerHTML = '';
    el.filteredViewport.innerHTML = '';
    if (el.mainPaneMeta) el.mainPaneMeta.textContent = 'Pending analysis';
    if (el.filteredPane) el.filteredPane.classList.add('hidden');
    if (el.splitResizer) el.splitResizer.classList.add('hidden');
    renderTabs();
    updateChrome();
    renderUploadSlots();
    toast(`${state.tabs.size} log(s) uploaded — open Logs and click Analyze to view`, 'success');
  }
}

async function loadReportView() {
  if (state.tabs.size === 0) {
    el.reportBody.innerHTML = '<div class="empty-card" style="margin:32px auto"><h3>No logs uploaded yet</h3><p>Open the <strong>Upload (6)</strong> tab to drop your 6 attacked-laptop logs or load the 6-log demo incident.</p></div>';
    return;
  }
  if (!state.logsAnalyzed) {
    el.reportBody.innerHTML = '<div class="section-card" style="max-width:560px;margin:32px auto;text-align:center"><h3>Logs ready for analysis</h3><p class="muted" style="margin:8px 0 16px">Go to the <strong>Logs</strong> tab and click <strong>Analyze</strong> to run correlation and generate the report.</p><button class="btn btn-dark" type="button" id="btn-report-goto-logs">Go to Logs</button></div>';
    document.getElementById('btn-report-goto-logs')?.addEventListener('click', () => setMode('explorer'));
    return;
  }
  el.reportEngineMeta.textContent = 'Generating report from verified evidence…';
  try {
    const data = await api.getReportData(false);
    state.reportData = data;
    el.reportEngineMeta.textContent = 'Python-verified evidence with SHA-256 citations';
    renderReportView(data);
  } catch (err) {
    toast(err.message || 'Failed to build report', 'error');
  }
}

function renderReportView(data) {
  const wrap = el.reportBody;
  wrap.innerHTML = '';
  const s = data.summary;
  const c = data.counts;

  const hero = document.createElement('div');
  hero.className = 'report-hero';
  hero.innerHTML =
    `<h2>CyberTrace — Forensic Investigation Report</h2>` +
    `<div class="report-verdict-pill">${escapeHtml(data.verdict)}</div>` +
    `<div style="font-size:12px;margin-top:8px;opacity:0.95">` +
    `${s.files_analyzed} files (${s.log_types_covered || 0}/6 log types) · ${formatNumber(s.total_events)} events · ` +
    `${formatNumber(s.noise_filtered)} noise removed (${s.noise_pct || 0}%) · ` +
    `Sus Events: <strong>${c.total}</strong> (Critical ${c.critical}, High ${c.high}, Medium ${c.medium}) · Gaps: ${s.missing_record_alerts}` +
    `</div>`;
  wrap.appendChild(hero);

  // Executive Explanation
  const narr = document.createElement('div');
  narr.className = 'section-card';
  const engBadge = data.llm_used
    ? `<span class="badge badge-proven">LLM · ${escapeHtml(data.narrative_model)}</span>`
    : `<span class="badge badge-inferred">Built-in Engine</span>`;
  narr.innerHTML = `<h3>Executive Explanation ${engBadge}</h3><div>${renderChatMarkdown(data.narrative)}</div>`;
  wrap.appendChild(narr);

  // 5-Pillar Scorecard
  const pillarsTitle = document.createElement('div');
  pillarsTitle.className = 'pillar-grid';
  for (const p of data.pillars || []) {
    const card = document.createElement('div');
    card.className = 'pillar-card';
    card.innerHTML =
      `<span class="badge ${badgeClass(p.status === 'ALERT' ? 'high' : p.status === 'SOLVED' || p.status === 'VERIFIED' ? 'proven' : 'inferred')}">${escapeHtml(p.status)}</span>` +
      `<div style="font-weight:800;margin-top:5px">${escapeHtml(p.title)}</div>` +
      `<div class="pillar-metric">${escapeHtml(p.metric)}</div>` +
      `<div class="muted">${escapeHtml(p.detail)}</div>`;
    pillarsTitle.appendChild(card);
  }
  wrap.appendChild(pillarsTitle);

  // Suspicious Reports (WHY each is flagged)
  const susWrap = document.createElement('div');
  susWrap.className = 'section-card';
  susWrap.innerHTML = `<h3>Suspicious Reports &amp; Explanations (${c.total} flagged)</h3>`;
  if (!data.sus_reports?.length) {
    susWrap.innerHTML += '<p class="muted">No events scored ≥ 30 (suspicious threshold).</p>';
  } else {
    for (const sr of data.sus_reports.slice(0, 40)) {
      const card = document.createElement('div');
      card.className = `sus-card sev-${sr.severity.toLowerCase()}`;
      const whyLis = sr.why.map((r) => `<li>${escapeHtml(r)}</li>`).join('');
      card.innerHTML =
        `<div style="display:flex;flex-wrap:wrap;gap:7px;align-items:center;margin-bottom:4px">` +
        `<strong>Sus Report #${sr.number}</strong>` +
        `<span class="badge ${badgeClass(sr.severity)}">${escapeHtml(sr.severity)} · ${sr.score}/100</span>` +
        `<span class="badge badge-info">${escapeHtml(sr.stage)}</span>` +
        `<span class="muted">SHA-256: <code>${escapeHtml(sr.evidence_hash)}</code></span>` +
        `</div>` +
        `<div class="muted">UTC: ${escapeHtml(sr.time_utc)}${sr.clock_adjusted ? ` (skew-adjusted from ${escapeHtml(sr.time_raw)})` : ''}</div>` +
        `<div style="margin-top:5px"><strong>Why it is suspicious:</strong><ul style="margin:4px 0 6px 18px">${whyLis}</ul></div>` +
        `<div><strong>What to do next:</strong> ${escapeHtml(sr.next_step)}</div>` +
        `<pre>${escapeHtml(sr.raw_line)}</pre>`;
      const citRow = document.createElement('div');
      citRow.className = 'citation-row';
      citRow.appendChild(makeCitePill(sr));
      card.appendChild(citRow);
      susWrap.appendChild(card);
    }
  }
  wrap.appendChild(susWrap);

  // Missing Records & Gaps
  const gapWrap = document.createElement('div');
  gapWrap.className = 'section-card';
  gapWrap.innerHTML = `<h3>Missing Records, Gaps &amp; Tampering (${data.gaps.length})</h3>`;
  if (!data.gaps?.length) {
    gapWrap.innerHTML += '<p class="muted">No suspicious gaps, sequence jumps, or log-clear events detected.</p>';
  } else {
    for (const g of data.gaps) {
      const item = document.createElement('div');
      item.className = 'gap-item';
      item.innerHTML =
        `<div class="claim-head"><span class="badge ${badgeClass(g.severity)}">${escapeHtml(g.severity)}</span>` +
        `<span>${escapeHtml(g.kind)}</span></div>` +
        `<div>${escapeHtml(g.summary)}</div>` +
        `<div class="muted" style="margin-top:3px"><em>Why suspicious:</em> ${escapeHtml(g.why_suspicious)}</div>`;
      if (g.citations?.length) {
        const citRow = document.createElement('div');
        citRow.className = 'citation-row';
        g.citations.forEach((cit) => citRow.appendChild(makeCitePill(cit)));
        item.appendChild(citRow);
      }
      gapWrap.appendChild(item);
    }
  }
  wrap.appendChild(gapWrap);
}

function syncExplorerChrome() {
  const hasTabs = state.tabs.size > 0;
  const showLogs = hasTabs && state.logsAnalyzed;
  const showGate = hasTabs && !state.logsAnalyzed;
  if (el.tabBar) el.tabBar.classList.toggle('hidden', !showLogs);
  if (el.searchBar) el.searchBar.classList.toggle('hidden', !showLogs);
  if (el.mainPaneHeader) el.mainPaneHeader.classList.toggle('hidden', !showLogs);
  if (el.emptyState) el.emptyState.classList.toggle('hidden', hasTabs);
  if (el.analyzeGate) {
    el.analyzeGate.classList.toggle('hidden', !showGate);
    if (showGate) renderAnalyzeGate();
  }
}

function toggleChat(forceOpen) {
  state.chatOpen = typeof forceOpen === 'boolean' ? forceOpen : !state.chatOpen;
  el.chatDrawer.classList.toggle('hidden', !state.chatOpen);
  if (el.btnChatToggle) el.btnChatToggle.classList.toggle('active', state.chatOpen);
  if (el.chatFab) el.chatFab.classList.toggle('closed', !state.chatOpen);
  if (state.chatOpen && el.chatInput) el.chatInput.focus();
  renderMainView();
  drawOverview();
}

function jumpToCitation(fileId, lineNo) {
  const tab = state.tabs.get(fileId);
  if (!tab) {
    toast('Cited file is not open', 'error');
    return;
  }
  setMode('explorer');
  activateTab(fileId);
  setTimeout(() => scrollMainToLine(lineNo, true), 30);
}

function badgeClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'proven') return 'badge-proven';
  if (s === 'probable') return 'badge-probable';
  if (s === 'inferred') return 'badge-inferred';
  if (s === 'critical' || s === 'high' || s === 'unsupported') return 'badge-critical';
  if (s === 'medium') return 'badge-medium';
  return 'badge-info';
}

function makeCitePill(cit) {
  const btn = document.createElement('button');
  btn.className = 'cite-pill';
  btn.type = 'button';
  btn.title = `${cit.snippet || ''}\nSHA-256: ${cit.evidence_hash || ''}`;
  btn.textContent = `${cit.file_name}:${cit.display_line || cit.line_no + 1}`;
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    jumpToCitation(cit.file_id, cit.line_no);
  });
  return btn;
}

async function runForensicsAnalysis(force = false, manualOffsets = null) {
  if (state.tabs.size === 0) {
    el.timelineSummaryText.textContent = 'Open log files or load Demo Incident first';
    el.timelineList.innerHTML = '<div class="empty-card" style="margin:32px auto"><h3>No logs loaded</h3><p>Click <strong>Demo Incident</strong> or open any log files to run cross-log forensic correlation.</p></div>';
    el.evidenceBody.innerHTML = el.timelineList.innerHTML;
    return;
  }
  if (!state.logsAnalyzed) {
    el.timelineSummaryText.textContent = 'Click Analyze in the Logs tab first';
    const pendingHtml = '<div class="section-card" style="max-width:560px;margin:32px auto;text-align:center"><h3>Logs ready for analysis</h3><p class="muted" style="margin:8px 0 16px">Go to the <strong>Logs</strong> tab and click <strong>Analyze</strong> to run correlation and view these results.</p><button class="btn btn-dark" type="button" data-goto-logs="1">Go to Logs</button></div>';
    el.timelineList.innerHTML = pendingHtml;
    el.evidenceBody.innerHTML = pendingHtml;
    [el.timelineList, el.evidenceBody].forEach((container) => {
      container.querySelector('[data-goto-logs]')?.addEventListener('click', () => setMode('explorer'));
    });
    return;
  }
  try {
    el.timelineSummaryText.textContent = 'Correlating logs, normalizing clocks, detecting gaps…';
    const data = await api.analyzeForensics(force, manualOffsets);
    state.analysis = data;
    const s = data.summary;
    el.statRisk.classList.remove('hidden');
    el.statRisk.textContent = `⚠ ${s.suspicious_events} suspicious · ${s.missing_record_alerts} gaps`;
    renderTimelineView();
    renderEvidenceView();
    if (state.mode === 'upload') renderUploadSlots();
  } catch (err) {
    toast(err.message || 'Forensics analysis failed', 'error');
  }
}

function renderTimelineView() {
  const data = state.analysis;
  if (!data) return;
  const s = data.summary;
  const minRisk = Number(el.timelineRiskFilter.value || 0);
  const query = el.timelineSearchFilter.value.trim().toLowerCase();

  const filtered = (data.timeline || []).filter((e) => {
    if (minRisk >= 1 && e.noise) return false;
    if (e.risk_score < minRisk) return false;
    if (query) {
      const hay = `${e.file_name} ${e.user} ${e.ip} ${e.dst_ip} ${e.stage} ${e.object_path} ${e.raw_line}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  el.timelineSummaryText.textContent =
    `${s.files_analyzed} logs · ${formatNumber(s.total_events)} events · ${formatNumber(s.noise_filtered)} noise filtered · showing ${formatNumber(filtered.length)}`;

  el.timelineList.innerHTML = '';
  if (filtered.length === 0) {
    el.timelineList.innerHTML = '<div class="section-card"><p class="muted">No events match the current filter. Lower the Noise Filter dropdown to inspect more lines.</p></div>';
    return;
  }

  const frag = document.createDocumentFragment();
  for (const ev of filtered.slice(0, 400)) {
    const row = document.createElement('div');
    const riskCls = ev.risk_score >= 60 ? 'risk-high' : ev.risk_score >= 30 ? 'risk-med' : '';
    row.className = `tl-row ${riskCls}`;
    const skewNote = Math.abs(ev.clock_offset_sec || 0) >= 60
      ? `<span class="tl-skew-note">raw: ${escapeHtml(ev.time_raw)} (adjusted)</span>`
      : '';
    const reasonsHtml = (ev.risk_reasons || [])
      .slice(0, 3)
      .map((r) => `<span class="reason-pill">${escapeHtml(r)}</span>`)
      .join('');
    row.innerHTML =
      `<div class="tl-time">${escapeHtml(ev.time_utc || ev.time_raw)}${skewNote}</div>` +
      `<div><span class="badge ${badgeClass(ev.risk_score >= 60 ? 'high' : ev.risk_score >= 30 ? 'inferred' : 'info')}">${escapeHtml(ev.stage)}</span></div>` +
      `<div class="tl-file">${escapeHtml(ev.file_name)}:${ev.line_no + 1}</div>` +
      `<div style="font-family:var(--mono);font-weight:700;color:${ev.risk_score >= 60 ? 'var(--danger)' : 'var(--accent)'}">Score ${ev.risk_score}</div>` +
      `<div><div class="tl-snippet">${escapeHtml(ev.raw_line.slice(0, 260))}</div><div class="tl-reasons">${reasonsHtml}</div></div>`;
    row.addEventListener('click', () => jumpToCitation(ev.file_id, ev.line_no));
    frag.appendChild(row);
  }
  el.timelineList.appendChild(frag);
}

function renderEvidenceView() {
  const data = state.analysis;
  if (!data) return;
  const s = data.summary;
  const wrap = el.evidenceBody;
  wrap.innerHTML = '';

  // KPI strip
  const kpis = document.createElement('div');
  kpis.className = 'kpi-row';
  [
    [s.files_analyzed, 'Scattered Logs Linked'],
    [formatNumber(s.noise_filtered), 'Noise Lines Filtered'],
    [s.suspicious_events, 'Suspicious Events'],
    [s.missing_record_alerts, 'Missing Record Alerts'],
    [s.claims_count, 'Evidence-Backed Claims'],
    [s.clock_skew_detected ? 'Detected' : 'Aligned', 'Clock Skew Status'],
  ].forEach(([val, lbl]) => {
    const c = document.createElement('div');
    c.className = 'kpi-card';
    c.innerHTML = `<div class="kpi-val">${escapeHtml(String(val))}</div><div class="kpi-label">${escapeHtml(lbl)}</div>`;
    kpis.appendChild(c);
  });
  wrap.appendChild(kpis);

  // Claim Ledger
  const claimsCard = document.createElement('div');
  claimsCard.className = 'section-card';
  claimsCard.innerHTML = '<h3>Claim Ledger (Zero Unproven Claims)</h3>';
  if (!data.claims?.length) {
    claimsCard.innerHTML += '<p class="muted">No high-confidence attack claims detected across the open logs.</p>';
  } else {
    for (const cl of data.claims) {
      const item = document.createElement('div');
      item.className = 'claim-item';
      item.innerHTML =
        `<div class="claim-head"><span class="badge ${badgeClass(cl.status)}">${escapeHtml(cl.status)}</span>` +
        `<span>[${escapeHtml(cl.id)}] ${escapeHtml(cl.title)}</span>` +
        `<span class="muted">(${cl.evidence_count} citation${cl.evidence_count === 1 ? '' : 's'} · ${cl.source_count} source${cl.source_count === 1 ? '' : 's'})</span></div>` +
        `<div>${escapeHtml(cl.conclusion)}</div>`;
      if (cl.citations?.length) {
        const citRow = document.createElement('div');
        citRow.className = 'citation-row';
        cl.citations.forEach((cit) => citRow.appendChild(makeCitePill(cit)));
        item.appendChild(citRow);
      }
      claimsCard.appendChild(item);
    }
  }
  wrap.appendChild(claimsCard);

  // Missing Records & Gaps
  const gapCard = document.createElement('div');
  gapCard.className = 'section-card';
  gapCard.innerHTML = '<h3>Missing Records, Gaps &amp; Tampering Alerts</h3>';
  if (!data.gaps?.length) {
    gapCard.innerHTML += '<p class="muted">No silent time gaps, sequence jumps, or tampering events detected.</p>';
  } else {
    for (const g of data.gaps) {
      const item = document.createElement('div');
      item.className = 'gap-item';
      item.innerHTML =
        `<div class="claim-head"><span class="badge ${badgeClass(g.severity)}">${escapeHtml(g.severity)}</span>` +
        `<span>${escapeHtml(g.kind)}</span><span class="muted">${escapeHtml(g.duration_human)}</span></div>` +
        `<div>${escapeHtml(g.summary)}</div>`;
      if (g.citations?.length) {
        const citRow = document.createElement('div');
        citRow.className = 'citation-row';
        g.citations.forEach((cit) => citRow.appendChild(makeCitePill(cit)));
        item.appendChild(citRow);
      }
      gapCard.appendChild(item);
    }
  }
  wrap.appendChild(gapCard);

  // Clock Skew Normalization
  const skewCard = document.createElement('div');
  skewCard.className = 'section-card';
  skewCard.innerHTML = '<h3>Clock-Skew &amp; Timestamp Normalization</h3>';
  const tbl = document.createElement('table');
  tbl.className = 'forensic-table';
  tbl.innerHTML = '<thead><tr><th>File</th><th>Detected Offset</th><th>Confidence</th><th>Sample Raw</th><th>Reason</th><th>Manual Override (sec)</th></tr></thead>';
  const tbody = document.createElement('tbody');
  for (const c of data.clock_skew || []) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td><strong>${escapeHtml(c.file_name)}</strong>${c.anchor ? ' <span class="badge badge-proven">ANCHOR</span>' : ''}</td>` +
      `<td style="color:${Math.abs(c.offset_sec) >= 60 ? 'var(--accent)' : 'inherit'};font-weight:700">${escapeHtml(c.offset_human)}</td>` +
      `<td><span class="badge ${badgeClass(c.confidence === 'HIGH' ? 'proven' : c.confidence === 'ESTIMATED' ? 'inferred' : 'info')}">${escapeHtml(c.confidence)}</span></td>` +
      `<td>${escapeHtml(c.sample_raw || '—')}</td>` +
      `<td style="font-family:var(--sans)">${escapeHtml(c.reason)}</td>`;
    const tdOv = document.createElement('td');
    const inp = document.createElement('input');
    inp.type = 'number';
    inp.className = 'text-input';
    inp.style.width = '88px';
    inp.style.height = '24px';
    inp.value = String(Math.round(c.offset_sec || 0));
    inp.title = 'Press Enter to apply manual clock offset (seconds)';
    inp.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') {
        runForensicsAnalysis(true, { [c.file_id]: Number(inp.value) || 0 });
      }
    });
    tdOv.appendChild(inp);
    tr.appendChild(tdOv);
    tbody.appendChild(tr);
  }
  tbl.appendChild(tbody);
  skewCard.appendChild(tbl);
  wrap.appendChild(skewCard);

  // Correlated Entities
  if (data.entities?.length) {
    const entCard = document.createElement('div');
    entCard.className = 'section-card';
    entCard.innerHTML = '<h3>Correlated Entities (Click to Search in Logs)</h3>';
    const grid = document.createElement('div');
    grid.className = 'entity-grid';
    for (const e of data.entities.slice(0, 16)) {
      const card = document.createElement('div');
      card.className = 'entity-card';
      card.innerHTML =
        `<div style="display:flex;justify-content:space-between;margin-bottom:3px">` +
        `<span class="badge ${badgeClass(e.max_risk >= 60 ? 'high' : e.max_risk >= 30 ? 'inferred' : 'info')}">${escapeHtml(e.kind)}</span>` +
        `<span class="muted">risk ${e.max_risk} · ${e.files.length} log(s)</span></div>` +
        `<div class="entity-val">${escapeHtml(e.value)}</div>`;
      card.addEventListener('click', () => {
        setMode('explorer');
        el.searchInput.value = e.value;
        runSearch();
      });
      grid.appendChild(card);
    }
    entCard.appendChild(grid);
    wrap.appendChild(entCard);
  }
}

async function handleLoadDemoIncident() {
  try {
    if (state.tabs.size > 0) {
      await clearAllOpenTabs();
    }
    toast('Loading 6-log sample incident…');
    const res = await api.loadDemoIncident();
    for (const f of res.files || []) {
      if (!state.tabs.has(f.id)) {
        state.tabs.set(f.id, createTabState(f));
      } else {
        state.tabs.get(f.id).status = f;
      }
    }
    if (res.files?.length) {
      activateTab(res.files[0].id);
    }
    await runForensicsAnalysis(true);
    toast('Demo incident loaded — try Timeline, Evidence & Gaps, or ask the Assistant!', 'success');
    if (state.chatOpen) {
      appendAssistantMessage({
        answer:
          `I loaded **4 scattered forensic logs** (\`auth.log\`, \`process.log\`, \`files.jsonl\`, \`network.log\`) and correlated **${formatNumber(res.summary.total_events)} events** (${formatNumber(res.summary.noise_filtered)} noise filtered).\n` +
          `- **Suspicious events:** ${res.summary.suspicious_events}\n` +
          `- **Missing record alerts:** ${res.summary.missing_record_alerts}\n` +
          `- **Clock skew detected:** ${res.summary.clock_skew_detected ? 'Yes (normalized to UTC)' : 'No'}\n\nClick **What happened?** above or ask any question!`,
        confidence: 'PROVEN',
        citations: [],
        suggested_search: '',
      });
    }
  } catch (err) {
    toast(err.message || 'Failed to load demo incident', 'error');
  }
}

function renderChatMarkdown(md) {
  let html = escapeHtml(String(md || ''));
  html = html.replace(/`([^`]+)`/g, '<code>$1</code>');
  html = html.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/\*([^*]+)\*/g, '<em>$1</em>');
  const lines = html.split('\n');
  let out = '';
  let inList = false;
  for (const line of lines) {
    if (line.startsWith('### ')) {
      if (inList) { out += '</ul>'; inList = false; }
      out += `<p><strong>${line.slice(4)}</strong></p>`;
    } else if (line.startsWith('- ')) {
      if (!inList) { out += '<ul>'; inList = true; }
      out += `<li>${line.slice(2)}</li>`;
    } else if (line.trim() === '') {
      if (inList) { out += '</ul>'; inList = false; }
    } else {
      if (inList) { out += '</ul>'; inList = false; }
      out += `<p>${line}</p>`;
    }
  }
  if (inList) out += '</ul>';
  return out;
}

function appendUserMessage(text) {
  const wrap = document.createElement('div');
  wrap.className = 'chat-msg user';
  const bubble = document.createElement('div');
  bubble.className = 'chat-bubble';
  bubble.textContent = text;
  wrap.appendChild(bubble);
  el.chatMessages.appendChild(wrap);
  el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
}

function appendAssistantMessage(reply) {
  const wrap = document.createElement('div');
  wrap.className = 'chat-msg assistant';
  const avatar = document.createElement('span');
  avatar.className = 'chat-msg-avatar';
  avatar.setAttribute('aria-hidden', 'true');
  avatar.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="6" width="16" height="12" rx="3"/><circle cx="9.5" cy="12" r="1.1" fill="currentColor"/><circle cx="14.5" cy="12" r="1.1" fill="currentColor"/></svg>';
  wrap.appendChild(avatar);
  const bubble = document.createElement('div');
  bubble.className = 'chat-bubble';

  if (reply.confidence) {
    const badge = document.createElement('span');
    badge.className = `chat-badge badge ${badgeClass(reply.confidence)}`;
    badge.textContent = reply.confidence;
    bubble.appendChild(badge);
  }
  if (reply.llm_used && reply.model) {
    const modelBadge = document.createElement('span');
    modelBadge.className = 'chat-badge badge badge-proven';
    modelBadge.style.marginLeft = '5px';
    modelBadge.textContent = `LLM · ${reply.model}`;
    bubble.appendChild(modelBadge);
  }

  const body = document.createElement('div');
  body.innerHTML = renderChatMarkdown(reply.answer);
  bubble.appendChild(body);

  if (reply.citations?.length) {
    const citRow = document.createElement('div');
    citRow.className = 'citation-row';
    reply.citations.forEach((c) => citRow.appendChild(makeCitePill(c)));
    bubble.appendChild(citRow);
  }

  if (reply.suggested_search) {
    const btn = document.createElement('button');
    btn.className = 'chat-search-link';
    btn.type = 'button';
    btn.textContent = `🔎 Search in logs: ${reply.suggested_search}`;
    btn.addEventListener('click', () => {
      setMode('explorer');
      el.searchInput.value = reply.suggested_search;
      runSearch();
    });
    bubble.appendChild(btn);
  }

  wrap.appendChild(bubble);
  el.chatMessages.appendChild(wrap);
  el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
}

async function refreshLlmStatus() {
  try {
    const st = await api.getLlmStatus();
    state.llmStatus = st;
    if (st.connected) {
      el.btnLlmStatus.classList.add('connected');
      el.llmStatusText.textContent = `${st.active_provider === 'ollama' ? 'Ollama' : 'Local LLM'}: ${st.active_model}`;
    } else {
      el.btnLlmStatus.classList.remove('connected');
      el.llmStatusText.textContent = 'Built-in · Connect Local LLM';
    }
    if (el.llmDetectedBox) {
      const o = (st.ollama_models || []).join(', ') || 'none';
      const l = (st.openai_models || []).join(', ') || 'none';
      el.llmDetectedBox.innerHTML = st.connected
        ? `<strong style="color:var(--success)">Connected!</strong> Active: <code>${escapeHtml(st.active_provider)} / ${escapeHtml(st.active_model)}</code><br/>Ollama models: <code>${escapeHtml(o)}</code>`
        : `<strong>No local LLM server running yet.</strong> Using built-in evidence engine.<br/>Ollama models: <code>${escapeHtml(o)}</code> · LM Studio: <code>${escapeHtml(l)}</code>`;
    }
  } catch {
    el.llmStatusText.textContent = 'Offline Engine';
  }
}

async function openLlmModal() {
  openModal('modal-llm');
  await refreshLlmStatus();
  const cfg = state.llmStatus?.config;
  if (cfg) {
    el.llmProvider.value = cfg.provider || 'auto';
    el.llmModel.value = cfg.model || '';
    el.llmOllamaUrl.value = cfg.ollama_url || 'http://127.0.0.1:11434';
    el.llmOpenaiUrl.value = cfg.openai_url || 'http://127.0.0.1:1234/v1';
  }
}

async function sendChatQuestion(question) {
  const q = String(question || '').trim();
  if (!q) return;
  appendUserMessage(q);
  el.chatInput.value = '';
  const pending = document.createElement('div');
  pending.className = 'chat-msg assistant';
  pending.innerHTML = '<div class="chat-bubble"><span class="spinner" style="display:inline-block;margin-right:6px"></span>Analyzing evidence…</div>';
  el.chatMessages.appendChild(pending);
  el.chatMessages.scrollTop = el.chatMessages.scrollHeight;
  try {
    const reply = await api.askChatbot(q, state.chatHistory.slice(-6), state.activeFileId);
    pending.remove();
    appendAssistantMessage(reply);
    state.chatHistory.push({ role: 'user', content: q });
    state.chatHistory.push({ role: 'assistant', content: String(reply.answer || '').slice(0, 800) });
    if (state.chatHistory.length > 16) state.chatHistory = state.chatHistory.slice(-16);
  } catch (err) {
    pending.remove();
    appendAssistantMessage({
      answer: `Error querying CyberTrace assistant: ${err.message}`,
      confidence: 'UNSUPPORTED',
      citations: [],
    });
  }
}

// ---------- Event Wiring ----------

function wireEvents() {
  // Mode switcher
  el.modeUpload.addEventListener('click', () => setMode('upload'));
  el.modeExplorer.addEventListener('click', () => setMode('explorer'));
  el.modeTimeline.addEventListener('click', () => setMode('timeline'));
  el.modeEvidence.addEventListener('click', () => setMode('evidence'));
  el.modeReport.addEventListener('click', () => setMode('report'));
  el.statRisk.addEventListener('click', () => setMode('evidence'));

  // 6-log Upload Center
  el.multiDropzone.addEventListener('click', () => el.inputMultiUpload.click());
  el.inputMultiUpload.addEventListener('change', async () => {
    if (el.inputMultiUpload.files?.length) {
      await handleUploadedFiles(Array.from(el.inputMultiUpload.files), '');
      el.inputMultiUpload.value = '';
    }
  });
  el.multiDropzone.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    el.multiDropzone.classList.add('dragover');
  });
  el.multiDropzone.addEventListener('dragleave', () => el.multiDropzone.classList.remove('dragover'));
  el.multiDropzone.addEventListener('drop', async (ev) => {
    ev.preventDefault();
    el.multiDropzone.classList.remove('dragover');
    if (ev.dataTransfer?.files?.length) {
      await handleUploadedFiles(Array.from(ev.dataTransfer.files), '');
    }
  });
  if (el.btnUploadClear) {
    el.btnUploadClear.addEventListener('click', async () => {
      await clearAllOpenTabs();
      toast('Cleared all open logs', 'success');
    });
  }
  el.btnUploadDemo.addEventListener('click', async () => {
    await handleLoadDemoIncident();
    renderUploadSlots();
  });
  el.btnUploadAnalyze.addEventListener('click', () => runAnalyzeAndReveal('report'));
  if (el.btnGateAnalyze) {
    el.btnGateAnalyze.addEventListener('click', () => runAnalyzeAndReveal('explorer'));
  }
  if (el.btnGateBackUpload) {
    el.btnGateBackUpload.addEventListener('click', () => setMode('upload'));
  }

  // Report viewer buttons (instant verified downloads)
  el.btnReportDlHtml.addEventListener('click', () => window.open(api.getForensicsReportUrl('html', false), '_blank'));
  el.btnReportDlMd.addEventListener('click', () => window.open(api.getForensicsReportUrl('md', false), '_blank'));

  // Demo incident & report
  el.btnIncident.addEventListener('click', handleLoadDemoIncident);
  el.btnEmptyIncident.addEventListener('click', handleLoadDemoIncident);
  el.btnExportReport.addEventListener('click', () => setMode('report'));
  el.btnEvidenceReport.addEventListener('click', () => window.open(api.getForensicsReportUrl('html', false), '_blank'));
  el.btnRefreshAnalysis.addEventListener('click', () => runForensicsAnalysis(true));
  el.btnEvidenceRefresh.addEventListener('click', () => runForensicsAnalysis(true));
  el.timelineRiskFilter.addEventListener('change', renderTimelineView);
  el.timelineSearchFilter.addEventListener('input', renderTimelineView);

  // Chatbot
  el.btnChatToggle.addEventListener('click', () => toggleChat());
  el.btnChatClose.addEventListener('click', () => toggleChat(false));
  if (el.chatFab) el.chatFab.addEventListener('click', () => toggleChat());
  if (el.btnEmptyUpload) el.btnEmptyUpload.addEventListener('click', () => setMode('upload'));
  if (el.heroOpenForm) {
    el.heroOpenForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const raw = (el.heroPathInput?.value || '').trim();
      if (!raw) {
        await handleLoadDemoIncident();
        return;
      }
      await openLogFile(raw);
    });
  }
  el.btnLlmStatus.addEventListener('click', openLlmModal);
  el.btnLlmSettings.addEventListener('click', openLlmModal);
  el.btnLlmRefresh.addEventListener('click', async () => {
    await refreshLlmStatus();
    toast(state.llmStatus?.connected ? 'Local LLM connected!' : 'No local LLM detected yet');
  });
  el.btnLlmSave.addEventListener('click', async () => {
    try {
      await api.saveLlmConfig({
        provider: el.llmProvider.value,
        model: el.llmModel.value.trim(),
        ollama_url: el.llmOllamaUrl.value.trim(),
        openai_url: el.llmOpenaiUrl.value.trim(),
      });
      await refreshLlmStatus();
      closeModal('modal-llm');
      toast('Local LLM settings saved', 'success');
    } catch (err) {
      toast(err.message || 'Failed to save LLM settings', 'error');
    }
  });
  el.chatChips.addEventListener('click', (ev) => {
    const chip = ev.target.closest('.chip');
    if (chip?.dataset.q) sendChatQuestion(chip.dataset.q);
  });
  el.chatForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    sendChatQuestion(el.chatInput.value);
  });

  el.btnOpen.addEventListener('click', () => {
    openModal('modal-browser');
    loadBrowse(state.browseCurrentPath);
  });
  el.btnEmptyOpen.addEventListener('click', () => el.btnOpen.click());
  el.btnTabAdd.addEventListener('click', () => el.btnOpen.click());
  if (el.btnTail) el.btnTail.addEventListener('click', toggleTail);
  if (el.btnWrap) el.btnWrap.addEventListener('click', toggleWrap);
  el.btnGoto.addEventListener('click', () => {
    const tab = activeTab();
    if (!tab) return;
    el.gotoLabel.textContent = `Enter line number (1 – ${formatNumber(tab.status.line_count)})`;
    el.gotoInput.value = String(tab.selectedLine + 1);
    openModal('modal-goto');
    el.gotoInput.focus();
    el.gotoInput.select();
  });
  el.btnHighlighters.addEventListener('click', openHighlightersModal);
  el.btnExport.addEventListener('click', () => {
    const tab = activeTab();
    if (!tab) return;
    const url = api.getExportUrl(tab.id, tab.search?.id || '');
    window.open(url, '_blank');
  });
  el.btnHelp.addEventListener('click', () => openModal('modal-help'));

  // Search
  el.btnFind.addEventListener('click', runSearch);
  el.btnClearSearch.addEventListener('click', clearSearch);
  el.btnPrev.addEventListener('click', () => jumpMatch('prev'));
  el.btnNext.addEventListener('click', () => jumpMatch('next'));
  el.searchInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') {
      ev.preventDefault();
      runSearch();
    } else if (ev.key === 'Escape') {
      el.historyDropdown.classList.add('hidden');
      el.searchInput.blur();
      el.mainScroller.focus();
    }
  });
  el.btnHistory.addEventListener('click', (ev) => {
    ev.stopPropagation();
    const hidden = el.historyDropdown.classList.contains('hidden');
    if (hidden) {
      renderHistoryDropdown();
      el.historyDropdown.classList.remove('hidden');
    } else {
      el.historyDropdown.classList.add('hidden');
    }
  });
  document.addEventListener('click', (ev) => {
    if (!ev.target.closest('.search-input-wrap')) {
      el.historyDropdown.classList.add('hidden');
    }
  });

  el.optRegex.addEventListener('click', () => {
    state.searchOpts.regex = !state.searchOpts.regex;
    syncOptionPills();
  });
  el.optCase.addEventListener('click', () => {
    state.searchOpts.case_sensitive = !state.searchOpts.case_sensitive;
    syncOptionPills();
  });
  el.optWord.addEventListener('click', () => {
    state.searchOpts.whole_word = !state.searchOpts.whole_word;
    syncOptionPills();
  });
  el.optBool.addEventListener('click', () => {
    state.searchOpts.boolean = !state.searchOpts.boolean;
    syncOptionPills();
  });

  // Main scroller interactions
  el.mainScroller.addEventListener('scroll', () => {
    const tab = activeTab();
    if (!tab) return;
    tab.mainScrollTop = el.mainScroller.scrollTop;
    const distFromBottom =
      el.mainScroller.scrollHeight - el.mainScroller.clientHeight - el.mainScroller.scrollTop;
    tab.followTail = distFromBottom < ROW_HEIGHT * 2;
    renderMainView();
    drawOverview();
  });

  el.mainViewport.addEventListener('click', (ev) => {
    const row = ev.target.closest('.log-row');
    if (!row) return;
    const lineNo = Number(row.dataset.line);
    if (Number.isNaN(lineNo)) return;
    const tab = activeTab();
    if (!tab) return;
    if (ev.target.closest('.gutter')) {
      toggleBookmarkAt(lineNo);
    } else {
      tab.selectedLine = lineNo;
      updateChrome();
      renderMainView();
    }
  });

  // Filtered scroller interactions
  el.filteredScroller.addEventListener('scroll', () => {
    const tab = activeTab();
    if (tab) tab.filteredScrollTop = el.filteredScroller.scrollTop;
    renderFilteredView();
  });

  el.filteredViewport.addEventListener('click', (ev) => {
    const row = ev.target.closest('.log-row');
    if (!row || !row.dataset.line) return;
    const lineNo = Number(row.dataset.line);
    const matchIdx = Number(row.dataset.matchIndex);
    const tab = activeTab();
    if (!tab) return;
    tab.activeMatchLine = lineNo;
    tab.selectedMatchIndex = matchIdx;
    scrollMainToLine(lineNo, true);
    renderFilteredView();
  });

  el.btnCollapseFiltered.addEventListener('click', () => {
    const tab = activeTab();
    if (!tab) return;
    tab.filteredVisible = false;
    updateSearchChrome();
    drawOverview();
  });

  // Overview canvas drag/click
  let draggingOverview = false;
  el.overviewCanvas.addEventListener('mousedown', (ev) => {
    draggingOverview = true;
    overviewJumpFromEvent(ev);
  });
  window.addEventListener('mousemove', (ev) => {
    if (draggingOverview) overviewJumpFromEvent(ev);
  });
  window.addEventListener('mouseup', () => {
    draggingOverview = false;
  });

  // Split resizer
  let resizingSplit = false;
  el.splitResizer.addEventListener('mousedown', () => {
    resizingSplit = true;
    el.splitResizer.classList.add('dragging');
  });
  window.addEventListener('mousemove', (ev) => {
    if (!resizingSplit) return;
    const rect = el.workspace.getBoundingClientRect();
    const bottomH = rect.bottom - ev.clientY;
    state.splitRatio = Math.max(0.15, Math.min(0.72, bottomH / rect.height));
    el.filteredPane.style.height = `${state.splitRatio * 100}%`;
    localStorage.setItem(SPLIT_KEY, String(state.splitRatio.toFixed(3)));
    renderMainView();
    renderFilteredView();
    drawOverview();
  });
  window.addEventListener('mouseup', () => {
    if (resizingSplit) {
      resizingSplit = false;
      el.splitResizer.classList.remove('dragging');
    }
  });

  // Modal close handlers
  document.querySelectorAll('[data-close]').forEach((node) => {
    node.addEventListener('click', () => closeModal(node.dataset.close));
  });

  // File browser controls
  el.btnBrowseUp.addEventListener('click', () => loadBrowse(state.browseParentPath));
  el.btnBrowseGo.addEventListener('click', () => loadBrowse(el.browsePathInput.value.trim()));
  el.btnBrowseOpenDirect.addEventListener('click', () => {
    const p = el.browsePathInput.value.trim();
    if (!p) return;
    closeModal('modal-browser');
    openLogFile(p);
  });
  el.browsePathInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter') loadBrowse(el.browsePathInput.value.trim());
  });

  // Go to line
  el.formGoto.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const val = parseInt(el.gotoInput.value, 10);
    if (!Number.isNaN(val) && val >= 1) {
      closeModal('modal-goto');
      scrollMainToLine(val - 1, true);
    }
  });

  // Highlighters editor
  el.btnHlAdd.addEventListener('click', () => {
    state.draftRules.push({
      id: `custom-${Date.now()}`,
      name: 'New Rule',
      pattern: '',
      case_sensitive: false,
      enabled: true,
      color: '#38bdf8',
      background: '',
      bold: false,
      whole_line: false,
    });
    renderDraftRules();
  });

  el.btnHlSave.addEventListener('click', async () => {
    try {
      const saved = await api.saveHighlighters(state.draftRules);
      state.rules = saved;
      state.compiledRules = compileRules(saved);
      closeModal('modal-highlighters');
      renderMainView();
      renderFilteredView();
      toast('Highlighter rules saved', 'success');
    } catch (err) {
      toast(err.message || 'Invalid highlighter rule', 'error');
    }
  });

  // Resize observer
  window.addEventListener('resize', () => {
    renderMainView();
    renderFilteredView();
    drawOverview();
  });

  // Global vi/less keyboard shortcuts
  window.addEventListener('keydown', (ev) => {
    const tag = (ev.target && ev.target.tagName) || '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA';

    if (ev.key === 'Escape') {
      document.querySelectorAll('.modal:not(.hidden)').forEach((m) => m.classList.add('hidden'));
      el.historyDropdown.classList.add('hidden');
      return;
    }

    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'g') {
      ev.preventDefault();
      el.btnGoto.click();
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'o') {
      ev.preventDefault();
      el.btnOpen.click();
      return;
    }

    if (typing || anyModalOpen()) return;
    const tab = activeTab();

    if (ev.key === '/') {
      ev.preventDefault();
      el.searchInput.focus();
      el.searchInput.select();
    } else if (ev.key === '?') {
      ev.preventDefault();
      openModal('modal-help');
    } else if (ev.key === 'f') {
      toggleTail();
    } else if (ev.key === 'c') {
      toggleChat();
    } else if (ev.key === 'w') {
      toggleWrap();
    } else if (!tab) {
      return;
    } else if (ev.key === 'n') {
      jumpMatch('next');
    } else if (ev.key === 'N') {
      jumpMatch('prev');
    } else if (ev.key === 'm') {
      toggleBookmarkAt(tab.selectedLine);
    } else if (ev.key === 'b') {
      jumpNextBookmark();
    } else if (ev.key === 'j' || ev.key === 'ArrowDown') {
      ev.preventDefault();
      scrollMainToLine(tab.selectedLine + 1, false);
    } else if (ev.key === 'k' || ev.key === 'ArrowUp') {
      ev.preventDefault();
      scrollMainToLine(tab.selectedLine - 1, false);
    } else if (ev.key === 'Home') {
      ev.preventDefault();
      scrollMainToLine(0, false);
    } else if (ev.key === 'End' || ev.key === 'G') {
      ev.preventDefault();
      scrollMainToLine(Math.max(0, tab.status.line_count - 1), false);
    } else if (ev.key === 'g') {
      if (state.pendingG) {
        state.pendingG = false;
        clearTimeout(state.pendingGTimer);
        scrollMainToLine(0, false);
      } else {
        state.pendingG = true;
        state.pendingGTimer = setTimeout(() => (state.pendingG = false), 500);
      }
    }
  });
}

// ---------- Bootstrap ----------

async function init() {
  wireEvents();
  syncOptionPills();
  refreshLlmStatus();
  try {
    state.rules = await api.getHighlighters();
    state.compiledRules = compileRules(state.rules);
  } catch {
    state.rules = [];
    state.compiledRules = [];
  }
  try {
    await api.health();
    // Always open on the clean default home page instead of restoring stale prior sessions
    await clearAllOpenTabs();
  } catch (err) {
    toast(`Backend unreachable: ${err.message}`, 'error');
  }
}

init();
