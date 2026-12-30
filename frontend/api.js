/**
 * REST + SSE API client for klogg-next.
 */

async function requestJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const message = (data && data.error) || `HTTP ${res.status} ${res.statusText}`;
    const err = new Error(message);
    err.status = res.status;
    throw err;
  }
  return data;
}

export async function health() {
  return requestJson('/api/health');
}

export async function listFiles() {
  const data = await requestJson('/api/files');
  return data.files || [];
}

export async function openFile(path) {
  const data = await requestJson('/api/files/open', {
    method: 'POST',
    body: JSON.stringify({ path }),
  });
  return data.file;
}

export async function closeFile(fileId) {
  return requestJson(`/api/files/${encodeURIComponent(fileId)}`, {
    method: 'DELETE',
  });
}

export async function clearAllFiles() {
  return requestJson('/api/files/clear', {
    method: 'POST',
    body: JSON.stringify({}),
  });
}

export async function getFileStatus(fileId) {
  return requestJson(`/api/files/${encodeURIComponent(fileId)}/status`);
}

export async function getLines(fileId, start = 0, count = 120) {
  const q = new URLSearchParams({ start: String(start), count: String(count) });
  return requestJson(`/api/files/${encodeURIComponent(fileId)}/lines?${q}`);
}

export async function startSearch(fileId, params) {
  const data = await requestJson(`/api/files/${encodeURIComponent(fileId)}/search`, {
    method: 'POST',
    body: JSON.stringify(params),
  });
  return data.search;
}

export async function getSearchStatus(fileId, searchId) {
  return requestJson(
    `/api/files/${encodeURIComponent(fileId)}/search/${encodeURIComponent(searchId)}/status`
  );
}

export async function getSearchLines(fileId, searchId, start = 0, count = 120) {
  const q = new URLSearchParams({ start: String(start), count: String(count) });
  return requestJson(
    `/api/files/${encodeURIComponent(fileId)}/search/${encodeURIComponent(searchId)}/lines?${q}`
  );
}

export async function findNearestMatch(fileId, searchId, line, direction = 'next') {
  const q = new URLSearchParams({ line: String(line), direction });
  return requestJson(
    `/api/files/${encodeURIComponent(fileId)}/search/${encodeURIComponent(searchId)}/nearest?${q}`
  );
}

export async function cancelSearch(fileId, searchId) {
  return requestJson(
    `/api/files/${encodeURIComponent(fileId)}/search/${encodeURIComponent(searchId)}`,
    { method: 'DELETE' }
  );
}

export async function toggleBookmark(fileId, line) {
  const data = await requestJson(`/api/files/${encodeURIComponent(fileId)}/bookmarks/toggle`, {
    method: 'POST',
    body: JSON.stringify({ line }),
  });
  return data.bookmarks || [];
}

export async function setTail(fileId, enabled) {
  const data = await requestJson(`/api/files/${encodeURIComponent(fileId)}/tail`, {
    method: 'POST',
    body: JSON.stringify({ enabled: Boolean(enabled) }),
  });
  return Boolean(data.tail_enabled);
}

export async function getHighlighters() {
  const data = await requestJson('/api/highlighters');
  return data.rules || [];
}

export async function saveHighlighters(rules) {
  const data = await requestJson('/api/highlighters', {
    method: 'PUT',
    body: JSON.stringify({ rules }),
  });
  return data.rules || [];
}

export async function browseDirectory(path = '') {
  return requestJson('/api/files/browse', {
    method: 'POST',
    body: JSON.stringify({ path }),
  });
}

export function getExportUrl(fileId, searchId = '') {
  const base = `/api/files/${encodeURIComponent(fileId)}/export`;
  if (!searchId) return base;
  return `${base}?search_id=${encodeURIComponent(searchId)}&format=txt`;
}

// ---------- CyberTrace Forensics & Chatbot API ----------

export async function loadDemoIncident() {
  return requestJson('/api/forensics/load-incident', { method: 'POST', body: JSON.stringify({}) });
}

export async function analyzeForensics(refresh = false, manualOffsets = null) {
  if (manualOffsets) {
    return requestJson('/api/forensics/analyze', {
      method: 'POST',
      body: JSON.stringify({ manual_offsets: manualOffsets }),
    });
  }
  const q = refresh ? '?refresh=1' : '';
  return requestJson(`/api/forensics/analyze${q}`);
}

export async function askChatbot(question, history = [], activeFileId = null) {
  return requestJson('/api/chat', {
    method: 'POST',
    body: JSON.stringify({ question, history, active_file_id: activeFileId }),
  });
}

export async function getLlmStatus() {
  return requestJson('/api/llm/status');
}

export async function saveLlmConfig(config) {
  return requestJson('/api/llm/config', {
    method: 'POST',
    body: JSON.stringify(config),
  });
}

export function getForensicsReportUrl(format = 'md', useLlm = true) {
  return `/api/forensics/report?format=${encodeURIComponent(format)}&use_llm=${useLlm ? '1' : '0'}`;
}

export async function getReportData(useLlm = false) {
  return requestJson(`/api/forensics/report/data?use_llm=${useLlm ? '1' : '0'}`);
}

export async function uploadLogFile(file, logType = '') {
  const buffer = await file.arrayBuffer();
  let binary = '';
  const bytes = new Uint8Array(buffer);
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  const content_base64 = btoa(binary);
  const data = await requestJson('/api/files/upload', {
    method: 'POST',
    body: JSON.stringify({
      filename: file.name,
      content_base64,
      log_type: logType,
    }),
  });
  return data.file;
}

/**
 * Subscribe to Server-Sent Events for a given file id.
 * Returns an unsubscribe function.
 */
export function subscribeFileStream(fileId, handlers = {}) {
  const es = new EventSource(`/api/files/${encodeURIComponent(fileId)}/stream`);

  es.onopen = () => {
    if (handlers.onOpen) handlers.onOpen();
  };

  es.onerror = () => {
    if (handlers.onError) handlers.onError();
  };

  es.addEventListener('status', (ev) => {
    if (!handlers.onStatus) return;
    try {
      handlers.onStatus(JSON.parse(ev.data));
    } catch {
      // Ignore malformed SSE frame
    }
  });

  es.addEventListener('search', (ev) => {
    if (!handlers.onSearch) return;
    try {
      handlers.onSearch(JSON.parse(ev.data));
    } catch {
      // Ignore malformed SSE frame
    }
  });

  return () => {
    es.close();
  };
}
