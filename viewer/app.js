const state = {
  question: "overview",
  principals: [],
  resources: [],
  timeline: [],
  cursor: -1,
  playing: false,
  playTimer: null,
  diffBefore: "",
  diffAfter: "",
  graph: null,
};

const PANEL_STATE_KEY = "audit-graph-panels";

const els = {
  summary: document.getElementById("summary"),
  principal: document.getElementById("principal"),
  resource: document.getElementById("resource"),
  start: document.getElementById("start"),
  end: document.getElementById("end"),
  graph: document.getElementById("graph"),
  details: document.getElementById("details"),
  graphTitle: document.getElementById("graph-title"),
  graphNote: document.getElementById("graph-note"),
  detailTitle: document.getElementById("detail-title"),
  detailNote: document.getElementById("detail-note"),
  impactFocus: document.getElementById("impact-focus"),
  impactDepth: document.getElementById("impact-depth"),
};

document.querySelectorAll(".question").forEach((button) => {
  button.addEventListener("click", () => {
    state.question = button.dataset.question;
    document.querySelectorAll(".question").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    stopPlayback();
    state.cursor = -1;
    refresh();
  });
});
document.getElementById("apply").addEventListener("click", () => {
  stopPlayback();
  state.cursor = -1;
  refresh();
});
document.getElementById("import").addEventListener("click", importLogs);
document.getElementById("ask").addEventListener("click", askQuestion);
document.getElementById("export").addEventListener("click", exportReport);
document.getElementById("timeline-play").addEventListener("click", togglePlayback);
document.getElementById("timeline-slider").addEventListener("input", (event) => {
  stopPlayback();
  state.cursor = Number(event.target.value);
  refresh({keepTimeline: true});
});
els.principal.addEventListener("change", () => {
  if (state.question === "principal") {
    stopPlayback();
    state.cursor = -1;
    refresh();
  }
});

els.resource.addEventListener("change", () => {
  if (state.question === "resource" || (state.question === "impact" && els.impactFocus.value === "resource")) {
    stopPlayback();
    state.cursor = -1;
    state.diffBefore = "";
    state.diffAfter = "";
    refresh();
  }
});
els.principal.addEventListener("change", () => {
  if (state.question === "impact" && els.impactFocus.value === "principal") {
    stopPlayback();
    state.cursor = -1;
    refresh();
  }
});
els.impactFocus.addEventListener("change", () => {
  if (state.question === "impact") refresh();
});
els.impactDepth.addEventListener("change", () => {
  if (state.question === "impact") refresh();
});
document.getElementById("toggle-left").addEventListener("click", () => togglePanel("left"));
document.getElementById("toggle-right").addEventListener("click", () => togglePanel("right"));
window.addEventListener("resize", () => {
  if (state.graph) renderGraph(state.graph);
});
restorePanels();

init();

async function init() {
  const source = await getJson("/api/source");
  renderAskPanel(source.ask || {});
  if (source.mode === "aws") {
    document.getElementById("import-panel").hidden = true;
    document.getElementById("source-note").textContent =
      "Reading the deployed stack through the IAM-authenticated query endpoint. This view is read-only.";
  }
  const [summary, principals, resources] = await Promise.all([
    getJson("/api/summary"),
    getJson("/api/principals"),
    getJson("/api/resources"),
  ]);
  renderSummary(summary);
  state.principals = principals.principals || [];
  state.resources = resources.resources || [];
  fillSelect(els.principal, state.principals, "Choose a principal");
  fillSelect(els.resource, state.resources, "Choose a resource");
  if (summary.timeRange?.start) els.start.value = toLocalInput(summary.timeRange.start);
  if (summary.timeRange?.end) els.end.value = toLocalInput(summary.timeRange.end);
  const preferredPrincipal = state.principals.find((item) => item.label === "bob") || state.principals[0];
  const preferredResource = state.resources.find((item) => (item.props.resourceId || "") === "sg-0a11d17c0web001") || state.resources[0];
  if (preferredPrincipal) els.principal.value = preferredPrincipal.id;
  if (preferredResource) els.resource.value = preferredResource.id;
  document.querySelector('.question[data-question="overview"]').classList.add("active");
  state.cursor = -1;
  state.diffBefore = "";
  state.diffAfter = "";
  refresh();
}

async function exportReport() {
  const status = document.getElementById("export-status");
  const params = new URLSearchParams(currentRange());
  params.set("question", state.question);
  params.set("principal", els.principal.value);
  params.set("resource", els.resource.value);
  params.set("focus", els.impactFocus.value === "principal" ? els.principal.value : els.resource.value);
  params.set("depth", els.impactDepth.value);
  params.set("format", "html");
  status.textContent = "Preparing report…";
  const response = await fetch(`/api/export?${params}`);
  if (!response.ok) {
    status.textContent = "The report could not be exported.";
    return;
  }
  const html = await response.text();
  const blob = new Blob([html], {type: "text/html"});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "incident-report.html";
  link.click();
  window.open(url, "_blank");
  status.textContent = "Downloaded incident-report.html.";
}

function renderAskPanel(ask) {
  const status = document.getElementById("ask-status");
  const form = document.getElementById("ask-form");
  if (ask.enabled) {
    form.hidden = false;
    status.textContent = `Answers come from ${ask.model || "the local model"} and the records it looks up.`;
    return;
  }
  form.hidden = true;
  status.textContent = "Plain-English questions are off until a local model is configured.";
}

async function askQuestion() {
  const status = document.getElementById("ask-status");
  const answer = document.getElementById("ask-answer");
  const question = document.getElementById("ask-question").value.trim();
  if (!question) {
    status.textContent = "Enter a question about the audit graph.";
    return;
  }
  status.textContent = "Asking the local model…";
  answer.hidden = true;
  const range = Object.fromEntries(new URLSearchParams(filterRange()));
  const response = await fetch("/api/ask", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({question, start: range.start || "", end: range.end || ""}),
  });
  const payload = await response.json();
  if (!response.ok || payload.error) {
    status.textContent = payload.error || "The local model could not answer.";
    return;
  }
  status.textContent = `Answered with ${payload.toolCalls || 0} lookup${payload.toolCalls === 1 ? "" : "s"}.`;
  renderAskAnswer(payload);
}

function renderAskAnswer(payload) {
  const answer = document.getElementById("ask-answer");
  const citations = payload.citations || [];
  const citationHtml = citations.length
    ? `<div class="history"><h2>Records used</h2>${citations.map((item, index) => `
        <button class="citation" type="button" data-citation="${index}">
          ${escapeHtml(item.label || item.id || "record")}
          <span>${escapeHtml([item.time, item.reason].filter(Boolean).join(" · "))}</span>
        </button>`).join("")}</div>`
    : `<p class="muted">The model did not cite a stored record.</p>`;
  answer.hidden = false;
  const visible = stripThink(payload.answer || "");
  answer.innerHTML = `<div class="ask-answer"><p>${escapeHtml(visible).replaceAll("\n", "<br>")}</p>${citationHtml}</div>`;
  answer.querySelectorAll(".citation").forEach((button) => {
    button.addEventListener("click", () => jumpToCitation(citations[Number(button.dataset.citation)]));
  });
}

function jumpToCitation(citation) {
  const view = (citation && citation.view) || {};
  if (view.principal) els.principal.value = view.principal;
  if (view.resource) els.resource.value = view.resource;
  if (view.question === "impact") {
    els.impactFocus.value = view.kind === "principal" ? "principal" : "resource";
    if (view.kind === "principal" && view.focus) els.principal.value = view.focus;
    if (view.kind !== "principal" && view.focus) els.resource.value = view.focus;
  }
  if (view.question) {
    state.question = view.question;
    document.querySelectorAll(".question").forEach((item) => {
      item.classList.toggle("active", item.dataset.question === state.question);
    });
  }
  stopPlayback();
  state.cursor = -1;
  state.diffBefore = "";
  state.diffAfter = "";
  refresh();
}

async function importLogs() {
  const path = document.getElementById("import-path").value.trim();
  const fileInput = document.getElementById("import-files");
  const status = document.getElementById("import-status");
  const files = [];
  for (const file of fileInput.files || []) {
    files.push({name: file.name, content: await fileToBase64(file)});
  }
  if (!path && !files.length) {
    status.textContent = "Enter a file or folder path, or choose files.";
    return;
  }
  status.textContent = "Importing…";
  const response = await fetch("/api/import", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({path, files}),
  });
  const payload = await response.json();
  if (payload.error) {
    status.textContent = payload.error;
    return;
  }
  status.textContent = formatImportResult(payload);
  fileInput.value = "";
  await init();
}

function formatImportResult(payload) {
  const counts = payload.counts || {};
  const parts = [
    `${counts.stored || 0} stored`,
    `${counts.duplicate || 0} duplicates`,
    `${counts.skipped || 0} skipped`,
    `${counts.malformed || 0} malformed`,
    `${counts.oversized || 0} oversized`,
  ];
  let text = `Imported ${payload.imported}: ${parts.join(", ")}.`;
  const skipped = payload.skippedFiles || [];
  const oversized = payload.oversizedFiles || [];
  if (skipped.length) text += ` Skipped files: ${skipped.join(", ")}.`;
  if (oversized.length) text += ` Oversized files: ${oversized.join(", ")}.`;
  return text;
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result || "");
      resolve(result.includes(",") ? result.split(",", 2)[1] : result);
    };
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

async function refresh(options = {}) {
  if (!options.keepTimeline) await loadTimeline();
  renderTimeline();
  const range = currentRange();
  if (state.question === "overview") {
    const graph = await getJson(`/api/overview?${range}`);
    els.graphTitle.textContent = "Overview";
    els.graphNote.textContent = "Each line is a principal changing a resource. Counts hide the individual API calls so the picture stays readable.";
    els.detailTitle.textContent = "Recent changes";
    els.detailNote.textContent = "Open a principal or resource question for the underlying actions.";
    renderGraph(graph);
    const sensitive = await getJson(`/api/questions/sensitive?${range}`);
    renderActions(sensitive.actions || [], "No security-sensitive changes in this range.");
    return;
  }
  if (state.question === "principal") {
    const data = await getJson(`/api/questions/principal-activity?principal=${encodeURIComponent(els.principal.value)}&${range}`);
    els.graphTitle.textContent = data.principal ? `Activity by ${data.principal.label}` : "Principal activity";
    els.graphNote.textContent = "The principal is on the left, actions in the middle, and affected resources on the right.";
    els.detailTitle.textContent = "Everything this principal did";
    els.detailNote.textContent = "Failed calls stay visible and are marked.";
    renderGraph(data.graph);
    renderActions(data.actions || [], "This principal has no recorded actions in the selected range.");
    return;
  }
  if (state.question === "resource") {
    const data = await getJson(`/api/questions/resource-touch?resource=${encodeURIComponent(els.resource.value)}&${range}`);
    els.graphTitle.textContent = data.resource ? `Connections for ${data.resource.label}` : "Resource activity";
    els.graphNote.textContent = "Who acted on the resource, plus the resources Config says it is connected to.";
    els.detailTitle.textContent = "Who touched this resource";
    els.detailNote.textContent = "Diffs compare Config snapshots. The timeline can stop at any change.";
    renderGraph(data.graph);
    await renderResourceDetails(data);
    return;
  }
  if (state.question === "unusual") {
    const data = await getJson(`/api/questions/unusual?${range}`);
    els.graphTitle.textContent = "Unusual activity";
    els.graphNote.textContent = "Flagged principals are linked to the resources named in those events.";
    els.detailTitle.textContent = "Why these events were flagged";
    els.detailNote.textContent = "Each card explains the rule that matched.";
    renderGraph(data.graph);
    renderFindings(data.findings || []);
    return;
  }
  if (state.question === "impact") {
    const focus = els.impactFocus.value === "principal" ? els.principal.value : els.resource.value;
    const data = await getJson(`/api/impact?focus=${encodeURIComponent(focus)}&depth=${encodeURIComponent(els.impactDepth.value)}&${range}`);
    els.graphTitle.textContent = data.focus ? `Impact of ${data.focus.label}` : "Impact";
    els.graphNote.textContent = `Walk limited to ${data.depth} hop${data.depth === 1 ? "" : "s"} so the graph stays readable.`;
    els.detailTitle.textContent = "Depends on, and reachable from, this selection";
    els.detailNote.textContent = data.graph?.truncated
      ? "The walk stopped at the node limit."
      : "Each hop is a direct lookup, not a full graph scan.";
    renderGraph(data.graph);
    renderImpact(data);
    return;
  }
  const data = await getJson(`/api/questions/sensitive?${range}`);
  els.graphTitle.textContent = "Security-sensitive changes";
  els.graphNote.textContent = "Principals are linked to the security-sensitive resources they changed. The list has the individual calls.";
  els.detailTitle.textContent = "Security group, IAM, and bucket changes";
  els.detailNote.textContent = "Includes failed attempts as well as successful changes.";
  renderGraph(data.graph);
  renderActions(data.actions || [], "No security-sensitive changes in this range.");
}

async function loadTimeline() {
  const params = new URLSearchParams(filterRange());
  if (state.question === "resource" && els.resource.value) {
    params.set("resource", els.resource.value);
  }
  const data = await getJson(`/api/timeline?${params}`);
  state.timeline = data.events || [];
  if (state.cursor >= state.timeline.length) state.cursor = -1;
}

function renderTimeline() {
  const slider = document.getElementById("timeline-slider");
  const label = document.getElementById("timeline-label");
  const play = document.getElementById("timeline-play");
  const last = Math.max(state.timeline.length - 1, 0);
  slider.max = String(last);
  slider.value = String(state.cursor < 0 ? last : state.cursor);
  play.textContent = state.playing ? "Pause" : "Play";
  if (!state.timeline.length) {
    label.textContent = "No changes in this time window.";
    return;
  }
  if (state.cursor < 0) {
    label.textContent = `Showing all ${state.timeline.length} changes in the selected window.`;
    return;
  }
  const event = state.timeline[state.cursor];
  const who = event.principal ? ` by ${event.principal}` : "";
  label.textContent = `As of ${event.time}: ${event.label}${who}`;
}

function togglePlayback() {
  if (state.playing) {
    stopPlayback();
    renderTimeline();
    return;
  }
  if (!state.timeline.length) return;
  state.playing = true;
  if (state.cursor < 0 || state.cursor >= state.timeline.length - 1) state.cursor = 0;
  renderTimeline();
  refresh({keepTimeline: true});
  state.playTimer = setInterval(() => {
    if (state.cursor >= state.timeline.length - 1) {
      stopPlayback();
      renderTimeline();
      return;
    }
    state.cursor += 1;
    refresh({keepTimeline: true});
  }, 900);
}

function stopPlayback() {
  state.playing = false;
  if (state.playTimer) {
    clearInterval(state.playTimer);
    state.playTimer = null;
  }
}

function renderSummary(summary) {
  const items = [
    ["Principals", summary.principals],
    ["Resources", summary.resources],
    ["Actions", summary.actions],
    ["Failed", summary.failedActions],
    ["Sensitive", summary.sensitiveActions],
  ];
  els.summary.innerHTML = items.map(([label, value]) => (
    `<div class="stat"><b>${value ?? 0}</b><span>${label}</span></div>`
  )).join("");
}

const NODE_W = 248;
const NODE_H = 60;
const IMPACT_GUTTER = 156;
const LABEL_CHARS = 30;
const SUBTITLE_CHARS = 34;

function restorePanels() {
  let saved = {};
  try {
    saved = JSON.parse(localStorage.getItem(PANEL_STATE_KEY) || "{}");
  } catch (error) {
    saved = {};
  }
  setPanelCollapsed("left", Boolean(saved.left));
  setPanelCollapsed("right", Boolean(saved.right));
}

function togglePanel(side) {
  const layout = document.getElementById("layout");
  const collapsed = layout.classList.contains(`${side}-collapsed`);
  setPanelCollapsed(side, !collapsed);
  localStorage.setItem(
    PANEL_STATE_KEY,
    JSON.stringify({
      left: layout.classList.contains("left-collapsed"),
      right: layout.classList.contains("right-collapsed"),
    }),
  );
  if (state.graph) renderGraph(state.graph);
}

function setPanelCollapsed(side, collapsed) {
  const layout = document.getElementById("layout");
  const button = document.getElementById(side === "left" ? "toggle-left" : "toggle-right");
  layout.classList.toggle(`${side}-collapsed`, collapsed);
  button.setAttribute("aria-expanded", collapsed ? "false" : "true");
  if (side === "left") button.textContent = collapsed ? "Show controls" : "Hide controls";
  else button.textContent = collapsed ? "Show details" : "Hide details";
}

function renderGraph(graph) {
  state.graph = graph;
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  if (!nodes.length) {
    els.graph.innerHTML = `<p class="muted" style="padding:24px">No graph data for this selection.</p>`;
    return;
  }
  const columns = columnize(nodes, graph.mode, edges);
  const impact = graph.mode === "impact";
  const availableWidth = Math.max(els.graph.clientWidth - 8, 320);
  const availableHeight = graphAvailableHeight();
  const layout = impact
    ? impactLayout(columns, availableWidth)
    : (graph.mode === "overview"
      ? overviewLayout(columns, availableWidth, availableHeight, edges)
      : defaultLayout(columns, availableWidth));
  const positions = layout.positions;
  const nodeW = layout.nodeW || NODE_W;
  const nodeH = layout.nodeH || NODE_H;
  const drawColumns = layout.columns || columns;

  const edgeSvg = impact
    ? renderImpactEdges(uniqueImpactEdges(edges), positions, layout)
    : renderDefaultEdges(edges, positions, graph.mode, nodeW);

  const columnSvg = drawColumns.map((column, columnIndex) => {
    const x = layout.columnX[columnIndex];
    return `<text class="column-label" x="${x}" y="22" text-anchor="middle">${escapeHtml(column.title)}</text>`;
  }).join("");
  const groupSvg = (layout.headers || []).map((header) => (
    `<text class="group-label" x="${header.x}" y="${header.y}" text-anchor="middle">${escapeHtml(header.text)}</text>`
  )).join("");

  const nodeSvg = Object.values(positions).map(({ x, y, node }) => {
    const color = nodeColor(node);
    const stroke = node.focus ? "#ffffff" : color;
    const typeName = node.subtitle || node.kind;
    const tip = `${node.label} · ${typeName}`;
    const limit = labelLimit(nodeW, LABEL_CHARS);
    const lines = layout.singleLine
      ? [AuditGraphLayout.shortLabel(node.label, limit)]
      : AuditGraphLayout.wrapLabel(node.label, limit);
    const showType = nodeH >= 40;
    const labelSvg = lines.map((line, index) => {
      const lineY = lines.length === 1 ? (showType ? y - 4 : y + 4) : y - 10 + index * 13;
      return `<text x="${x - nodeW / 2 + 30}" y="${lineY}" fill="#e7eef3" font-size="12">${escapeHtml(line)}</text>`;
    }).join("");
    const subY = lines.length === 1 ? y + 14 : y + 18;
    const typeSvg = showType
      ? `<text x="${x - nodeW / 2 + 30}" y="${subY}" fill="#9aadb8" font-size="11">${escapeHtml(shortLabel(typeName, labelLimit(nodeW, SUBTITLE_CHARS)))}</text>`
      : "";
    return `
      <g class="node-card" data-id="${escapeHtml(node.id)}" data-kind="${node.kind}" title="${escapeHtml(tip)}">
        <title>${escapeHtml(tip)}</title>
        <rect x="${x - nodeW / 2}" y="${y - nodeH / 2}" width="${nodeW}" height="${nodeH}" rx="10" fill="#132028" stroke="${stroke}" stroke-width="${node.focus ? 2.4 : 1.4}" />
        <circle cx="${x - nodeW / 2 + 16}" cy="${y}" r="6" fill="${color}" />
        ${labelSvg}
        ${typeSvg}
      </g>
    `;
  }).join("");

  els.graph.innerHTML = `<svg viewBox="0 0 ${layout.width} ${layout.height}" width="${layout.width}" height="${layout.height}" role="img">${columnSvg}${groupSvg}${edgeSvg}${nodeSvg}</svg>`;
  els.graph.querySelectorAll(".node-card").forEach((node) => {
    node.addEventListener("click", () => focusNode(node.dataset.id, node.dataset.kind));
  });
}

function graphAvailableHeight() {
  const graphTop = els.graph.getBoundingClientRect().top;
  const timeline = document.getElementById("timeline");
  const timelineHeight = timeline ? timeline.offsetHeight : 0;
  return Math.max(window.innerHeight - graphTop - timelineHeight - 28, 260);
}

function overviewLayout(columns, availableWidth, availableHeight, edges) {
  const principals = (columns.find((column) => column.title === "PRINCIPALS") || { nodes: [] }).nodes;
  const resourceColumn = columns.find((column) => column.groups) || { groups: [], nodes: [] };
  const pack = AuditGraphLayout.chooseOverviewPack(resourceColumn.groups || [], availableHeight, availableWidth);
  const metrics = pack.metrics;
  const resourceColumns = pack.packed;
  const columnCount = 1 + resourceColumns.length;
  const width = Math.max(
    pack.padX * 2 + columnCount * pack.nodeW + Math.max(columnCount - 1, 0) * pack.gutter,
    availableWidth || 0,
  );
  const gutter = columnCount > 1
    ? (width - pack.padX * 2 - columnCount * pack.nodeW) / (columnCount - 1)
    : pack.gutter;
  const height = Math.max(pack.height, metrics.padTop + principals.length * (metrics.nodeH + metrics.rowGap));
  const positions = {};
  const columnX = [];
  const headers = [];
  const drawColumns = [{ title: "PRINCIPALS", nodes: principals }];

  const principalX = pack.padX + pack.nodeW / 2;
  columnX.push(principalX);

  resourceColumns.forEach((groups, resourceIndex) => {
    const columnIndex = resourceIndex + 1;
    const x = pack.padX + pack.nodeW / 2 + columnIndex * (pack.nodeW + gutter);
    columnX.push(x);
    drawColumns.push({
      title: resourceIndex === 0 ? "RESOURCES" : "",
      nodes: groups.flatMap((group) => group.nodes),
      groups,
    });
    let cursor = metrics.padTop;
    groups.forEach((group, groupIndex) => {
      if (groupIndex) cursor += metrics.groupGap;
      headers.push({ x, y: cursor + 11, text: group.title });
      cursor += metrics.groupHeader;
      group.nodes.forEach((node, index) => {
        positions[node.id] = {
          x,
          y: cursor + metrics.nodeH / 2 + index * (metrics.nodeH + metrics.rowGap),
          node,
          column: columnIndex,
        };
      });
      cursor += group.nodes.length * metrics.nodeH + Math.max(group.nodes.length - 1, 0) * metrics.rowGap;
    });
  });

  const resourceYs = Object.values(positions).map((item) => item.y);
  const top = (resourceYs.length ? Math.min(...resourceYs) : metrics.padTop + metrics.nodeH / 2);
  const bottom = (resourceYs.length ? Math.max(...resourceYs) : height - metrics.padBottom - metrics.nodeH / 2);
  const centered = AuditGraphLayout.centerOnNeighbors(
    principals,
    positions,
    edges || [],
    metrics.nodeH + metrics.rowGap,
    top,
    bottom,
  );
  const byId = Object.fromEntries(principals.map((node) => [node.id, node]));
  centered.forEach((item) => {
    positions[item.id] = { x: principalX, y: item.y, node: byId[item.id], column: 0 };
  });

  return {
    width,
    height,
    positions,
    columnX,
    headers,
    nodeW: pack.nodeW,
    nodeH: metrics.nodeH,
    singleLine: pack.singleLine,
    columns: drawColumns,
  };
}

function labelLimit(nodeW, base) {
  return Math.max(14, Math.min(base, Math.floor((nodeW - 44) / 6.4)));
}

function columnBlockHeight(column) {
  const rowGap = 16;
  const groupHeader = 22;
  const groupGap = 16;
  if (column.groups && column.groups.length) {
    return column.groups.reduce((height, group, index) => {
      const nodes = group.nodes.length * NODE_H + Math.max(group.nodes.length - 1, 0) * rowGap;
      return height + (index ? groupGap : 0) + groupHeader + nodes;
    }, 0);
  }
  return column.nodes.length * NODE_H + Math.max(column.nodes.length - 1, 0) * rowGap;
}

function defaultLayout(columns, availableWidth) {
  const count = Math.max(columns.length, 1);
  const padX = count >= 4 ? 16 : 28;
  const rowGap = 16;
  const groupHeader = 22;
  const groupGap = 16;
  const minNode = count >= 4 ? 168 : (count === 3 ? 188 : 196);
  const minGutter = count >= 4 ? 64 : (count === 3 ? 52 : 72);
  const usable = Math.max(availableWidth || 0, 0);
  let nodeW = NODE_W;
  let gutter = count >= 4 ? 96 : 148;
  const fitted = padX * 2 + count * nodeW + Math.max(count - 1, 0) * gutter;
  if (usable && fitted > usable) {
    gutter = minGutter;
    nodeW = Math.max(minNode, Math.floor((usable - padX * 2 - Math.max(count - 1, 0) * gutter) / count));
    const fitNode = Math.floor((usable - padX * 2 - Math.max(count - 1, 0) * gutter) / count);
    if (usable >= 720 && fitNode < nodeW) nodeW = Math.max(156, fitNode);
  }
  const minWidth = padX * 2 + count * nodeW + Math.max(count - 1, 0) * gutter;
  const width = Math.max(minWidth, usable || minWidth);
  if (count > 1) gutter = (width - padX * 2 - count * nodeW) / (count - 1);
  const maxBlock = Math.max(...columns.map(columnBlockHeight), NODE_H);
  const height = Math.max(560, 56 + maxBlock + 36);
  const positions = {};
  const columnX = [];
  const headers = [];
  columns.forEach((column, columnIndex) => {
    const x = padX + nodeW / 2 + columnIndex * (nodeW + gutter);
    columnX.push(x);
    const block = columnBlockHeight(column);
    let cursor = 48 + Math.max((height - 72 - block) / 2, 0);
    if (column.groups && column.groups.length) {
      column.groups.forEach((group, groupIndex) => {
        if (groupIndex) cursor += groupGap;
        headers.push({ x, y: cursor + 12, text: group.title });
        cursor += groupHeader;
        group.nodes.forEach((node, index) => {
          const y = cursor + NODE_H / 2 + index * (NODE_H + rowGap);
          positions[node.id] = { x, y, node, column: columnIndex };
        });
        cursor += group.nodes.length * NODE_H + Math.max(group.nodes.length - 1, 0) * rowGap;
      });
      return;
    }
    column.nodes.forEach((node, index) => {
      const y = cursor + NODE_H / 2 + index * (NODE_H + rowGap);
      positions[node.id] = { x, y, node, column: columnIndex };
    });
  });
  return { width, height, positions, columnX, headers, nodeW };
}

function impactLayout(columns, availableWidth) {
  const padX = 18;
  const padTop = 46;
  const rowGap = 36;
  const count = Math.max(columns.length, 1);
  const maxRows = Math.max(...columns.map((column) => column.nodes.length), 1);
  const usable = Math.max(availableWidth, 480) - padX * 2;
  let gutter = Math.max(84, Math.min(IMPACT_GUTTER, Math.floor(usable * 0.18)));
  let nodeW = Math.max(160, Math.min(NODE_W, Math.floor((usable - gutter * Math.max(count - 1, 0)) / count)));
  let width = padX * 2 + count * nodeW + Math.max(count - 1, 0) * gutter;
  if (availableWidth && width > availableWidth) {
    const inner = Math.max(availableWidth, 480) - padX * 2;
    gutter = Math.max(72, Math.min(gutter, Math.floor(inner * 0.16)));
    nodeW = Math.max(148, Math.floor((inner - gutter * Math.max(count - 1, 0)) / count));
    width = padX * 2 + count * nodeW + Math.max(count - 1, 0) * gutter;
  }
  const height = Math.max(560, padTop + maxRows * (NODE_H + rowGap) + 36);
  const positions = {};
  const columnX = [];
  columns.forEach((column, columnIndex) => {
    const x = padX + nodeW / 2 + columnIndex * (nodeW + gutter);
    columnX.push(x);
    const block = column.nodes.length * NODE_H + Math.max(column.nodes.length - 1, 0) * rowGap;
    const startY = padTop + NODE_H / 2 + Math.max((height - padTop - 36 - block) / 2, 0);
    column.nodes.forEach((node, index) => {
      const y = startY + index * (NODE_H + rowGap);
      positions[node.id] = { x, y, node, column: columnIndex };
    });
  });
  return { width, height, positions, columnX, nodeW, gutter };
}

function renderDefaultEdges(edges, positions, mode, nodeW) {
  const width = nodeW || NODE_W;
  const drafts = edges.map((edge) => {
    const from = positions[edge.src];
    const to = positions[edge.dst];
    if (!from || !to) return null;
    const goingRight = from.x <= to.x;
    const structural = edge.rel === "PERFORMED" || edge.rel === "ACTED_ON";
    const label = mode === "overview" || structural
      ? (edge.count > 1 ? `×${edge.count}` : "")
      : shortRel(edge.rel);
    return {
      edge,
      from,
      to,
      x1: goingRight ? from.x + width / 2 : from.x - width / 2,
      y1: from.y,
      x2: goingRight ? to.x - width / 2 : to.x + width / 2,
      y2: to.y,
      text: label,
    };
  }).filter(Boolean);
  const labeled = AuditGraphLayout.placeCountLabels(drafts.filter((draft) => draft.text));
  const labelByEdge = new Map(labeled.map((item) => [item.edge, item]));
  return drafts.map((draft) => {
    const label = labelByEdge.get(draft.edge);
    const badgeWidth = label ? Math.max(28, label.text.length * 6.2 + 10) : 0;
    const badge = label ? `
      <rect class="edge-count-bg" x="${label.x - badgeWidth / 2}" y="${label.y - 11}" width="${badgeWidth}" height="16" rx="8" />
      <text class="edge-label" x="${label.x}" y="${label.y + 1}" text-anchor="middle">${escapeHtml(label.text)}</text>
    ` : "";
    return `
      <line x1="${draft.x1}" y1="${draft.y1}" x2="${draft.x2}" y2="${draft.y2}" stroke="#5d7382" stroke-width="1.4" />
      ${badge}
    `;
  }).join("");
}

function uniqueImpactEdges(edges) {
  const kept = new Map();
  edges.forEach((edge) => {
    const pair = [edge.src, edge.dst].sort().join("|");
    const label = shortRel(edge.rel);
    const current = kept.get(pair);
    if (!current || label.length < shortRel(current.rel).length) kept.set(pair, edge);
  });
  return [...kept.values()];
}

function renderImpactEdges(edges, positions, layout) {
  const nodeW = layout.nodeW || NODE_W;
  const gutter = layout.gutter || IMPACT_GUTTER;
  const drafts = edges.map((edge) => {
    const from = positions[edge.src];
    const to = positions[edge.dst];
    if (!from || !to) return null;
    const left = from.column <= to.column ? from : to;
    const goingRight = from.column <= to.column;
    return {
      edge,
      from,
      to,
      left,
      hopSpan: Math.abs(to.column - from.column),
      x1: goingRight ? from.x + nodeW / 2 : from.x - nodeW / 2,
      x2: goingRight ? to.x - nodeW / 2 : to.x + nodeW / 2,
      labelX: left.x + nodeW / 2 + gutter / 2,
      labelY: (from.y + to.y) / 2,
      text: shortRel(edge.rel),
    };
  }).filter(Boolean);
  separateImpactLabels(drafts);
  return drafts.map((draft) => {
    const title = escapeHtml(draft.edge.rel);
    const label = `<text class="edge-label" x="${draft.labelX}" y="${draft.labelY}" text-anchor="middle">${escapeHtml(draft.text)}<title>${title}</title></text>`;
    if (draft.hopSpan > 1) {
      const lift = Math.min(draft.from.y, draft.to.y) - 28;
      return `
        <path d="M ${draft.x1} ${draft.from.y} C ${draft.x1} ${lift}, ${draft.x2} ${lift}, ${draft.x2} ${draft.to.y}" fill="none" stroke="#5d7382" stroke-width="1.4" />
        ${label}
      `;
    }
    if (draft.from.column === draft.to.column) {
      const side = draft.from.x + nodeW / 2 + 24;
      return `
        <path d="M ${draft.from.x + nodeW / 2} ${draft.from.y} C ${side} ${draft.from.y}, ${side} ${draft.to.y}, ${draft.to.x + nodeW / 2} ${draft.to.y}" fill="none" stroke="#5d7382" stroke-width="1.4" />
        ${label}
      `;
    }
    return `
      <line x1="${draft.x1}" y1="${draft.from.y}" x2="${draft.x2}" y2="${draft.to.y}" stroke="#5d7382" stroke-width="1.4" />
      ${label}
    `;
  }).join("");
}

function separateImpactLabels(drafts) {
  const groups = new Map();
  drafts.forEach((draft) => {
    const key = Math.round(draft.labelX);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(draft);
  });
  groups.forEach((group) => {
    group.sort((a, b) => a.labelY - b.labelY || a.text.localeCompare(b.text));
    let previous = -Infinity;
    group.forEach((draft) => {
      if (draft.labelY - previous < 16) draft.labelY = previous + 16;
      previous = draft.labelY;
    });
  });
}

function shortRel(rel) {
  const text = String(rel || "").replaceAll("_", " ").toLowerCase();
  if (text.includes("security")) return "security group";
  if (text.includes("network")) return "network interface";
  if (text.includes("subnet")) return "subnet";
  if (text.includes("vpc")) return "vpc";
  if (text.includes("role")) return "role";
  return text.replace(/^is associated with /, "").replace(/^is contained in /, "").replace(/^contains /, "");
}

function columnize(nodes, mode, edges) {
  if (mode === "impact") {
    const depths = [...new Set(nodes.map((node) => node.depth || 0))].sort((a, b) => a - b);
    const columns = depths.map((depth) => ({
      title: depth === 0 ? "FOCUS" : `HOP ${depth}`,
      nodes: nodes.filter((node) => (node.depth || 0) === depth)
        .sort((a, b) => a.label.localeCompare(b.label)),
    })).filter((column) => column.nodes.length);
    return AuditGraphLayout.orderColumnsByBarycentre(columns, edges || []);
  }
  const principals = nodes.filter((node) => node.kind === "Principal")
    .sort((a, b) => a.label.localeCompare(b.label));
  const actions = orderActions(nodes.filter((node) => node.kind === "Action"), principals, edges || []);
  const resourceNodes = nodes.filter((node) => node.kind === "Resource");
  if (mode === "overview" || !actions.length) {
    const arranged = AuditGraphLayout.arrangeGroupedColumn(resourceNodes, principals, edges || []);
    return [
      { title: "PRINCIPALS", nodes: arranged.neighbors },
      { title: "RESOURCES", nodes: arranged.resources, groups: arranged.groups },
    ].filter((column) => column.nodes.length);
  }
  const focus = resourceNodes.find((node) => node.focus);
  const related = focus ? resourceNodes.filter((node) => node.id !== focus.id) : resourceNodes;
  const arranged = AuditGraphLayout.arrangeGroupedColumn(
    focus ? related : resourceNodes,
    actions,
    (edges || []).filter((edge) => edge.rel === "ACTED_ON"),
    false,
  );
  const columns = [
    { title: "PRINCIPALS", nodes: principals },
    { title: "ACTIONS", nodes: actions },
  ];
  if (focus) {
    columns.push({ title: "RESOURCE", nodes: [focus] });
    if (arranged.resources.length) {
      columns.push({ title: "CONNECTED", nodes: arranged.resources, groups: arranged.groups });
    }
  } else {
    columns.push({ title: "RESOURCES", nodes: arranged.resources, groups: arranged.groups });
  }
  return columns.filter((column) => column.nodes.length);
}

function orderActions(actions, principals, edges) {
  const principalOf = {};
  edges.forEach((edge) => {
    if (edge.rel === "PERFORMED") principalOf[edge.dst] = edge.src;
  });
  const rank = Object.fromEntries(principals.map((node, index) => [node.id, index]));
  return actions.slice().sort((a, b) => {
    const rankDiff = (rank[principalOf[a.id]] ?? 99) - (rank[principalOf[b.id]] ?? 99);
    if (rankDiff) return rankDiff;
    return String(a.subtitle || "").localeCompare(String(b.subtitle || ""));
  });
}

function renderFindings(findings) {
  if (!findings.length) {
    els.details.innerHTML = `<p class="muted">No unusual activity in this range.</p>`;
    return;
  }
  els.details.innerHTML = `<div class="activity">${findings.map((finding) => `
    <article class="card sensitive">
      <h3>${escapeHtml(finding.eventName)}</h3>
      <div class="meta">${escapeHtml(finding.eventTime)} · ${escapeHtml(finding.principal?.label || "unknown")}</div>
      <div>
        <span class="pill">${escapeHtml(finding.kind)}</span>
        ${finding.sourceIPAddress ? `<span class="pill">${escapeHtml(finding.sourceIPAddress)}</span>` : ""}
      </div>
      <div class="meta">${escapeHtml(finding.reason)}</div>
    </article>`).join("")}</div>`;
}

function renderImpact(data) {
  const sections = [
    ["Depends on this", data.dependsOn || [], "Nothing recorded depends on this selection."],
    ["Reachable from this", data.reachable || [], "No further resources are reachable in this depth."],
    ["Principals who touched it", data.principals || [], "No principal touched this selection in the range."],
  ];
  els.details.innerHTML = sections.map(([title, items, empty]) => `
    <div class="history">
      <h2>${escapeHtml(title)}</h2>
      ${items.length ? items.map((item) => `
        <div class="card">
          <h3>${escapeHtml(item.label)}</h3>
          <div class="meta">${escapeHtml(item.props.resourceType || item.props.type || item.kind)}</div>
        </div>`).join("") : `<p class="muted">${empty}</p>`}
    </div>`).join("");
}

function renderActions(actions, emptyText) {
  if (!actions.length) {
    els.details.innerHTML = `<p class="muted">${emptyText}</p>`;
    return;
  }
  els.details.innerHTML = `<div class="activity">${actions.map(actionCard).join("")}</div>`;
}

async function renderResourceDetails(data) {
  const actions = data.actions || [];
  const asOf = state.cursor >= 0 && state.timeline[state.cursor]
    ? state.timeline[state.cursor].time
    : "";
  const history = (data.history || []).filter((item) => !asOf || timeAtOrBefore(item.capturedAt, asOf));
  const actionHtml = actions.length
    ? `<div class="activity">${actions.map(actionCard).join("")}</div>`
    : `<p class="muted">Nobody touched this resource in the selected range.</p>`;
  const historyHtml = history.length
    ? `<div class="history"><h2>Config history</h2>${history.map((item) => `
        <div class="card">
          <h3>${escapeHtml(item.capturedAt)}</h3>
          <div class="meta">${escapeHtml(item.status)}</div>
          <div class="meta">${escapeHtml(summarizeSnapshot(item.snapshot))}</div>
          <div class="meta">${escapeHtml(summarizeChanges(item.changes))}</div>
        </div>`).join("")}</div>`
    : `<div class="history"><p class="muted">No Config history recorded for this resource.</p></div>`;
  els.details.innerHTML = actionHtml + historyHtml + `<div class="diff" id="diff-panel"><p class="muted">Loading configuration diff…</p></div>`;
  await renderDiff(history);
}

async function renderDiff(history) {
  const panel = document.getElementById("diff-panel");
  if (!panel) return;
  if (history.length < 1) {
    panel.innerHTML = `<p class="muted">No snapshots to compare.</p>`;
    return;
  }
  if (!state.diffAfter || !history.some((item) => item.id === state.diffAfter) || asOfChanged(history)) {
    state.diffAfter = history[history.length - 1].id;
    state.diffBefore = history.length > 1 ? history[history.length - 2].id : "";
  }
  const params = new URLSearchParams({
    resource: els.resource.value,
    before: state.diffBefore,
    after: state.diffAfter,
  });
  const data = await getJson(`/api/diff?${params}`);
  const options = history.map((item) => (
    `<option value="${escapeHtml(item.id)}">${escapeHtml(item.capturedAt)}</option>`
  )).join("");
  const rows = (data.changes || []).map((change) => `
    <tr>
      <td class="${escapeHtml(change.change)}">${escapeHtml(change.path)}</td>
      <td>${escapeHtml(formatValue(change.before))}</td>
      <td>${escapeHtml(formatValue(change.after))}</td>
    </tr>`).join("") || `<tr><td colspan="3" class="muted">No configuration fields changed.</td></tr>`;
  panel.innerHTML = `
    <h2>Configuration diff</h2>
    <label>Before<select id="diff-before"><option value="">Start</option>${options}</select></label>
    <label>After<select id="diff-after">${options}</select></label>
    <table>
      <thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  const beforeSelect = document.getElementById("diff-before");
  const afterSelect = document.getElementById("diff-after");
  beforeSelect.value = state.diffBefore;
  afterSelect.value = state.diffAfter;
  beforeSelect.addEventListener("change", () => {
    state.diffBefore = beforeSelect.value;
    renderDiff(history);
  });
  afterSelect.addEventListener("change", () => {
    state.diffAfter = afterSelect.value;
    renderDiff(history);
  });
}

function actionCard(action) {
  const resources = (action.resources || []).map((item) => item.label).join(", ") || "No resource extracted";
  const klass = action.outcome === "failed" ? "failed" : (action.sensitive ? "sensitive" : "");
  return `
    <article class="card ${klass}">
      <h3>${escapeHtml(action.eventName)}</h3>
      <div class="meta">${escapeHtml(action.eventTime)} · ${escapeHtml(action.principal?.label || "unknown")}</div>
      <div>
        <span class="pill">${escapeHtml(action.outcome || "")}</span>
        ${action.sensitive ? '<span class="pill">sensitive</span>' : ""}
        ${action.errorCode ? `<span class="pill">${escapeHtml(action.errorCode)}</span>` : ""}
      </div>
      <div class="meta">Resources: ${escapeHtml(resources)}</div>
    </article>
  `;
}

function focusNode(id, kind) {
  if (kind === "Principal") {
    els.principal.value = id;
    state.question = "principal";
  } else if (kind === "Resource") {
    els.resource.value = id;
    state.question = "resource";
  } else {
    return;
  }
  document.querySelectorAll(".question").forEach((item) => {
    item.classList.toggle("active", item.dataset.question === state.question);
  });
  stopPlayback();
  state.cursor = -1;
  state.diffBefore = "";
  state.diffAfter = "";
  refresh();
}

function fillSelect(select, items, placeholder) {
  select.innerHTML = `<option value="">${placeholder}</option>` + items.map((item) => (
    `<option value="${escapeHtml(item.id)}">${escapeHtml(item.label)} · ${escapeHtml(item.props.resourceType || item.props.type || item.kind)}</option>`
  )).join("");
}

function filterRange() {
  const params = new URLSearchParams();
  if (els.start.value) params.set("start", fromLocalInput(els.start.value));
  if (els.end.value) params.set("end", fromLocalInput(els.end.value, true));
  return params.toString();
}

function currentRange() {
  const params = new URLSearchParams(filterRange());
  if (state.cursor >= 0 && state.timeline[state.cursor]) {
    params.set("end", state.timeline[state.cursor].time);
  }
  return params.toString();
}

function nodeColor(node) {
  if (node.outcome === "failed") return "#e07a7a";
  if (node.sensitive) return "#f0a36a";
  if (node.kind === "Principal") return "#6cb6ff";
  if (node.kind === "Action") return "#f0c36a";
  return "#7dcea0";
}

function shortLabel(value, limit = LABEL_CHARS) {
  return AuditGraphLayout.shortLabel(value, limit);
}

function asOfChanged(history) {
  if (state.cursor < 0 || !history.length) return false;
  return state.diffAfter !== history[history.length - 1].id;
}

function summarizeChanges(changes) {
  if (!changes || !changes.length) return "No configuration change from the previous snapshot.";
  return changes.map((change) => `${change.change} ${change.path}`).join("; ");
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") return "—";
  if (typeof value === "string") return value;
  if (Array.isArray(value) && value.length && value[0] && value[0].fromPort !== undefined) {
    return value.map((rule) => {
      const ports = rule.fromPort === rule.toPort
        ? `port ${rule.fromPort}`
        : `ports ${rule.fromPort}-${rule.toPort}`;
      const sources = (rule.ipRanges || []).join(", ") || "unspecified";
      return `${ports} from ${sources}`;
    }).join("; ");
  }
  return JSON.stringify(value);
}

function summarizeSnapshot(snapshot) {
  if (!snapshot) return "";
  const config = snapshot.configuration || {};
  if (config.ipPermissions) {
    return config.ipPermissions.map((rule) => {
      const ports = rule.fromPort === rule.toPort ? `port ${rule.fromPort}` : `ports ${rule.fromPort}-${rule.toPort}`;
      const sources = (rule.ipRanges || []).join(", ");
      return `${ports} from ${sources || "unspecified"}`;
    }).join("; ");
  }
  if (config.state) return `State: ${JSON.stringify(config.state)}`;
  return snapshot.name || snapshot.resourceType || "";
}

function timeValue(value) {
  const ms = Date.parse(value || "");
  return Number.isNaN(ms) ? null : ms;
}

function timeAtOrBefore(value, asOf) {
  const left = timeValue(value);
  const right = timeValue(asOf);
  if (left === null || right === null) return String(value || "") <= String(asOf || "");
  return left <= right;
}

function toLocalInput(iso) {
  return iso ? iso.replace("Z", "").slice(0, 16) : "";
}

function fromLocalInput(value, endOfMinute = false) {
  if (!value) return "";
  return endOfMinute ? `${value}:59Z` : `${value}:00Z`;
}

async function getJson(url) {
  const response = await fetch(url);
  const payload = await response.json();
  if (!response.ok) {
    throw new Error(payload.error || `Request failed: ${response.status}`);
  }
  return payload;
}

function stripThink(value) {
  return String(value || "")
    .replace(/<think\b[^>]*>[\s\S]*?<\/think>/gi, "")
    .replace(/<think\b[^>]*>[\s\S]*$/i, "")
    .replace(/<\/?think\b[^>]*>/gi, "")
    .trim();
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}
