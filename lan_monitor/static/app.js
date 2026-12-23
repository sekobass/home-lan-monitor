"use strict";

let confirmingApproval = false;
let submittingDashboard = false;
document.addEventListener("submit", (event) => {
  const form = event.target;
  let message = form.dataset.confirm;
  if (form.id === "bulk-devices" && event.submitter?.name === "action") {
    const withAP = event.submitter.value === "approve_ap";
    const approving = event.submitter.value === "approve" || withAP;
    const targets = [...document.querySelectorAll("[data-device-select]:checked")]
      .filter((input) => input.closest(".device").dataset.approved === (approving ? "0" : "1"));
    if (!targets.length) {
      event.preventDefault();
      return;
    }
    if (event.submitter.value !== "revoke_ap") {
      message = withAP ? `${targets.length} 台を一括承認し、両APへのMAC登録を申請しますか？` :
        approving ? `${targets.length} 台を一括承認しますか？` : `${targets.length} 台の承認を一括解除しますか？`;
    }
  }
  if (message) {
    confirmingApproval = true;
    try {
      if (!window.confirm(message)) event.preventDefault();
    } finally {
      confirmingApproval = false;
    }
  }
  if (!event.defaultPrevented && (message || form.closest('[data-dashboard-region="scan-actions"], .device-filters, .investigation-toolbar, .device-actions, .device-details'))) {
    submittingDashboard = true;
  }
});

function enableRefresh(checkbox, isBusy, update) {
  if (!checkbox) return;
  checkbox.parentElement.hidden = false;
  try {
    checkbox.checked = sessionStorage.getItem("lanAutoRefresh") !== "off";
  } catch {
    // Refresh remains available without storage.
  }
  checkbox.addEventListener("change", () => {
    try {
      sessionStorage.setItem("lanAutoRefresh", checkbox.checked ? "on" : "off");
    } catch {
      // Keep the choice for the current page.
    }
  });
  window.setInterval(() => {
    if (checkbox.checked && !document.hidden && !isBusy()) update();
  }, 30000);
}

function configureColumns(table, storageKey) {
  const columns = new Map([...table.querySelectorAll("[data-resize-column]")].map((handle) => {
    const key = handle.dataset.resizeColumn;
    return [key, {handle, column: table.querySelector(`col[data-column="${key}"]`)}];
  }));
  const defaults = {name: 1.35, ip: 1.05, maker: 1, model: 1};
  let weights = {...defaults};
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey) || "{}");
    for (const key of columns.keys()) if (saved[key] >= 0.6 && saved[key] <= 2.5) weights[key] = saved[key];
  } catch {
    // Width changes still work without storage.
  }
  const reset = document.querySelector("[data-reset-widths]");
  reset.hidden = false;
  const fixed = [...table.querySelectorAll("col")].filter((col) => !columns.has(col.dataset.column));
  function layout() {
    const space = table.clientWidth - fixed.reduce((sum, col) => sum + col.getBoundingClientRect().width, 0);
    const total = Object.values(weights).reduce((sum, weight) => sum + weight, 0);
    for (const [key, {column}] of columns) column.style.width = `${Math.max(0, space) * weights[key] / total}px`;
  }
  function save() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(weights));
    } catch {
      // Width preferences remain applied until navigation.
    }
  }
  reset.addEventListener("click", () => {
    weights = {...defaults};
    save();
    layout();
  });
  let dragging = null;
  for (const [key, {handle}] of columns) {
    const resize = (weight) => {
      weights[key] = Math.max(0.6, Math.min(2.5, weight));
      layout();
    };
    handle.hidden = false;
    handle.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || dragging) return;
      handle.setPointerCapture(event.pointerId);
      dragging = {id: event.pointerId, x: event.clientX, weight: weights[key]};
    });
    handle.addEventListener("pointermove", (event) => {
      if (dragging?.id === event.pointerId) resize(dragging.weight + (event.clientX - dragging.x) / 160);
    });
    handle.addEventListener("lostpointercapture", (event) => {
      if (dragging?.id !== event.pointerId) return;
      dragging = null;
      save();
    });
    handle.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home"].includes(event.key)) return;
      event.preventDefault();
      const adjustment = (event.shiftKey ? 0.2 : 0.08) * (event.key === "ArrowRight" ? 1 : -1);
      resize(event.key === "Home" ? defaults[key] : weights[key] + adjustment);
      save();
    });
  }
  layout();
  const observer = new ResizeObserver(layout);
  observer.observe(table);
  return () => dragging !== null;
}

function tablePreferences(form, storageKey) {
  const url = new URL(window.location.href);
  const fields = [...new Set([...form.elements].filter((element) => element.name).map((element) => element.name))];
  if (url.searchParams.has("table_defaults")) {
    url.searchParams.delete("table_defaults");
    window.history.replaceState(null, "", url);
    return false;
  }
  try {
    if (fields.some((field) => url.searchParams.has(field))) {
      const applied = new URLSearchParams(new FormData(form));
      for (const [key, value] of [...applied]) {
        if (!value) applied.delete(key);
      }
      localStorage.setItem(storageKey, applied.toString());
    } else {
      const saved = new URLSearchParams(localStorage.getItem(storageKey) || "");
      for (const field of fields) {
        if (saved.get(field)) url.searchParams.set(field, saved.get(field));
      }
      if (url.href !== window.location.href) {
        window.location.replace(url);
        return true;
      }
    }
  } catch {
    // The request URL still carries the current filters and order.
  }
  return false;
}

function configureDashboard(table, refresh) {
  const widthKey = "lanDeviceSummaryWidths";
  const preferencesKey = "lanDeviceTablePreferences";
  const form = document.querySelector(".device-filters");
  if (tablePreferences(form, preferencesKey)) return;

  const isResizing = configureColumns(table, widthKey);
  const reset = document.querySelector("[data-reset-display]");
  reset.hidden = false;
  reset.addEventListener("click", () => {
    try {
      localStorage.removeItem(widthKey);
      localStorage.removeItem(preferencesKey);
      sessionStorage.removeItem("lanAutoRefresh");
    } catch {
      // Load the defaults even if storage access is restricted.
    }
    window.location.assign(reset.dataset.resetDisplay);
  });

  const rows = () => [...table.querySelectorAll("[data-device-mac]")];
  function expand(row, open) {
    const button = row.querySelector(".accordion-toggle");
    button.setAttribute("aria-expanded", open);
    button.setAttribute("aria-label", `${button.dataset.name}の詳細を${open ? "折りたたむ" : "展開"}`);
    button.firstElementChild.textContent = open ? "▾" : "▸";
    document.getElementById(button.getAttribute("aria-controls")).hidden = !open;
  }
  function updateSelection() {
    const selected = rows().filter((row) => row.querySelector("[data-device-select]").checked);
    document.querySelector("[data-selection-count]").textContent = `${selected.length} 台選択`;
    for (const button of document.querySelectorAll("[data-bulk-action]")) {
      button.disabled = !selected.some((row) => {
        if (button.value === "approve" || button.value === "approve_ap") return row.dataset.approved === "0";
        if (button.value === "revoke" || button.value === "revoke_ap") return row.dataset.approved === "1";
        if (button.value === "delete") return row.dataset.deletable === "1";
        return row.dataset.investigable === "1";
      });
    }
  }
  table.addEventListener("click", (event) => {
    const button = event.target.closest(".accordion-toggle");
    if (button) expand(button.closest(".device"), button.getAttribute("aria-expanded") !== "true");
  });
  table.addEventListener("change", (event) => {
    if (event.target.matches("[data-device-select]")) updateSelection();
  });
  for (const button of document.querySelectorAll("[data-expand-all]")) {
    button.addEventListener("click", () => rows().forEach((row) => expand(row, button.dataset.expandAll === "true")));
  }
  for (const button of document.querySelectorAll("[data-select]")) {
    button.addEventListener("click", () => {
      for (const row of rows()) {
        row.querySelector("[data-device-select]").checked = button.dataset.select === "all" ||
          (button.dataset.select === "unapproved" && row.dataset.approved === "0") ||
          (button.dataset.select === "unknown-offline" && row.dataset.deleteUnknown === "1");
      }
      updateSelection();
    });
  }
  updateSelection();

  const applied = new URLSearchParams(new FormData(form)).toString();
  const isBusy = () => confirmingApproval || submittingDashboard || isResizing() ||
    document.activeElement?.closest(".device-filters, .column-resize:focus-visible, .device-actions form :focus-visible, .device-details form :focus-visible") ||
    new URLSearchParams(new FormData(form)).toString() !== applied ||
    document.querySelector(".export-options[open]");

  let requesting = false;
  enableRefresh(refresh, isBusy, async () => {
    if (requesting) return;
    requesting = true;
    try {
      const response = await fetch(window.location.href, {cache: "no-store"});
      if (!response.ok || !refresh.checked || document.hidden || isBusy()) return;
      if (response.redirected) {
        const destination = new URL(response.url);
        if (destination.origin === window.location.origin) window.location.assign(destination);
        return;
      }
      const fresh = new DOMParser().parseFromString(await response.text(), "text/html");
      if (!refresh.checked || document.hidden || isBusy()) return;
      const regions = [...document.querySelectorAll("[data-dashboard-region]")].map((current) => [
        current, fresh.querySelector(`[data-dashboard-region="${current.dataset.dashboardRegion}"]`),
      ]);
      if (regions.some(([, next]) => !next)) return;
      const state = new Map(rows().map((row) => {
        const button = row.querySelector(".accordion-toggle");
        return [row.dataset.deviceMac, {
          expanded: button.getAttribute("aria-expanded") === "true",
          mdns: row.nextElementSibling.querySelector(".device-discovery").open,
          selected: row.querySelector("[data-device-select]").checked,
        }];
      }));
      const active = document.activeElement;
      const focusSelector = active.matches(".accordion-toggle, [data-device-select]") ?
        (active.matches(".accordion-toggle") ? ".accordion-toggle" : "[data-device-select]") : null;
      const focusedMac = active.closest(".device")?.dataset.deviceMac;
      const windowPosition = [window.scrollX, window.scrollY];
      for (const [current, next] of regions) current.replaceWith(next);
      for (const row of rows()) {
        const previous = state.get(row.dataset.deviceMac);
        if (!previous) continue;
        expand(row, previous.expanded);
        row.nextElementSibling.querySelector(".device-discovery").open = previous.mdns;
        row.querySelector("[data-device-select]").checked = previous.selected;
        if (focusSelector && row.dataset.deviceMac === focusedMac) {
          row.querySelector(focusSelector).focus({preventScroll: true});
        }
      }
      updateSelection();
      window.scrollTo(...windowPosition);
    } catch {
      // Keep the current dashboard when the next snapshot is unavailable.
    } finally {
      requesting = false;
    }
  });
}

function copyWithSelection(value, button) {
  // The dashboard is usually served over plain HTTP on the LAN.
  const field = document.createElement("textarea");
  field.className = "copy-buffer";
  field.value = value;
  field.readOnly = true;
  field.tabIndex = -1;
  document.body.append(field);
  try {
    field.focus({preventScroll: true});
    field.select();
    field.setSelectionRange(0, value.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    field.remove();
    button.focus({preventScroll: true});
  }
}

const copyStatus = document.querySelector("[data-copy-status]");
if (copyStatus) {
  copyStatus.hidden = false;
  for (const button of document.querySelectorAll("[data-copy]")) {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const text = button.parentElement.querySelector("[data-copy-value]");
      const value = text.textContent;
      if (navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(value);
          copyStatus.textContent = `${button.dataset.copy}をコピーしました。`;
          return;
        } catch {
          // Try the same fallback used on HTTP.
        }
      }
      if (copyWithSelection(value, button)) {
        copyStatus.textContent = `${button.dataset.copy}をコピーしました。`;
      } else {
        const selection = window.getSelection();
        selection.selectAllChildren(text);
        copyStatus.textContent = "選択された文字を手動でコピーしてください。";
      }
    });
  }
}

const table = document.querySelector(".device-table");
const refresh = document.querySelector("[data-refresh]");
if (table) {
  configureDashboard(table, refresh);
} else if (refresh) {
  let changed = false;
  document.addEventListener("input", (event) => {
    if (event.target.closest(".filters")) changed = true;
  });
  enableRefresh(refresh, () => changed || document.activeElement?.closest("input, select, textarea, button, a"),
    () => window.location.reload());
}

const apDirectForm = document.querySelector("#ap-direct-form");
if (apDirectForm) {
  const operation = apDirectForm.elements.namedItem("desired");
  const button = apDirectForm.querySelector('button[type="submit"]');
  const updateApButton = () => {
    const removing = operation.value === "0";
    button.textContent = removing ? "削除確認へ" : "登録実行";
    button.classList.toggle("danger", removing);
    button.classList.toggle("primary", !removing);
  };
  operation.addEventListener("change", updateApButton);
  updateApButton();
}
