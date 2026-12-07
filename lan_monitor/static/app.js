"use strict";

let confirmingApproval = false;
let submittingDashboard = false;
document.addEventListener("submit", (event) => {
  const form = event.target;
  const message = form.dataset.confirm;
  if (message) {
    confirmingApproval = true;
    try {
      if (!window.confirm(message)) event.preventDefault();
    } finally {
      confirmingApproval = false;
    }
  }
  if (!event.defaultPrevented && (message || form.closest('[data-dashboard-region="scan-actions"], .device-filters, .investigation-toolbar, .device-actions'))) {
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

function configureColumns(table, scroll, storageKey) {
  let widths = {};
  try {
    const saved = JSON.parse(localStorage.getItem(storageKey) || "{}");
    if (saved && typeof saved === "object" && !Array.isArray(saved)) widths = saved;
  } catch {
    // Width changes still work without storage.
  }
  const columns = new Map([...table.querySelectorAll("col[data-column]")].map((column) => [
    column.dataset.column, {element: column, defaultWidth: Number(column.getAttribute("width"))},
  ]));
  const headings = [...table.querySelectorAll("thead th")];
  const frozen = ["approval", "online", "name"];
  const compactWidths = [76, 84, 100];
  const minimumWidths = [66, 72, 84];
  const minimumFrozenWidth = minimumWidths.reduce((sum, width) => sum + width, 0);
  const bound = (width, minimum = 84) => Math.min(600, Math.max(minimum, Math.round(width)));

  function requestedWidth(key) {
    const index = frozen.indexOf(key);
    if (Number.isFinite(widths[key])) return bound(widths[key], minimumWidths[index]);
    if (scroll.clientWidth < 600 && index >= 0) return compactWidths[index];
    return columns.get(key).defaultWidth;
  }

  function layout() {
    const desiredFrozen = frozen.map(requestedWidth);
    const desiredTotal = desiredFrozen.reduce((sum, width) => sum + width, 0);
    // Leave space for at least part of a scrolling column on compact displays.
    const frozenLimit = Math.max(minimumFrozenWidth, scroll.clientWidth - 100);
    for (const [key, column] of columns) {
      const index = frozen.indexOf(key);
      let width = requestedWidth(key);
      if (index >= 0 && desiredTotal > frozenLimit) {
        const minimum = minimumWidths[index];
        width = minimum + Math.floor(
          (width - minimum) * (frozenLimit - minimumFrozenWidth) / (desiredTotal - minimumFrozenWidth)
        );
      }
      column.element.setAttribute("width", width);
      column.element.style.width = `${width}px`;
    }
    const boxes = headings.slice(0, 3).map((heading) => heading.getBoundingClientRect());
    const offsets = boxes.map((box) => box.width);
    table.style.setProperty("--fixed-approval-width", `${offsets[0]}px`);
    table.style.setProperty("--fixed-online-width", `${offsets[1]}px`);
    scroll.style.setProperty("--fixed-table-width", `${offsets.reduce((sum, width) => sum + width, 0)}px`);
    scroll.style.setProperty("--table-heading-height", `${boxes[0].height}px`);
  }

  function saveWidths() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(widths));
    } catch {
      // The current widths remain applied until navigation.
    }
  }

  const reset = document.querySelector("[data-reset-widths]");
  reset.hidden = false;
  reset.addEventListener("click", () => {
    widths = {};
    try {
      localStorage.removeItem(storageKey);
    } catch {
      // Reset the current table even when storage is unavailable.
    }
    layout();
  });
  let activeDrags = 0;
  for (const handle of table.querySelectorAll("[data-resize-column]")) {
    const key = handle.dataset.resizeColumn;
    const setWidth = (width) => {
      widths[key] = bound(width, minimumWidths[frozen.indexOf(key)]);
      layout();
    };
    handle.hidden = false;
    let drag = null;
    handle.addEventListener("pointerdown", (event) => {
      if (event.button !== 0 || drag) return;
      handle.setPointerCapture(event.pointerId);
      drag = {pointer: event.pointerId, x: event.clientX, width: requestedWidth(key)};
      activeDrags += 1;
    });
    handle.addEventListener("pointermove", (event) => {
      if (drag?.pointer === event.pointerId) setWidth(drag.width + event.clientX - drag.x);
    });
    handle.addEventListener("lostpointercapture", (event) => {
      if (drag?.pointer !== event.pointerId) return;
      drag = null;
      activeDrags -= 1;
      saveWidths();
    });
    handle.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home"].includes(event.key)) return;
      event.preventDefault();
      if (event.key === "Home") {
        delete widths[key];
        layout();
      } else {
        const step = event.shiftKey ? 32 : 12;
        setWidth(requestedWidth(key) + (event.key === "ArrowRight" ? step : -step));
      }
      saveWidths();
    });
  }

  layout();
  if (typeof ResizeObserver === "function") {
    const observer = new ResizeObserver(layout);
    observer.observe(scroll);
  } else {
    window.addEventListener("resize", layout);
  }
  return () => activeDrags > 0;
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
  const widthKey = "lanDeviceColumnWidths";
  const preferencesKey = "lanDeviceTablePreferences";
  const form = document.querySelector(".device-filters");
  if (tablePreferences(form, preferencesKey)) return;

  const scroll = table.closest(".device-table-scroll");
  const isResizing = configureColumns(table, scroll, widthKey);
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

  const preview = document.querySelector(".cell-preview");
  table.addEventListener("click", (event) => {
    const text = event.target.closest(".cell-text, td > h3");
    if (!text || text.scrollWidth <= text.clientWidth || !preview?.showModal || preview.open) return;
    preview.querySelector("[data-cell-preview-value]").textContent = text.textContent;
    preview.showModal();
  });

  const applied = new URLSearchParams(new FormData(form)).toString();
  const isBusy = () => confirmingApproval || submittingDashboard || isResizing() ||
    document.activeElement?.closest(".device-filters, .column-resize:focus-visible, .device-actions :focus-visible") ||
    new URLSearchParams(new FormData(form)).toString() !== applied ||
    document.querySelector(".export-options[open], .cell-preview[open]");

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
      const expanded = new Set(
        [...table.querySelectorAll(".device-discovery[open]")].map((detail) => detail.closest("[data-device-mac]").dataset.deviceMac)
      );
      const selected = new Set([...table.querySelectorAll("[data-investigation-select]:checked")].map((input) => input.value));
      const focusedMac = document.activeElement?.closest(".device-discovery > summary")?.closest("[data-device-mac]")?.dataset.deviceMac;
      const windowPosition = [window.scrollX, window.scrollY];
      const tablePosition = [scroll.scrollLeft, scroll.scrollTop];
      let focusTarget;
      for (const row of fresh.querySelectorAll("[data-device-mac]")) {
        const detail = row.querySelector(".device-discovery");
        if (expanded.has(row.dataset.deviceMac)) detail.open = true;
        if (row.dataset.deviceMac === focusedMac) focusTarget = detail.querySelector("summary");
        const input = row.querySelector("[data-investigation-select]");
        if (input && !input.disabled && selected.has(input.value)) input.checked = true;
      }
      for (const [current, next] of regions) current.replaceWith(next);
      focusTarget?.focus({preventScroll: true});
      scroll.scrollTo(...tablePosition);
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
