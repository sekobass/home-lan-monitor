"use strict";

document.addEventListener("submit", (event) => {
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
  }
});

const refresh = document.querySelector("[data-refresh]");
if (refresh) {
  let formChanged = false;
  refresh.parentElement.hidden = false;
  try {
    refresh.checked = sessionStorage.getItem("lanAutoRefresh") !== "off";
  } catch {
    // Automatic refresh still works if the browser disables storage.
  }
  refresh.addEventListener("change", () => {
    try {
      sessionStorage.setItem("lanAutoRefresh", refresh.checked ? "on" : "off");
    } catch {
      // Keep the selection for the current page.
    }
  });
  document.addEventListener("input", (event) => {
    if (event.target.closest(".filters")) {
      formChanged = true;
    }
  });
  window.setInterval(() => {
    if (refresh.checked && !document.hidden && !formChanged &&
        !document.activeElement.closest("input, select, textarea, button, a") &&
        !document.querySelector(".device-discovery[open], .export-options[open]")) {
      window.location.reload();
    }
  }, 30000);
}

const table = document.querySelector(".device-table");
if (table) {
  const storageKey = "lanDeviceColumnWidths";
  let widths = {};
  try {
    widths = JSON.parse(localStorage.getItem(storageKey) || "{}") || {};
  } catch {
    // Column resizing is still available without storage.
  }
  if (typeof widths !== "object" || Array.isArray(widths)) widths = {};
  const columns = new Map([...table.querySelectorAll("col[data-column]")].map((column) => [column.dataset.column, column]));
  for (const handle of table.querySelectorAll("[data-resize-column]")) {
    const key = handle.dataset.resizeColumn;
    const column = columns.get(key);
    const defaultWidth = Number(column.getAttribute("width"));
    const setWidth = (width) => {
      column.setAttribute("width", Math.min(600, Math.max(84, Math.round(width))));
    };
    const saveWidth = () => {
      widths[key] = Number(column.getAttribute("width"));
      try {
        localStorage.setItem(storageKey, JSON.stringify(widths));
      } catch {
        // The width stays in effect for this page.
      }
    };
    if (Number.isFinite(widths[key])) {
      setWidth(widths[key]);
    }
    handle.hidden = false;
    let drag = null;
    handle.addEventListener("pointerdown", (event) => {
      if (event.button !== 0) return;
      drag = {pointer: event.pointerId, x: event.clientX, width: Number(column.getAttribute("width"))};
      handle.setPointerCapture(event.pointerId);
    });
    handle.addEventListener("pointermove", (event) => {
      if (drag?.pointer === event.pointerId) setWidth(drag.width + event.clientX - drag.x);
    });
    handle.addEventListener("lostpointercapture", (event) => {
      if (drag?.pointer !== event.pointerId) return;
      drag = null;
      saveWidth();
    });
    handle.addEventListener("keydown", (event) => {
      if (!["ArrowLeft", "ArrowRight", "Home"].includes(event.key)) return;
      event.preventDefault();
      const step = event.shiftKey ? 32 : 12;
      const width = Number(column.getAttribute("width"));
      setWidth(event.key === "Home" ? defaultWidth : width + (event.key === "ArrowRight" ? step : -step));
      saveWidth();
    });
  }
}
