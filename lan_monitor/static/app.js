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
        !document.querySelector(".device-discovery[open]")) {
      window.location.reload();
    }
  }, 30000);
}
