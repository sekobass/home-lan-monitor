"use strict";
// Only poll the read-only rendered page; never repeat an operation POST.
const statusPanel = document.querySelector("[data-wifi-refresh]");
if (statusPanel) {
  const delay = Number(statusPanel.dataset.wifiRefresh);
  let interacting = false;
  let submitting = false;
  statusPanel.addEventListener("change", () => { interacting = true; });
  statusPanel.addEventListener("input", () => { interacting = true; });
  statusPanel.addEventListener("focusin", (event) => { if (event.target.matches("input:not([type=hidden]), select")) interacting = true; });
  statusPanel.addEventListener("submit", () => { submitting = true; });
  if (delay > 0) {
    window.setTimeout(() => {
      if (!submitting && !interacting) window.location.reload();
    }, delay * 1000);
  }
}
