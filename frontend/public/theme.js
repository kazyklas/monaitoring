// Apply a saved theme before first paint. A file of its own, because the Content-Security-
// Policy refuses scripts inside the page.
try {
  const theme = localStorage.getItem("monaitoring.theme");
  if (theme) document.documentElement.dataset.theme = theme;
} catch {
  /* storage blocked: follow the system */
}
