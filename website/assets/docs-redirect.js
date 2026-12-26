// Only on /docs/: an old address like /docs/#notifiers goes on to the page of its topic.
// location.replace keeps the "back" button working. The map is written by scripts/check_docs.py.
(() => {
  const go = () => {
    const id = location.hash.slice(1);
    if (Object.hasOwn(window.DOCS_IDS, id)) location.replace(window.DOCS_IDS[id] + "#" + id);
  };
  addEventListener("hashchange", go);
  go();
})();
