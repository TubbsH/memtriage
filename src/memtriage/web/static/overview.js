// Client-side filtering of the ranked findings table: text search, severity cards,
// and the "show unflagged" toggle. No data leaves the page.
(function () {
  const rows = Array.from(document.querySelectorAll("#findings tbody tr"));
  const search = document.getElementById("search");
  const showClean = document.getElementById("show-clean");
  const empty = document.getElementById("empty");
  const cards = Array.from(document.querySelectorAll("[data-sev-filter]"));
  let severity = null;

  function apply() {
    const q = search.value.trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      const clean = row.dataset.score === "0";
      const visible =
        (showClean.checked || !clean) &&
        (!severity || row.dataset.sev === severity) &&
        (!q || row.dataset.text.includes(q));
      row.hidden = !visible;
      if (visible) shown++;
    }
    empty.hidden = shown !== 0;
  }

  cards.forEach((card) =>
    card.addEventListener("click", () => {
      severity = severity === card.dataset.sevFilter ? null : card.dataset.sevFilter;
      cards.forEach((c) => c.classList.toggle("on", c.dataset.sevFilter === severity));
      apply();
    })
  );
  search.addEventListener("input", apply);
  showClean.addEventListener("change", apply);
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== search) {
      e.preventDefault();
      search.focus();
    }
  });
  apply();
})();
