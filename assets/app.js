(() => {
  "use strict";

  const root = document.documentElement;
  const search = document.getElementById("search");
  const clearSearch = document.getElementById("clearSearch");
  const noResultsClear = document.getElementById("noResultsClear");
  const searchStatus = document.getElementById("searchStatus");
  const searchHint = document.getElementById("searchHint");
  const noResults = document.getElementById("noResults");
  const themeToggle = document.getElementById("themeToggle");
  const resetChecklist = document.getElementById("resetChecklist");
  const navToggle = document.getElementById("navToggle");
  const navigation = document.getElementById("navigation");
  const filterButtons = Array.from(document.querySelectorAll("[data-filter]"));
  const documents = Array.from(document.querySelectorAll(".doc-section"));
  const navCards = Array.from(document.querySelectorAll(".nav-card"));
  const searchUnits = Array.from(document.querySelectorAll(".search-unit"));
  const checklistInputs = Array.from(document.querySelectorAll(".task input[type=checkbox]"));
  const checklistKey = "sentinel-kql-mitre-checklist-v1";
  const themeKey = "sentinel-kql-mitre-theme-v1";
  let activeFilter = "all";

  if (window.matchMedia("(max-width: 860px)").matches) {
    navigation.classList.add("collapsed");
    navToggle.setAttribute("aria-expanded", "false");
    navToggle.textContent = "Expand";
  }

  const normalize = (value) => (value || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/att&ck/g, "attack attck mitre att ck")
    .replace(/&/g, " and ")
    .replace(/[^a-z0-9.]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  documents.forEach((documentSection) => {
    documentSection.dataset.searchText = normalize(documentSection.textContent);
  });
  searchUnits.forEach((unit) => {
    unit.dataset.searchText = normalize(unit.textContent);
  });
  navCards.forEach((card) => {
    card.dataset.searchText = normalize(card.textContent);
    const href = card.getAttribute("href") || "";
    const target = href.startsWith("#")
      ? document.getElementById(decodeURIComponent(href.slice(1)))
      : null;
    card._document = target ? target.closest(".doc-section") : null;
  });

  const applySearch = () => {
    const terms = normalize(search.value).split(" ").filter(Boolean);
    let visibleDocuments = 0;
    let visibleUnits = 0;

    documents.forEach((documentSection) => {
      const categoryMatch = activeFilter === "all" || documentSection.dataset.category === activeFilter;
      const units = Array.from(documentSection.querySelectorAll(".search-unit"));
      let unitMatches = 0;

      units.forEach((unit) => {
        const match = terms.length === 0 || terms.every((term) => unit.dataset.searchText.includes(term));
        unit.classList.toggle("hidden", !match);
        if (match) {
          unitMatches += 1;
        }
      });

      const wholeDocumentMatch = terms.length === 0
        || terms.every((term) => documentSection.dataset.searchText.includes(term));
      const contentMatch = units.length
        ? (terms.length === 0 || unitMatches > 0)
        : wholeDocumentMatch;
      const show = categoryMatch && contentMatch;
      documentSection.classList.toggle("hidden", !show);
      if (show) {
        visibleDocuments += 1;
        visibleUnits += unitMatches;
      }
    });

    navCards.forEach((card) => {
      const show = card._document && !card._document.classList.contains("hidden");
      card.classList.toggle("hidden", !show);
    });

    const searching = terms.length > 0;
    clearSearch.hidden = !searching;
    document.querySelector(".search-shortcut").hidden = searching;
    noResults.hidden = visibleDocuments !== 0;
    searchStatus.textContent = searching
      ? `Found ${visibleUnits} matching sections in ${visibleDocuments} documents.`
      : activeFilter === "all"
        ? "Showing the complete reference."
        : `Showing ${activeFilter === "guide" ? "field guides" : "ATT&CK hunts"}.`;
    searchHint.textContent = searching ? "All search terms must match a section." : "Press / to search · Esc to clear";
  };

  const clear = () => {
    search.value = "";
    applySearch();
    search.focus();
  };

  search.addEventListener("input", applySearch);
  search.addEventListener("search", applySearch);
  clearSearch.addEventListener("click", clear);
  noResultsClear.addEventListener("click", clear);
  document.addEventListener("keydown", (event) => {
    const tag = event.target && event.target.tagName;
    const typing = tag === "INPUT" || tag === "TEXTAREA" || event.target?.isContentEditable;
    if (event.key === "/" && !typing) {
      event.preventDefault();
      search.focus();
    }
    if (event.key === "Escape" && search.value) clear();
  });

  filterButtons.forEach((button) => {
    button.addEventListener("click", () => {
      activeFilter = button.dataset.filter;
      filterButtons.forEach((candidate) => {
        const selected = candidate === button;
        candidate.classList.toggle("active", selected);
        candidate.setAttribute("aria-pressed", String(selected));
      });
      applySearch();
    });
  });

  const preferredTheme = () => {
    let saved = null;
    try { saved = localStorage.getItem(themeKey); }
    catch (_) { /* Fall back to the system preference. */ }
    if (saved === "dark" || saved === "light") return saved;
    return window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  };
  const setTheme = (theme) => {
    root.dataset.theme = theme;
    themeToggle.setAttribute("aria-label", `Switch to ${theme === "dark" ? "light" : "dark"} theme`);
    themeToggle.title = `Switch to ${theme === "dark" ? "light" : "dark"} theme`;
  };
  setTheme(preferredTheme());
  themeToggle.addEventListener("click", () => {
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    try { localStorage.setItem(themeKey, next); }
    catch (_) { /* Theme still changes for this page view. */ }
    setTheme(next);
  });

  navToggle.addEventListener("click", () => {
    const collapsed = navigation.classList.toggle("collapsed");
    navToggle.setAttribute("aria-expanded", String(!collapsed));
    navToggle.textContent = collapsed ? "Expand" : "Collapse";
  });

  const loadChecklist = () => {
    try { return JSON.parse(localStorage.getItem(checklistKey) || "{}"); }
    catch (_) { return {}; }
  };
  const checklistState = loadChecklist();
  const stableHash = (value) => {
    let hash = 2166136261;
    for (let index = 0; index < value.length; index += 1) {
      hash ^= value.charCodeAt(index);
      hash = Math.imul(hash, 16777619);
    }
    return (hash >>> 0).toString(16).padStart(8, "0");
  };
  checklistInputs.forEach((input, index) => {
    const label = normalize(input.closest("label")?.textContent || `item-${index}`);
    const id = `v1:${stableHash(label)}`;
    input.dataset.checkId = id;
    if (Object.prototype.hasOwnProperty.call(checklistState, id)) input.checked = Boolean(checklistState[id]);
    input.addEventListener("change", () => {
      const state = {};
      checklistInputs.forEach((candidate) => { state[candidate.dataset.checkId] = candidate.checked; });
      try { localStorage.setItem(checklistKey, JSON.stringify(state)); }
      catch (_) { /* The checklist remains usable for this page view. */ }
    });
  });
  resetChecklist.addEventListener("click", () => {
    checklistInputs.forEach((input) => { input.checked = false; });
    try { localStorage.removeItem(checklistKey); }
    catch (_) { /* Ignore storage restrictions. */ }
  });

  document.addEventListener("click", async (event) => {
    const button = event.target.closest(".copy-button");
    if (!button) return;
    const code = button.closest(".code-card")?.querySelector("pre code");
    if (!code) return;
    const value = code.textContent;
    try {
      await navigator.clipboard.writeText(value);
    } catch (_) {
      const area = document.createElement("textarea");
      area.value = value;
      area.style.cssText = "position:fixed;opacity:0;pointer-events:none";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    const original = button.textContent;
    button.textContent = "Copied";
    button.classList.add("copied");
    window.setTimeout(() => {
      button.textContent = original;
      button.classList.remove("copied");
    }, 1300);
  });

  const revealHashTarget = () => {
    document.querySelectorAll(".hash-target").forEach((item) => item.classList.remove("hash-target"));
    if (!location.hash) return;
    const target = document.getElementById(decodeURIComponent(location.hash.slice(1)));
    if (!target) return;
    const unit = target.closest(".search-unit");
    if (unit) unit.classList.add("hash-target");
    target.closest("details")?.setAttribute("open", "");
  };
  window.addEventListener("hashchange", revealHashTarget);
  revealHashTarget();

  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (!entry.isIntersecting) return;
      navCards.forEach((card) => card.classList.toggle("active", card._document === entry.target));
    });
  }, { rootMargin: "-18% 0px -70% 0px", threshold: 0 });
  documents.forEach((section) => observer.observe(section));

  applySearch();
})();
