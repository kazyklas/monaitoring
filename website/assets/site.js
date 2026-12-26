// monaitoring website: theme toggle, mobile menu, tabs, copy buttons, light syntax
// colouring, and the docs: the list on the left (from docs-nav.js), search, scrollspy.
// No dependencies.
(() => {
  const root = document.documentElement;
  const KEY = "monaitoring-site.theme";

  // ---- Theme ----
  // <picture> only knows the theme of the system: make its light sources follow ours.
  const pictures = () => {
    document.querySelectorAll("source[data-light]").forEach((s) => {
      s.media = current() === "light" ? s.dataset.width || "all" : "not all";
    });
  };
  const themeBtn = document.querySelector("[data-theme-toggle]");
  const current = () =>
    root.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  pictures();
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = current() === "dark" ? "light" : "dark";
      root.dataset.theme = next;
      pictures();
      try {
        localStorage.setItem(KEY, next);
      } catch {}
    });
  }

  // ---- Mobile menu ----
  const menuBtn = document.querySelector("[data-menu]");
  const nav = document.querySelector(".nav");
  if (menuBtn && nav) {
    menuBtn.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
    nav.addEventListener("click", (e) => {
      if (e.target.closest("a")) nav.classList.remove("open");
    });
  }

  // ---- Syntax colouring (comments, YAML/Nix keys, strings, numbers) ----
  const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  function colourLine(line, lang) {
    let code = line;
    let comment = "";
    const m = /(^|\s)(#.*)$/.exec(line);
    if (m && lang !== "caddy") {
      code = line.slice(0, m.index + m[1].length);
      comment = m[2];
    }
    let out = esc(code);
    // Strings and numbers first: the spans added below must not be re-matched.
    if (lang === "yaml" || lang === "nix" || lang === "json") {
      out = out.replace(/"([^"]*)"/g, '<span class=tok-s>"$1"</span>');
      out = out.replace(/(:\s|=\s|\[|,\s)(-?\d+(?:\.\d+)?)(?=[\s,\]};]|$)/g, '$1<span class=tok-n>$2</span>');
    }
    if (lang === "yaml") {
      out = out.replace(/^(\s*(?:- )?)([A-Za-z_][\w.-]*)(:)(?=\s|$)/, '$1<span class=tok-k>$2</span>$3');
      out = out.replace(/(\{|,\s)([A-Za-z_][\w.-]*)(:)(?=\s)/g, '$1<span class=tok-k>$2</span>$3');
    } else if (lang === "nix") {
      out = out.replace(/(^|\s|\{\s)([A-Za-z_][\w.-]*)(\s=)/g, '$1<span class=tok-k>$2</span>$3');
    }
    if (comment) out += `<span class=tok-c>${esc(comment)}</span>`;
    return out;
  }
  document.querySelectorAll("pre[data-lang]").forEach((pre) => {
    const lang = pre.dataset.lang;
    if (!["yaml", "nix", "sh", "json"].includes(lang)) return;
    const text = pre.textContent;
    pre.innerHTML = text
      .split("\n")
      .map((l) => colourLine(l, lang))
      .join("\n");
  });

  // ---- Copy buttons ----
  const copyIcon =
    '<svg class="icon" viewBox="0 0 24 24"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
  function makeCopy(getText) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "copy";
    b.innerHTML = copyIcon + "<span>Copy</span>";
    b.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(getText());
        b.classList.add("done");
        b.lastChild.textContent = "Copied";
        setTimeout(() => {
          b.classList.remove("done");
          b.lastChild.textContent = "Copy";
        }, 1600);
      } catch {}
    });
    return b;
  }
  document.querySelectorAll(".code").forEach((block) => {
    const pre = block.querySelector("pre");
    if (!pre) return;
    const head = block.querySelector(".code-head");
    const btn = makeCopy(() => pre.textContent);
    if (head) head.appendChild(btn);
    else {
      btn.classList.add("copy-float");
      block.appendChild(btn);
    }
  });
  document.querySelectorAll("[data-copy]").forEach((el) => {
    el.appendChild(makeCopy(() => el.dataset.copy));
  });

  // ---- Tabs ----
  document.querySelectorAll(".tabs").forEach((tabs) => {
    const buttons = [...tabs.querySelectorAll('[role="tab"]')];
    const select = (btn) => {
      buttons.forEach((b) => {
        const on = b === btn;
        b.setAttribute("aria-selected", String(on));
        b.tabIndex = on ? 0 : -1;
        document.getElementById(b.getAttribute("aria-controls")).hidden = !on;
      });
    };
    buttons.forEach((b, i) => {
      b.addEventListener("click", () => select(b));
      b.addEventListener("keydown", (e) => {
        const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
        if (!d) return;
        const n = buttons[(i + d + buttons.length) % buttons.length];
        select(n);
        n.focus();
      });
    });
  });

  // ---- Tables ----
  // A table that is wider than a phone is shown as a list: a block for each row, with the
  // heading of the column in front of every cell but the first.
  const phone = matchMedia("(max-width: 640px)");
  const widths = new WeakMap();
  const fit = (wrap) => {
    const width = wrap.clientWidth;
    if (widths.get(wrap) === width) return; // only its height changed
    widths.set(wrap, width);
    wrap.classList.remove("as-list");
    wrap.classList.toggle("as-list", phone.matches && wrap.scrollWidth > width);
  };
  // Also when the phone is turned, or a closed part with a table is opened.
  const resized = new ResizeObserver((changes) => changes.forEach(({ target }) => fit(target)));
  document.querySelectorAll(".table-wrap").forEach((wrap) => {
    const heads = [...wrap.querySelectorAll("th")].map((th) => th.textContent);
    wrap.querySelectorAll("tbody tr").forEach((tr) => {
      [...tr.cells].slice(1).forEach((td, i) => {
        if (heads[i + 1]) td.dataset.head = heads[i + 1];
      });
    });
    fit(wrap);
    resized.observe(wrap);
  });

  // ---- Docs: the list on the left, heading anchors, search, before and after ----
  const side = document.querySelector(".docs-side");
  const content = document.querySelector(".docs-content");
  if (side && content && window.DOCS_NAV) {
    const make = (tag, props = {}, ...children) => {
      const el = Object.assign(document.createElement(tag), props);
      el.append(...children);
      return el;
    };
    const pages = window.DOCS_NAV.flatMap(([, list]) => list);
    const here = location.pathname.replace(/index\.html$/, "").replace(/\/?$/, "/");

    // Headings without an id of their own get one from their words, so that the search can
    // go to them. The same function runs on this page and on the pages that the search reads.
    const nameHeadings = (main) => {
      const used = new Set([...main.querySelectorAll("[id]")].map((el) => el.id));
      main.querySelectorAll("h2:not([id]), h3:not([id]), h4:not([id])").forEach((h) => {
        const words = h.textContent.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        let id = "h-" + words.slice(0, 80);
        for (let n = 2; used.has(id); n++) id = `h-${words.slice(0, 80)}-${n}`;
        used.add(id);
        h.id = id;
      });
    };

    // The headings of this page, read before the "#" links are added to them.
    const headings = [...content.querySelectorAll("h2[id], h3[id]")].map((h) => ({
      h,
      text: h.textContent,
    }));
    headings.forEach(({ h }) => {
      h.appendChild(make("a", { href: "#" + h.id, className: "anchor", textContent: "#", ariaLabel: "Link to this section" }));
    });
    nameHeadings(content);

    // An address whose topic has moved goes on to its page. The map is loaded only for this.
    const follow = (id) => {
      const go = () => {
        const page = Object.hasOwn(window.DOCS_IDS, id) ? window.DOCS_IDS[id] : here;
        if (page !== here) location.replace(page + "#" + id);
      };
      if (window.DOCS_IDS) go();
      else document.head.append(make("script", { src: "/assets/docs-ids.js", onload: go }));
    };

    // A target inside a closed tab or <details> is opened before it is shown.
    const reveal = () => {
      const id = location.hash.slice(1);
      const target = document.getElementById(id);
      if (!target) {
        if (id) follow(id);
        return;
      }
      const panel = target.closest('[role="tabpanel"][hidden]');
      if (panel) document.querySelector(`[role="tab"][aria-controls="${panel.id}"]`)?.click();
      const details = target.closest("details");
      if (details) details.open = true;
      if (panel || details || target.id.startsWith("h-")) target.scrollIntoView();
    };
    addEventListener("hashchange", reveal);
    reveal();

    // ---- The list ----
    const search = make("input", { type: "search", className: "docs-search", placeholder: "Search the docs…", ariaLabel: "Search the docs" });
    const status = make("p", { className: "docs-status" });
    status.setAttribute("role", "status");
    const results = make("ul", { className: "docs-results" });
    const list = make("div");
    const spied = new Map();
    for (const [group, entries] of window.DOCS_NAV) {
      const ul = make("ul");
      for (const [url, name] of entries) {
        const link = make("a", { href: url, textContent: name });
        const li = make("li", {}, link);
        if (url === here) {
          link.className = "current";
          link.setAttribute("aria-current", "page");
          if (headings.length) {
            const own = make("ul");
            for (const { h, text } of headings) {
              const a = make("a", { href: "#" + h.id, textContent: text, className: h.tagName.toLowerCase() });
              spied.set(h, a);
              own.append(make("li", {}, a));
            }
            li.append(own);
          }
        }
        ul.append(li);
      }
      list.append(make("h5", { textContent: group }), ul);
    }
    side.replaceChildren(search, status, results, list);
    // The open page and its headings are in view, also when it is low in the list.
    const current = list.querySelector("a.current");
    if (current) list.scrollTop = current.getBoundingClientRect().top - list.getBoundingClientRect().top - 40;

    const toggle = document.querySelector(".docs-toggle");
    toggle?.addEventListener("click", () => {
      const open = side.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
    side.addEventListener("click", (e) => {
      if (!e.target.closest("a")) return;
      side.classList.remove("open");
      toggle?.setAttribute("aria-expanded", "false");
    });

    // ---- "You are here" ----
    let active = null;
    const spy = () => {
      let cur = null;
      for (const h of spied.keys()) {
        if (h.getBoundingClientRect().top < 140) cur = h;
        else break;
      }
      if (cur !== active) {
        active = cur;
        spied.forEach((a, h) => a.classList.toggle("active", h === active));
      }
    };
    addEventListener("scroll", spy, { passive: true });
    spy();

    // ---- Before and after ----
    const at = pages.findIndex(([url]) => url === here);
    if (at >= 0) {
      const pager = make("nav", { className: "docs-pager", ariaLabel: "Pages before and after" });
      if (at > 0) pager.append(make("a", { href: pages[at - 1][0], rel: "prev", textContent: "← " + pages[at - 1][1] }));
      if (at + 1 < pages.length) pager.append(make("a", { href: pages[at + 1][0], rel: "next", textContent: pages[at + 1][1] + " →" }));
      content.append(pager);
    }

    // ---- Search in all pages: they are loaded at the first letter, once ----
    const clean = (text) => text.replace(/\s+/g, " ").trim();
    const sectionsOf = (html, url, page) => {
      const main = new DOMParser().parseFromString(html, "text/html").querySelector(".docs-content");
      nameHeadings(main);
      const found = [];
      let cur = null;
      const blocks = "p, li, tr, pre, figcaption";
      main.querySelectorAll("h1, h2, h3, h4, " + blocks).forEach((el) => {
        if (/^H\d$/.test(el.tagName)) {
          cur = { href: el.id ? `${url}#${el.id}` : url, page, title: clean(el.textContent), text: [] };
          found.push(cur);
        } else if (cur && !el.parentElement.closest(blocks)) {
          const parts = el.tagName === "TR" ? [...el.children] : [el];
          cur.text.push(parts.map((part) => part.textContent).join(" "));
        }
      });
      return found.map((s) => ({ ...s, text: clean(s.text.join(" ")) }));
    };
    let loading = null;
    const load = () =>
      (loading ??= Promise.all(
        pages.map(async ([url, name]) => {
          const answer = await fetch(url);
          if (!answer.ok) throw new Error(`${url}: ${answer.status}`);
          return sectionsOf(await answer.text(), url, name);
        }),
      ).then(
        (all) => all.flat(),
        (error) => {
          loading = null; // the next letter tries again
          throw error;
        },
      ));
    const show = async () => {
      const q = clean(search.value).toLowerCase();
      list.hidden = q !== "";
      results.replaceChildren();
      status.textContent = q ? "Searching…" : "";
      if (!q) return;
      let sections;
      try {
        sections = await load();
      } catch {
        status.textContent = "The pages could not be loaded. Check the connection and type again.";
        return;
      }
      if (q !== clean(search.value).toLowerCase()) return; // there is a newer letter
      // First a heading with all the words, then the words as they were typed, then anywhere.
      const typed = q.split(" ");
      const rank = ({ title, text }) => {
        const all = `${title} ${text}`.toLowerCase();
        if (typed.every((word) => title.toLowerCase().includes(word))) return 0;
        if (all.includes(q)) return 1;
        return typed.every((word) => all.includes(word)) ? 2 : 3;
      };
      const hits = sections.filter((s) => rank(s) < 3).sort((a, b) => rank(a) - rank(b)).slice(0, 10);
      results.replaceChildren(
        ...hits.map((s) => {
          const found = [q, ...typed].map((word) => s.text.toLowerCase().indexOf(word)).find((i) => i >= 0) ?? 0;
          const from = Math.max(found - 40, 0);
          const words = (from ? "…" : "") + s.text.slice(from, found + 80) + (found + 80 < s.text.length ? "…" : "");
          return make("li", {}, make("a", { href: s.href },
            make("b", { textContent: s.title }),
            make("small", { textContent: s.page }),
            make("span", { textContent: words }),
          ));
        }),
      );
      status.textContent = hits.length ? "" : "Nothing found";
    };
    search.addEventListener("input", show);
    side.addEventListener("keydown", (e) => {
      const links = [...results.querySelectorAll("a")];
      const i = links.indexOf(document.activeElement);
      if (i < 0 && e.target !== search) return;
      if (e.key === "ArrowDown" && links.length) {
        e.preventDefault();
        links[Math.min(i + 1, links.length - 1)].focus();
      } else if (e.key === "ArrowUp" && i >= 0) {
        e.preventDefault();
        (i ? links[i - 1] : search).focus();
      } else if (e.key === "Enter" && e.target === search && links.length) {
        e.preventDefault();
        links[0].click();
      } else if (e.key === "Escape") {
        e.preventDefault();
        search.value = "";
        search.focus();
        show();
      }
    });
  }
})();
