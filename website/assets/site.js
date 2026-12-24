// monaitoring website: theme toggle, mobile menu, tabs, copy buttons, light syntax
// colouring, and the docs sidebar (filter + scrollspy). No dependencies.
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

  // ---- Docs: heading anchors, sidebar filter, scrollspy ----
  const side = document.querySelector(".docs-side");
  if (side) {
    document.querySelectorAll(".docs-content h2[id], .docs-content h3[id]").forEach((h) => {
      const a = document.createElement("a");
      a.href = "#" + h.id;
      a.className = "anchor";
      a.textContent = "#";
      a.setAttribute("aria-label", "Link to this section");
      h.appendChild(a);
    });

    const toggle = document.querySelector(".docs-toggle");
    if (toggle) {
      toggle.addEventListener("click", () => {
        const open = side.classList.toggle("open");
        toggle.setAttribute("aria-expanded", String(open));
      });
    }

    const search = side.querySelector(".docs-search");
    const items = [...side.querySelectorAll("li")];
    if (search) {
      search.addEventListener("input", () => {
        const q = search.value.trim().toLowerCase();
        items.forEach((li) => {
          const a = li.querySelector("a");
          const href = a && a.getAttribute("href");
          const target = href && href.startsWith("#") && document.querySelector(href);
          const hay = (li.textContent + " " + (target ? target.parentElement.textContent : "")).toLowerCase();
          li.hidden = q !== "" && !hay.includes(q);
        });
      });
    }

    const links = new Map();
    side.querySelectorAll('a[href^="#"]').forEach((a) => links.set(a.getAttribute("href").slice(1), a));
    const targets = [...links.keys()].map((id) => document.getElementById(id)).filter(Boolean);
    let active = null;
    const spy = () => {
      let cur = targets[0];
      for (const t of targets) {
        if (t.getBoundingClientRect().top < 140) cur = t;
        else break;
      }
      if (cur && cur.id !== active) {
        active = cur.id;
        links.forEach((a, id) => a.classList.toggle("active", id === active));
      }
    };
    addEventListener("scroll", spy, { passive: true });
    spy();
  }
})();
