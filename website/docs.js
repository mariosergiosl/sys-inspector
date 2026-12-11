/* ============================================================================
 * FILE: website/docs.js
 * DESCRIPTION: Zero-dependency XSS-safe Markdown documentation viewer for
 *              Sys-Inspector GitHub Pages. Supports bilingual manual pairing
 *              (EN / PT-BR), relative SVG diagram resolution, internal .md
 *              routing, code copy buttons, auto-TOC and GitHub Release PDF
 *              download links.
 * AUTHOR: Mario Luz (Sys-Inspector Project)
 * LICENSE: AGPL-3.0-only
 * ============================================================================ */

(function () {
  "use strict";

  var REPO_BLOB = "https://github.com/mariosergiosl/sys-inspector/blob/main/docs/";
  var REPO_RAW = "https://raw.githubusercontent.com/mariosergiosl/sys-inspector/main/docs/";
  var RELEASES_URL = "https://github.com/mariosergiosl/sys-inspector/releases/latest";

  var MANUALS = [
    {
      id: "quick-start",
      en: "en/quick-start.md",
      pt: "pt-BR/inicio-rapido.md",
      title_en: "01. Quick Start",
      title_pt: "01. In\u00edcio R\u00e1pido",
      pdf: false
    },
    {
      id: "installation",
      en: "en/installation-configuration-guide.md",
      pt: "pt-BR/manual-instalacao-configuracao.md",
      title_en: "02. Installation & Configuration",
      title_pt: "02. Instala\u00e7\u00e3o e Configura\u00e7\u00e3o",
      pdf: true
    },
    {
      id: "report-interface",
      en: "en/report-interface.md",
      pt: "pt-BR/interface-do-relatorio.md",
      title_en: "03. Report Interface",
      title_pt: "03. Interface do Relat\u00f3rio",
      pdf: true
    },
    {
      id: "reporting-engine",
      en: "en/reporting-engine.md",
      pt: "pt-BR/motor-de-relatorios.md",
      title_en: "04. Reporting Engine",
      title_pt: "04. Motor de Relat\u00f3rios",
      pdf: true
    },
    {
      id: "forensic-methodology",
      en: "en/forensic-methodology-and-capture.md",
      pt: "pt-BR/metodologia-forense-e-captura.md",
      title_en: "05. Forensic Methodology & Custody",
      title_pt: "05. Metodologia Forense e Cust\u00f3dia",
      pdf: true
    },
    {
      id: "security-auditing",
      en: "en/security-and-auditing.md",
      pt: "pt-BR/seguranca-e-auditoria.md",
      title_en: "06. Security & Auditing",
      title_pt: "06. Seguran\u00e7a e Auditoria",
      pdf: true
    },
    {
      id: "standards-compliance",
      en: "en/standards-compliance.md",
      pt: "pt-BR/conformidade-normas.md",
      title_en: "07. Standards & Compliance",
      title_pt: "07. Conformidade e Normas",
      pdf: true
    },
    {
      id: "api-integrations",
      en: "en/api-and-integrations.md",
      pt: "pt-BR/api-e-integracoes.md",
      title_en: "08. Public API & Integrations",
      title_pt: "08. API P\u00fablica e Integra\u00e7\u00f5es",
      pdf: false
    },
    {
      id: "adr",
      en: "en/architecture-decisions.md",
      pt: "pt-BR/decisoes-de-arquitetura.md",
      title_en: "09. Architecture Decisions (ADR)",
      title_pt: "09. Decis\u00f5es de Arquitetura (ADR)",
      pdf: false
    },
    {
      id: "teams-use-cases",
      en: "en/teams-and-use-cases.md",
      pt: "pt-BR/equipes-e-casos-de-uso.md",
      title_en: "10. Security Teams & Use Cases",
      title_pt: "10. Equipes e Casos de Uso",
      pdf: true
    },
    {
      id: "infrastructure-sizing",
      en: "en/infrastructure-requirements-and-sizing.md",
      pt: "pt-BR/infraestrutura-requisitos-e-dimensionamento.md",
      title_en: "11. Infrastructure & Sizing",
      title_pt: "11. Infraestrutura e Dimensionamento",
      pdf: true
    },
    {
      id: "test-matrix",
      en: "en/test-matrix.md",
      pt: "pt-BR/matriz-de-testes.md",
      title_en: "12. Test Matrix (13 Distros)",
      title_pt: "12. Matriz de Testes (13 Distros)",
      pdf: false
    },
    {
      id: "operator-manual",
      en: "en/operator-manual.md",
      pt: "pt-BR/manual-do-operador.md",
      title_en: "13. Operator Manual & Playbooks",
      title_pt: "13. Manual do Operador e Playbooks",
      pdf: true
    },
    {
      id: "config-cli-ref",
      en: "en/configuration-and-cli-reference.md",
      pt: "pt-BR/referencia-configuracao-e-cli.md",
      title_en: "14. Config & CLI Reference",
      title_pt: "14. Refer\u00eancia de Configura\u00e7\u00e3o e CLI",
      pdf: true
    }
  ];

  var UI_PT = {
    "nav.overview": "Vis\u00e3o Geral",
    "nav.modules": "M\u00f3dulos",
    "nav.distros": "Distros",
    "nav.install": "Instala\u00e7\u00e3o",
    "nav.docs": "Manuais",
    "nav.commercial": "Comercial",
    "doc.manuals": "Manuais Oficiais (v2.0.0)",
    "doc.onpage": "Nesta p\u00e1gina",
    "doc.pdf": "Baixar PDF \u2197",
    "doc.source": "Fonte no GitHub \u2197",
    "doc.allpdfs": "Todos os manuais em PDF (Releases) \u2197"
  };

  var originals = {};
  var currentLang = "en";
  var currentDoc = "en/quick-start.md";

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function slugify(text) {
    return String(text)
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/[^a-z0-9\s-]/g, "")
      .trim()
      .replace(/\s+/g, "-");
  }

  function safeUrl(raw, baseDoc) {
    var url = String(raw || "").trim();
    if (!url) {
      return "#";
    }
    if (/^(javascript|data|vbscript):/i.test(url)) {
      return "#";
    }
    if (/^https?:\/\//i.test(url) || url.startsWith("mailto:") || url.startsWith("#")) {
      return url;
    }
    var parts = baseDoc.split("/");
    parts.pop();
    var segs = url.split("/");
    for (var i = 0; i < segs.length; i++) {
      if (segs[i] === "." || segs[i] === "") {
        continue;
      }
      if (segs[i] === "..") {
        if (parts.length > 0) {
          parts.pop();
        }
      } else {
        parts.push(segs[i]);
      }
    }
    var resolved = parts.join("/");
    if (/\.md(#.*)?$/i.test(resolved)) {
      var hashIdx = resolved.indexOf("#");
      var docPath = hashIdx >= 0 ? resolved.slice(0, hashIdx) : resolved;
      var hashPart = hashIdx >= 0 ? resolved.slice(hashIdx) : "";
      return "docs.html?doc=" + encodeURIComponent(docPath) + hashPart;
    }
    return "docs/" + resolved;
  }

  function renderInline(text, baseDoc) {
    var tokens = [];
    var s = escapeHtml(text);

    s = s.replace(/`([^`]+)`/g, function (_, code) {
      var idx = tokens.length;
      tokens.push("<code>" + code + "</code>");
      return "\u0000T" + idx + "\u0000";
    });

    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, function (_, alt, src) {
      var idx = tokens.length;
      var cleanSrc = safeUrl(src.replace(/&amp;/g, "&"), baseDoc);
      tokens.push('<figure class="md-figure"><img src="' + escapeHtml(cleanSrc) + '" alt="' + alt + '" loading="lazy"></figure>');
      return "\u0000T" + idx + "\u0000";
    });

    s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, function (_, label, href) {
      var idx = tokens.length;
      var cleanHref = safeUrl(href.replace(/&amp;/g, "&"), baseDoc);
      var ext = /^https?:\/\//i.test(cleanHref) ? ' target="_blank" rel="noopener noreferrer"' : "";
      tokens.push('<a href="' + escapeHtml(cleanHref) + '"' + ext + ">" + label + "</a>");
      return "\u0000T" + idx + "\u0000";
    });

    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");

    s = s.replace(/\u0000T(\d+)\u0000/g, function (_, idx) {
      return tokens[Number(idx)];
    });
    return s;
  }

  function splitTableRow(line) {
    var trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
    return trimmed.split("|").map(function (c) {
      return c.trim();
    });
  }

  function renderMarkdown(md, baseDoc) {
    var lines = String(md || "").replace(/\r\n/g, "\n").split("\n");
    var out = [];
    var headings = [];
    var i = 0;

    while (i < lines.length) {
      var line = lines[i];

      if (/^```/.test(line.trim())) {
        var lang = line.trim().slice(3).trim();
        var buf = [];
        i++;
        while (i < lines.length && !/^```/.test(lines[i].trim())) {
          buf.push(lines[i]);
          i++;
        }
        i++;
        var codeText = escapeHtml(buf.join("\n"));
        out.push(
          '<div class="md-code-wrap"><div class="md-code-head"><span>' +
            escapeHtml(lang || "text") +
            '</span><button type="button" class="md-copy-btn">COPY</button></div><pre><code>' +
            codeText +
            "</code></pre></div>"
        );
        continue;
      }

      if (/^---+$/.test(line.trim())) {
        out.push("<hr>");
        i++;
        continue;
      }

      var hMatch = line.match(/^(#{1,4})\s+(.*)$/);
      if (hMatch) {
        var level = hMatch[1].length;
        var rawTitle = hMatch[2].trim();
        var slug = slugify(rawTitle);
        if (level === 2 || level === 3) {
          headings.push({ level: level, text: rawTitle.replace(/[`*]/g, ""), id: slug });
        }
        out.push("<h" + level + ' id="' + escapeHtml(slug) + '">' + renderInline(rawTitle, baseDoc) + "</h" + level + ">");
        i++;
        continue;
      }

      if (line.trim().startsWith(">")) {
        var qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(lines[i].trim().replace(/^>\s?/, ""));
          i++;
        }
        out.push("<blockquote><p>" + renderInline(qLines.join(" "), baseDoc) + "</p></blockquote>");
        continue;
      }

      if (
        line.indexOf("|") !== -1 &&
        i + 1 < lines.length &&
        /^\|?[\s:-]+\|[\s|:-]+\|?$/.test(lines[i + 1].trim())
      ) {
        var headers = splitTableRow(line);
        i += 2;
        var rows = [];
        while (i < lines.length && lines[i].trim() !== "" && lines[i].indexOf("|") !== -1) {
          rows.push(splitTableRow(lines[i]));
          i++;
        }
        var th = headers.map(function (c) {
          return "<th>" + renderInline(c, baseDoc) + "</th>";
        }).join("");
        var trs = rows.map(function (r) {
          return "<tr>" + r.map(function (c) {
            return "<td>" + renderInline(c, baseDoc) + "</td>";
          }).join("") + "</tr>";
        }).join("");
        out.push('<div class="md-table-wrap"><table><thead><tr>' + th + "</tr></thead><tbody>" + trs + "</tbody></table></div>");
        continue;
      }

      if (/^\s*[-*]\s+/.test(line)) {
        var ulItems = [];
        while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
          ulItems.push("<li>" + renderInline(lines[i].replace(/^\s*[-*]\s+/, ""), baseDoc) + "</li>");
          i++;
        }
        out.push("<ul>" + ulItems.join("") + "</ul>");
        continue;
      }

      if (/^\s*\d+\.\s+/.test(line)) {
        var olItems = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          olItems.push("<li>" + renderInline(lines[i].replace(/^\s*\d+\.\s+/, ""), baseDoc) + "</li>");
          i++;
        }
        out.push("<ol>" + olItems.join("") + "</ol>");
        continue;
      }

      if (line.trim() === "") {
        i++;
        continue;
      }

      var pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() !== "" &&
        !/^(#{1,4}\s|```|---+$|>|\s*[-*]\s+|\s*\d+\.\s+)/.test(lines[i])
      ) {
        pLines.push(lines[i].trim());
        i++;
      }
      out.push("<p>" + renderInline(pLines.join(" "), baseDoc) + "</p>");
    }

    return { html: out.join("\n"), headings: headings };
  }

  function findManualByPath(docPath) {
    for (var i = 0; i < MANUALS.length; i++) {
      if (MANUALS[i].en === docPath || MANUALS[i].pt === docPath) {
        return { manual: MANUALS[i], index: i };
      }
    }
    return { manual: MANUALS[0], index: 0 };
  }

  function renderSidebar() {
    var nav = document.getElementById("docs-nav-list");
    if (!nav) {
      return;
    }
    var html = [];
    for (var i = 0; i < MANUALS.length; i++) {
      var m = MANUALS[i];
      var path = currentLang === "pt" ? m.pt : m.en;
      var title = currentLang === "pt" ? m.title_pt : m.title_en;
      var active = path === currentDoc ? " active" : "";
      var badge = m.pdf ? '<span class="doc-pdf-chip">PDF</span>' : "";
      html.push(
        '<a class="docs-nav-item' + active + '" href="docs.html?doc=' + encodeURIComponent(path) + '">' +
          "<span>" + escapeHtml(title) + "</span>" + badge +
        "</a>"
      );
    }
    nav.innerHTML = html.join("");
  }

  function renderPager(index) {
    var pager = document.getElementById("docs-pager");
    if (!pager) {
      return;
    }
    var prev = index > 0 ? MANUALS[index - 1] : null;
    var next = index < MANUALS.length - 1 ? MANUALS[index + 1] : null;
    var parts = [];
    if (prev) {
      var pPath = currentLang === "pt" ? prev.pt : prev.en;
      var pTitle = currentLang === "pt" ? prev.title_pt : prev.title_en;
      parts.push('<a class="btn" href="docs.html?doc=' + encodeURIComponent(pPath) + '">&larr; ' + escapeHtml(pTitle) + "</a>");
    } else {
      parts.push("<span></span>");
    }
    if (next) {
      var nPath = currentLang === "pt" ? next.pt : next.en;
      var nTitle = currentLang === "pt" ? next.title_pt : next.title_en;
      parts.push('<a class="btn" href="docs.html?doc=' + encodeURIComponent(nPath) + '">' + escapeHtml(nTitle) + " &rarr;</a>");
    }
    pager.innerHTML = parts.join("");
  }

  function renderToc(headings) {
    var toc = document.getElementById("docs-toc-list");
    if (!toc) {
      return;
    }
    if (!headings.length) {
      toc.innerHTML = "";
      return;
    }
    toc.innerHTML = headings.map(function (h) {
      var cls = h.level === 3 ? "toc-h3" : "toc-h2";
      return '<a class="' + cls + '" href="#' + escapeHtml(h.id) + '">' + escapeHtml(h.text) + "</a>";
    }).join("");
  }

  function bindCodeCopy() {
    var buttons = document.querySelectorAll(".md-copy-btn");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function (ev) {
        var btn = ev.currentTarget;
        var pre = btn.closest(".md-code-wrap").querySelector("code");
        var text = pre ? pre.textContent : "";
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text);
        }
        btn.textContent = currentLang === "pt" ? "COPIADO" : "COPIED";
        setTimeout(function () {
          btn.textContent = "COPY";
        }, 1400);
      });
    }
  }

  function fetchDocument(docPath) {
    return fetch("docs/" + docPath).then(function (resp) {
      if (!resp.ok) {
        throw new Error("local-not-found");
      }
      return resp.text();
    }).catch(function () {
      return fetch(REPO_RAW + docPath).then(function (resp) {
        if (!resp.ok) {
          throw new Error("remote-not-found");
        }
        return resp.text();
      });
    });
  }

  function loadDoc(docPath) {
    currentDoc = docPath;
    var found = findManualByPath(docPath);
    var pathLabel = document.getElementById("doc-path-label");
    var ghLink = document.getElementById("doc-github-link");
    var pdfLink = document.getElementById("doc-pdf-link");
    var content = document.getElementById("doc-content");

    if (pathLabel) {
      pathLabel.textContent = docPath;
    }
    if (ghLink) {
      ghLink.setAttribute("href", REPO_BLOB + docPath);
    }
    if (pdfLink) {
      pdfLink.setAttribute("href", RELEASES_URL);
    }

    renderSidebar();
    renderPager(found.index);

    if (content) {
      content.innerHTML = '<p class="docs-loading">' + (currentLang === "pt" ? "Carregando manual..." : "Loading manual...") + "</p>";
    }

    fetchDocument(docPath).then(function (mdText) {
      var parsed = renderMarkdown(mdText, docPath);
      if (content) {
        content.innerHTML = parsed.html;
      }
      renderToc(parsed.headings);
      bindCodeCopy();
      if (window.location.hash) {
        var target = document.getElementById(window.location.hash.slice(1));
        if (target) {
          target.scrollIntoView();
        }
      }
    }).catch(function () {
      if (content) {
        var msg = currentLang === "pt"
          ? "Este manual ser\u00e1 exibido automaticamente aqui assim que a pasta docs/ for publicada pelo GitHub Pages (ou ao rodar via servidor HTTP local). Voc\u00ea pode ler a fonte diretamente no GitHub pelo bot\u00e3o acima."
          : "This manual will render automatically here once the docs/ directory is published by GitHub Pages (or when served over local HTTP). You can view the source directly on GitHub using the button above.";
        content.innerHTML =
          '<div class="docs-fallback"><h2>' + escapeHtml(docPath) + "</h2><p>" + escapeHtml(msg) +
          '</p><p><a class="btn btn-primary" href="' + escapeHtml(REPO_BLOB + docPath) +
          '" target="_blank" rel="noopener noreferrer">' +
          (currentLang === "pt" ? "Abrir no GitHub \u2197" : "Open on GitHub \u2197") + "</a></p></div>";
      }
      renderToc([]);
    });
  }

  function applyTheme(theme) {
    var t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.textContent = t === "light" ? "DARK" : "LIGHT";
    }
    try {
      localStorage.setItem("si_site_theme", t);
    } catch (e) {
      /* ignore */
    }
  }

  function applyLang(lang, reloadPaired) {
    currentLang = lang === "pt" ? "pt" : "en";
    document.documentElement.lang = currentLang === "pt" ? "pt-BR" : "en";
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      if (!(key in originals)) {
        originals[key] = nodes[i].textContent;
      }
      if (currentLang === "pt" && UI_PT[key]) {
        nodes[i].textContent = UI_PT[key];
      } else if (originals[key]) {
        nodes[i].textContent = originals[key];
      }
    }
    var btn = document.getElementById("lang-toggle");
    if (btn) {
      btn.textContent = currentLang === "pt" ? "EN" : "PT-BR";
    }
    try {
      localStorage.setItem("si_site_lang", currentLang);
    } catch (e) {
      /* ignore */
    }
    if (reloadPaired) {
      var found = findManualByPath(currentDoc);
      var paired = currentLang === "pt" ? found.manual.pt : found.manual.en;
      window.history.replaceState(null, "", "docs.html?doc=" + encodeURIComponent(paired));
      loadDoc(paired);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var params = new URLSearchParams(window.location.search);
    var requested = params.get("doc");

    var savedTheme = "dark";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem("si_site_theme") || "dark";
      savedLang = localStorage.getItem("si_site_lang") || "en";
    } catch (e) {
      /* ignore */
    }

    if (requested && requested.indexOf("pt-BR/") === 0) {
      savedLang = "pt";
    } else if (requested && requested.indexOf("en/") === 0) {
      savedLang = "en";
    }

    applyTheme(savedTheme);
    applyLang(savedLang, false);

    var initialDoc = requested || (savedLang === "pt" ? MANUALS[0].pt : MANUALS[0].en);
    loadDoc(initialDoc);

    var themeBtn = document.getElementById("theme-toggle");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme");
        applyTheme(cur === "light" ? "dark" : "light");
      });
    }

    var langBtn = document.getElementById("lang-toggle");
    if (langBtn) {
      langBtn.addEventListener("click", function () {
        applyLang(currentLang === "pt" ? "en" : "pt", true);
      });
    }

    var menuBtn = document.getElementById("docs-menu-btn");
    var sidebar = document.getElementById("docs-sidebar");
    if (menuBtn && sidebar) {
      menuBtn.addEventListener("click", function () {
        sidebar.classList.toggle("open");
      });
    }
  });
})();
