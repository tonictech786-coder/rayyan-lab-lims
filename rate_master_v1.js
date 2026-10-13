(() => {
  "use strict";

  const RM = {
    rows: [],
    search: "",
    initialized: false
  };

  function esc(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function money(v) {
    const n = Number(v);
    if (!Number.isFinite(n)) return "0.00";
    return n.toLocaleString("en-PK", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  }

  function api(path, options = {}) {
    if (typeof window.apiRequest !== "function") {
      throw new Error("LIMS API helper is not available.");
    }
    return window.apiRequest(path, options);
  }

  function getPage() {
    return document.getElementById("rateMaster");
  }

  function setStatus(message, type = "") {
    const el = document.getElementById("rateMasterStatus");
    if (!el) return;

    el.textContent = message || "";
    el.style.color =
      type === "error" ? "#b42318" :
      type === "success" ? "#138a55" :
      "#667085";
  }

  function buildPage() {
    if (getPage()) return;

    const main = document.querySelector("main");
    if (!main) return;

    const section = document.createElement("section");
    section.className = "page";
    section.id = "rateMaster";

    section.innerHTML = `
      <h1>Rate Master</h1>

      <div class="card">
        <div class="notice">
          Test rates are managed separately from Test Master.
          Changes here affect the current Test Master rate used for future billing.
          Existing invoice rate snapshots are not edited from this screen.
        </div>

        <div class="toolbar"
             style="display:flex;gap:8px;flex-wrap:wrap;margin:12px 0">

          <input
            id="rateMasterSearch"
            placeholder="Search test name, code or department"
            autocomplete="off"
            style="flex:1;min-width:240px"
          >

          <button class="btn light" id="rateMasterRefresh" type="button">
            🔄 Refresh
          </button>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Test</th>
                <th>Code</th>
                <th>Department</th>
                <th>Category</th>
                <th>Current Rate</th>
                <th>New Rate</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody id="rateMasterBody">
              <tr>
                <td colspan="7"
                    style="text-align:center;padding:20px;color:#71818c">
                  Loading rates...
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div id="rateMasterStatus"
             class="muted"
             style="margin-top:10px">
        </div>
      </div>
    `;

    main.appendChild(section);

    document
      .getElementById("rateMasterSearch")
      ?.addEventListener("input", e => {
        RM.search = String(e.target.value || "").trim().toLowerCase();
        render();
      });

    document
      .getElementById("rateMasterRefresh")
      ?.addEventListener("click", () => load(true));
  }

  function buildNavigation() {
    if (document.querySelector('[data-page="rateMaster"]')) return;

    const testButton = document.querySelector(
      '.nav-sub button[data-page="tests"]'
    );

    if (!testButton) return;

    const button = document.createElement("button");
    button.type = "button";
    button.dataset.page = "rateMaster";
    button.textContent = "Rate Master";

    testButton.insertAdjacentElement("afterend", button);

    button.addEventListener("click", async () => {
      document
        .querySelectorAll(".page")
        .forEach(p => p.classList.remove("active"));

      getPage()?.classList.add("active");

      document
        .querySelectorAll("#menu button")
        .forEach(b => b.classList.remove("active"));

      button.classList.add("active");

      await load(false);
    });
  }

  function filteredRows() {
    const q = RM.search;

    if (!q) return RM.rows;

    return RM.rows.filter(row => {
      const haystack = [
        row.name,
        row.code,
        row.department,
        row.category
      ]
        .join(" ")
        .toLowerCase();

      return haystack.includes(q);
    });
  }

  function render() {
    const body = document.getElementById("rateMasterBody");
    if (!body) return;

    const rows = filteredRows();

    if (!rows.length) {
      body.innerHTML = `
        <tr>
          <td colspan="7"
              style="text-align:center;padding:20px;color:#71818c">
            No tests found.
          </td>
        </tr>
      `;
      return;
    }

    body.innerHTML = rows.map(row => {
      const id = Number(row.id);
      const rate = Number(row.rate) || 0;

      return `
        <tr>
          <td>
            <b>${esc(row.name)}</b>
          </td>

          <td>${esc(row.code)}</td>

          <td>${esc(row.department || "—")}</td>

          <td>${esc(row.category || "—")}</td>

          <td>
            Rs. ${money(rate)}
          </td>

          <td style="min-width:150px">
            <input
              id="rateInput_${id}"
              type="number"
              min="0"
              max="9999999999.99"
              step="0.01"
              value="${esc(rate.toFixed(2))}"
              style="width:130px"
            >
          </td>

          <td>
            <button
              class="btn"
              type="button"
              data-rate-save="${id}">
              💾 Save Rate
            </button>
          </td>
        </tr>
      `;
    }).join("");

    body.querySelectorAll("[data-rate-save]").forEach(button => {
      button.addEventListener("click", () => {
        saveRate(Number(button.dataset.rateSave), button);
      });
    });
  }

  async function load(showMessage = false) {
    buildPage();

    setStatus("Loading rates...");

    try {
      const rows = await api("/api/tests?all=1");

      RM.rows = Array.isArray(rows)
        ? rows.map(row => ({
            id: row.id,
            code: row.code || "",
            name: row.name || "",
            department: row.department || "",
            category: row.category || "",
            rate: Number(row.rate) || 0,
            active: row.active !== false
          }))
        : [];

      render();

      setStatus(
        `${RM.rows.length} tests loaded from database.`,
        "success"
      );

      if (showMessage) {
        alert(`Rate Master loaded ${RM.rows.length} tests.`);
      }

    } catch (err) {
      console.error("Rate Master load error:", err);

      setStatus(
        err?.message || "Unable to load Rate Master.",
        "error"
      );
    }
  }

  async function saveRate(id, button) {
    const input = document.getElementById(`rateInput_${id}`);

    if (!input) return;

    const raw = String(input.value ?? "").trim();

    if (!raw) {
      alert("Rate is required.");
      input.focus();
      return;
    }

    const rate = Number(raw);

    if (!Number.isFinite(rate) || rate < 0) {
      alert("Enter a valid non-negative rate.");
      input.focus();
      return;
    }

    if (rate > 9999999999.99) {
      alert("Rate is too large.");
      input.focus();
      return;
    }

    if (!/^\d+(\.\d{1,2})?$/.test(raw)) {
      alert("Rate can have maximum 2 decimal places.");
      input.focus();
      return;
    }

    const oldText = button.textContent;
    button.disabled = true;
    button.textContent = "Saving...";

    setStatus("Saving rate...");

    try {
      const updated = await api(`/api/tests/${id}/rate`, {
        method: "PATCH",
        body: JSON.stringify({ rate })
      });

      const row = RM.rows.find(x => Number(x.id) === Number(id));

      if (row) {
        row.rate = Number(updated?.rate ?? rate);
      }

      render();

      setStatus(
        `${updated?.name || row?.name || "Test"} rate updated successfully.`,
        "success"
      );

    } catch (err) {
      console.error("Rate Master save error:", err);

      setStatus(
        err?.message || "Unable to update rate.",
        "error"
      );

      alert(err?.message || "Unable to update rate.");

    } finally {
      if (button?.isConnected) {
        button.disabled = false;
        button.textContent = oldText;
      }
    }
  }

  function separateTestMasterRate() {
    const rateInput = document.getElementById("tmRate");
    if (!rateInput) return;

    rateInput.disabled = true;
    rateInput.readOnly = true;
    rateInput.title = "Rates are managed from Rate Master.";

    const field = rateInput.closest(".field");
    if (!field || field.querySelector(".rate-master-note")) return;

    const note = document.createElement("div");
    note.className = "muted rate-master-note";
    note.style.marginTop = "5px";
    note.textContent = "Manage this value from Rate Master.";

    field.appendChild(note);
  }

  function init() {
    if (RM.initialized) return;

    buildPage();
    buildNavigation();
    separateTestMasterRate();

    RM.initialized = true;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  window.RayyanRateMaster = {
    load,
    render,
    init
  };
})();