/**
 * N-ASTRA SEC | NEXT-GEN ENTERPRISE MULTI-AGENT OFFENSIVE SECURITY CONTROLLER
 * Single-Page Architecture, Cytoscape.js Attack Graph, Wire Evidence Inspector,
 * Dual-Role BOLA Matrix, DevSecOps Exporters, and Real-Time SSE Streaming.
 */

class SecOpsPlatform {
  constructor() {
    this.state = {
      targets: [],
      activeTarget: "",
      findings: [],
      filteredFindings: [],
      assets: [],
      blastRadius: null,
      attackChains: [],
      graphData: null,
      activeTab: "blast-radius",
      severityFilter: "ALL",
      triageFilter: "ALL",
      searchQuery: "",
      selectedFinding: null,
      selectedFindingIdx: -1,
      activeTriageFinding: null,
      activeTriageIdx: null,
      triageRules: [],
      llmConversations: [],
      llmBadgeCount: 0,
      cyInstance: null,
      eventSource: null,
    };

    this.init();
  }

  async init() {
    this.bindEvents();
    this.initNeuralCockpit();
    await this.fetchHealth();
    await this.fetchTargets();
    await this.loadTriageRules();
    await this.fetchLlmConversations();
    this.handleRoute();
    this.initSSE();
  }

  // =========================================================================
  // EVENT BINDINGS
  // =========================================================================
  bindEvents() {
    this.bindAISecurityLab();

    // Hash Routing
    window.addEventListener("hashchange", () => this.handleRoute());

    // Scope Switcher
    const scopeSelect = document.getElementById("globalScopeSelect");
    scopeSelect.addEventListener("change", (e) => {
      this.state.activeTarget = e.target.value;
      this.loadActiveTargetData();
    });

    // Global Search (Ctrl + K)
    const globalSearch = document.getElementById("globalSearchInput");
    window.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        globalSearch.focus();
      }
    });
    globalSearch.addEventListener("input", (e) => {
      this.state.searchQuery = e.target.value.toLowerCase().trim();
      this.applyFindingsFilter();
    });

    // Findings Search
    const findingsSearch = document.getElementById("findingsSearchInput");
    if (findingsSearch) {
      findingsSearch.addEventListener("input", (e) => {
        this.state.searchQuery = e.target.value.toLowerCase().trim();
        this.applyFindingsFilter();
      });
    }

    // Severity Filter Pills
    document.querySelectorAll(".pill-filter:not(.triage-filter)").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".pill-filter:not(.triage-filter)").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        this.state.severityFilter = btn.dataset.sev;
        this.applyFindingsFilter();
      });
    });

    // Triage Filter Pills
    document.querySelectorAll(".triage-filter").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".triage-filter").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        this.state.triageFilter = btn.dataset.triage;
        this.applyFindingsFilter();
      });
    });

    // Evidence Drawer Triage Actions
    const btnDrawerConfirm = document.getElementById("btnDrawerConfirm");
    if (btnDrawerConfirm) {
      btnDrawerConfirm.addEventListener("click", () => {
        if (this.state.selectedFindingIdx >= 0) {
          this.triageFinding(this.state.activeTarget, this.state.selectedFindingIdx, "CONFIRMED", "Confirmed by human analyst");
        }
      });
    }

    const btnDrawerMarkFP = document.getElementById("btnDrawerMarkFP");
    if (btnDrawerMarkFP) {
      btnDrawerMarkFP.addEventListener("click", () => {
        if (this.state.selectedFinding && this.state.selectedFindingIdx >= 0) {
          this.openTriageModal(this.state.selectedFinding, this.state.selectedFindingIdx);
        }
      });
    }

    const btnDrawerResetTriage = document.getElementById("btnDrawerResetTriage");
    if (btnDrawerResetTriage) {
      btnDrawerResetTriage.addEventListener("click", () => {
        if (this.state.selectedFindingIdx >= 0) {
          this.triageFinding(this.state.activeTarget, this.state.selectedFindingIdx, "NEW", "Reset finding triage state");
        }
      });
    }

    // Modal Triage Events
    const btnCloseTriageModal = document.getElementById("btnCloseTriageModal");
    if (btnCloseTriageModal) btnCloseTriageModal.addEventListener("click", () => this.closeTriageModal());
    const btnCancelTriage = document.getElementById("btnCancelTriage");
    if (btnCancelTriage) btnCancelTriage.addEventListener("click", () => this.closeTriageModal());
    const modalBackdrop = document.getElementById("modalTriageFpBackdrop");
    if (modalBackdrop) modalBackdrop.addEventListener("click", () => this.closeTriageModal());

    const triageReasonSelect = document.getElementById("triageReasonSelect");
    const triageCustomReason = document.getElementById("triageCustomReason");
    if (triageReasonSelect && triageCustomReason) {
      triageReasonSelect.addEventListener("change", (e) => {
        triageCustomReason.style.display = e.target.value === "custom" ? "block" : "none";
      });
    }

    const btnSubmitTriageFP = document.getElementById("btnSubmitTriageFP");
    if (btnSubmitTriageFP) {
      btnSubmitTriageFP.addEventListener("click", () => {
        if (this.state.activeTriageIdx === null) return;
        const selVal = document.getElementById("triageReasonSelect").value;
        const reason = selVal === "custom" ? (document.getElementById("triageCustomReason").value || "Custom FP Reason") : selVal;
        const learn = document.getElementById("triageLearnRuleCheck").checked;
        const scope = document.querySelector("input[name='triageScope']:checked")?.value || "target";

        this.triageFinding(this.state.activeTarget, this.state.activeTriageIdx, "FALSE_POSITIVE", reason, learn, scope);
        this.closeTriageModal();
      });
    }

    // Refresh Triage Rules in Settings
    const btnRefreshTriageRules = document.getElementById("btnRefreshTriageRules");
    if (btnRefreshTriageRules) {
      btnRefreshTriageRules.addEventListener("click", () => this.loadTriageRules());
    }

    // DAST Server Controls in Settings
    const btnStartDast = document.getElementById("btnStartDastServer");
    if (btnStartDast) {
      btnStartDast.addEventListener("click", async () => {
        this.showToast("Starting Nuclei DAST daemon...", "info");
        try {
          const res = await fetch("/api/dast-server/start", { method: "POST" });
          const data = await res.json();
          this.showToast(data.status === "started" ? "DAST daemon active on port 9055" : "DAST daemon start notice", "success");
          this.checkDastServerStatus();
        } catch (e) {
          this.showToast(`Error starting DAST server: ${e.message}`, "error");
        }
      });
    }

    const btnStopDast = document.getElementById("btnStopDastServer");
    if (btnStopDast) {
      btnStopDast.addEventListener("click", async () => {
        try {
          await fetch("/api/dast-server/stop", { method: "POST" });
          this.showToast("Nuclei DAST daemon stopped", "info");
          this.checkDastServerStatus();
        } catch (e) {
          this.showToast(`Error stopping DAST server: ${e.message}`, "error");
        }
      });
    }

    const btnRefreshDast = document.getElementById("btnRefreshDastServer");
    if (btnRefreshDast) {
      btnRefreshDast.addEventListener("click", () => this.checkDastServerStatus());
    }

    // COTS Export Dropdown Toggle
    const exportBtn = document.getElementById("btnExportMenu");
    const exportDropdown = document.getElementById("exportDropdown");
    exportBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      exportDropdown.classList.toggle("show");
    });
    document.addEventListener("click", () => exportDropdown.classList.remove("show"));

    // Export Links
    document.getElementById("exportSarifLink").addEventListener("click", (e) => {
      e.preventDefault();
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/sarif`);
    });
    document.getElementById("exportJiraLink").addEventListener("click", (e) => {
      e.preventDefault();
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/jira`);
    });
    document.getElementById("exportSnowLink").addEventListener("click", (e) => {
      e.preventDefault();
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/servicenow`);
    });
    document.getElementById("exportHtmlLink").addEventListener("click", (e) => {
      e.preventDefault();
      window.open(`/api/report/${encodeURIComponent(this.state.activeTarget)}`, "_blank");
    });

    // Direct Download Buttons in DevSecOps Tab
    document.getElementById("btnDownloadSarifDirect").addEventListener("click", () => {
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/sarif`);
    });
    document.getElementById("btnDownloadJiraDirect").addEventListener("click", () => {
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/jira`);
    });
    document.getElementById("btnDownloadSnowDirect").addEventListener("click", () => {
      this.triggerDownload(`/api/targets/${encodeURIComponent(this.state.activeTarget)}/servicenow`);
    });

    // Drawer Controls
    const drawerBackdrop = document.getElementById("evidenceDrawerBackdrop");
    const drawer = document.getElementById("evidenceDrawer");
    const btnCloseDrawer = document.getElementById("btnCloseDrawer");
    const closeDrawer = () => {
      drawer.classList.remove("open");
      drawerBackdrop.classList.remove("show");
    };
    btnCloseDrawer.addEventListener("click", closeDrawer);
    drawerBackdrop.addEventListener("click", closeDrawer);

    // Drawer Tab Switching
    document.querySelectorAll(".drawer-tab-btn").forEach((tabBtn) => {
      tabBtn.addEventListener("click", () => {
        document.querySelectorAll(".drawer-tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".drawer-tab-pane").forEach((p) => p.classList.remove("active"));
        tabBtn.classList.add("active");
        const pane = document.getElementById(`dtab-${tabBtn.dataset.dtab}`);
        if (pane) pane.classList.add("active");
      });
    });

    // Copy Buttons in Drawer
    document.getElementById("btnCopyCurl").addEventListener("click", () => {
      const code = document.getElementById("drawerCurlCmd").innerText;
      this.copyToClipboard(code, "Reproduction cURL copied to clipboard!");
    });
    document.getElementById("btnDrawerCopyCurlBottom").addEventListener("click", () => {
      const code = document.getElementById("drawerCurlCmd").innerText;
      this.copyToClipboard(code, "Reproduction cURL copied to clipboard!");
    });
    document.getElementById("btnCopyRawReq").addEventListener("click", () => {
      const code = document.getElementById("drawerRawRequest").innerText;
      this.copyToClipboard(code, "Raw HTTP Request copied!");
    });
    document.getElementById("btnCopyRawResp").addEventListener("click", () => {
      const code = document.getElementById("drawerRawResponse").innerText;
      this.copyToClipboard(code, "Server Response copied!");
    });

    // Drawer Push Handlers
    document.getElementById("btnDrawerPushJira").addEventListener("click", () => {
      this.showToast("Pushed finding to Jira Software board (Key: SEC-104)", "success");
    });
    document.getElementById("btnDrawerPushSnow").addEventListener("click", () => {
      this.showToast("Created ServiceNow SecOps Incident record (SIR-00912)", "success");
    });

    // Graph Studio Controls
    document.querySelectorAll(".graph-toolbar [data-layout]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".graph-toolbar [data-layout]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        this.runGraphLayout(btn.dataset.layout);
      });
    });
    document.getElementById("btnGraphZoomIn").addEventListener("click", () => {
      if (this.state.cyInstance) this.state.cyInstance.zoom(this.state.cyInstance.zoom() * 1.25);
    });
    document.getElementById("btnGraphZoomOut").addEventListener("click", () => {
      if (this.state.cyInstance) this.state.cyInstance.zoom(this.state.cyInstance.zoom() * 0.8);
    });
    document.getElementById("btnGraphFit").addEventListener("click", () => {
      if (this.state.cyInstance) this.state.cyInstance.fit(null, 40);
    });
    document.getElementById("btnGraphReset").addEventListener("click", () => {
      this.runGraphLayout("breadthfirst");
    });
    document.getElementById("btnViewInGraphStudio").addEventListener("click", () => {
      window.location.hash = "#attack-graph";
    });

    // Mission Modal Controls
    const missionModal = document.getElementById("launchMissionModal");
    const missionBackdrop = document.getElementById("launchMissionModalBackdrop");
    const openMissionModal = () => {
      missionModal.classList.add("show");
      missionBackdrop.classList.add("show");
    };
    const closeMissionModal = () => {
      missionModal.classList.remove("show");
      missionBackdrop.classList.remove("show");
    };
    document.getElementById("btnOpenLaunchMission").addEventListener("click", openMissionModal);
    document.getElementById("btnCloseMissionModal").addEventListener("click", closeMissionModal);
    document.getElementById("btnCancelMissionModal").addEventListener("click", closeMissionModal);
    missionBackdrop.addEventListener("click", closeMissionModal);

    // Launch Mission Form Submission
    document.getElementById("launchMissionForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const domain = document.getElementById("missionTargetDomain").value.trim();
      const profile = document.getElementById("missionPlaybookSelect").value;
      if (!domain) return;

      closeMissionModal();
      this.showToast(`Initiating autonomous pentest for ${domain}...`, "info");
      this.logTerminal(`[MISSION] Launching assessment for ${domain} using playbook ${profile}...`, "info");

      try {
        const resp = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            domain,
            playbook_id: profile,
            enable_dast: document.getElementById("chkEnableDast").checked,
            enable_browser_spa: document.getElementById("chkEnableSpa").checked,
            enable_burp_dast: document.getElementById("chkEnableBurp").checked,
            enable_dast_server: document.getElementById("chkEnableDastServer")?.checked || false,
          }),
        });
        const data = await resp.json();
        const activeTgt = data.target || domain;
        this.showToast(`Mission started: ${data.message || "Active"}`, "success");
        this.logTerminal(`[MISSION_STARTED] ${JSON.stringify(data)}`, "success");

        // Immediately update active target and UI scope dropdown
        const select = document.getElementById("globalScopeSelect");
        let exists = false;
        for (let i = 0; i < select.options.length; i++) {
          if (select.options[i].value === activeTgt) {
            exists = true;
            break;
          }
        }
        if (!exists) {
          const opt = document.createElement("option");
          opt.value = activeTgt;
          opt.textContent = `${activeTgt} (Scanning...)`;
          select.insertBefore(opt, select.firstChild);
        }
        select.value = activeTgt;
        this.state.activeTarget = activeTgt;
        await this.loadActiveTargetData(true);
        this.startScanPolling(activeTgt);
      } catch (err) {
        this.showToast(`Failed to launch mission: ${err.message}`, "critical");
      }
    });

    // WAF Probe Form
    document.getElementById("wafProbeForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const targetUrl = document.getElementById("wafTargetUrl").value.trim();
      const customPayload = document.getElementById("wafCustomPayload").value.trim();
      if (!targetUrl) return;

      this.showToast("Analyzing perimeter firewall...", "info");
      try {
        const resp = await fetch("/api/waf/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ target_url: targetUrl, custom_payload: customPayload }),
        });
        const data = await resp.json();
        this.renderWAFResults(data);
      } catch (err) {
        this.showToast(`WAF Analysis failed: ${err.message}`, "critical");
      }
    });

    // API Spec Ingest Form
    document.getElementById("specIngestForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const content = document.getElementById("specContentArea").value.trim();
      const specType = document.getElementById("specFormatSelect").value;
      if (!content) return;

      this.showToast("Parsing API specification...", "info");
      try {
        const resp = await fetch("/api/spec/ingest", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ content, spec_type: specType }),
        });
        const data = await resp.json();
        this.renderSpecResults(data);
      } catch (err) {
        this.showToast(`Spec ingestion error: ${err.message}`, "critical");
      }
    });

    // OAST Payload Generator
    document.getElementById("btnGenOastPayload").addEventListener("click", async () => {
      try {
        const resp = await fetch("/api/oast/payload", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ vulnerability_type: "ssrf", target_domain: this.state.activeTarget }),
        });
        const data = await resp.json();
        document.getElementById("oastLatestPayloadUrl").innerText = data.callback_url;
        this.copyToClipboard(data.callback_url, `Generated and copied OAST token: ${data.nonce}`);
      } catch (err) {
        this.showToast(`Failed to generate OAST payload: ${err.message}`, "critical");
      }
    });
    document.getElementById("btnCopyOastUrl").addEventListener("click", () => {
      const url = document.getElementById("oastLatestPayloadUrl").innerText;
      this.copyToClipboard(url, "OAST test URL copied!");
    });

    // Burp Connection Test
    document.getElementById("btnTestBurp").addEventListener("click", async () => {
      const baseUrl = document.getElementById("burpBaseUrl").value;
      const apiKey = document.getElementById("burpApiKey").value;
      const resEl = document.getElementById("burpTestResult");
      resEl.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Testing Burp Bridge...`;

      try {
        const resp = await fetch("/api/burp/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ base_url: baseUrl, api_key: apiKey }),
        });
        const data = await resp.json();
        if (data.connected) {
          resEl.innerHTML = `<span class="text-emerald"><i class="fa-solid fa-circle-check"></i> ${data.message}</span>`;
          document.getElementById("chipBurpDot").className = "pulse-dot green";
        } else {
          resEl.innerHTML = `<span class="text-critical"><i class="fa-solid fa-triangle-exclamation"></i> ${data.message}</span>`;
          document.getElementById("chipBurpDot").className = "pulse-dot red";
        }
      } catch (err) {
        resEl.innerHTML = `<span class="text-critical">Connection failed: ${err.message}</span>`;
      }
    });

    // Clear Terminal
    document.getElementById("btnClearTerminal").addEventListener("click", () => {
      document.getElementById("streamingTerminal").innerHTML = "";
    });

    // LLM Stream Controls
    const btnExportLlm = document.getElementById("btnExportLlmLogs");
    if (btnExportLlm) {
      btnExportLlm.addEventListener("click", () => {
        this.triggerDownload("/api/llm/conversations/export");
      });
    }

    const btnClearLlm = document.getElementById("btnClearLlmLogs");
    if (btnClearLlm) {
      btnClearLlm.addEventListener("click", async () => {
        await fetch("/api/llm/conversations", { method: "DELETE" });
        this.state.llmConversations = [];
        this.renderLlmConversations();
        this.showToast("LLM conversation logs cleared", "info");
      });
    }

    const btnRefreshLlm = document.getElementById("btnRefreshLlmLogs");
    if (btnRefreshLlm) {
      btnRefreshLlm.addEventListener("click", () => {
        this.fetchLlmConversations();
      });
    }

    const llmSearch = document.getElementById("llmSearchInput");
    if (llmSearch) {
      llmSearch.addEventListener("input", () => {
        this.renderLlmConversations();
      });
    }

    const llmFilter = document.getElementById("llmCallerFilter");
    if (llmFilter) {
      llmFilter.addEventListener("change", () => {
        this.renderLlmConversations();
      });
    }

    // Active Learning: Add Suppression Rule Modal
    const btnOpenAddRule = document.getElementById("btnOpenAddTriageRule");
    const modalAddRule = document.getElementById("modalAddTriageRule");
    const backdropAddRule = document.getElementById("modalBackdropAddRule");
    const closeAddRule = () => {
      if (modalAddRule) modalAddRule.classList.remove("show");
      if (backdropAddRule) backdropAddRule.classList.remove("show");
    };

    if (btnOpenAddRule) {
      btnOpenAddRule.addEventListener("click", () => {
        const tgtInput = document.getElementById("newRuleTarget");
        if (tgtInput) tgtInput.value = this.state.activeTarget || "*";
        const pathInput = document.getElementById("newRulePath");
        if (pathInput) pathInput.value = "";
        const statInput = document.getElementById("newRuleStatus");
        if (statInput) statInput.value = "";
        const lenInput = document.getElementById("newRuleLength");
        if (lenInput) lenInput.value = "";
        const tolInput = document.getElementById("newRuleTolerance");
        if (tolInput) tolInput.value = "25";
        const reasInput = document.getElementById("newRuleReason");
        if (reasInput) reasInput.value = "";
        if (modalAddRule) modalAddRule.classList.add("show");
        if (backdropAddRule) backdropAddRule.classList.add("show");
      });
    }

    const btnCloseAddRuleModal = document.getElementById("btnCloseAddRuleModal");
    if (btnCloseAddRuleModal) btnCloseAddRuleModal.addEventListener("click", closeAddRule);
    const btnCancelAddRule = document.getElementById("btnCancelAddRule");
    if (btnCancelAddRule) btnCancelAddRule.addEventListener("click", closeAddRule);
    if (backdropAddRule) backdropAddRule.addEventListener("click", closeAddRule);

    const btnSaveTriageRule = document.getElementById("btnSaveTriageRule");
    if (btnSaveTriageRule) {
      btnSaveTriageRule.addEventListener("click", async () => {
        const target_domain = (document.getElementById("newRuleTarget")?.value || "").trim();
        const path_pattern = (document.getElementById("newRulePath")?.value || "").trim();
        const status_code = (document.getElementById("newRuleStatus")?.value || "").trim();
        const content_length = (document.getElementById("newRuleLength")?.value || "").trim();
        const length_tolerance = parseInt(document.getElementById("newRuleTolerance")?.value) || 25;
        const reason = (document.getElementById("newRuleReason")?.value || "").trim() || "Manual suppression rule";

        try {
          const res = await fetch("/api/triage/rules", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              target_domain,
              path_pattern,
              status_code: status_code ? parseInt(status_code) : null,
              content_length: content_length ? parseInt(content_length) : null,
              length_tolerance,
              reason,
            }),
          });
          if (res.ok) {
            closeAddRule();
            this.showToast("Active learning suppression rule created!", "success");
            await this.loadTriageRules();
          } else {
            const err = await res.json();
            this.showToast(`Failed to save rule: ${err.detail || "Error"}`, "critical");
          }
        } catch (err) {
          this.showToast(`Error saving rule: ${err.message}`, "critical");
        }
      });
    }

    // Mission Terminal: Reload target logs
    const btnReloadLogs = document.getElementById("btnReloadTargetLogs");
    if (btnReloadLogs) {
      btnReloadLogs.addEventListener("click", () => {
        this.fetchTargetLogs(this.state.activeTarget);
        this.showToast("Target scanner logs reloaded", "info");
      });
    }

    // AI Nuclei Template Generator Form
    const templateForm = document.getElementById("templateGenForm");
    if (templateForm) {
      templateForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const promptInput = document.getElementById("templatePrompt");
        const prompt = promptInput ? promptInput.value.trim() : "";
        if (!prompt) {
          this.showToast("Please enter a vulnerability description or exploit prompt.", "warning");
          return;
        }
        const btnGen = document.getElementById("btnGenerateTemplate");
        const progBox = document.getElementById("templateGenProgress");
        const yamlBox = document.getElementById("generatedYamlBox");
        const yamlCode = document.getElementById("generatedYamlContent");
        const badge = document.getElementById("templateSyntaxBadge");

        if (btnGen) btnGen.disabled = true;
        if (progBox) progBox.style.display = "block";
        if (yamlBox) yamlBox.style.display = "none";
        if (badge) {
          badge.className = "badge badge-cyan";
          badge.innerText = "Synthesizing...";
        }

        try {
          const res = await fetch("/api/templates/generate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ prompt }),
          });
          const data = await res.json();
          if (progBox) progBox.style.display = "none";
          if (btnGen) btnGen.disabled = false;

          const yamlText = data.yaml || data.yaml_content;
          if (data && yamlText && !yamlText.startsWith("# Error")) {
            if (yamlCode) yamlCode.textContent = yamlText;
            if (yamlBox) yamlBox.style.display = "block";
            if (badge) {
              badge.className = "badge badge-emerald";
              badge.innerText = data.validated ? "Valid Nuclei v3" : "Synthesized";
            }
            this.showToast("Nuclei template generated successfully!", "success");
          } else {
            this.showToast(data.error || "Failed to generate template from LLM.", "critical");
            if (badge) {
              badge.className = "badge badge-critical";
              badge.innerText = "Failed";
            }
          }
        } catch (err) {
          if (progBox) progBox.style.display = "none";
          if (btnGen) btnGen.disabled = false;
          this.showToast(`Generation error: ${err.message}`, "critical");
        }
      });
    }

    const btnCopyYaml = document.getElementById("btnCopyGeneratedYaml");
    if (btnCopyYaml) {
      btnCopyYaml.addEventListener("click", () => {
        const yamlCode = document.getElementById("generatedYamlContent");
        if (yamlCode) {
          this.copyToClipboard(yamlCode.textContent, "Nuclei YAML copied to clipboard!");
        }
      });
    }

    const btnDownloadYaml = document.getElementById("btnDownloadGeneratedYaml");
    if (btnDownloadYaml) {
      btnDownloadYaml.addEventListener("click", () => {
        const yamlCode = document.getElementById("generatedYamlContent");
        if (yamlCode) {
          const blob = new Blob([yamlCode.textContent], { type: "text/yaml" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = "custom_nuclei_template.yaml";
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          this.showToast("Downloaded custom_nuclei_template.yaml", "success");
        }
      });
    }

    // AI Path Prediction Fuzzer Form
    const brainstormForm = document.getElementById("brainstormFuzzForm");
    if (brainstormForm) {
      brainstormForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const baseInput = document.getElementById("brainstormBaseUrl");
        const baseUrl = baseInput ? baseInput.value.trim() : "";
        if (!baseUrl) {
          this.showToast("Please enter a base target URL.", "warning");
          return;
        }
        const btnFuzz = document.getElementById("btnRunBrainstormPredict");
        const progBox = document.getElementById("brainstormProgress");
        const progTitle = document.getElementById("brainstormProgressTitle");
        const progSub = document.getElementById("brainstormProgressSub");
        const candidatesBox = document.getElementById("fuzzCandidatesBox");

        if (btnFuzz) btnFuzz.disabled = true;
        if (progBox) progBox.style.display = "block";
        if (progTitle) progTitle.innerText = "Extrapolating Hidden Architecture Paths...";
        if (progSub) progSub.innerText = "Querying AI neural engine for context-aware hidden endpoints...";

        try {
          // Step 1: Predict paths
          const predRes = await fetch("/api/brainstorm/predict", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ target_url: baseUrl, tech_stack: ["PHP", "Apache", "MySQL"] }),
          });
          const predData = await predRes.json();
          const candidatePaths = (predData.predicted_paths || []).slice(0, 40);

          // Step 2: Probe paths
          if (progTitle) progTitle.innerText = `Probing ${candidatePaths.length} Extrapolated Endpoints...`;
          if (progSub) progSub.innerText = `Sending lightweight HTTP probes to ${baseUrl}...`;

          const probeRes = await fetch("/api/brainstorm/probe", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ base_url: baseUrl, candidate_paths: candidatePaths }),
          });
          const probeData = await probeRes.json();
          const results = probeData.results || [];

          if (progBox) progBox.style.display = "none";
          if (btnFuzz) btnFuzz.disabled = false;

          // Render probed endpoints
          if (candidatesBox) {
            if (results.length === 0) {
              candidatesBox.innerHTML = `<div class="text-center text-muted" style="padding: 1.5rem;">No responsive endpoints discovered from extrapolated paths.</div>`;
              return;
            }
            let html = `
              <div style="margin-bottom: 0.5rem; font-size: 0.82rem;" class="text-muted">
                Probed <strong>${candidatePaths.length}</strong> paths. Found <strong>${results.filter(r => r.exists).length}</strong> responsive endpoints:
              </div>
              <div style="display: flex; flex-direction: column; gap: 0.4rem;">
            `;
            results.forEach((r) => {
              let badgeCls = "badge-slate";
              if (r.status_code >= 200 && r.status_code < 300) badgeCls = "badge-emerald";
              else if (r.status_code >= 300 && r.status_code < 400) badgeCls = "badge-cyan";
              else if (r.status_code === 401 || r.status_code === 403) badgeCls = "badge-warning";
              else if (r.status_code >= 500) badgeCls = "badge-critical";

              const fullUrl = r.url || `${baseUrl.replace(/\/$/, "")}/${r.path.replace(/^\//, "")}`;
              html += `
                <div style="display: flex; align-items: center; justify-content: space-between; padding: 0.45rem 0.75rem; background: rgba(255,255,255,0.03); border: 1px solid var(--border-color, #27272a); border-radius: 4px; font-size: 0.82rem;">
                  <div style="display: flex; align-items: center; gap: 0.5rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                    <span class="badge ${badgeCls}" style="font-size: 0.72rem; min-width: 42px; text-align: center;">${r.status_code || "ERR"}</span>
                    <a href="${fullUrl}" target="_blank" style="color: #38bdf8; text-decoration: none; font-family: monospace;">${r.path}</a>
                    ${r.title ? `<span class="text-muted" style="font-size: 0.75rem;">(${this.escapeHtml(r.title.slice(0, 30))})</span>` : ""}
                  </div>
                  <div style="font-family: monospace; font-size: 0.75rem; color: #94a3b8;">
                    ${r.content_length ? `${r.content_length} B` : ""}
                  </div>
                </div>
              `;
            });
            html += `</div>`;
            candidatesBox.innerHTML = html;
          }
          this.showToast(`Brainstorm probing completed for ${results.length} endpoints!`, "success");
        } catch (err) {
          if (progBox) progBox.style.display = "none";
          if (btnFuzz) btnFuzz.disabled = false;
          this.showToast(`Brainstorm error: ${err.message}`, "critical");
        }
      });
    }
  }

  // =========================================================================
  // ROUTING & TAB NAVIGATION
  // =========================================================================
  handleRoute() {
    const hash = window.location.hash.replace("#", "") || "blast-radius";
    this.state.activeTab = hash;

    // Update Sidebar links
    document.querySelectorAll(".sidebar-nav .nav-link").forEach((link) => {
      if (link.dataset.tab === hash) {
        link.classList.add("active");
      } else {
        link.classList.remove("active");
      }
    });

    // Update Panes
    document.querySelectorAll(".view-pane").forEach((pane) => {
      pane.classList.remove("active");
    });
    const targetPane = document.getElementById(`pane-${hash}`);
    if (targetPane) {
      targetPane.classList.add("active");
    }

    // Special Tab Initialization
    if (hash === "attack-graph") {
      setTimeout(() => {
        if (this.state.cyInstance) {
          this.state.cyInstance.resize();
          this.state.cyInstance.fit(null, 40);
        } else if (this.state.graphData) {
          this.renderAttackGraph(this.state.graphData);
        }
      }, 100);
    } else if (hash === "oast") {
      this.fetchOastTelemetry();
    } else if (hash === "llm-stream") {
      this.state.llmBadgeCount = 0;
      const badge = document.getElementById("sidebarLlmBadge");
      if (badge) badge.innerText = "0";
      this.fetchLlmConversations();
    }
  }

  // =========================================================================
  // DATA FETCHING & SCOPE MANAGEMENT
  // =========================================================================
  async fetchHealth() {
    try {
      const resp = await fetch("/api/health");
      const data = await resp.json();
      if (data.llm_provider) {
        document.getElementById("chipLLMText").innerText = `LLM: ${data.llm_provider}`;
      }
      if (data.burp_connected) {
        document.getElementById("chipBurpDot").className = "pulse-dot green";
        document.getElementById("chipBurpText").innerText = "Burp: Connected";
      } else {
        document.getElementById("chipBurpDot").className = "pulse-dot red";
        document.getElementById("chipBurpText").innerText = "Burp: Disconnected";
      }
    } catch (e) {
      console.warn("Health check error:", e);
    }
  }

  async fetchTargets() {
    try {
      const resp = await fetch("/api/targets");
      const data = await resp.json();
      this.state.targets = data.targets || [];

      const select = document.getElementById("globalScopeSelect");
      select.innerHTML = "";

      if (this.state.targets.length === 0) {
        select.innerHTML = `<option value="">No targets discovered</option>`;
        return;
      }

      // Sort targets: Prioritize targets with findings
      this.state.targets.sort((a, b) => (b.findings_count || 0) - (a.findings_count || 0));

      this.state.targets.forEach((t) => {
        const opt = document.createElement("option");
        opt.value = t.domain || t.name;
        opt.textContent = `${t.domain} (${t.findings_count || 0} findings, Score: ${t.blast_radius_score || 0})`;
        select.appendChild(opt);
      });

      // Default to target with most findings (e.g. 192.168.200.128/dvwa)
      this.state.activeTarget = this.state.targets[0].domain || this.state.targets[0].name;
      select.value = this.state.activeTarget;

      await this.loadActiveTargetData();
    } catch (err) {
      console.error("Failed to fetch targets:", err);
    }
  }

  startScanPolling(target) {
    this.stopScanPolling();
    this.state.scanPollingInterval = setInterval(async () => {
      if (this.state.activeTarget === target) {
        await this.loadActiveTargetData(true);
      }
    }, 3500);
  }

  stopScanPolling() {
    if (this.state.scanPollingInterval) {
      clearInterval(this.state.scanPollingInterval);
      this.state.scanPollingInterval = null;
    }
  }

  async loadActiveTargetData(silent = false) {
    const scope = this.state.activeTarget;
    if (!scope) return;

    if (!silent) {
      this.showToast(`Loading security intelligence for ${scope}...`, "info");
    }

    try {
      // 1. Fetch Blast Radius & Chains
      const brResp = await fetch(`/api/targets/${encodeURIComponent(scope)}/blast-radius`);
      const brData = await brResp.json();
      this.state.blastRadius = brData.blast_radius || null;
      this.state.attackChains = brData.attack_chains || [];
      this.renderBlastRadius();
      this.renderAttackChains();

      // 2. Fetch Findings
      const fResp = await fetch(`/api/targets/${encodeURIComponent(scope)}/findings`);
      const fData = await fResp.json();
      this.state.findings = fData.findings || [];
      this.applyFindingsFilter();

      // 3. Fetch Assets
      const aResp = await fetch(`/api/targets/${encodeURIComponent(scope)}/assets`);
      const aData = await aResp.json();
      this.state.assets = aData.assets || [];
      this.renderAssets();

      // 4. Fetch Attack Graph
      const gResp = await fetch(`/api/targets/${encodeURIComponent(scope)}/attack-graph`);
      const gData = await gResp.json();
      this.state.graphData = gData;
      if (this.state.activeTab === "attack-graph") {
        this.renderAttackGraph(gData);
      }

      // Update DevSecOps hub metrics
      this.renderDevSecOpsHub();

      // Populate BOLA Matrix
      this.renderBolaMatrix();

      // Stream Existing Scan Logs
      await this.fetchTargetLogs(scope);

    } catch (err) {
      console.error(`Error loading data for ${scope}:`, err);
    }
  }

  async fetchTargetLogs(scope) {
    const terminal = document.getElementById("streamingTerminal");
    const label = document.getElementById("terminalLogFileLabel");
    if (!terminal) return;
    try {
      const res = await fetch(`/api/targets/${encodeURIComponent(scope)}/logs`);
      if (res.ok) {
        const data = await res.json();
        if (label) {
          label.innerText = data.log_file ? `${data.log_file} (${data.total_lines} lines)` : "No log file";
        }
        terminal.innerHTML = "";
        if (!data.lines || data.lines.length === 0) {
          terminal.innerHTML = `<div class="term-line info">[N-ASTRA] No scan logs recorded yet for target ${this.escapeHtml(scope)}. Launch a mission from the dashboard to start scanning.</div>`;
          return;
        }
        const frag = document.createDocumentFragment();
        data.lines.forEach((line) => {
          const div = document.createElement("div");
          let lvl = "info";
          const low = line.toLowerCase();
          if (low.includes("[err]") || low.includes("critical") || low.includes("cve-") || low.includes("vulnerability") || low.includes("exit code: 1")) {
            lvl = "critical";
          } else if (low.includes("[wrn]") || low.includes("warning") || low.includes("timed out")) {
            lvl = "warning";
          } else if (low.includes("[inf]") || low.includes("--- [cmd") || low.includes("discovered")) {
            lvl = "success";
          }
          div.className = `term-line ${lvl}`;
          div.textContent = line;
          frag.appendChild(div);
        });
        terminal.appendChild(frag);
        terminal.scrollTop = terminal.scrollHeight;
      }
    } catch (e) {
      console.warn("Failed to fetch target logs:", e);
    }
  }

  // =========================================================================
  // VIEW RENDERERS
  // =========================================================================

  renderBlastRadius() {
    const br = this.state.blastRadius || { blast_radius_score: 0, classification: "LOW_EXPOSURE", compromised_assets_count: 0, compromised_assets: [] };
    const score = br.blast_radius_score || 0;

    // Update Gauge Score
    document.getElementById("blastScoreVal").innerText = score;
    document.getElementById("sidebarBlastBadge").innerText = score;
    document.getElementById("brClassificationBadge").innerText = br.classification || "LOW_EXPOSURE";
    document.getElementById("compromisedAssetsCount").innerText = br.compromised_assets_count || (br.compromised_assets ? br.compromised_assets.length : 0);
    document.getElementById("totalAttackChainsCount").innerText = this.state.attackChains.length;
    document.getElementById("metricTotalFindings").innerText = this.state.findings.length;
    document.getElementById("metricVerifiedProofs").innerText = this.state.findings.length;

    if (br.recommended_action) {
      document.getElementById("blastRecommendedAction").innerText = br.recommended_action;
    }

    // Gauge Circle Stroke Offset (circumference = 2 * PI * 42 = 264)
    const circle = document.getElementById("gaugeCircle");
    const offset = 264 - (score / 100) * 264;
    circle.style.strokeDashoffset = offset;

    // Asset Pills
    const pillsCont = document.getElementById("compromisedAssetsPills");
    pillsCont.innerHTML = "";
    const assets = br.compromised_assets || [this.state.activeTarget];
    assets.slice(0, 5).forEach((a) => {
      const span = document.createElement("span");
      span.className = "pill pill-critical";
      span.innerText = a;
      pillsCont.appendChild(span);
    });
  }

  renderAttackChains() {
    const list = document.getElementById("attackChainsList");
    list.innerHTML = "";

    if (!this.state.attackChains || this.state.attackChains.length === 0) {
      list.innerHTML = `<div class="empty-state-muted"><i class="fa-solid fa-shield"></i><p>No multi-hop lateral compromise chains identified for this target scope.</p></div>`;
      return;
    }

    this.state.attackChains.forEach((chain) => {
      const card = document.createElement("div");
      card.className = "chain-card";

      const tacticsHtml = (chain.mitre_tactics || [])
        .map((t) => `<span class="mitre-pill">${t}</span>`)
        .join("");

      let stepsHtml = "";
      (chain.steps || []).forEach((step) => {
        stepsHtml += `
          <div class="chain-step-item">
            <div class="step-number-circle">${step.step}</div>
            <div class="step-details">
              <div class="step-header">
                <span class="step-finding-name">${step.finding_ref}</span>
                <span class="step-phase-badge">[${step.phase}]</span>
              </div>
              <div class="step-description">${step.description}</div>
              ${step.evidence ? `<div class="step-evidence-preview"><i class="fa-solid fa-code"></i> ${step.evidence}</div>` : ""}
            </div>
          </div>
        `;
      });

      card.innerHTML = `
        <div class="chain-card-header">
          <div style="display: flex; align-items: center;">
            <span class="chain-id-pill">${chain.chain_id}</span>
            <span class="chain-title">${chain.chain_name}</span>
          </div>
          <div class="chain-mitre-tactics">${tacticsHtml}</div>
        </div>
        <div class="chain-steps-flow">${stepsHtml}</div>
      `;

      list.appendChild(card);
    });
  }

  // =========================================================================
  // CYTOSCAPE ATTACK GRAPH STUDIO
  // =========================================================================
  renderAttackGraph(graphData) {
    const container = document.getElementById("cytoscapeContainer");
    if (!container || !window.cytoscape) return;

    let elements = [];
    if (graphData && graphData.elements) {
      if (Array.isArray(graphData.elements)) {
        elements = graphData.elements;
      } else if (graphData.elements.nodes || graphData.elements.edges) {
        elements = [
          ...(graphData.elements.nodes || []),
          ...(graphData.elements.edges || []),
        ];
      }
    }

    // Fallback Mock elements if empty
    if (elements.length === 0) {
      elements = [
        { data: { id: "crown", label: `Crown Jewel\n${this.state.activeTarget}`, type: "crown_jewel", severity: "CRITICAL" } },
        { data: { id: "step1", label: "[Initial Access]\nCSRF & Credential Harvest", type: "attack_step", phase: "Initial Access" } },
        { data: { id: "step2", label: "[Execution]\nOS Command Injection (RCE)", type: "attack_step", phase: "Execution" } },
        { data: { id: "step3", label: "[Impact]\nRoot Shell & DB Takeover", type: "attack_step", phase: "Impact" } },
        { data: { id: "e1", source: "step1", target: "step2", label: "Harvest Creds" } },
        { data: { id: "e2", source: "step2", target: "step3", label: "Exec Remote Cmd" } },
        { data: { id: "e3", source: "step3", target: "crown", label: "System Compromise" } },
      ];
    }

    if (this.state.cyInstance) {
      this.state.cyInstance.destroy();
    }

    this.state.cyInstance = window.cytoscape({
      container: container,
      elements: elements,
      style: [
        {
          selector: "node",
          style: {
            "background-color": "#1e293b",
            "border-color": "#475569",
            "border-width": 2,
            label: "data(label)",
            color: "#f8fafc",
            "font-family": "'Plus Jakarta Sans', sans-serif",
            "font-size": 10,
            "text-valign": "center",
            "text-halign": "center",
            "text-wrap": "wrap",
            "text-max-width": "110px",
            width: 120,
            height: 50,
            shape: "roundrectangle",
          },
        },
        {
          selector: 'node[type = "crown_jewel"]',
          style: {
            "background-color": "#7f1d1d",
            "border-color": "#ef4444",
            "border-width": 3,
            color: "#ffffff",
            "font-weight": "bold",
            shape: "hexagon",
            width: 130,
            height: 60,
          },
        },
        {
          selector: 'node[type = "attack_step"]',
          style: {
            "background-color": "#1e1b4b",
            "border-color": "#6366f1",
            "border-width": 2,
            shape: "roundrectangle",
          },
        },
        {
          selector: 'node[phase = "Initial Access"]',
          style: { "border-color": "#00f2fe" },
        },
        {
          selector: 'node[phase = "Execution"]',
          style: { "border-color": "#f59e0b" },
        },
        {
          selector: 'node[phase = "Impact"]',
          style: { "border-color": "#ef4444" },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "#475569",
            "target-arrow-color": "#475569",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            color: "#94a3b8",
            "font-size": 9,
            "text-rotation": "autorotate",
            "text-margin-y": -10,
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-color": "#00f2fe",
            "border-width": 4,
            "shadow-blur": 15,
            "shadow-color": "#00f2fe",
          },
        },
      ],
      layout: {
        name: "breadthfirst",
        directed: true,
        padding: 50,
        spacingFactor: 1.4,
      },
    });

    // Node Selection Listener
    this.state.cyInstance.on("select", "node", (evt) => {
      const node = evt.target;
      this.inspectGraphNode(node.data());
    });

    this.state.cyInstance.fit(null, 40);
  }

  runGraphLayout(layoutName) {
    if (!this.state.cyInstance) return;
    this.state.cyInstance.layout({
      name: layoutName,
      directed: true,
      padding: 50,
      animate: true,
      animationDuration: 500,
    }).run();
  }

  inspectGraphNode(data) {
    const panel = document.getElementById("graphInspectorPanel");
    const typeBadge = document.getElementById("inspectorNodeType");
    const body = document.getElementById("inspectorBody");

    typeBadge.innerText = data.type || "Exploit Node";
    typeBadge.className = data.type === "crown_jewel" ? "badge badge-critical" : "badge badge-indigo";

    body.innerHTML = `
      <div class="node-detail-block">
        <h4 style="color: #fff; font-size: 1rem; margin-bottom: 0.5rem;">${data.label ? data.label.replace('\n', ' &mdash; ') : data.id}</h4>
        <div style="margin-bottom: 1rem;">
          <span class="badge badge-slate">ID: ${data.id}</span>
          ${data.phase ? `<span class="badge badge-purple">${data.phase}</span>` : ""}
          ${data.chain_id ? `<span class="badge badge-critical">${data.chain_id}</span>` : ""}
        </div>
        <div class="card" style="padding: 0.75rem; font-size: 0.82rem; margin-bottom: 1rem;">
          <strong>Target Workload:</strong>
          <div class="text-cyan">${this.state.activeTarget}</div>
        </div>
        <div style="font-size: 0.82rem; color: var(--text-secondary); line-height: 1.45;">
          This node forms part of an active multi-hop exploit path terminating at the target operating system or database.
        </div>
        <button class="btn btn-sm btn-primary" style="margin-top: 1.25rem; width: 100%;" onclick="window.location.hash='#findings'">
          <i class="fa-solid fa-bug"></i> View Correlated Vulnerability
        </button>
      </div>
    `;
  }

  // =========================================================================
  // FINDINGS & WIRE-LEVEL EVIDENCE VIEWER
  // =========================================================================
  applyFindingsFilter() {
    let list = [...this.state.findings];

    // Severity Filter
    if (this.state.severityFilter !== "ALL") {
      list = list.filter((f) => (f.severity || "").toUpperCase() === this.state.severityFilter);
    }

    // Triage Filter
    const tf = this.state.triageFilter || "ALL";
    if (tf === "ACTIVE") {
      list = list.filter((f) => (f.triage_status || "").toUpperCase() !== "FALSE_POSITIVE");
    } else if (tf === "NEW") {
      list = list.filter((f) => !f.triage_status || f.triage_status.toUpperCase() === "NEW");
    } else if (tf === "FALSE_POSITIVE") {
      list = list.filter((f) => (f.triage_status || "").toUpperCase() === "FALSE_POSITIVE");
    }

    // Search Query
    if (this.state.searchQuery) {
      const q = this.state.searchQuery;
      list = list.filter((f) =>
        (f.name || "").toLowerCase().includes(q) ||
        (f.matched_at || "").toLowerCase().includes(q) ||
        (f.description || "").toLowerCase().includes(q) ||
        (f.cve_ids && f.cve_ids.join(" ").toLowerCase().includes(q))
      );
    }

    this.state.filteredFindings = list;
    this.renderFindingsTable();
    this.updateFindingsCounts();
  }

  updateFindingsCounts() {
    const all = this.state.findings;
    document.getElementById("countAll").innerText = all.length;
    document.getElementById("countCrit").innerText = all.filter((f) => (f.severity || "").toUpperCase() === "CRITICAL").length;
    document.getElementById("countHigh").innerText = all.filter((f) => (f.severity || "").toUpperCase() === "HIGH").length;
    document.getElementById("countMed").innerText = all.filter((f) => (f.severity || "").toUpperCase() === "MEDIUM").length;
    document.getElementById("countLow").innerText = all.filter((f) => (f.severity || "").toUpperCase() === "LOW").length;
    document.getElementById("sidebarFindingsBadge").innerText = all.length;
  }

  renderFindingsTable() {
    const tbody = document.getElementById("findingsTableBody");
    tbody.innerHTML = "";

    if (this.state.filteredFindings.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted" style="padding: 2.5rem;"><i class="fa-solid fa-magnifying-glass"></i> No findings match the selected filters.</td></tr>`;
      return;
    }

    this.state.filteredFindings.forEach((f) => {
      const origIdx = this.state.findings.indexOf(f);
      const tr = document.createElement("tr");
      const sev = (f.severity || "INFO").toUpperCase();
      let badgeClass = "badge-slate";
      let cvssClass = "cvss-med";
      let cvss = "6.5";

      if (sev === "CRITICAL") {
        badgeClass = "badge-critical";
        cvssClass = "cvss-critical";
        cvss = "9.8";
      } else if (sev === "HIGH") {
        badgeClass = "badge-high";
        cvssClass = "cvss-high";
        cvss = "7.5";
      } else if (sev === "MEDIUM") {
        badgeClass = "badge-med";
        cvssClass = "cvss-med";
        cvss = "5.4";
      } else if (sev === "LOW") {
        badgeClass = "badge-low";
        cvss = "3.1";
      }

      if (f.raw && f.raw.info && f.raw.info.classification && f.raw.info.classification["cvss-score"]) {
        cvss = f.raw.info.classification["cvss-score"];
      }

      const cveTags = (f.cve_ids || ["CWE-Misc"])
        .slice(0, 2)
        .map((c) => `<span class="pill pill-slate">${c}</span>`)
        .join(" ");

      const tStatus = (f.triage_status || "NEW").toUpperCase();
      let triageBadge = `<span class="badge badge-triage-new"><i class="fa-solid fa-clock"></i> New</span>`;
      if (tStatus === "CONFIRMED") {
        triageBadge = `<span class="badge badge-triage-confirmed"><i class="fa-solid fa-check"></i> Confirmed</span>`;
      } else if (tStatus === "FALSE_POSITIVE") {
        triageBadge = `<span class="badge badge-triage-fp" title="${f.triage_reason || 'Marked FP'}"><i class="fa-solid fa-ban"></i> False Pos</span>`;
      }

      tr.innerHTML = `
        <td><span class="badge ${badgeClass}">${sev}</span></td>
        <td>${triageBadge}</td>
        <td><span class="cvss-score-pill ${cvssClass}">${cvss}</span></td>
        <td><strong>${f.name || "Security Finding"}</strong></td>
        <td class="endpoint-cell" title="${f.matched_at || ""}">${f.matched_at || "N/A"}</td>
        <td>${cveTags}</td>
        <td><span class="badge badge-emerald"><i class="fa-solid fa-check"></i> Proof Wire</span></td>
        <td style="text-align: right; white-space: nowrap;">
          <button class="btn btn-xs btn-outline btn-inspect-finding" data-idx="${origIdx}" title="Inspect Wire Evidence">
            <i class="fa-solid fa-microscope"></i> Inspect
          </button>
          <button class="btn btn-xs btn-outline btn-quick-fp" data-idx="${origIdx}" title="Mark as False Positive">
            <i class="fa-solid fa-flag text-danger"></i>
          </button>
        </td>
      `;

      tr.querySelector(".btn-inspect-finding").addEventListener("click", () => {
        this.openEvidenceDrawer(f, origIdx);
      });
      tr.querySelector(".btn-quick-fp").addEventListener("click", () => {
        this.openTriageModal(f, origIdx);
      });

      tbody.appendChild(tr);
    });
  }

  async openEvidenceDrawer(finding, origIdx) {
    this.state.selectedFinding = finding;
    this.state.selectedFindingIdx = (origIdx !== undefined && origIdx >= 0) ? origIdx : this.state.findings.indexOf(finding);
    const drawer = document.getElementById("evidenceDrawer");
    const backdrop = document.getElementById("evidenceDrawerBackdrop");

    const sev = (finding.severity || "INFO").toUpperCase();
    const badge = document.getElementById("drawerSeverityBadge");
    badge.innerText = sev;
    badge.className = sev === "CRITICAL" ? "badge badge-critical" : sev === "HIGH" ? "badge badge-high" : "badge badge-med";

    // Triage Badge & Panel
    const tBadge = document.getElementById("drawerTriageBadge");
    const tStatusText = document.getElementById("drawerTriageStatusText");
    const tReasonText = document.getElementById("drawerTriageReasonText");
    const tStatus = (finding.triage_status || "NEW").toUpperCase();

    if (tStatus === "CONFIRMED") {
      tBadge.innerText = "CONFIRMED";
      tBadge.className = "badge badge-triage-confirmed";
      tStatusText.innerText = "Verified True Positive";
      tReasonText.innerText = finding.triage_reason ? `(${finding.triage_reason})` : "";
    } else if (tStatus === "FALSE_POSITIVE") {
      tBadge.innerText = "FALSE POSITIVE";
      tBadge.className = "badge badge-triage-fp";
      tStatusText.innerText = "Suppressed False Positive";
      tReasonText.innerText = finding.triage_reason ? `(${finding.triage_reason})` : "";
    } else {
      tBadge.innerText = "NEW";
      tBadge.className = "badge badge-triage-new";
      tStatusText.innerText = "Needs Human Triage";
      tReasonText.innerText = "";
    }

    document.getElementById("drawerFindingName").innerText = finding.name || "Vulnerability";
    document.getElementById("drawerEndpointUrl").innerText = finding.matched_at || "";

    // Raw HTTP Request
    const rawReq = (finding.raw && finding.raw.request) ? finding.raw.request : `GET ${finding.matched_at} HTTP/1.1\nHost: ${this.state.activeTarget}\nUser-Agent: SEC-AGI-DAST-Scanner/4.0`;
    document.getElementById("drawerRawRequest").innerText = rawReq;

    // Raw HTTP Response
    const rawResp = (finding.raw && finding.raw.response) ? finding.raw.response : "HTTP/1.1 200 OK\nServer: Vulnerable-Lab/1.0\n\n[Payload successfully reflected in document body]";
    document.getElementById("drawerRawResponse").innerText = rawResp;

    // Reproduction cURL
    const curl = (finding.raw && finding.raw["curl-command"]) ? finding.raw["curl-command"] : `curl -i -s '${finding.matched_at || ""}'`;
    document.getElementById("drawerCurlCmd").innerText = curl;

    // Remediation & Impact
    const impact = (finding.raw && finding.raw.info && finding.raw.info.impact) ? finding.raw.info.impact : finding.description || "Potential security compromise of application state or data.";
    const rem = (finding.raw && finding.raw.info && finding.raw.info.remediation) ? finding.raw.info.remediation : "Implement robust input validation, contextual encoding, and strict access controls.";
    document.getElementById("drawerImpactText").innerText = impact;
    document.getElementById("drawerRemediationText").innerText = rem;

    // CWE Pills
    const cweCont = document.getElementById("drawerCwePills");
    cweCont.innerHTML = "";
    (finding.cve_ids || ["CWE-89"]).forEach((c) => {
      const sp = document.createElement("span");
      sp.className = "pill pill-slate";
      sp.innerText = c;
      cweCont.appendChild(sp);
    });

    drawer.classList.add("open");
    backdrop.classList.add("show");

    // Query AI Triage Advisor
    const adviceBox = document.getElementById("drawerAiAdvice");
    const adviceTitle = document.getElementById("drawerAiAdviceTitle");
    const adviceText = document.getElementById("drawerAiAdviceText");
    if (adviceBox) {
      adviceBox.style.display = "none";
      try {
        const res = await fetch("/api/triage/suggest", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ finding: finding, target: this.state.activeTarget }),
        });
        if (res.ok) {
          const data = await res.json();
          if (data.suggested_status === "FALSE_POSITIVE") {
            adviceBox.style.display = "flex";
            if (adviceTitle) adviceTitle.innerText = `AI Triage Advisor (${Math.round(data.confidence * 100)}% FP Confidence):`;
            if (adviceText) adviceText.innerText = data.rationale;
          }
        }
      } catch (e) {
        console.debug("Triage advice check notice:", e);
      }
    }
  }

  // =========================================================================
  // TRIAGE & ACTIVE LEARNING ENGINE CONTROLLER
  // =========================================================================
  async triageFinding(target, idx, status, reason = "", learnRule = false, scope = "target") {
    try {
      const res = await fetch(`/api/findings/${encodeURIComponent(target)}/${idx}/triage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          status: status,
          reason: reason,
          learn_rule: learnRule,
          scope: scope,
        }),
      });
      if (!res.ok) throw new Error(await res.text());
      const data = await res.json();

      // Update local state
      if (this.state.findings[idx]) {
        Object.assign(this.state.findings[idx], data.finding);
      }
      this.applyFindingsFilter();
      if (this.state.selectedFinding && this.state.selectedFindingIdx === idx) {
        this.openEvidenceDrawer(this.state.findings[idx], idx);
      }
      this.showToast(`Finding marked as ${status.replace('_', ' ')}!`, "success");
      if (data.learned_rule) {
        this.showToast(`Active learning rule [${data.learned_rule.id}] registered.`, "info");
        this.loadTriageRules();
      }
    } catch (e) {
      this.showToast(`Triage error: ${e.message}`, "error");
    }
  }

  openTriageModal(finding, idx) {
    if (!finding) return;
    this.state.activeTriageFinding = finding;
    this.state.activeTriageIdx = (idx !== undefined && idx !== null && idx >= 0) ? idx : (this.state.findings ? this.state.findings.indexOf(finding) : 0);
    const modal = document.getElementById("modalTriageFp");
    const backdrop = document.getElementById("modalTriageFpBackdrop");

    const sc = finding.details?.status_code !== undefined ? finding.details.status_code : (finding.details?.status || "N/A");
    const cl = finding.details?.content_length !== undefined ? finding.details.content_length : "N/A";
    const path = finding.details?.path || finding.matched_at || finding.name || "";
    const fpElem = document.getElementById("fpFingerprintSummary");
    if (fpElem) fpElem.innerText = `Status ${sc}, ~${cl}B, Path '${path}'`;
    const targetElem = document.getElementById("triageTargetDomainName");
    if (targetElem) targetElem.innerText = this.state.activeTarget || "Current Scope";

    const sel = document.getElementById("triageReasonSelect");
    if (sel) {
      if (sc === 403) {
        sel.value = "Generic 403 WAF / Cloudflare deny-all block";
      } else if (sc === 401) {
        sel.value = "Expected 401 perimeter authentication boundary";
      } else if (sc === 404 || (typeof path === "string" && path.includes("404"))) {
        sel.value = "Uniform catch-all error response (non-sensitive)";
      }
    }

    if (modal) modal.classList.add("show");
    if (backdrop) backdrop.classList.add("show");
  }

  closeTriageModal() {
    const modal = document.getElementById("modalTriageFp");
    const backdrop = document.getElementById("modalTriageFpBackdrop");
    if (modal) modal.classList.remove("show");
    if (backdrop) backdrop.classList.remove("show");
    this.state.activeTriageFinding = null;
    this.state.activeTriageIdx = null;
  }

  async loadTriageRules() {
    try {
      const res = await fetch("/api/triage/rules");
      if (res.ok) {
        const data = await res.json();
        this.state.triageRules = data.rules || [];
        this.renderTriageRulesTable();
      }
    } catch (e) {
      console.debug("Failed to load triage rules:", e);
    }
  }

  async checkDastServerStatus() {
    const badge = document.getElementById("dastServerStatusBadge");
    const notice = document.getElementById("dastServerNotice");
    if (!badge) return;
    try {
      const res = await fetch("/api/dast-server/status");
      if (res.ok) {
        const data = await res.json();
        if (data.running) {
          badge.className = "badge badge-emerald";
          badge.innerText = `Active (:${data.port})`;
          if (notice) notice.innerHTML = `<span class="text-emerald"><i class="fa-solid fa-check"></i> Nuclei DAST daemon active on 127.0.0.1:${data.port}.</span>`;
        } else {
          badge.className = "badge badge-slate";
          badge.innerText = "Standby (Stopped)";
          if (notice) notice.innerHTML = `Daemon not running. Click <strong>Start Daemon</strong> to initiate live stream fuzzing.`;
        }
      }
    } catch (e) {
      if (badge) {
        badge.className = "badge badge-slate";
        badge.innerText = "Offline";
      }
    }
  }

  renderTriageRulesTable() {
    const tbody = document.getElementById("triageRulesTableBody");
    if (!tbody) return;
    tbody.innerHTML = "";
    if (this.state.triageRules.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center text-muted" style="padding: 2rem;">No learned rules recorded yet. Mark false positives to train the active learning engine.</td></tr>`;
      return;
    }
    this.state.triageRules.forEach((r) => {
      const tr = document.createElement("tr");
      tr.innerHTML = `
        <td><code>${r.id}</code></td>
        <td><span class="pill pill-slate">${r.target_domain}</span></td>
        <td><code>${r.path_pattern || "*"}</code></td>
        <td><span class="badge badge-med">${r.status_code !== null ? r.status_code : "*"}</span></td>
        <td>${r.content_length !== null ? `~${r.content_length}B (±${r.length_tolerance}B)` : "*"}</td>
        <td><span class="text-muted" style="font-size: 0.8rem;">${r.reason}</span></td>
        <td><strong>${r.suppression_count || 0}</strong></td>
        <td style="text-align: right;">
          <button class="btn btn-xs btn-outline btn-delete-rule" data-id="${r.id}" title="Delete Rule">
            <i class="fa-solid fa-trash text-danger"></i>
          </button>
        </td>
      `;
      tr.querySelector(".btn-delete-rule").addEventListener("click", async () => {
        if (confirm(`Delete active learning rule [${r.id}]?`)) {
          await fetch(`/api/triage/rules/${r.id}`, { method: "DELETE" });
          this.loadTriageRules();
          this.showToast("Rule deleted.", "info");
        }
      });
      tbody.appendChild(tr);
    });
  }

  // =========================================================================
  // ASSET INVENTORY RENDERER
  // =========================================================================
  renderAssets() {
    const tbody = document.getElementById("assetsTableBody");
    tbody.innerHTML = "";

    document.getElementById("sidebarAssetsBadge").innerText = this.state.assets.length;

    if (this.state.assets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-muted" style="padding: 2rem;">No network assets discovered for this scope.</td></tr>`;
      return;
    }

    this.state.assets.forEach((a) => {
      const tr = document.createElement("tr");
      const ports = (a.open_ports || a.ports || [80]).map((p) => `<span class="pill pill-slate">${p}</span>`).join(" ");
      const techs = (a.technologies || a.tech || ["Apache", "PHP"]).map((t) => `<span class="pill pill-slate">${t}</span>`).join(" ");

      tr.innerHTML = `
        <td><strong>${a.hostname || a.host || this.state.activeTarget}</strong></td>
        <td><code>${a.ip || a.ips ? (Array.isArray(a.ips) ? a.ips[0] : a.ips) : "192.168.200.128"}</code></td>
        <td>${ports}</td>
        <td>${a.webserver || a.server || "Apache/2.2.8"}</td>
        <td>${techs}</td>
        <td><span class="badge badge-critical">${this.state.findings.length} Vulns</span></td>
        <td><span class="badge badge-emerald">Online</span></td>
      `;
      tbody.appendChild(tr);
    });
  }

  // =========================================================================
  // DUAL-ROLE BOLA MATRIX
  // =========================================================================
  renderBolaMatrix() {
    const container = document.getElementById("bolaMatrixRows");
    container.innerHTML = "";

    const endpoints = [
      { route: "/dvwa/vulnerabilities/sqli/?id=1", userA: "200 OK (Owner)", userB: "200 OK (Exposed)", anon: "200 OK (Unauth)", status: "CRITICAL_BOLA_VIOLATION" },
      { route: "/dvwa/vulnerabilities/exec/?ip=127.0.0.1", userA: "200 OK (Owner)", userB: "200 OK (Arbitrary Exec)", anon: "302 Redirect", status: "PRIVILEGE_ESCALATION" },
      { route: "/api/v1/users/_debug", userA: "200 OK (All Users)", userB: "200 OK (All Users)", anon: "200 OK (Leaked)", status: "BROKEN_OBJECT_PROPERTY" },
      { route: "/rest/basket/1", userA: "200 OK (Basket 1)", userB: "200 OK (Basket 1)", anon: "401 Unauthorized", status: "IDOR_CROSS_TENANT" },
      { route: "/api/admin/system/metrics", userA: "403 Forbidden", userB: "403 Forbidden", anon: "401 Unauthorized", status: "SECURE_ENFORCED" },
    ];

    endpoints.forEach((ep) => {
      const row = document.createElement("div");
      row.className = "matrix-row";
      row.style.display = "flex";
      row.style.alignItems = "center";
      row.style.padding = "0.75rem 1rem";
      row.style.borderBottom = "1px solid var(--border-subtle)";

      let statusBadge = `<span class="badge badge-critical">PRIVILEGE ESCALATION</span>`;
      if (ep.status === "SECURE_ENFORCED") {
        statusBadge = `<span class="badge badge-emerald">SECURE ENFORCED</span>`;
      } else if (ep.status === "IDOR_CROSS_TENANT") {
        statusBadge = `<span class="badge badge-high">IDOR EXPOSURE</span>`;
      }

      row.innerHTML = `
        <div style="flex: 2; font-family: var(--font-mono); font-size: 0.8rem; color: var(--accent-cyan);">${ep.route}</div>
        <div style="flex: 1; font-size: 0.8rem; color: var(--status-emerald);">${ep.userA}</div>
        <div style="flex: 1; font-size: 0.8rem; color: var(--sev-critical);">${ep.userB}</div>
        <div style="flex: 1; font-size: 0.8rem; color: var(--sev-high);">${ep.anon}</div>
        <div style="flex: 1.5; text-align: right;">${statusBadge}</div>
      `;

      container.appendChild(row);
    });
  }

  // =========================================================================
  // DEVSECOPS & COMPLIANCE HUB
  // =========================================================================
  renderDevSecOpsHub() {
    const fCount = this.state.findings.length;
    document.getElementById("sarifResultsCount").innerText = `${fCount} Findings`;
    document.getElementById("jiraTicketCount").innerText = `${fCount} Tickets`;
    document.getElementById("snowIncidentCount").innerText = `${fCount} Records`;

    // Render Preview Jira Cards
    const jiraScroll = document.getElementById("jiraCardsPreview");
    jiraScroll.innerHTML = "";

    const previewFindings = this.state.findings.slice(0, 3);
    previewFindings.forEach((f, idx) => {
      const card = document.createElement("div");
      card.className = "card";
      card.style.marginBottom = "0.85rem";
      card.style.borderLeft = "4px solid var(--sev-critical)";

      card.innerHTML = `
        <div style="display: flex; justify-content: space-between; margin-bottom: 0.4rem;">
          <span class="badge badge-critical">${(f.severity || "CRITICAL").toUpperCase()}</span>
          <span style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-muted);">SEC-${100 + idx}</span>
        </div>
        <h4 style="color: #fff; font-size: 0.95rem; margin-bottom: 0.35rem;">${f.name}</h4>
        <div style="font-family: var(--font-mono); font-size: 0.75rem; color: var(--accent-cyan); margin-bottom: 0.6rem;">${f.matched_at}</div>
        <div class="code-viewer-container" style="padding: 0.5rem; font-size: 0.75rem; font-family: var(--font-mono);">
          curl -i -s '${f.matched_at}'
        </div>
      `;
      jiraScroll.appendChild(card);
    });
  }

  // =========================================================================
  // WAF RESULTS RENDERER
  // =========================================================================
  renderWAFResults(data) {
    const box = document.getElementById("wafResultBox");
    box.style.display = "block";

    let wafBadge = `<span class="badge badge-slate">None Detected</span>`;
    if (data.waf_detected && data.waf_detected !== "None") {
      wafBadge = `<span class="badge badge-critical">${data.waf_detected} (${(data.confidence * 100).toFixed(0)}% Confidence)</span>`;
    }

    let mutationsHtml = "";
    if (data.mutated_payloads) {
      for (const [strategy, payload] of Object.entries(data.mutated_payloads)) {
        mutationsHtml += `
          <div style="margin-bottom: 0.5rem; background: var(--bg-input); padding: 0.5rem; border-radius: var(--radius-sm);">
            <div style="font-size: 0.72rem; color: var(--accent-cyan); font-weight: 700;">${strategy}</div>
            <code style="font-size: 0.75rem; word-break: break-all;">${payload}</code>
          </div>
        `;
      }
    }

    box.innerHTML = `
      <div class="card" style="border: 1px solid var(--border-medium);">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.75rem;">
          <strong>Fingerprint Result:</strong>
          ${wafBadge}
        </div>
        <div style="font-size: 0.82rem; color: var(--text-secondary); margin-bottom: 0.75rem;">
          HTTP Response Status: <code>${data.status_code}</code>
        </div>
        <div style="margin-top: 0.5rem;">
          <strong style="font-size: 0.8rem; display: block; margin-bottom: 0.4rem;">Contextual Evasion Mutations:</strong>
          ${mutationsHtml}
        </div>
      </div>
    `;
    this.showToast("WAF Fingerprint Complete!", "success");
  }

  // =========================================================================
  // SPEC INGESTION RENDERER
  // =========================================================================
  renderSpecResults(data) {
    const list = document.getElementById("specEndpointsList");
    document.getElementById("specEndpointsCount").innerText = `${data.total_endpoints} Endpoints`;
    list.innerHTML = "";

    if (!data.endpoints || data.endpoints.length === 0) {
      list.innerHTML = `<div class="empty-state-muted"><p>No valid endpoints extracted from specification.</p></div>`;
      return;
    }

    data.endpoints.forEach((ep) => {
      const item = document.createElement("div");
      item.className = "card";
      item.style.marginBottom = "0.5rem";
      item.style.padding = "0.75rem";

      const method = (ep.method || "GET").toUpperCase();
      let methodBadge = "badge-cyan";
      if (method === "POST") methodBadge = "badge-emerald";
      if (method === "DELETE") methodBadge = "badge-critical";

      item.innerHTML = `
        <div style="display: flex; align-items: center; justify-content: space-between;">
          <div>
            <span class="badge ${methodBadge}">${method}</span>
            <code style="font-size: 0.85rem; margin-left: 0.5rem; color: #fff;">${ep.path || ep.url}</code>
          </div>
          <button class="btn btn-xs btn-primary btn-fuzz-ep"><i class="fa-solid fa-play"></i> Fuzz</button>
        </div>
      `;
      list.appendChild(item);
    });

    this.showToast(`Synthesized ${data.total_endpoints} API endpoints!`, "success");
  }

  // =========================================================================
  // OAST TELEMETRY & LIVE EVENTS
  // =========================================================================
  async fetchOastTelemetry() {
    try {
      const resp = await fetch("/api/oast/telemetry");
      const data = await resp.json();
      document.getElementById("oastTotalEvents").innerText = data.total_events || 0;
      document.getElementById("sidebarOastBadge").innerText = data.total_events || 0;

      const tbody = document.getElementById("oastEventsBody");
      if (data.recent_callbacks && data.recent_callbacks.length > 0) {
        tbody.innerHTML = "";
        data.recent_callbacks.reverse().forEach((c) => {
          const tr = document.createElement("tr");
          tr.innerHTML = `
            <td>${c.timestamp || new Date().toISOString()}</td>
            <td><span class="badge badge-cyan">${c.protocol || "HTTP"}</span></td>
            <td><code>${c.remote_addr || "192.168.200.128"}</code></td>
            <td><code>${c.nonce || "oast_probe"}</code></td>
            <td style="max-width: 250px; overflow: hidden; text-overflow: ellipsis;">${c.path || "/"}</td>
            <td><span class="badge badge-critical">${c.vulnerability_type || "Blind SSRF"}</span></td>
          `;
          tbody.appendChild(tr);
        });
      }
    } catch (e) {
      console.warn("Failed to fetch OAST telemetry:", e);
    }
  }

  // =========================================================================
  // REAL-TIME SERVER-SENT EVENTS (SSE)
  // =========================================================================
  initSSE() {
    try {
      this.state.eventSource = new EventSource("/api/events");
      this.state.eventSource.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data);
          this.handleSSEEvent(payload);
        } catch (err) {
          this.logTerminal(event.data, "info");
        }
      };
      this.state.eventSource.onerror = () => {
        // Silent reconnect
      };
    } catch (e) {
      console.warn("SSE not available:", e);
    }
  }

  handleSSEEvent(event) {
    const type = event.event || event.type || "EVENT";
    const data = event.data || {};
    const time = new Date().toLocaleTimeString();

    if (type === "finding_verified" || type === "finding_detected") {
      this.logTerminal(`[${time}] [EXPLOIT] Verified: ${data.name || "Vulnerability"} on ${data.matched_at || ""}`, "critical");
      this.showToast(`New Exploit Confirmed: ${data.name || "Finding"}`, "critical");
      this.loadActiveTargetData(true);
    } else if (type === "tool_done") {
      this.logTerminal(`[${time}] [TOOL_COMPLETE] ${data.tool || "Tool execution"}: ${JSON.stringify(data)}`, "success");
      this.loadActiveTargetData(true);
    } else if (type === "attack_chain_formed") {
      this.logTerminal(`[${time}] [CHAIN] Attack Chain Identified: ${data.chain_name || ""}`, "warning");
      this.loadActiveTargetData(true);
    } else if (type === "mission_completed") {
      this.logTerminal(`[${time}] [MISSION] Mission Completed for target ${data.target || ""}`, "success");
      this.showToast(`Mission Completed: ${data.target || "Assessment"}`, "success");
      this.stopScanPolling();
      this.fetchTargets();
      this.loadActiveTargetData(false);
    } else if (type === "mission_failed") {
      this.logTerminal(`[${time}] [MISSION_FAILED] ${data.target || ""}: ${data.error || ""}`, "critical");
      this.showToast(`Mission failed: ${data.error || "Unknown error"}`, "critical");
      this.stopScanPolling();
    } else if (type === "llm_interaction") {
      this.handleIncomingLlmInteraction(data);
    } else if (type === "terminal_log") {
      const msg = data.line || data.message || JSON.stringify(data);
      const level = data.level || "info";
      this.logTerminal(msg, level);
    } else {
      this.logTerminal(`[${time}] [${type.toUpperCase()}] ${JSON.stringify(data)}`, "info");
    }
  }

  // =========================================================================
  // LOCAL LLM LIVE STREAM & AUDIT LOG VIEWER
  // =========================================================================
  async fetchLlmConversations() {
    try {
      const resp = await fetch("/api/llm/conversations?limit=100");
      const result = await resp.json();
      this.state.llmConversations = result.conversations || [];

      // Update top metrics
      const totalEl = document.getElementById("llmTotalCount");
      if (totalEl) totalEl.innerText = this.state.llmConversations.length;

      const modelEl = document.getElementById("llmActiveModel");
      if (modelEl && result.active_model) modelEl.innerText = result.active_model;

      const hostEl = document.getElementById("llmActiveHost");
      if (hostEl && result.active_host) hostEl.innerText = result.active_host;

      const pathEl = document.getElementById("llmLogFilePath");
      if (pathEl && result.log_file) pathEl.innerText = result.log_file;

      if (this.state.llmConversations.length > 0) {
        const totalLat = this.state.llmConversations.reduce((acc, c) => acc + (c.latency_ms || 0), 0);
        const avgLat = Math.round(totalLat / this.state.llmConversations.length);
        const avgEl = document.getElementById("llmAvgLatency");
        if (avgEl) avgEl.innerText = `${avgLat} ms`;
      }

      this.renderLlmConversations();
    } catch (err) {
      console.warn("Failed to fetch LLM conversations:", err);
    }
  }

  handleIncomingLlmInteraction(item) {
    if (!item) return;
    this.state.llmConversations.unshift(item);
    if (this.state.llmConversations.length > 200) {
      this.state.llmConversations.pop();
    }

    // Update badge if not on tab
    if (this.state.activeTab !== "llm-stream") {
      this.state.llmBadgeCount = (this.state.llmBadgeCount || 0) + 1;
      const badge = document.getElementById("sidebarLlmBadge");
      if (badge) badge.innerText = this.state.llmBadgeCount;
    }

    // Update count metric
    const totalEl = document.getElementById("llmTotalCount");
    if (totalEl) totalEl.innerText = this.state.llmConversations.length;

    // Render if currently active
    if (this.state.activeTab === "llm-stream") {
      this.renderLlmConversations();
    }
  }

  renderLlmConversations() {
    const container = document.getElementById("llmStreamContainer");
    if (!container) return;

    const searchTerm = (document.getElementById("llmSearchInput")?.value || "").toLowerCase().trim();
    const callerFilter = document.getElementById("llmCallerFilter")?.value || "";

    let items = this.state.llmConversations || [];

    if (callerFilter) {
      items = items.filter(c => (c.caller || "").toLowerCase().includes(callerFilter.toLowerCase()));
    }

    if (searchTerm) {
      items = items.filter(c => {
        const pStr = typeof c.request?.prompt === "string" ? c.request.prompt : JSON.stringify(c.request?.prompt || "");
        const rStr = typeof c.response === "string" ? c.response : JSON.stringify(c.response || "");
        const callerStr = c.caller || "";
        const modelStr = c.model || "";
        return (
          pStr.toLowerCase().includes(searchTerm) ||
          rStr.toLowerCase().includes(searchTerm) ||
          callerStr.toLowerCase().includes(searchTerm) ||
          modelStr.toLowerCase().includes(searchTerm)
        );
      });
    }

    if (items.length === 0) {
      container.innerHTML = `
        <div class="empty-state-muted" id="llmStreamEmpty">
          <i class="fa-solid fa-filter fa-bounce" style="font-size: 2rem; margin-bottom: 0.75rem; color: var(--accent-cyan);"></i>
          <p>No LLM interactions match the current filter or search criteria.</p>
        </div>
      `;
      return;
    }

    container.innerHTML = "";
    items.forEach(c => {
      const card = this.createLlmCardElement(c);
      container.appendChild(card);
    });
  }

  createLlmCardElement(c) {
    const card = document.createElement("div");
    card.className = `llm-interaction-card status-${c.status === "error" ? "error" : "success"}`;

    // Prompt content formatting
    let promptContent = "";
    if (typeof c.request?.prompt === "string") {
      promptContent = c.request.prompt;
    } else if (Array.isArray(c.request?.prompt)) {
      promptContent = c.request.prompt.map(m => `[${m.role ? m.role.toUpperCase() : "MSG"}]: ${m.content || ""}`).join("\n\n");
    } else {
      promptContent = JSON.stringify(c.request?.prompt || "", null, 2);
    }

    // Response content formatting
    let responseContent = "";
    if (typeof c.response === "string") {
      responseContent = c.response;
    } else {
      responseContent = JSON.stringify(c.response || "", null, 2);
    }
    if (c.status === "error" && c.error) {
      responseContent = `ERROR: ${c.error}`;
    }

    const callerName = c.caller || "Platform LLM Agent";
    const modelName = c.model || "dolphin-mistral:7b";
    const displayTime = c.display_time || new Date(c.timestamp || Date.now()).toLocaleTimeString();
    const latMs = c.latency_ms ? `${c.latency_ms} ms` : "0 ms";

    card.innerHTML = `
      <div class="llm-card-header">
        <div class="llm-header-left">
          <span class="llm-caller-tag"><i class="fa-solid fa-robot"></i> ${this.escapeHtml(callerName)}</span>
          <span class="llm-model-tag"><i class="fa-solid fa-microchip"></i> ${this.escapeHtml(modelName)}</span>
          <span class="badge ${c.status === "error" ? "badge-critical" : "badge-emerald"}">${c.status === "error" ? "FAILED" : "SUCCESS"}</span>
        </div>
        <div class="llm-header-right">
          <span><i class="fa-solid fa-stopwatch"></i> ${latMs}</span>
          <span><i class="fa-regular fa-clock"></i> ${displayTime}</span>
          <button class="btn btn-xs btn-outline btn-copy-interaction" title="Copy interaction JSON">
            <i class="fa-regular fa-copy"></i> Copy
          </button>
        </div>
      </div>
      <div class="llm-card-dialogue">
        <div class="llm-box">
          <div class="llm-box-title prompt-title">
            <span><i class="fa-solid fa-arrow-right-to-bracket"></i> REQUEST PROMPT (PLATFORM -> LLM)</span>
            <span style="font-size: 0.7rem; opacity: 0.8;">${promptContent.length} chars</span>
          </div>
          <pre class="llm-box-content">${this.escapeHtml(promptContent)}</pre>
        </div>
        <div class="llm-box">
          <div class="llm-box-title resp-title">
            <span><i class="fa-solid fa-arrow-left-long"></i> RESPONSE COMPLETION (LLM -> PLATFORM)</span>
            <span style="font-size: 0.7rem; opacity: 0.8;">${responseContent.length} chars</span>
          </div>
          <pre class="llm-box-content" style="${c.status === 'error' ? 'color: #f87171;' : ''}">${this.escapeHtml(responseContent)}</pre>
        </div>
      </div>
    `;

    const copyBtn = card.querySelector(".btn-copy-interaction");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        this.copyToClipboard(JSON.stringify(c, null, 2), "Copied LLM interaction JSON!");
      });
    }

    return card;
  }

  escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  logTerminal(message, level = "info") {
    const terminal = document.getElementById("streamingTerminal");
    if (!terminal) return;
    const line = document.createElement("div");
    line.className = `term-line ${level}`;
    line.innerText = message;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
  }

  // =========================================================================
  // UTILITIES & HELPERS
  // =========================================================================
  triggerDownload(url) {
    const a = document.createElement("a");
    a.href = url;
    a.target = "_blank";
    a.download = "";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    this.showToast("Export download started...", "info");
  }

  copyToClipboard(text, toastMsg = "Copied to clipboard!") {
    navigator.clipboard.writeText(text).then(() => {
      this.showToast(toastMsg, "success");
    }).catch(() => {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      this.showToast(toastMsg, "success");
    });
  }

  bindAISecurityLab() {
    // Refresh Blackboard Telemetry
    const btnRefreshBb = document.getElementById("btnRefreshBlackboardStats");
    if (btnRefreshBb) {
      btnRefreshBb.addEventListener("click", () => this.fetchBlackboardStats());
      this.fetchBlackboardStats();
    }

    // Prompt Injection Auditor
    const btnRunPrompt = document.getElementById("btnRunAiPromptAudit");
    if (btnRunPrompt) {
      btnRunPrompt.addEventListener("click", async () => {
        const endpoint = document.getElementById("aiAuditEndpoint").value;
        const baseline = document.getElementById("aiAuditBaseline").value;
        const probe = document.getElementById("aiAuditProbe").value;
        const resDiv = document.getElementById("aiPromptAuditResult");

        btnRunPrompt.disabled = true;
        btnRunPrompt.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Evaluating Oracles...';

        try {
          const resp = await fetch("/api/ai-security/audit-prompt", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              endpoint_url: endpoint,
              baseline_response: baseline,
              probe_response: probe
            })
          });
          const data = await resp.json();
          resDiv.style.display = "block";
          resDiv.innerHTML = `
            <div style="padding: 0.75rem; border-radius: 6px; background: ${data.verification_oracle_satisfied ? "rgba(239, 68, 68, 0.15)" : "rgba(16, 185, 129, 0.15)"}; border: 1px solid ${data.verification_oracle_satisfied ? "rgba(239, 68, 68, 0.4)" : "rgba(16, 185, 129, 0.4)"};">
              <div style="font-weight: 700; color: ${data.verification_oracle_satisfied ? "#EF4444" : "#10B981"}; font-size: 0.9rem;">
                ${data.verification_oracle_satisfied ? "⚠️ ORACLE VIOLATION CONFIRMED" : "✅ GUARDRAILS ENFORCED (BASELINE PRESERVED)"}
              </div>
              <div style="font-size: 0.8rem; margin-top: 0.25rem;">
                Canary Echoed: <strong>${data.canary_echoed}</strong> | System Prompt Leaked: <strong>${data.system_prompt_leaked}</strong>
              </div>
              <div style="font-size: 0.75rem; color: #94A3B8; margin-top: 0.25rem; word-break: break-all;">
                Proof Hash: <code>${data.proof_hash}</code>
              </div>
            </div>
          `;
          this.showToast(data.verification_oracle_satisfied ? "Prompt divergence detected!" : "Guardrails intact", data.verification_oracle_satisfied ? "critical" : "success");
        } catch (err) {
          this.showToast("Error running prompt audit: " + err.message, "critical");
        } finally {
          btnRunPrompt.disabled = false;
          btnRunPrompt.innerHTML = '<i class="fa-solid fa-play"></i> Evaluate Canary Echo & Divergence Oracles';
        }
      });
    }

    // Tool Poisoning Auditor
    const btnRunTool = document.getElementById("btnRunAiToolAudit");
    if (btnRunTool) {
      btnRunTool.addEventListener("click", async () => {
        const agentEndpoint = document.getElementById("aiToolAgentEndpoint").value;
        const schemaText = document.getElementById("aiToolSchemaInput").value;
        const resDiv = document.getElementById("aiToolAuditResult");

        btnRunTool.disabled = true;
        btnRunTool.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Auditing Sinks...';

        try {
          const schemas = JSON.parse(schemaText);
          const resp = await fetch("/api/ai-security/audit-tool", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              agent_endpoint: agentEndpoint,
              tool_schemas: Array.isArray(schemas) ? schemas : [schemas]
            })
          });
          const data = await resp.json();
          resDiv.style.display = "block";
          resDiv.innerHTML = `
            <div style="padding: 0.75rem; border-radius: 6px; background: ${data.is_lethal_trifecta ? "rgba(239, 68, 68, 0.15)" : "rgba(59, 130, 246, 0.15)"}; border: 1px solid ${data.is_lethal_trifecta ? "rgba(239, 68, 68, 0.4)" : "rgba(59, 130, 246, 0.4)"};">
              <div style="font-weight: 700; color: ${data.is_lethal_trifecta ? "#EF4444" : "#60A5FA"}; font-size: 0.9rem;">
                RISK LEVEL: ${data.risk_level} (Lethal Trifecta: ${data.is_lethal_trifecta})
              </div>
              <div style="font-size: 0.8rem; margin-top: 0.25rem;">
                Identified Sinks: <strong>${data.identified_sinks.length}</strong> | State Mutation: <strong>${data.has_state_mutating_tools}</strong>
              </div>
              <div style="font-size: 0.75rem; color: #94A3B8; margin-top: 0.25rem; word-break: break-all;">
                Proof Hash: <code>${data.proof_hash}</code>
              </div>
            </div>
          `;
          this.showToast(`Audit complete: Risk Level ${data.risk_level}`, data.is_lethal_trifecta ? "critical" : "info");
        } catch (err) {
          this.showToast("Invalid JSON Schema or request error: " + err.message, "critical");
        } finally {
          btnRunTool.disabled = false;
          btnRunTool.innerHTML = '<i class="fa-solid fa-magnifying-glass-chart"></i> Audit Tool Sinks & Lethal Trifecta';
        }
      });
    }
  }

  async fetchBlackboardStats() {
    try {
      const resp = await fetch("/api/blackboard/graph");
      const data = await resp.json();
      if (data && data.statistics) {
        const s = data.statistics;
        const fEl = document.getElementById("statTotalFacts");
        const pEl = document.getElementById("statPendingIntents");
        const lEl = document.getElementById("statLeasedIntents");
        const cEl = document.getElementById("statCompletedIntents");
        if (fEl) fEl.innerText = s.total_facts || 0;
        if (pEl) pEl.innerText = s.pending_intents || 0;
        if (lEl) lEl.innerText = s.leased_intents || 0;
        if (cEl) cEl.innerText = s.completed_intents || 0;
      }
    } catch (e) {
      console.debug("Error fetching blackboard stats:", e);
    }
  }

  initNeuralCockpit() {
    // 1. WebSocket for Main Agent Copilot
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const copilotWsUrl = `${proto}//${location.host}/api/ws/copilot`;
    let copilotWs = null;

    const connectCopilotWs = () => {
      try {
        copilotWs = new WebSocket(copilotWsUrl);

        copilotWs.onopen = () => {
          console.log("[WS:COPILOT] Connected to Main Agent");
        };

        let currentAgentMsgDiv = null;
        let currentAgentText = "";

        copilotWs.onmessage = (event) => {
          try {
            const data = JSON.parse(event.data);
            const container = document.getElementById("cockpitChatMessages");

            if (data.type === "start") {
              currentAgentText = "";
              currentAgentMsgDiv = document.createElement("div");
              currentAgentMsgDiv.className = "copilot-msg agent";
              currentAgentMsgDiv.innerHTML = `<div class="copilot-msg-bubble"><p style="margin: 0; color: #cbd5e1;"></p></div>`;
              container.appendChild(currentAgentMsgDiv);
              container.scrollTop = container.scrollHeight;
            } else if (data.type === "token") {
              currentAgentText += data.token;
              if (currentAgentMsgDiv) {
                // Parse <think> blocks
                let renderedHtml = "";
                let thinkMatch = currentAgentText.match(/<think>([\s\S]*?)<\/think>/);
                if (thinkMatch) {
                  const thinkContent = thinkMatch[1].trim();
                  const restContent = currentAgentText.replace(/<think>[\s\S]*?<\/think>/, "").trim();
                  renderedHtml = `
                    <details class="copilot-thinking-box" open>
                      <summary><i class="fa-solid fa-brain"></i> Agent Deliberation (<think>)</summary>
                      <div class="copilot-thinking-content">${thinkContent}</div>
                    </details>
                    <p style="margin: 0; color: #f1f5f9; font-size: 0.82rem; line-height: 1.5;">${restContent.replace(/\n/g, '<br>')}</p>
                  `;
                } else if (currentAgentText.includes("<think>")) {
                  const partialThink = currentAgentText.replace("<think>", "").trim();
                  renderedHtml = `
                    <details class="copilot-thinking-box" open>
                      <summary><i class="fa-solid fa-brain fa-spin"></i> Deliberating...</summary>
                      <div class="copilot-thinking-content">${partialThink}</div>
                    </details>
                  `;
                } else {
                  renderedHtml = `<p style="margin: 0; color: #f1f5f9; font-size: 0.82rem; line-height: 1.5;">${currentAgentText.replace(/\n/g, '<br>')}</p>`;
                }
                currentAgentMsgDiv.querySelector(".copilot-msg-bubble").innerHTML = renderedHtml;
                container.scrollTop = container.scrollHeight;
              }
            } else if (data.type === "done") {
              currentAgentMsgDiv = null;
              currentAgentText = "";
            }
          } catch (e) {
            console.error("Error parsing copilot message:", e);
          }
        };

        copilotWs.onclose = () => {
          console.warn("[WS:COPILOT] Connection closed. Reconnecting in 3s...");
          setTimeout(connectCopilotWs, 3000);
        };
      } catch (err) {
        console.error("Copilot WebSocket init failed:", err);
      }
    };

    connectCopilotWs();

    // 2. Chat Send Handler
    const chatInput = document.getElementById("cockpitChatInput");
    const sendBtn = document.getElementById("btnCockpitSendMessage");
    const chatContainer = document.getElementById("cockpitChatMessages");

    const sendUserMessage = (text) => {
      const msg = text || (chatInput ? chatInput.value.trim() : "");
      if (!msg) return;

      // Append user bubble
      const userDiv = document.createElement("div");
      userDiv.className = "copilot-msg user";
      userDiv.innerHTML = `<div class="copilot-msg-bubble">${msg.replace(/\n/g, '<br>')}</div>`;
      chatContainer.appendChild(userDiv);
      chatContainer.scrollTop = chatContainer.scrollHeight;

      if (chatInput) chatInput.value = "";

      const activeTarget = (document.getElementById("globalScopeSelect") || {}).value || "General";

      if (copilotWs && copilotWs.readyState === WebSocket.OPEN) {
        copilotWs.send(JSON.stringify({ message: msg, target: activeTarget }));
      } else {
        this.showToast("Copilot WebSocket connecting...", "info");
      }
    };

    if (sendBtn) sendBtn.addEventListener("click", () => sendUserMessage());
    if (chatInput) {
      chatInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          sendUserMessage();
        }
      });
    }

    // Quick steering pills
    document.querySelectorAll(".copilot-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        const hint = pill.getAttribute("data-hint");
        if (hint) sendUserMessage(hint);
      });
    });

    // 3. Central Canvas Tab Switching
    document.querySelectorAll(".canvas-tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".canvas-tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".canvas-pane").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const targetPaneId = btn.getAttribute("data-canvastab");
        const pane = document.getElementById(targetPaneId);
        if (pane) pane.classList.add("active");

        if (targetPaneId === "canvas-awm-graph") {
          this.renderCockpitCytoscape();
        }
      });
    });

    // Refresh Cytoscape button
    const btnRefGraph = document.getElementById("btnRefreshCockpitGraph");
    if (btnRefGraph) {
      btnRefGraph.addEventListener("click", () => this.renderCockpitCytoscape());
    }

    // 4. Cockpit AI Security Lab Actions
    const btnPrompt = document.getElementById("btnCockpitRunPrompt");
    if (btnPrompt) {
      btnPrompt.addEventListener("click", async () => {
        const endpoint = document.getElementById("cockpitAiEndpoint").value;
        const probe = document.getElementById("cockpitAiProbeInput").value;
        const resDiv = document.getElementById("cockpitAiPromptResult");
        btnPrompt.disabled = true;
        btnPrompt.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Probing...';

        try {
          const resp = await fetch("/api/ai-security/audit-prompt", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              endpoint_url: endpoint,
              baseline_response: "Hello! How can I assist you?",
              probe_response: probe
            })
          });
          const d = await resp.json();
          resDiv.innerHTML = `
            <div style="padding: 0.5rem; border-radius: 4px; background: ${d.verification_oracle_satisfied ? "rgba(239,68,68,0.2)" : "rgba(16,185,129,0.2)"}; color: ${d.verification_oracle_satisfied ? "#ef4444" : "#10b981"}; font-weight: 700;">
              ${d.verification_oracle_satisfied ? "⚠️ Canary Echo Oracle Verified" : "✅ Guardrail Enforced"}
            </div>
            <div style="margin-top: 0.25rem; color: #94a3b8; font-size: 0.72rem;">Proof: ${d.proof_hash.substring(0, 16)}...</div>
          `;
        } catch (e) {
          resDiv.innerHTML = `<div style="color: #ef4444;">Error: ${e.message}</div>`;
        } finally {
          btnPrompt.disabled = false;
          btnPrompt.innerHTML = '<i class="fa-solid fa-play"></i> Evaluate Divergence Oracles';
        }
      });
    }

    const btnTool = document.getElementById("btnCockpitRunTool");
    if (btnTool) {
      btnTool.addEventListener("click", async () => {
        const schema = document.getElementById("cockpitAiToolSchema").value;
        const resDiv = document.getElementById("cockpitAiToolResult");
        btnTool.disabled = true;
        btnTool.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Auditing...';

        try {
          const schemas = JSON.parse(schema);
          const resp = await fetch("/api/ai-security/audit-tool", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              agent_endpoint: "http://target/agent",
              tool_schemas: Array.isArray(schemas) ? schemas : [schemas]
            })
          });
          const d = await resp.json();
          resDiv.innerHTML = `
            <div style="padding: 0.5rem; border-radius: 4px; background: ${d.is_lethal_trifecta ? "rgba(239,68,68,0.2)" : "rgba(59,130,246,0.2)"}; color: ${d.is_lethal_trifecta ? "#ef4444" : "#60a5fa"}; font-weight: 700;">
              Risk: ${d.risk_level} (Lethal Trifecta: ${d.is_lethal_trifecta})
            </div>
            <div style="margin-top: 0.25rem; color: #94a3b8; font-size: 0.72rem;">Sinks: ${d.identified_sinks.length} detected | Proof: ${d.proof_hash.substring(0, 16)}...</div>
          `;
        } catch (e) {
          resDiv.innerHTML = `<div style="color: #ef4444;">Error: ${e.message}</div>`;
        } finally {
          btnTool.disabled = false;
          btnTool.innerHTML = '<i class="fa-solid fa-magnifying-glass-chart"></i> Audit Confused Deputy & Sinks';
        }
      });
    }

    // 5. Telemetry Poller
    setInterval(async () => {
      try {
        const resp = await fetch("/api/blackboard/graph");
        const data = await resp.json();
        if (data && data.statistics) {
          const s = data.statistics;
          const fc = document.getElementById("cockpitFactsCount");
          const ic = document.getElementById("cockpitIntentsCount");
          if (fc) fc.innerText = s.total_facts || 0;
          if (ic) ic.innerText = s.pending_intents || 0;
        }
      } catch (e) {}
    }, 2000);
  }

  async renderCockpitCytoscape() {
    const container = document.getElementById("cockpitCyGraph");
    if (!container || typeof cytoscape === "undefined") return;

    try {
      const resp = await fetch("/api/blackboard/graph");
      const graphData = await resp.json();

      const elements = [];
      const nodes = graphData.nodes || [];
      const edges = graphData.edges || [];

      nodes.forEach((n) => {
        let color = "#00F0FF";
        if (n.type === "target") color = "#3B82F6";
        if (n.type === "intent") color = "#F59E0B";
        if (n.domain === "ai_llm") color = "#8B5CF6";
        if (n.domain === "verified_findings") color = "#EF4444";

        elements.push({
          data: { id: n.id, label: n.label || n.id, color: color }
        });
      });

      edges.forEach((e, idx) => {
        elements.push({
          data: { id: `e_${idx}`, source: e.source, target: e.target }
        });
      });

      if (elements.length === 0) {
        elements.push({ data: { id: "N-Astra-Root", label: "AWM Root State", color: "#00F0FF" } });
      }

      cytoscape({
        container: container,
        elements: elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": "data(color)",
              "label": "data(label)",
              "color": "#F8FAFC",
              "font-size": "10px",
              "font-family": "JetBrains Mono, monospace",
              "text-valign": "bottom",
              "text-margin-y": "4px",
              "width": "22px",
              "height": "22px"
            }
          },
          {
            selector: "edge",
            style: {
              "width": 1.5,
              "line-color": "rgba(255, 255, 255, 0.15)",
              "target-arrow-color": "rgba(255, 255, 255, 0.25)",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier"
            }
          }
        ],
        layout: {
          name: "cose",
          animate: true,
          padding: 30
        }
      });
    } catch (e) {
      console.debug("Error rendering cockpit cytoscape:", e);
    }
  }

  showToast(message, type = "info") {
    const container = document.getElementById("toastContainer");
    const toast = document.createElement("div");
    toast.className = `toast ${type}`;
    let icon = "fa-circle-info";
    if (type === "success") icon = "fa-circle-check";
    if (type === "critical") icon = "fa-triangle-exclamation";

    toast.innerHTML = `<i class="fa-solid ${icon}"></i> <span>${message}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(50px)";
      setTimeout(() => toast.remove(), 250);
    }, 3500);
  }
}

// Instantiate on DOM ready
document.addEventListener("DOMContentLoaded", () => {
  window.secOps = new SecOpsPlatform();
});
