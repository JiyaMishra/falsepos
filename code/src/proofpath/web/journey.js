/* Pure helpers for the guided journey. No DOM, so they can be tested with node. */
(function (root) {
  const SEV = {CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1};
  const VERDICT_PRIORITY = {NEEDS_MANUAL_REVIEW: 3, LIKELY_VALID: 2, LIKELY_FALSE_POSITIVE: 1};
  const STEPS = [["load", "Load data"], ["analyse", "Analyse"], ["review", "Review"], ["export", "Export report"]];

  function stage(d) {
    if (!d || !d.total) return "load";
    if (!d.analysed) return "analyse";
    return d.awaiting_review > 0 ? "review" : "export";
  }
  function steps(d) {
    const cur = STEPS.findIndex(s => s[0] === stage(d));
    return STEPS.map((s, i) => ({key: s[0], label: s[1], number: i + 1,
      state: i < cur ? "done" : i === cur ? "now" : "todo"}));
  }
  function queueOrder(rows) {
    const open = (rows || []).filter(r => !r.review || r.review.status !== "reviewed");
    return open.slice().sort((a, b) =>
      (SEV[b.severity] || 0) - (SEV[a.severity] || 0)
      || (VERDICT_PRIORITY[b.verdict] || 0) - (VERDICT_PRIORITY[a.verdict] || 0)
      || (b.risk || 0) - (a.risk || 0)
      || String(a.finding_id).localeCompare(String(b.finding_id)));
  }
  function nextAction(d) {
    const st = stage(d);
    if (st === "load") return {stage: st, title: "Load some findings", text: "Use the practice data or upload your own scanner file.", button: "Load demo data", action: "demo"};
    if (st === "analyse") return {stage: st, title: "Analyse the findings", text: `${d.total} findings are loaded but none are checked yet.`, button: "Analyse all", action: "analyse"};
    if (st === "review") {
      const first = queueOrder(d.queue)[0];
      if (first) return {stage: st, title: `Review ${first.finding_id}`, text: first.why || first.title || "Open it and record your decision.",
        button: "Start review", action: "open", href: `#/finding/${first.finding_id}`};
      return {stage: st, title: "Open the findings list", text: "Pick the next item to review.", button: "Open findings", action: "open", href: "#/workbench"};
    }
    return {stage: st, title: "Export the evidence report", text: "Every finding has a decision. Download or print the report.", button: "Open findings", action: "open", href: "#/workbench"};
  }
  function split(byVerdict) {
    const keys = ["LIKELY_FALSE_POSITIVE", "NEEDS_MANUAL_REVIEW", "LIKELY_VALID"];
    const total = keys.reduce((n, k) => n + ((byVerdict || {})[k] || 0), 0);
    return keys.map(k => {
      const count = (byVerdict || {})[k] || 0;
      return {key: k, count, percent: total ? Math.round(count * 1000 / total) / 10 : 0};
    });
  }
  function scoreBar(total, thresholds, kind) {
    const t = Math.max(0, Math.min(100, Number(total) || 0));
    const key = kind === "fp" ? "likely_false_positive.min_fp_confidence" : "likely_false_positive.min_reference_score";
    const hi = thresholds ? thresholds[key] : null;
    return {total: t, percent: t, marker: hi == null ? null : Math.max(0, Math.min(100, hi))};
  }
  function pickDemoCases(rows) {
    const used = new Set(), list = (rows || []).filter(r => r.verdict && !r.duplicate_of);
    const take = (test, label, why) => {
      const r = list.find(x => !used.has(x.finding_id) && test(x));
      if (!r) return null;
      used.add(r.finding_id);
      return {id: r.finding_id, label, why};
    };
    const fp = r => r.verdict === "LIKELY_FALSE_POSITIVE";
    const out = [
      take(r => fp(r) && /unreachable|dead|unused|never called/i.test(r.title + " " + (r.why || "")), "Dead code", "The flagged line can never run."),
      take(r => fp(r) && /credential|password|secret|token|key/i.test(r.title), "Externalised secret", "The value is read from configuration, not written in code."),
      take(r => fp(r) && /authoriz|authenticat|identifier|endpoint/i.test(r.title), "Upstream control", "A check upstream protects every route."),
      take(r => r.verdict === "LIKELY_VALID", "True positive", "A real route reaches the flaw."),
      take(r => r.verdict === "NEEDS_MANUAL_REVIEW", "Not enough evidence", "Key facts are missing, so a person must decide."),
    ];
    const fallbacks = [["LIKELY_FALSE_POSITIVE", "False positive"], ["LIKELY_VALID", "True positive"], ["NEEDS_MANUAL_REVIEW", "Not enough evidence"]];
    const picked = out.filter(Boolean);
    for (const [v, label] of fallbacks) {
      if (picked.length >= 4) break;
      if (!picked.some(p => p.label === label)) {
        const c = take(r => r.verdict === v, label, "A typical case of this kind.");
        if (c) picked.push(c);
      }
    }
    return picked.slice(0, 4);
  }
  const api = {SEV, STEPS, stage, steps, queueOrder, nextAction, split, scoreBar, pickDemoCases};
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.PPJ = api;
})(typeof window !== "undefined" ? window : globalThis);
