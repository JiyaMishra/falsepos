/* Pure helpers for the extra engine fields (change conditions, look-alikes, stale markers, upload notices, guard wording).
   No DOM and no scoring: they only reshape what the API returned. Every field may be missing. */
(function (root) {
  const ACCESS_CONTROL_CWES = ["862", "285", "639", "863"];
  const MIN_NOTE = 10;
  const arr = x => Array.isArray(x) ? x : [];

  function changeConditions(verdict) {
    return arr(verdict && verdict.change_conditions).filter(c => c && c.if_resolved).map(c => ({
      text: String(c.if_resolved), changes: c.changes_verdict === true, labelAfter: c.label_after || null,
      file: c.file_path || null, line: c.line != null ? c.line : (c.line_number != null ? c.line_number : null)}));
  }
  function lookAlikes(verdict, limit = 2) {
    return arr(verdict && verdict.look_alikes).slice(0, limit).map(a => {
      if (a.relation === "differs") {
        return {kind: "differs", caseId: a.case_id, disposition: a.past_disposition || "",
          text: `Looks like ${a.case_id} (${a.past_disposition || "past case"}), but ${a.differing_detail || "a deciding detail differs"}`, here: a.here || null};
      }
      return {kind: "same", caseId: a.case_id, text: `Same deciding detail as ${a.case_id}`};
    });
  }
  function staleInfo(d) {
    const row = (d && d.row) || {}, review = (d && d.review) || {};
    return {stale: !!row.stale, codeChanged: review.code_changed_since_review === true};
  }
  function uploadNotice(r) {
    r = r || {};
    const ids = arr(r.rescan_finding_ids);
    return {loaded: r.loaded || 0, errors: arr(r.errors), warnings: arr(r.warnings),
      prompt: r.prompt || null, rescanIds: ids, showPrompt: !!r.prompt && ids.length > 0};
  }
  function guardWording(guard, cwe) {
    const base = {kind: guard && guard.kind};
    if (guard && guard.kind === "AUTHENTICATION" && ACCESS_CONTROL_CWES.includes(String(cwe || "").replace(/^CWE-/i, ""))) {
      return {...base, text: "identifies the user; does not check access to this record", protects: false};
    }
    return {...base, text: null, protects: null};
  }
  function noteProblem(action, notes) {
    if (action !== "EDIT" && action !== "REJECT") return null;
    const n = String(notes || "").trim().length;
    return n >= MIN_NOTE ? null : `An override needs a note of at least ${MIN_NOTE} characters (you have ${n}). What you typed is kept.`;
  }
  const api = {ACCESS_CONTROL_CWES, MIN_NOTE, changeConditions, lookAlikes, staleInfo, uploadNotice, guardWording, noteProblem};
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.PPP = api;
})(typeof window !== "undefined" ? window : globalThis);
