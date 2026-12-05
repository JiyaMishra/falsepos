/* Select source files before reading or sending their contents. */
"use strict";

const FolderUpload = (() => {
  function entries(files) {
    const selected = Array.from(files, file => {
      const parts = file.webkitRelativePath.split("/");
      if (parts.length < 2 || parts.some(part => !part || part === "." || part === ".." || /[\\:\0]/.test(part))) {
        throw new Error("Choose a project folder with valid relative paths.");
      }
      const [root, ...relative] = parts;
      return {file, root, parts: relative, path: relative.join("/")};
    });
    if (selected.some(entry => entry.root !== selected[0].root)) throw new Error("Choose one folder at a time.");
    return selected;
  }

  async function selectSource(files, policy) {
    const selected = entries(files);
    const ignoredByDir = new Map();
    const skipDirs = new Set(policy.skip_dirs);
    const secrets = new RegExp(policy.secret_names, "i");
    const safeDirectory = parts => !parts.some(segment => skipDirs.has(segment.toLowerCase()));

    for (const {file, parts} of selected) {
      const dir = parts.slice(0, -1);
      if (parts.at(-1) === ".gitignore" && safeDirectory(dir)) {
        ignoredByDir.set(dir.join("/"), proofPathIgnore({ignorecase: false}).add(await file.text()));
      }
    }

    function included(parts) {
      if (!safeDirectory(parts.slice(0, -1))) return false;
      for (let end = 1; end <= parts.length; end++) {
        let ignored = false;
        for (let start = 0; start < end; start++) {
          const matcher = ignoredByDir.get(parts.slice(0, start).join("/"));
          if (!matcher) continue;
          const path = parts.slice(start, end).join("/") + (end < parts.length ? "/" : "");
          const result = matcher.test(path);
          if (result.ignored || result.unignored) ignored = result.ignored;
        }
        // Git cannot re-include a file whose parent directory is excluded.
        if (ignored) return false;
      }
      return true;
    }

    const kept = selected.filter(({file, parts}) => {
      const name = parts.at(-1);
      return name !== ".gitignore" && file.size <= policy.max_file_bytes && !secrets.test(name) && included(parts);
    });
    if (!kept.length) throw new Error("No supported source or configuration files remain after filtering.");
    if (kept.length > policy.max_files || kept.reduce((size, entry) => size + entry.file.size, 0) > policy.max_total_bytes) {
      throw new Error("The selected source is too large. Choose a smaller project folder.");
    }
    return {root: selected[0].root, kept, skipped: selected.length - kept.length};
  }

  async function sourceZip(selection, maxBytes) {
    const data = Object.create(null);
    const utf8 = new TextDecoder("utf-8", {fatal: true});
    for (const {file, path} of selection.kept) {
      const entry = `source/${path}`; // Preserve the full path when the API removes the archive root.
      if (entry in data) throw new Error(`Duplicate source path: ${path}`);
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (bytes.includes(0)) continue;
      try { utf8.decode(bytes); } catch (error) { if (error instanceof TypeError) continue; throw error; }
      data[entry] = bytes;
    }
    if (!Object.keys(data).length) throw new Error("No UTF-8 source files remain after filtering.");
    const result = fflate.zipSync(data, {level: 3});
    if (result.length > maxBytes) throw new Error("The compressed source is too large. Choose a smaller project folder.");
    return result.buffer;
  }

  return {entries, selectSource, sourceZip};
})();
