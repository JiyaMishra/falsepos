const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {test} = require("node:test");

const web = path.join(__dirname, "../src/proofpath/web");
const context = vm.createContext({TextEncoder, TextDecoder, Uint8Array});
for (const file of ["vendor/ignore-7.0.5.js", "vendor/fflate-0.8.2.js", "folder-upload.js"]) {
  vm.runInContext(fs.readFileSync(path.join(web, file), "utf8"), context);
}
const uploader = vm.runInContext("FolderUpload", context);
const zip = vm.runInContext("fflate", context);

function makeFile(relative, text = "", readable = true) {
  const data = new TextEncoder().encode(text);
  return {
    name: path.posix.basename(relative),
    webkitRelativePath: `demo/${relative}`,
    size: data.length,
    text: async () => text,
    arrayBuffer: async () => {
      assert.ok(readable, `Ignored file was read: ${relative}`);
      return data.buffer;
    },
  };
}

test("nested Git rules and negations filter the archive before files are read", async () => {
  const files = [
    makeFile(".gitignore", "Generated*.java\n!GeneratedKept.java\nprivate/\n!private/Keep.java\n"),
    makeFile("src/.gitignore", "*.yml\n!public.yml\n"),
    makeFile("src/Generated.java", "", false),
    makeFile("src/GeneratedKept.java", "kept"),
    makeFile("src/Test.java", "test"),
    makeFile("src/public.yml", "public"),
    makeFile("src/index.ts", "export {};"),
    makeFile("src/binary.dat", "a\0b"),
    makeFile("src/private.yml", "", false),
    makeFile("private/Keep.java", "", false),
    makeFile("node_modules/Cache.java", "", false),
    makeFile(".env.json", "", false),
  ];
  const policy = {
    skip_dirs: ["node_modules"],
    secret_names: "^\\.env(?:\\..*)?$", max_file_bytes: 1024, max_total_bytes: 2048, max_files: 100,
  };
  const result = await uploader.selectSource(files, policy);
  const archive = await uploader.sourceZip(result, 4096);
  assert.deepEqual(Object.keys(zip.unzipSync(new Uint8Array(archive))).sort(),
    ["source/src/GeneratedKept.java", "source/src/Test.java", "source/src/index.ts", "source/src/public.yml"]);
});
