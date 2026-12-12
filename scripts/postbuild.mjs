import { mkdir, writeFile } from "node:fs/promises";

// The root package is ESM; mark the CommonJS output so Node parses it correctly.
await mkdir("dist/cjs", { recursive: true });
await writeFile("dist/cjs/package.json", JSON.stringify({ type: "commonjs" }, null, 2) + "\n");
