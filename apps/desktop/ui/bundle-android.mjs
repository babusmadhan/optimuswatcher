import { build } from "vite";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

await build({
  configFile: false,
  build: {
    lib: {
      entry: path.resolve(__dirname, "../../../packages/security-engine/src/index.ts"),
      name: "OptimusSecurityEngine",
      formats: ["iife"],
      fileName: () => "security-engine.js"
    },
    outDir: path.resolve(__dirname, "../../android/app/src/main/assets"),
    emptyOutDir: false,
    minify: true
  }
});
