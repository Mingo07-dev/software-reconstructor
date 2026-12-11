import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it, onTestFinished } from "vitest";

import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";
import { javaBridgeCompiler, usesJavaBridge } from "./fridaJavaBridge.js";

describe("usesJavaBridge", () => {
  it("detects Java bridge use only in uncompiled scripts", () => {
    expect(usesJavaBridge("Java.perform(() => {});")).toBe(true);
    expect(usesJavaBridge("setTimeout(() => Java .use('a.B'));")).toBe(true);
    expect(usesJavaBridge("Interceptor.attach(ptr(1), {});")).toBe(false);
    expect(usesJavaBridge("const a = runtime.Java.x; myJava.y;")).toBe(false);
    expect(usesJavaBridge("📦\n12 /agent.js\n✄\nJava.perform(f);")).toBe(false);
  });
});

describe("javaBridgeCompiler", () => {
  it("refuses with a remediation when the bridge is not installed", async () => {
    const missing = await mkdtemp(join(tmpdir(), "rea-bridge-missing-"));
    onTestFinished(() => rm(missing, { recursive: true, force: true }));
    for (const root of [undefined, missing]) {
      await expect(
        javaBridgeCompiler(root)("Java.perform(f);"),
      ).rejects.toBeInstanceOf(AnalysisCapabilityUnavailableError);
    }
  });

  it("bundles the script after a prelude that exposes the bridge as Java", async () => {
    const root = await mkdtemp(join(tmpdir(), "rea-bridge-"));
    onTestFinished(() => rm(root, { recursive: true, force: true }));
    const index = join(root, "node_modules", "frida-java-bridge", "index.js");
    await mkdir(dirname(index), { recursive: true });
    await writeFile(index, "export default {};\n");
    const seen: Record<string, string> = {};
    let project = "";
    class Compiler {
      async build(entry: string, options?: { readonly projectRoot?: string }) {
        project = options?.projectRoot ?? "";
        for (const name of ["agent.js", "prelude.js", "script.js"])
          seen[name] = await readFile(join(dirname(entry), name), "utf8");
        return "📦\nbundle";
      }
    }
    const compile = javaBridgeCompiler(root, async () => ({ Compiler }));
    await expect(compile("Java.perform(f);")).resolves.toBe("📦\nbundle");
    expect(seen["script.js"]).toBe("Java.perform(f);");
    expect(seen["prelude.js"]).toContain("frida-java-bridge/index.js");
    expect(seen["prelude.js"]).toContain("globalThis.Java = Java;");
    expect(seen["agent.js"]).toBe(
      'import "./prelude.js";\nimport "./script.js";\n',
    );
    await expect(readFile(join(project, "agent.js"))).rejects.toThrow();
  });
});
