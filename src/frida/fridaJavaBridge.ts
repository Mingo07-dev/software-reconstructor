import { access, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";

import { AnalysisCapabilityUnavailableError } from "../domain/analysisErrorCore.js";

/** Folder whose `node_modules/frida-java-bridge` the bundled Java scripts import. */
export const FRIDA_JAVA_BRIDGE_ROOT_ENV = "REA_FRIDA_JAVA_BRIDGE_ROOT";

/** Turns an inline agent script into a source Frida 17 can load. */
export type FridaScriptCompiler = (source: string) => Promise<string>;

interface FridaCompilerModule {
  readonly Compiler: new () => {
    build(
      entrypoint: string,
      options?: {
        readonly projectRoot?: string;
        readonly typeCheck?: "full" | "none";
        readonly sourceMaps?: "included" | "omitted";
      },
    ): Promise<string>;
  };
}

const BUNDLE_HEADER = "📦\n";

/**
 * Frida 17 removed the Java bridge from the script runtime: a script that
 * reaches for `Java.` needs the bridge bundled in. Already compiled bundles
 * load as they are.
 */
export const usesJavaBridge = (source: string): boolean =>
  !source.startsWith(BUNDLE_HEADER) && /(?<![\w$.])Java\s*\./u.test(source);

const bridgeUnavailable = (
  detail: string,
): AnalysisCapabilityUnavailableError =>
  new AnalysisCapabilityUnavailableError(
    "frida",
    "load_frida_script",
    `The script uses Java, which Frida 17 no longer provides by itself; ${detail}.`,
    {
      remediationAction: `Install frida-java-bridge and set ${FRIDA_JAVA_BRIDGE_ROOT_ENV} to the folder holding its node_modules, or load a script already bundled with frida-compile.`,
    },
  );

/** Bundles the script after a prelude that exposes frida-java-bridge as global `Java`. */
export const javaBridgeCompiler =
  (
    bridgeRoot: string | undefined,
    loadFrida: () => Promise<FridaCompilerModule> = () => import("frida"),
  ): FridaScriptCompiler =>
  async (source) => {
    if (bridgeRoot === undefined || bridgeRoot === "")
      throw bridgeUnavailable(`${FRIDA_JAVA_BRIDGE_ROOT_ENV} is not set`);
    const bridge = join(
      bridgeRoot,
      "node_modules",
      "frida-java-bridge",
      "index.js",
    );
    try {
      await access(bridge);
    } catch {
      throw bridgeUnavailable(`frida-java-bridge is missing at ${bridge}`);
    }
    const { Compiler } = await loadFrida();
    const project = await mkdtemp(join(tmpdir(), "rea-frida-java-"));
    try {
      const specifier = JSON.stringify(bridge.split(sep).join("/"));
      await writeFile(
        join(project, "prelude.js"),
        `import Java from ${specifier};\nglobalThis.Java = Java;\n`,
      );
      await writeFile(join(project, "script.js"), source);
      const entry = join(project, "agent.js");
      await writeFile(entry, 'import "./prelude.js";\nimport "./script.js";\n');
      return await new Compiler().build(entry, {
        projectRoot: project,
        typeCheck: "none",
        sourceMaps: "omitted",
      });
    } finally {
      await rm(project, { recursive: true, force: true });
    }
  };
