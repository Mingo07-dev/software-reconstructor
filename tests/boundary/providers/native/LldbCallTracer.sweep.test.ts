import { expect, it, vi } from "vitest";

import { ok } from "../../../../src/domain/result.js";

const spawnCalls: { sweepTokenOwnedProcesses?: boolean }[] = [];

vi.mock(
  "../../../../src/process/ProviderProcess.js",
  async (importOriginal) => {
    const original =
      await importOriginal<
        typeof import("../../../../src/process/ProviderProcess.js")
      >();
    return {
      ...original,
      spawnOwnedProviderProcess: (
        options: Parameters<typeof original.spawnOwnedProviderProcess>[0],
      ) => {
        spawnCalls.push(options);
        return original.spawnOwnedProviderProcess(options);
      },
    };
  },
);

const { LldbCallTracer } =
  await import("../../../../src/native/LldbCallTracer.js");

it.skipIf(process.platform === "win32")(
  "launches LLDB with a run-token sweep so escaped debugserver and target processes are cleaned up",
  async () => {
    const node = {
      invocationPath: process.execPath,
      resolvedPath: process.execPath,
      sha256: "0".repeat(64),
    };
    const tracer = new LldbCallTracer(process.env, undefined, async () =>
      ok(node),
    );
    await tracer.trace({
      executable: "/fixture/target",
      architecture: "arm64",
      expectedSha256: "0".repeat(64),
      input: {
        breakpoints: [{ kind: "function", name: "main" }],
        arguments: [],
        environment: {},
        duration_ms: 100,
        max_events: 1,
        argument_registers: 0,
        backtrace_frames: 0,
      },
    });
    await tracer.close();
    expect(spawnCalls.length).toBeGreaterThan(0);
    expect(spawnCalls.every((c) => c.sweepTokenOwnedProcesses === true)).toBe(
      true,
    );
  },
);
