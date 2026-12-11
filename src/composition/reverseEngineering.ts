import { execFileSync } from "node:child_process";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import type { ReverseEngineeringServiceRuntimeOptions } from "../application/reverse/ReverseEngineeringService.js";
import type {
  ReverseEngineeringCommandPort,
  ReverseEngineeringCommandSelection,
  ReverseEngineeringProviderCommand,
} from "../application/reverse/ReverseEngineeringCommandPort.js";
import { err, ok } from "../domain/result.js";
import { ReverseEngineeringService } from "../application/reverse/ReverseEngineeringService.js";
import {
  objdumpCommand,
  objdumpCommandLimitations,
  objdumpFlavourFromVersion,
  type ObjdumpFlavour,
} from "../objdump/ObjdumpCommand.js";
import {
  OBJDUMP_COMMAND_REPAIR,
  OBJDUMP_PROVIDER_IDENTITY,
} from "../objdump/ObjdumpProviderIdentity.js";
import {
  rizinCommand,
  rizinCommandLimitations,
  rizinCommandRejection,
} from "../rizin/RizinCommand.js";
import {
  RIZIN_COMMAND_REPAIR,
  RIZIN_PROVIDER_IDENTITY,
} from "../rizin/RizinProviderIdentity.js";
import { resolveWindowsProviderExecutable } from "./resolveWindowsProviderExecutable.js";

const flavourByExecutable = new Map<string, ObjdumpFlavour>();

/** Detect GNU or LLVM objdump once per executable; any failure keeps the GNU form. */
const detectObjdumpFlavour = (
  executable: string,
  environment: Readonly<NodeJS.ProcessEnv>,
): ObjdumpFlavour => {
  const known = flavourByExecutable.get(executable);
  if (known !== undefined) return known;
  let flavour: ObjdumpFlavour = "gnu";
  try {
    flavour = objdumpFlavourFromVersion(
      execFileSync(executable, ["--version"], {
        encoding: "utf8",
        timeout: 5000,
        stdio: ["ignore", "pipe", "ignore"],
        env: { ...environment, DEBUGINFOD_URLS: "" },
      }),
    );
  } catch {
    // Missing or failing executable: the later run reports it; keep GNU argv.
  }
  flavourByExecutable.set(executable, flavour);
  return flavour;
};

export const createReverseEngineeringCommandPort = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform = HOST_PLATFORM.platform,
): ReverseEngineeringCommandPort => ({
  objdump: (input) => {
    const command = environment.REA_OBJDUMP_COMMAND ?? "objdump";
    return selectCommand(command, environment, platform, {
      arguments: objdumpCommand(
        input,
        input.operation === "disassemble" && input.symbol !== undefined
          ? detectObjdumpFlavour(command, environment)
          : "gnu",
      ),
      limitations: objdumpCommandLimitations(input),
      identity: OBJDUMP_PROVIDER_IDENTITY,
      repair: OBJDUMP_COMMAND_REPAIR,
      environmentOverrides: { DEBUGINFOD_URLS: "" },
    });
  },
  rizin: (input) =>
    selectCommand(
      environment.REA_RIZIN_COMMAND ?? "rizin",
      environment,
      platform,
      {
        arguments: rizinCommand(input),
        limitations: rizinCommandLimitations(input),
        rejection: rizinCommandRejection,
        identity: RIZIN_PROVIDER_IDENTITY,
        repair: RIZIN_COMMAND_REPAIR,
      },
    ),
});

/** Bind the configured executable, resolving Windows bare names on PATH. */
const selectCommand = (
  command: string,
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
  profile: Omit<ReverseEngineeringProviderCommand, "executable">,
): ReverseEngineeringCommandSelection => {
  if (platform !== "win32") return ok({ ...profile, executable: command });
  const resolved = resolveWindowsProviderExecutable(command, environment);
  if (resolved.ok) return ok({ ...profile, executable: resolved.value });
  return err({
    identity: profile.identity,
    repair: profile.repair,
    command,
    reason:
      resolved.error.kind === "not_found"
        ? { kind: "not_found" }
        : { kind: "invalid_pathext", extension: resolved.error.extension },
  });
};

/** Compose BYO reverse-engineering commands without acquiring tools at import time. */
export const createReverseEngineeringService = (
  environment: Readonly<NodeJS.ProcessEnv> = process.env,
  options: ReverseEngineeringServiceRuntimeOptions = {},
): ReverseEngineeringService => {
  const environmentSnapshot = { ...environment };
  return new ReverseEngineeringService({
    ...options,
    environment: environmentSnapshot,
    commands: createReverseEngineeringCommandPort(environmentSnapshot),
  });
};
