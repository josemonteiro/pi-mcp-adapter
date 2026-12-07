import { readFileSync } from "node:fs";
import { SettingsManager } from "@earendil-works/pi-coding-agent";
import { getAgentDir } from "./agent-dir.ts";
import { loadOnboardingState, updateOnboardingState } from "./onboarding-state.ts";

const BUILTIN_MCP = "builtin:mcp";
// Bundled builds (e.g. Bun single-executable apps) have no real package.json on
// disk: import.meta.url points into the virtual filesystem ($bunfs), and the
// read would throw at import time, silently skipping the built-in MCP turn-off.
// Treat the version as unknown there; the onboarding-state gate then never
// short-circuits, which simply re-checks the settings entry on each start.
let ADAPTER_VERSION: string = "unknown";
try {
	ADAPTER_VERSION = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf-8")).version;
} catch {
	// no real package.json under bundled runtimes
}

/**
 * Once per adapter version, adds `-builtin:mcp` to Pi's user `extensions` unless it already has a
 * `builtin:mcp` entry, such as `pi config`'s `+builtin:mcp`. Returns whether it wrote. Throws on a
 * settings read or write error without recording the version, so the next start retries.
 */
export async function turnOffPiBuiltinMcp(): Promise<boolean> {
  if (loadOnboardingState().piBuiltinMcpHandledVersion === ADAPTER_VERSION) return false;
  const settings = SettingsManager.create(process.cwd(), getAgentDir(), { projectTrusted: false });
  throwSettingsError(settings);
  const extensions = settings.getGlobalSettings().extensions ?? [];
  const configured = extensions.some((entry) => entry.replace(/^[+!-]/, "") === BUILTIN_MCP);
  if (!configured) {
    settings.setExtensionPaths([...extensions, `-${BUILTIN_MCP}`]);
    await settings.flush();
    throwSettingsError(settings);
  }
  updateOnboardingState((state) => ({ ...state, piBuiltinMcpHandledVersion: ADAPTER_VERSION }));
  return !configured;
}

function throwSettingsError(settings: SettingsManager): void {
  const failure = settings.drainErrors()[0];
  if (failure) throw new Error(`${failure.path ?? "Pi settings"}: ${failure.error.message}`);
}
