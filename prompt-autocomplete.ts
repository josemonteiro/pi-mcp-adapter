// Host integration: live MCP prompt commands in the TUI autocomplete.
// Tracking: upstream Pi rebuilds its autocomplete provider from a one-time
// snapshot of registered commands. Remove this wrapper when Pi rebuilds the
// provider on command registration (or registerCommand emits an event).
import type { AutocompleteProvider, AutocompleteSuggestions } from "@earendil-works/pi-tui";
import { completePromptArgs } from "./prompts.ts";
import type { McpExtensionState } from "./state.ts";
import { isServerDisabled, type PromptMetadata } from "./types.ts";
import { truncateAtWord } from "./utils.ts";

export type McpPromptAutocompleteState = Pick<McpExtensionState, "config" | "promptMetadata" | "provisionalInstalls">;
export type ResolveMcpPromptInvocation = (commandName: string) => string | null;

/**
 * Kimchi host integration — live MCP prompt-command autocomplete.
 *
 * Upstream Pi builds its autocomplete provider once from a snapshot of the
 * extension-runner command registry, and `pi.registerCommand` emits no event,
 * so prompt commands registered mid-session (first connect, /mcp reconnect,
 * list-changed refresh) never appear in the TUI dropdown until /reload — even
 * though the command already executes. This wrapper reads the adapter's live
 * prompt metadata at keystroke time and merges matching `mcp__*` prompt
 * commands into the base provider's answer. Dedupe by value keeps commands
 * that already made the snapshot single-listed.
 *
 * Kept in its own module so index.ts can register the wrapper without
 * statically importing commands.ts (which is intentionally lazy-loaded).
 * Remove when Pi rebuilds its autocomplete provider on command registration.
 */
export function createMcpPromptAutocompleteProvider(
  getState: () => McpPromptAutocompleteState | null,
  base: AutocompleteProvider,
  resolveInvocation: ResolveMcpPromptInvocation,
): AutocompleteProvider {
  return {
    ...(base.triggerCharacters !== undefined ? { triggerCharacters: base.triggerCharacters } : {}),
    async getSuggestions(lines, cursorLine, cursorCol, options) {
      const suggestions = await base.getSuggestions(lines, cursorLine, cursorCol, options);
      const state = getState();
      if (!state || options.signal.aborted) return suggestions;
      // Mirror CombinedAutocompleteProvider's slash context: text before the
      // cursor (trimmed) is a single "/" token with no space.
      const currentLine = lines[cursorLine] || "";
      const commandText = currentLine.slice(0, cursorCol).trimStart();
      if (!commandText.startsWith("/")) return suggestions;
      const spaceIndex = commandText.indexOf(" ");
      if (spaceIndex !== -1) {
        // Argument phase. The base provider resolves arguments against
        // its one-time snapshot, so it can only help commands that were
        // registered before the provider was built — for those it has
        // already answered. For mid-session commands the snapshot lookup
        // fails and the base returns nothing; serve the same completions
        // from the live metadata instead (mirrors
        // createPromptCommand.getArgumentCompletions).
        if (suggestions) return suggestions;
        const commandName = commandText.slice(1, spaceIndex);
        const spec = findLivePromptSpec(state, commandName, resolveInvocation);
        if (!spec || spec.arguments.length === 0) return suggestions;
        const argumentText = commandText.slice(spaceIndex + 1);
        const argItems = completePromptArgs(spec, argumentText);
        return argItems && argItems.length > 0 ? { items: argItems, prefix: argumentText } : suggestions;
      }
      const prefix = commandText.slice(1);
      if (!prefix.startsWith("mcp__")) return suggestions;
      const merged = [...(suggestions?.items ?? [])];
      const seen = new Set(merged.map((item) => item.value));
      // Trust + rendering parity with syncPromptCommands: provisional
      // installs never surface, and descriptions are truncated the same way
      // the registered command builds them.
      for (const [serverName, prompts] of state.promptMetadata ?? new Map<string, PromptMetadata[]>()) {
        if (!isLivePromptServer(state, serverName)) continue;
        for (const spec of prompts) {
          const invocationName = resolveInvocation(spec.commandName);
          if (!invocationName || !invocationName.startsWith(prefix)) continue;
          // Only invocation names confirmed by the actual command registry are
          // advertised. Pi can rename duplicate registrations to `name:N`; raw
          // metadata cannot establish ownership of that name or its alias.
          if (seen.has(invocationName)) continue;
          seen.add(invocationName);
          const base = spec.description || spec.title || `MCP prompt from ${spec.serverName}`;
          merged.push({
            value: invocationName,
            label: invocationName,
            description: truncateAtWord(`MCP: ${base}`, 120) || `MCP prompt from ${spec.serverName}`,
          });
        }
      }
      if (merged.length === 0 || merged.length === (suggestions?.items.length ?? 0)) return suggestions;
      return { items: merged, prefix: suggestions?.prefix ?? commandText } satisfies AutocompleteSuggestions;
    },
    applyCompletion(lines, cursorLine, cursorCol, item, prefix) {
      return base.applyCompletion(lines, cursorLine, cursorCol, item, prefix);
    },
    ...(base.shouldTriggerFileCompletion
      ? {
          shouldTriggerFileCompletion: (lines: string[], cursorLine: number, cursorCol: number) =>
            base.shouldTriggerFileCompletion?.(lines, cursorLine, cursorCol) ?? false,
        }
      : {}),
  };
}

/** Resolve the live prompt metadata behind an `mcp__<server>__<prompt>`
 * command name, applying the same provisional-install trust filter as the
 * command list so the wrapper never exceeds the command registry.
 *
 * Scans by exact commandName rather than reverse-parsing the command,
 * because `state.promptMetadata` is keyed by the RAW config server name
 * while commands embed its sanitized prefix-part (hyphens become
 * underscores; `toolPrefix: "mcp"` rewrites the shape) — splitting on
 * "__" would silently miss every sanitizable name. */
function isLivePromptServer(state: McpPromptAutocompleteState, serverName: string): boolean {
  if (state.provisionalInstalls?.has(serverName)) return false;
  const definition = state.config.mcpServers[serverName];
  return definition !== undefined && !isServerDisabled(definition);
}

function findLivePromptSpec(
  state: McpPromptAutocompleteState,
  commandName: string,
  resolveInvocation: ResolveMcpPromptInvocation,
): PromptMetadata | null {
  if (!commandName.startsWith("mcp__")) return null;
  for (const [serverName, prompts] of state.promptMetadata ?? []) {
    if (!isLivePromptServer(state, serverName)) continue;
    const spec = prompts.find((p) => resolveInvocation(p.commandName) === commandName);
    if (spec) return spec;
  }
  return null;
}
