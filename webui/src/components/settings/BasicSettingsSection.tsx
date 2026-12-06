import { For, Show, createMemo, createSignal, onCleanup, onSettled } from "solid-js";
import { t } from "../../i18n";
import type { BlockMode } from "../../types/BlockMode";
import type { LocalRootStats } from "../../types/LocalRootStats";
import type { RecursiveIpMode } from "../../types/RecursiveIpMode";
import type { RecursiveQnameMinimization } from "../../types/RecursiveQnameMinimization";
import type { RecursiveStatsResponse } from "../../types/RecursiveStatsResponse";
import type { RootProbeReport } from "../../types/RootProbeReport";
import type { RootServerProbeResult } from "../../types/RootServerProbeResult";
import type { RootZoneDownloadProgress } from "../../types/RootZoneDownloadProgress";
import type { UpstreamStrategy } from "../../types/UpstreamStrategy";
import { InfoTooltip } from "../InfoTooltip";
import { SelectMenu, type SelectOption } from "../SelectMenu";
import { UpstreamList } from "../UpstreamList";
import {
  NUMBER_INPUT_CLASS,
  SettingsCard,
  SettingsSectionHeader,
  TEXTAREA_MONO_CLASS,
  ToggleRow,
} from "./SettingsControls";
import type { SettingsViewProps } from "./types";

const STRATEGY_OPTIONS: SelectOption<UpstreamStrategy>[] = [
  { value: "failover", label: () => t("settingsStrategyFailover") },
  { value: "parallel", label: () => t("settingsStrategyParallel") },
  { value: "least_latency", label: () => t("settingsStrategyLeastLatency") },
];

const BLOCK_MODE_OPTIONS: SelectOption<BlockMode>[] = [
  { value: "zero_ip", label: () => t("settingsBlockZeroIp") },
  { value: "nx_domain", label: () => t("settingsBlockNxDomain") },
  { value: "no_data", label: () => t("settingsBlockNoData") },
];

const QNAME_MIN_OPTIONS: SelectOption<RecursiveQnameMinimization>[] = [
  { value: "relaxed", label: () => t("settingsRecursiveQnameRelaxed") },
  { value: "strict", label: () => t("settingsRecursiveQnameStrict") },
];

const IP_MODE_OPTIONS: SelectOption<RecursiveIpMode>[] = [
  { value: "auto", label: () => t("settingsRecursiveIpAuto") },
  { value: "dual_stack", label: () => t("settingsRecursiveIpDual") },
  { value: "ipv4_only", label: () => t("settingsRecursiveIpV4") },
  { value: "ipv6_only", label: () => t("settingsRecursiveIpV6") },
];

export function BasicSettingsSection(props: SettingsViewProps) {
  const [probingRoots, setProbingRoots] = createSignal(false);
  const [rootProbeReport, setRootProbeReport] = createSignal<RootProbeReport | null>(null);
  const [rootProbeError, setRootProbeError] = createSignal("");
  const [refreshingRootZone, setRefreshingRootZone] = createSignal(false);
  const [rootRefreshStatus, setRootRefreshStatus] = createSignal("");
  const [rootZoneProgress, setRootZoneProgress] = createSignal<RootZoneDownloadProgress | null>(
    null,
  );
  const [recursiveStats, setRecursiveStats] = createSignal<RecursiveStatsResponse | null>(null);

  let rootProgressTimer: ReturnType<typeof setInterval> | undefined;

  function stopRootProgressPolling() {
    if (rootProgressTimer !== undefined) {
      clearInterval(rootProgressTimer);
      rootProgressTimer = undefined;
    }
  }

  onCleanup(stopRootProgressPolling);

  async function pollRootZoneProgress() {
    try {
      const res = await fetch("/api/recursive/root-zone/progress", { cache: "no-store" });
      if (res.ok) {
        const data: RootZoneDownloadProgress = await res.json();
        setRootZoneProgress(data);
      }
    } catch {
      // ignore transient poll errors
    }
  }

  function formatBytes(bytes: number): string {
    if (bytes >= 1024 * 1024) {
      return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }

  async function fetchRecursiveStats() {
    try {
      const res = await fetch("/api/recursive/stats");
      if (res.ok) {
        const data: RecursiveStatsResponse = await res.json();
        setRecursiveStats(data);
      }
    } catch {
      // ignore transient poll errors
    }
  }

  onSettled(() => {
    void fetchRecursiveStats();
  });

  async function handleRefreshRootZone() {
    setRefreshingRootZone(true);
    setRootRefreshStatus("");
    setRootZoneProgress({
      in_progress: true,
      downloaded_bytes: 0,
      total_bytes: null,
      attempt: 1,
      max_attempts: 3,
    });
    stopRootProgressPolling();
    rootProgressTimer = setInterval(() => void pollRootZoneProgress(), 250);
    try {
      const res = await fetch("/api/recursive/root-zone/refresh", { method: "POST" });
      if (!res.ok) {
        const body = await res.json().catch(() => null);
        setRootRefreshStatus(body?.error || `HTTP ${res.status}`);
        return;
      }
      const data: LocalRootStats = await res.json();
      setRootRefreshStatus(`TLDs: ${data.tld_count} · NSEC: ${data.nsec_count}`);
      await fetchRecursiveStats();
    } catch (err) {
      setRootRefreshStatus(err instanceof Error ? err.message : String(err));
    } finally {
      stopRootProgressPolling();
      setRootZoneProgress(null);
      setRefreshingRootZone(false);
    }
  }

  const groupedRootResults = createMemo(() => {
    const report = rootProbeReport();
    if (!report) return [];
    const byName = new Map<
      string,
      { name: string; v4?: RootServerProbeResult; v6?: RootServerProbeResult }
    >();
    for (const item of report.results) {
      const entry = byName.get(item.name) ?? { name: item.name };
      if (item.family === "ipv4") {
        entry.v4 = item;
      } else {
        entry.v6 = item;
      }
      byName.set(item.name, entry);
    }
    return Array.from(byName.values());
  });

  async function handleProbeRoots() {
    setProbingRoots(true);
    setRootProbeError("");
    try {
      const res = await fetch("/api/recursive/probe", { method: "POST" });
      if (!res.ok) {
        setRootProbeError(`HTTP ${res.status}`);
        return;
      }
      const data: RootProbeReport = await res.json();
      setRootProbeReport(data);
    } catch (err) {
      setRootProbeError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingRoots(false);
    }
  }

  return (
    <div class="space-y-4">
      <SettingsSectionHeader
        icon="i-ri-settings-4-line"
        title={t("settingsSecBasicTitle")}
        description={t("settingsSecBasicDesc")}
      />

      {/* Mode Switch: Relay vs Recursive */}
      <SettingsCard
        icon="i-ri-route-line"
        title={t("settingsModeSwitchTitle")}
        description={t("settingsModeSwitchDesc")}
      >
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={() =>
              props.onRecursiveChange({
                ...props.recursive,
                enabled: false,
              })
            }
            class={`text-left rounded-xl border p-3.5 transition-colors cursor-pointer ${
              !props.recursive.enabled
                ? "border-[#171717] dark:border-[#ededed] bg-[#fafafa] dark:bg-[#141414]"
                : "border-[#eaeaea] dark:border-[#262626] bg-white dark:bg-[#0a0a0a] hover:border-[#d4d4d8] dark:hover:border-[#404040]"
            }`}
          >
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex items-center gap-1.5 text-sm font-semibold text-[#171717] dark:text-[#ededed]">
                <span class="i-ri-share-forward-line text-base" />
                {t("settingsModeRelay")}
              </span>
              <span
                class={`h-2 w-2 rounded-full ${
                  !props.recursive.enabled ? "bg-emerald-500" : "bg-[#d4d4d8] dark:bg-[#3f3f46]"
                }`}
              />
            </div>
            <p class="mt-1 text-xs text-[#666666] dark:text-[#a1a1aa]">
              {t("settingsModeRelayDesc")}
            </p>
          </button>

          <button
            type="button"
            onClick={() =>
              props.onRecursiveChange({
                ...props.recursive,
                enabled: true,
              })
            }
            class={`text-left rounded-xl border p-3.5 transition-colors cursor-pointer ${
              props.recursive.enabled
                ? "border-[#171717] dark:border-[#ededed] bg-[#fafafa] dark:bg-[#141414]"
                : "border-[#eaeaea] dark:border-[#262626] bg-white dark:bg-[#0a0a0a] hover:border-[#d4d4d8] dark:hover:border-[#404040]"
            }`}
          >
            <div class="flex items-center justify-between gap-2">
              <span class="inline-flex items-center gap-1.5 text-sm font-semibold text-[#171717] dark:text-[#ededed]">
                <span class="i-ri-git-branch-line text-base" />
                {t("settingsModeRecursive")}
              </span>
              <span
                class={`h-2 w-2 rounded-full ${
                  props.recursive.enabled ? "bg-emerald-500" : "bg-[#d4d4d8] dark:bg-[#3f3f46]"
                }`}
              />
            </div>
            <p class="mt-1 text-xs text-[#666666] dark:text-[#a1a1aa]">
              {t("settingsModeRecursiveDesc")}
            </p>
          </button>
        </div>
      </SettingsCard>

      {/* Upstream DNS Servers (Relay Mode only) */}
      <Show when={!props.recursive.enabled}>
        <section class="rounded-xl border border-[#eaeaea] dark:border-[#262626] bg-white dark:bg-[#0a0a0a] p-4 sm:p-5">
          <UpstreamList
            upstreamsText={props.upstreamsText}
            onUpstreamsChange={props.onUpstreamsChange}
            upstreamHealth={props.upstreamHealth}
            probingUpstreams={props.probingUpstreams}
            onProbeUpstreams={props.onProbeUpstreams}
            upstreamCapabilities={props.upstreamCapabilities}
            probingCapabilities={props.probingCapabilities}
            probeCapabilitiesError={props.probeCapabilitiesError}
            onProbeCapabilities={props.onProbeCapabilities}
            onReplaceUpstream={props.onReplaceUpstream}
            dnssecEnabled={props.dnssecEnabled}
            ecsEnabled={props.ecsEnabled}
          />
        </section>
      </Show>

      {/* Resolution & Behavior */}
      <SettingsCard
        icon="i-ri-equalizer-line"
        title={t("settingsCardBasicBehaviorTitle")}
        description={t("settingsCardBasicBehaviorDesc")}
      >
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <Show when={!props.recursive.enabled}>
            <div>
              <label class="inline-flex items-center gap-1.5 text-xs font-medium text-[#171717] dark:text-[#ededed] mb-1.5">
                <span>{t("settingsStrategyLabel")}</span>
                <InfoTooltip text={t("tooltipStrategy")} align="left" />
              </label>
              <SelectMenu
                variant="subtle"
                size="md"
                value={props.upstreamStrategy}
                options={STRATEGY_OPTIONS}
                onChange={props.onUpstreamStrategyChange}
                class="w-full"
              />
            </div>
          </Show>

          <div>
            <label class="inline-flex items-center gap-1.5 text-xs font-medium text-[#171717] dark:text-[#ededed] mb-1.5">
              <span>{t("settingsBlockModeLabel")}</span>
              <InfoTooltip text={t("tooltipBlockMode")} align="right" />
            </label>
            <SelectMenu
              variant="subtle"
              size="md"
              value={props.blockMode}
              options={BLOCK_MODE_OPTIONS}
              onChange={props.onBlockModeChange}
              class="w-full"
            />
          </div>

          <div>
            <label class="inline-flex items-center gap-1.5 text-xs font-medium text-[#171717] dark:text-[#ededed] mb-1.5">
              <span>{t("settingsTimeoutLabel")}</span>
              <InfoTooltip text={t("tooltipTimeout")} align="left" />
            </label>
            <input
              type="number"
              min={1}
              value={props.upstreamTimeoutMs}
              onInput={(e) => props.onUpstreamTimeoutChange(Number(e.currentTarget.value))}
              class={NUMBER_INPUT_CLASS}
            />
          </div>

          <div>
            <label class="inline-flex items-center gap-1.5 text-xs font-medium text-[#171717] dark:text-[#ededed] mb-1.5">
              <span>{t("settingsRetentionLabel")}</span>
              <InfoTooltip text={t("tooltipRetention")} align="right" />
            </label>
            <input
              type="number"
              min={1}
              value={props.logRetentionHours}
              onInput={(e) => props.onLogRetentionChange(Number(e.currentTarget.value))}
              class={NUMBER_INPUT_CLASS}
            />
          </div>

          <div>
            <label class="inline-flex items-center gap-1.5 text-xs font-medium text-[#171717] dark:text-[#ededed] mb-1.5">
              <span>{t("settingsLogMaxDiskLabel")}</span>
            </label>
            <input
              type="number"
              min={1}
              value={props.logMaxDiskMb}
              onInput={(e) => props.onLogMaxDiskMbChange(Number(e.currentTarget.value))}
              class={NUMBER_INPUT_CLASS}
            />
          </div>
        </div>
      </SettingsCard>

      {/* Built-in Recursive Resolver (Recursive Mode only) */}
      <Show when={props.recursive.enabled}>
        <SettingsCard
          icon="i-ri-git-branch-line"
          title={t("settingsRecursiveTitle")}
          description={t("settingsRecursiveDesc")}
        >
          <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label class="block text-xs text-[#666666] dark:text-[#a1a1aa] mb-1.5">
                {t("settingsRecursiveQnameLabel")}
              </label>
              <SelectMenu
                value={props.recursive.qname_minimization}
                options={QNAME_MIN_OPTIONS}
                onChange={(val) =>
                  props.onRecursiveChange({
                    ...props.recursive,
                    qname_minimization: val as RecursiveQnameMinimization,
                  })
                }
                class="w-full"
              />
            </div>
            <div class="flex items-end">
              <ToggleRow
                label={t("settingsRecursiveDnssecLabel")}
                checked={props.recursive.dnssec_validate}
                onChange={(checked) =>
                  props.onRecursiveChange({
                    ...props.recursive,
                    dnssec_validate: checked,
                  })
                }
              />
            </div>
            <div class="flex items-end">
              <ToggleRow
                label={t("settingsRecursiveCaseRandLabel")}
                checked={props.recursive.case_randomization}
                onChange={(checked) =>
                  props.onRecursiveChange({
                    ...props.recursive,
                    case_randomization: checked,
                  })
                }
              />
            </div>
          </div>

          {/* Advanced Recursive Options (RFC 8806, RFC 8198, RFC 9539, IPv6, EDNS) */}
          <div
            class={`grid grid-cols-1 sm:grid-cols-3 gap-3 transition-opacity duration-150 ${
              props.recursive.enabled ? "opacity-100" : "opacity-60"
            }`}
          >
            <div>
              <label class="block text-xs text-[#666666] dark:text-[#a1a1aa] mb-1.5">
                {t("settingsRecursiveIpModeLabel")}
              </label>
              <SelectMenu
                value={props.recursive.ipv6_mode ?? "auto"}
                options={IP_MODE_OPTIONS}
                onChange={(val) =>
                  props.onRecursiveChange({
                    ...props.recursive,
                    ipv6_mode: val as RecursiveIpMode,
                  })
                }
                class="w-full"
              />
            </div>
            <div>
              <label class="block text-xs text-[#666666] dark:text-[#a1a1aa] mb-1.5">
                {t("settingsRecursiveEdnsLenLabel")}
              </label>
              <input
                type="number"
                min={512}
                max={4096}
                value={props.recursive.edns_payload_len ?? 1232}
                onInput={(e) => {
                  const n = Number.parseInt(e.currentTarget.value, 10);
                  props.onRecursiveChange({
                    ...props.recursive,
                    edns_payload_len: Number.isFinite(n) ? n : undefined,
                  });
                }}
                class={NUMBER_INPUT_CLASS}
              />
            </div>
            <div>
              <label class="block text-xs text-[#666666] dark:text-[#a1a1aa] mb-1.5">
                {t("settingsRecursiveRootUrlLabel")}
              </label>
              <input
                type="text"
                placeholder="https://www.internic.net/domain/root.zone"
                value={props.recursive.root_zone_url ?? ""}
                onInput={(e) =>
                  props.onRecursiveChange({
                    ...props.recursive,
                    root_zone_url: e.currentTarget.value.trim() || undefined,
                  })
                }
                class={NUMBER_INPUT_CLASS}
              />
            </div>
          </div>

          <div
            class={`grid grid-cols-1 sm:grid-cols-3 gap-3 transition-opacity duration-150 ${
              props.recursive.enabled ? "opacity-100" : "opacity-60"
            }`}
          >
            <ToggleRow
              label={t("settingsRecursiveOeLabel")}
              checked={props.recursive.opportunistic_encryption ?? false}
              onChange={(checked) =>
                props.onRecursiveChange({
                  ...props.recursive,
                  opportunistic_encryption: checked,
                })
              }
            />
            <ToggleRow
              label={t("settingsRecursiveLocalRootLabel")}
              checked={props.recursive.local_root_zone ?? true}
              onChange={(checked) =>
                props.onRecursiveChange({
                  ...props.recursive,
                  local_root_zone: checked,
                })
              }
            />
            <ToggleRow
              label={t("settingsRecursiveAggressiveNsecLabel")}
              checked={props.recursive.aggressive_nsec ?? true}
              onChange={(checked) =>
                props.onRecursiveChange({
                  ...props.recursive,
                  aggressive_nsec: checked,
                })
              }
            />
          </div>

          {/* Live Recursive Observability & Root Zone Refresh */}
          <div class="border-t border-[#eaeaea] dark:border-[#262626] pt-3 flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={refreshingRootZone()}
                onClick={() => void handleRefreshRootZone()}
                class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#eaeaea] dark:border-[#262626] bg-[#fafafa] dark:bg-[#141414] text-xs font-medium text-[#171717] dark:text-[#ededed] hover:border-[#d4d4d8] dark:hover:border-[#404040] disabled:opacity-50 cursor-pointer"
              >
                <span
                  class={
                    refreshingRootZone()
                      ? "i-ri-loader-4-line animate-spin text-sm"
                      : "i-ri-refresh-line text-sm"
                  }
                />
                <span>
                  {refreshingRootZone()
                    ? t("settingsRecursiveRefreshingRoot")
                    : t("settingsRecursiveRefreshRootBtn")}
                </span>
              </button>
              <button
                type="button"
                onClick={() => void fetchRecursiveStats()}
                class="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[#eaeaea] dark:border-[#262626] bg-[#fafafa] dark:bg-[#141414] text-xs text-[#666666] dark:text-[#a1a1aa] hover:border-[#d4d4d8] dark:hover:border-[#404040] cursor-pointer"
              >
                <span>{t("settingsRecursiveStatsBtn")}</span>
              </button>
              <Show when={rootRefreshStatus()}>
                <span class="text-xs font-mono text-[#666666] dark:text-[#a1a1aa]">
                  {rootRefreshStatus()}
                </span>
              </Show>
            </div>
            <Show when={recursiveStats()}>
              {(st) => (
                <span class="text-xs font-mono tabular-nums text-[#666666] dark:text-[#a1a1aa]">
                  {st().recursor
                    ? `Q: ${st().recursor!.queries_total} · IPv6: ${st().recursor!.ipv6_active ? "on" : "off"}`
                    : "Recursor: off"}{" "}
                  ·{" "}
                  {st().local_root
                    ? `Root: ${st().local_root!.tld_count} TLDs (hits ${st().local_root!.apex_hits + st().local_root!.ds_hits + st().local_root!.nsec_nxdomain_hits})`
                    : "Root: unloaded"}{" "}
                  · NSEC/3: {st().nsec_cache.nodata_hits + st().nsec_cache.nxdomain_hits} hits
                </span>
              )}
            </Show>
          </div>

          <Show when={refreshingRootZone() && rootZoneProgress()}>
            {(prog) => {
              const progressPercent = (): number | null => {
                const p = prog();
                if (!p.total_bytes || p.total_bytes <= 0 || p.downloaded_bytes > p.total_bytes) {
                  return null;
                }
                return Math.min(100, Math.round((p.downloaded_bytes / p.total_bytes) * 100));
              };
              return (
                <div class="rounded-md border border-[#eaeaea] dark:border-[#222222] bg-[#fafafa] dark:bg-[#0a0a0a] p-2.5 space-y-1.5 text-xs">
                  <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-1.5 min-w-0 font-medium text-[#171717] dark:text-[#ededed]">
                      <span class="i-ri-loader-4-line animate-spin text-sm shrink-0" />
                      <span class="truncate">{t("settingsRecursiveRootDownloading")}</span>
                      <Show when={prog().attempt > 1}>
                        <span class="px-1.5 py-0.5 rounded text-[10px] font-mono bg-[#f4f4f5] dark:bg-[#171717] text-[#52525b] dark:text-[#a1a1aa] border border-[#eaeaea] dark:border-[#262626] shrink-0">
                          {t("settingsRecursiveRootAttempt")} {prog().attempt}/{prog().max_attempts}
                        </span>
                      </Show>
                    </div>
                    <span class="font-mono text-[11px] text-[#666666] dark:text-[#a1a1aa] tabular-nums shrink-0">
                      {prog().downloaded_bytes > 0 ? formatBytes(prog().downloaded_bytes) : "0 KB"}
                      <Show when={progressPercent() !== null && prog().total_bytes}>
                        {` / ${formatBytes(prog().total_bytes!)} (${progressPercent()}%)`}
                      </Show>
                    </span>
                  </div>
                  <div
                    role="progressbar"
                    aria-valuemin={0}
                    aria-valuemax={100}
                    aria-valuenow={progressPercent() ?? undefined}
                    class="h-1.5 w-full rounded-full overflow-hidden bg-[#eaeaea] dark:bg-[#262626]"
                  >
                    <Show
                      when={progressPercent() !== null}
                      fallback={
                        <div class="h-full w-1/3 rounded-full bg-[#171717] dark:bg-[#ededed] animate-pulse" />
                      }
                    >
                      <div
                        class="h-full rounded-full transition-all duration-200 ease-out bg-[#171717] dark:bg-[#ededed]"
                        style={{ width: `${progressPercent()}%` }}
                      />
                    </Show>
                  </div>
                </div>
              );
            }}
          </Show>

          {/* Root Server Reachability & Latency Test */}
          <div class="border-t border-[#eaeaea] dark:border-[#262626] pt-3 space-y-2.5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <button
                type="button"
                disabled={probingRoots()}
                onClick={() => void handleProbeRoots()}
                class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#eaeaea] dark:border-[#262626] bg-[#fafafa] dark:bg-[#141414] text-xs font-medium text-[#171717] dark:text-[#ededed] hover:border-[#d4d4d8] dark:hover:border-[#404040] disabled:opacity-50 cursor-pointer"
              >
                <span
                  class={
                    probingRoots()
                      ? "i-ri-loader-4-line animate-spin text-sm"
                      : "i-ri-pulse-line text-sm"
                  }
                />
                <span>
                  {probingRoots() ? t("settingsRecursiveProbing") : t("settingsRecursiveProbeBtn")}
                </span>
              </button>
              <Show when={rootProbeReport()}>
                {(report) => (
                  <span class="text-xs font-mono tabular-nums text-[#666666] dark:text-[#a1a1aa]">
                    {t("settingsRecursiveProbeSummary")} {report().reachable_count}/{report().total}{" "}
                    · IPv4 {report().ipv4_reachable}/13 · IPv6 {report().ipv6_reachable}/13
                  </span>
                )}
              </Show>
            </div>

            <Show when={rootProbeError()}>
              <p class="text-xs text-rose-600 dark:text-rose-400">{rootProbeError()}</p>
            </Show>

            <Show when={groupedRootResults().length > 0}>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-1.5 max-h-64 overflow-y-auto pr-1">
                <For each={groupedRootResults()}>
                  {(row) => (
                    <div class="flex items-center justify-between gap-2 rounded-lg border border-[#eaeaea] dark:border-[#262626] bg-[#fafafa] dark:bg-[#050505] px-2.5 py-1.5 text-[11px]">
                      <span class="font-mono font-medium text-[#171717] dark:text-[#ededed] truncate">
                        {row.name}
                      </span>
                      <div class="flex items-center gap-1.5 shrink-0 font-mono tabular-nums">
                        <Show when={row.v4}>
                          {(v4) => (
                            <span
                              title={`${v4().ip}${v4().error ? ` (${v4().error})` : ""}`}
                              class={`px-1.5 py-0.5 rounded ${
                                v4().reachable
                                  ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                  : "bg-rose-500/10 text-rose-600 dark:text-rose-400"
                              }`}
                            >
                              v4 {v4().reachable ? `${v4().latency_ms ?? 0}ms` : "×"}
                            </span>
                          )}
                        </Show>
                        <Show when={row.v6}>
                          {(v6) => (
                            <span
                              title={`${v6().ip}${v6().error ? ` (${v6().error})` : ""}`}
                              class={`px-1.5 py-0.5 rounded ${
                                v6().reachable
                                  ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                                  : "bg-zinc-500/10 text-[#8f8f8f] dark:text-[#71717a]"
                              }`}
                            >
                              v6 {v6().reachable ? `${v6().latency_ms ?? 0}ms` : "×"}
                            </span>
                          )}
                        </Show>
                      </div>
                    </div>
                  )}
                </For>
              </div>
            </Show>
          </div>
        </SettingsCard>
      </Show>

      {/* Bootstrap DNS (Relay Mode only) */}
      <Show when={!props.recursive.enabled}>
        <SettingsCard
          icon="i-ri-radar-line"
          title={t("settingsCardBootstrapTitle")}
          tooltip={t("tooltipBootstrapDns")}
          tooltipAlign="left"
        >
          <div>
            <label class="block text-xs text-[#666666] dark:text-[#a1a1aa] mb-1.5">
              {t("settingsBootstrapDnsLabel")}
            </label>
            <textarea
              rows={2}
              spellcheck={false}
              placeholder={"1.1.1.1\n8.8.8.8"}
              value={props.bootstrapDnsText}
              onInput={(e) => props.onBootstrapDnsChange(e.currentTarget.value)}
              class={TEXTAREA_MONO_CLASS}
            />
            <p class="text-[11px] text-[#8f8f8f] dark:text-[#71717a] mt-1.5 leading-relaxed">
              {t("settingsBootstrapDnsHint")}
            </p>
          </div>
        </SettingsCard>
      </Show>
    </div>
  );
}
