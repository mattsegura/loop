// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Production in-memory metrics collector for Loop Gateway (/metrics).
// Zero external dependencies; tracks bounded ring-buffer latency summaries (p50/p95/p99),
// aggregatable cumulative Prometheus histograms in seconds, and monotonic counters exported
// as JSON or Prometheus text exposition format 0.0.4.

const MAX_SAMPLES = 1000;

export const LATENCY_BUCKETS_SECONDS = Object.freeze([
  0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30,
]);

export function escapePrometheusLabel(value) {
  return String(value ?? '')
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r?\n/g, '\\n')
    .replace(/\r/g, '');
}

function pickInstanceValue(explicit, envValue, fallback) {
  if (explicit !== undefined && explicit !== null) {
    const text = String(explicit);
    if (text.trim()) return text;
  }
  if (envValue !== undefined && envValue !== null) {
    const text = String(envValue).trim();
    if (text) return text;
  }
  return fallback;
}

function resolveInstance(instance, env = process.env) {
  const src = instance && typeof instance === 'object' ? instance : {};
  return {
    machineId: pickInstanceValue(src.machineId ?? src.machine_id, env?.FLY_MACHINE_ID, 'local'),
    region: pickInstanceValue(src.region, env?.FLY_REGION, 'local'),
    version: pickInstanceValue(src.version, env?.LOOP_BUILD, 'unknown'),
  };
}

function finiteOrZero(value) {
  const num = Number(value);
  return Number.isFinite(num) ? num : 0;
}

function appendHistogram(lines, metricName, hist) {
  lines.push(`# TYPE ${metricName} histogram`);
  for (const bucket of hist.buckets) {
    lines.push(`${metricName}_bucket{le="${bucket.le}"} ${bucket.count}`);
  }
  lines.push(`${metricName}_bucket{le="+Inf"} ${hist.inf}`);
  lines.push(`${metricName}_sum ${hist.sumSeconds}`);
  lines.push(`${metricName}_count ${hist.count}`);
}

class LatencyRing {
  constructor(max = MAX_SAMPLES, buckets = LATENCY_BUCKETS_SECONDS) {
    this.max = max;
    this.samples = [];
    this.count = 0;
    this.sum = 0;
    this.buckets = buckets;
    this.bucketCounts = new Array(buckets.length).fill(0);
  }

  observe(ms) {
    const val = Number(ms);
    if (!Number.isFinite(val) || val < 0) return;
    this.count += 1;
    this.sum += val;
    const seconds = val / 1000;
    for (let i = 0; i < this.buckets.length; i += 1) {
      if (seconds <= this.buckets[i]) {
        this.bucketCounts[i] += 1;
      }
    }
    if (this.samples.length < this.max) {
      this.samples.push(val);
    } else {
      this.samples[(this.count - 1) % this.max] = val;
    }
  }

  summary() {
    if (this.samples.length === 0) {
      return { count: this.count, sumMs: 0, p50Ms: 0, p95Ms: 0, p99Ms: 0, maxMs: 0 };
    }
    const sorted = [...this.samples].sort((a, b) => a - b);
    const pick = (q) => sorted[Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * q))];
    return {
      count: this.count,
      sumMs: Math.round(this.sum * 100) / 100,
      p50Ms: Math.round(pick(0.5) * 100) / 100,
      p95Ms: Math.round(pick(0.95) * 100) / 100,
      p99Ms: Math.round(pick(0.99) * 100) / 100,
      maxMs: Math.round(sorted[sorted.length - 1] * 100) / 100,
    };
  }

  histogram() {
    return {
      buckets: this.buckets.map((le, idx) => ({ le, count: this.bucketCounts[idx] })),
      inf: this.count,
      sumSeconds: Number((this.sum / 1000).toFixed(6)),
      count: this.count,
    };
  }
}

export class MetricsCollector {
  constructor({ gaugesProvider = null, instance = null, env = process.env } = {}) {
    this.startedAt = Date.now();
    this.gaugesProvider = typeof gaugesProvider === 'function' ? gaugesProvider : null;
    this.instance = resolveInstance(instance, env);
    this.counters = {
      http_requests_total: 0,
      http_errors_total: 0,
      http_ready_checks_failed_total: 0,
      mcp_requests_total: 0,
      mcp_tool_calls_total: 0,
      mcp_tool_errors_total: 0,
      oauth_refresh_failures_total: 0,
      workspaces_evicted_total: 0,
      webhooks_received_total: 0,
      schedules_fired_total: 0,
    };
    this.httpLatency = new LatencyRing();
    this.mcpLatency = new LatencyRing();
  }

  inc(name, delta = 1) {
    if (Object.hasOwn(this.counters, name)) {
      this.counters[name] += Number(delta) || 0;
    }
  }

  observeHttp(ms, statusCode = 200) {
    this.inc('http_requests_total', 1);
    if (Number(statusCode) >= 500) this.inc('http_errors_total', 1);
    this.httpLatency.observe(ms);
  }

  observeMcpTool(msOrOpts, ok = true) {
    const isObj = msOrOpts !== null && typeof msOrOpts === 'object';
    const ms = isObj ? msOrOpts.durationMs : msOrOpts;
    const succeeded = isObj ? msOrOpts.ok !== false : Boolean(ok);
    this.inc('mcp_tool_calls_total', 1);
    if (!succeeded) this.inc('mcp_tool_errors_total', 1);
    this.mcpLatency.observe(ms);
  }

  _gauges() {
    let extra = {};
    if (this.gaugesProvider) {
      try {
        extra = this.gaugesProvider() || {};
      } catch {
        extra = {};
      }
    }
    const mem = process.memoryUsage();
    return {
      uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000),
      process_resident_memory_bytes: mem.rss,
      process_heap_used_bytes: mem.heapUsed,
      active_workspaces: finiteOrZero(extra.activeWorkspaces),
      pending_approvals: finiteOrZero(extra.pendingApprovals),
      in_flight_requests: finiteOrZero(extra.inFlightRequests),
      active_sse_clients: finiteOrZero(extra.activeSseClients),
      active_mcp_sse_clients: finiteOrZero(extra.activeMcpSseClients),
      active_relay_calls: finiteOrZero(extra.activeRelayCalls),
      redis_connected: extra.redisConnected ? 1 : 0,
      draining: extra.draining ? 1 : 0,
    };
  }

  toJson() {
    return {
      ok: true,
      timestamp: new Date().toISOString(),
      instance: { ...this.instance },
      counters: { ...this.counters },
      gauges: this._gauges(),
      latency: {
        http: this.httpLatency.summary(),
        mcpTool: this.mcpLatency.summary(),
      },
    };
  }

  toPrometheus() {
    const lines = [];
    lines.push('# TYPE loop_instance_info gauge');
    lines.push(
      `loop_instance_info{machine_id="${escapePrometheusLabel(this.instance.machineId)}",region="${escapePrometheusLabel(this.instance.region)}",version="${escapePrometheusLabel(this.instance.version)}"} 1`,
    );
    for (const [k, v] of Object.entries(this.counters)) {
      lines.push(`# TYPE loop_${k} counter`);
      lines.push(`loop_${k} ${v}`);
    }
    const gauges = this._gauges();
    for (const [k, v] of Object.entries(gauges)) {
      lines.push(`# TYPE loop_${k} gauge`);
      lines.push(`loop_${k} ${v}`);
    }
    const http = this.httpLatency.summary();
    lines.push('# TYPE loop_http_request_duration_ms summary');
    lines.push(`loop_http_request_duration_ms{quantile="0.5"} ${http.p50Ms}`);
    lines.push(`loop_http_request_duration_ms{quantile="0.95"} ${http.p95Ms}`);
    lines.push(`loop_http_request_duration_ms{quantile="0.99"} ${http.p99Ms}`);
    lines.push(`loop_http_request_duration_ms_sum ${http.sumMs}`);
    lines.push(`loop_http_request_duration_ms_count ${http.count}`);
    appendHistogram(lines, 'loop_http_request_duration_seconds', this.httpLatency.histogram());

    const mcp = this.mcpLatency.summary();
    lines.push('# TYPE loop_mcp_tool_duration_ms summary');
    lines.push(`loop_mcp_tool_duration_ms{quantile="0.5"} ${mcp.p50Ms}`);
    lines.push(`loop_mcp_tool_duration_ms{quantile="0.95"} ${mcp.p95Ms}`);
    lines.push(`loop_mcp_tool_duration_ms{quantile="0.99"} ${mcp.p99Ms}`);
    lines.push(`loop_mcp_tool_duration_ms_sum ${mcp.sumMs}`);
    lines.push(`loop_mcp_tool_duration_ms_count ${mcp.count}`);
    appendHistogram(lines, 'loop_mcp_tool_duration_seconds', this.mcpLatency.histogram());

    return `${lines.join('\n')}\n`;
  }
}
