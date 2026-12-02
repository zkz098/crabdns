import assert from "node:assert/strict";
import test from "node:test";
import {
  translateDiagnosticText,
  translateTraceOutcome,
} from "../src/utils/diagnosticsI18n.ts";

test("translateDiagnosticText leaves English text unchanged", () => {
  assert.equal(
    translateDiagnosticText("2/2 healthy (avg 15 ms)", "en"),
    "2/2 healthy (avg 15 ms)",
  );
  assert.equal(
    translateDiagnosticText("WebUI authentication enabled", "en"),
    "WebUI authentication enabled",
  );
});

test("translateDiagnosticText translates static and dynamic Chinese diagnostics", () => {
  assert.equal(
    translateDiagnosticText("WebUI authentication enabled", "zh-CN"),
    "已启用 WebUI 登录鉴权",
  );
  assert.equal(
    translateDiagnosticText("2/2 healthy (avg 15 ms)", "zh-CN"),
    "2/2 正常（平均 15 ms）",
  );
  assert.equal(
    translateDiagnosticText("Certificate expires in 12d", "zh-CN"),
    "证书将在 12 天后过期",
  );
  assert.equal(
    translateDiagnosticText("1024/65536 entries cached", "zh-CN"),
    "已缓存 1024/65536 条记录",
  );
  assert.equal(
    translateDiagnosticText("Forwarded (NOERROR) in 12.3 ms via udp://1.1.1.1:53", "zh-CN"),
    "已转发（NOERROR），耗时 12.3 ms，上游 udp://1.1.1.1:53",
  );
});

test("translateTraceOutcome translates outcomes in zh-CN", () => {
  assert.equal(translateTraceOutcome("Blocked", "zh-CN"), "已拦截");
  assert.equal(translateTraceOutcome("Cached", "zh-CN"), "缓存命中");
  assert.equal(translateTraceOutcome("Blocked", "en"), "Blocked");
});
