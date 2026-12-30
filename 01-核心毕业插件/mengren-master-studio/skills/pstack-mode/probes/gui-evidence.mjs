import { runGuiProbeCliIfMain } from '../core/qa-auditor.mjs';
export * from '../core/qa-auditor.mjs';
await runGuiProbeCliIfMain(process.argv, import.meta.url);
