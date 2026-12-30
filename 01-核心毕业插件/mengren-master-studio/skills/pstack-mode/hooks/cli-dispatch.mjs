import { runGateCliIfMain } from '../core/blocker-circuit.mjs';
export * from '../core/blocker-circuit.mjs';
await runGateCliIfMain(process.argv, import.meta.url);
