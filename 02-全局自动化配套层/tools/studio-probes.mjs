import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { resolveModeRoot as resolveModeRootShared } from './studio-resolve-root.mjs';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
export const resolveModeRoot = (thisDir = THIS_DIR) =>
  resolveModeRootShared(thisDir, join('probes', 'gui-evidence.mjs'));
const probe = await import(pathToFileURL(join(resolveModeRoot(THIS_DIR), 'probes', 'gui-evidence.mjs')).href);
export const {
  VISIBLE_TEXT_TREE_WALKER_EXPR,
  verifyGuiSnapshotSync,
  captureCdpSnapshot,
  captureAdbSnapshot,
  captureAndVerifyGuiEvidence,
} = probe;
await probe.runGuiProbeCliIfMain(process.argv, import.meta.url);
