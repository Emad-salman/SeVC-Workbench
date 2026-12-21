import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';

export const SNAPSHOT_LIMIT = 32;
export const SNAPSHOT_TTL_MS = 15 * 60 * 1000;

// Enrolled from the verified Stage 4B receipt. A new commit requires its own
// independent root binding; a branch name or an echoed SHA cannot enroll it.
const pin = Object.freeze({
  owner: 'Emad-salman',
  repo: 'sevc-mcp-demo',
  branch: 'main',
  commitSha: 'a0374c321feada71c23da75cc5acfcf51e99aa04',
  rootTreeSha: 'ce6bc034ab73ce7f1fff769f49dfada9dde98a60',
});

export function createSnapshotStore({ now = () => performance.now() } = {}) {
  const live = new Map();

  function prune(t) {
    for (const [id, entry] of live) {
      if (t >= entry.deadline) live.delete(id);
    }
  }

  // Internal host interface, never an HTTP request body. The GitHub adapter
  // must supply the resolved branch tip and hash the actual root entries.
  function issue(e) {
    if (e?.owner !== pin.owner || e.repo !== pin.repo ||
        e.branch !== pin.branch || e.commitSha !== pin.commitSha) {
      throw new Error('UNVERIFIED_REVISION');
    }
    if (e.truncated !== false) throw new Error('ROOT_COMPLETENESS_NOT_CONFIRMED');

    // The recomputed hash is mandatory even when the response reports a
    // plausible SHA. Do not substitute reportedSha for computedRootTreeSha.
    if (e.computedRootTreeSha !== pin.rootTreeSha) throw new Error('ROOT_TREE_MISMATCH');
    if (e.reportedSha !== pin.commitSha && e.reportedSha !== pin.rootTreeSha) {
      throw new Error('UNEXPECTED_REPORTED_SHA');
    }

    const t = now();
    prune(t);
    // Preserve existing selections: refuse a 33rd live handle rather than
    // silently evicting a user's still-valid snapshot.
    if (live.size >= SNAPSHOT_LIMIT) throw new Error('SNAPSHOT_CAPACITY');

    let id;
    do { id = randomUUID(); } while (live.has(id));
    const snapshot = Object.freeze({ id, ...pin });
    live.set(id, { snapshot, deadline: t + SNAPSHOT_TTL_MS });
    return snapshot;
  }

  function lookup(id) {
    prune(now());
    return live.get(id)?.snapshot ?? null; // Reads never extend the deadline.
  }

  return Object.freeze({ issue, lookup });
}
