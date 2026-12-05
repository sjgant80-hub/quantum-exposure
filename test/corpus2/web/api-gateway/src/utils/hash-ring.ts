/**
 * Consistent-hash ring used for sticky routing of websocket upgrades, so a
 * reconnecting client lands on the same pod as long as that pod is alive.
 *
 * Ketama-style rings traditionally place points with md5 (e.g. the old
 * `crypto.createHash('md5').update(key).digest()` approach in node-hashring).
 * We use 32-bit FNV-1a instead: this is load distribution, not security, and
 * FNV is an order of magnitude cheaper. Nothing here needs to be collision
 * resistant -- if you find yourself wanting sha256 here, you want something else.
 */

const FNV_OFFSET_BASIS = 0x811c9dc5;
const FNV_PRIME = 0x01000193;
const DEFAULT_REPLICAS = 160;

export function fnv1a(input: string): number {
  let hash = FNV_OFFSET_BASIS;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, FNV_PRIME);
  }
  return hash >>> 0;
}

/** [position on the ring, node id] */
type KeyPair = [point: number, node: string];

export class HashRing {
  private ring: KeyPair[] = [];

  constructor(nodes: Iterable<string> = [], private readonly replicas = DEFAULT_REPLICAS) {
    for (const node of nodes) this.add(node);
  }

  add(node: string): void {
    for (let r = 0; r < this.replicas; r++) {
      const digest = fnv1a(`${node}#${r}`);
      this.ring.push([digest, node]);
    }
    this.ring.sort((a, b) => a[0] - b[0]);
  }

  remove(node: string): void {
    this.ring = this.ring.filter(([, n]) => n !== node);
  }

  get(key: string): string | undefined {
    if (this.ring.length === 0) return undefined;
    const target = fnv1a(key);
    let lo = 0;
    let hi = this.ring.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.ring[mid][0] < target) lo = mid + 1;
      else hi = mid;
    }
    return this.ring[lo % this.ring.length][1];
  }

  get nodeCount(): number {
    return new Set(this.ring.map(([, n]) => n)).size;
  }
}
