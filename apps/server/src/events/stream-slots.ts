/**
 * Caps on open event streams. Every stream holds a socket and its own Redis subscriber connection,
 * so an account (or a stolen token) opening streams in a loop must run out before Redis does.
 */
export const MAX_STREAMS_PER_USER = 5;
export const MAX_STREAMS_TOTAL = 100;

export type SlotResult =
  { ok: true; release: () => void } | { ok: false; reason: 'user' | 'total' };

export class StreamSlots {
  private readonly perUser = new Map<string, number>();
  private total = 0;

  constructor(
    private readonly maxPerUser = MAX_STREAMS_PER_USER,
    private readonly maxTotal = MAX_STREAMS_TOTAL,
  ) {}

  /** Take a slot for `userId`. `release` gives it back; calling it again does nothing. */
  tryAcquire(userId: string): SlotResult {
    const mine = this.perUser.get(userId) ?? 0;
    if (mine >= this.maxPerUser) return { ok: false, reason: 'user' };
    if (this.total >= this.maxTotal) return { ok: false, reason: 'total' };
    this.perUser.set(userId, mine + 1);
    this.total += 1;
    let released = false;
    return {
      ok: true,
      release: () => {
        if (released) return;
        released = true;
        this.total -= 1;
        const left = (this.perUser.get(userId) ?? 1) - 1;
        if (left > 0) this.perUser.set(userId, left);
        else this.perUser.delete(userId);
      },
    };
  }

  get open(): number {
    return this.total;
  }

  openFor(userId: string): number {
    return this.perUser.get(userId) ?? 0;
  }
}
