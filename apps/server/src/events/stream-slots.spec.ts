import { describe, it, expect } from 'vitest';
import { StreamSlots } from './stream-slots.js';

describe('StreamSlots', () => {
  it('caps streams per user, and gives a slot back once', () => {
    const slots = new StreamSlots(2, 10);
    const a = slots.tryAcquire('u1');
    const b = slots.tryAcquire('u1');
    expect(a.ok && b.ok).toBe(true);
    expect(slots.tryAcquire('u1')).toEqual({ ok: false, reason: 'user' });
    // Another account is not held up by u1.
    expect(slots.tryAcquire('u2').ok).toBe(true);
    if (!a.ok) throw new Error('unreachable');
    a.release();
    a.release();
    expect(slots.openFor('u1')).toBe(1);
    expect(slots.open).toBe(2);
    expect(slots.tryAcquire('u1').ok).toBe(true);
  });

  it('caps streams in total', () => {
    const slots = new StreamSlots(5, 2);
    expect(slots.tryAcquire('u1').ok).toBe(true);
    const second = slots.tryAcquire('u2');
    expect(second.ok).toBe(true);
    expect(slots.tryAcquire('u3')).toEqual({ ok: false, reason: 'total' });
    if (!second.ok) throw new Error('unreachable');
    second.release();
    expect(slots.tryAcquire('u3').ok).toBe(true);
  });

  it('forgets a user whose last stream closed', () => {
    const slots = new StreamSlots(1, 1);
    const s = slots.tryAcquire('u1');
    if (!s.ok) throw new Error('unreachable');
    s.release();
    expect(slots.openFor('u1')).toBe(0);
    expect(slots.open).toBe(0);
  });
});
