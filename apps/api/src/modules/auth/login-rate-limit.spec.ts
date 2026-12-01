import { FixedWindowLimiter } from './login-rate-limit.guard';

describe('FixedWindowLimiter', () => {
  it('blocks after max hits and resets after the window', () => {
    let t = 0;
    const l = new FixedWindowLimiter(3, 1000, () => t);
    expect([l.hit('a'), l.hit('a'), l.hit('a'), l.hit('a')]).toEqual([true, true, true, false]);
    expect(l.hit('b')).toBe(true);
    t = 1001;
    expect(l.hit('a')).toBe(true);
  });
});
