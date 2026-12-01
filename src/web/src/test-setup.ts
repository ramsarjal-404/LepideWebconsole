import '@testing-library/jest-dom/vitest';

// DataTable uses ResizeObserver, which jsdom lacks (stack §6).
class NoopResizeObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}
globalThis.ResizeObserver ??= NoopResizeObserver as unknown as typeof ResizeObserver;
