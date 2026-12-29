import '@testing-library/jest-dom/vitest';

// DataTable uses ResizeObserver, which jsdom lacks (stack §6).
class NoopResizeObserver {
  observe(): void {}
  unobserve(): void {}
  disconnect(): void {}
}
globalThis.ResizeObserver ??= NoopResizeObserver as unknown as typeof ResizeObserver;

// The sign-in illustration asks for reduced motion and a 2D canvas; jsdom has neither (it is not a browser). Reduced motion is answered
// "yes", and the canvas has no context, so the art draws nothing in unit tests; the browser tests (Playwright) see the real thing.
window.matchMedia ??= ((query: string) =>
  ({
    matches: query.includes('reduce'),
    media: query,
    onchange: null,
    addEventListener: () => {},
    removeEventListener: () => {},
    addListener: () => {},
    removeListener: () => {},
    dispatchEvent: () => false,
  }) as MediaQueryList) as typeof window.matchMedia;
HTMLCanvasElement.prototype.getContext = (() => null) as unknown as typeof HTMLCanvasElement.prototype.getContext;

// An open Dropdown scrolls to its chosen option; jsdom has no layout to scroll.
Element.prototype.scrollIntoView ??= () => {};
