import { FloatingPop, IconButton, onMenuKeys, useDismiss, type MenuItem } from '@lepide/ds-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

/**
 * A table row's action menu. The design system's `Menu` draws its list inside the trigger's parent, so inside a `DataTable` (whose
 * `.tbl-wrap` scrolls) the list is clipped (DS-CR-2 in docs/build-state.json). This draws the same `.pop__item` entries in a
 * `FloatingPop`, which is placed over the page, with the same keyboard handling, focus return and disabled-item reasons.
 */
export function RowMenu({ label, items }: { label: string; items: MenuItem[] }) {
  const [open, setOpen] = useState(false);
  const anchor = useRef<HTMLSpanElement>(null);
  const pop = useRef<HTMLDivElement>(null);
  const refs = useMemo(() => [anchor, pop], []);
  const close = useCallback((reason?: 'outside' | 'escape') => {
    setOpen(false);
    if (reason !== 'outside') anchor.current?.querySelector<HTMLElement>('button')?.focus();
  }, []);
  useDismiss(open, close, refs);
  useEffect(() => {
    if (open) requestAnimationFrame(() => pop.current?.querySelector<HTMLElement>('.pop__item:not(:disabled)')?.focus());
  }, [open]);

  return (
    <span ref={anchor} style={{ display: 'inline-flex' }}>
      <IconButton icon="more" label={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)} />
      {open && (
        <FloatingPop anchor={anchor} popRef={pop} role="menu" onKeyDown={onMenuKeys}>
          {items.map((it, i) =>
            it.separator ? (
              <div key={i} className="pop__sep" role="separator" />
            ) : (
              <button
                key={i}
                type="button"
                role="menuitem"
                className={'pop__item' + (it.danger ? ' pop__item--danger' : '')}
                disabled={it.disabled}
                data-tip={it.disabled ? it.reason : undefined}
                onClick={() => {
                  close();
                  it.onSelect?.();
                }}
              >
                <span>{it.label}</span>
              </button>
            ),
          )}
        </FloatingPop>
      )}
    </span>
  );
}
