import { mountLoginArt } from '@lepide/ds-css/art';
import { MARK_URL } from '@lepide/ds-react';
import { useEffect, useRef, type ReactNode } from 'react';
import { Link } from 'react-router';
import { SLIDES } from './slides';

/**
 * The frame of the sign-in step pages (login.md §2.3): the design system's `.login-page` markup, exactly as its sign-in component page
 * shows for one-time-code pages (the static sign-in example): logo tile, eyebrow, title, the kit's fields in a `.page-form`, and the same
 * illustration panel as SignIn. No shell.
 */
export function LoginStepPage({ title, text, children, backLink = true }: { title: string; text?: ReactNode; children: ReactNode; backLink?: boolean }) {
  const page = useRef<HTMLElement>(null);

  useEffect(() => {
    // The art looks for .auth__art and its parts inside the page it is given, as SignIn does.
    if (!page.current) {
      return undefined;
    }

    return mountLoginArt(page.current, { slides: SLIDES });
  }, []);

  return (
    <section className="view login-page" ref={page}>
      <div className="stage">
        <div className="auth">
          <div className="card">
            <div className="screen active">
              <div className="logo">
                <img src={MARK_URL} alt="Lepide" />
              </div>
              <p className="auth-eyebrow">Lepide · Data Security Platform</p>
              <h1>{title}</h1>
              <div className="page-form stack">
                {text && <p className="auth-sub">{text}</p>}
                {children}
              </div>
              {backLink && (
                <p className="foot">
                  <Link to="/login">Back to sign in</Link>
                </p>
              )}
            </div>
          </div>
          <div className="auth__art">
            <div className="security-background">
              <canvas aria-hidden="true" />
            </div>
            <p className="art__hint" aria-hidden="true">
              Move through the data to scatter it · click to jump ahead
            </p>
            <div className="art__copy is-out" aria-live="polite">
              <p className="art__kicker" />
              <h2 className="art__title" />
              <p className="art__text" />
            </div>
            <div className="art__nav" role="group" aria-label="How Lepide helps" />
          </div>
        </div>
      </div>
    </section>
  );
}
