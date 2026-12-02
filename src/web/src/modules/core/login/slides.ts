import { SIGN_IN_SLIDES, type SignInSlide } from '@lepide/ds-react';

/**
 * The six slides of login.md §2.1: the Lepide mark and the five security modules, in that order, with the design system's own text
 * (the approved text, as the specification says). The kit's Lepide AI slide is left out: the specification lists the mark and the five
 * security modules only, and there is no AI Shield slide (BD-02).
 */
const ORDER = ['logo', 'auditor', 'identify', 'protect', 'trust', 'detect'] as const;

export const SLIDES: SignInSlide[] = ORDER.map((shape) => {
  const slide = SIGN_IN_SLIDES.find((s) => s.shape === shape);
  if (!slide) {
    throw new Error(`The design system has no sign-in slide for ${shape}.`);
  }

  return slide;
});

/** Where the first sign-in step sends the user next (login.md §2.2). */
export const STEP_PATH: Record<string, string> = {
  change_password: '/login/password',
  enrol_mfa: '/login/enrol',
  second_factor: '/login/verify',
};
