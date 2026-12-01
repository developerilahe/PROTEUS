import { useEffect, useState, type RefObject } from 'react';

export interface FocusTrackingOptions {
  scopeRef?: RefObject<HTMLElement | null>;
  activeClassName?: string;
  trackedSelector?: string;
}

export interface FocusTrackingState {
  focusedElement: HTMLElement | null;
  focusedControlId: string | null;
  tabFocusActive: boolean;
  keyboardNavMode: boolean;
  isScopeFocused: boolean;
}

export const DEFAULT_FOCUS_TRACKED_SELECTOR =
  '.proteus-site-header, #proteus-briefing .pb-topbar, #proteus-briefing .pb-dock';

const KEYBOARD_NAV_KEYS = new Set([
  'Tab',
  'ArrowLeft',
  'ArrowRight',
  'ArrowUp',
  'ArrowDown',
  'Home',
  'End',
  'Enter',
  'Escape',
  ' ',
]);

/**
 * Globally detects Tab-key and keyboard navigation interactions, maintaining a
 * consistent high-contrast focus state across the navigation bar and command
 * strip by applying the `'is-focused'` class to the active control.
 */
export function useFocusTracking(
  options: FocusTrackingOptions = {}
): FocusTrackingState {
  const {
    scopeRef,
    activeClassName = 'is-focused',
    trackedSelector = DEFAULT_FOCUS_TRACKED_SELECTOR,
  } = options;

  const [focusedElement, setFocusedElement] = useState<HTMLElement | null>(null);
  const [focusedControlId, setFocusedControlId] = useState<string | null>(null);
  const [tabFocusActive, setTabFocusActive] = useState<boolean>(false);
  const [keyboardNavMode, setKeyboardNavMode] = useState<boolean>(false);
  const [isScopeFocused, setIsScopeFocused] = useState<boolean>(false);

  useEffect(() => {
    if (typeof document === 'undefined' || typeof window === 'undefined') {
      return;
    }

    let currentMarkedEl: HTMLElement | null = null;
    let isKeyboard = false;
    let isTabNav = false;

    const clearMarked = () => {
      if (currentMarkedEl) {
        currentMarkedEl.classList.remove(activeClassName);
        currentMarkedEl.removeAttribute('data-global-focus');
        currentMarkedEl.removeAttribute('data-focus-visible');
        currentMarkedEl = null;
      }
    };

    const syncFocusedState = (target: EventTarget | null) => {
      const el = target instanceof HTMLElement ? target : null;
      const scopeEl = scopeRef?.current ?? null;

      clearMarked();

      if (!el || el === document.body || el === document.documentElement) {
        setFocusedElement(null);
        setFocusedControlId(null);
        setIsScopeFocused(false);
        return;
      }

      const inTrackedScope =
        (scopeEl ? scopeEl.contains(el) : false) ||
        Boolean(el.closest(trackedSelector));

      if (inTrackedScope) {
        el.classList.add(activeClassName);
        el.setAttribute('data-global-focus', isKeyboard ? 'keyboard' : 'active');
        el.setAttribute('data-focus-visible', isTabNav || isKeyboard ? 'keyboard' : 'pointer');
        currentMarkedEl = el;
      }

      const controlHost = el.closest<HTMLElement>('[data-focus-id]');
      setFocusedElement(el);
      setFocusedControlId(controlHost?.dataset.focusId ?? null);
      setIsScopeFocused(scopeEl ? scopeEl.contains(el) : inTrackedScope);
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (!KEYBOARD_NAV_KEYS.has(e.key)) return;
      isKeyboard = true;
      if (e.key === 'Tab') {
        isTabNav = true;
        setTabFocusActive(true);
      }
      setKeyboardNavMode(true);
      if (currentMarkedEl) {
        currentMarkedEl.classList.add(activeClassName);
        currentMarkedEl.setAttribute('data-global-focus', 'keyboard');
        currentMarkedEl.setAttribute('data-focus-visible', 'keyboard');
      }
    };

    const onPointerDown = () => {
      isKeyboard = false;
      isTabNav = false;
      setTabFocusActive(false);
      setKeyboardNavMode(false);
      if (currentMarkedEl) {
        currentMarkedEl.setAttribute('data-global-focus', 'active');
        currentMarkedEl.setAttribute('data-focus-visible', 'pointer');
      }
    };

    const onFocusIn = (e: FocusEvent) => {
      syncFocusedState(e.target);
    };

    const onFocusOut = (e: FocusEvent) => {
      const next = e.relatedTarget instanceof HTMLElement ? e.relatedTarget : null;
      if (!next) {
        clearMarked();
        setFocusedElement(null);
        setFocusedControlId(null);
        setIsScopeFocused(false);
        return;
      }
      syncFocusedState(next);
    };

    if (document.activeElement instanceof HTMLElement) {
      syncFocusedState(document.activeElement);
    }

    document.addEventListener('focusin', onFocusIn, true);
    document.addEventListener('focusout', onFocusOut, true);
    window.addEventListener('keydown', onKeyDown, { passive: true });
    window.addEventListener('pointerdown', onPointerDown, { passive: true });

    return () => {
      clearMarked();
      document.removeEventListener('focusin', onFocusIn, true);
      document.removeEventListener('focusout', onFocusOut, true);
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('pointerdown', onPointerDown);
    };
  }, [scopeRef, activeClassName, trackedSelector]);

  return {
    focusedElement,
    focusedControlId,
    tabFocusActive,
    keyboardNavMode,
    isScopeFocused,
  };
}
