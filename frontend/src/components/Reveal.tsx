import { useEffect, useRef, useState, type ReactNode } from 'react';

type RevealDirection = 'up' | 'left' | 'scale' | 'none';

interface RevealProps {
  children: ReactNode;
  className?: string;
  delayMs?: number;
  direction?: RevealDirection;
}

const listeners = new Map<Element, () => void>();
let sharedObserver: IntersectionObserver | null = null;

function getSharedObserver(): IntersectionObserver | null {
  if (typeof window === 'undefined' || typeof IntersectionObserver === 'undefined') {
    return null;
  }
  if (!sharedObserver) {
    sharedObserver = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting || entry.intersectionRatio > 0) {
            const cb = listeners.get(entry.target);
            if (cb) {
              cb();
              listeners.delete(entry.target);
              sharedObserver?.unobserve(entry.target);
            }
          }
        }
      },
      {
        rootMargin: '0px 0px -6% 0px',
        threshold: 0.06,
      }
    );
  }
  return sharedObserver;
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * GPU-composited scroll-reveal wrapper using a shared IntersectionObserver.
 * Respects `prefers-reduced-motion` and cleans up observer listeners on unmount.
 */
export function Reveal({
  children,
  className = '',
  delayMs = 0,
  direction = 'up',
}: RevealProps): ReactNode {
  const ref = useRef<HTMLDivElement | null>(null);
  const [visible, setVisible] = useState<boolean>(() => prefersReducedMotion());

  useEffect(() => {
    if (visible) return;
    const node = ref.current;
    if (!node) return;

    const observer = getSharedObserver();
    if (!observer) {
      setVisible(true);
      return;
    }

    const rect = node.getBoundingClientRect();
    if (rect.top < window.innerHeight * 0.96 && rect.bottom > 0) {
      setVisible(true);
      return;
    }

    listeners.set(node, () => setVisible(true));
    observer.observe(node);

    return () => {
      listeners.delete(node);
      observer.unobserve(node);
    };
  }, [visible]);

  const delayStyle = delayMs > 0 ? { transitionDelay: `${delayMs}ms` } : undefined;

  return (
    <div
      ref={ref}
      className={`proteus-reveal ${visible ? 'is-visible' : ''} ${className}`.trim()}
      data-reveal-dir={direction}
      style={delayStyle}
    >
      {children}
    </div>
  );
}
