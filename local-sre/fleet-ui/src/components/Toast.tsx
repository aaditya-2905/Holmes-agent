// A short word that an action worked, shown for a few seconds. Errors stay on the page where they happened.
import { useEffect, useState } from "preact/hooks";

let show: (text: string) => void = () => {};

export const toast = (text: string) => show(text);

export function Toasts() {
  const [item, setItem] = useState<{ text: string; n: number } | null>(null);
  useEffect(() => {
    show = (text) => setItem((old) => ({ text, n: (old?.n ?? 0) + 1 }));
    return () => {
      show = () => {};
    };
  }, []);
  useEffect(() => {
    if (!item) return;
    const t = window.setTimeout(() => setItem(null), 5000);
    return () => window.clearTimeout(t);
  }, [item]);
  return (
    <div class="toasts" role="status" aria-live="polite">
      {item && (
        <div class="toast" key={item.n}>
          <span aria-hidden="true">✓</span> {item.text}
        </div>
      )}
    </div>
  );
}
