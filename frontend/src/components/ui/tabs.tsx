import { cn } from "@/lib/utils";

/** Pill-style segmented control. */
export function Tabs<T extends string>({
  value,
  onChange,
  items,
  className,
}: {
  value: T;
  onChange: (v: T) => void;
  items: { value: T; label: string; count?: number }[];
  className?: string;
}) {
  return (
    <div
      role="tablist"
      className={cn(
        "inline-flex max-w-full gap-1 overflow-x-auto rounded-full border border-border bg-surface-2/50 p-1",
        className,
      )}
    >
      {items.map((it) => {
        const active = value === it.value;
        return (
          <button
            key={it.value}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(it.value)}
            className={cn(
              "rounded-full px-3.5 py-1.5 text-sm whitespace-nowrap transition-colors",
              active
                ? "bg-accent-soft text-fg shadow-glow"
                : "text-fg-2 hover:bg-surface-2 hover:text-fg",
            )}
          >
            {it.label}
            {it.count != null && (
              <span className={cn("num ml-1.5 text-xs", active ? "text-accent" : "text-fg-2")}>
                {it.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
