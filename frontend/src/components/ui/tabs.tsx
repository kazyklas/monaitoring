import { cn } from "@/lib/utils";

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
    <div role="tablist" className={cn("flex gap-1 overflow-x-auto overflow-y-hidden border-b border-border", className)}>
      {items.map((it) => (
        <button
          key={it.value}
          role="tab"
          aria-selected={value === it.value}
          onClick={() => onChange(it.value)}
          className={cn(
            "-mb-px border-b-2 px-3 py-2 text-sm whitespace-nowrap",
            value === it.value
              ? "border-accent text-fg"
              : "border-transparent text-fg-2 hover:text-fg",
          )}
        >
          {it.label}
          {it.count != null && <span className="num ml-1 text-xs text-fg-2">{it.count}</span>}
        </button>
      ))}
    </div>
  );
}
