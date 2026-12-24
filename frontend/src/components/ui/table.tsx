import type { TableHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

/**
 * A table always scrolls inside its own box, so it can never make the page wider than a phone.
 * Because it can scroll, words in it are not broken to make it fit; a cell with a long error
 * asks for that itself.
 */
export function Table({ className, ...props }: TableHTMLAttributes<HTMLTableElement>) {
  return (
    <div className="overflow-x-auto">
      <table className={cn("w-full wrap-normal", className)} {...props} />
    </div>
  );
}
