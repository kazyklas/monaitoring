import { BatteryCharging, BatteryWarning } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import type { Ups } from "@/lib/types";
import { cn } from "@/lib/utils";

/** Every UPS and laptop battery in one line: what it does, and the numbers that are known. */
export function UpsCard({ ups }: { ups: Ups[] }) {
  if (!ups.length) return null;
  return (
    <Card>
      <CardContent className="pt-4 pb-4">
        <ul aria-label="Battery backup" className="flex flex-col gap-2 text-sm">
          {ups.map((u) => {
            const Icon = u.alert ? BatteryWarning : BatteryCharging;
            const said = [
              u.state,
              u.charge !== null && `${Math.round(u.charge)}% charge`,
              u.runtime_s !== null && `${Math.floor(u.runtime_s / 60)} min left`,
              u.load !== null && `load ${Math.round(u.load)}%`,
              u.health !== null && `holds ${Math.round(u.health)}% of new`,
            ].filter(Boolean);
            return (
              <li key={u.name} className="flex min-w-0 items-start gap-2">
                <Icon aria-hidden className={cn("mt-0.5 size-4 shrink-0", u.alert ? "text-bad" : "text-fg-2")} />
                <p className="min-w-0 break-words">
                  <span className="font-medium">{u.laptop ? "Battery" : `UPS ${u.name}`}</span>
                  <span className={cn("num", u.alert ? "text-bad" : "text-fg-2")}> · {said.join(" · ")}</span>
                </p>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}
