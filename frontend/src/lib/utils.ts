import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

/** A login or a new user happened: nothing about it is down (HAPPENINGS in models.py). */
export function hasHappened(fingerprint?: string): boolean {
  return /^(logins|accounts)\|/.test(fingerprint ?? "");
}
