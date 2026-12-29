import { plainCapability } from "@/lib/plainValues";

/** CapabilityTag shows the name a server gives a feature, and nothing when it is only an internal number. */
export function CapabilityTag({ value, className }: { value?: string | null; className?: string }) {
  const text = plainCapability(value);
  return text ? <span className={className}>{text}</span> : null;
}
