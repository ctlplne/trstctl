import { forwardRef, type InputHTMLAttributes } from "react";
import { cn } from "@/lib/utils";

/** Radio — the native radio primitive (DESIGN rule 14). The browser keeps its
 * grouping and arrow keys while this wrapper owns the shared size and React ref seam. */
export const Radio = forwardRef<HTMLInputElement, Omit<InputHTMLAttributes<HTMLInputElement>, "type">>(function Radio({ className, ...props }, ref) {
  return <input ref={ref} type="radio" className={cn("h-4 w-4 shrink-0 border-border", className)} {...props} />;
});
