import type { Metadata } from "next";
import "./styles.css";

export const metadata: Metadata = {
  title: "Sentinel AI | Security Operations",
  description: "Security telemetry, incident investigation, and human-reviewed response.",
};

export default function Layout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}
