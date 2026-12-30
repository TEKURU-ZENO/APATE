import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "APATE — Autonomous Penetration Assessment, Testing & Evaluation",
  description: "Intelligence Behind the Unknown — Multi-Agent Offensive Security Research Dashboard.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
