import type { Metadata } from "next";
import Sidebar from "@/components/Sidebar";
import "./globals.css";

export const metadata: Metadata = {
  title: "Secure GraphRAG — CTI Intelligence Workbench",
  description:
    "Security-hardened GraphRAG cybersecurity threat-intelligence investigation platform with grounded reasoning, multi-hop traversal, and explainable confidence scoring.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <div className="app-layout">
          <Sidebar />
          <main className="main-content">{children}</main>
        </div>
      </body>
    </html>
  );
}
