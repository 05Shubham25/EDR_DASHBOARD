"use client"

import { useState } from "react"
import Dashboard from "@/components/dashboard"
import Layout from "@/components/layout"

export default function Home() {
  const [activeSection, setActiveSection] = useState("devices")

  return (
    <Layout activeSection={activeSection} onSectionChange={setActiveSection}>
      {activeSection === "devices" ? (
        <Dashboard />
      ) : (
        <div className="flex items-center justify-center h-[calc(100vh-64px)]">
          <h2 className="text-2xl font-semibold">Settings Page</h2>
        </div>
      )}
    </Layout>
  )
}

