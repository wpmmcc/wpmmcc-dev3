import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  base: "./",
  plugins: [react()],
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
  },
  envPrefix: ["VITE_", "TAURI_"],
  build: {
    target: process.env.TAURI_PLATFORM === "windows" ? "chrome105" : "safari13",
    minify: !process.env.TAURI_DEBUG ? "esbuild" : false,
    sourcemap: !!process.env.TAURI_DEBUG,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/react-dom") || id.includes("node_modules/react/")) {
            return "vendor-react";
          }
          if (id.includes("node_modules/lucide-react")) {
            return "vendor-icons";
          }
          if (id.includes("/src/i18n.tsx")) {
            return "app-i18n";
          }
          if (
            id.includes("/src/components/OverviewTab") ||
            id.includes("/src/components/CloudCollabTab") ||
            id.includes("/src/components/WorkspaceSafetyTab") ||
            id.includes("/src/controllers/workspaceSafetyController")
          ) {
            return "comp-workspace-core";
          }
          if (
            id.includes("/src/components/BoardTab") ||
            id.includes("/src/components/IssuesAgentsTab") ||
            id.includes("/src/components/DeliveryTab") ||
            id.includes("/src/components/RemoteDeployPanel")
          ) {
            return "comp-board-delivery";
          }
          if (
            id.includes("/src/views/TemplatesView") ||
            id.includes("/src/views/SkillsView") ||
            id.includes("/src/views/ContainersView") ||
            id.includes("/src/views/ServersView") ||
            id.includes("/src/views/AgentsView") ||
            id.includes("/src/views/CliView")
          ) {
            return "views-v2-domains";
          }
          if (
            id.includes("/src/views/SettingsView") ||
            id.includes("/src/views/MachineView") ||
            id.includes("/src/views/AccountView")
          ) {
            return "views-ops-settings";
          }
          return undefined;
        },
      },
    },
  },
});
