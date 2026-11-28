/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        tg: {
          bg: "#070A10",
          surface: "#0E1420",
          raised: "#151D2E",
          border: "#1E293B",
          text: "#F8FAFC",
          muted: "#94A3B8",
          primary: "#10B981",
          primaryHover: "#34D399",
          cyan: "#22D3EE",
          deepRed: "#EF4444",
          green: "#22C55E",
          critical: "#EF4444",
          high: "#F59E0B",
          medium: "#EAB308",
          warning: "#38BDF8",
          nodeNormal: "#475569",
        },
      },
      fontFamily: {
        sans: ['"IBM Plex Sans"', "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ['"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [],
};
