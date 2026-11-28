/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        tg: {
          bg: "#131928",
          uploadBg: "#0B0D14",
          card: "#1E2837",
          raised: "#2A3547",
          border: "#384152",
          text: "#F1F5F9",
          muted: "#9AA7BD",
          primary: "#FF6B2C",
          primaryHover: "#FF8A57",
          deepRed: "#E5383B",
          green: "#22C55E",
          critical: "#EF4444",
          high: "#F59E0B",
          medium: "#EAB308",
          warning: "#38BDF8",
          nodeNormal: "#4A5670",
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
