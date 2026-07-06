/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        // "Causal Red" palette — deliberately NOT Claude's cream/clay.
        void: "#07070c",
        panel: "#0d0d17",
        panel2: "#12121f",
        edge: "#1e1e33",
        ink: "#e7e7f2",
        mute: "#8a8aa8",
        crimson: {
          DEFAULT: "#ff2d55",
          soft: "#ff5c78",
          deep: "#c40033",
        },
        neon: "#00e5ff", // causal edges
        volt: "#a855f7", // conditions
        amber: "#ffb020",
        lime: "#39ff88",
      },
      fontFamily: {
        display: ['"Space Grotesk"', "system-ui", "sans-serif"],
        body: ['"Inter"', "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "monospace"],
      },
      boxShadow: {
        glow: "0 0 0 1px rgba(255,45,85,0.25), 0 0 24px -6px rgba(255,45,85,0.45)",
        neon: "0 0 0 1px rgba(0,229,255,0.25), 0 0 20px -6px rgba(0,229,255,0.5)",
      },
      keyframes: {
        pulseline: {
          "0%,100%": { opacity: "0.3" },
          "50%": { opacity: "1" },
        },
        scan: {
          "0%": { transform: "translateY(-100%)" },
          "100%": { transform: "translateY(100%)" },
        },
        floaty: {
          "0%,100%": { transform: "translateY(0)" },
          "50%": { transform: "translateY(-4px)" },
        },
      },
      animation: {
        pulseline: "pulseline 2s ease-in-out infinite",
        scan: "scan 2.2s linear infinite",
        floaty: "floaty 4s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};
