export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      colors: {
        sentinel: {
          bg: "#ede9fe",
          panel: "#ffffff",
          panel2: "#f7f5ff",
          border: "#d9d5e7",
          cyan: "#22d3ee",
          blue: "#7c3aed",
          muted: "#475569"
        }
      },
      boxShadow: {
        panel: "0 4px 18px rgba(15, 23, 42, 0.06)"
      }
    }
  },
  plugins: []
};
