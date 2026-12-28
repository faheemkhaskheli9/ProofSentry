import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "ProofSentry", short_name: "ProofSentry", start_url: "/", display: "standalone",
    description: "Check a suspicious message, link or screenshot.",
    background_color: "#f4f7f6", theme_color: "#f4f7f6",
    icons: [
      { src: "/icon-192.png", sizes: "192x192", type: "image/png" },
      { src: "/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
  };
}
