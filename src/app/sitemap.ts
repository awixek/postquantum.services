import type { MetadataRoute } from "next";

const base = "https://postquantum.services";

export default function sitemap(): MetadataRoute.Sitemap {
  const routes = ["", "/guide", "/vendors", "/consultation", "/privacy"];
  return routes.map((path) => ({
    url: `${base}${path}`,
    changeFrequency: "monthly",
    priority: path === "" ? 1 : 0.7,
  }));
}
