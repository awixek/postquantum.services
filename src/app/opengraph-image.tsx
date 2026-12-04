import { ImageResponse } from "next/og";

export const alt = "postquantum.services — post-quantum readiness";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpengraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "center",
          padding: 80,
          background: "#070b14",
          color: "#edf4f7",
          fontFamily: "Arial, Helvetica, sans-serif",
        }}
      >
        <div style={{ fontSize: 34, color: "#10b981", letterSpacing: 4 }}>POSTQUANTUM.SERVICES</div>
        <div style={{ marginTop: 28, fontSize: 76, fontWeight: 700, lineHeight: 1.1 }}>
          Post-quantum readiness, explained honestly.
        </div>
        <div style={{ marginTop: 28, fontSize: 32, color: "#91a1b5" }}>
          Scanner · Migration guide · Vendor directory
        </div>
      </div>
    ),
    size,
  );
}
