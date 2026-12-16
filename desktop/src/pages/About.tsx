import { useEffect, useState } from "react";
import { getVersion } from "@tauri-apps/api/app";
import { Wordmark } from "../Logo";
import { Card, Kv, Page } from "../ui";

export function About() {
  const [version, setVersion] = useState("");
  useEffect(() => {
    getVersion().then(setVersion, () => {});
  }, []);
  return (
    <Page title="About" intro="A VPN designed for the arrival of quantum computers.">
      <section className="card about">
        <Wordmark width={260} />
        <p className="note">{version ? `Version ${version}` : "Development build"}</p>
      </section>
      <Card title="What it uses">
        <dl className="kv">
          <Kv k="Key exchange" v="X25519 + ML-KEM-1024" />
          <Kv k="Server identity" v="ML-DSA-65 signature, pinned key" />
          <Kv k="Tunnel" v="WireGuard with a post-quantum preshared key" />
          <Kv k="Key changes" v="RL agent, or a fixed timer" />
          <Kv k="Threat detection" v="Three detectors, on this device" />
        </dl>
      </Card>
    </Page>
  );
}
