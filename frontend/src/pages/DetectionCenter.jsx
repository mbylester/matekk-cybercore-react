import { useSearchParams } from "react-router-dom";
import AttackerDetection from "./AttackerDetection.jsx";
import DetectionAgents from "./DetectionAgents.jsx";

export default function DetectionCenter({ onOpenPalette }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab = searchParams.get("view") === "agents" ? "agents" : "attackers";

  function changeTab(_, nextTab) {
    if (!nextTab) return;

    const nextParams = new URLSearchParams(searchParams);
    if (nextTab === "agents") {
      nextParams.set("view", "agents");
    } else {
      nextParams.delete("view");
    }
    setSearchParams(nextParams);
  }

  const pageProps = { onOpenPalette, activeTab, onTabChange: changeTab };
  return activeTab === "agents"
    ? <DetectionAgents {...pageProps} />
    : <AttackerDetection {...pageProps} />;
}
