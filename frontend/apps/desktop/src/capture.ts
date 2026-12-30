import { NetworkExtension } from "wayline-native";
import { installDriver, obstacles, type Failure, type Summary } from "./client";

/** Whether this copy of the app has no way to route connections. */
export function captureUnavailable(summary?: Summary) {
  return summary !== undefined && summary.capture_backend !== "linux" && summary.capture_backend !== "tun" && !summary.helper_present && !summary.helper_bundled;
}

/**
 * Installs the part of the app that needs more rights, or updates it after the
 * app was updated. Resolves with what stands in the way. `approval` hears that
 * the user has to allow it in the settings of macOS.
 */
export async function prepareCapture(summary: Summary | undefined, approval: () => void): Promise<Failure | null> {
  if (!summary?.helper_bundled) return null;
  const obstacle = await (summary.capture_backend === "windows" ? installDriver() : NetworkExtension.enable(approval));
  return obstacle && obstacles[obstacle];
}
