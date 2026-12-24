import { openUrl, platform, signal } from "nsh";
import { Application } from "nsh/desktop";
import { checkForUpdate, downloadUpdate, installAndRestart, type AppUpdate } from "nsh/updater";
import { RequestError, updatePackage, withoutService } from "./client";

const interval = 24 * 60 * 60 * 1000;

export type UpdateState = "idle" | "checking" | "current" | "checkFailed" | "installing" | "installFailed";

export const openRelease = () => void openUrl("https://github.com/GalaxyBlender/wayline/releases/latest");

/** Finds newer versions of the app and installs the one the user accepts. */
export function createUpdates() {
  const available = signal<AppUpdate | null>(null);
  const state = signal<UpdateState>("idle");
  /** How much is downloaded, from 0 to 1, where that is known. */
  const progress = signal<number | null>(null);
  const working = () => state() === "checking" || state() === "installing";

  /** A quiet check, which the user didn't ask for, reports only a new version. */
  async function check(quiet = false) {
    if (working()) return;
    const before = state();
    if (!quiet) state.set("checking");
    try {
      available.set(await checkForUpdate());
      if (!quiet) state.set(available() ? "idle" : "current");
    } catch (error) {
      console.warn(`Update check failed: ${error}`);
      state.set(quiet ? before : "checkFailed");
    }
  }

  async function install() {
    const update = available();
    if (!update || working()) return;
    // The Linux package belongs to the system, so the app can't replace it.
    if (!update.canInstall && platform.os !== "linux") { openRelease(); return; }
    state.set("installing");
    progress.set(null);
    try {
      if (update.canInstall) {
        await downloadUpdate(({ received, total }) => { if (total) progress.set(received / total); });
        // Windows can't replace the files of a running program.
        await withoutService(installAndRestart);
      } else {
        await updatePackage();
        Application.quit();
      }
    } catch (error) {
      const cancelled = error instanceof RequestError && error.code === "cancelled";
      if (!cancelled) console.warn(`Update failed: ${error}`);
      state.set(cancelled ? "idle" : "installFailed");
    }
  }

  void check(true);
  const timer = setInterval(() => void check(true), interval);
  return { available, state, progress, working, check, install, stop: () => clearInterval(timer) };
}

export type Updates = ReturnType<typeof createUpdates>;
