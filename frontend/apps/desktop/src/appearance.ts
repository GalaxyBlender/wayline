import { setTheme } from "nsh";
import { Omarchy } from "nsh-omarchy";

let following = false;

export function applyAppearance(adapted: boolean) {
  if (adapted === following) return;
  following = adapted;
  if (adapted) Omarchy.followSystem();
  else endAppearance();
}

export function endAppearance() {
  Omarchy.stopFollowing();
  setTheme(null);
  following = false;
}
