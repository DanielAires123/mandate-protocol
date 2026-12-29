export type HapticKind = "light" | "success" | "warning" | "error";

export function triggerHaptic(kind: HapticKind = "light"): void {
  if (typeof navigator === "undefined" || typeof navigator.vibrate !== "function") {
    return;
  }
  try {
    switch (kind) {
      case "light":
        navigator.vibrate(10);
        break;
      case "success":
        navigator.vibrate([12, 40, 18]);
        break;
      case "warning":
        navigator.vibrate([20, 35, 20]);
        break;
      case "error":
        navigator.vibrate([35, 30, 35, 30, 45]);
        break;
    }
  } catch {
    // Ignore on browsers that block vibration without gesture
  }
}
