import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import type { DataSpace } from "../utils/walletIdbBridge";

export type UxMode = "simple" | "expert";
export type ThemeMode = "dark" | "light";

interface UxContextValue {
  mode: UxMode;
  setMode: (mode: UxMode) => void;
  theme: ThemeMode;
  toggleTheme: () => void;
  dataSpace: DataSpace;
  requestDataSpace: (next: DataSpace) => void;
  pendingSpaceSwitch: DataSpace | null;
  confirmSpaceSwitch: () => void;
  cancelSpaceSwitch: () => void;
  forceDataSpace: (next: DataSpace) => void;
  glossaryOpen: boolean;
  openGlossary: (term?: string) => void;
  closeGlossary: () => void;
  highlightedTerm: string | null;
  tourOpen: boolean;
  openTour: () => void;
  closeTour: () => void;
}

const MODE_STORAGE_KEY = "mandate_studio_ux_mode_v06";
const THEME_STORAGE_KEY = "mandate_studio_theme_v06";
const TOUR_SEEN_KEY = "mandate_studio_tour_seen_v06";
const SPACE_STORAGE_KEY = "mandate_studio_data_space_v07";
const SPACE_CONFIRMED_KEY = "mandate_studio_space_confirmed_v07";

const UxContext = createContext<UxContextValue | null>(null);

function getInitialMode(): UxMode {
  if (typeof window === "undefined") return "simple";
  const params = new URLSearchParams(window.location.search);
  const queryMode = params.get("mode");
  if (queryMode === "expert" || queryMode === "simple") {
    try {
      window.localStorage.setItem(MODE_STORAGE_KEY, queryMode);
    } catch {}
    return queryMode;
  }
  try {
    const saved = window.localStorage.getItem(MODE_STORAGE_KEY);
    if (saved === "expert" || saved === "simple") return saved;
  } catch {}
  return "simple";
}

function getInitialTheme(): ThemeMode {
  if (typeof window === "undefined") return "dark";
  const params = new URLSearchParams(window.location.search);
  const queryTheme = params.get("theme");
  if (queryTheme === "light" || queryTheme === "dark") return queryTheme;
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {}
  return "dark";
}

function getInitialSpace(): DataSpace {
  if (typeof window === "undefined") return "real";
  const params = new URLSearchParams(window.location.search);
  const qs = params.get("space");
  if (qs === "practice" || qs === "real") return qs;
  try {
    const saved = window.localStorage.getItem(SPACE_STORAGE_KEY);
    if (saved === "practice" || saved === "real") return saved;
  } catch {}
  return "real";
}

export function UxProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<UxMode>(getInitialMode);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [dataSpace, setDataSpace] = useState<DataSpace>(getInitialSpace);
  const [pendingSpaceSwitch, setPendingSpaceSwitch] = useState<DataSpace | null>(null);
  const [glossaryOpen, setGlossaryOpen] = useState(false);
  const [highlightedTerm, setHighlightedTerm] = useState<string | null>(null);
  const [tourOpen, setTourOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {}
  }, [theme]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("tour") === "1") {
      setTourOpen(true);
      return;
    }
    if (params.get("tour") === "0" || params.get("mode") === "expert") {
      return;
    }
    try {
      const seen = window.localStorage.getItem(TOUR_SEEN_KEY);
      if (!seen) setTourOpen(true);
    } catch {}
  }, []);

  const setMode = (next: UxMode) => {
    setModeState(next);
    try {
      window.localStorage.setItem(MODE_STORAGE_KEY, next);
    } catch {}
  };

  const toggleTheme = () => setTheme((prev) => (prev === "dark" ? "light" : "dark"));

  const forceDataSpace = (next: DataSpace) => {
    setPendingSpaceSwitch(null);
    setDataSpace(next);
    try {
      window.localStorage.setItem(SPACE_STORAGE_KEY, next);
    } catch {}
  };

  const requestDataSpace = (next: DataSpace) => {
    if (next === dataSpace) return;
    let confirmed = false;
    try {
      confirmed = window.localStorage.getItem(SPACE_CONFIRMED_KEY) === "1";
    } catch {}
    if (!confirmed) {
      setPendingSpaceSwitch(next);
    } else {
      forceDataSpace(next);
    }
  };

  const confirmSpaceSwitch = () => {
    if (!pendingSpaceSwitch) return;
    const target = pendingSpaceSwitch;
    try {
      window.localStorage.setItem(SPACE_CONFIRMED_KEY, "1");
    } catch {}
    forceDataSpace(target);
  };

  const cancelSpaceSwitch = () => setPendingSpaceSwitch(null);

  const openGlossary = (term?: string) => {
    setHighlightedTerm(term ?? null);
    setGlossaryOpen(true);
  };

  const closeGlossary = () => {
    setGlossaryOpen(false);
    setHighlightedTerm(null);
  };

  const openTour = () => setTourOpen(true);

  const closeTour = () => {
    setTourOpen(false);
    try {
      window.localStorage.setItem(TOUR_SEEN_KEY, "1");
    } catch {}
  };

  return (
    <UxContext.Provider
      value={{
        mode,
        setMode,
        theme,
        toggleTheme,
        dataSpace,
        requestDataSpace,
        pendingSpaceSwitch,
        confirmSpaceSwitch,
        cancelSpaceSwitch,
        forceDataSpace,
        glossaryOpen,
        openGlossary,
        closeGlossary,
        highlightedTerm,
        tourOpen,
        openTour,
        closeTour,
      }}
    >
      {children}
    </UxContext.Provider>
  );
}

export function useUx(): UxContextValue {
  const ctx = useContext(UxContext);
  if (!ctx) throw new Error("useUx must be used inside UxProvider");
  return ctx;
}
