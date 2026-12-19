// Public browser configuration. Never put secrets in this file.
(() => {
  const localKey = "ocw-api-base-v1";
  let localBase = "";
  try { localBase = localStorage.getItem(localKey) || ""; } catch {}
  let nativeBase = "";
  try {
    if (window.OCWAndroid && typeof window.OCWAndroid.getApiBaseUrl === "function") {
      nativeBase = window.OCWAndroid.getApiBaseUrl() || "";
    }
  } catch {}
  window.OCW_CONFIG = { apiBaseUrl: nativeBase || localBase };
})();
