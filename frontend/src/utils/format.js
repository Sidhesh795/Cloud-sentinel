export const riskTone = (level) => {
  const normalized = String(level || "").toUpperCase();
  if (normalized === "CRITICAL") return "text-red-800 bg-red-500/12 border-red-400/30";
  if (normalized === "HIGH") return "text-orange-800 bg-orange-500/12 border-orange-400/30";
  if (normalized === "MEDIUM") return "text-amber-800 bg-amber-500/12 border-amber-400/30";
  return "text-emerald-800 bg-emerald-500/12 border-emerald-400/30";
};

export const decisionTone = (decision) => {
  if (decision === "DENY" || decision === "ISOLATE") return "text-red-800 bg-red-500/12 border-red-400/30";
  if (decision === "READ_ONLY") return "text-orange-800 bg-orange-500/12 border-orange-400/30";
  if (decision === "MFA_REQUIRED") return "text-amber-800 bg-amber-500/12 border-amber-400/30";
  return "text-emerald-800 bg-emerald-500/12 border-emerald-400/30";
};

export const tagTone = (severity) => {
  const value = String(severity || "").toUpperCase();
  if (value === "CRITICAL" || value === "HIGH") return "text-red-800 bg-red-500/12 border-red-400/30";
  if (value === "MEDIUM") return "text-amber-800 bg-amber-500/12 border-amber-400/30";
  return "text-emerald-800 bg-emerald-500/12 border-emerald-400/30";
};

export const severityTone = (severity) => {
  const value = String(severity || "").toUpperCase();
  if (value === "CRITICAL") return "text-red-800";
  if (value === "HIGH") return "text-orange-800";
  if (value === "MEDIUM") return "text-amber-800";
  if (value === "LOW") return "text-emerald-800";
  return "text-violet-800";
};

export const compactDate = (value) => {
  if (!value) return "No timestamp";
  return new Intl.DateTimeFormat(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).format(new Date(value));
};

export const formatRelativeTime = (value) => {
  if (!value) return "No timestamp";
  const diffSeconds = Math.max(0, Math.round((Date.now() - new Date(value).getTime()) / 1000));
  if (diffSeconds < 60) return `${diffSeconds} sec ago`;
  const diffMinutes = Math.round(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes} min ago`;
  const diffHours = Math.round(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours} hr ago`;
  return `${Math.round(diffHours / 24)} days ago`;
};

export const titleCase = (value) => String(value || "").replaceAll("_", " ");
